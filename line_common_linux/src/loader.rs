// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! ELF loader and mapper.
//!
//! Supports the following features:
//! * Parsing and mapping ELF binaries as the Linux kernel would when starting a
//!   new process, including both static and dynamic ELF binaries.
//! * Loading Line trampoline code for syscall handling.

use alloc::vec::Vec;
use elf::file::FileHeader;
use elf::parse::ParseAt as _;
use line::{
    mm::linux::PAGE_SIZE,
    platform::{RawConstPointer as _, RawMutPointer as _, RawPointerProvider},
    utils::TruncateExt as _,
};
use thiserror::Error;
use zerocopy::FromBytes;

use crate::errno::Errno;

type Endian = elf::endian::LittleEndian;

/// The result of parsing the ELF file headers.
///
/// Can be used to map the ELF into memory.
#[derive(Debug)]
pub struct ElfParsedFile {
    header: FileHeader<Endian>,
    phdrs: Vec<u8>,
    trampoline: Option<TrampolineInfo>,
}

/// Information about the mapped ELF file. This is used to set up the process
/// after loading the executable.
pub struct MappingInfo {
    /// The base address where the ELF file is mapped.
    pub base_addr: usize,
    /// The program break (end of all mapped segments).
    pub brk: usize,
    /// The entry point, where execution begins.
    pub entry_point: usize,
    /// The mapped address of the program headers.
    pub phdrs_addr: usize,
    /// The number of program headers.
    pub num_phdrs: usize,
}

impl MappingInfo {
    /// Returns the size of each program header entry.
    pub fn phent_size(&self) -> usize {
        match CLASS {
            elf::file::Class::ELF32 => size_of::<elf::segment::Elf32_Phdr>(),
            elf::file::Class::ELF64 => size_of::<elf::segment::Elf64_Phdr>(),
        }
    }
}

#[derive(Debug)]
struct TrampolineInfo {
    /// The virtual memory of the trampoline code.
    vaddr: usize,
    /// The file offset of the trampoline code in the ELF file.
    file_offset: u64,
    /// Size of the trampoline code in the ELF file.
    size: usize,
    /// The entry point to jump to in the trampoline.
    syscall_entry_point: usize,
}

/// The magic number used to identify the Line trampoline.
/// This must match `TRAMPOLINE_MAGIC` in `line_syscall_rewriter`.
const TRAMPOLINE_MAGIC: u64 = u64::from_le_bytes(*b"LINEHOOK");

/// Trampoline header for 64-bit: 8 (magic) + 8 (file_offset) + 8 (vaddr) + 8 (size) = 32 bytes
///
/// `pub` so other guest-runtime crates (e.g. `line_shim_linux`, which independently needs to
/// read this exact same tail-of-file layout to detect a pre-patched binary before this loader's
/// own `parse_trampoline` ever runs) can parse it with `zerocopy::FromBytes` too, instead of
/// hand-rolling a second, divergent parser for the identical on-disk format.
#[repr(C, packed)]
#[derive(FromBytes)]
pub struct TrampolineHeader64 {
    pub magic: u64,
    pub file_offset: u64,
    pub vaddr: u64,
    pub trampoline_size: u64,
}

/// Trampoline header for 32-bit: 8 (magic) + 4 (file_offset) + 4 (vaddr) + 4 (size) = 20 bytes
#[repr(C, packed)]
#[derive(FromBytes)]
struct TrampolineHeader32 {
    magic: u64,
    file_offset: u32,
    vaddr: u32,
    trampoline_size: u32,
}

const CLASS: elf::file::Class = if cfg!(target_pointer_width = "64") {
    elf::file::Class::ELF64
} else {
    elf::file::Class::ELF32
};

const MACHINE: u16 = if cfg!(target_arch = "x86_64") {
    elf::abi::EM_X86_64
} else if cfg!(target_arch = "aarch64") {
    elf::abi::EM_AARCH64
} else {
    panic!("unsupported arch")
};

fn page_align_down(address: usize) -> usize {
    address & !(PAGE_SIZE - 1)
}

fn page_align_up(len: usize) -> usize {
    len.next_multiple_of(PAGE_SIZE)
}

/// Errors that can occur when parsing an ELF file.
#[derive(Debug, Error)]
pub enum ElfParseError<E> {
    #[error("ELF parsing error")]
    Elf(#[from] elf::parse::ParseError),
    #[error("Bad ELF format")]
    BadFormat,
    #[error("I/O error")]
    Io(#[source] E),
    #[error("Bad trampoline section")]
    BadTrampoline,
    #[error("Invalid trampoline version")]
    BadTrampolineVersion,
    #[error("Binary not patched for syscall rewriting")]
    UnpatchedBinary,
    #[error("Unsupported ELF type")]
    UnsupportedType,
    #[error("Bad interpreter")]
    BadInterp,
}

impl<E: Into<Errno>> From<ElfParseError<E>> for Errno {
    fn from(value: ElfParseError<E>) -> Self {
        match value {
            ElfParseError::Elf(_)
            | ElfParseError::BadFormat
            | ElfParseError::BadTrampoline
            | ElfParseError::BadTrampolineVersion
            | ElfParseError::UnpatchedBinary
            | ElfParseError::BadInterp
            | ElfParseError::UnsupportedType => Errno::ENOEXEC,
            ElfParseError::Io(err) => err.into(),
        }
    }
}

/// Errors that can occur when mapping an ELF file into memory.
#[derive(Debug, Error)]
pub enum ElfLoadError<E> {
    #[error("Memory mapping error")]
    Map(#[source] E),
    #[error("Invalid program header")]
    InvalidProgramHeader,
    #[error("Invalid trampoline version")]
    InvalidTrampolineVersion,
    #[error(transparent)]
    Fault(#[from] Fault),
}

impl<E: Into<Errno>> From<ElfLoadError<E>> for Errno {
    fn from(value: ElfLoadError<E>) -> Self {
        match value {
            ElfLoadError::InvalidProgramHeader | ElfLoadError::InvalidTrampolineVersion => {
                Errno::ENOEXEC
            }
            ElfLoadError::Fault(Fault) => Errno::EFAULT,
            ElfLoadError::Map(err) => err.into(),
        }
    }
}

impl ElfParsedFile {
    /// Parse an ELF file from the given file.
    pub fn parse<F: ReadAt>(file: &mut F) -> Result<Self, ElfParseError<F::Error>> {
        let mut buf = [0u8; size_of::<elf::file::Elf64_Ehdr>()];
        file.read_at(0, &mut buf).map_err(ElfParseError::Io)?;
        let ident = elf::file::parse_ident::<Endian>(&buf)?;
        if ident.1 != CLASS {
            return Err(ElfParseError::BadFormat);
        }
        let header = elf::file::FileHeader::parse_tail(ident, &buf[elf::abi::EI_NIDENT..])?;

        if header.e_type != elf::abi::ET_EXEC && header.e_type != elf::abi::ET_DYN {
            return Err(ElfParseError::UnsupportedType);
        }

        if header.e_machine != MACHINE {
            return Err(ElfParseError::UnsupportedType);
        }

        // Read the program headers.
        let phent_size = if cfg!(target_pointer_width = "64") {
            size_of::<elf::segment::Elf64_Phdr>()
        } else {
            size_of::<elf::segment::Elf32_Phdr>()
        };
        if usize::from(header.e_phentsize) != phent_size {
            return Err(ElfParseError::BadFormat);
        }
        // Limit to 64KB of program headers.
        let phdr_size: u16 = header
            .e_phentsize
            .checked_mul(header.e_phnum)
            .ok_or(ElfParseError::BadFormat)?;

        let mut phdrs = alloc::vec![0u8; usize::from(phdr_size)];
        file.read_at(header.e_phoff, &mut phdrs)
            .map_err(ElfParseError::Io)?;

        Ok(ElfParsedFile {
            header,
            phdrs,
            trampoline: None,
        })
    }

    /// Returns `true` if a trampoline was parsed and will be mapped by `load()`.
    pub fn has_trampoline(&self) -> bool {
        self.trampoline.is_some()
    }

    /// Parse the Line trampoline data, if any.
    ///
    /// The trampoline header is located at the end of the file (last 32/20 bytes).
    /// The trampoline code starts at a page-aligned offset before the header.
    /// File layout: `[ELF][padding][trampoline code][header]`
    ///
    /// `syscall_entry_point` is the address of the syscall entry point to write
    /// into the trampoline at map time.
    #[expect(
        clippy::missing_panics_doc,
        reason = "cannot panic: array slices are always the correct size"
    )]
    pub fn parse_trampoline<F: ReadAt>(
        &mut self,
        file: &mut F,
        syscall_entry_point: usize,
    ) -> Result<(), ElfParseError<F::Error>> {
        if syscall_entry_point == 0 {
            // Platform running in kernel mode does not need trampoline
            // and may give zero as entry point.
            return Ok(());
        }

        let file_size = file.size().map_err(ElfParseError::Io)?;

        let header_size = if cfg!(target_pointer_width = "64") {
            size_of::<TrampolineHeader64>()
        } else {
            size_of::<TrampolineHeader32>()
        };

        // File must be large enough to contain the header
        if file_size < header_size as u64 {
            // Too small for a trampoline header — binary is unpatched.
            return Err(ElfParseError::UnpatchedBinary);
        }

        // Read the header from the end of the file
        let header_offset = file_size - header_size as u64;
        let mut header_buf = [0u8; size_of::<TrampolineHeader64>()]; // Max header size
        file.read_at(header_offset, &mut header_buf[..header_size])
            .map_err(ElfParseError::Io)?;

        // Check magic and version. Format: "LINE" + version byte.
        let magic = u64::from_le_bytes(header_buf[0..8].try_into().unwrap());
        if magic != TRAMPOLINE_MAGIC {
            // If the prefix matches but the version differs, fail explicitly.
            if &header_buf[0..7] == b"LINE" {
                return Err(ElfParseError::BadTrampolineVersion);
            }
            // No trampoline found.
            return Err(ElfParseError::UnpatchedBinary);
        }

        let (file_offset, vaddr, trampoline_size) = if cfg!(target_pointer_width = "64") {
            let header = TrampolineHeader64::read_from_bytes(&header_buf)
                .map_err(|_| ElfParseError::BadTrampoline)?;
            let vaddr: usize = header
                .vaddr
                .try_into()
                .map_err(|_| ElfParseError::BadTrampoline)?;
            let trampoline_size: usize = header
                .trampoline_size
                .try_into()
                .map_err(|_| ElfParseError::BadTrampoline)?;
            (header.file_offset, vaddr, trampoline_size)
        } else {
            let header = TrampolineHeader32::read_from_bytes(&header_buf[..header_size])
                .map_err(|_| ElfParseError::BadTrampoline)?;
            (
                u64::from(header.file_offset),
                header.vaddr as usize,
                header.trampoline_size as usize,
            )
        };

        // trampoline_size == 0 means the rewriter checked this binary and found
        // no syscall instructions.
        if trampoline_size == 0 {
            return Ok(());
        }

        // Verify the file offset is page-aligned (as required by the rewriter)
        if !file_offset.is_multiple_of(PAGE_SIZE as u64) {
            return Err(ElfParseError::BadTrampoline);
        }

        // Verify the trampoline virtual address is page-aligned
        if vaddr % PAGE_SIZE != 0 {
            return Err(ElfParseError::BadTrampoline);
        }

        // The trampoline code should immediately precede the header.
        if file_offset + trampoline_size as u64 != header_offset {
            return Err(ElfParseError::BadTrampoline);
        }

        self.trampoline = Some(TrampolineInfo {
            vaddr,
            size: trampoline_size,
            file_offset,
            syscall_entry_point,
        });
        Ok(())
    }

    fn program_headers(
        &self,
    ) -> elf::parse::ParsingIterator<'_, Endian, elf::segment::ProgramHeader> {
        elf::parse::ParsingIterator::new(self.header.endianness, self.header.class, &self.phdrs)
    }

    /// Read the interpreter path, if any.
    #[expect(clippy::missing_panics_doc, reason = "cannot panic")]
    pub fn interp<F: ReadAt>(
        &self,
        file: &mut F,
    ) -> Result<Option<alloc::ffi::CString>, ElfParseError<F::Error>> {
        let Some(ph) = self
            .program_headers()
            .find(|ph| ph.p_type == elf::abi::PT_INTERP)
        else {
            return Ok(None);
        };
        // Bound the interpreter length like Linux.
        let len: usize = ph.p_filesz.trunc();
        if !(2..4096).contains(&len) {
            return Err(ElfParseError::BadInterp);
        }
        let mut buf = alloc::vec![0u8; len + 1];
        file.read_at(ph.p_offset, &mut buf[..len])
            .map_err(ElfParseError::Io)?;
        let cstr = core::ffi::CStr::from_bytes_until_nul(&buf)
            .expect("we null terminated it at allocation time");
        Ok(Some(alloc::borrow::ToOwned::to_owned(cstr)))
    }

    fn pt_loads(&self) -> impl Iterator<Item = elf::segment::ProgramHeader> + '_ {
        self.program_headers()
            .filter(|ph| ph.p_type == elf::abi::PT_LOAD)
    }

    /// DIAG (investigation pass, see `elf.rs`'s `load_mapped` call site doc comment): exposes
    /// `Self::pt_loads` publicly so a caller can inspect raw program-header fields immediately
    /// before [`Self::load`] performs its BSS zero-fill writes, to check for a corrupted/torn read
    /// as the root cause of a `write_u8_fallible` fault traced to that call.
    pub fn pt_loads_diag(&self) -> impl Iterator<Item = elf::segment::ProgramHeader> + '_ {
        self.pt_loads()
    }

    /// Load the ELF file into memory.
    ///
    /// `cow_alignment`, if set, is the file-offset alignment granularity a platform's CoW-mmap
    /// path needs (e.g. Windows' `MapViewOfFile3`, 64KiB) -- when the FIRST `PT_LOAD` segment's
    /// own `p_offset` isn't a multiple of it, `mapper.reserve`'s `cow_padding_hint` is set to the
    /// misalignment (bounded to `cow_alignment - PAGE_SIZE`, the most a coarser-than-page
    /// alignment could ever need) so a platform that supports it can place a padded CoW view
    /// immediately before the reservation. `None` (real Linux, `line_shim_optee`) always
    /// passes `0`, preserving today's exact behavior. See `docs/cow-mmap-fixed-address-design.md`.
    pub fn load<M: MapMemory>(
        &self,
        mapper: &mut M,
        mem: &mut impl AccessMemory,
        reserve_trampoline: Option<usize>,
        apply_relocations: bool,
        cow_alignment: Option<usize>,
    ) -> Result<MappingInfo, ElfLoadError<M::Error>> {
        let base_addr = if self.header.e_type == elf::abi::ET_DYN {
            // Find an aligned load address that will fit all PT_LOAD segments.
            let mut min = usize::MAX;
            let mut max = 0usize;
            let mut align = PAGE_SIZE;
            // The file offset of whichever PT_LOAD segment has the lowest `p_vaddr` -- that
            // segment is the one that ends up mapped at the reservation's own start (`min`,
            // page-aligned down to become `aligned_ptr` after `reserve()`), so it's the only
            // segment whose CoW padding need can be satisfied by widening this reservation's
            // low end. Any other segment's padding falls inside this same contiguous
            // reservation already (see the design doc) and needs no extra reservation here.
            let mut first_segment_offset = None;
            for ph in self.pt_loads() {
                let vaddr = ph.p_vaddr.trunc();
                if vaddr <= min {
                    first_segment_offset = Some(ph.p_offset);
                }
                min = min.min(vaddr);
                max = max.max(
                    (ph.p_vaddr
                        .checked_add(ph.p_memsz)
                        .ok_or(ElfLoadError::InvalidProgramHeader)?)
                    .trunc(),
                );
                if ph.p_align.is_power_of_two() {
                    align = align.max(ph.p_align.trunc());
                }
            }
            if let Some(trampoline) = &self.trampoline {
                min = min.min(trampoline.vaddr);
                max = max.max(
                    trampoline
                        .vaddr
                        .checked_add(trampoline.size)
                        .ok_or(ElfLoadError::InvalidProgramHeader)?,
                );
            }
            let min = page_align_down(min);
            let max = max
                .checked_next_multiple_of(PAGE_SIZE)
                .ok_or(ElfLoadError::InvalidProgramHeader)?;
            let span = max
                .checked_sub(min)
                .ok_or(ElfLoadError::InvalidProgramHeader)?;
            // Pass 353 CORRECTION: this used to additionally require `align >= cow_alignment`
            // (the reservation's own alignment being at least as coarse as the 64KiB CoW
            // padding granularity), on the assumption that a real ET_DYN binary's largest
            // `PT_LOAD` `p_align` is "typically >= 2MiB". That assumption is false for every
            // musl-linked binary this project actually loads: `readelf -l` on the real
            // `/bin/busybox` and `/lib/ld-musl-x86_64.so.1` in this project's own canonical
            // layer shows `Align = 0x1000` (4KiB, the page size) on every `PT_LOAD`, not
            // megabytes -- so the removed guard silently zeroed `cow_padding_hint` for every
            // real exec in this codebase, which is why pass 352's live-wired CoW padding never
            // fired (`verified_safe_padding` was always 0: no `PROT_NONE` slack was ever
            // reserved to find, live-traced via a temporary per-branch diagnostic in
            // `get_memory_permissions` and `try_cow_mmap_file`, both fully reverted before this
            // commit). `nonzero_head_room_guarantees_room_before_aligned_ptr_with_page_size_align`
            // (below) empirically confirms `compute_reserved_regions`'s own head-room guarantee
            // holds identically at `align = PAGE_SIZE` as it does at `align = 2MiB` -- the guard
            // was protecting against a geometry that was never actually at risk.
            let cow_padding_hint = match (cow_alignment, first_segment_offset) {
                (Some(cow_alignment), Some(p_offset)) => {
                    // The CoW attempt for this segment will want a view starting at file offset
                    // `p_offset` rounded DOWN to `cow_alignment`, so it needs exactly this many
                    // bytes of guest address space immediately before the segment's own vaddr.
                    (p_offset % cow_alignment as u64).trunc()
                }
                _ => 0,
            };
            mapper
                .reserve(span, align, cow_padding_hint)
                .map_err(ElfLoadError::Map)?
        } else {
            // For ET_EXEC, load at the fixed addresses specified in the ELF.
            0
        };

        let mut brk = 0;
        let mut phdrs_addr = 0;
        for ph in self.pt_loads() {
            let p_vaddr: usize = ph.p_vaddr.trunc();
            let p_memsz: usize = ph.p_memsz.trunc();
            let p_filesz: usize = ph.p_filesz.trunc();
            if p_memsz < p_filesz
                || p_vaddr.checked_add(p_memsz).is_none()
                || ph.p_offset.checked_add(ph.p_filesz).is_none()
            {
                return Err(ElfLoadError::InvalidProgramHeader);
            }
            let prot = Protection {
                read: true,
                write: (ph.p_flags & elf::abi::PF_W) != 0,
                execute: (ph.p_flags & elf::abi::PF_X) != 0,
            };
            let adjusted_vaddr = base_addr + p_vaddr;
            let load_start = page_align_down(adjusted_vaddr);
            let file_end = page_align_up(adjusted_vaddr + p_filesz);
            let load_end = page_align_up(adjusted_vaddr + p_memsz);
            if file_end > load_start {
                // Map the file-backed portion.
                // `p_offset` should be co-aligned with `p_vaddr`. If it is not,
                // then `map_file` is expected to fail.
                let offset = ph
                    .p_offset
                    .wrapping_sub((adjusted_vaddr - load_start) as u64);
                mapper
                    .map_file(load_start, file_end - load_start, offset, &prot)
                    .map_err(ElfLoadError::Map)?;
                // Zero out the remaining part of the last page.
                //
                // The behavior here is not quite what you might expect. We zero
                // the remainder of the last page, even if that's beyond
                // `p_memsz`--this is necessary because common binaries seem to
                // depend on it. But we only do this if `p_memsz` is beyond
                // `p_filesz` and the segment is writable. This matches other
                // loaders' behavior, so it should be sufficient.
                if p_memsz > p_filesz && ph.p_flags & elf::abi::PF_W != 0 {
                    let unaligned_file_end = adjusted_vaddr + p_filesz;
                    if file_end > unaligned_file_end {
                        mem.zero(unaligned_file_end, file_end - unaligned_file_end)?;
                    }
                }
            }
            if load_end > file_end {
                // Map the zero-filled portion.
                mapper
                    .map_zero(file_end, load_end - file_end, &prot)
                    .map_err(ElfLoadError::Map)?;
            }

            // Update the end address of the last PT_LOAD segment.
            brk = brk.max(load_end);

            // Track the location of the program headers in memory; this is used
            // for `AT_PHDR`.
            if ph.p_offset <= self.header.e_phoff && self.header.e_phoff < ph.p_offset + ph.p_filesz
            {
                let offset_in_segment: usize = (self.header.e_phoff - ph.p_offset).trunc();
                phdrs_addr = adjusted_vaddr + offset_in_segment;
            }
        }

        if apply_relocations {
            self.apply_relocations::<M>(base_addr, mem)?;
        }

        let mut info = MappingInfo {
            base_addr,
            brk,
            entry_point: base_addr.wrapping_add(self.header.e_entry.trunc()),
            phdrs_addr,
            num_phdrs: self.header.e_phnum.into(),
        };

        if self.trampoline.is_some() {
            self.load_trampoline(mapper, mem, &mut info)?;
        } else if let Some(size) = reserve_trampoline {
            // Reserve space for a runtime trampoline so brk starts past it.
            // The runtime patching path (do_mmap_file → maybe_patch_exec_segment)
            // will allocate the actual trampoline in this region via MAP_FIXED.
            info.brk = page_align_up(info.brk) + page_align_up(size);
        }

        Ok(info)
    }

    /// Apply `R_X86_64_RELATIVE` dynamic relocations, if this ELF has a `PT_DYNAMIC` segment
    /// with a `.rela.dyn` table.
    ///
    /// A static-PIE binary (no `PT_INTERP`, so no dynamic linker ever runs, but still `ET_DYN`
    /// with real GOT/data relocations baked in by the linker) relies on the KERNEL itself
    /// applying these at load time -- unlike a dynamically-linked ELF, where `ld.so` does it.
    /// Skipping this step leaves every GOT-style slot as whatever raw bytes the file contained
    /// (typically zero, since the linker has nothing meaningful to put there before the real
    /// runtime load address is known), so any code that indirects through such a slot
    /// (`call *offset(%rip)` reading a relocated function pointer, a vtable, a `static` holding
    /// a pointer to other static data, etc.) jumps through a wrong or null pointer at runtime.
    /// Real Linux's `binfmt_elf.c` applies these identically for every `ET_DYN` load, whether or
    /// not an interpreter is present; only `R_X86_64_RELATIVE` (a base-relative fixup requiring
    /// no symbol lookup, i.e. no dynamic linker) is handled here, since that is the only
    /// relocation type meaningful without a real symbol resolver -- a genuinely dynamically-linked
    /// binary (with `PT_INTERP`) already exceeds what Line's loader supports for other reasons.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "r_offset/r_addend truncation to usize is checked via checked_add below"
    )]
    #[expect(
        clippy::cast_sign_loss,
        reason = "r_addend's `as usize` cast on a negative i64 is intentional two's-complement \
                  reinterpretation, matching every real ELF loader's `base_addr + r_addend` \
                  arithmetic (a negative addend is valid and common, e.g. relocating a pointer \
                  that is computed as an offset BEFORE some other symbol)"
    )]
    fn apply_relocations<M: MapMemory>(
        &self,
        base_addr: usize,
        mem: &mut impl AccessMemory,
    ) -> Result<(), ElfLoadError<M::Error>> {
        // Generic-ABI tags for the compressed relative-relocation format (`DT_RELR`/
        // `DT_RELRSZ`/`DT_RELRENT`); not present in the `elf` crate's `abi` module, so
        // named directly by their standard values.
        const DT_RELR: i64 = 0x24;
        const DT_RELRSZ: i64 = 0x23;
        const DT_RELRENT: i64 = 0x25;

        let Some(dynamic_ph) = self
            .program_headers()
            .find(|ph| ph.p_type == elf::abi::PT_DYNAMIC)
        else {
            return Ok(());
        };

        let dynamic_vaddr: usize = dynamic_ph.p_vaddr.trunc();
        let dynamic_len: usize = dynamic_ph.p_memsz.trunc();
        let mut dynamic_bytes = alloc::vec![0u8; dynamic_len];
        mem.read(base_addr + dynamic_vaddr, &mut dynamic_bytes)?;
        let dyn_table = elf::parse::ParsingIterator::<Endian, elf::dynamic::Dyn>::new(
            self.header.endianness,
            self.header.class,
            &dynamic_bytes,
        );

        let mut rela_vaddr: Option<usize> = None;
        let mut rela_size: Option<usize> = None;
        let mut rela_ent: Option<usize> = None;
        let mut compressed_vaddr: Option<usize> = None;
        let mut compressed_size: Option<usize> = None;
        let mut compressed_ent: Option<usize> = None;
        for entry in dyn_table {
            match entry.d_tag {
                elf::abi::DT_RELA => rela_vaddr = Some(entry.d_ptr().trunc()),
                elf::abi::DT_RELASZ => rela_size = Some(entry.d_val().trunc()),
                elf::abi::DT_RELAENT => rela_ent = Some(entry.d_val().trunc()),
                DT_RELR => compressed_vaddr = Some(entry.d_ptr().trunc()),
                DT_RELRSZ => compressed_size = Some(entry.d_val().trunc()),
                DT_RELRENT => compressed_ent = Some(entry.d_val().trunc()),
                _ => {}
            }
        }

        if let (Some(rela_vaddr), Some(rela_size)) = (rela_vaddr, rela_size) {
            // `Rela`'s real on-disk size; `DT_RELAENT` merely confirms it if present.
            let expected_ent: usize = elf::relocation::Rela::size_for(self.header.class);
            if rela_ent.is_some_and(|ent| ent != expected_ent) {
                return Err(ElfLoadError::InvalidProgramHeader);
            }

            let mut rela_bytes = alloc::vec![0u8; rela_size];
            mem.read(base_addr + rela_vaddr, &mut rela_bytes)?;
            let rela_table = elf::parse::ParsingIterator::<Endian, elf::relocation::Rela>::new(
                self.header.endianness,
                self.header.class,
                &rela_bytes,
            );
            for rela in rela_table {
                if rela.r_type != elf::abi::R_X86_64_RELATIVE {
                    // Every other x86-64 relocation type requires a symbol lookup (a real
                    // dynamic linker), which this loader does not implement -- see this
                    // function's doc comment. A binary needing one would already be
                    // unsupported (it would have a PT_INTERP this loader has no `ld.so` to
                    // satisfy), so this is not a new gap.
                    continue;
                }
                let target_addr = base_addr
                    .checked_add(rela.r_offset as usize)
                    .ok_or(ElfLoadError::InvalidProgramHeader)?;
                let value = base_addr.wrapping_add(rela.r_addend as usize);
                mem.write(target_addr, &value.to_le_bytes())?;
            }
        }

        if let (Some(compressed_vaddr), Some(compressed_size)) = (compressed_vaddr, compressed_size)
        {
            // `DT_RELRENT` is always 8 (one `Elf64_Xword` per RELR entry); reject anything
            // else rather than silently misinterpreting the bitstream.
            if compressed_ent.is_some_and(|ent| ent != 8) {
                return Err(ElfLoadError::InvalidProgramHeader);
            }
            Self::apply_relr_relocations::<M>(base_addr, mem, compressed_vaddr, compressed_size)?;
        }

        Ok(())
    }

    /// Apply `DT_RELR`-encoded relative relocations (the compressed, symbol-free "RELR"
    /// format introduced as a generic-ABI extension for base-relative fixups).
    ///
    /// Each entry is a 64-bit word. If its low bit is 0, the word is itself the address of a
    /// slot to relocate (value = `base_addr` at that slot), and the "current" address advances
    /// to `word + 8` for the next entry. If the low bit is 1, the word is a *bitmap*: bit `i`
    /// (for `i` in `1..64`) being set means the slot at `current + 8*i` (in 8-byte units, so
    /// bit 1 covers `current`, bit 2 covers `current + 8`, etc.) also needs the same fixup, and
    /// after processing every bitmap word the current address advances by `63 * 8` (one slot
    /// per non-sign bit). This is the standard RELR encoding (see the generic-abi RELR
    /// proposal / glibc's and musl's own decoders, e.g. musl's `reloc_relr` in `dynlink.c`).
    #[expect(
        clippy::cast_possible_truncation,
        reason = "RELR entries are read as u64 and truncated to usize for pointer arithmetic; \
                  on a 64-bit target this is lossless, matching every other address computation \
                  in this file"
    )]
    fn apply_relr_relocations<M: MapMemory>(
        base_addr: usize,
        mem: &mut impl AccessMemory,
        relr_vaddr: usize,
        relr_size: usize,
    ) -> Result<(), ElfLoadError<M::Error>> {
        if !relr_size.is_multiple_of(8) {
            return Err(ElfLoadError::InvalidProgramHeader);
        }
        let mut relr_bytes = alloc::vec![0u8; relr_size];
        mem.read(base_addr + relr_vaddr, &mut relr_bytes)?;

        let mut current_addr: usize = 0;
        for chunk in relr_bytes.as_chunks::<8>().0 {
            let word = u64::from_le_bytes(*chunk);
            if word & 1 == 0 {
                // An address entry: relocate the slot at this address, then advance.
                let target_addr = base_addr
                    .checked_add(word as usize)
                    .ok_or(ElfLoadError::InvalidProgramHeader)?;
                let value = base_addr.wrapping_add(usize::from_le_bytes(
                    Self::read_word_for_relr::<M>(mem, target_addr)?,
                ));
                mem.write(target_addr, &value.to_le_bytes())?;
                current_addr = word as usize + 8;
            } else {
                // A bitmap entry: bit i (1-indexed from the low end, skipping the tag bit)
                // marks the slot at `current_addr + 8*(i-1)`.
                let mut bitmap = word >> 1;
                let mut i = 0usize;
                while bitmap != 0 {
                    if bitmap & 1 != 0 {
                        let target_addr = base_addr
                            .checked_add(current_addr + 8 * i)
                            .ok_or(ElfLoadError::InvalidProgramHeader)?;
                        let value = base_addr.wrapping_add(usize::from_le_bytes(
                            Self::read_word_for_relr::<M>(mem, target_addr)?,
                        ));
                        mem.write(target_addr, &value.to_le_bytes())?;
                    }
                    bitmap >>= 1;
                    i += 1;
                }
                current_addr += 63 * 8;
            }
        }
        Ok(())
    }

    /// Read the current 8-byte value at `target_addr`, used as the base offset a RELR entry
    /// relocates (RELR stores no explicit addend -- the pre-existing slot content, as written
    /// by the static linker, IS the addend, matching every real RELR decoder's behavior).
    fn read_word_for_relr<M: MapMemory>(
        mem: &mut impl AccessMemory,
        target_addr: usize,
    ) -> Result<[u8; 8], ElfLoadError<M::Error>> {
        let mut buf = [0u8; 8];
        mem.read(target_addr, &mut buf)?;
        Ok(buf)
    }

    /// Load the Line trampoline into memory.
    fn load_trampoline<M: MapMemory>(
        &self,
        mapper: &mut M,
        mem: &mut impl AccessMemory,
        info: &mut MappingInfo,
    ) -> Result<(), ElfLoadError<M::Error>> {
        let trampoline = self.trampoline.as_ref().unwrap();
        let trampoline_start = info.base_addr + trampoline.vaddr;
        let trampoline_end = page_align_up(info.base_addr + trampoline.vaddr + trampoline.size);
        mapper
            .map_file(
                trampoline_start,
                trampoline_end - trampoline_start,
                trampoline.file_offset,
                &Protection {
                    read: true,
                    write: true,
                    execute: false,
                },
            )
            .map_err(ElfLoadError::Map)?;

        // Write the trampoline entry point at the start of the trampoline code.
        // The first 8 bytes (64-bit) or 4 bytes (32-bit) are reserved for the entry point.
        mem.write(
            trampoline_start,
            &trampoline.syscall_entry_point.to_ne_bytes(),
        )?;

        // Now that the write is done, protect the trampoline code as
        // read+execute only.
        mapper
            .protect(
                trampoline_start,
                trampoline_end - trampoline_start,
                &Protection {
                    read: true,
                    write: false,
                    execute: true,
                },
            )
            .map_err(ElfLoadError::Map)?;

        info.brk = info.brk.max(trampoline_end);
        Ok(())
    }

    /// Load the secondary Line trampoline into memory whose location is relative to
    /// the based address which is the difference of `loaded_entry_point` and `e_entry`
    /// in the ELF header.
    pub fn load_secondary_trampoline<M: MapMemory>(
        &self,
        mapper: &mut M,
        mem: &mut impl AccessMemory,
        loaded_entry_point: usize,
    ) -> Result<(), ElfLoadError<M::Error>> {
        // If there's no trampoline, nothing to do.
        if self.trampoline.is_none() {
            return Ok(());
        }
        let base_addr = loaded_entry_point
            .checked_sub(self.header.e_entry.trunc())
            .ok_or(ElfLoadError::InvalidProgramHeader)?;
        let mut info = MappingInfo {
            base_addr,
            brk: 0,
            entry_point: 0,
            phdrs_addr: 0,
            num_phdrs: 0,
        };
        self.load_trampoline(mapper, mem, &mut info)
    }
}

/// Trait for reading ELF binary data at specific offsets.
pub trait ReadAt {
    /// The error type for read operations.
    type Error;

    /// Read data at the specified offset into the provided buffer.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), Self::Error>;

    /// Get the length of the ELF file.
    fn size(&mut self) -> Result<u64, Self::Error>;
}

pub trait MapMemory {
    type Error;

    /// Reserve a region of memory with the given length and alignment,
    /// returning the chosen address.
    ///
    /// `align` must be a power of two. Fails if any of the parameters are not
    /// page-aligned.
    ///
    /// `cow_padding_hint` is extra slack to reserve immediately *before* the returned address,
    /// beyond what `len`/`align` alone would require -- `0` for a caller with no use for it
    /// (real Linux, `line_shim_optee`). A platform that can turn a CoW mmap of the FIRST
    /// `PT_LOAD` segment into a real zero-copy mapping, but whose CoW API needs the mapped file
    /// *offset* aligned to a granularity coarser than `PAGE_SIZE` (Windows'
    /// `MapViewOfFile3`, 64KiB), can request enough of this slack to place a CoW view's padded,
    /// coarser-aligned start immediately before this reservation's own start -- see
    /// `line_shim_linux`'s `ElfFile::reserve` and `docs/cow-mmap-fixed-address-design.md` for
    /// the full design this threads into. Implementations that ignore this parameter (return
    /// `len`/`align`-only behavior regardless of its value) are still correct, just unable to
    /// support that CoW optimization -- it is advisory slack, not a hard requirement on the
    /// implementation.
    fn reserve(
        &mut self,
        len: usize,
        align: usize,
        cow_padding_hint: usize,
    ) -> Result<usize, Self::Error>;

    /// Map file data, replacing any existing mappings.
    ///
    /// Fails if any of the parameters are not page-aligned.
    fn map_file(
        &mut self,
        address: usize,
        len: usize,
        offset: u64,
        prot: &Protection,
    ) -> Result<(), Self::Error>;

    /// Map zeroed memory, replacing any existing mappings.
    ///
    /// Fails if any of the parameters are not page-aligned.
    fn map_zero(
        &mut self,
        address: usize,
        len: usize,
        prot: &Protection,
    ) -> Result<(), Self::Error>;

    /// Change protections of a memory region.
    ///
    /// Fails if any of the parameters are not page-aligned.
    fn protect(&mut self, address: usize, len: usize, prot: &Protection)
    -> Result<(), Self::Error>;
}

/// The result of computing the head/tail trim regions for an over-sized
/// anonymous reservation made by [`MapMemory::reserve`].
///
/// See [`compute_reserved_regions`] for details.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ReservedRegions {
    /// Base address of the requested `len` bytes inside the over-sized
    /// reservation, aligned up to the `align` argument passed to
    /// [`compute_reserved_regions`].
    pub aligned_ptr: usize,
    /// `(start, len)` of the page-aligned head slice that should be
    /// released with `munmap`, or `None` if no head trim is needed.
    pub head_unmap: Option<(usize, usize)>,
    /// `(start, len)` of the page-aligned tail slice that should be
    /// released with `munmap`, or `None` if no tail trim is needed.
    pub tail_unmap: Option<(usize, usize)>,
}

/// Given an over-sized anonymous reservation `[mapping_ptr, mapping_ptr +
/// mapping_len)` returned by `mmap`, compute the `align`-aligned sub-range
/// of length `len` to keep, plus the page-aligned head and tail slices to
/// release with `munmap`.
///
/// `mmap`/`munmap` operate at page granularity, so this helper is careful
/// to round both the head slice and the tail slice to whole pages:
///
/// * `mapping_ptr` is assumed to be page-aligned (the kernel guarantees
///   this) and `align` is assumed to be a multiple of `PAGE_SIZE`, so the
///   head slice is naturally page-aligned.
/// * `len` (the caller's requested length — typically an ELF's
///   `max_vaddr - min_vaddr` span) is **not** required to be page-aligned.
///   The kernel rounds the original `mmap` allocation up to a whole number
///   of pages, so the actual mapped region extends to
///   `(mapping_ptr + mapping_len).next_multiple_of(PAGE_SIZE)`. The tail
///   slice is computed in page units: release everything from the first
///   page strictly after `aligned_ptr + len` to that page-aligned end.
///
/// Prior to this helper, callers used `(aligned_ptr + len, mapping_end -
/// (aligned_ptr + len))` directly as the tail `munmap` args. Whenever
/// `len` ended mid-page (e.g. node.js's prebuilt linux-x64 binary has a
/// PT_LOAD span of `0x6403D68`), the kernel rejected the `munmap` with
/// `EINVAL`, surfacing as `execve` → `ENOEXEC` for any guest fork+exec
/// of node.
///
/// `min_head_room`, if non-zero, guarantees `aligned_ptr - min_head_room >= mapping_ptr` --
/// i.e. at least `min_head_room` bytes of this SAME reservation exist immediately before the
/// returned `aligned_ptr`, not yet trimmed by `head_unmap` (see [`MapMemory::reserve`]'s
/// `cow_padding_hint` parameter, which this implements). `0` (the default for every caller
/// before this parameter existed) reduces to exactly today's behavior: `aligned_ptr` is simply
/// `mapping_ptr`'s next `align`-aligned address, with no head-room guarantee. The caller is
/// responsible for sizing `mapping_len` large enough to cover `min_head_room` in addition to
/// `len`'s own over-allocation slack -- this function does not itself compute or require a
/// bigger `mapping_len`, it only respects the room the caller already provided.
pub fn compute_reserved_regions(
    mapping_ptr: usize,
    mapping_len: usize,
    len: usize,
    align: usize,
    min_head_room: usize,
) -> ReservedRegions {
    let aligned_ptr = (mapping_ptr + min_head_room).next_multiple_of(align);
    let end = aligned_ptr + len;
    let mapping_end = mapping_ptr + mapping_len;
    // The kernel rounds the mmap allocation up to a whole number of pages,
    // so the *actual* mapped region is
    // `[mapping_ptr, mapping_end.next_multiple_of(PAGE_SIZE))`.
    let mapping_end_aligned = mapping_end.next_multiple_of(PAGE_SIZE);

    // Trim everything before the guaranteed head-room range, never the head-room range
    // itself: `[mapping_ptr, aligned_ptr - min_head_room)`, rounded DOWN to a whole page (like
    // the tail trim below, `munmap` needs page-aligned addresses and `min_head_room` is not
    // itself required to be page-aligned), is released, leaving at least
    // `[aligned_ptr - min_head_room, aligned_ptr)` genuinely still reserved (not yet
    // `munmap`'d) for a caller that asked for `min_head_room` -- see this function's own doc
    // comment. `min_head_room == 0` reduces this to exactly the pre-existing
    // `[mapping_ptr, aligned_ptr)` trim (already page-aligned, since `mapping_ptr` and
    // `aligned_ptr` both are).
    let head_room_start = page_align_down(aligned_ptr - min_head_room);
    let head_unmap = if head_room_start <= mapping_ptr {
        None
    } else {
        Some((mapping_ptr, head_room_start - mapping_ptr))
    };

    let tail_start = end.next_multiple_of(PAGE_SIZE);
    let tail_unmap = if tail_start < mapping_end_aligned {
        Some((tail_start, mapping_end_aligned - tail_start))
    } else {
        None
    };

    ReservedRegions {
        aligned_ptr,
        head_unmap,
        tail_unmap,
    }
}

/// Trait for reading and writing memory that has been mapped via [`MapMemory`].
pub trait AccessMemory {
    /// Read from memory.
    fn read(&mut self, address: usize, buf: &mut [u8]) -> Result<usize, Fault>;

    /// Write to memory.
    fn write(&mut self, address: usize, data: &[u8]) -> Result<(), Fault>;

    /// Zero out a region of memory.
    fn zero(&mut self, address: usize, len: usize) -> Result<(), Fault>;
}

impl<Platform: RawPointerProvider> AccessMemory for &Platform {
    fn read(&mut self, address: usize, buf: &mut [u8]) -> Result<usize, Fault> {
        let addr = Platform::RawConstPointer::<u8>::from_usize(address);
        buf.copy_from_slice(&addr.to_owned_slice(buf.len()).ok_or(Fault)?);
        Ok(buf.len())
    }

    fn write(&mut self, address: usize, data: &[u8]) -> Result<(), Fault> {
        let addr = Platform::RawMutPointer::<u8>::from_usize(address);
        addr.copy_from_slice(0, data).ok_or(Fault)
    }

    fn zero(&mut self, address: usize, len: usize) -> Result<(), Fault> {
        let addr = Platform::RawMutPointer::<u8>::from_usize(address);
        addr.fill_at_offset(0, len, 0).ok_or(Fault)
    }
}

/// An error indicating a memory access fault.
#[derive(Debug, Error)]
#[error("Memory access fault")]
pub struct Fault;

/// Memory protection flags.
#[derive(Debug, Copy, Clone)]
pub struct Protection {
    /// Read permission.
    pub read: bool,
    /// Write permission.
    pub write: bool,
    /// Execute permission.
    pub execute: bool,
}

impl Protection {
    /// Converts the protection flags to Linux `PROT_*` flags.
    pub fn flags(&self) -> crate::ProtFlags {
        let mut flags = crate::ProtFlags::empty();
        if self.read {
            flags |= crate::ProtFlags::PROT_READ;
        }
        if self.write {
            flags |= crate::ProtFlags::PROT_WRITE;
        }
        if self.execute {
            flags |= crate::ProtFlags::PROT_EXEC;
        }
        flags
    }
}

#[cfg(test)]
mod reserve_regions_tests {
    extern crate std;
    use super::{PAGE_SIZE, ReservedRegions, compute_reserved_regions};

    /// The exact non-page-aligned PT_LOAD span observed for the prebuilt
    /// linux-x64 node.js binary in the `line-test` Docker image, which
    /// triggered the EINVAL fault on every guest fork+exec of node prior
    /// to commit 05b091ba.
    const NODE_LEN: usize = 0x6403D68;

    /// A non-page-aligned `mapping_len` doesn't really happen in practice
    /// (callers always pass `len + (align.max(PAGE_SIZE) - PAGE_SIZE)`),
    /// but we test the helper's tolerance to it anyway, because the kernel
    /// rounds up to whole pages and so should we.
    fn assert_page_aligned(regions: &ReservedRegions) {
        if let Some((addr, size)) = regions.head_unmap {
            assert_eq!(addr % PAGE_SIZE, 0, "head start not page-aligned");
            assert_eq!(size % PAGE_SIZE, 0, "head size not page-aligned");
        }
        if let Some((addr, size)) = regions.tail_unmap {
            assert_eq!(addr % PAGE_SIZE, 0, "tail start not page-aligned");
            assert_eq!(size % PAGE_SIZE, 0, "tail size not page-aligned");
        }
    }

    /// Reservation matches request exactly (`align == PAGE_SIZE`): no
    /// head or tail trim needed when `len` is a page multiple.
    #[test]
    fn page_aligned_len_no_trim() {
        let mapping_ptr = 0x4000_0000;
        let len = 0x10_0000; // 1 MiB, page-aligned
        let align = PAGE_SIZE;
        let mapping_len = len + (align.max(PAGE_SIZE) - PAGE_SIZE);
        let r = compute_reserved_regions(mapping_ptr, mapping_len, len, align, 0);
        assert_eq!(r.aligned_ptr, mapping_ptr);
        assert_eq!(r.head_unmap, None);
        assert_eq!(r.tail_unmap, None);
        assert_page_aligned(&r);
    }

    /// Larger `align` than PAGE_SIZE: head trim happens when `mapping_ptr`
    /// isn't already aligned to `align`; tail trim mirrors the slack.
    #[test]
    fn larger_align_trims_head_and_tail() {
        let align = 0x10_0000; // 1 MiB
        let len = 0x1234_0000; // page-aligned
        let mapping_len = len + (align - PAGE_SIZE);
        // mapping_ptr page-aligned but not align-aligned.
        let mapping_ptr = 0x4000_0000 + PAGE_SIZE;
        let r = compute_reserved_regions(mapping_ptr, mapping_len, len, align, 0);
        assert_eq!(r.aligned_ptr % align, 0);
        assert!(r.aligned_ptr >= mapping_ptr);
        assert!(r.aligned_ptr + len <= mapping_ptr + mapping_len);
        // Total trimmed = (align - PAGE_SIZE).
        let head = r.head_unmap.map_or(0, |(_, s)| s);
        let tail = r.tail_unmap.map_or(0, |(_, s)| s);
        assert_eq!(head + tail, align - PAGE_SIZE);
        assert_page_aligned(&r);
    }

    /// With `align == PAGE_SIZE` the over-allocation slack is zero so the
    /// old formula's `if end != mapping_end` check happened to skip the
    /// `munmap` entirely — even though `end` was non-page-aligned. The new
    /// helper reaches the same "no tail trim" conclusion the right way:
    /// `tail_start = end.next_multiple_of(PAGE_SIZE)` equals the
    /// page-rounded mapping end.
    #[test]
    fn node_align_page_size_no_tail_trim_needed() {
        let mapping_ptr = 0x4000_0000;
        let align = PAGE_SIZE;
        let len = NODE_LEN;
        let mapping_len = len + (align.max(PAGE_SIZE) - PAGE_SIZE);
        let r = compute_reserved_regions(mapping_ptr, mapping_len, len, align, 0);
        assert_eq!(r.aligned_ptr, mapping_ptr);
        assert_eq!(r.head_unmap, None);
        assert_eq!(r.tail_unmap, None);
        assert_page_aligned(&r);
    }

    /// Stronger version of the node case: non-page-aligned `len` with a
    /// larger `align`, so the trailing slack actually does require a tail
    /// `munmap`. Under the old formula, the tail munmap start was
    /// `aligned_ptr + len` (non-page-aligned) and the kernel rejected it.
    /// Under the helper, the tail start is rounded up to the next page.
    #[test]
    fn non_page_aligned_len_with_large_align_trims_page_aligned_tail() {
        let align = 0x20_0000_usize; // 2 MiB
        let len = NODE_LEN; // ends at 0xD68 within a page
        let mapping_len = len + (align - PAGE_SIZE);
        let mapping_ptr = 0x4000_0000_usize; // page-aligned but not 2 MiB-aligned

        // Old formula tail args.
        let old_aligned_ptr = mapping_ptr.next_multiple_of(align);
        let old_end = old_aligned_ptr + len;
        let old_mapping_end = mapping_ptr + mapping_len;
        let old_tail_size = old_mapping_end - old_end;
        assert_ne!(
            old_end % PAGE_SIZE,
            0,
            "old tail start would be non-page-aligned (the EINVAL trigger)",
        );
        assert_eq!(
            old_tail_size % PAGE_SIZE,
            0,
            "old tail size happened to be page-aligned",
        );

        let r = compute_reserved_regions(mapping_ptr, mapping_len, len, align, 0);
        assert_eq!(r.aligned_ptr, old_aligned_ptr);
        let (tail_start, tail_size) = r.tail_unmap.expect("tail trim expected with large align");
        // Tail covers everything from the page after the requested end to
        // the page-rounded end of the actual reservation.
        let page_end = (r.aligned_ptr + len).next_multiple_of(PAGE_SIZE);
        let mapping_end_aligned = old_mapping_end.next_multiple_of(PAGE_SIZE);
        assert_eq!(tail_start, page_end);
        assert_eq!(tail_size, mapping_end_aligned - tail_start);
        // The page that contains the last byte of the reserved range stays
        // mapped (the caller still owns up to byte `aligned_ptr + len`).
        assert!(tail_start >= r.aligned_ptr + len);
        assert_page_aligned(&r);
    }

    /// Head and tail trim sizes together exhaust the over-allocation slack.
    #[test]
    fn head_plus_tail_equals_slack_when_len_page_aligned() {
        let align = 0x40_0000; // 4 MiB
        let page_aligned_len = 0x80_0000;
        let mapping_len = page_aligned_len + (align - PAGE_SIZE);
        for offset_pages in 0..8 {
            let mapping_ptr = 0x4000_0000 + offset_pages * PAGE_SIZE;
            let r = compute_reserved_regions(mapping_ptr, mapping_len, page_aligned_len, align, 0);
            assert_eq!(r.aligned_ptr % align, 0);
            let head = r.head_unmap.map_or(0, |(_, s)| s);
            let tail = r.tail_unmap.map_or(0, |(_, s)| s);
            assert_eq!(head + tail, align - PAGE_SIZE);
            assert_page_aligned(&r);
        }
    }

    /// `min_head_room == 0` (every caller before this parameter existed) must reduce to
    /// EXACTLY today's `aligned_ptr` choice -- a required regression guard for
    /// `docs/cow-mmap-fixed-address-design.md`'s reservation-widening change.
    #[test]
    fn zero_head_room_matches_pre_existing_behavior() {
        let align = 0x20_0000; // 2 MiB, a realistic PT_LOAD p_align
        let len = 0x123_000;
        let mapping_len = len + (align - PAGE_SIZE);
        for offset_pages in 0..8 {
            let mapping_ptr = 0x4000_0000 + offset_pages * PAGE_SIZE;
            let with_zero = compute_reserved_regions(mapping_ptr, mapping_len, len, align, 0);
            let old_aligned_ptr = mapping_ptr.next_multiple_of(align);
            assert_eq!(with_zero.aligned_ptr, old_aligned_ptr);
        }
    }

    /// `min_head_room != 0` guarantees `aligned_ptr - min_head_room >= mapping_ptr`, i.e. that
    /// many bytes of this SAME reservation genuinely exist immediately before `aligned_ptr` --
    /// the property `docs/cow-mmap-fixed-address-design.md`'s CoW-padding trick depends on.
    #[test]
    fn nonzero_head_room_guarantees_room_before_aligned_ptr() {
        let align = 0x20_0000; // 2 MiB
        let len = 0x123_000;
        let cow_padding = 0x1_0000 - PAGE_SIZE; // max possible 64KiB-granularity padding
        // mapping_len must additionally cover cow_padding, matching what a real caller
        // (`ElfFile::reserve`) would request.
        let mapping_len = len + (align - PAGE_SIZE) + cow_padding;
        for offset_pages in 0..16 {
            let mapping_ptr = 0x4000_0000 + offset_pages * PAGE_SIZE;
            let r = compute_reserved_regions(mapping_ptr, mapping_len, len, align, cow_padding);
            assert_eq!(r.aligned_ptr % align, 0);
            assert!(
                r.aligned_ptr >= mapping_ptr + cow_padding,
                "aligned_ptr {:#x} does not leave {cow_padding:#x} bytes of room before it \
                 (mapping_ptr {:#x})",
                r.aligned_ptr,
                mapping_ptr,
            );
            // The room before aligned_ptr must be inside this reservation, not trimmed away by
            // head_unmap -- i.e. head_unmap (if any) must end at or before aligned_ptr -
            // cow_padding, never past it.
            if let Some((head_addr, head_size)) = r.head_unmap {
                assert!(
                    head_addr + head_size <= r.aligned_ptr - cow_padding,
                    "head_unmap [{head_addr:#x}, {:#x}) overlaps the guaranteed head-room \
                     range ending at {:#x}",
                    head_addr + head_size,
                    r.aligned_ptr - cow_padding,
                );
            }
            assert!(r.aligned_ptr + len <= mapping_ptr + mapping_len);
            assert_page_aligned(&r);
        }
    }

    // Pass 353: same guarantee, but with `align == PAGE_SIZE` (4KiB) -- the REAL value every
    // musl-linked binary in this project's own layers actually has (confirmed live via
    // `readelf -l` on `/bin/busybox` and `/lib/ld-musl-x86_64.so.1`: every `PT_LOAD` reports
    // `Align = 0x1000`, not the multi-megabyte value `MappingInfo::load`'s own `cow_padding_hint`
    // guard comment assumed "typical" for a real ET_DYN binary). `nonzero_head_room_guarantees_
    // room_before_aligned_ptr` above only ever exercised `align = 2MiB`, so this specific,
    // now-known-to-be-the-common-case geometry was never actually tested -- this is exactly why
    // the `align >= cow_alignment` guard silently zeroed `cow_padding_hint` for every real exec
    // this session measured and nobody noticed sooner. This test exists to settle, with real
    // evidence rather than a source comment's untested assumption, whether the SAME geometric
    // guarantee (`compute_reserved_regions` leaves genuine, unmapped head-room before
    // `aligned_ptr`) still holds when `align` is finer than `cow_padding`'s own 64KiB
    // granularity -- if it does, the `align >= cow_alignment` guard in `MappingInfo::load` is
    // unnecessarily conservative and should be relaxed; if it does NOT, the guard is load-bearing
    // and must stay.
    #[test]
    fn nonzero_head_room_guarantees_room_before_aligned_ptr_with_page_size_align() {
        let align = PAGE_SIZE; // 4 KiB -- the real value, not the 2MiB the other test exercises
        let len = 0x123_000;
        let cow_padding = 0x1_0000 - PAGE_SIZE; // max possible 64KiB-granularity padding
        let mapping_len = len + (align.max(PAGE_SIZE) - PAGE_SIZE) + cow_padding;
        for offset_pages in 0..16 {
            let mapping_ptr = 0x4000_0000 + offset_pages * PAGE_SIZE;
            let r = compute_reserved_regions(mapping_ptr, mapping_len, len, align, cow_padding);
            assert_eq!(r.aligned_ptr % align, 0);
            assert!(
                r.aligned_ptr >= mapping_ptr + cow_padding,
                "aligned_ptr {:#x} does not leave {cow_padding:#x} bytes of room before it \
                 (mapping_ptr {:#x}, align {align:#x})",
                r.aligned_ptr,
                mapping_ptr,
            );
            if let Some((head_addr, head_size)) = r.head_unmap {
                assert!(
                    head_addr + head_size <= r.aligned_ptr - cow_padding,
                    "head_unmap [{head_addr:#x}, {:#x}) overlaps the guaranteed head-room \
                     range ending at {:#x} (align {align:#x})",
                    head_addr + head_size,
                    r.aligned_ptr - cow_padding,
                );
            }
            assert!(r.aligned_ptr + len <= mapping_ptr + mapping_len);
            assert_page_aligned(&r);
        }
    }
}
