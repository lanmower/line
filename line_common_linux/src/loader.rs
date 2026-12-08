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

#[derive(Debug)]
pub struct ElfParsedFile {
    header: FileHeader<Endian>,
    phdrs: Vec<u8>,
    trampoline: Option<TrampolineInfo>,
}

pub struct MappingInfo {
    pub base_addr: usize,
    pub brk: usize,
    pub entry_point: usize,
    pub phdrs_addr: usize,
    pub num_phdrs: usize,
}

impl MappingInfo {
    pub fn phent_size(&self) -> usize {
        match CLASS {
            elf::file::Class::ELF32 => size_of::<elf::segment::Elf32_Phdr>(),
            elf::file::Class::ELF64 => size_of::<elf::segment::Elf64_Phdr>(),
        }
    }
}

#[derive(Debug)]
struct TrampolineInfo {
    vaddr: usize,
    file_offset: u64,
    size: usize,
    syscall_entry_point: usize,
}

const TRAMPOLINE_MAGIC: u64 = u64::from_le_bytes(*b"LINEHOOK");

#[repr(C, packed)]
#[derive(FromBytes)]
pub struct TrampolineHeader64 {
    pub magic: u64,
    pub file_offset: u64,
    pub vaddr: u64,
    pub trampoline_size: u64,
}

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

        let phent_size = if cfg!(target_pointer_width = "64") {
            size_of::<elf::segment::Elf64_Phdr>()
        } else {
            size_of::<elf::segment::Elf32_Phdr>()
        };
        if usize::from(header.e_phentsize) != phent_size {
            return Err(ElfParseError::BadFormat);
        }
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

    pub fn has_trampoline(&self) -> bool {
        self.trampoline.is_some()
    }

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
            return Ok(());
        }

        let file_size = file.size().map_err(ElfParseError::Io)?;

        let header_size = if cfg!(target_pointer_width = "64") {
            size_of::<TrampolineHeader64>()
        } else {
            size_of::<TrampolineHeader32>()
        };

        if file_size < header_size as u64 {
            return Err(ElfParseError::UnpatchedBinary);
        }

        let header_offset = file_size - header_size as u64;
        let mut header_buf = [0u8; size_of::<TrampolineHeader64>()];
        file.read_at(header_offset, &mut header_buf[..header_size])
            .map_err(ElfParseError::Io)?;

        let magic = u64::from_le_bytes(header_buf[0..8].try_into().unwrap());
        if magic != TRAMPOLINE_MAGIC {
            if &header_buf[0..7] == b"LINE" {
                return Err(ElfParseError::BadTrampolineVersion);
            }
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

        if trampoline_size == 0 {
            return Ok(());
        }

        if !file_offset.is_multiple_of(PAGE_SIZE as u64) {
            return Err(ElfParseError::BadTrampoline);
        }

        if vaddr % PAGE_SIZE != 0 {
            return Err(ElfParseError::BadTrampoline);
        }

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

    pub fn load<M: MapMemory>(
        &self,
        mapper: &mut M,
        mem: &mut impl AccessMemory,
        reserve_trampoline: Option<usize>,
        apply_relocations: bool,
        cow_alignment: Option<usize>,
    ) -> Result<MappingInfo, ElfLoadError<M::Error>> {
        let base_addr = if self.header.e_type == elf::abi::ET_DYN {
            let mut min = usize::MAX;
            let mut max = 0usize;
            let mut align = PAGE_SIZE;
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
            let cow_padding_hint = match (cow_alignment, first_segment_offset) {
                (Some(cow_alignment), Some(p_offset)) => (p_offset % cow_alignment as u64).trunc(),
                _ => 0,
            };
            mapper
                .reserve(span, align, cow_padding_hint)
                .map_err(ElfLoadError::Map)?
        } else {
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
                let offset = ph
                    .p_offset
                    .wrapping_sub((adjusted_vaddr - load_start) as u64);
                mapper
                    .map_file(load_start, file_end - load_start, offset, &prot)
                    .map_err(ElfLoadError::Map)?;
                if p_memsz > p_filesz && ph.p_flags & elf::abi::PF_W != 0 {
                    let unaligned_file_end = adjusted_vaddr + p_filesz;
                    if file_end > unaligned_file_end {
                        mem.zero(unaligned_file_end, file_end - unaligned_file_end)?;
                    }
                }
            }
            if load_end > file_end {
                mapper
                    .map_zero(file_end, load_end - file_end, &prot)
                    .map_err(ElfLoadError::Map)?;
            }

            brk = brk.max(load_end);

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
            info.brk = page_align_up(info.brk) + page_align_up(size);
        }

        Ok(info)
    }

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
            if compressed_ent.is_some_and(|ent| ent != 8) {
                return Err(ElfLoadError::InvalidProgramHeader);
            }
            Self::apply_relr_relocations::<M>(base_addr, mem, compressed_vaddr, compressed_size)?;
        }

        Ok(())
    }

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
                let target_addr = base_addr
                    .checked_add(word as usize)
                    .ok_or(ElfLoadError::InvalidProgramHeader)?;
                let value = base_addr.wrapping_add(usize::from_le_bytes(
                    Self::read_word_for_relr::<M>(mem, target_addr)?,
                ));
                mem.write(target_addr, &value.to_le_bytes())?;
                current_addr = word as usize + 8;
            } else {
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

    fn read_word_for_relr<M: MapMemory>(
        mem: &mut impl AccessMemory,
        target_addr: usize,
    ) -> Result<[u8; 8], ElfLoadError<M::Error>> {
        let mut buf = [0u8; 8];
        mem.read(target_addr, &mut buf)?;
        Ok(buf)
    }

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

        mem.write(
            trampoline_start,
            &trampoline.syscall_entry_point.to_ne_bytes(),
        )?;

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

    pub fn load_secondary_trampoline<M: MapMemory>(
        &self,
        mapper: &mut M,
        mem: &mut impl AccessMemory,
        loaded_entry_point: usize,
    ) -> Result<(), ElfLoadError<M::Error>> {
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

pub trait ReadAt {
    type Error;

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), Self::Error>;

    fn size(&mut self) -> Result<u64, Self::Error>;
}

pub trait MapMemory {
    type Error;

    fn reserve(
        &mut self,
        len: usize,
        align: usize,
        cow_padding_hint: usize,
    ) -> Result<usize, Self::Error>;

    fn map_file(
        &mut self,
        address: usize,
        len: usize,
        offset: u64,
        prot: &Protection,
    ) -> Result<(), Self::Error>;

    fn map_zero(
        &mut self,
        address: usize,
        len: usize,
        prot: &Protection,
    ) -> Result<(), Self::Error>;

    fn protect(&mut self, address: usize, len: usize, prot: &Protection)
    -> Result<(), Self::Error>;
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ReservedRegions {
    pub aligned_ptr: usize,
    pub head_unmap: Option<(usize, usize)>,
    pub tail_unmap: Option<(usize, usize)>,
}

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
    let mapping_end_aligned = mapping_end.next_multiple_of(PAGE_SIZE);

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

pub trait AccessMemory {
    fn read(&mut self, address: usize, buf: &mut [u8]) -> Result<usize, Fault>;

    fn write(&mut self, address: usize, data: &[u8]) -> Result<(), Fault>;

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

#[derive(Debug, Error)]
#[error("Memory access fault")]
pub struct Fault;

#[derive(Debug, Copy, Clone)]
pub struct Protection {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl Protection {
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

    const NODE_LEN: usize = 0x6403D68;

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

    #[test]
    fn page_aligned_len_no_trim() {
        let mapping_ptr = 0x4000_0000;
        let len = 0x10_0000;
        let align = PAGE_SIZE;
        let mapping_len = len + (align.max(PAGE_SIZE) - PAGE_SIZE);
        let r = compute_reserved_regions(mapping_ptr, mapping_len, len, align, 0);
        assert_eq!(r.aligned_ptr, mapping_ptr);
        assert_eq!(r.head_unmap, None);
        assert_eq!(r.tail_unmap, None);
        assert_page_aligned(&r);
    }

    #[test]
    fn larger_align_trims_head_and_tail() {
        let align = 0x10_0000;
        let len = 0x1234_0000;
        let mapping_len = len + (align - PAGE_SIZE);
        let mapping_ptr = 0x4000_0000 + PAGE_SIZE;
        let r = compute_reserved_regions(mapping_ptr, mapping_len, len, align, 0);
        assert_eq!(r.aligned_ptr % align, 0);
        assert!(r.aligned_ptr >= mapping_ptr);
        assert!(r.aligned_ptr + len <= mapping_ptr + mapping_len);
        let head = r.head_unmap.map_or(0, |(_, s)| s);
        let tail = r.tail_unmap.map_or(0, |(_, s)| s);
        assert_eq!(head + tail, align - PAGE_SIZE);
        assert_page_aligned(&r);
    }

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

    #[test]
    fn non_page_aligned_len_with_large_align_trims_page_aligned_tail() {
        let align = 0x20_0000_usize;
        let len = NODE_LEN;
        let mapping_len = len + (align - PAGE_SIZE);
        let mapping_ptr = 0x4000_0000_usize;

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
        let page_end = (r.aligned_ptr + len).next_multiple_of(PAGE_SIZE);
        let mapping_end_aligned = old_mapping_end.next_multiple_of(PAGE_SIZE);
        assert_eq!(tail_start, page_end);
        assert_eq!(tail_size, mapping_end_aligned - tail_start);
        assert!(tail_start >= r.aligned_ptr + len);
        assert_page_aligned(&r);
    }

    #[test]
    fn head_plus_tail_equals_slack_when_len_page_aligned() {
        let align = 0x40_0000;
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

    #[test]
    fn zero_head_room_matches_pre_existing_behavior() {
        let align = 0x20_0000;
        let len = 0x123_000;
        let mapping_len = len + (align - PAGE_SIZE);
        for offset_pages in 0..8 {
            let mapping_ptr = 0x4000_0000 + offset_pages * PAGE_SIZE;
            let with_zero = compute_reserved_regions(mapping_ptr, mapping_len, len, align, 0);
            let old_aligned_ptr = mapping_ptr.next_multiple_of(align);
            assert_eq!(with_zero.aligned_ptr, old_aligned_ptr);
        }
    }

    #[test]
    fn nonzero_head_room_guarantees_room_before_aligned_ptr() {
        let align = 0x20_0000;
        let len = 0x123_000;
        let cow_padding = 0x1_0000 - PAGE_SIZE;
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

    #[test]
    fn nonzero_head_room_guarantees_room_before_aligned_ptr_with_page_size_align() {
        let align = PAGE_SIZE;
        let len = 0x123_000;
        let cow_padding = 0x1_0000 - PAGE_SIZE;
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
