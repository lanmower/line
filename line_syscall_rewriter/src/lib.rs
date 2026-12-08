// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Rewrite ELF files to hook syscalls
//!
//! This crate sets up a trampoline point for every `syscall` instruction in its input binary,
//! allowing for conveniently taking control of a binary without ptrace/systrap/seccomp/...
//!
//! This approach is not 100% foolproof, and should not be considered a security boundary. Instead,
//! it is a slowly-improving best-effort technique. As an explicit non-goal, this technique will
//! **NOT** support dynamically generated `syscall` instructions (for example, generated in a JIT).
//! However, as an explicit goal, it is intended to provide low-overhead hooking of syscalls,
//! without needing to undergo a user-kernel transition.
//!
//! This crate currently supports x86-64 (i.e., amd64) ELFs.
//!
//! It also supports AArch64 ELFs. AArch64 support currently targets **Linux guests on Linux
//! hosts** and rewrites `SVC #imm` syscalls plus both directions of guest thread-pointer access
//! (`MSR TPIDR_EL0` writes and `MRS TPIDR_EL0` reads): the host owns the hardware `TPIDR_EL0`
//! anchor and the guest thread pointer is fully virtualized to a host-managed memory slot. This
//! thread-pointer virtualization is Linux-host-specific; other hosts (Linux-on-Windows,
//! Linux-on-macOS) must anchor and virtualize TLS differently. See the `arm64` module for details.

#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;

mod arm64;

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use object::Endianness;
use object::read::elf::{ElfFile, ProgramHeader as _};
use object::read::{Object as _, ObjectSection as _};
use thiserror::Error;
use zerocopy::{FromBytes, Immutable, IntoBytes};

/// Possible errors during hooking of `syscall` instructions
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum Error {
    #[error("failed to parse: {0}")]
    ParseError(String),
    #[error("unsupported executable: {0}")]
    UnsupportedExecutable(String),
    #[error("failed to disassemble: {0}")]
    DisassemblyFailure(String),
    #[error("address overflow: {0}")]
    AddressOverflow(String),
    #[error("unpatchable syscall instruction(s): {0}")]
    UnpatchableSyscalls(String),
}

/// Internal-only error variants used for control flow within the crate.
/// These are never exposed to callers — they are caught and handled (or
/// converted to [`enum@Error`]) before reaching the public API boundary.
#[derive(Debug)]
enum InternalError {
    /// A public error that should be propagated as-is.
    Public(Error),
    /// No executable `.text` section was found.
    NoTextSectionFound,
    /// No `syscall` instructions were found.
    NoSyscallInstructionsFound,
    /// Insufficient space around a syscall instruction to patch it.
    InsufficientBytesBeforeOrAfter,
}

impl From<Error> for InternalError {
    fn from(e: Error) -> Self {
        InternalError::Public(e)
    }
}

type Result<T> = core::result::Result<T, Error>;

const BUN_FOOTER_MARKER: &[u8] = b"\n---- Bun! ----\n";

/// The magic bytes used to identify the trampoline data.
/// This is checked by the loader to verify that the trampoline is valid.
pub const TRAMPOLINE_MAGIC: &[u8; 8] = b"LINEHOOK";

/// Manual cache-invalidation counter for this crate's ELF-rewriting behavior.
///
/// Consumers that cache rewritten ELF/layer output across process runs (e.g.
/// `line_packager::oci`'s on-disk rewritten-OCI-layer cache) MUST fold this value into their
/// cache key alongside the input's own content digest. A cached rewritten artifact is only valid
/// for the exact `(input_digest, REWRITER_CACHE_VERSION)` pair that produced it -- the crate's
/// `Cargo.toml` semver is NOT a reliable substitute (a patch-level bump or a dependency-only
/// change wouldn't normally change this number, and forgetting to bump semver for a real behavior
/// change is exactly the failure mode this exists to avoid).
///
/// Bump this by 1 (never reuse an old value) whenever a change to this crate's rewriting logic
/// (new instruction pattern handled, a bug fix that changes emitted bytes for existing inputs,
/// trampoline layout changes, etc.) could make previously-cached rewritten output stale or wrong.
/// A dependency-only bump, a comment/doc change, or a change that provably cannot alter emitted
/// bytes for any input does NOT require bumping this.
pub const REWRITER_CACHE_VERSION: u32 = 2;

/// Trampoline header for 64-bit: 8 (magic) + 8 (file_offset) + 8 (vaddr) + 8 (size) = 32 bytes
#[repr(C, packed)]
#[derive(FromBytes, IntoBytes, Immutable)]
struct TrampolineHeader64 {
    magic: [u8; 8],
    file_offset: u64,
    vaddr: u64,
    trampoline_size: u64,
}

/// Metadata about an executable section, extracted from the read-only ELF parse.
struct TextSectionInfo {
    /// Virtual address of the section
    vaddr: u64,
    /// File offset where the section data starts
    file_offset: u64,
    /// Size of the section data in bytes
    size: u64,
}

/// Update the `input_binary` with a call to `trampoline` instead of any `syscall` instructions.
///
/// The `trampoline` must be an absolute address if specified; if unspecified, it will be set to
/// zeros, and it is the caller's decision to overwrite it at loading time.
///
/// If rewriting emits trampoline stubs, the returned executable has trampoline code appended at a
/// page-aligned offset after the ELF file. The file layout is:
/// `[original ELF][padding to page boundary][trampoline code][header]`
///
/// The header at the end contains:
/// - [`TRAMPOLINE_MAGIC`] (8 bytes)
/// - trampoline file offset (8 bytes)
/// - trampoline virtual address (8 bytes)
/// - trampoline size (8 bytes)
///
/// This layout allows loaders to read just the last 32 bytes to get the metadata.
///
/// When there is nothing to patch, both architectures append only a 32-byte
/// header carrying a `trampoline_size = 0` *sentinel* (no trampoline body), so a
/// loader can distinguish "processed, nothing to patch" from "never processed";
/// no instructions are rewritten in that case.
///
/// AArch64 differs in one way: it also rewrites guest thread-pointer accesses
/// (`MSR TPIDR_EL0` writes and `MRS TPIDR_EL0` reads), so a binary containing one
/// is patched (and gets a non-empty trampoline) even when it has no syscall
/// (`SVC`) instructions at all. (See the `arm64` module docs.)
///
/// Returns the rewritten binary. Binaries that cannot or do not need to be
/// patched (relocatable objects, non-ELF files, already-hooked binaries,
/// binaries without executable sections) are returned unchanged — these are
/// not errors. See the per-architecture behavior above.
///
/// Returns `Err` for genuinely broken inputs (corrupt ELF, unsupported
/// executables like Bun, arithmetic overflow) and for binaries that contain
/// patch sites that could not be redirected. An unpatchable site is replaced
/// with a trapping instruction so it faults instead of escaping to the host
/// kernel: `icebp; hlt` on x86-64, and `BRK` on AArch64 (where a patch site is
/// an `SVC`, `MSR TPIDR_EL0`, or `MRS TPIDR_EL0` instruction).
pub fn hook_syscalls_in_elf(input_binary: &[u8], trampoline: Option<u64>) -> Result<Vec<u8>> {
    match hook_syscalls_in_elf_impl(input_binary, trampoline, false)? {
        HookResult::Output(out) => Ok(out),
        HookResult::TrappedSites { .. } => {
            unreachable!("tolerate_trapped=false never returns TrappedSites")
        }
    }
}

/// Same contract as [`hook_syscalls_in_elf`], except a binary containing x86-64 syscall sites the
/// patcher could not redirect (`InsufficientBytesBeforeOrAfter` -- too few surrounding bytes
/// before hitting a control-flow boundary to fit the 5-byte jump this technique needs, an
/// occasional, data-dependent codegen constraint rather than a structural limitation) is returned
/// successfully instead of rejected, with each such site's address reported in the second tuple
/// element for the caller to judge reachability. Each site is still replaced with a trapping
/// `icebp; hlt` (see [`hook_syscalls_in_elf`]'s own doc comment) -- calling this function does
/// not weaken that safety property, it only changes whether the caller gets the resulting binary
/// back to inspect/accept or a hard `Err` discarding it. Reserved for callers that can accept a
/// small number of genuinely-dead-in-practice trapped sites (e.g. libcore panic-formatting code a
/// specific binary never actually exercises) -- most callers should keep using
/// [`hook_syscalls_in_elf`], which fails closed as before, unchanged by this addition.
///
/// AArch64 does not support this tolerance yet (its trapped sites are reported the same way
/// [`hook_syscalls_in_elf`] always has) since its `TPIDR_EL0` sites are guest-thread-pointer
/// accesses, not merely dead-code syscalls -- a trapped one is far more likely to be genuinely
/// reachable, so silently tolerating it would be a materially different risk than the x86-64 case
/// this function targets.
pub fn hook_syscalls_in_elf_allow_trapped_sites(
    input_binary: &[u8],
    trampoline: Option<u64>,
) -> Result<(Vec<u8>, Vec<u64>)> {
    match hook_syscalls_in_elf_impl(input_binary, trampoline, true)? {
        HookResult::Output(out) => Ok((out, Vec::new())),
        HookResult::TrappedSites {
            output,
            skipped_addrs,
        } => Ok((output, skipped_addrs)),
    }
}

enum HookResult {
    Output(Vec<u8>),
    TrappedSites {
        output: Vec<u8>,
        skipped_addrs: Vec<u64>,
    },
}

fn hook_syscalls_in_elf_impl(
    input_binary: &[u8],
    trampoline: Option<u64>,
    tolerate_trapped: bool,
) -> Result<HookResult> {
    if input_binary.ends_with(BUN_FOOTER_MARKER) {
        return Err(Error::UnsupportedExecutable(
            "Bun-packaged executable".into(),
        ));
    }

    // Relocatable object files (.o) must not be patched: they are linker
    // input, not executable code. Rewriting instructions or appending
    // trampoline data would corrupt the object file for the linker.
    // Check the ELF e_type field (bytes 16..18) before doing any work. The
    // encoding of multi-byte fields is selected by e_ident[EI_DATA] (byte 5),
    // so decode e_type in that endianness rather than assuming little-endian.
    if input_binary.len() >= 18 {
        let e_type_bytes = [input_binary[16], input_binary[17]];
        let e_type = if input_binary[5] == object::elf::ELFDATA2MSB {
            u16::from_be_bytes(e_type_bytes)
        } else {
            u16::from_le_bytes(e_type_bytes)
        };
        if e_type == object::elf::ET_REL {
            return Ok(HookResult::Output(input_binary.to_vec()));
        }
    }

    // Make a single mutable, 8-byte-aligned copy of the input binary. This serves as both the
    // parse buffer (object::File::parse requires 8-byte alignment) and the output buffer for
    // in-place patching. We use a Vec<u64> to guarantee alignment, then view it as bytes.
    let mut backing = vec![0u64; input_binary.len().div_ceil(8)];
    let buf: &mut [u8] = zerocopy::IntoBytes::as_mut_bytes(backing.as_mut_slice());
    buf[..input_binary.len()].copy_from_slice(input_binary);
    let buf = &mut buf[..input_binary.len()];

    // Some ELF files (e.g. Node.js SEA binaries) have a program header table at an offset that
    // is not 8-byte aligned, which the `object` crate rejects. Fix this by relocating the phdr
    // table within our mutable copy so it sits at an 8-byte aligned offset.
    fixup_phdr_alignment(buf);

    // Parse the ELF and extract all metadata we need, then drop the borrow so we can mutate buf.
    let (arch, text_sections, trampoline_base_addr) = {
        let file = object::File::parse(&*buf).map_err(|e| Error::ParseError(e.to_string()))?;

        let arch = match file {
            object::File::Elf64(_) => match file.architecture() {
                object::Architecture::X86_64 => Arch::X86_64,
                object::Architecture::Aarch64 => Arch::Aarch64,
                _ => return Ok(HookResult::Output(input_binary.to_vec())),
            },
            _ => return Ok(HookResult::Output(input_binary.to_vec())),
        };

        let text_sections = match text_sections(&file) {
            Ok(sections) => sections,
            Err(InternalError::NoTextSectionFound) => {
                return Ok(HookResult::Output(input_binary.to_vec()));
            }
            Err(InternalError::Public(e)) => return Err(e),
            Err(e) => unreachable!("unexpected internal error: {e:?}"),
        };

        if is_already_hooked(&*buf, arch) {
            return Ok(HookResult::Output(input_binary.to_vec()));
        }

        let trampoline_base_addr = find_addr_for_trampoline_code(&file)?;

        (arch, text_sections, trampoline_base_addr)
    };

    // AArch64 uses a fully separate rewriting strategy (single-instruction
    // branch replacement, no instruction borrowing). Dispatch to it before any
    // x86-only work (iced-x86 decoding would misinterpret AArch64 bytes).
    // See the `arm64` module docs.
    if arch == Arch::Aarch64 {
        return hook_aarch64_elf(
            input_binary,
            buf,
            &text_sections,
            trampoline_base_addr,
            trampoline.unwrap_or(0),
            arm64::Host::Linux,
        )
        .map(HookResult::Output);
    }

    // Scan every text section once. The targets must be COMBINED across sections before any
    // section is hooked -- a branch in one section can land on a `syscall` in another, and
    // extending a replacement range over such a target would send that branch into NOPs -- so the
    // two loops cannot be merged into one. They are one decode pass in total all the same, where
    // this path previously decoded each section twice (`get_control_transfer_targets`, then again
    // inside `hook_syscalls_in_section`).
    let mut section_scans = Vec::with_capacity(text_sections.len());
    let mut combined_targets = Vec::new();
    for s in &text_sections {
        // Scanned at each section's real vaddr, so the offsets ARE absolute addresses here and the
        // combined set below needs no rebasing (`base: 0` at the query site says exactly that).
        // The guest-`mmap` path scans at 0 instead, because it reuses one scan across mappings.
        let scan = scan_section(arch, section_slice(&*buf, s)?, s.vaddr)?;
        combined_targets.extend_from_slice(&scan.target_offsets);
        section_scans.push(scan);
    }
    let combined_targets = sorted_deduped(combined_targets);
    let control_transfer_targets = ControlTransferTargets {
        offsets: &combined_targets,
        base: 0,
    };

    // Build the trampoline code (without header - header goes at the end)
    // The code starts with the syscall entry point placeholder (8 bytes for x86-64)
    let mut trampoline_data = vec![];
    let trampoline = trampoline.unwrap_or(0);
    trampoline_data.extend_from_slice(&trampoline.to_le_bytes());
    // Patch syscalls in-place in buf
    let mut skipped_addrs = Vec::new();
    let mut syscall_insns_found = false;
    for (s, scan) in text_sections.iter().zip(&section_scans) {
        let section_data = section_slice_mut(buf, s)?;
        match hook_syscalls_in_section(
            &control_transfer_targets,
            s.vaddr,
            section_data,
            trampoline_base_addr,
            trampoline_base_addr, // entry point is at offset 0 of trampoline
            &mut trampoline_data,
            &scan.sites,
        ) {
            Ok(addrs) => {
                skipped_addrs.extend(addrs);
                syscall_insns_found = true;
            }
            Err(InternalError::NoSyscallInstructionsFound) => {}
            Err(InternalError::Public(e)) => return Err(e),
            Err(e) => unreachable!("unexpected internal error: {e:?}"),
        }
    }

    if !syscall_insns_found {
        // No syscall instructions found. Append a header-only marker so the
        // loader can distinguish "checked by rewriter, nothing to patch" from
        // "never processed." The trampoline_size=0 sentinel tells the loader
        // to skip trampoline mapping entirely.
        // Use the original input (not `buf`) to avoid emitting the phdr
        // alignment fixup that is only needed for the `object` crate parser.
        let mut out = input_binary.to_vec();
        let header = TrampolineHeader64 {
            magic: *TRAMPOLINE_MAGIC,
            file_offset: 0,
            vaddr: 0,
            trampoline_size: 0,
        };
        out.extend_from_slice(header.as_bytes());
        return Ok(HookResult::Output(out));
    }

    // Build output: [patched ELF][padding to page boundary][trampoline code][header]
    let mut out = buf.to_vec();
    append_trampoline_footer(&mut out, &mut trampoline_data, trampoline_base_addr);

    if !skipped_addrs.is_empty() {
        if tolerate_trapped {
            return Ok(HookResult::TrappedSites {
                output: out,
                skipped_addrs,
            });
        }
        return Err(Error::UnpatchableSyscalls(format!(
            "{} unpatchable syscall instruction(s) at {skipped_addrs:?}",
            skipped_addrs.len(),
        )));
    }
    Ok(HookResult::Output(out))
}

fn append_trampoline_footer(out: &mut Vec<u8>, trampoline_data: &mut [u8], header_vaddr: u64) {
    let remain = out.len() % 0x1000;
    out.extend_from_slice(&vec![0; if remain == 0 { 0 } else { 0x1000 - remain }]);

    let trampoline_file_offset = out.len() as u64;
    let trampoline_size = trampoline_data.len();
    out.extend_from_slice(trampoline_data);

    let header = TrampolineHeader64 {
        magic: *TRAMPOLINE_MAGIC,
        file_offset: trampoline_file_offset,
        vaddr: header_vaddr,
        trampoline_size: trampoline_size as u64,
    };
    out.extend_from_slice(header.as_bytes());
}

/// Rewrite an AArch64 ELF, appending the trampoline and trailing header.
///
/// `input_binary` is the original, unmodified ELF; `buf` is the mutable copy
/// (patched in place by the arm64 module). `callback` is the absolute address
/// stored in the trampoline's callback slot (0 when the loader fills it in
/// later).
///
/// Like the x86-64 path, a binary with no patch sites is emitted as the
/// original bytes followed by a size-0 trampoline sentinel header (the arm64
/// module signals this by returning `None`). Otherwise the output layout is
/// `[patched ELF][padding to page boundary][trampoline code][header]`.
fn hook_aarch64_elf(
    input_binary: &[u8],
    buf: &mut [u8],
    text_sections: &[TextSectionInfo],
    trampoline_base_addr: u64,
    callback: u64,
    host: arm64::Host,
) -> Result<Vec<u8>> {
    let Some(outcome) =
        arm64::hook_syscalls_aarch64(buf, text_sections, trampoline_base_addr, callback, host)?
    else {
        // No patch sites: emit the original binary with a size-0 sentinel
        // header so the loader knows there is no trampoline to map.
        let mut out = input_binary.to_vec();
        let header = TrampolineHeader64 {
            magic: *TRAMPOLINE_MAGIC,
            file_offset: 0,
            vaddr: 0,
            trampoline_size: 0,
        };
        out.extend_from_slice(header.as_bytes());
        return Ok(out);
    };

    // Build output: [patched ELF][padding to page boundary][trampoline][header].
    let mut trampoline_data = outcome.trampoline;
    let mut out = buf.to_vec();
    append_trampoline_footer(&mut out, &mut trampoline_data, trampoline_base_addr);

    if !outcome.trapped_sites.is_empty() {
        return Err(Error::UnpatchableSyscalls(format!(
            "{} unpatchable instruction(s) (SVC / MSR / MRS TPIDR_EL0) at {trapped:?}",
            outcome.trapped_sites.len(),
            trapped = outcome.trapped_sites,
        )));
    }
    Ok(out)
}

/// File-offset ranges of the sections that hold executable CODE, from an ELF64 section header
/// table.
///
/// # Why a mapping is not a safe unit to patch
///
/// The guest `mmap` path sees only `(fd, offset, len, prot)`, and used to disassemble and patch
/// the WHOLE mapping whenever `PROT_EXEC` was set. That is wrong, because a `PF_X` `PT_LOAD`
/// segment is not all code. `libLLVM.so.19.1`'s first `PT_LOAD` is `RX` and 118 MB long, and holds
/// `.dynsym`, `.dynstr`, `.gnu.hash`, `.gnu.version`, `.gnu.version_d`, `.gnu.version_r` and 42 MB
/// of `.rodata` alongside `.text`. Linear disassembly does not know where code stops: it decodes
/// the symbol table as instructions, finds byte pairs that happen to read as `syscall`, and writes
/// a 5-byte jump over them.
///
/// Measured: mapping that library in a guest left **1984 bytes differing from the file**, the
/// sampled ones all outside `.text` and inside `.dynsym` (e.g. file offsets `0x5dc4`, `0xa0c1c`).
/// `ld.so` then could not resolve `_ZTSN4llvm11logicalview22LVScopeFunctionInlinedE, version
/// LLVM_19.1` -- a symbol the file plainly defines -- so `libgallium`, `libGLX_mesa` and every
/// mesa consumer failed to load. `xfwm4` retried that load about three times a second forever,
/// never created a single X window, and the XFCE desktop stayed black.
///
/// The ahead-of-time `patch_binary` path never had this bug: it patches `text_sections` only.
/// This function gives the runtime path the same notion of "code", from the same source of truth.
///
/// A section qualifies exactly when it is `SHF_ALLOC | SHF_EXECINSTR` and actually occupies file
/// bytes (`SHT_NOBITS` has none to patch), matching `text_sections`'s filter above.
///
/// Returns an empty vector when the table is absent or unparseable; the caller must then decide
/// what to do, and must NOT read that as "there is no code here".
pub fn executable_section_file_ranges(
    section_headers: &[u8],
    shentsize: usize,
    shnum: usize,
) -> Vec<core::ops::Range<u64>> {
    let mut ranges = Vec::new();
    // A section header table whose entries are not the size this ELF class defines is not one this
    // can walk; refusing beats guessing a stride.
    if shentsize != core::mem::size_of::<object::elf::SectionHeader64<Endianness>>() {
        return ranges;
    }
    let Ok((headers, _)) = object::pod::slice_from_bytes::<object::elf::SectionHeader64<Endianness>>(
        section_headers,
        shnum,
    ) else {
        return ranges;
    };

    let endian = Endianness::Little;
    for header in headers {
        if header.sh_type.get(endian) == object::elf::SHT_NOBITS {
            // Occupies no file bytes, so there is nothing here to patch.
            continue;
        }
        let flags = header.sh_flags.get(endian);
        if flags & u64::from(object::elf::SHF_ALLOC) == 0
            || flags & u64::from(object::elf::SHF_EXECINSTR) == 0
        {
            continue;
        }
        let offset = header.sh_offset.get(endian);
        let size = header.sh_size.get(endian);
        if size == 0 {
            continue;
        }
        let Some(end) = offset.checked_add(size) else {
            continue;
        };
        ranges.push(offset..end);
    }
    ranges.sort_by_key(|r| r.start);
    ranges
}

/// Where an ELF64 little-endian image keeps its section header table: `(offset, entry size, count)`.
///
/// `None` when `header` is not an ELF64 little-endian header, or names no section header table.
/// Callers hand in just the first [`ELF_HEADER_LEN`] bytes -- the table itself lives at the end of
/// the file, so nothing here requires having read the whole image.
///
/// This exists so that a caller reading an ELF a few bytes at a time (the guest `mmap` path reads
/// the header and the table, never the 130 MB in between) still uses `object`'s own struct
/// definitions and accessors rather than re-deriving field offsets by hand.
pub fn section_header_table_location(header: &[u8]) -> Option<(u64, usize, usize)> {
    let (file_header, _) =
        object::pod::from_bytes::<object::elf::FileHeader64<Endianness>>(header).ok()?;
    let ident = &file_header.e_ident;
    if ident.magic != object::elf::ELFMAG
        || ident.class != object::elf::ELFCLASS64
        || ident.data != object::elf::ELFDATA2LSB
    {
        return None;
    }
    let endian = Endianness::Little;
    let offset = file_header.e_shoff.get(endian);
    let entsize = usize::from(file_header.e_shentsize.get(endian));
    let count = usize::from(file_header.e_shnum.get(endian));
    // `e_shnum == 0` with a non-zero `e_shoff` means the real count lives in section 0's `sh_size`
    // (the >65280-section escape hatch). Rare enough to decline rather than half-support.
    if offset == 0 || count == 0 {
        return None;
    }
    Some((offset, entsize, count))
}

/// How many bytes of an ELF64 file [`section_header_table_location`] needs.
pub const ELF_HEADER_LEN: usize = core::mem::size_of::<object::elf::FileHeader64<Endianness>>();

/// (private) Get metadata for executable sections
fn text_sections(
    file: &object::File<'_>,
) -> core::result::Result<Vec<TextSectionInfo>, InternalError> {
    let text_sections: Vec<_> = file
        .sections()
        .filter_map(|s| {
            let object::SectionFlags::Elf { sh_flags } = s.flags() else {
                return None;
            };
            if s.kind() != object::SectionKind::Text {
                return None;
            }
            if sh_flags & u64::from(object::elf::SHF_ALLOC) == 0 {
                return None;
            }
            if sh_flags & u64::from(object::elf::SHF_EXECINSTR) == 0 {
                return None;
            }
            let (file_offset, size) = s.file_range()?;
            Some(TextSectionInfo {
                vaddr: s.address(),
                file_offset,
                size,
            })
        })
        .collect();
    if text_sections.is_empty() {
        return Err(InternalError::NoTextSectionFound);
    }
    Ok(text_sections)
}

/// Check if the binary is already hooked by looking for TRAMPOLINE_MAGIC at the end of the file.
fn is_already_hooked(input_binary: &[u8], arch: Arch) -> bool {
    let header_size = match arch {
        Arch::X86_64 | Arch::Aarch64 => size_of::<TrampolineHeader64>(),
    };

    if input_binary.len() < header_size {
        return false;
    }

    let header_start = input_binary.len() - header_size;
    let header = &input_binary[header_start..];

    if &header[..TRAMPOLINE_MAGIC.len()] != TRAMPOLINE_MAGIC {
        return false;
    }

    let header = TrampolineHeader64::read_from_bytes(header).unwrap();
    let (file_offset, vaddr, trampoline_size) =
        (header.file_offset, header.vaddr, header.trampoline_size);

    if trampoline_size == 0 {
        // Size=0 sentinel: the rewriter processed this binary but found nothing
        // to patch — no syscall instructions, and on AArch64 no `MSR`/`MRS
        // TPIDR_EL0` accesses either. It is already hooked (nothing to do).
        return true;
    }
    if file_offset % 0x1000 != 0 {
        return false;
    }
    if vaddr % 0x1000 != 0 {
        return false;
    }
    if file_offset.checked_add(trampoline_size) != Some(header_start as u64) {
        return false;
    }

    true
}

#[derive(PartialEq, Eq, Clone, Copy, Debug, Hash)]
enum Arch {
    X86_64,
    Aarch64,
}

/// (private) Hook all syscalls in `section`, possibly extending `trampoline_data` to do so.
///
/// `trampoline_base_addr` is the virtual address corresponding to `trampoline_data[0]`.
/// `syscall_entry_addr` is the address of the 8-byte entry-point value that each trampoline
/// stub jumps to (via `JMP [RIP+disp32]` on x86-64).
///
/// `sites` are the `syscall` instructions [`scan_section`] found in `section_data`, each carrying
/// the small window of decoded context the scans below can reach.
///
/// This function used to decode `section_data` itself, which meant every caller decoded the same
/// bytes TWICE -- once to collect `control_transfer_targets`, then again in here -- and, because the
/// caller's `Vec` stayed in scope across this call, held both results at once. At 40 bytes per
/// `iced_x86::Instruction` against roughly 4 bytes of x86 per instruction, those two copies came to
/// about 20x the segment's own size: ~2.6 GB of transient allocation for mesa's 130 MB `libLLVM`,
/// and 11 s where one streaming pass does it in a fraction. See [`scan_section`].
fn hook_syscalls_in_section(
    control_transfer_targets: &ControlTransferTargets<'_>,
    section_base_addr: u64,
    section_data: &mut [u8],
    trampoline_base_addr: u64,
    syscall_entry_addr: u64,
    trampoline_data: &mut Vec<u8>,
    sites: &[SyscallSite],
) -> core::result::Result<Vec<u64>, InternalError> {
    let found_any = !sites.is_empty();
    let mut skipped_addrs = Vec::new();
    for site in sites {
        // `scan_section` already established that this is a `syscall`, and captured the run of
        // instructions around it that the backward and forward scans can reach before their own
        // termination tests stop them -- see `SYSCALL_CONTEXT_INSTRUCTIONS`. Indexing into the
        // window is therefore the same as indexing into a whole-segment decode would have been.
        let instructions = &site.window[..];
        let i = site.idx;
        let inst = &instructions[i];

        let replace_end = inst.next_ip();

        let mut replace_start = None;
        let mut replace_start_idx = 0;
        // If the syscall itself is a control transfer target, we cannot extend
        // the replaced range backward (a jump landing on the syscall would hit
        // NOPs instead). Skip the backward scan and fall through to the
        // forward-only path (hook_syscall_and_after).
        if !control_transfer_targets.contains(&inst.ip()) {
            for inst_id in (0..i).rev() {
                let prev_inst = &instructions[inst_id];
                if prev_inst.flow_control() != iced_x86::FlowControl::Next {
                    break;
                }
                if replace_end - prev_inst.ip() >= 5 {
                    replace_start = Some(prev_inst.ip());
                    replace_start_idx = inst_id;
                    break;
                } else if control_transfer_targets.contains(&prev_inst.ip()) {
                    // If the previous instruction is a control transfer target, we don't want to cross it
                    break;
                }
            }
        }

        if replace_start.is_none() {
            match hook_syscall_and_after(
                control_transfer_targets,
                section_base_addr,
                section_data,
                trampoline_base_addr,
                syscall_entry_addr,
                trampoline_data,
                instructions,
                i,
            ) {
                Ok(()) => {}
                Err(InternalError::InsufficientBytesBeforeOrAfter) => {
                    // Replace the unpatchable syscall with ICEBP;HLT so it
                    // traps instead of escaping to the host kernel.
                    replace_with_trap(section_data, section_base_addr, inst);
                    skipped_addrs.push(inst.ip());
                }
                Err(e) => return Err(e),
            }
            continue;
        }

        let replace_start = replace_start.unwrap();
        let replace_len = usize::try_from(replace_end - replace_start).unwrap();

        let target_addr = checked_add_u64(
            trampoline_base_addr,
            trampoline_data.len() as u64,
            "syscall trampoline target",
        )?;

        // Encode the pre-syscall instructions for the trampoline, re-encoding
        // any RIP-relative memory operands for the new location.
        let presyscall_bytes = if replace_start < inst.ip() {
            if let Some(bytes) =
                reencode_instructions(&instructions[replace_start_idx..i], target_addr)
            {
                bytes
            } else {
                match hook_syscall_and_after(
                    control_transfer_targets,
                    section_base_addr,
                    section_data,
                    trampoline_base_addr,
                    syscall_entry_addr,
                    trampoline_data,
                    instructions,
                    i,
                ) {
                    Ok(()) => {}
                    Err(InternalError::InsufficientBytesBeforeOrAfter) => {
                        replace_with_trap(section_data, section_base_addr, inst);
                        skipped_addrs.push(inst.ip());
                    }
                    Err(e) => return Err(e),
                }
                continue;
            }
        } else {
            Vec::new()
        };
        trampoline_data.extend_from_slice(&presyscall_bytes);

        let return_addr = inst.next_ip();

        // LEA RCX, [RIP + 6] — load RCX with the address of the in-trampoline
        // `post_jmp` (the instruction immediately after the indirect JMP into
        // the callback). The SA_RESTART handler relies on the invariant that
        // pt_regs.rcx - 6 points at the indirect JMP itself, so it can rewind
        // ctx.rip and re-enter the callback.
        trampoline_data.extend_from_slice(&[0x48, 0x8D, 0x0D, 0x06, 0x00, 0x00, 0x00]);

        // Add jmp [rip + offset_to_entry_point]
        trampoline_data.extend_from_slice(&[0xFF, 0x25]);
        // RIP after this instruction = trampoline_base_addr + trampoline_data.len() + 4
        // We want: RIP + disp32 = syscall_entry_addr
        let entry_base = checked_add_u64(
            trampoline_base_addr,
            trampoline_data.len() as u64 + 4,
            "x86_64 trampoline entry base",
        )?;
        trampoline_data.extend_from_slice(&rel32_bytes(
            syscall_entry_addr,
            entry_base,
            "x86_64 trampoline entry",
        )?);

        // post_jmp: JMP rel32 back to the guest instruction following the
        // original syscall. The callback returns via `jmp rcx` and lands here.
        let jmp_back_base = checked_add_u64(
            trampoline_base_addr,
            trampoline_data.len() as u64 + 5,
            "x86_64 trampoline jump-back base",
        )?;
        trampoline_data.push(0xE9);
        trampoline_data.extend_from_slice(&rel32_bytes(
            return_addr,
            jmp_back_base,
            "x86_64 trampoline jump-back",
        )?);

        // Replace original instructions with jump to trampoline
        let replace_offset = usize::try_from(replace_start - section_base_addr).unwrap();
        section_data[replace_offset] = 0xE9; // JMP rel32
        let patch_base = checked_add_u64(replace_start, 5, "syscall patch jump base")?;
        section_data[replace_offset + 1..replace_offset + 5].copy_from_slice(&rel32_bytes(
            target_addr,
            patch_base,
            "syscall patch jump",
        )?);

        // Fill remaining bytes with NOP
        for idx in 5..replace_len {
            section_data[replace_offset + idx] = 0x90;
        }
    }

    if found_any {
        Ok(skipped_addrs)
    } else {
        Err(InternalError::NoSyscallInstructionsFound)
    }
}

/// If the ELF64 program header table offset (`e_phoff`) is not 8-byte aligned, shift the table
/// forward by the necessary padding so the `object` crate can parse it. This is needed for
/// binaries like Node.js SEA executables where post-link tools append data and relocate the
/// program headers to a non-aligned offset.
///
/// The function modifies the buffer in-place: it moves the phdr table contents and updates
/// `e_phoff` in the ELF header. Only ELF64 files are handled (ELF32 requires 4-byte alignment
/// which is always satisfied when `e_phoff` is within a valid file).
fn fixup_phdr_alignment(buf: &mut [u8]) {
    use core::mem::offset_of;
    use object::elf::FileHeader64;
    use object::endian::LittleEndian;

    // Field offsets come from `object`'s own `FileHeader64`, not from literals. The second half of
    // this function already did exactly this for `ProgramHeader64` -- the first half used hand-
    // counted offsets (`32..40`, `54..56`, `56..58`) for the same file's header, so one function
    // held two different encodings of the same knowledge and only one of them was checkable.
    const E_PHOFF: usize = offset_of!(FileHeader64<LittleEndian>, e_phoff);
    const E_PHENTSIZE: usize = offset_of!(FileHeader64<LittleEndian>, e_phentsize);
    const E_PHNUM: usize = offset_of!(FileHeader64<LittleEndian>, e_phnum);

    if buf.len() < ELF_HEADER_LEN {
        return;
    }

    // Check ELF magic, class (must be ELF64), and byte order (must be little-endian).
    if &buf[0..4] != b"\x7fELF"
        || buf[4] != object::elf::ELFCLASS64
        || buf[5] != object::elf::ELFDATA2LSB
    {
        return;
    }

    let e_phoff = u64::from_le_bytes(buf[E_PHOFF..E_PHOFF + 8].try_into().unwrap());
    let e_phentsize = u64::from(u16::from_le_bytes(
        buf[E_PHENTSIZE..E_PHENTSIZE + 2].try_into().unwrap(),
    ));
    let e_phnum = u64::from(u16::from_le_bytes(
        buf[E_PHNUM..E_PHNUM + 2].try_into().unwrap(),
    ));

    if e_phoff == 0 || e_phnum == 0 || e_phentsize == 0 {
        return;
    }

    let misalignment = e_phoff % 8;
    if misalignment == 0 {
        return; // already aligned
    }

    let Some(phdr_size) = e_phentsize.checked_mul(e_phnum) else {
        return;
    };
    let Ok(old_start) = usize::try_from(e_phoff) else {
        return;
    };
    let Ok(phdr_size) = usize::try_from(phdr_size) else {
        return;
    };
    let Some(old_end) = old_start.checked_add(phdr_size) else {
        return;
    };

    // Shift forward to align: new offset is the next 8-byte boundary.
    let Ok(padding) = usize::try_from(8 - misalignment) else {
        return;
    };
    let Some(new_start) = old_start.checked_add(padding) else {
        return;
    };
    let Some(new_end) = new_start.checked_add(phdr_size) else {
        return;
    };

    if new_end > buf.len() {
        return; // not enough room
    }

    // Only relocate when the overwritten bytes are padding. Otherwise this would corrupt the file
    // by destroying whatever payload follows the existing program header table.
    if !buf[old_end..new_end].iter().all(|&byte| byte == 0) {
        return;
    }

    // Move the phdr table forward (use copy_within since src and dst overlap).
    buf.copy_within(old_start..old_end, new_start);

    // Zero the gap left behind so stale phdr bytes don't linger.
    for b in &mut buf[old_start..old_start + padding] {
        *b = 0;
    }

    // Update e_phoff in the ELF header.
    let new_phoff = (e_phoff + padding as u64).to_le_bytes();
    buf[E_PHOFF..E_PHOFF + 8].copy_from_slice(&new_phoff);

    // Also update the PHDR segment's p_offset, p_vaddr, and p_paddr if present.
    // Shifting the phdr table forward in the file shifts it within the PT_LOAD
    // mapping by the same amount, so all three fields need the same adjustment.
    let Ok(e_phentsize_usize) = usize::try_from(e_phentsize) else {
        return;
    };
    let Ok(e_phnum_usize) = usize::try_from(e_phnum) else {
        return;
    };
    for i in 0..e_phnum_usize {
        let Some(i_times_size) = i.checked_mul(e_phentsize_usize) else {
            break;
        };
        let Some(entry_off) = new_start.checked_add(i_times_size) else {
            break;
        };
        if entry_off + 32 > buf.len() {
            break;
        }
        let p_type_off = entry_off + offset_of!(object::elf::ProgramHeader64<LittleEndian>, p_type);
        if p_type_off + 4 > buf.len() {
            break;
        }
        let p_type = u32::from_le_bytes(buf[p_type_off..p_type_off + 4].try_into().unwrap());
        if p_type == object::elf::PT_PHDR {
            use object::elf::ProgramHeader64;
            // PT_PHDR -- shift p_offset, p_vaddr, and p_paddr by `padding`.
            for field_off in [
                offset_of!(ProgramHeader64<LittleEndian>, p_offset),
                offset_of!(ProgramHeader64<LittleEndian>, p_vaddr),
                offset_of!(ProgramHeader64<LittleEndian>, p_paddr),
            ] {
                let off = entry_off + field_off;
                let old_val = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
                let new_val = (old_val + padding as u64).to_le_bytes();
                buf[off..off + 8].copy_from_slice(&new_val);
            }
            // The PHDR segment size should match the phdr table; no change needed.
        }
    }
}

/// Replace an unpatchable syscall instruction with `ICEBP; HLT` (`F1 F4`) so
/// that reaching it traps instead of silently escaping to the host kernel.
///
/// `ICEBP` alone does not trap on Linux in userspace, but `HLT` does
/// (SIGSEGV in ring 3), and the `F1` prefix makes it easy for a signal
/// handler to identify an intentionally poisoned syscall.
///
/// `syscall` (0F 05) is 2 bytes — same size as
/// `ICEBP; HLT`.
fn replace_with_trap(
    section_data: &mut [u8],
    section_base_addr: u64,
    inst: &iced_x86::Instruction,
) {
    let offset = usize::try_from(inst.ip() - section_base_addr).unwrap();
    let len = inst.len();
    // ICEBP (F1) + HLT (F4): traps in userspace, easy to identify in a handler.
    section_data[offset] = 0xF1;
    section_data[offset + 1] = 0xF4;
    // Fill any remaining bytes (e.g. 7-byte `call gs:0x10`) with NOPs.
    for b in &mut section_data[offset + 2..offset + len] {
        *b = 0x90;
    }
}

fn checked_add_u64(base: u64, addend: u64, context: &'static str) -> Result<u64> {
    base.checked_add(addend)
        .ok_or_else(|| Error::AddressOverflow(format!("{context} address overflow")))
}

fn rel32_bytes(target: u64, base: u64, context: &'static str) -> Result<[u8; 4]> {
    let disp = i128::from(target) - i128::from(base);
    let disp = i32::try_from(disp).map_err(|_| {
        Error::AddressOverflow(format!(
            "{context} displacement out of range: target {target:#x}, base {base:#x}"
        ))
    })?;
    Ok(disp.to_le_bytes())
}

/// This is the runtime counterpart to [`hook_syscalls_in_elf`]. Instead of
/// processing a whole ELF file, it operates on a single already-mapped code
/// region — the caller is responsible for making the region writable before
/// calling and restoring permissions afterwards.
///
/// # Returns
///
/// `(trampoline_stubs, skipped_addrs)`. The caller must copy the stubs to
/// `trampoline_write_vaddr`. Returns empty vecs if no syscall instructions
/// are found in `code`.
pub fn patch_code_segment(
    code: &mut [u8],
    code_vaddr: u64,
    trampoline_write_vaddr: u64,
    syscall_entry_addr: u64,
) -> Result<(Vec<u8>, Vec<u64>)> {
    // Fast reject before disassembling anything.
    //
    // `scan_section` disassembles the WHOLE segment, and that cost is proportional
    // to segment size, not to how much there is to patch. Measured on the webtop: 11.21 s for
    // mesa's 130 MB `libLLVM` mapping (~11.6 MB/s), paid AGAIN by every process that loads it --
    // the cache key is per (pid, fd) -- so six XFCE components plus selkies spent over a minute
    // between them disassembling one library. That is why the desktop never finished assembling.
    //
    // The only instruction this function hooks is `Code::Syscall` (see `hook_syscalls_in_section`,
    // which skips everything else), and on x86-64 `syscall` is encoded as exactly the two bytes
    // `0F 05` -- no prefix can change those. A segment that does not contain that byte pair
    // therefore cannot contain a single instruction this function would patch, so scanning for it
    // is a sound decision procedure rather than a heuristic: the answer is exact, not approximate.
    //
    // Returning `(Vec::new(), Vec::new())` is precisely what this function already returns for
    // `NoSyscallInstructionsFound` below, so the fast path produces an identical result to the
    // slow one. A false POSITIVE (the pair appearing as data or as part of another instruction's
    // encoding) simply falls through to the full decode and behaves exactly as before -- the scan
    // can only skip work that provably does not exist.
    if !code.windows(2).any(|w| w[0] == 0x0F && w[1] == 0x05) {
        return Ok((Vec::new(), Vec::new()));
    }

    // One streaming decode yields both the control-transfer targets and the `syscall` sites with
    // their local context; see `scan_section` for why this is not a whole-segment `Vec`.
    let template = scan_code_segment(code)?;
    patch_code_segment_scanned(
        &template,
        code,
        code_vaddr,
        trampoline_write_vaddr,
        syscall_entry_addr,
    )
}

/// Patch `code` using a [`SegmentScanTemplate`] already produced for these exact bytes.
///
/// Identical in effect to [`patch_code_segment`], minus the decode -- which is the whole point: a
/// caller that maps the same file repeatedly scans it once and pays only the hooking pass (work
/// proportional to the number of `syscall` sites) on every mapping after the first. See
/// [`SegmentScanTemplate`] for the measurements that motivated this.
///
/// `template` MUST have come from [`scan_code_segment`] over the same bytes now in `code`; passing
/// a template for different bytes is a caller bug, and the cache key must therefore identify the
/// file contents (device, inode, offset and length), never merely the path.
pub fn patch_code_segment_scanned(
    template: &SegmentScanTemplate,
    code: &mut [u8],
    code_vaddr: u64,
    trampoline_write_vaddr: u64,
    syscall_entry_addr: u64,
) -> Result<(Vec<u8>, Vec<u64>)> {
    let targets = ControlTransferTargets {
        offsets: &template.target_offsets,
        base: code_vaddr,
    };
    let sites = rebased_sites(&template.sites, code_vaddr);

    let mut trampoline_data = Vec::new();
    match hook_syscalls_in_section(
        &targets,
        code_vaddr,
        code,
        trampoline_write_vaddr,
        syscall_entry_addr,
        &mut trampoline_data,
        &sites,
    ) {
        Ok(skipped_addrs) => Ok((trampoline_data, skipped_addrs)),
        Err(InternalError::NoSyscallInstructionsFound) => Ok((Vec::new(), Vec::new())),
        Err(InternalError::Public(e)) => Err(e),
        Err(e) => unreachable!("unexpected internal error: {e:?}"),
    }
}

/// Replace all `syscall` instructions in `code` with trap sequences (`ICEBP; HLT`).
///
/// This is the fallback when trampoline-based patching cannot be performed
/// (e.g. trampoline allocation failed or is too far away).
///
/// Returns the number of syscall instructions that were patched.
pub fn trap_all_syscalls_in_code(code: &mut [u8], code_vaddr: u64) -> Result<usize> {
    // Collect only the `syscall` instructions, not the whole decode. This runs on the same guest
    // `mmap` path as `patch_code_segment` and over the same segments, so it had the same ~10x
    // blow-up `scan_section` documents -- ~1.3 GB of `Vec<iced_x86::Instruction>` for mesa's 130 MB
    // `libLLVM`, on the fallback path taken precisely when things have already gone wrong.
    //
    // The two-phase shape is not stylistic: the mutation below needs `&mut code`, which cannot
    // coexist with the `&code` the decoder borrows. Buffering just the matches keeps that separation
    // while staying proportional to the number of syscalls rather than to the size of the segment.
    let mut syscalls = Vec::new();
    for_each_decoded_instruction(Arch::X86_64, code, code_vaddr, &mut |inst| {
        if inst.code() == iced_x86::Code::Syscall {
            syscalls.push(inst);
        }
    })?;

    for inst in &syscalls {
        replace_with_trap(code, code_vaddr, inst);
    }
    Ok(syscalls.len())
}

fn find_addr_for_trampoline_code(file: &object::File<'_>) -> Result<u64> {
    // Find the highest virtual address among all PT_LOAD segments
    let max_virtual_addr = match file {
        object::File::Elf64(elf) => max_load_segment_end(elf),
        _ => unreachable!(),
    }
    .ok_or_else(|| Error::ParseError("no PT_LOAD segments found".into()))?;

    // Round up to the nearest page (assume 0x1000 page size)
    checked_add_u64(max_virtual_addr, 0xFFF, "trampoline base").map(|addr| addr & !0xFFF)
}

/// Returns the highest `p_vaddr + p_memsz` among all `PT_LOAD` segments.
fn max_load_segment_end<Elf: object::read::elf::FileHeader>(elf: &ElfFile<'_, Elf>) -> Option<u64>
where
    Elf::Word: Into<u64>,
{
    let endian = elf.endian();
    elf.elf_program_headers()
        .iter()
        .filter(|ph| ph.p_type(endian) == object::elf::PT_LOAD)
        .filter_map(|ph| {
            ph.p_vaddr(endian)
                .into()
                .checked_add(ph.p_memsz(endian).into())
        })
        .max()
}

/// The control-transfer targets of some code, as a sorted, deduplicated list.
///
/// This replaced a `BTreeSet<u64>`, which is asked exactly one question -- `contains` -- and paid
/// for a balanced tree's pointers to answer it. The set is built once and then never mutated, so a
/// sorted `Vec` plus `binary_search` answers the same question in the same asymptotic time with 8
/// bytes per target instead of a node's worth. mesa's `libLLVM` has millions of them, and this runs
/// inside a guest `mmap` where every transient byte competes with the guest's own memory.
struct ControlTransferTargets<'a> {
    /// Sorted, deduplicated, and relative to the start of the scanned segment.
    offsets: &'a [u64],
    /// The address the segment is mapped at, added to `offsets` to get real addresses.
    base: u64,
}

impl ControlTransferTargets<'_> {
    /// Whether any control transfer in the scanned code targets `addr`.
    ///
    /// Takes `&u64` so call sites read identically to the `BTreeSet::contains` this replaced.
    /// `addr` is absolute; the stored offsets are not, which is what lets one scan of a file serve
    /// every address that file is ever mapped at (see [`SegmentScanTemplate`]).
    #[allow(clippy::trivially_copy_pass_by_ref)] // Mirrors `BTreeSet::contains`, which takes `&u64`.
    fn contains(&self, addr: &u64) -> bool {
        match addr.checked_sub(self.base) {
            Some(offset) => self.offsets.binary_search(&offset).is_ok(),
            None => false,
        }
    }
}

/// Sort and deduplicate offsets collected during a scan.
fn sorted_deduped(mut offsets: Vec<u64>) -> Vec<u64> {
    offsets.sort_unstable();
    offsets.dedup();
    offsets
}

/// How many instructions of context on either side of a `syscall` the hooking code can need.
///
/// Both scans -- backward in [`hook_syscalls_in_section`], forward in [`hook_syscall_and_after`] --
/// stop as soon as the range they are growing reaches 5 bytes (the length of the `JMP rel32` that
/// replaces it), and otherwise at the first instruction that is a control-transfer target or does
/// not fall through. `syscall` is 2 bytes, so either scan is satisfied by 3 further bytes, which in
/// the worst case of single-byte instructions is 3 instructions. 8 is that bound with room to spare.
///
/// Note what this constant is NOT: it is not a correctness condition. Both scans' termination tests
/// are unchanged and still decide where each replacement range ends. This only bounds how much of
/// the decode is kept for them to look at.
const SYSCALL_CONTEXT_INSTRUCTIONS: usize = 8;

/// One `syscall` instruction found in a code segment, with just enough decoded context around it
/// for the hooking code to work.
#[derive(Clone)]
struct SyscallSite {
    /// Index of the `syscall` instruction itself within [`Self::window`].
    idx: usize,
    /// A contiguous run of decoded instructions centred on the `syscall`: up to
    /// [`SYSCALL_CONTEXT_INSTRUCTIONS`] before it, the `syscall`, and up to that many after.
    window: Vec<iced_x86::Instruction>,
}

/// Everything one streaming decode of a code segment yields, in a form that does not depend on
/// where the segment happens to be mapped.
///
/// # Why this is address-independent, and why that matters
///
/// Scanning is by far the expensive half of patching (see `scan_section`), and it is a pure
/// function of the segment's BYTES. Keeping the result addressed relative to the segment start
/// means one scan of a file can be reused every time that file is mapped, at whatever address.
///
/// That is not a micro-optimization. Repeatedly `dlopen`-ing the same library is ordinary,
/// nearly-free behaviour on Linux -- the page cache already holds it -- and mesa does exactly that
/// while probing DRI drivers. Measured on the webtop: **`xfwm4` mapped `libLLVM` (130 MB) 74
/// times**, and with the patch state keyed per `(pid, fd)` it re-decoded all 130 MB every time:
/// 368 large mappings, 233.7 s inside `mmap`, 225.9 s of it patching, against `Xvfb`'s single map
/// of the same files. The window manager never finished starting, so the desktop stayed black.
///
/// Rebasing is sound because an `iced_x86::Instruction` derives every address it reports --
/// `next_ip`, `near_branch_target`, RIP-relative memory operands -- from its own `ip` plus the
/// displacement bytes it decoded. Those bytes are identical wherever the segment is loaded, so
/// decoding at 0 and adding `base` to each `ip` yields exactly what decoding at `base` would have.
pub struct SegmentScanTemplate {
    /// Offsets, from the segment start, of every near control-transfer target.
    target_offsets: Vec<u64>,
    /// Every `syscall` instruction in the segment, in address order, with IPs relative to the
    /// segment start.
    sites: Vec<SyscallSite>,
}

/// Decode `section_data` at `section_base_addr` and collect only what the hooking code needs.
///
/// # Why this exists instead of a `Vec<iced_x86::Instruction>`
///
/// The previous shape was `decode_section_instructions`: decode the whole segment into a `Vec` and
/// hand that around. An `iced_x86::Instruction` is 40 bytes, against roughly 4 bytes of x86 per
/// instruction, so that `Vec` runs about 10x the size of the code it describes -- **~1.3 GB for
/// mesa's 130 MB `libLLVM`**, allocated inside a guest `mmap`, in a host process that shares one
/// address space with every guest process at once. Worse, `patch_code_segment` kept its `Vec` alive
/// across the call to `hook_syscalls_in_section`, which decoded the same bytes into a second `Vec`
/// of its own: ~2.6 GB transient for one library. The repeated host OOM kills during webtop startup
/// are the visible form of that.
///
/// Nothing needed the whole thing. The hooker asks the decode two questions: "is this address a
/// control-transfer target" (a set of `u64`, small), and "what are the few instructions either side
/// of this `syscall`" (see [`SYSCALL_CONTEXT_INSTRUCTIONS`]). Both are answerable in one forward
/// pass holding a short ring buffer, which is what this does -- same decoder, same chunking, same
/// instruction stream, bounded memory, and one pass where there were two.
fn scan_section(
    arch: Arch,
    section_data: &[u8],
    section_base_addr: u64,
) -> Result<SegmentScanTemplate> {
    let mut targets = Vec::new();
    let mut sites: Vec<SyscallSite> = Vec::new();
    // The most recently decoded instructions, oldest first, capped at the context bound.
    let mut ring: VecDeque<iced_x86::Instruction> = VecDeque::new();
    // Indices into `sites` whose forward context is not yet full.
    let mut pending: Vec<usize> = Vec::new();

    for_each_decoded_instruction(arch, section_data, section_base_addr, &mut |inst| {
        let target = inst.near_branch_target();
        if target != 0 {
            targets.push(target);
        }

        // Extend the forward context of every site still waiting for it. Done before this
        // instruction is considered as a new site of its own, so that a `syscall` immediately
        // following another one lands in the earlier one's forward window -- exactly where it was
        // when the whole segment was a single slice.
        pending.retain(|&site_idx| {
            let site = &mut sites[site_idx];
            site.window.push(inst);
            site.window.len() < site.idx + 1 + SYSCALL_CONTEXT_INSTRUCTIONS
        });

        let is_syscall = match arch {
            Arch::X86_64 => inst.code() == iced_x86::Code::Syscall,
            Arch::Aarch64 => false,
        };
        if is_syscall {
            let mut window: Vec<iced_x86::Instruction> = ring.iter().copied().collect();
            let idx = window.len();
            window.push(inst);
            sites.push(SyscallSite { idx, window });
            pending.push(sites.len() - 1);
        }

        if ring.len() == SYSCALL_CONTEXT_INSTRUCTIONS {
            ring.pop_front();
        }
        ring.push_back(inst);
    })?;

    Ok(SegmentScanTemplate {
        target_offsets: sorted_deduped(targets),
        sites,
    })
}

/// Scan `code` once, producing a [`SegmentScanTemplate`] reusable for every mapping of that file.
///
/// Decoded at address 0, so the result is expressed in segment-relative offsets; pass it to
/// [`patch_code_segment_scanned`] together with the address the segment is actually mapped at.
pub fn scan_code_segment(code: &[u8]) -> Result<SegmentScanTemplate> {
    scan_section(Arch::X86_64, code, 0)
}

/// [`SyscallSite`]s rebased from a template's segment-relative IPs onto `base`.
///
/// See [`SegmentScanTemplate`] for why adding `base` to each instruction's `ip` is equivalent to
/// having decoded the segment at `base` in the first place.
fn rebased_sites(sites: &[SyscallSite], base: u64) -> Vec<SyscallSite> {
    if base == 0 {
        return sites.to_vec();
    }
    sites
        .iter()
        .map(|site| SyscallSite {
            idx: site.idx,
            window: site
                .window
                .iter()
                .map(|inst| {
                    let mut inst = *inst;
                    inst.set_ip(inst.ip().wrapping_add(base));
                    inst
                })
                .collect(),
        })
        .collect()
}

const MAX_X86_INSTRUCTION_LEN: usize = 15;
const CHUNK_OVERLAP_LEN: usize = MAX_X86_INSTRUCTION_LEN - 1;
const TARGET_DECODE_CHUNK_LEN: usize = 8 * 1024 * 1024;

fn bytes_until_next_4g_boundary(ptr: *const u8) -> usize {
    let low = (ptr as u64) & 0xFFFF_FFFF;
    let dist = (1u64 << 32) - low;
    usize::try_from(dist).unwrap_or(usize::MAX)
}

// NOTE: We need to do this 4GiB boundary checking due to an iced-x86 bug which
// has been fixed (see https://github.com/icedland/iced/pull/697) but not
// released onto crates.io.  We handle it by making sure that we are only ever
// sending iced-x86 inputs that are fully within the 4GiB scope.
/// Decode `section_data` at `section_base_addr`, handing each instruction to `sink` in address
/// order.
///
/// This is [`scan_section`]'s engine. The chunking below (4 GiB-boundary avoidance, overlapping
/// windows) is exactly what `decode_section_instructions` did before it became a thin wrapper
/// around this; only the destination changed, from a `Vec` to a callback, so that a caller which
/// does not need every instruction at once need not hold every instruction at once.
fn for_each_decoded_instruction(
    arch: Arch,
    section_data: &[u8],
    section_base_addr: u64,
    sink: &mut dyn FnMut(iced_x86::Instruction),
) -> Result<()> {
    let bitness = match arch {
        Arch::X86_64 => 64,
        Arch::Aarch64 => unreachable!("AArch64 uses the arm64 module, not iced-x86"),
    };

    let mut offset = 0usize;

    while offset < section_data.len() {
        let remaining = &section_data[offset..];
        let boundary_cap = remaining
            .len()
            .min(bytes_until_next_4g_boundary(remaining.as_ptr()));
        assert!(boundary_cap > 0);

        let chunk_advance_len = boundary_cap.min(TARGET_DECODE_CHUNK_LEN);
        let decode_window_len = remaining.len().min(chunk_advance_len + CHUNK_OVERLAP_LEN);
        let chunk_start_ip = section_base_addr + offset as u64;
        let chunk_end_ip = chunk_start_ip + chunk_advance_len as u64;

        append_decoded_instructions(
            bitness,
            &remaining[..decode_window_len],
            chunk_start_ip,
            chunk_end_ip,
            sink,
        )?;

        offset = offset.checked_add(chunk_advance_len).unwrap();
    }

    Ok(())
}

/// Decode `section_data` at `section_base_addr` into one `Vec`.
///
/// Test-only, and deliberately so: materializing every instruction costs about 10x the size of the
/// code it describes (see [`scan_section`] for the arithmetic and what it cost in practice), so no
/// production path may use it. It survives because the 4 GiB-boundary regression test below needs to
/// assert on a decoded instruction's length, which is a question about one instruction in a few
/// dozen bytes.
#[cfg(test)]
fn decode_section_instructions(
    arch: Arch,
    section_data: &[u8],
    section_base_addr: u64,
) -> Result<Vec<iced_x86::Instruction>> {
    let mut instructions = Vec::new();
    for_each_decoded_instruction(arch, section_data, section_base_addr, &mut |inst| {
        instructions.push(inst);
    })?;
    Ok(instructions)
}

fn append_decoded_instructions(
    bitness: u32,
    window: &[u8],
    chunk_start_ip: u64,
    chunk_end_ip: u64,
    sink: &mut dyn FnMut(iced_x86::Instruction),
) -> Result<()> {
    if bytes_until_next_4g_boundary(window.as_ptr()) > window.len() {
        return append_decoded_non_crossing_window(
            bitness,
            window,
            chunk_start_ip,
            chunk_end_ip,
            sink,
        );
    }

    // If the scratch allocation starts immediately before a 4GiB boundary, the
    // copied window can be shifted to start at that boundary. 2x window length
    // always leaves enough room for that worst-case shift.
    let scratch_len = window
        .len()
        .checked_mul(2)
        .ok_or_else(|| Error::DisassemblyFailure("decode window too large".into()))?;
    let mut scratch = vec![0; scratch_len];
    let scratch_boundary_dist = bytes_until_next_4g_boundary(scratch.as_ptr());
    let scratch_offset = if scratch_boundary_dist > window.len() {
        0
    } else {
        scratch_boundary_dist
    };
    let scratch_end = scratch_offset
        .checked_add(window.len())
        .filter(|&end| end <= scratch.len())
        .ok_or_else(|| Error::DisassemblyFailure("decode scratch window overflow".into()))?;
    scratch[scratch_offset..scratch_end].copy_from_slice(window);

    let scratch_window = &scratch[scratch_offset..scratch_end];
    assert!(bytes_until_next_4g_boundary(scratch_window.as_ptr()) > scratch_window.len());
    append_decoded_non_crossing_window(bitness, scratch_window, chunk_start_ip, chunk_end_ip, sink)
}

fn append_decoded_non_crossing_window(
    bitness: u32,
    window: &[u8],
    chunk_start_ip: u64,
    chunk_end_ip: u64,
    sink: &mut dyn FnMut(iced_x86::Instruction),
) -> Result<()> {
    let mut decoder = iced_x86::Decoder::new(bitness, window, iced_x86::DecoderOptions::NONE);
    decoder.set_ip(chunk_start_ip);

    for inst in &mut decoder {
        if inst.len() == 0 {
            return Err(Error::DisassemblyFailure(format!(
                "iced-x86 decoded zero-length instruction at {:#x}",
                inst.ip()
            )));
        }

        if inst.ip() >= chunk_end_ip {
            break;
        }

        sink(inst);
    }

    Ok(())
}

/// Returns the section data slice from `buf` corresponding to `section`, or an error if out of bounds.
fn section_slice<'a>(buf: &'a [u8], section: &TextSectionInfo) -> Result<&'a [u8]> {
    let offset = usize::try_from(section.file_offset)
        .map_err(|_| Error::ParseError("section file offset too large".into()))?;
    let size = usize::try_from(section.size)
        .map_err(|_| Error::ParseError("section size too large".into()))?;
    let end = offset
        .checked_add(size)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| Error::ParseError("section extends beyond file".into()))?;
    Ok(&buf[offset..end])
}

/// Returns a mutable section data slice from `buf` corresponding to `section`, or an error if out of bounds.
fn section_slice_mut<'a>(buf: &'a mut [u8], section: &TextSectionInfo) -> Result<&'a mut [u8]> {
    let offset = usize::try_from(section.file_offset)
        .map_err(|_| Error::ParseError("section file offset too large".into()))?;
    let size = usize::try_from(section.size)
        .map_err(|_| Error::ParseError("section size too large".into()))?;
    let end = offset
        .checked_add(size)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| Error::ParseError("section extends beyond file".into()))?;
    Ok(&mut buf[offset..end])
}

/// Re-encode a sequence of instructions at a new base address, fixing up
/// RIP-relative memory operands and IP-relative branch targets so they still
/// reference the same absolute addresses.  Returns `Some(bytes)` on success,
/// or `None` if any instruction cannot be re-encoded at the same length (which
/// would shift subsequent offsets and break the 1:1 replacement).
fn reencode_instructions(
    instructions: &[iced_x86::Instruction],
    base_addr: u64,
) -> Option<Vec<u8>> {
    let mut reencoded = Vec::new();
    let mut encoder = iced_x86::Encoder::new(64);
    for inst in instructions {
        let tramp_ip = base_addr + reencoded.len() as u64;
        if encoder.encode(inst, tramp_ip).is_err() {
            return None;
        }
        let bytes = encoder.take_buffer();
        if bytes.len() != inst.len() {
            return None;
        }
        reencoded.extend_from_slice(&bytes);
    }
    Some(reencoded)
}

#[allow(clippy::too_many_arguments)]
fn hook_syscall_and_after(
    control_transfer_targets: &ControlTransferTargets<'_>,
    section_base_addr: u64,
    section_data: &mut [u8],
    trampoline_base_addr: u64,
    syscall_entry_addr: u64,
    trampoline_data: &mut Vec<u8>,
    instructions: &[iced_x86::Instruction],
    inst_index: usize,
) -> core::result::Result<(), InternalError> {
    let syscall_inst = &instructions[inst_index];

    let replace_start = syscall_inst.ip();
    let mut replace_end = None;
    let mut replace_end_idx = inst_index;

    for (idx, next_inst) in instructions.iter().enumerate().skip(inst_index + 1) {
        if control_transfer_targets.contains(&next_inst.ip()) {
            // If the next instruction is a control transfer target, we don't want to cross it
            break;
        }
        let next_end = next_inst.next_ip();

        if next_end - syscall_inst.ip() >= 5 {
            replace_end = Some(next_end);
            replace_end_idx = idx + 1;
            break;
        }

        if next_inst.flow_control() != iced_x86::FlowControl::Next {
            break;
        }
    }

    if replace_end.is_none() {
        return Err(InternalError::InsufficientBytesBeforeOrAfter);
    }

    let replace_end = replace_end.unwrap();

    let target_addr = checked_add_u64(
        trampoline_base_addr,
        trampoline_data.len() as u64,
        "syscall trampoline target",
    )?;

    // Compute preamble size so we can determine where post-syscall
    // instructions will land and encode them before committing anything.
    // x86_64: LEA RCX,[RIP+disp32] (7) + JMP [RIP+disp32] (6) = 13
    let preamble_len: u64 = 13;

    // Encode the post-syscall instructions for the trampoline, re-encoding
    // any RIP-relative memory operands for the new location.
    let syscall_inst_end = syscall_inst.next_ip();
    let postsyscall_bytes = if syscall_inst_end < replace_end {
        let postsyscall_target = target_addr + preamble_len;
        match reencode_instructions(
            &instructions[(inst_index + 1)..replace_end_idx],
            postsyscall_target,
        ) {
            Some(bytes) => bytes,
            None => return Err(InternalError::InsufficientBytesBeforeOrAfter),
        }
    } else {
        Vec::new()
    };

    // LEA RCX, [RIP + 6] — make RCX point at the instruction immediately
    // following the indirect JMP: the start of postsyscall_bytes (or, when
    // none, the unconditional JMP back to guest). The SA_RESTART handler
    // relies on pt_regs.rcx - 6 pointing at the indirect JMP itself.
    trampoline_data.extend_from_slice(&[0x48, 0x8D, 0x0D, 0x06, 0x00, 0x00, 0x00]);
    // Add jmp [rip + offset_to_entry_point]
    trampoline_data.extend_from_slice(&[0xFF, 0x25]);
    // RIP after this instruction = trampoline_base_addr + trampoline_data.len() + 4
    // We want: RIP + disp32 = syscall_entry_addr
    let entry_base = checked_add_u64(
        trampoline_base_addr,
        trampoline_data.len() as u64 + 4,
        "x86_64 trampoline entry base",
    )?;
    trampoline_data.extend_from_slice(&rel32_bytes(
        syscall_entry_addr,
        entry_base,
        "x86_64 trampoline entry",
    )?);

    trampoline_data.extend_from_slice(&postsyscall_bytes);

    // Add jmp back to original after syscall
    let jmp_back_base = checked_add_u64(
        trampoline_base_addr,
        trampoline_data.len() as u64 + 5,
        "trampoline jump-back base",
    )?;
    trampoline_data.push(0xE9);
    trampoline_data.extend_from_slice(&rel32_bytes(
        replace_end,
        jmp_back_base,
        "trampoline jump-back",
    )?);

    // Replace original instructions with jump to trampoline
    let replace_offset = usize::try_from(replace_start - section_base_addr).unwrap();
    section_data[replace_offset] = 0xE9; // JMP rel32
    let patch_base = checked_add_u64(replace_start, 5, "syscall patch jump base")?;
    section_data[replace_offset + 1..replace_offset + 5].copy_from_slice(&rel32_bytes(
        target_addr,
        patch_base,
        "syscall patch jump",
    )?);

    // Fill remaining bytes with NOP
    let replace_len = usize::try_from(replace_end - replace_start).unwrap();
    for idx in 5..replace_len {
        section_data[replace_offset + idx] = 0x90;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lenient_api_returns_the_binary_and_reports_trapped_sites_instead_of_erroring() {
        // A minimal-but-real x86-64 ELF with a `syscall` that HAS enough room to be patched
        // normally -- this test's purpose is narrower than reproducing the exact
        // InsufficientBytesBeforeOrAfter trigger (that's confirmed to occur for real against
        // `docs/wayland-drm-backend-probe`'s actual `wayland-desktop` binary, a genuine
        // xdg_shell/wl_seat/wl_output-using Wayland compositor, live-verified separately -- see
        // that probe's own README): it confirms `hook_syscalls_in_elf_allow_trapped_sites`
        // behaves identically to `hook_syscalls_in_elf` on ordinary, fully-patchable input
        // (same output bytes, empty skipped-sites list), so the new lenient entry point is a
        // strict superset of the existing one's behavior, not a different code path that could
        // silently diverge for the common case.
        let code = vec![0x0Fu8, 0x05, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90]; // syscall; 6x nop
        let elf = build_minimal_x86_64_elf(&code, 0x1000);

        let strict_output = hook_syscalls_in_elf(&elf, Some(0x9000_0000)).expect("strict API");
        let (lenient_output, skipped) =
            hook_syscalls_in_elf_allow_trapped_sites(&elf, Some(0x9000_0000)).expect("lenient API");
        assert!(
            skipped.is_empty(),
            "a fully-patchable binary must report zero trapped sites"
        );
        assert_eq!(
            strict_output, lenient_output,
            "lenient API must match strict API's output exactly when nothing is trapped"
        );
    }

    fn build_minimal_x86_64_elf(code: &[u8], vaddr: u64) -> Vec<u8> {
        const EHDR_SIZE: usize = 64;
        const PHDR_SIZE: usize = 56;
        let code_file_off = EHDR_SIZE + PHDR_SIZE;
        let total_len = code_file_off + code.len();

        let mut buf = vec![0u8; total_len];
        // e_ident
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        // e_type=ET_EXEC(2), e_machine=EM_X86_64(0x3e)
        buf[16..18].copy_from_slice(&2u16.to_le_bytes());
        buf[18..20].copy_from_slice(&0x3eu16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        buf[24..32].copy_from_slice(&vaddr.to_le_bytes()); // e_entry
        buf[32..40].copy_from_slice(&(EHDR_SIZE as u64).to_le_bytes()); // e_phoff
        buf[40..48].copy_from_slice(&0u64.to_le_bytes()); // e_shoff (none)
        buf[52..54].copy_from_slice(&u16::try_from(EHDR_SIZE).unwrap().to_le_bytes()); // e_ehsize
        buf[54..56].copy_from_slice(&u16::try_from(PHDR_SIZE).unwrap().to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1

        // One PT_LOAD segment covering the whole file (ehdr+phdr+code), R+X.
        let ph = EHDR_SIZE;
        buf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // p_type=PT_LOAD
        buf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // p_flags=R+X
        buf[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
        buf[ph + 16..ph + 24].copy_from_slice(&vaddr.to_le_bytes()); // p_vaddr
        buf[ph + 24..ph + 32].copy_from_slice(&vaddr.to_le_bytes()); // p_paddr
        buf[ph + 32..ph + 40].copy_from_slice(&(total_len as u64).to_le_bytes()); // p_filesz
        buf[ph + 40..ph + 48].copy_from_slice(&(total_len as u64).to_le_bytes()); // p_memsz
        buf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

        buf[code_file_off..code_file_off + code.len()].copy_from_slice(code);
        buf
    }

    #[test]
    fn aarch64_out_of_range_site_is_rejected_as_unpatchable() {
        // A trampoline mapped 256MB above the text is outside the site's ±128MB
        // branch reach, so the `SVC` is trapped and the rewrite is rejected,
        // mirroring the x86-64 unpatchable-syscall contract.
        let mut buf = 0xD400_0001u32.to_le_bytes().to_vec(); // SVC #0
        let input = buf.clone();
        let sections = vec![TextSectionInfo {
            vaddr: 0x1000,
            file_offset: 0,
            size: buf.len() as u64,
        }];
        let err = hook_aarch64_elf(
            &input,
            &mut buf,
            &sections,
            0x1000_0000,
            0,
            arm64::Host::Linux,
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::UnpatchableSyscalls(_)),
            "expected UnpatchableSyscalls, got {err:?}"
        );
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    #[ignore = "allocates over 4GiB to reproduce the iced-x86 host-pointer bug without mmap"]
    fn decodes_instruction_crossing_4g_host_boundary() {
        let mut code = vec![0u8; (1usize << 32) + CHUNK_OVERLAP_LEN + MAX_X86_INSTRUCTION_LEN];
        let base_addr = code.as_mut_ptr() as usize;
        let boundary_addr =
            (base_addr + CHUNK_OVERLAP_LEN + ((1usize << 32) - 1)) & !((1usize << 32) - 1);
        let section_offset = boundary_addr - CHUNK_OVERLAP_LEN - base_addr;
        let section_len = MAX_X86_INSTRUCTION_LEN + CHUNK_OVERLAP_LEN;
        let section = &mut code[section_offset..section_offset + section_len];
        section.fill(0x90);

        // 15-byte NOP. The final byte lands after the 4GiB boundary, reproducing
        // the iced-x86 pointer-wrap panic that the decoder workaround avoids.
        section[..MAX_X86_INSTRUCTION_LEN].copy_from_slice(&[
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00,
            0x00,
        ]);

        let instructions = decode_section_instructions(Arch::X86_64, section, 0x1000).unwrap();

        assert_eq!(instructions[0].len(), MAX_X86_INSTRUCTION_LEN);
    }
}
