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

#[derive(Debug)]
enum InternalError {
    Public(Error),
    NoTextSectionFound,
    NoSyscallInstructionsFound,
    InsufficientBytesBeforeOrAfter,
}

impl From<Error> for InternalError {
    fn from(e: Error) -> Self {
        InternalError::Public(e)
    }
}

type Result<T> = core::result::Result<T, Error>;

const BUN_FOOTER_MARKER: &[u8] = b"\n---- Bun! ----\n";

pub const TRAMPOLINE_MAGIC: &[u8; 8] = b"LINEHOOK";

pub const REWRITER_CACHE_VERSION: u32 = 2;

#[repr(C, packed)]
#[derive(FromBytes, IntoBytes, Immutable)]
struct TrampolineHeader64 {
    magic: [u8; 8],
    file_offset: u64,
    vaddr: u64,
    trampoline_size: u64,
}

struct TextSectionInfo {
    vaddr: u64,
    file_offset: u64,
    size: u64,
}

pub fn hook_syscalls_in_elf(input_binary: &[u8], trampoline: Option<u64>) -> Result<Vec<u8>> {
    match hook_syscalls_in_elf_impl(input_binary, trampoline, false)? {
        HookResult::Output(out) => Ok(out),
        HookResult::TrappedSites { .. } => {
            unreachable!("tolerate_trapped=false never returns TrappedSites")
        }
    }
}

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

    let mut backing = vec![0u64; input_binary.len().div_ceil(8)];
    let buf: &mut [u8] = zerocopy::IntoBytes::as_mut_bytes(backing.as_mut_slice());
    buf[..input_binary.len()].copy_from_slice(input_binary);
    let buf = &mut buf[..input_binary.len()];

    fixup_phdr_alignment(buf);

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

    let mut section_scans = Vec::with_capacity(text_sections.len());
    let mut combined_targets = Vec::new();
    for s in &text_sections {
        let scan = scan_section(arch, section_slice(&*buf, s)?, s.vaddr)?;
        combined_targets.extend_from_slice(&scan.target_offsets);
        section_scans.push(scan);
    }
    let combined_targets = sorted_deduped(combined_targets);
    let control_transfer_targets = ControlTransferTargets {
        offsets: &combined_targets,
        base: 0,
    };

    let mut trampoline_data = vec![];
    let trampoline = trampoline.unwrap_or(0);
    trampoline_data.extend_from_slice(&trampoline.to_le_bytes());
    let mut skipped_addrs = Vec::new();
    let mut syscall_insns_found = false;
    for (s, scan) in text_sections.iter().zip(&section_scans) {
        let section_data = section_slice_mut(buf, s)?;
        match hook_syscalls_in_section(
            &control_transfer_targets,
            s.vaddr,
            section_data,
            trampoline_base_addr,
            trampoline_base_addr,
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

pub fn executable_section_file_ranges(
    section_headers: &[u8],
    shentsize: usize,
    shnum: usize,
) -> Vec<core::ops::Range<u64>> {
    let mut ranges = Vec::new();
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
    if offset == 0 || count == 0 {
        return None;
    }
    Some((offset, entsize, count))
}

pub const ELF_HEADER_LEN: usize = core::mem::size_of::<object::elf::FileHeader64<Endianness>>();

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
        let instructions = &site.window[..];
        let i = site.idx;
        let inst = &instructions[i];

        let replace_end = inst.next_ip();

        let mut replace_start = None;
        let mut replace_start_idx = 0;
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

        trampoline_data.extend_from_slice(&[0x48, 0x8D, 0x0D, 0x06, 0x00, 0x00, 0x00]);

        trampoline_data.extend_from_slice(&[0xFF, 0x25]);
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

        let replace_offset = usize::try_from(replace_start - section_base_addr).unwrap();
        section_data[replace_offset] = 0xE9;
        let patch_base = checked_add_u64(replace_start, 5, "syscall patch jump base")?;
        section_data[replace_offset + 1..replace_offset + 5].copy_from_slice(&rel32_bytes(
            target_addr,
            patch_base,
            "syscall patch jump",
        )?);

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

fn fixup_phdr_alignment(buf: &mut [u8]) {
    use core::mem::offset_of;
    use object::elf::FileHeader64;
    use object::endian::LittleEndian;

    const E_PHOFF: usize = offset_of!(FileHeader64<LittleEndian>, e_phoff);
    const E_PHENTSIZE: usize = offset_of!(FileHeader64<LittleEndian>, e_phentsize);
    const E_PHNUM: usize = offset_of!(FileHeader64<LittleEndian>, e_phnum);

    if buf.len() < ELF_HEADER_LEN {
        return;
    }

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
        return;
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
        return;
    }

    if !buf[old_end..new_end].iter().all(|&byte| byte == 0) {
        return;
    }

    buf.copy_within(old_start..old_end, new_start);

    for b in &mut buf[old_start..old_start + padding] {
        *b = 0;
    }

    let new_phoff = (e_phoff + padding as u64).to_le_bytes();
    buf[E_PHOFF..E_PHOFF + 8].copy_from_slice(&new_phoff);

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
        }
    }
}

fn replace_with_trap(
    section_data: &mut [u8],
    section_base_addr: u64,
    inst: &iced_x86::Instruction,
) {
    let offset = usize::try_from(inst.ip() - section_base_addr).unwrap();
    let len = inst.len();
    section_data[offset] = 0xF1;
    section_data[offset + 1] = 0xF4;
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

pub fn patch_code_segment(
    code: &mut [u8],
    code_vaddr: u64,
    trampoline_write_vaddr: u64,
    syscall_entry_addr: u64,
) -> Result<(Vec<u8>, Vec<u64>)> {
    if !code.windows(2).any(|w| w[0] == 0x0F && w[1] == 0x05) {
        return Ok((Vec::new(), Vec::new()));
    }

    let template = scan_code_segment(code)?;
    patch_code_segment_scanned(
        &template,
        code,
        code_vaddr,
        trampoline_write_vaddr,
        syscall_entry_addr,
    )
}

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

pub fn trap_all_syscalls_in_code(code: &mut [u8], code_vaddr: u64) -> Result<usize> {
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
    let max_virtual_addr = match file {
        object::File::Elf64(elf) => max_load_segment_end(elf),
        _ => unreachable!(),
    }
    .ok_or_else(|| Error::ParseError("no PT_LOAD segments found".into()))?;

    checked_add_u64(max_virtual_addr, 0xFFF, "trampoline base").map(|addr| addr & !0xFFF)
}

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

struct ControlTransferTargets<'a> {
    offsets: &'a [u64],
    base: u64,
}

impl ControlTransferTargets<'_> {
    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn contains(&self, addr: &u64) -> bool {
        match addr.checked_sub(self.base) {
            Some(offset) => self.offsets.binary_search(&offset).is_ok(),
            None => false,
        }
    }
}

fn sorted_deduped(mut offsets: Vec<u64>) -> Vec<u64> {
    offsets.sort_unstable();
    offsets.dedup();
    offsets
}

const SYSCALL_CONTEXT_INSTRUCTIONS: usize = 8;

#[derive(Clone)]
struct SyscallSite {
    idx: usize,
    window: Vec<iced_x86::Instruction>,
}

pub struct SegmentScanTemplate {
    target_offsets: Vec<u64>,
    sites: Vec<SyscallSite>,
}

fn scan_section(
    arch: Arch,
    section_data: &[u8],
    section_base_addr: u64,
) -> Result<SegmentScanTemplate> {
    let mut targets = Vec::new();
    let mut sites: Vec<SyscallSite> = Vec::new();
    let mut ring: VecDeque<iced_x86::Instruction> = VecDeque::new();
    let mut pending: Vec<usize> = Vec::new();

    for_each_decoded_instruction(arch, section_data, section_base_addr, &mut |inst| {
        let target = inst.near_branch_target();
        if target != 0 {
            targets.push(target);
        }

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

pub fn scan_code_segment(code: &[u8]) -> Result<SegmentScanTemplate> {
    scan_section(Arch::X86_64, code, 0)
}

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

    let preamble_len: u64 = 13;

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

    trampoline_data.extend_from_slice(&[0x48, 0x8D, 0x0D, 0x06, 0x00, 0x00, 0x00]);
    trampoline_data.extend_from_slice(&[0xFF, 0x25]);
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

    let replace_offset = usize::try_from(replace_start - section_base_addr).unwrap();
    section_data[replace_offset] = 0xE9;
    let patch_base = checked_add_u64(replace_start, 5, "syscall patch jump base")?;
    section_data[replace_offset + 1..replace_offset + 5].copy_from_slice(&rel32_bytes(
        target_addr,
        patch_base,
        "syscall patch jump",
    )?);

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
        let code = vec![0x0Fu8, 0x05, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90];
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
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&2u16.to_le_bytes());
        buf[18..20].copy_from_slice(&0x3eu16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[24..32].copy_from_slice(&vaddr.to_le_bytes());
        buf[32..40].copy_from_slice(&(EHDR_SIZE as u64).to_le_bytes());
        buf[40..48].copy_from_slice(&0u64.to_le_bytes());
        buf[52..54].copy_from_slice(&u16::try_from(EHDR_SIZE).unwrap().to_le_bytes());
        buf[54..56].copy_from_slice(&u16::try_from(PHDR_SIZE).unwrap().to_le_bytes());
        buf[56..58].copy_from_slice(&1u16.to_le_bytes());

        let ph = EHDR_SIZE;
        buf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes());
        buf[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes());
        buf[ph + 16..ph + 24].copy_from_slice(&vaddr.to_le_bytes());
        buf[ph + 24..ph + 32].copy_from_slice(&vaddr.to_le_bytes());
        buf[ph + 32..ph + 40].copy_from_slice(&(total_len as u64).to_le_bytes());
        buf[ph + 40..ph + 48].copy_from_slice(&(total_len as u64).to_le_bytes());
        buf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());

        buf[code_file_off..code_file_off + code.len()].copy_from_slice(code);
        buf
    }

    #[test]
    fn aarch64_out_of_range_site_is_rejected_as_unpatchable() {
        let mut buf = 0xD400_0001u32.to_le_bytes().to_vec();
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

        section[..MAX_X86_INSTRUCTION_LEN].copy_from_slice(&[
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00,
            0x00,
        ]);

        let instructions = decode_section_instructions(Arch::X86_64, section, 0x1000).unwrap();

        assert_eq!(instructions[0].len(), MAX_X86_INSTRUCTION_LEN);
    }
}
