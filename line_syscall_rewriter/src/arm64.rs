use alloc::format;
use alloc::vec::Vec;

use crate::{Error, Result, TextSectionInfo, checked_add_u64};

const SVC_0: u32 = 0xD400_0001;

const SVC_OPCODE_MASK: u32 = 0xFFE0_001F;
const SVC_OPCODE_BITS: u32 = SVC_0;

const MSR_TPIDR_EL0_MASK: u32 = 0xFFFF_FFE0;
const MSR_TPIDR_EL0_BITS: u32 = 0xD51B_D040;

const MRS_TPIDR_EL0_MASK: u32 = 0xFFFF_FFE0;
const MRS_TPIDR_EL0_BITS: u32 = 0xD53B_D040;

const TRAP_BRK_IMM: u16 = 0xB10B;

const X16: u8 = 16;
const X17: u8 = 17;
const SP: u8 = 31;
const XZR: u8 = 31;

const GUEST_TPIDR_OFFSET: u16 = 16;

const SVC_FRAME_BYTES: u16 = 16;
const SVC_FRAME_OFF_X16: u16 = 0;
const SVC_FRAME_OFF_RETADDR: u16 = 8;

const MSR_FRAME_BYTES: u16 = 32;
const MSR_FRAME_OFF_X16: u16 = 0;
const MSR_FRAME_OFF_VALUE: u16 = 16;

const HEADER_CALLBACK_OFFSET: usize = 0;

const SHARED_SVC_HANDLER_OFFSET: usize = HEADER_CALLBACK_OFFSET + 8;

const IMM26_MASK: u32 = 0x03FF_FFFF;
const IMM19_MASK: u32 = 0x0007_FFFF;

#[repr(u32)]
#[derive(Clone, Copy)]
enum Opcode {
    B = 0x1400_0000,
    LdrLiteral = 0x5800_0000,
    Adrp = 0x9000_0000,
    Br = 0xD61F_0000,
    SubImm = 0xD100_0000,
    AddImm = 0x9100_0000,
    StrUimm = 0xF900_0000,
    LdrUimm = 0xF940_0000,
    Stp = 0xA900_0000,
    Ldp = 0xA940_0000,
    MrsTpidrEl0 = MRS_TPIDR_EL0_BITS,
    Brk = 0xD420_0000,
}

impl Opcode {
    const fn bits(self) -> u32 {
        self as u32
    }
}

fn branch_imm26(op: Opcode, offset: i64) -> Option<u32> {
    if offset % 4 != 0 {
        return None;
    }
    let imm26 = i32::try_from(offset >> 2).ok()?;
    if !(-(1 << 25)..(1 << 25)).contains(&imm26) {
        return None;
    }
    Some(op.bits() | (imm26.cast_unsigned() & IMM26_MASK))
}

fn pcrel_imm19(op: Opcode, offset: i64, low: u32) -> Option<u32> {
    if offset % 4 != 0 {
        return None;
    }
    let imm19 = i32::try_from(offset >> 2).ok()?;
    if !(-(1 << 18)..(1 << 18)).contains(&imm19) {
        return None;
    }
    Some(op.bits() | ((imm19.cast_unsigned() & IMM19_MASK) << 5) | low)
}

fn reg_in_rn(op: Opcode, rn: u8) -> u32 {
    op.bits() | (u32::from(rn) << 5)
}

fn data_imm12(op: Opcode, rd: u8, rn: u8, imm12: u16) -> Option<u32> {
    if imm12 >= (1 << 12) {
        return None;
    }
    Some(op.bits() | (u32::from(imm12) << 10) | (u32::from(rn) << 5) | u32::from(rd))
}

fn ldst_uimm12(op: Opcode, rt: u8, rn: u8, imm_bytes: u16) -> Option<u32> {
    if !imm_bytes.is_multiple_of(8) {
        return None;
    }
    let imm12 = imm_bytes / 8;
    if imm12 >= (1 << 12) {
        return None;
    }
    Some(op.bits() | (u32::from(imm12) << 10) | (u32::from(rn) << 5) | u32::from(rt))
}

fn ldst_pair(op: Opcode, rt: u8, rt2: u8, rn: u8, imm_bytes: i16) -> Option<u32> {
    if imm_bytes % 8 != 0 {
        return None;
    }
    let imm7 = imm_bytes / 8;
    if !(-64..=63).contains(&imm7) {
        return None;
    }
    let imm7_u = u32::from(imm7.cast_unsigned() & 0x7F);
    Some(op.bits() | (imm7_u << 15) | (u32::from(rt2) << 10) | (u32::from(rn) << 5) | u32::from(rt))
}

fn sysreg_move(base: u32, rt: u8) -> u32 {
    base | u32::from(rt)
}

#[derive(Clone, Copy)]
enum Insn {
    B(i64),
    Adrp {
        rd: u8,
        page_off: i64,
    },
    LdrLiteral {
        rt: u8,
        off: i64,
    },
    Br(u8),
    SubSp(u16),
    AddSp(u16),
    AddImm {
        rd: u8,
        rn: u8,
        imm12: u16,
    },
    StrUimm {
        rt: u8,
        rn: u8,
        imm_bytes: u16,
    },
    LdrUimm {
        rt: u8,
        rn: u8,
        imm_bytes: u16,
    },
    Stp {
        rt: u8,
        rt2: u8,
        rn: u8,
        imm_bytes: i16,
    },
    Ldp {
        rt: u8,
        rt2: u8,
        rn: u8,
        imm_bytes: i16,
    },
    MrsTpidrEl0(u8),
    Brk(u16),
}

impl Insn {
    fn encode(self) -> Option<u32> {
        match self {
            Insn::B(off) => branch_imm26(Opcode::B, off),
            Insn::Adrp { rd, page_off } => {
                let imm = i32::try_from(page_off).ok()?;
                if !(-(1 << 20)..(1 << 20)).contains(&imm) {
                    return None;
                }
                let imm = imm.cast_unsigned();
                let immlo = (imm & 0x3) << 29;
                let immhi = ((imm >> 2) & IMM19_MASK) << 5;
                Some(Opcode::Adrp.bits() | immlo | immhi | u32::from(rd))
            }
            Insn::LdrLiteral { rt, off } => pcrel_imm19(Opcode::LdrLiteral, off, u32::from(rt)),
            Insn::Br(rn) => Some(reg_in_rn(Opcode::Br, rn)),
            Insn::SubSp(imm12) => data_imm12(Opcode::SubImm, SP, SP, imm12),
            Insn::AddSp(imm12) => data_imm12(Opcode::AddImm, SP, SP, imm12),
            Insn::AddImm { rd, rn, imm12 } => data_imm12(Opcode::AddImm, rd, rn, imm12),
            Insn::StrUimm { rt, rn, imm_bytes } => ldst_uimm12(Opcode::StrUimm, rt, rn, imm_bytes),
            Insn::LdrUimm { rt, rn, imm_bytes } => ldst_uimm12(Opcode::LdrUimm, rt, rn, imm_bytes),
            Insn::Stp {
                rt,
                rt2,
                rn,
                imm_bytes,
            } => ldst_pair(Opcode::Stp, rt, rt2, rn, imm_bytes),
            Insn::Ldp {
                rt,
                rt2,
                rn,
                imm_bytes,
            } => ldst_pair(Opcode::Ldp, rt, rt2, rn, imm_bytes),
            Insn::MrsTpidrEl0(rt) => Some(sysreg_move(Opcode::MrsTpidrEl0.bits(), rt)),
            Insn::Brk(imm) => Some(Opcode::Brk.bits() | (u32::from(imm) << 5)),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Host {
    Linux,
}

impl Host {
    fn anchor_read(self, rd: u8) -> Insn {
        match self {
            Host::Linux => Insn::MrsTpidrEl0(rd),
        }
    }
}

struct PatchSite {
    file_offset: usize,
    vaddr: u64,
    kind: PatchKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PatchKind {
    Svc,
    MsrTpidr(u8),
    MrsTpidr(u8),
}

fn find_patch_sites(sections: &[TextSectionInfo], buf: &[u8]) -> Result<Vec<PatchSite>> {
    let mut sites = Vec::new();

    for section in sections {
        let start = usize::try_from(section.file_offset)
            .map_err(|_| Error::ParseError("section file offset too large".into()))?;
        let size = usize::try_from(section.size)
            .map_err(|_| Error::ParseError("section size too large".into()))?;
        let end = start
            .checked_add(size)
            .filter(|&e| e <= buf.len())
            .ok_or_else(|| Error::ParseError("section extends beyond file".into()))?;
        let section_data = &buf[start..end];

        for i in (0..section_data.len()).step_by(4) {
            if i + 4 > section_data.len() {
                break;
            }
            let insn = u32::from_le_bytes(section_data[i..i + 4].try_into().unwrap());
            let kind = if (insn & SVC_OPCODE_MASK) == SVC_OPCODE_BITS {
                PatchKind::Svc
            } else if (insn & MSR_TPIDR_EL0_MASK) == MSR_TPIDR_EL0_BITS {
                PatchKind::MsrTpidr((insn & 0x1F) as u8)
            } else if (insn & MRS_TPIDR_EL0_MASK) == MRS_TPIDR_EL0_BITS {
                let rd = (insn & 0x1F) as u8;
                if rd == XZR {
                    continue;
                }
                PatchKind::MrsTpidr(rd)
            } else {
                continue;
            };
            sites.push(PatchSite {
                file_offset: start + i,
                vaddr: checked_add_u64(section.vaddr, i as u64, "patch site")?,
                kind,
            });
        }
    }

    Ok(sites)
}

pub(crate) struct HookOutcome {
    pub trampoline: Vec<u8>,
    pub trapped_sites: Vec<u64>,
}

pub(crate) fn hook_syscalls_aarch64(
    buf: &mut [u8],
    text_sections: &[TextSectionInfo],
    trampoline_base_addr: u64,
    callback: u64,
    host: Host,
) -> Result<Option<HookOutcome>> {
    let sites = find_patch_sites(text_sections, buf)?;

    if sites.is_empty() {
        return Ok(None);
    }

    let mut trampoline_data: Vec<u8> = Vec::new();
    emit_shared_prologue(&mut trampoline_data, trampoline_base_addr, callback)?;

    let mut trapped_sites: Vec<u64> = Vec::new();

    for site in &sites {
        let gate_offset = trampoline_data.len();
        let gate_vaddr =
            checked_add_u64(trampoline_base_addr, gate_offset as u64, "trampoline gate")?;

        let b_offset = gate_vaddr
            .cast_signed()
            .saturating_sub(site.vaddr.cast_signed());
        let inbound = Insn::B(b_offset).encode();

        let build = if inbound.is_some() {
            match site.kind {
                PatchKind::Svc => emit_svc_gate(
                    &mut trampoline_data,
                    gate_offset,
                    trampoline_base_addr,
                    site,
                )?,
                PatchKind::MsrTpidr(rt) => emit_msr_gate(
                    &mut trampoline_data,
                    gate_offset,
                    trampoline_base_addr,
                    site,
                    rt,
                    host,
                )?,
                PatchKind::MrsTpidr(rd) => emit_mrs_gate(
                    &mut trampoline_data,
                    gate_offset,
                    trampoline_base_addr,
                    site,
                    rd,
                    host,
                )?,
            }
        } else {
            GateBuild::Unreachable
        };

        if let (Some(b_insn), GateBuild::Emitted) = (inbound, build) {
            buf[site.file_offset..site.file_offset + 4].copy_from_slice(&b_insn.to_le_bytes());
        } else {
            let brk = Insn::Brk(TRAP_BRK_IMM)
                .encode()
                .expect("BRK always encodes");
            buf[site.file_offset..site.file_offset + 4].copy_from_slice(&brk.to_le_bytes());
            trapped_sites.push(site.vaddr);
        }
    }

    Ok(Some(HookOutcome {
        trampoline: trampoline_data,
        trapped_sites,
    }))
}

fn emit_shared_prologue(
    trampoline_data: &mut Vec<u8>,
    trampoline_base_addr: u64,
    callback: u64,
) -> Result<()> {
    trampoline_data.extend_from_slice(&callback.to_le_bytes());

    emit_shared_svc_handler(
        trampoline_data,
        SHARED_SVC_HANDLER_OFFSET,
        trampoline_base_addr,
    )?;

    Ok(())
}

enum GateBuild {
    Emitted,
    Unreachable,
}

fn emit_svc_gate(
    trampoline_data: &mut Vec<u8>,
    gate_offset: usize,
    trampoline_base_addr: u64,
    site: &PatchSite,
) -> Result<GateBuild> {
    let gate_vaddr = checked_add_u64(trampoline_base_addr, gate_offset as u64, "SVC gate")?;
    let mut asm = Asm::new(gate_vaddr);

    asm.emit(Insn::SubSp(SVC_FRAME_BYTES));
    asm.emit(Insn::StrUimm {
        rt: X16,
        rn: SP,
        imm_bytes: SVC_FRAME_OFF_X16,
    });

    let return_addr = checked_add_u64(site.vaddr, 4, "SVC return")?;
    if !asm.adrp(X16, return_addr)? {
        return Ok(GateBuild::Unreachable);
    }
    let page_lo = u16::try_from(return_addr & 0xFFF).expect("masked to 12 bits");
    asm.emit(Insn::AddImm {
        rd: X16,
        rn: X16,
        imm12: page_lo,
    });

    asm.emit(Insn::StrUimm {
        rt: X16,
        rn: SP,
        imm_bytes: SVC_FRAME_OFF_RETADDR,
    });

    let handler_vaddr = checked_add_u64(
        trampoline_base_addr,
        SHARED_SVC_HANDLER_OFFSET as u64,
        "SVC handler",
    )?;
    if !asm.branch_to(handler_vaddr)? {
        return Ok(GateBuild::Unreachable);
    }

    trampoline_data.extend_from_slice(&asm.finish());
    Ok(GateBuild::Emitted)
}

fn emit_shared_svc_handler(
    trampoline_data: &mut Vec<u8>,
    handler_offset: usize,
    trampoline_base_addr: u64,
) -> Result<()> {
    let handler_vaddr =
        checked_add_u64(trampoline_base_addr, handler_offset as u64, "SVC handler")?;
    let callback_vaddr = checked_add_u64(
        trampoline_base_addr,
        HEADER_CALLBACK_OFFSET as u64,
        "callback slot",
    )?;
    let mut asm = Asm::new(handler_vaddr);

    asm.ldr_literal(X16, callback_vaddr)?;
    asm.emit(Insn::Br(X16));

    trampoline_data.extend_from_slice(&asm.finish());
    Ok(())
}

fn emit_msr_gate(
    trampoline_data: &mut Vec<u8>,
    gate_offset: usize,
    trampoline_base_addr: u64,
    site: &PatchSite,
    rt: u8,
    host: Host,
) -> Result<GateBuild> {
    let gate_vaddr = checked_add_u64(trampoline_base_addr, gate_offset as u64, "MSR gate")?;
    let mut asm = Asm::new(gate_vaddr);

    asm.emit(Insn::SubSp(MSR_FRAME_BYTES));
    asm.emit(Insn::Stp {
        rt: X16,
        rt2: X17,
        rn: SP,
        imm_bytes: MSR_FRAME_OFF_X16.cast_signed(),
    });

    asm.emit(Insn::StrUimm {
        rt,
        rn: SP,
        imm_bytes: MSR_FRAME_OFF_VALUE,
    });

    asm.emit(host.anchor_read(X16));

    asm.emit(Insn::LdrUimm {
        rt: X17,
        rn: SP,
        imm_bytes: MSR_FRAME_OFF_VALUE,
    });
    asm.emit(Insn::StrUimm {
        rt: X17,
        rn: X16,
        imm_bytes: GUEST_TPIDR_OFFSET,
    });

    asm.emit(Insn::Ldp {
        rt: X16,
        rt2: X17,
        rn: SP,
        imm_bytes: MSR_FRAME_OFF_X16.cast_signed(),
    });
    asm.emit(Insn::AddSp(MSR_FRAME_BYTES));

    if !asm.branch_to(checked_add_u64(site.vaddr, 4, "MSR return")?)? {
        return Ok(GateBuild::Unreachable);
    }

    trampoline_data.extend_from_slice(&asm.finish());
    Ok(GateBuild::Emitted)
}

fn emit_mrs_gate(
    trampoline_data: &mut Vec<u8>,
    gate_offset: usize,
    trampoline_base_addr: u64,
    site: &PatchSite,
    rd: u8,
    host: Host,
) -> Result<GateBuild> {
    let gate_vaddr = checked_add_u64(trampoline_base_addr, gate_offset as u64, "MRS gate")?;
    let mut asm = Asm::new(gate_vaddr);
    asm.emit(host.anchor_read(rd));
    asm.emit(Insn::LdrUimm {
        rt: rd,
        rn: rd,
        imm_bytes: GUEST_TPIDR_OFFSET,
    });
    if !asm.branch_to(checked_add_u64(site.vaddr, 4, "MRS return")?)? {
        return Ok(GateBuild::Unreachable);
    }
    trampoline_data.extend_from_slice(&asm.finish());
    Ok(GateBuild::Emitted)
}

struct Asm {
    base_vaddr: u64,
    code: Vec<u8>,
}

impl Asm {
    fn new(base_vaddr: u64) -> Self {
        Asm {
            base_vaddr,
            code: Vec::new(),
        }
    }

    fn here(&self) -> Result<u64> {
        checked_add_u64(
            self.base_vaddr,
            self.code.len() as u64,
            "trampoline gate next-instruction",
        )
    }

    fn push_word(&mut self, word: u32) {
        self.code.extend_from_slice(&word.to_le_bytes());
    }

    fn emit(&mut self, insn: Insn) {
        let word = insn.encode().expect("statically valid instruction");
        self.push_word(word);
    }

    fn branch_to(&mut self, target_vaddr: u64) -> Result<bool> {
        let offset = self.delta_to(target_vaddr)?;
        let Some(word) = Insn::B(offset).encode() else {
            return Ok(false);
        };
        self.push_word(word);
        Ok(true)
    }

    fn ldr_literal(&mut self, rt: u8, target_vaddr: u64) -> Result<()> {
        let offset = self.delta_to(target_vaddr)?;
        let word = Insn::LdrLiteral { rt, off: offset }
            .encode()
            .ok_or_else(|| {
                Error::AddressOverflow(format!("LDR literal offset {offset:#x} out of ±1MB range"))
            })?;
        self.push_word(word);
        Ok(())
    }

    fn adrp(&mut self, rd: u8, target_vaddr: u64) -> Result<bool> {
        let here = self.here()?;
        let page_off = (target_vaddr & !0xFFF)
            .cast_signed()
            .saturating_sub((here & !0xFFF).cast_signed())
            >> 12;
        let Some(word) = Insn::Adrp { rd, page_off }.encode() else {
            return Ok(false);
        };
        self.push_word(word);
        Ok(true)
    }

    fn delta_to(&self, target_vaddr: u64) -> Result<i64> {
        Ok(target_vaddr
            .cast_signed()
            .saturating_sub(self.here()?.cast_signed()))
    }

    fn finish(self) -> Vec<u8> {
        self.code
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const SVC_GATE_INSNS: usize = 6;
    const SVC_GATE_SIZE: usize = SVC_GATE_INSNS * 4;
    const SHARED_SVC_HANDLER_INSNS: usize = 2;
    const SHARED_SVC_HANDLER_SIZE: usize = SHARED_SVC_HANDLER_INSNS * 4;
    const MSR_GATE_INSNS: usize = 9;
    const MSR_GATE_SIZE: usize = MSR_GATE_INSNS * 4;
    const MRS_GATE_INSNS: usize = 3;
    const MRS_GATE_SIZE: usize = MRS_GATE_INSNS * 4;
    const GATES_START_OFFSET: usize = SHARED_SVC_HANDLER_OFFSET + SHARED_SVC_HANDLER_SIZE;

    const OPCODE_TOP6_MASK: u32 = 0xFC00_0000;

    fn word_at(data: &[u8], byte_off: usize) -> u32 {
        u32::from_le_bytes(data[byte_off..byte_off + 4].try_into().unwrap())
    }

    fn msr_tpidr_el0(rt: u8) -> u32 {
        MSR_TPIDR_EL0_BITS | u32::from(rt)
    }

    fn shared_svc_handler_words() -> vec::Vec<u32> {
        let mut buf = vec::Vec::new();
        emit_shared_svc_handler(&mut buf, 0, 0x1000).unwrap();
        let (chunks, _) = buf.as_chunks::<4>();
        chunks.iter().copied().map(u32::from_le_bytes).collect()
    }

    #[test]
    fn svc_handler_jumps_to_callback_without_tls() {
        let words = shared_svc_handler_words();
        assert_eq!(words.len(), SHARED_SVC_HANDLER_INSNS);
        assert_eq!(
            words[1],
            Insn::Br(X16).encode().unwrap(),
            "handler ends in BR X16"
        );
        assert!(
            !words
                .iter()
                .any(|&w| w & MRS_TPIDR_EL0_MASK == MRS_TPIDR_EL0_BITS)
        );
    }

    #[test]
    fn encoders_match_known_words() {
        assert_eq!(Insn::B(0).encode().unwrap(), 0x1400_0000);
        assert_eq!(Insn::B(4).encode().unwrap(), 0x1400_0001);
        assert_eq!(Insn::B(-4).encode().unwrap(), 0x17FF_FFFF);
        assert_eq!(Insn::Br(16).encode().unwrap(), 0xD61F_0200);
        assert_eq!(Insn::MrsTpidrEl0(9).encode().unwrap(), 0xD53B_D049);
        assert_eq!(msr_tpidr_el0(9), 0xD51B_D049);
        assert_eq!(
            Insn::LdrUimm {
                rt: 9,
                rn: 9,
                imm_bytes: 16
            }
            .encode()
            .unwrap(),
            0xF940_0929
        );
        assert_eq!(
            Insn::StrUimm {
                rt: 17,
                rn: 16,
                imm_bytes: 16
            }
            .encode()
            .unwrap(),
            0xF900_0A11
        );
        assert_eq!(GUEST_TPIDR_OFFSET, 16);
        assert_eq!(
            Insn::LdrUimm {
                rt: 9,
                rn: 9,
                imm_bytes: GUEST_TPIDR_OFFSET
            }
            .encode()
            .unwrap(),
            0xF940_0929
        );
        assert_eq!(
            Insn::StrUimm {
                rt: 17,
                rn: 16,
                imm_bytes: GUEST_TPIDR_OFFSET
            }
            .encode()
            .unwrap(),
            0xF900_0A11
        );
        assert_eq!(Insn::Brk(TRAP_BRK_IMM).encode().unwrap(), 0xD436_2160);
    }

    #[test]
    fn encoder_range_checks() {
        assert!(Insn::B(2).encode().is_none());
        assert!(Insn::B(1 << 27).encode().is_none());
        assert!(
            Insn::StrUimm {
                rt: 0,
                rn: 0,
                imm_bytes: 4
            }
            .encode()
            .is_none()
        );
    }

    #[test]
    fn asm_ldr_literal_computes_pc_relative_offset() {
        let mut asm = Asm::new(0x1000);
        asm.emit(Insn::Br(30));
        asm.ldr_literal(16, 0x1010).unwrap();
        let code = asm.finish();
        assert_eq!(
            word_at(&code, 4),
            Insn::LdrLiteral { rt: 16, off: 0xC }.encode().unwrap()
        );
    }

    fn hook_words(words: &[u32], base: u64, tramp_base: u64) -> (Vec<u8>, Vec<u8>) {
        let (patched, outcome) = hook_words_opt(words, base, tramp_base);
        (
            patched,
            outcome
                .expect("expected a trampoline (input has patch sites)")
                .trampoline,
        )
    }

    fn hook_words_opt(words: &[u32], base: u64, tramp_base: u64) -> (Vec<u8>, Option<HookOutcome>) {
        let mut buf = Vec::new();
        for w in words {
            buf.extend_from_slice(&w.to_le_bytes());
        }
        let sections = vec![TextSectionInfo {
            vaddr: base,
            file_offset: 0,
            size: buf.len() as u64,
        }];
        let outcome =
            hook_syscalls_aarch64(&mut buf, &sections, tramp_base, 0, Host::Linux).unwrap();
        (buf, outcome)
    }

    #[test]
    fn no_patch_sites_emit_no_trampoline() {
        let (_patched, tramp) = hook_words_opt(&[0xD503_201F], 0x1000, 0x100000);
        assert!(tramp.is_none());
    }

    #[test]
    fn svc_is_replaced_with_branch_into_gate() {
        let base = 0x1000;
        let tramp_base = 0x200000;
        let (patched, tramp) = hook_words(&[SVC_0], base, tramp_base);

        let patched_word = word_at(&patched, 0);
        assert_eq!(
            patched_word & OPCODE_TOP6_MASK,
            Opcode::B.bits(),
            "expected B opcode"
        );

        let imm26 = i64::from(patched_word & IMM26_MASK);
        let disp = imm26 << 2;
        let target = base + disp.cast_unsigned();
        assert_eq!(target, tramp_base + GATES_START_OFFSET as u64);

        assert_eq!(
            word_at(&tramp, GATES_START_OFFSET),
            Insn::SubSp(SVC_FRAME_BYTES).encode().unwrap()
        );
        assert_eq!(tramp.len(), GATES_START_OFFSET + SVC_GATE_SIZE);
    }

    #[test]
    fn svc_with_nonzero_immediate_is_also_rewritten() {
        let svc_imm1 = SVC_0 | (1 << 5);
        let (patched, tramp) = hook_words(&[svc_imm1], 0x1000, 0x200000);
        assert_eq!(word_at(&patched, 0) & OPCODE_TOP6_MASK, Opcode::B.bits());
        assert_eq!(tramp.len(), GATES_START_OFFSET + SVC_GATE_SIZE);
    }

    #[test]
    fn site_beyond_branch_range_is_trapped() {
        let (patched, outcome) = hook_words_opt(&[SVC_0], 0x1000, 0x1000_0000);
        let outcome = outcome.expect("expected a trampoline (input has patch sites)");
        assert_eq!(
            word_at(&patched, 0),
            Insn::Brk(TRAP_BRK_IMM).encode().unwrap()
        );
        assert_eq!(outcome.trapped_sites, vec![0x1000]);
        assert_eq!(outcome.trampoline.len(), GATES_START_OFFSET);
    }

    #[test]
    fn msr_gate_return_branch_out_of_range_is_trapped() {
        let base = 0x1000u64;
        let max_fwd = (1u64 << 27) - 4;
        let tramp_base = base + max_fwd - GATES_START_OFFSET as u64;
        let (patched, outcome) = hook_words_opt(&[msr_tpidr_el0(5)], base, tramp_base);
        let outcome = outcome.expect("expected a trampoline (input has patch sites)");
        assert_eq!(
            word_at(&patched, 0),
            Insn::Brk(TRAP_BRK_IMM).encode().unwrap()
        );
        assert_eq!(outcome.trapped_sites, vec![base]);
        assert_eq!(outcome.trampoline.len(), GATES_START_OFFSET);
    }

    #[test]
    fn hvc_and_smc_are_not_treated_as_svc() {
        let hvc_0 = 0xD400_0002u32;
        let smc_0 = 0xD400_0003u32;
        let (_p, tramp) = hook_words_opt(&[hvc_0, smc_0], 0x1000, 0x200000);
        assert!(tramp.is_none(), "HVC/SMC must not be matched as SVC");
    }

    #[test]
    fn msr_and_mrs_both_get_gates() {
        let base = 0x1000;
        let tramp_base = 0x300000;
        let words = [msr_tpidr_el0(5), Insn::MrsTpidrEl0(9).encode().unwrap()];
        let (patched, tramp) = hook_words(&words, base, tramp_base);
        assert_eq!(word_at(&patched, 0) & OPCODE_TOP6_MASK, Opcode::B.bits());
        assert_eq!(word_at(&patched, 4) & OPCODE_TOP6_MASK, Opcode::B.bits());
        assert_eq!(
            tramp.len(),
            GATES_START_OFFSET + MSR_GATE_SIZE + MRS_GATE_SIZE
        );
    }

    #[test]
    fn mrs_with_xzr_dest_is_left_native() {
        let mrs_xzr = Insn::MrsTpidrEl0(31).encode().unwrap();
        let (_p, tramp) = hook_words_opt(&[mrs_xzr], 0x1000, 0x200000);
        assert!(tramp.is_none(), "MRS XZR, TPIDR_EL0 must be left native");
    }

    #[test]
    fn msr_gate_stores_guest_value_to_slot_for_any_register() {
        const BL_TOP6: u32 = 0x9400_0000;
        for n in [5u8, 16, 17, 30, 31] {
            let (_p, tramp) = hook_words(&[msr_tpidr_el0(n)], 0x1000, 0x500000);
            let gate = &tramp[GATES_START_OFFSET..GATES_START_OFFSET + MSR_GATE_SIZE];
            assert!(
                (0..MSR_GATE_INSNS).all(|i| word_at(gate, i * 4) & OPCODE_TOP6_MASK != BL_TOP6)
            );
            let capture = Insn::StrUimm {
                rt: n,
                rn: SP,
                imm_bytes: MSR_FRAME_OFF_VALUE,
            }
            .encode()
            .unwrap();
            let cap_i = (0..MSR_GATE_INSNS)
                .find(|&i| word_at(gate, i * 4) == capture)
                .expect("MSR gate must capture the guest value (incl. XZR=0) while pristine");
            let anchor = Insn::MrsTpidrEl0(X16).encode().unwrap();
            let anc_i = (0..MSR_GATE_INSNS)
                .find(|&i| word_at(gate, i * 4) == anchor)
                .expect("MSR gate must read the host anchor");
            let store = Insn::StrUimm {
                rt: X17,
                rn: X16,
                imm_bytes: GUEST_TPIDR_OFFSET,
            }
            .encode()
            .unwrap();
            let st_i = (0..MSR_GATE_INSNS)
                .find(|&i| word_at(gate, i * 4) == store)
                .expect("MSR gate must store the guest value into its slot");
            assert!(
                cap_i < anc_i && anc_i < st_i,
                "capture -> anchor -> store order"
            );
            assert_eq!(
                word_at(gate, (MSR_GATE_INSNS - 1) * 4) & OPCODE_TOP6_MASK,
                Opcode::B.bits()
            );
        }
    }

    #[test]
    fn mrs_gate_loads_guest_tp_from_slot() {
        for d in [5u8, 16, 17, 30] {
            let (_p, tramp) =
                hook_words(&[Insn::MrsTpidrEl0(d).encode().unwrap()], 0x1000, 0x400000);
            let gate = &tramp[GATES_START_OFFSET..GATES_START_OFFSET + MRS_GATE_SIZE];
            assert_eq!(word_at(gate, 0), Insn::MrsTpidrEl0(d).encode().unwrap());
            assert_eq!(
                word_at(gate, 4),
                Insn::LdrUimm {
                    rt: d,
                    rn: d,
                    imm_bytes: GUEST_TPIDR_OFFSET
                }
                .encode()
                .unwrap()
            );
            assert_eq!(word_at(gate, 8) & OPCODE_TOP6_MASK, Opcode::B.bits());
        }
    }

    #[test]
    fn svc_gate_saves_only_x16_and_records_return() {
        let base = 0x1000;
        let tramp_base = 0x600000;
        let (_p, tramp) = hook_words(&[SVC_0], base, tramp_base);
        let gate = &tramp[GATES_START_OFFSET..GATES_START_OFFSET + SVC_GATE_SIZE];
        assert_eq!(
            word_at(gate, 0),
            Insn::SubSp(SVC_FRAME_BYTES).encode().unwrap()
        );
        assert_eq!(
            word_at(gate, 4),
            Insn::StrUimm {
                rt: X16,
                rn: SP,
                imm_bytes: SVC_FRAME_OFF_X16
            }
            .encode()
            .unwrap()
        );
        assert_eq!(
            word_at(gate, 16),
            Insn::StrUimm {
                rt: X16,
                rn: SP,
                imm_bytes: SVC_FRAME_OFF_RETADDR
            }
            .encode()
            .unwrap()
        );
        assert_eq!(word_at(gate, 20) & OPCODE_TOP6_MASK, Opcode::B.bits());
        assert_eq!(tramp.len(), GATES_START_OFFSET + SVC_GATE_SIZE);
    }
}
