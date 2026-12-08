use iced_x86::{Decoder, DecoderOptions, Instruction, OpAccess, OpKind, Register};
use windows_sys::Win32::Foundation as Win32_Foundation;
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_FLOATING_POINT_AMD64, EXCEPTION_RECORD,
};

use crate::TlsState;

std::thread_local! {
    static FORK_VERIFY_GENERATION: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };

    static FORK_VERIFY_EPOCH: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };

    static FORK_VERIFY_SIGRETURN_TRAMPOLINE: core::cell::Cell<usize> =
        const { core::cell::Cell::new(0) };
}

fn is_sigreturn_trampoline(addr: usize) -> bool {
    addr != 0 && FORK_VERIFY_SIGRETURN_TRAMPOLINE.with(core::cell::Cell::get) == addr
}

pub(crate) fn current_map_is_valid() -> bool {
    let stamped = FORK_VERIFY_EPOCH.with(core::cell::Cell::get);
    let live = FORK_VERIFY_GENERATION.with(core::cell::Cell::get);
    let valid = stamped == live;
    if !valid {
        line_util_log::error!(
            tid:? = std::thread::current().id(),
            stamped_generation:% = stamped,
            live_generation:% = live;
            "fork_verify: refusing stale-pointer translation -- armed map's generation does not \
             match this thread's current address-space generation (map was left live past this \
             thread's own execve/task-termination event); this thread should not still be treated \
             as under fork-verification"
        );
    }
    valid
}

pub(crate) const EFLAGS_TF: usize = 1 << 8;

const MAX_INSTRUCTION_LEN: usize = 15;

const MAX_IDENTITY_VERIFICATION_STEPS: u64 = 4096;

pub(crate) const MAX_AV_PATH_HEALS: u64 = 4096;

const MAX_THREAD_VERIFICATION_STEPS: u64 = 16384;

const MIN_POINTER_ALIGN: usize = 16;

#[derive(Clone, Copy)]
pub(crate) struct LastLoad {
    load_address: usize,
    loaded_value: usize,
    register: Register,
    offset: i64,
}

impl LastLoad {
    fn current_value(&self) -> usize {
        #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
        let offset = self.offset as usize;
        self.loaded_value.wrapping_add(offset)
    }
}

fn advance_last_load(
    tls: &TlsState,
    instruction: &Instruction,
    context: &CONTEXT,
    relocations: &line::mm::AddressRelocations,
) {
    let existing = tls.fork_verify_last_load.get();

    if let Some(load_address) = explicit_memory_operand_address(instruction, context)
        && instruction.op_count() == 2
        && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Memory
        && let Some(dest_register) = qualifying_gpr(instruction.op0_register())
        && !relocations.is_in_destination_heap_range(load_address)
        && let Some(loaded_value) = read_usize_fault_tolerant(load_address)
    {
        tls.fork_verify_last_load.set(Some(LastLoad {
            load_address,
            loaded_value,
            register: dest_register,
            offset: 0,
        }));
        return;
    }

    if let Some(chain) = existing
        && let Some(delta) = constant_offset_delta(instruction, chain.register)
    {
        tls.fork_verify_last_load.set(Some(LastLoad {
            offset: chain.offset.wrapping_add(delta),
            ..chain
        }));
        return;
    }

    if let Some(chain) = existing {
        let mut info_factory = iced_x86::InstructionInfoFactory::new();
        let info = info_factory.info(instruction);
        let clobbered = info.used_registers().iter().any(|r| {
            r.register().full_register() == chain.register
                && matches!(
                    r.access(),
                    OpAccess::Write
                        | OpAccess::CondWrite
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                )
        });
        if clobbered {
            tls.fork_verify_last_load.set(None);
        }
    }
}

fn qualifying_gpr(register: Register) -> Option<Register> {
    register_value_register_class(register)
}

fn register_value_register_class(register: Register) -> Option<Register> {
    let full = register.full_register();
    matches!(
        full,
        Register::RAX
            | Register::RBX
            | Register::RCX
            | Register::RDX
            | Register::RSI
            | Register::RDI
            | Register::RBP
            | Register::RSP
            | Register::R8
            | Register::R9
            | Register::R10
            | Register::R11
            | Register::R12
            | Register::R13
            | Register::R14
            | Register::R15
    )
    .then_some(full)
}

fn constant_offset_delta(instruction: &Instruction, register: Register) -> Option<i64> {
    use iced_x86::Mnemonic;

    match instruction.mnemonic() {
        Mnemonic::Add | Mnemonic::Sub => {
            if instruction.op_count() != 2
                || instruction.op0_kind() != OpKind::Register
                || instruction.op0_register().full_register() != register
            {
                return None;
            }
            let imm = match instruction.op1_kind() {
                OpKind::Immediate8 => i64::from(instruction.immediate8().cast_signed()),
                OpKind::Immediate8to64 => instruction.immediate8to64(),
                OpKind::Immediate32 => i64::from(instruction.immediate32().cast_signed()),
                OpKind::Immediate32to64 => instruction.immediate32to64(),
                OpKind::Immediate64 => {
                    #[allow(clippy::cast_possible_wrap)]
                    let value = instruction.immediate64() as i64;
                    value
                }
                _ => return None,
            };
            Some(if instruction.mnemonic() == Mnemonic::Sub {
                -imm
            } else {
                imm
            })
        }
        Mnemonic::Lea => {
            if instruction.op_count() != 2
                || instruction.op0_kind() != OpKind::Register
                || instruction.op0_register().full_register() != register
                || instruction.op1_kind() != OpKind::Memory
                || instruction.memory_base() != register
                || instruction.memory_index() != Register::None
            {
                return None;
            }
            #[allow(clippy::cast_possible_wrap)]
            let displacement = instruction.memory_displacement64() as i64;
            Some(displacement)
        }
        _ => None,
    }
}

pub(crate) fn is_verifying(tls: &TlsState) -> bool {
    tls.fork_verify.borrow().is_some()
}

pub(crate) fn translate_stale_source_rip(
    tls: &TlsState,
    rip: usize,
    context: &mut CONTEXT,
) -> Option<usize> {
    let borrow = tls.fork_verify.borrow();
    let relocations = borrow.as_ref()?;
    if !current_map_is_valid() {
        return None;
    }
    if !relocations.is_in_source(rip) {
        return None;
    }
    if is_sigreturn_trampoline(rip) {
        return None;
    }
    let translated = relocations.translate(rip)?;
    if translated == rip {
        return None;
    }
    #[allow(clippy::cast_possible_truncation)]
    let rsp = context.Rsp as usize;
    for candidate in [rsp.wrapping_sub(core::mem::size_of::<usize>()), rsp] {
        if let Some(slot_value) = read_usize_fault_tolerant(candidate)
            && slot_value == rip
        {
            write_usize_fault_tolerant(candidate, translated);
        }
    }
    for register in [
        Register::RAX,
        Register::RBX,
        Register::RCX,
        Register::RDX,
        Register::RSI,
        Register::RDI,
        Register::RBP,
        Register::R8,
        Register::R9,
        Register::R10,
        Register::R11,
        Register::R12,
        Register::R13,
        Register::R14,
        Register::R15,
    ] {
        if register_value(register, context) == Some(rip) {
            write_register_value(register, translated, context);
        }
    }
    Some(translated)
}

pub(crate) fn translate_stale_source_memory_operand_registers(
    tls: &TlsState,
    rip: usize,
    context: &mut CONTEXT,
) -> bool {
    let borrow = tls.fork_verify.borrow();
    let Some(relocations) = borrow.as_ref() else {
        return false;
    };
    if !current_map_is_valid() {
        return false;
    }
    let mut code = [0u8; MAX_INSTRUCTION_LEN];
    let len = read_code_bytes(rip, &mut code);
    if len == 0 {
        return false;
    }
    let mut decoder = Decoder::with_ip(64, &code[..len], rip as u64, DecoderOptions::NONE);
    let instruction = decoder.decode();
    if instruction.is_invalid() {
        return false;
    }
    translate_memory_operand_registers(&instruction, context, relocations)
}

pub(crate) fn translate_stale_source_indirect_call_target(
    tls: &TlsState,
    rip: usize,
    context: &CONTEXT,
) -> bool {
    let borrow = tls.fork_verify.borrow();
    let Some(relocations) = borrow.as_ref() else {
        return false;
    };
    if !current_map_is_valid() {
        return false;
    }
    let mut code = [0u8; MAX_INSTRUCTION_LEN];
    let len = read_code_bytes(rip, &mut code);
    if len == 0 {
        return false;
    }
    let mut decoder = Decoder::with_ip(64, &code[..len], rip as u64, DecoderOptions::NONE);
    let instruction = decoder.decode();
    if instruction.is_invalid() {
        return false;
    }
    if !(instruction.is_call_near_indirect() || instruction.is_jmp_near_indirect()) {
        return false;
    }
    let Some(load_address) = explicit_memory_operand_address(&instruction, context) else {
        return false;
    };
    if !relocations.is_in_destination(load_address)
        || relocations.is_in_destination_heap_range(load_address)
    {
        return false;
    }
    let Some(stale_value) = read_usize_fault_tolerant(load_address) else {
        return false;
    };
    if !stale_value.is_multiple_of(MIN_POINTER_ALIGN) {
        return false;
    }
    let Some(translated) = relocations.translate(stale_value) else {
        return false;
    };
    line_util_log::warn!(
        rip:? = rip, load_address:? = load_address, stale_value:? = stale_value,
        translated:? = translated, mnemonic:? = instruction.mnemonic();
        "fork_verify: stale CODE pointer in indirect call/jmp target slot detected via raw access violation (no #DB delivered), patching slot in place"
    );
    write_usize_fault_tolerant(load_address, translated);
    true
}

pub(crate) fn translate_stale_source_register_indirect_call_target(
    tls: &TlsState,
    rip: usize,
    context: &CONTEXT,
) -> bool {
    let borrow = tls.fork_verify.borrow();
    let Some(relocations) = borrow.as_ref() else {
        return false;
    };
    if !current_map_is_valid() {
        return false;
    }
    let mut code = [0u8; MAX_INSTRUCTION_LEN];
    let len = read_code_bytes(rip, &mut code);
    if len == 0 {
        return false;
    }
    let mut decoder = Decoder::with_ip(64, &code[..len], rip as u64, DecoderOptions::NONE);
    let instruction = decoder.decode();
    if instruction.is_invalid() {
        return false;
    }
    if !(instruction.is_call_near_indirect() || instruction.is_jmp_near_indirect()) {
        return false;
    }
    if explicit_memory_operand_address(&instruction, context).is_some() {
        return false;
    }
    if instruction.op0_kind() != OpKind::Register {
        return false;
    }
    let Some(target_value) = register_value(instruction.op0_register(), context) else {
        return false;
    };
    let Some(chain) = tls.fork_verify_last_load.get() else {
        return false;
    };
    if chain.current_value() != target_value || !relocations.is_in_source(target_value) {
        return false;
    }
    if !relocations.is_in_destination(chain.load_address)
        || relocations.is_in_destination_heap_range(chain.load_address)
    {
        return false;
    }
    let Some(translated) = relocations.translate(chain.loaded_value) else {
        return false;
    };
    line_util_log::warn!(
        rip:? = rip, load_address:? = chain.load_address, stale_value:? = chain.loaded_value,
        translated:? = translated, mnemonic:? = instruction.mnemonic();
        "fork_verify: stale CODE pointer previously loaded from memory slot into register detected via raw access violation (no #DB delivered), patching slot in place"
    );
    write_usize_fault_tolerant(chain.load_address, translated);
    true
}

pub(crate) fn entry_eflags_tf(tls: &TlsState) -> usize {
    if is_verifying(tls) { EFLAGS_TF } else { 0 }
}

pub(crate) enum StepOutcome {
    Continue,
    StalePointer { address: usize, is_write: bool },
}

pub(crate) fn on_single_step(tls: &TlsState, context: &mut CONTEXT) -> StepOutcome {
    #[allow(clippy::cast_possible_truncation)]
    let eflags_tf = EFLAGS_TF as u32;

    let borrow = tls.fork_verify.borrow();
    let Some(relocations) = borrow.as_ref() else {
        context.EFlags &= !eflags_tf;
        return StepOutcome::Continue;
    };

    #[allow(clippy::cast_possible_truncation)]
    let rip = context.Rip as usize;

    let step_bound = if relocations.is_identity() {
        MAX_IDENTITY_VERIFICATION_STEPS
    } else {
        MAX_THREAD_VERIFICATION_STEPS
    };
    let steps = tls.fork_verify_step_count.get() + 1;
    tls.fork_verify_step_count.set(steps);
    if steps > step_bound {
        drop(borrow);
        context.EFlags &= !eflags_tf;
        return StepOutcome::Continue;
    }

    if relocations.is_in_source(rip) && !is_sigreturn_trampoline(rip) {
        if let Some(translated_rip) = relocations.translate(rip) {
            const STEP_RIP_LIVELOCK_THRESHOLD: u32 = 8;
            let prior_repeat = tls.fork_verify_step_rip_repeat.get();
            let repeat_count = match prior_repeat {
                Some((prev_rip, prev_translated, count))
                    if prev_rip == rip && prev_translated == translated_rip =>
                {
                    count + 1
                }
                _ => 1,
            };
            tls.fork_verify_step_rip_repeat
                .set(Some((rip, translated_rip, repeat_count)));
            if repeat_count >= STEP_RIP_LIVELOCK_THRESHOLD {
                let mem_operand_healed =
                    translate_stale_source_memory_operand_registers(tls, rip, context);
                let indirect_healed =
                    translate_stale_source_indirect_call_target(tls, rip, context);
                let register_indirect_healed =
                    translate_stale_source_register_indirect_call_target(tls, rip, context);
                if mem_operand_healed || indirect_healed || register_indirect_healed {
                    line_util_log::warn!(
                        host_tid:? = std::thread::current().id(), rip:? = rip,
                        translated_rip:? = translated_rip, repeat:? = repeat_count,
                        mem_operand_healed:? = mem_operand_healed,
                        indirect_healed:? = indirect_healed,
                        register_indirect_healed:? = register_indirect_healed;
                        "fork_verify: on_single_step case=1 livelock detected (same rip repeated), deeper slot healed in place"
                    );
                }
            }
            if translated_rip == rip {
                line_util_log::debug!(
                    host_tid:? = std::thread::current().id(), rip:? = rip;
                    "fork_verify: rip in a source range whose translation is a no-op, resuming"
                );
            } else {
                line_util_log::warn!(
                    host_tid:? = std::thread::current().id(), rip:? = rip, translated_rip:? = translated_rip;
                    "fork_verify: stale CODE pointer detected, translating and resuming"
                );
            }
            context.Rip = translated_rip as u64;
            #[allow(clippy::cast_possible_truncation)]
            let rbp = context.Rbp as usize;
            if let Some(translated_rbp) = relocations.translate(rbp) {
                context.Rbp = translated_rbp as u64;
            }
            #[allow(clippy::cast_possible_truncation)]
            let rdi = context.Rdi as usize;
            if let Some(translated_rdi) = relocations.translate(rdi) {
                context.Rdi = translated_rdi as u64;
            }
            #[allow(clippy::cast_possible_truncation)]
            let rsp = context.Rsp as usize;
            if let Some(ret_addr_slot) = rsp.checked_sub(core::mem::size_of::<usize>())
                && relocations.is_in_destination(ret_addr_slot)
                && read_usize_fault_tolerant(ret_addr_slot) == Some(rip)
            {
                write_usize_fault_tolerant(ret_addr_slot, translated_rip);
            }
            context.EFlags |= eflags_tf;
            return StepOutcome::Continue;
        }
        line_util_log::warn!(rip:? = rip; "fork_verify: stale CODE pointer detected");
        return StepOutcome::StalePointer {
            address: rip,
            is_write: false,
        };
    }

    if !relocations.is_in_destination(rip) {
        #[allow(clippy::cast_possible_truncation)]
        let rcx = context.Rcx as usize;
        if relocations.is_in_source(rcx)
            && let Some(translated_rcx) = relocations.translate(rcx)
        {
            if translated_rcx == rcx {
                line_util_log::debug!(
                    rcx:? = rcx;
                    "fork_verify: rcx is a source-range return address whose translation is a no-op, resuming"
                );
            } else {
                line_util_log::warn!(
                    rcx:? = rcx, translated_rcx:? = translated_rcx;
                    "fork_verify: stale RETURN-ADDRESS pointer detected in rcx at syscall-trampoline boundary, translating"
                );
            }
            context.Rcx = translated_rcx as u64;
        }
        context.EFlags &= !eflags_tf;
        return StepOutcome::Continue;
    }

    context.EFlags |= eflags_tf;

    let mut code = [0u8; MAX_INSTRUCTION_LEN];
    let len = read_code_bytes(rip, &mut code);
    if len == 0 {
        return StepOutcome::Continue;
    }

    let mut decoder = Decoder::with_ip(64, &code[..len], rip as u64, DecoderOptions::NONE);
    let instruction = decoder.decode();
    if instruction.is_invalid() {
        return StepOutcome::Continue;
    }

    if translate_stale_xmm_store_lanes(&instruction, context, relocations) {
        line_util_log::warn!(
            host_tid:? = std::thread::current().id(), rip:? = rip;
            "fork_verify: stale DATA pointer detected in an SSE store's xmm source, lane translated"
        );
    }

    if matches!(
        instruction.mnemonic(),
        iced_x86::Mnemonic::Mov | iced_x86::Mnemonic::Movzx | iced_x86::Mnemonic::Movsx
    ) && instruction.op_count() == 2
        && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Register
        && qualifying_gpr(instruction.op0_register()).is_some()
        && let Some(src_reg) = qualifying_gpr(instruction.op1_register())
        && let Some(value) = register_value(src_reg, context)
        && relocations.is_in_source(value)
        && value.is_multiple_of(MIN_POINTER_ALIGN)
        && let Some(translated) = relocations.translate(value)
    {
        line_util_log::warn!(
            rip:? = rip, mnemonic:? = instruction.mnemonic();
            "fork_verify: stale CODE/DATA pointer detected in register-to-register move, translating source register and retrying"
        );
        write_register_value(src_reg, translated, context);
        return StepOutcome::Continue;
    }

    if instruction.mnemonic() == iced_x86::Mnemonic::Lea
        && instruction.op_count() == 2
        && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Memory
        && qualifying_gpr(instruction.op0_register()).is_some()
        && let base_reg = instruction.memory_base()
        && !matches!(base_reg, Register::None | Register::RIP | Register::EIP)
        && let Some(base_value) = register_value(base_reg, context)
        && relocations.is_in_source(base_value)
        && base_value.is_multiple_of(MIN_POINTER_ALIGN)
        && let Some(translated_base) = relocations.translate(base_value)
    {
        line_util_log::warn!(
            rip:? = rip, base_value:? = base_value, translated_base:? = translated_base;
            "fork_verify: stale CODE/DATA pointer detected as lea base register, translating and retrying"
        );
        write_register_value(base_reg, translated_base, context);
        return StepOutcome::Continue;
    }

    let Some(address) = memory_write_address(&instruction, context) else {
        if let Some(read_address) = explicit_memory_operand_address(&instruction, context)
            && relocations.is_in_source(read_address)
        {
            let stale_value = register_value(instruction.memory_base(), context)
                .filter(|v| relocations.is_in_source(*v))
                .or_else(|| {
                    register_value(instruction.memory_index(), context)
                        .filter(|v| relocations.is_in_source(*v))
                });
            if translate_memory_operand_registers(&instruction, context, relocations) {
                line_util_log::warn!(
                    rip:? = rip, address:? = read_address, mnemonic:? = instruction.mnemonic();
                    "fork_verify: stale DATA pointer read detected, translating base/index register(s) and retrying"
                );
                if let Some(stale_value) = stale_value
                    && let Some(chain) = tls.fork_verify_last_load.get()
                    && chain.current_value() == stale_value
                    && relocations.is_in_destination(chain.load_address)
                    && !relocations.is_in_destination_heap_range(chain.load_address)
                    && (chain.offset == 0 || chain.loaded_value.is_multiple_of(MIN_POINTER_ALIGN))
                    && let Some(translated) = relocations.translate(chain.loaded_value)
                {
                    line_util_log::warn!(
                        rip:? = rip, load_address:? = chain.load_address, stale_value:? = chain.loaded_value,
                        translated:? = translated, mnemonic:? = instruction.mnemonic();
                        "fork_verify: stale DATA pointer previously loaded from memory slot (through zero or more constant-offset hops), patching slot in place"
                    );
                    write_usize_fault_tolerant(chain.load_address, translated);
                }
                return StepOutcome::Continue;
            }
        }

        if matches!(instruction.memory_base(), Register::RSP | Register::RBP)
            && instruction.memory_index() == Register::None
            && let Some(read_address) = explicit_memory_operand_address(&instruction, context)
            && !relocations.is_in_source(read_address)
            && let Some(loaded_value) = read_usize_fault_tolerant(read_address)
            && loaded_value.is_multiple_of(MIN_POINTER_ALIGN)
            && relocations.is_in_source(loaded_value)
            && let Some(translated) = relocations.translate(loaded_value)
        {
            line_util_log::warn!(
                rip:? = rip, read_address:? = read_address, stale_value:? = loaded_value,
                translated:? = translated, mnemonic:? = instruction.mnemonic();
                "fork_verify: stack slot holding a stale DATA pointer detected on read, patching slot in place"
            );
            write_usize_fault_tolerant(read_address, translated);
            return StepOutcome::Continue;
        }

        advance_last_load(tls, &instruction, context, relocations);
        return StepOutcome::Continue;
    };

    if relocations.is_in_source(address) {
        if translate_memory_operand_registers(&instruction, context, relocations) {
            line_util_log::warn!(
                rip:? = rip, address:? = address, mnemonic:? = instruction.mnemonic();
                "fork_verify: stale DATA pointer detected, translating base/index register(s) and retrying"
            );
            return StepOutcome::Continue;
        }
        line_util_log::warn!(
            rip:? = rip, address:? = address, mnemonic:? = instruction.mnemonic();
            "fork_verify: stale DATA pointer write detected"
        );
        return StepOutcome::StalePointer {
            address,
            is_write: true,
        };
    }

    if (instruction.is_call_near_indirect() || instruction.is_jmp_near_indirect())
        && let Some(load_address) = explicit_memory_operand_address(&instruction, context)
        && relocations.is_in_destination(load_address)
        && !relocations.is_in_destination_heap_range(load_address)
        && let Some(stale_value) = read_usize_fault_tolerant(load_address)
        && stale_value.is_multiple_of(MIN_POINTER_ALIGN)
        && let Some(translated) = relocations.translate(stale_value)
    {
        line_util_log::warn!(
            host_tid:? = std::thread::current().id(),
            rip:? = rip, load_address:? = load_address, stale_value:? = stale_value,
            translated:? = translated, mnemonic:? = instruction.mnemonic();
            "fork_verify: stale CODE pointer in indirect call/jmp target slot detected, patching slot in place"
        );
        write_usize_fault_tolerant(load_address, translated);
    }

    if (instruction.is_call_near_indirect() || instruction.is_jmp_near_indirect())
        && explicit_memory_operand_address(&instruction, context).is_none()
        && instruction.op0_kind() == OpKind::Register
        && let Some(target_value) = register_value(instruction.op0_register(), context)
        && let Some(chain) = tls.fork_verify_last_load.get()
        && chain.current_value() == target_value
        && relocations.is_in_source(target_value)
        && relocations.is_in_destination(chain.load_address)
        && !relocations.is_in_destination_heap_range(chain.load_address)
        && let Some(translated) = relocations.translate(chain.loaded_value)
    {
        line_util_log::warn!(
            rip:? = rip, load_address:? = chain.load_address, stale_value:? = chain.loaded_value,
            translated:? = translated, mnemonic:? = instruction.mnemonic();
            "fork_verify: stale CODE pointer previously loaded from memory slot (through zero or more constant-offset hops) into register, patching slot in place"
        );
        write_usize_fault_tolerant(chain.load_address, translated);
    }

    advance_last_load(tls, &instruction, context, relocations);

    StepOutcome::Continue
}

fn translate_memory_operand_registers(
    instruction: &Instruction,
    context: &mut CONTEXT,
    relocations: &line::mm::AddressRelocations,
) -> bool {
    let mut translated_any = false;
    for i in 0..instruction.op_count() {
        if instruction.op_kind(i) != OpKind::Memory {
            continue;
        }
        for reg in [instruction.memory_base(), instruction.memory_index()] {
            if matches!(reg, Register::None | Register::RIP | Register::EIP) {
                continue;
            }
            let Some(value) = register_value(reg, context) else {
                continue;
            };
            let Some(translated) = relocations.translate(value) else {
                continue;
            };
            if translated == value {
                continue;
            }
            write_register_value(reg, translated, context);
            translated_any = true;
        }
    }
    translated_any
}

fn write_register_value(register: Register, value: usize, context: &mut CONTEXT) {
    let full = register.full_register();
    #[allow(clippy::cast_possible_truncation)]
    let value = value as u64;
    match full {
        Register::RAX => context.Rax = value,
        Register::RBX => context.Rbx = value,
        Register::RCX => context.Rcx = value,
        Register::RDX => context.Rdx = value,
        Register::RSI => context.Rsi = value,
        Register::RDI => context.Rdi = value,
        Register::RBP => context.Rbp = value,
        Register::RSP => context.Rsp = value,
        Register::R8 => context.R8 = value,
        Register::R9 => context.R9 = value,
        Register::R10 => context.R10 = value,
        Register::R11 => context.R11 = value,
        Register::R12 => context.R12 = value,
        Register::R13 => context.R13 = value,
        Register::R14 => context.R14 = value,
        Register::R15 => context.R15 = value,
        _ => {}
    }
}

fn xmm_lanes(context: &CONTEXT, index: usize) -> Option<[usize; 2]> {
    if context.ContextFlags & CONTEXT_FLOATING_POINT_AMD64 == 0 {
        return None;
    }
    let registers = unsafe { context.Anonymous.FltSave.XmmRegisters };
    let lane = registers.get(index)?;
    #[allow(
        clippy::cast_sign_loss,
        clippy::cast_possible_truncation,
        reason = "usize is 64 bits on this crate's only target (x86_64 Windows), so u64 and i64 lanes map to usize without loss; the sign is the bit pattern, not a value"
    )]
    Some([lane.Low as usize, lane.High as usize])
}

#[allow(
    clippy::cast_possible_wrap,
    reason = "usize is 64 bits on this crate's only target; the value is written as its bit pattern into the i64 lane"
)]
fn write_xmm_lane(context: &mut CONTEXT, index: usize, lane: usize, value: usize) -> bool {
    if context.ContextFlags & CONTEXT_FLOATING_POINT_AMD64 == 0 {
        return false;
    }
    let target = unsafe {
        let registers = &mut context.Anonymous.FltSave.XmmRegisters;
        match registers.get_mut(index) {
            Some(lane) => lane,
            None => return false,
        }
    };
    if lane == 0 {
        target.Low = value as _;
    } else {
        target.High = value as _;
    }
    true
}

fn translate_stale_xmm_store_lanes(
    instruction: &Instruction,
    context: &mut CONTEXT,
    relocations: &line::mm::AddressRelocations,
) -> bool {
    heal_xmm_store_lanes(instruction, context, |value| {
        if relocations.is_in_source(value) {
            relocations.translate(value)
        } else {
            None
        }
    })
}

fn heal_xmm_store_lanes(
    instruction: &Instruction,
    context: &mut CONTEXT,
    translate: impl Fn(usize) -> Option<usize>,
) -> bool {
    use iced_x86::Mnemonic;
    if instruction.op0_kind() != OpKind::Memory || instruction.op1_kind() != OpKind::Register {
        return false;
    }
    let lane_count = match instruction.mnemonic() {
        Mnemonic::Movups
        | Mnemonic::Movaps
        | Mnemonic::Movdqu
        | Mnemonic::Movdqa
        | Mnemonic::Movupd
        | Mnemonic::Movapd => 2,
        Mnemonic::Movq => 1,
        _ => return false,
    };
    let index = match instruction.op1_register() {
        Register::XMM0 => 0,
        Register::XMM1 => 1,
        Register::XMM2 => 2,
        Register::XMM3 => 3,
        Register::XMM4 => 4,
        Register::XMM5 => 5,
        Register::XMM6 => 6,
        Register::XMM7 => 7,
        Register::XMM8 => 8,
        Register::XMM9 => 9,
        Register::XMM10 => 10,
        Register::XMM11 => 11,
        Register::XMM12 => 12,
        Register::XMM13 => 13,
        Register::XMM14 => 14,
        Register::XMM15 => 15,
        _ => return false,
    };
    let Some(lanes) = xmm_lanes(context, index) else {
        return false;
    };
    let mut healed_any = false;
    for (lane, &value) in lanes.iter().enumerate().take(lane_count) {
        let Some(translated) = translate(value) else {
            continue;
        };
        if translated == value {
            continue;
        }
        healed_any |= write_xmm_lane(context, index, lane, translated);
    }
    healed_any
}

pub(crate) fn read_code_bytes_for_diagnostics(rip: usize, buf: &mut [u8]) -> usize {
    read_code_bytes(rip, buf)
}

fn read_code_bytes(rip: usize, buf: &mut [u8]) -> usize {
    if buf.is_empty() || !is_readable(rip) {
        return 0;
    }
    let page_size = 0x1000usize;
    let to_page_end = page_size - (rip & (page_size - 1));
    let readable = if to_page_end >= buf.len() || is_readable(rip + to_page_end) {
        buf.len()
    } else {
        to_page_end
    };
    unsafe {
        core::ptr::copy_nonoverlapping(rip as *const u8, buf.as_mut_ptr(), readable);
    }
    readable
}

pub(crate) fn is_readable(addr: usize) -> bool {
    readable_and_writable(addr, 1).0
}

pub(crate) fn is_readable_range(addr: usize, len: usize) -> bool {
    readable_and_writable(addr, len).0
}

fn readable_and_writable(addr: usize, len: usize) -> (bool, bool) {
    use windows_sys::Win32::System::Memory as Win32_Memory;
    const NO_ACCESS: u32 = Win32_Memory::PAGE_NOACCESS | Win32_Memory::PAGE_GUARD;
    const WRITABLE: u32 = Win32_Memory::PAGE_READWRITE
        | Win32_Memory::PAGE_WRITECOPY
        | Win32_Memory::PAGE_EXECUTE_READWRITE
        | Win32_Memory::PAGE_EXECUTE_WRITECOPY;

    let mut mbi = Win32_Memory::MEMORY_BASIC_INFORMATION::default();
    let ok = unsafe {
        Win32_Memory::VirtualQuery(
            addr as *const core::ffi::c_void,
            &raw mut mbi,
            core::mem::size_of::<Win32_Memory::MEMORY_BASIC_INFORMATION>(),
        ) != 0
    };
    if !ok || mbi.State != Win32_Memory::MEM_COMMIT {
        return (false, false);
    }
    let region_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
    if addr.saturating_add(len) > region_end {
        return (false, false);
    }
    let is_image = mbi.Type == Win32_Memory::MEM_IMAGE;
    (
        mbi.Protect & NO_ACCESS == 0,
        !is_image && mbi.Protect & WRITABLE != 0,
    )
}

#[must_use]
#[allow(
    dead_code,
    reason = "no caller in this crate at present (rustc dead_code); kept as the single-query primitive measured in the doc comment above"
)]
pub(crate) fn readable_region(addr: usize) -> Option<core::ops::Range<usize>> {
    use windows_sys::Win32::System::Memory as Win32_Memory;
    const NO_ACCESS: u32 = Win32_Memory::PAGE_NOACCESS | Win32_Memory::PAGE_GUARD;

    let mut mbi = Win32_Memory::MEMORY_BASIC_INFORMATION::default();
    let ok = unsafe {
        Win32_Memory::VirtualQuery(
            addr as *const core::ffi::c_void,
            &raw mut mbi,
            core::mem::size_of::<Win32_Memory::MEMORY_BASIC_INFORMATION>(),
        ) != 0
    };
    if !ok || mbi.State != Win32_Memory::MEM_COMMIT || mbi.Protect & NO_ACCESS != 0 {
        return None;
    }
    let start = mbi.BaseAddress as usize;
    let end = start.saturating_add(mbi.RegionSize);
    (start..end).contains(&addr).then_some(start..end)
}

pub(crate) fn region_readability(addr: usize) -> (bool, core::ops::Range<usize>) {
    use windows_sys::Win32::System::Memory as Win32_Memory;
    const NO_ACCESS: u32 = Win32_Memory::PAGE_NOACCESS | Win32_Memory::PAGE_GUARD;
    let mut mbi = Win32_Memory::MEMORY_BASIC_INFORMATION::default();
    let ok = unsafe {
        Win32_Memory::VirtualQuery(
            addr as *const core::ffi::c_void,
            &raw mut mbi,
            core::mem::size_of::<Win32_Memory::MEMORY_BASIC_INFORMATION>(),
        ) != 0
    };
    if !ok {
        return (false, addr..addr + 4096);
    }
    let start = mbi.BaseAddress as usize;
    let end = start.saturating_add(mbi.RegionSize).max(addr + 1);
    let readable = mbi.State == Win32_Memory::MEM_COMMIT && mbi.Protect & NO_ACCESS == 0;
    (readable, start.min(addr)..end)
}

fn memory_write_address(instruction: &Instruction, context: &CONTEXT) -> Option<usize> {
    let mut info_factory = iced_x86::InstructionInfoFactory::new();
    let info = info_factory.info(instruction);
    let writes_memory = info.used_memory().iter().any(|m| {
        matches!(
            m.access(),
            OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        )
    });
    if !writes_memory {
        return None;
    }

    if let Some(address) = explicit_memory_operand_address(instruction, context) {
        return Some(address);
    }

    let used = info.used_memory().first()?;
    if used.base() == Register::RSP || used.base() == Register::RBP {
        #[allow(clippy::cast_possible_truncation)]
        let displacement = used.displacement() as usize;
        return Some(register_value(used.base(), context)?.wrapping_add(displacement));
    }
    None
}

fn explicit_memory_operand_address(instruction: &Instruction, context: &CONTEXT) -> Option<usize> {
    for i in 0..instruction.op_count() {
        if instruction.op_kind(i) != OpKind::Memory {
            continue;
        }
        #[allow(clippy::cast_possible_truncation)]
        let mut address = instruction.memory_displacement64() as usize;
        match instruction.memory_base() {
            Register::None | Register::RIP | Register::EIP => {}
            base => address = address.wrapping_add(register_value(base, context)?),
        }
        if instruction.memory_index() != Register::None {
            let index = register_value(instruction.memory_index(), context)?;
            #[allow(clippy::cast_possible_truncation)]
            let scale = instruction.memory_index_scale() as usize;
            address = address.wrapping_add(index.wrapping_mul(scale));
        }
        return Some(address);
    }
    None
}

fn read_usize_fault_tolerant(addr: usize) -> Option<usize> {
    if !is_readable_range(addr, core::mem::size_of::<usize>()) {
        return None;
    }
    Some(unsafe { core::ptr::read_unaligned(addr as *const usize) })
}

fn write_usize_fault_tolerant(addr: usize, value: usize) {
    use windows_sys::Win32::System::Memory as Win32_Memory;

    const TASK_MIN: usize =
        <crate::WindowsUserland as line::platform::PageManagementProvider<0x1000>>::TASK_ADDR_MIN;
    const TASK_MAX: usize =
        <crate::WindowsUserland as line::platform::PageManagementProvider<0x1000>>::TASK_ADDR_MAX;
    if addr < TASK_MIN || addr.saturating_add(core::mem::size_of::<usize>()) > TASK_MAX {
        line_util_log::warn!(
            addr:% = addr, value:% = value, task_min:% = TASK_MIN, task_max:% = TASK_MAX;
            "fork_verify: refusing to heal an address outside the guest address space"
        );
        return;
    }

    let _guard = crate::VIRTUAL_PROTECT_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let (readable, writable) = readable_and_writable(addr, core::mem::size_of::<usize>());

    if writable {
        unsafe { core::ptr::write_unaligned(addr as *mut usize, value) };
        return;
    }
    if !readable {
        return;
    }
    {
        let mut mbi = Win32_Memory::MEMORY_BASIC_INFORMATION::default();
        let queried = unsafe {
            Win32_Memory::VirtualQuery(
                addr as *const core::ffi::c_void,
                &raw mut mbi,
                core::mem::size_of::<Win32_Memory::MEMORY_BASIC_INFORMATION>(),
            ) != 0
        };
        if queried && mbi.Type == Win32_Memory::MEM_IMAGE {
            line_util_log::warn!(
                addr:% = addr, protect:% = mbi.Protect;
                "fork_verify: refusing to heal inside a loaded module (MEM_IMAGE)"
            );
            return;
        }
    }

    let mut old_protect = 0u32;
    let ok = unsafe {
        Win32_Memory::VirtualProtect(
            addr as *mut core::ffi::c_void,
            core::mem::size_of::<usize>(),
            Win32_Memory::PAGE_EXECUTE_READWRITE,
            &raw mut old_protect,
        ) != 0
    };
    line_util_log::debug!(
        tid:? = std::thread::current().id(),
        addr:% = addr,
        old_protect:% = old_protect,
        ok:% = ok;
        "diag-vprotect: write_usize_fault_tolerant widen"
    );
    if !ok {
        return;
    }
    unsafe { core::ptr::write_unaligned(addr as *mut usize, value) };
    let mut restored = 0u32;
    let restore_ok = unsafe {
        Win32_Memory::VirtualProtect(
            addr as *mut core::ffi::c_void,
            core::mem::size_of::<usize>(),
            old_protect,
            &raw mut restored,
        ) != 0
    };
    line_util_log::debug!(
        tid:? = std::thread::current().id(),
        addr:% = addr,
        restored_to:% = old_protect,
        ok:% = restore_ok;
        "diag-vprotect: write_usize_fault_tolerant restore"
    );
}

fn register_value(register: Register, context: &CONTEXT) -> Option<usize> {
    let full = register.full_register();
    let value = match full {
        Register::RAX => context.Rax,
        Register::RBX => context.Rbx,
        Register::RCX => context.Rcx,
        Register::RDX => context.Rdx,
        Register::RSI => context.Rsi,
        Register::RDI => context.Rdi,
        Register::RBP => context.Rbp,
        Register::RSP => context.Rsp,
        Register::R8 => context.R8,
        Register::R9 => context.R9,
        Register::R10 => context.R10,
        Register::R11 => context.R11,
        Register::R12 => context.R12,
        Register::R13 => context.R13,
        Register::R14 => context.R14,
        Register::R15 => context.R15,
        _ => return None,
    };
    #[allow(clippy::cast_possible_truncation)]
    if register.size() == 4 {
        Some((value as u32) as usize)
    } else {
        Some(value as usize)
    }
}

pub(crate) fn access_violation_record(
    template: &EXCEPTION_RECORD,
    address: usize,
    is_write: bool,
) -> EXCEPTION_RECORD {
    let mut record = *template;
    record.ExceptionCode = Win32_Foundation::EXCEPTION_ACCESS_VIOLATION;
    record.NumberParameters = 2;
    record.ExceptionInformation[0] = usize::from(is_write);
    record.ExceptionInformation[1] = address;
    record
}

pub(crate) fn begin(
    relocations: alloc::sync::Arc<line::mm::AddressRelocations>,
    sigreturn_trampoline: usize,
) {
    line_util_log::debug!(
        tid:? = std::thread::current().id(),
        win_tid:% = unsafe { windows_sys::Win32::System::Threading::GetCurrentThreadId() },
        range_count:% = relocations.ranges().len();
        "diag-fv-lifecycle: begin"
    );
    if let Some(tls) = crate::get_tls_ptr() {
        let tls = unsafe { &*tls };
        let armed = !relocations.is_identity();
        line_util_log::debug!(
            host_tid:? = std::thread::current().id(), identity:? = relocations.is_identity(), armed:? = armed;
            "fork_verify: begin"
        );
        if armed {
            tls.fork_verify_step_count.set(0);
            tls.fork_verify_av_heal_count.set(0);
            tls.fork_verify_step_rip_repeat.set(None);
            FORK_VERIFY_EPOCH.with(|e| e.set(FORK_VERIFY_GENERATION.with(core::cell::Cell::get)));
            FORK_VERIFY_SIGRETURN_TRAMPOLINE.with(|t| t.set(sigreturn_trampoline));
            *tls.fork_verify.borrow_mut() = Some(relocations);
        }
    }
}

pub(crate) fn end() {
    FORK_VERIFY_GENERATION.with(|g| g.set(g.get().wrapping_add(1)));
    FORK_VERIFY_SIGRETURN_TRAMPOLINE.with(|t| t.set(0));
    if let Some(tls) = crate::get_tls_ptr() {
        let tls = unsafe { &*tls };
        if let Ok(mut slot) = tls.fork_verify.try_borrow_mut() {
            let had_map = slot.is_some();
            let range_count = slot.as_ref().map_or(0, |r| r.ranges().len());
            line_util_log::debug!(
                tid:? = std::thread::current().id(),
                had_map:% = had_map,
                range_count:% = range_count;
                "diag-fv-lifecycle: end (cleared)"
            );
            *slot = None;
        } else {
            line_util_log::debug!(
                tid:? = std::thread::current().id();
                "diag-fv-lifecycle: end (SKIPPED clear -- already borrowed, map left live)"
            );
        }
    }
}

#[cfg(test)]
mod xmm_store_heal_tests {
    use super::{CONTEXT, CONTEXT_FLOATING_POINT_AMD64, heal_xmm_store_lanes};
    use iced_x86::{Decoder, DecoderOptions, Instruction};

    const PARENT: usize = 0x1a0_3639_a6a0;
    const CHILD: usize = 0x15a_faed_a6a0;
    const NON_POINTER: usize = 0x1122_3344_5566_7788;

    fn decode(code: &[u8]) -> Instruction {
        let mut decoder = Decoder::with_ip(64, code, 0x1000, DecoderOptions::NONE);
        let instruction = decoder.decode();
        assert!(!instruction.is_invalid(), "test code must assemble");
        instruction
    }

    #[allow(
        clippy::cast_possible_wrap,
        reason = "test fixture: usize is 64 bits on this target and the values are written as bit patterns"
    )]
    fn context_with_xmm0(low: usize, high: usize) -> CONTEXT {
        let mut context: CONTEXT = unsafe { core::mem::zeroed() };
        context.ContextFlags = CONTEXT_FLOATING_POINT_AMD64;
        unsafe {
            context.Anonymous.FltSave.XmmRegisters[0].Low = low as _;
            context.Anonymous.FltSave.XmmRegisters[0].High = high as _;
        }
        context
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "test fixture: usize is 64 bits on this target, so the u64/i64 lanes fit exactly"
    )]
    fn xmm0(context: &CONTEXT) -> [usize; 2] {
        let low = unsafe { context.Anonymous.FltSave.XmmRegisters[0].Low } as usize;
        #[allow(clippy::cast_sign_loss)]
        let high = unsafe { context.Anonymous.FltSave.XmmRegisters[0].High } as usize;
        [low, high]
    }

    fn translate_parent_to_child(value: usize) -> Option<usize> {
        (value == PARENT).then_some(CHILD)
    }

    #[test]
    fn a_16_byte_store_translates_both_lanes() {
        let instruction = decode(&[0x0f, 0x11, 0x06]);
        let mut context = context_with_xmm0(PARENT, PARENT);

        assert!(heal_xmm_store_lanes(
            &instruction,
            &mut context,
            translate_parent_to_child
        ));
        assert_eq!(xmm0(&context), [CHILD, CHILD]);
    }

    #[test]
    fn an_8_byte_store_translates_only_the_low_lane() {
        let instruction = decode(&[0x66, 0x0f, 0xd6, 0x06]);
        let mut context = context_with_xmm0(PARENT, PARENT);

        assert!(heal_xmm_store_lanes(
            &instruction,
            &mut context,
            translate_parent_to_child
        ));
        assert_eq!(xmm0(&context), [CHILD, PARENT]);
    }

    #[test]
    fn a_non_pointer_lane_is_never_rewritten() {
        let instruction = decode(&[0x0f, 0x11, 0x06]);
        let mut context = context_with_xmm0(NON_POINTER, NON_POINTER);

        assert!(!heal_xmm_store_lanes(
            &instruction,
            &mut context,
            translate_parent_to_child
        ));
        assert_eq!(xmm0(&context), [NON_POINTER, NON_POINTER]);
    }

    #[test]
    fn a_policy_that_translates_nothing_leaves_the_stale_pointer_alone() {
        let instruction = decode(&[0x0f, 0x11, 0x06]);
        let mut context = context_with_xmm0(PARENT, PARENT);

        assert!(!heal_xmm_store_lanes(&instruction, &mut context, |_| None));
        assert_eq!(xmm0(&context), [PARENT, PARENT]);
    }

    #[test]
    fn an_identity_translation_is_not_counted_as_a_heal() {
        let instruction = decode(&[0x0f, 0x11, 0x06]);
        let mut context = context_with_xmm0(PARENT, PARENT);

        assert!(!heal_xmm_store_lanes(&instruction, &mut context, Some));
        assert_eq!(xmm0(&context), [PARENT, PARENT]);
    }

    #[test]
    fn a_general_purpose_store_is_not_touched() {
        let instruction = decode(&[0x48, 0x89, 0x06]);
        let mut context = context_with_xmm0(PARENT, PARENT);

        assert!(!heal_xmm_store_lanes(
            &instruction,
            &mut context,
            translate_parent_to_child
        ));
        assert_eq!(xmm0(&context), [PARENT, PARENT]);
    }

    #[test]
    fn a_context_without_floating_point_state_is_left_untouched() {
        let instruction = decode(&[0x0f, 0x11, 0x06]);
        let mut context = context_with_xmm0(PARENT, PARENT);
        context.ContextFlags = 0;

        assert!(!heal_xmm_store_lanes(
            &instruction,
            &mut context,
            translate_parent_to_child
        ));
        context.ContextFlags = CONTEXT_FLOATING_POINT_AMD64;
        assert_eq!(xmm0(&context), [PARENT, PARENT]);
    }
}
