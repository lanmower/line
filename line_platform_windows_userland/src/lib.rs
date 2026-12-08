#![cfg(all(target_os = "windows", target_arch = "x86_64"))]

mod fork_verify;
mod idle_trim;
mod lazy_file_map;
pub mod lazy_fork_commit;
pub use lazy_file_map::{
    adopt_from_file as adopt_inherited_lazy_file_maps, register_source as register_lazy_file_source,
};
mod net;
pub mod presentation;
mod spill;
pub use spill::prepare_spill_directory;
use spill::{open_spill_file, spill_directory, sysvshm_file_path, write_all_at};
pub mod process_fork;
pub mod xproc_sync;

use core::cell::Cell;
use core::panic;
use core::sync::atomic::{AtomicU32, Ordering};
use core::time::Duration;
use std::cell::RefCell;
use std::os::raw::c_void;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::sync::{Arc, Mutex, OnceLock};

use line::platform::ImmediatelyWokenUp;
use line::platform::UnblockedOrTimedOut;
use line::platform::page_mgmt::{
    AllocationError, CowAllocationError, FixedAddressBehavior, MemoryRegionPermissions,
    SharedMemoryError, SharedMemoryName, SharedObjectKind, SharedRegionCarry,
};
use line::shim::{ContinueOperation, Exception};
use line::utils::TruncateExt as _;
use std::fmt::Write as _;

use windows_sys::Win32::Foundation::{self as Win32_Foundation, FILETIME};
use windows_sys::Win32::{
    Foundation::GetLastError,
    Storage::FileSystem::{CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, OPEN_EXISTING},
    System::Diagnostics::Debug::{
        AddVectoredExceptionHandler, EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_SEARCH,
        EXCEPTION_POINTERS, EXCEPTION_RECORD,
    },
    System::Memory::{
        self as Win32_Memory, CreateFileMappingW, MEM_ADDRESS_REQUIREMENTS, MEM_EXTENDED_PARAMETER,
        MEM_EXTENDED_PARAMETER_0, MapViewOfFile3, MemExtendedParameterAddressRequirements,
        PrefetchVirtualMemory, UnmapViewOfFileEx, VirtualAlloc2, VirtualFree, VirtualProtect,
    },
    System::SystemInformation::{self as Win32_SysInfo, GetSystemTimePreciseAsFileTime},
    System::Threading::{self as Win32_Threading, GetCurrentProcess},
    System::WindowsProgramming::QueryUnbiasedInterruptTimePrecise,
};
use zerocopy::{FromBytes, IntoBytes};

extern crate alloc;

thread_local! {
    static THREAD_FS_BASE: Cell<usize> = const { Cell::new(0) };
    static THREAD_GS_BASE: Cell<usize> = const { Cell::new(0) };
}

pub struct WindowsUserland {
    reserved_pages: alloc::vec::Vec<core::ops::Range<usize>>,
    sys_info: std::sync::RwLock<Win32_SysInfo::SYSTEM_INFO>,
    net_gateway: std::sync::OnceLock<net::NatGateway>,
    console_stdin_reader: std::sync::OnceLock<ConsoleStdinReader>,
    cow_regions: std::sync::RwLock<std::collections::BTreeMap<usize, CowRegionInfo>>,
}

struct CowRegionInfo {
    file_path: std::path::PathBuf,
    file_length: usize,
}

impl core::fmt::Debug for WindowsUserland {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WindowsUserland").finish_non_exhaustive()
    }
}

unsafe impl Send for WindowsUserland {}
unsafe impl Sync for WindowsUserland {}

impl WindowsUserland {
    fn get_thread_fs_base() -> usize {
        THREAD_FS_BASE.get()
    }

    fn set_thread_fs_base(new_base: usize) {
        THREAD_FS_BASE.set(new_base);
        if let Some(tls) = get_tls_ptr() {
            unsafe { &*tls }.guest_fs_base.set(new_base);
        }
        Self::restore_thread_fs_base();
    }

    fn restore_thread_fs_base() {
        unsafe {
            line_common_linux::wrfsbase(THREAD_FS_BASE.get());
        }
    }

    fn init_thread_fs_base() {
        Self::set_thread_fs_base(0);
    }

    fn init_thread_gs_base() {
        let gs_base = unsafe { line_common_linux::rdgsbase() };
        THREAD_GS_BASE.set(gs_base);
    }

    fn restore_thread_gs_base_if_cleared() {
        let saved = THREAD_GS_BASE.get();
        if saved != 0 && unsafe { line_common_linux::rdgsbase() } == 0 {
            unsafe { line_common_linux::wrgsbase(saved) };
        }
    }
}

#[allow(
    clippy::cast_possible_truncation,
    reason = "usize is 64 bits on every supported Windows target (x86_64 and aarch64)"
)]
#[must_use]
const fn word_as_usize(word: u64) -> usize {
    word as usize
}

#[allow(
    clippy::cast_sign_loss,
    reason = "sign extension is the intended two's-complement value of a status code"
)]
#[unsafe(naked)]
unsafe extern "system" fn vectored_exception_handler_entry(
    exception_info: *mut EXCEPTION_POINTERS,
) -> i32 {
    core::arch::naked_asm!(
        "
        .seh_proc vectored_exception_handler_entry
        .seh_endprologue

        mov     rax, [rcx]
        mov     edx, [rax]

        cmp     edx, {EXCEPTION_ACCESS_VIOLATION}
        je      .Lours
        cmp     edx, {EXCEPTION_SINGLE_STEP}
        je      .Lours
        cmp     edx, {EXCEPTION_ILLEGAL_INSTRUCTION}
        je      .Lours
        cmp     edx, {EXCEPTION_PRIV_INSTRUCTION}
        je      .Lours
        cmp     edx, {EXCEPTION_BREAKPOINT}
        je      .Lours
        mov     eax, {EXCEPTION_CONTINUE_SEARCH}
        ret

    .Lours:
        mov     r8d, DWORD PTR [rip + {TLS_INDEX}]
        mov     r8, QWORD PTR gs:[r8 * 8 + {TEB_TLS_SLOTS_OFFSET}]
        test    r8, r8
        je      .Lsearch

        cmp     edx, {EXCEPTION_ACCESS_VIOLATION}
        jne     .Lswap

        rdfsbase r9
        test    r9, r9
        jne     .Lswap

        mov     r10, [rcx + 8]
        mov     r11, [r10 + {CONTEXT_RIP}]
        test    r11, r11
        je      .Lswap

        mov     rax, QWORD PTR [r8 + {GUEST_FS_BASE}]
        test    rax, rax
        je      .Lswap

        wrfsbase rax
        mov     eax, {EXCEPTION_CONTINUE_EXECUTION}
        ret

    .Lswap:
        mov     r11, QWORD PTR [r8 + {HOST_SP}]
        test    r11, r11
        je      .Lcall_here_startup

        mov     r9d, DWORD PTR [r8 + {VEH_DEPTH}]
        cmp     r9d, {VEH_DEPTH_CAP}
        jae     .Lsearch
        inc     DWORD PTR [r8 + {VEH_DEPTH}]
        imul    r9d, r9d, {VEH_FRAME_STRIDE}
        mov     r9d, r9d

        mov     r10, rsp
        mov     rax, rbp
        mov     rbp, QWORD PTR [r8 + {HOST_BP}]
        sub     r11, r9
        lea     rsp, [r11 - {VEH_FRAME_STRIDE}]
        mov     QWORD PTR [rsp + 32], r10
        mov     QWORD PTR [rsp + 40], rax
        mov     QWORD PTR [rsp + 48], r8

        call    {vectored_exception_handler}

        mov     r8,  QWORD PTR [rsp + 48]
        mov     r10, QWORD PTR [rsp + 32]
        mov     r9,  QWORD PTR [rsp + 40]
        mov     rsp, r10
        mov     rbp, r9
        dec     DWORD PTR [r8 + {VEH_DEPTH}]
        ret

    .Lcall_here_startup:
        jmp     {vectored_exception_handler}

    .Lsearch:
        lock inc QWORD PTR [rip + {LSEARCH_COUNT}]
        mov     eax, {EXCEPTION_CONTINUE_SEARCH}
        ret
        .seh_endproc
        ",
        LSEARCH_COUNT = sym LSEARCH_EXIT_COUNT,
        EXCEPTION_ACCESS_VIOLATION = const Win32_Foundation::EXCEPTION_ACCESS_VIOLATION,
        EXCEPTION_SINGLE_STEP = const Win32_Foundation::EXCEPTION_SINGLE_STEP,
        EXCEPTION_ILLEGAL_INSTRUCTION = const Win32_Foundation::EXCEPTION_ILLEGAL_INSTRUCTION,
        EXCEPTION_PRIV_INSTRUCTION = const 0xC000_0096_u32.cast_signed(),
        EXCEPTION_BREAKPOINT = const Win32_Foundation::EXCEPTION_BREAKPOINT,
        EXCEPTION_CONTINUE_EXECUTION = const EXCEPTION_CONTINUE_EXECUTION,
        EXCEPTION_CONTINUE_SEARCH = const EXCEPTION_CONTINUE_SEARCH,
        CONTEXT_RIP = const core::mem::offset_of!(
            windows_sys::Win32::System::Diagnostics::Debug::CONTEXT,
            Rip
        ),
        TLS_INDEX = sym TLS_INDEX,
        TEB_TLS_SLOTS_OFFSET = const 5248,
        GUEST_FS_BASE = const core::mem::offset_of!(TlsState, guest_fs_base),
        HOST_SP = const core::mem::offset_of!(TlsState, host_sp),
        HOST_BP = const core::mem::offset_of!(TlsState, host_bp),
        VEH_DEPTH = const core::mem::offset_of!(TlsState, veh_depth),
        VEH_DEPTH_CAP = const VEH_DEPTH_CAP,
        VEH_FRAME_STRIDE = const VEH_FRAME_STRIDE,
        vectored_exception_handler = sym vectored_exception_handler,
    );
}

fn faulting_instruction_has_fs_override(rip: usize) -> bool {
    let mut buf = [0u8; 4];
    let n = fork_verify::read_code_bytes_for_diagnostics(rip, &mut buf);
    buf[..n].contains(&0x64)
}

struct VehFrameCanaryGuard {
    addr: *mut u64,
}

const VEH_FRAME_CANARY: u64 = 0x5645_4843_414e_4152;

impl VehFrameCanaryGuard {
    fn new(host_sp: *mut u128, depth: u32) -> Option<Self> {
        if depth == 0 {
            return None;
        }
        let next_floor = (host_sp as usize)
            .wrapping_sub((depth as usize + 1).wrapping_mul(VEH_FRAME_STRIDE as usize));
        let addr = next_floor.wrapping_add(64) as *mut u64;
        unsafe {
            let commit_page = addr.cast::<u8>().map_addr(|a| a & !0xFFF);
            let _ = Win32_Memory::VirtualAlloc(
                commit_page.cast(),
                4096,
                Win32_Memory::MEM_COMMIT,
                Win32_Memory::PAGE_READWRITE,
            );
            addr.write_volatile(VEH_FRAME_CANARY);
        }
        Some(Self { addr })
    }
}

impl Drop for VehFrameCanaryGuard {
    fn drop(&mut self) {
        let value = unsafe { self.addr.read_volatile() };
        if value != VEH_FRAME_CANARY {
            unsafe {
                windows_sys::Win32::System::Diagnostics::Debug::RaiseFailFastException(
                    core::ptr::null(),
                    core::ptr::null(),
                    0,
                );
            }
        }
    }
}

unsafe extern "system" fn vectored_exception_handler(
    exception_info: *mut EXCEPTION_POINTERS,
) -> i32 {
    if unsafe { (*(*exception_info).ExceptionRecord).ExceptionCode }
        == 0xC000_0409_u32.cast_signed()
    {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    WindowsUserland::restore_thread_gs_base_if_cleared();

    let _veh_frame_canary_guard = get_tls_ptr().and_then(|p| {
        let tls = unsafe { &*p };
        VehFrameCanaryGuard::new(tls.host_sp.get(), tls.veh_depth.get())
    });

    let Some(tls) = get_tls_ptr() else {
        return EXCEPTION_CONTINUE_SEARCH;
    };
    let tls = unsafe { &*tls };
    let (info, exception_record, context);
    unsafe {
        info = *exception_info;
        exception_record = &*info.ExceptionRecord;
        context = &mut *info.ContextRecord;
    }

    let context_snapshot: windows_sys::Win32::System::Diagnostics::Debug::CONTEXT = *context;

    if !tls.is_in_guest.get() {
        if exception_record.ExceptionCode == Win32_Foundation::EXCEPTION_ACCESS_VIOLATION
            && unsafe { line_common_linux::rdfsbase() } == 0
            && context_snapshot.Rip != 0
            && faulting_instruction_has_fs_override(context_snapshot.Rip.trunc())
        {
            let saved = WindowsUserland::get_thread_fs_base();
            if saved != 0 {
                for _ in 0..8 {
                    unsafe { line_common_linux::wrfsbase(saved) };
                    if unsafe { line_common_linux::rdfsbase() } == saved {
                        break;
                    }
                }
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }

        if exception_record.ExceptionCode == Win32_Foundation::EXCEPTION_ACCESS_VIOLATION
            && let Some(recover) =
                line::mm::exception_table::search_exception_tables(context_snapshot.Rip.trunc())
        {
            let saved_for_recover = WindowsUserland::get_thread_fs_base();
            if saved_for_recover != 0 && unsafe { line_common_linux::rdfsbase() } == 0 {
                for _ in 0..8 {
                    unsafe { line_common_linux::wrfsbase(saved_for_recover) };
                    if unsafe { line_common_linux::rdfsbase() } == saved_for_recover {
                        break;
                    }
                }
            }
            context.Rip = recover as u64;
            return EXCEPTION_CONTINUE_EXECUTION;
        } else {
            if exception_record.ExceptionCode == Win32_Foundation::EXCEPTION_ACCESS_VIOLATION {
                thread_local! {
                    static LAST_UNRECOV_AV: core::cell::Cell<(u64, u32)> =
                        const { core::cell::Cell::new((0, 0)) };
                }
                const MAX_REPEATED_UNRECOV_AV: u32 = 64;
                let (last_rip, repeat_count) = LAST_UNRECOV_AV.get();
                let repeat_count = if last_rip == context_snapshot.Rip {
                    repeat_count + 1
                } else {
                    1
                };
                LAST_UNRECOV_AV.set((context_snapshot.Rip, repeat_count));
                if repeat_count > MAX_REPEATED_UNRECOV_AV {
                    FAULT_TERMINATE_ARMED_TICK.fetch_add(1, Ordering::SeqCst);
                    process_fork::mark_fault_terminate_armed();
                    unsafe {
                        windows_sys::Win32::System::Threading::TerminateProcess(
                            windows_sys::Win32::System::Threading::GetCurrentProcess(),
                            1,
                        );
                    }
                }
            }
            FAULT_TERMINATE_ARMED_TICK.fetch_add(1, Ordering::SeqCst);
            process_fork::mark_fault_terminate_armed();
            unsafe {
                windows_sys::Win32::System::Diagnostics::Debug::RaiseFailFastException(
                    core::ptr::from_ref(exception_record),
                    core::ptr::from_ref(context),
                    0,
                );
            }
            return EXCEPTION_CONTINUE_SEARCH;
        }
    }

    if exception_record.ExceptionCode == Win32_Foundation::EXCEPTION_ACCESS_VIOLATION
        && unsafe { line_common_linux::rdfsbase() } == 0
        && context_snapshot.Rip != 0
        && faulting_instruction_has_fs_override(context_snapshot.Rip.trunc())
    {
        let saved = WindowsUserland::get_thread_fs_base();
        if saved != 0 {
            for _ in 0..8 {
                unsafe { line_common_linux::wrfsbase(saved) };
                if unsafe { line_common_linux::rdfsbase() } == saved {
                    break;
                }
            }
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    if unsafe { line_common_linux::rdfsbase() } == 0 {
        let saved = WindowsUserland::get_thread_fs_base();
        if saved != 0 {
            unsafe { line_common_linux::wrfsbase(saved) };
        }
    }

    let _fork_verify_heal_guard = lock_fork_verify_heal_reentrant();

    if exception_record.ExceptionCode == Win32_Foundation::EXCEPTION_ACCESS_VIOLATION
        && fork_verify::is_verifying(tls)
    {
        const AV_RIP_LIVELOCK_THRESHOLD: u32 = 8;
        const AV_HEAL_LOG_SAMPLE_STRIDE: u32 = 8192;
        #[allow(clippy::cast_possible_truncation)]
        let rip = context_snapshot.Rip as usize;
        if tls.fork_verify_av_heal_count.get() >= fork_verify::MAX_AV_PATH_HEALS {
            line_util_log::warn!(
                host_pid:? = std::process::id(),
                thread:? = std::thread::current().id(),
                heals:? = tls.fork_verify_av_heal_count.get(),
                rip:? = rip,
                fault_addr:? = exception_record.ExceptionInformation[1];
                "fork_verify: AV-path heal budget exhausted, ending verification so this fault dispatches normally"
            );
            *tls.fork_verify.borrow_mut() = None;
        }
        let prior_repeat = tls.fork_verify_av_rip_repeat.get();
        let skip_shallow_heal = matches!(
            prior_repeat,
            Some((prev_rip, _, count)) if prev_rip == rip && count >= AV_RIP_LIVELOCK_THRESHOLD
        );
        if !skip_shallow_heal
            && let Some(translated_rip) = fork_verify::translate_stale_source_rip(tls, rip, context)
        {
            let next_count = match prior_repeat {
                Some((prev_rip, prev_translated, count))
                    if prev_rip == rip && prev_translated == translated_rip =>
                {
                    count + 1
                }
                _ => 1,
            };
            tls.fork_verify_av_rip_repeat
                .set(Some((rip, translated_rip, next_count)));
            line_util_log::warn!(
                rip:? = rip,
                translated_rip:? = translated_rip,
                fault_addr:? = exception_record.ExceptionInformation[1],
                repeat:? = next_count;
                "fork_verify: stale CODE pointer detected via raw access violation (no #DB delivered), translating and resuming"
            );
            #[allow(clippy::cast_possible_truncation)]
            {
                context.Rip = translated_rip as u64;
            }
            tls.fork_verify_av_heal_count
                .set(tls.fork_verify_av_heal_count.get() + 1);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if skip_shallow_heal {
            let (_, prev_translated, count) = prior_repeat.unwrap_or((rip, 0, 0));
            let next_count = count + 1;
            tls.fork_verify_av_rip_repeat
                .set(Some((rip, prev_translated, next_count)));
            if next_count == AV_RIP_LIVELOCK_THRESHOLD + 1
                || next_count % AV_HEAL_LOG_SAMPLE_STRIDE == 0
            {
                line_util_log::warn!(
                    host_pid:? = std::process::id(),
                    thread:? = std::thread::current().id(),
                    rip:? = rip,
                    fault_addr:? = exception_record.ExceptionInformation[1],
                    repeat:? = next_count;
                    "fork_verify: AV-path stale rip livelock detected (same rip repeated), falling through to deeper slot healers"
                );
            }
        }
        if fork_verify::translate_stale_source_memory_operand_registers(tls, rip, context) {
            let occurrences = match tls.fork_verify_av_data_repeat.get() {
                Some((prev_rip, count)) if prev_rip == rip => count + 1,
                _ => 1,
            };
            tls.fork_verify_av_data_repeat.set(Some((rip, occurrences)));
            if occurrences <= 2 || occurrences % u64::from(AV_HEAL_LOG_SAMPLE_STRIDE) == 0 {
                line_util_log::warn!(
                    host_pid:? = std::process::id(),
                    thread:? = std::thread::current().id(),
                    rip:? = rip,
                    fault_addr:? = exception_record.ExceptionInformation[1],
                    repeat:? = occurrences;
                    "fork_verify: stale DATA pointer register detected via raw access violation (no #DB delivered), translating and retrying"
                );
            }
            tls.fork_verify_av_heal_count
                .set(tls.fork_verify_av_heal_count.get() + 1);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if fork_verify::translate_stale_source_indirect_call_target(tls, rip, context) {
            tls.fork_verify_av_heal_count
                .set(tls.fork_verify_av_heal_count.get() + 1);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if fork_verify::translate_stale_source_register_indirect_call_target(tls, rip, context) {
            tls.fork_verify_av_heal_count
                .set(tls.fork_verify_av_heal_count.get() + 1);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    let mut synthesized_record = None;
    if exception_record.ExceptionCode == Win32_Foundation::EXCEPTION_SINGLE_STEP {
        match fork_verify::on_single_step(tls, context) {
            fork_verify::StepOutcome::Continue => {
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            fork_verify::StepOutcome::StalePointer { address, is_write } => {
                synthesized_record = Some(fork_verify::access_violation_record(
                    exception_record,
                    address,
                    is_write,
                ));
            }
        }
    }
    let exception_record: &EXCEPTION_RECORD =
        synthesized_record.as_ref().unwrap_or(exception_record);

    tls.is_in_guest.set(false);

    #[allow(clippy::cast_possible_truncation)]
    let eflags_tf = fork_verify::EFLAGS_TF as u32;
    context.EFlags &= !eflags_tf;

    let regs = unsafe { &mut *tls.guest_context_top.get().wrapping_sub(1) };
    save_guest_context(regs, context);

    const EXC_RECORD_SLOT_SIZE: usize = size_of::<EXCEPTION_RECORD>().next_multiple_of(16);
    const EXC_RECORD_SLOTS: usize = VEH_DEPTH_CAP as usize + 1;
    const _: () = assert!(
        EXC_RECORD_SLOT_SIZE >= size_of::<EXCEPTION_RECORD>(),
        "exception-record slot stride must not be smaller than the record it holds"
    );
    const _: () = assert!(
        EXCEPTION_RECORD_RESERVE - (EXC_RECORD_SLOTS * EXC_RECORD_SLOT_SIZE)
            >= (VEH_DEPTH_CAP as usize + 1) * VEH_FRAME_STRIDE as usize,
        "exception-record slots and the trampoline's per-depth handler frames must not overlap"
    );
    let depth = tls.veh_depth.get() as usize;
    let slot = depth.min(EXC_RECORD_SLOTS.saturating_sub(1));
    #[allow(
        clippy::cast_ptr_alignment,
        reason = "the slot is asserted aligned on the next line before any dereference"
    )]
    let exception_record_ptr = tls
        .host_sp
        .get()
        .cast::<u8>()
        .wrapping_byte_sub(EXCEPTION_RECORD_RESERVE)
        .wrapping_byte_add(slot * EXC_RECORD_SLOT_SIZE)
        .cast::<EXCEPTION_RECORD>();
    assert!(exception_record_ptr.is_aligned());
    unsafe {
        let commit_page = exception_record_ptr
            .cast::<u8>()
            .map_addr(|addr| addr & !0xFFF);
        let _ = windows_sys::Win32::System::Memory::VirtualAlloc(
            commit_page.cast(),
            4096,
            windows_sys::Win32::System::Memory::MEM_COMMIT,
            windows_sys::Win32::System::Memory::PAGE_READWRITE,
        );
    }
    unsafe { exception_record_ptr.write(*exception_record) };

    let _ = run_thread_arch as *const () as usize;

    context.Rip = exception_callback as *const () as usize as u64;
    context.Rsp = tls.host_sp.get() as u64;
    context.Rbp = tls.host_bp.get() as u64;
    context.Rdx = exception_record_ptr as u64;

    EXCEPTION_CONTINUE_EXECUTION
}

fn save_guest_context(
    guest_context: &mut line_common_linux::PtRegs,
    context: &windows_sys::Win32::System::Diagnostics::Debug::CONTEXT,
) {
    let line_common_linux::PtRegs {
        r15,
        r14,
        r13,
        r12,
        rbp,
        rbx,
        r11,
        r10,
        r9,
        r8,
        rax,
        rcx,
        rdx,
        rsi,
        rdi,
        orig_rax,
        rip,
        cs: _,
        eflags,
        rsp,
        ss: _,
    } = guest_context;
    *r15 = context.R15.trunc();
    *r14 = context.R14.trunc();
    *r13 = context.R13.trunc();
    *r12 = context.R12.trunc();
    *rbp = context.Rbp.trunc();
    *rbx = context.Rbx.trunc();
    *r11 = context.R11.trunc();
    *r10 = context.R10.trunc();
    *r9 = context.R9.trunc();
    *r8 = context.R8.trunc();
    *rax = context.Rax.trunc();
    *rcx = context.Rcx.trunc();
    *rdx = context.Rdx.trunc();
    *rsi = context.Rsi.trunc();
    *rdi = context.Rdi.trunc();
    *orig_rax = context.Rax.trunc();
    *rip = context.Rip.trunc();
    *eflags = context.EFlags as usize & !fork_verify::EFLAGS_TF;
    *rsp = context.Rsp.trunc();
}

impl WindowsUserland {
    pub fn new() -> &'static Self {
        const GUEST_THREAD_STACK_SIZE: usize = 32 * 1024 * 1024;
        idle_trim::start();

        let mut sys_info = Win32_SysInfo::SYSTEM_INFO::default();
        Self::get_system_information(&mut sys_info);

        let reserved_pages = Self::read_memory_maps::<4096>();

        unsafe {
            windows_sys::Win32::System::Memory::VirtualAlloc(
                0x0040_0000 as *const core::ffi::c_void,
                0x0100_0000,
                Win32_Memory::MEM_RESERVE,
                Win32_Memory::PAGE_NOACCESS,
            );
        }

        let platform = Self {
            reserved_pages,
            sys_info: std::sync::RwLock::new(sys_info),
            net_gateway: std::sync::OnceLock::new(),
            console_stdin_reader: std::sync::OnceLock::new(),
            cow_regions: std::sync::RwLock::new(std::collections::BTreeMap::new()),
        };

        net::init_published_ports(&platform.net_gateway);

        WindowsUserland::init_thread_fs_base();

        unsafe {
            let _ = AddVectoredExceptionHandler(1, Some(vectored_exception_handler_entry));
        }

        unsafe {
            windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(ctrl_c_handler), 1);
        }

        std::thread::Builder::new()
            .name("line-console-resize-watcher".to_owned())
            .stack_size(GUEST_THREAD_STACK_SIZE)
            .spawn(console_resize_watcher_thread_body)
            .expect("failed to spawn console resize watcher thread");

        std::thread::Builder::new()
            .name("line-fault-terminate-watchdog".to_owned())
            .spawn(fault_terminate_watchdog_thread_body)
            .expect("failed to spawn fault-terminate watchdog thread");

        Box::leak(Box::new(platform))
    }

    pub fn register_cow_region(
        &self,
        data: &'static [u8],
        file_path: impl Into<std::path::PathBuf>,
    ) {
        let start = data.as_ptr() as usize;
        let info = CowRegionInfo {
            file_path: file_path.into(),
            file_length: data.len(),
        };

        let mut regions = self.cow_regions.write().unwrap();
        assert!(
            regions.range(start..start + data.len()).next().is_none(),
            "Attempting to register an overlapping region"
        );
        let old = regions.insert(start, info);
        assert!(old.is_none());
    }

    fn lookup_cow_region(&self, source_data: &'static [u8]) -> Option<(std::path::PathBuf, usize)> {
        let slice_start = source_data.as_ptr() as usize;
        let slice_len = source_data.len();

        let regions = self.cow_regions.read().unwrap();

        if let Some((&region_start, info)) = regions.range(..=slice_start).next_back() {
            let region_end = region_start.checked_add(info.file_length).unwrap();
            let slice_end = slice_start.checked_add(slice_len).unwrap();

            if slice_start >= region_start && slice_end <= region_end {
                return Some((info.file_path.clone(), slice_start - region_start));
            }
        }
        None
    }

    fn as_static(&self) -> &'static Self {
        unsafe { &*core::ptr::from_ref(self) }
    }

    fn read_memory_maps<const ALIGN: usize>() -> alloc::vec::Vec<core::ops::Range<usize>> {
        let mut reserved_pages = alloc::vec::Vec::new();
        let mut address = 0usize;
        let task_addr_max =
            <WindowsUserland as line::platform::PageManagementProvider<ALIGN>>::TASK_ADDR_MAX;

        loop {
            if address >= task_addr_max {
                break;
            }
            let mut mbi = Win32_Memory::MEMORY_BASIC_INFORMATION::default();
            let ok = unsafe {
                Win32_Memory::VirtualQuery(
                    address as *const c_void,
                    &raw mut mbi,
                    core::mem::size_of::<Win32_Memory::MEMORY_BASIC_INFORMATION>(),
                ) != 0
            };
            if !ok {
                break;
            }

            if mbi.State == Win32_Memory::MEM_RESERVE || mbi.State == Win32_Memory::MEM_COMMIT {
                let start = mbi.BaseAddress as usize;
                let end = (start + mbi.RegionSize).min(task_addr_max);
                if start < end {
                    reserved_pages.push(core::ops::Range { start, end });
                }
            }

            address = mbi.BaseAddress as usize + mbi.RegionSize;
            if address == 0 {
                break;
            }
        }

        reserved_pages
    }

    fn get_system_information(sys_info: &mut Win32_SysInfo::SYSTEM_INFO) {
        unsafe {
            Win32_SysInfo::GetSystemInfo(sys_info);
        }
    }

    fn round_up_to_granu(&self, x: usize) -> usize {
        let gran = self.sys_info.read().unwrap().dwAllocationGranularity as usize;
        (x + gran - 1) & !(gran - 1)
    }

    fn round_down_to_granu(&self, x: usize) -> usize {
        let gran = self.sys_info.read().unwrap().dwAllocationGranularity as usize;
        x & !(gran - 1)
    }

    pub fn init_task(&self) -> line_common_linux::TaskParams {
        line_common_linux::TaskParams {
            pid: 1,
            ppid: 0,
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
        }
    }
}

impl line::platform::Provider for WindowsUserland {}

impl line::platform::SignalProvider for WindowsUserland {
    type Signal = line_common_linux::signal::Signal;

    fn take_pending_signals(&self, mut f: impl FnMut(Self::Signal)) {
        let bits = get_tls_ptr().map_or(0, |p| {
            unsafe { &*p }
                .pending_host_signals
                .swap(0, Ordering::SeqCst)
        });
        let sigs = line_common_linux::signal::SigSet::from_u64(u64::from(bits));
        for signal in sigs {
            f(signal);
        }
    }
}

fn ensure_tls_index() {
    static REGISTER_KEY: std::sync::Once = const { std::sync::Once::new() };
    REGISTER_KEY.call_once(|| {
        let index = unsafe { windows_sys::Win32::System::Threading::TlsAlloc() };
        assert!(
            index < 64,
            "no non-extended TLS slots available: {index:#x}"
        );
        TLS_INDEX.store(index, Ordering::Relaxed);
    });
}

pub fn set_current_thread_guest_pid(pid: i32) {
    CURRENT_GUEST_PID.set(Some(pid));
}

pub unsafe fn run_thread(
    shim: impl line::shim::EnterShim<ExecutionContext = line_common_linux::PtRegs>,
    ctx: &mut line_common_linux::PtRegs,
) {
    ensure_tls_index();
    run_thread_inner(&shim, ctx, None);
}

pub unsafe fn run_thread_with_fork_verification(
    shim: impl line::shim::EnterShim<ExecutionContext = line_common_linux::PtRegs>,
    ctx: &mut line_common_linux::PtRegs,
    relocations: Arc<line::mm::AddressRelocations>,
    sigreturn_trampoline: usize,
) {
    ensure_tls_index();
    run_thread_inner(&shim, ctx, Some((relocations, sigreturn_trampoline)));
}

fn run_thread_inner(
    shim: &dyn line::shim::EnterShim<ExecutionContext = line_common_linux::PtRegs>,
    ctx: &mut line_common_linux::PtRegs,
    fork_verify_relocations: Option<(Arc<line::mm::AddressRelocations>, usize)>,
) {
    process_fork::mark_guest_started();
    let tls_state = TlsState::new();
    tls_state
        .guest_context_top
        .set(std::ptr::from_mut(ctx).wrapping_add(1));

    #[cfg(target_arch = "x86_64")]
    ALL_THREAD_STACK_RSPS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(ctx.rsp);
    #[cfg(target_arch = "aarch64")]
    ALL_THREAD_STACK_RSPS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(ctx.sp);

    let mut thread_ctx = ThreadContext {
        shim,
        ctx,
        tls: &tls_state,
    };
    ThreadHandle::run_with_handle(&tls_state, || unsafe {
        if let Some((relocations, sigreturn_trampoline)) = fork_verify_relocations {
            fork_verify::begin(relocations, sigreturn_trampoline);
        }
        run_thread_arch(&mut thread_ctx, &tls_state);
    });
}

static TLS_INDEX: AtomicU32 = AtomicU32::new(u32::MAX);

struct TlsState {
    host_sp: Cell<*mut u128>,
    host_bp: Cell<*mut u128>,
    guest_context_top: Cell<*mut line_common_linux::PtRegs>,
    guest_xmm0_5: Cell<[u128; 6]>,
    guest_fs_base: Cell<usize>,
    scratch: Cell<usize>,
    veh_depth: Cell<u32>,
    is_in_guest: Cell<bool>,
    interrupt: Cell<bool>,
    continue_context:
        Box<std::cell::UnsafeCell<windows_sys::Win32::System::Diagnostics::Debug::CONTEXT>>,
    pending_host_signals: AtomicU32,
    waiting_waker: std::sync::atomic::AtomicPtr<line::event::wait::Waker<WindowsUserland>>,
    has_entered_guest: Cell<bool>,
    fork_verify: RefCell<Option<Arc<line::mm::AddressRelocations>>>,
    fork_verify_step_count: Cell<u64>,
    fork_verify_av_rip_repeat: Cell<Option<(usize, usize, u32)>>,
    fork_verify_av_data_repeat: Cell<Option<(usize, u64)>>,
    fork_verify_av_heal_count: Cell<u64>,
    fork_verify_step_rip_repeat: Cell<Option<(usize, usize, u32)>>,
    fork_verify_last_load: Cell<Option<fork_verify::LastLoad>>,
}

unsafe impl Send for TlsState {}

#[cfg(debug_assertions)]
const EXCEPTION_RECORD_RESERVE: usize = 65536 * 8;
#[cfg(not(debug_assertions))]
const EXCEPTION_RECORD_RESERVE: usize = 65536;

#[cfg(debug_assertions)]
const VEH_FRAME_STRIDE: u32 = 16384 * 8;
#[cfg(not(debug_assertions))]
const VEH_FRAME_STRIDE: u32 = 16384;

const VEH_DEPTH_CAP: u32 = 1;

static LSEARCH_EXIT_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

static FAULT_TERMINATE_ARMED_TICK: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

impl TlsState {
    fn new() -> Self {
        Self {
            host_sp: Cell::new(core::ptr::null_mut()),
            host_bp: Cell::new(core::ptr::null_mut()),
            guest_context_top: core::ptr::null_mut::<line_common_linux::PtRegs>().into(),
            guest_xmm0_5: Cell::new([0; 6]),
            guest_fs_base: Cell::new(0),
            scratch: 0.into(),
            veh_depth: Cell::new(0),
            is_in_guest: false.into(),
            interrupt: false.into(),
            continue_context: Box::default(),
            pending_host_signals: AtomicU32::new(0),
            waiting_waker: std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()),
            has_entered_guest: false.into(),
            fork_verify: RefCell::new(None),
            fork_verify_step_count: Cell::new(0),
            fork_verify_av_rip_repeat: Cell::new(None),
            fork_verify_av_data_repeat: Cell::new(None),
            fork_verify_av_heal_count: Cell::new(0),
            fork_verify_step_rip_repeat: Cell::new(None),
            fork_verify_last_load: Cell::new(None),
        }
    }
}

unsafe fn install_tls(tls: &TlsState) {
    let tls_index = TLS_INDEX.load(Ordering::Relaxed);
    unsafe {
        windows_sys::Win32::System::Threading::TlsSetValue(
            tls_index,
            core::ptr::from_ref(tls).cast(),
        );
    }
}

fn uninstall_tls() {
    let tls_index = TLS_INDEX.load(Ordering::Relaxed);
    unsafe { windows_sys::Win32::System::Threading::TlsSetValue(tls_index, core::ptr::null()) };
}

fn get_tls_ptr() -> Option<*const TlsState> {
    let tls_index = TLS_INDEX.load(Ordering::Relaxed);
    if tls_index == u32::MAX {
        return None;
    }
    let ptr =
        unsafe { windows_sys::Win32::System::Threading::TlsGetValue(tls_index).cast::<TlsState>() };
    if ptr.is_null() {
        return None;
    }
    Some(ptr)
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C-unwind" fn run_thread_arch(thread_ctx: &mut ThreadContext, tls_state: &TlsState) {
    core::arch::naked_asm!(
    "
    .seh_proc run_thread
    push rbp
    .seh_pushreg rbp
    mov rbp, rsp
    .seh_setframe rbp, 0
    push rbx
    .seh_pushreg rbx
    push rdi
    .seh_pushreg rdi
    push rsi
    .seh_pushreg rsi
    push r12
    .seh_pushreg r12
    push r13
    .seh_pushreg r13
    push r14
    .seh_pushreg r14
    push r15
    .seh_pushreg r15
    sub rsp, 168
    .seh_stackalloc 168
    movdqa [rsp + 0*16], xmm6
    .seh_savexmm xmm6, 0*16
    movdqa [rsp + 1*16], xmm7
    .seh_savexmm xmm7, 1*16
    movdqa [rsp + 2*16], xmm8
    .seh_savexmm xmm8, 2*16
    movdqa [rsp + 3*16], xmm9
    .seh_savexmm xmm9, 3*16
    movdqa [rsp + 4*16], xmm10
    .seh_savexmm xmm10, 4*16
    movdqa [rsp + 5*16], xmm11
    .seh_savexmm xmm11, 5*16
    movdqa [rsp + 6*16], xmm12
    .seh_savexmm xmm12, 6*16
    movdqa [rsp + 7*16], xmm13
    .seh_savexmm xmm13, 7*16
    movdqa [rsp + 8*16], xmm14
    .seh_savexmm xmm14, 8*16
    movdqa [rsp + 9*16], xmm15
    .seh_savexmm xmm15, 9*16
    .seh_endprologue

    .equ TEB_TLS_SLOTS_OFFSET, 5248

    push    rcx
    push    rcx

    mov     QWORD PTR [rdx + {HOST_SP}], rsp
    mov     QWORD PTR [rdx + {HOST_BP}], rbp

    call {init_handler}
    jmp .Ldone

    .globl  syscall_callback
syscall_callback:
    mov     r11d, DWORD PTR [rip + {TLS_INDEX}]
    mov     r11, QWORD PTR gs:[r11 * 8 + TEB_TLS_SLOTS_OFFSET]
    mov     QWORD PTR [r11 + {SCRATCH}], rsp
    mov     rsp, QWORD PTR [r11 + {GUEST_CONTEXT_TOP}]

    pushfq
    and     QWORD PTR [rsp], 0xfffffffffffffeff
    popfq
    mov     BYTE PTR [r11 + {IS_IN_GUEST}], 0
    movups  XMMWORD PTR [r11 + {GUEST_XMM0_5} + 0*16], xmm0
    movups  XMMWORD PTR [r11 + {GUEST_XMM0_5} + 1*16], xmm1
    movups  XMMWORD PTR [r11 + {GUEST_XMM0_5} + 2*16], xmm2
    movups  XMMWORD PTR [r11 + {GUEST_XMM0_5} + 3*16], xmm3
    movups  XMMWORD PTR [r11 + {GUEST_XMM0_5} + 4*16], xmm4
    movups  XMMWORD PTR [r11 + {GUEST_XMM0_5} + 5*16], xmm5

    push    0x2b
    push    QWORD PTR [r11 + {SCRATCH}]
    pushfq
    push    0x33
    push    rcx
    push    rax

    push    rdi
    push    rsi
    push    rdx
    push    rcx
    push    -38
    push    r8
    push    r9
    push    r10
    push    [rsp + 88]
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15

    mov     rsp, [r11 + {HOST_SP}]
    mov     rbp, [r11 + {HOST_BP}]

    mov  rcx, QWORD PTR [rsp]
    call {syscall_handler}
    jmp .Ldone

exception_callback:
    mov  rcx, QWORD PTR [rsp]
    call {exception_handler}
    jmp .Ldone

interrupt_callback:
    mov  rcx, QWORD PTR [rsp]
    call {interrupt_handler}
    jmp .Ldone

.Ldone:
    lea  rsp, [rbp - (168 + 56)]
    movdqa xmm6, [rsp + 0*16]
    movdqa xmm7, [rsp + 1*16]
    movdqa xmm8, [rsp + 2*16]
    movdqa xmm9, [rsp + 3*16]
    movdqa xmm10, [rsp + 4*16]
    movdqa xmm11, [rsp + 5*16]
    movdqa xmm12, [rsp + 6*16]
    movdqa xmm13, [rsp + 7*16]
    movdqa xmm14, [rsp + 8*16]
    movdqa xmm15, [rsp + 9*16]
    add rsp, 168
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rsi
    pop  rdi
    pop  rbx
    pop  rbp
    ret
    .seh_endproc
    ",
    init_handler = sym init_handler,
    syscall_handler = sym syscall_handler,
    exception_handler = sym exception_handler,
    interrupt_handler = sym interrupt_handler,
    TLS_INDEX = sym TLS_INDEX,
    HOST_SP = const core::mem::offset_of!(TlsState, host_sp),
    HOST_BP = const core::mem::offset_of!(TlsState, host_bp),
    GUEST_CONTEXT_TOP = const core::mem::offset_of!(TlsState, guest_context_top),
    GUEST_XMM0_5 = const core::mem::offset_of!(TlsState, guest_xmm0_5),
    SCRATCH = const core::mem::offset_of!(TlsState, scratch),
    IS_IN_GUEST = const core::mem::offset_of!(TlsState, is_in_guest),
    );
}

fn guest_context_is_plausible(ctx: &line_common_linux::PtRegs) -> bool {
    use line::platform::PageManagementProvider;
    let task_min = <WindowsUserland as PageManagementProvider<0x1000>>::TASK_ADDR_MIN;
    let task_max = <WindowsUserland as PageManagementProvider<0x1000>>::TASK_ADDR_MAX;
    (task_min..task_max).contains(&ctx.rip) && (task_min..task_max).contains(&ctx.rsp)
}

unsafe extern "C" fn switch_to_guest(ctx: &line_common_linux::PtRegs) -> ! {
    #[unsafe(naked)]
    extern "C" fn switch_to_guest_sysret(ctx: &line_common_linux::PtRegs) -> ! {
        core::arch::naked_asm!(
            "switch_to_guest_start:",
            "mov r15, [rcx + 0x00]",
            "mov r14, [rcx + 0x08]",
            "mov r13, [rcx + 0x10]",
            "mov r12, [rcx + 0x18]",
            "mov rbp, [rcx + 0x20]",
            "mov rbx, [rcx + 0x28]",
            "mov r11, [rcx + 0x30]",
            "mov r10, [rcx + 0x38]",
            "mov r9,  [rcx + 0x40]",
            "mov r8,  [rcx + 0x48]",
            "mov rax, [rcx + 0x50]",
            "mov rdx, [rcx + 0x60]",
            "mov rsi, [rcx + 0x68]",
            "mov rdi, [rcx + 0x70]",
            "push qword ptr [rcx + 0x90]",
            "popfq",
            "mov rsp, [rcx + 0x98]",
            "mov rcx, [rcx + 0x80]",
            "jmp rcx",
            "switch_to_guest_end:",
        );
    }

    fn switch_to_guest_ntcontinue(tls: &TlsState, ctx: &line_common_linux::PtRegs) -> ! {
        use line::utils::ReinterpretSignedExt;
        use windows_sys::Win32::System::Diagnostics::Debug::{
            CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_INTEGER_AMD64,
        };
        #[link(name = "ntdll")]
        unsafe extern "system" {
            fn NtContinue(
                ctx: *const CONTEXT,
                raise_alert: u8,
            ) -> windows_sys::Win32::Foundation::NTSTATUS;
        }
        let win_ctx = tls.continue_context.get();
        unsafe {
            win_ctx.write(CONTEXT {
                ContextFlags: CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64,
                EFlags: (ctx.eflags | fork_verify::entry_eflags_tf(tls)).trunc(),
                Rax: ctx.rax as u64,
                Rcx: ctx.rcx as u64,
                Rdx: ctx.rdx as u64,
                Rbx: ctx.rbx as u64,
                Rsp: ctx.rsp as u64,
                Rbp: ctx.rbp as u64,
                Rsi: ctx.rsi as u64,
                Rdi: ctx.rdi as u64,
                R8: ctx.r8 as u64,
                R9: ctx.r9 as u64,
                R10: ctx.r10 as u64,
                R11: ctx.r11 as u64,
                R12: ctx.r12 as u64,
                R13: ctx.r13 as u64,
                R14: ctx.r14 as u64,
                R15: ctx.r15 as u64,
                Rip: ctx.rip as u64,
                #[allow(
                    clippy::cast_possible_truncation,
                    reason = "segment selectors are always 16-bit values (USER_CS/USER_DS)"
                )]
                SegCs: ctx.cs as u16,
                #[allow(
                    clippy::cast_possible_truncation,
                    reason = "segment selectors are always 16-bit values (USER_CS/USER_DS)"
                )]
                SegSs: ctx.ss as u16,
                ..CONTEXT::default()
            });
        }
        std::sync::atomic::compiler_fence(Ordering::Release);
        tls.is_in_guest.set(true);
        unsafe {
            let status = NtContinue(win_ctx, 0);
            panic!(
                "NtContinue failed: {}",
                std::io::Error::from_raw_os_error(
                    windows_sys::Win32::Foundation::RtlNtStatusToDosError(status)
                        .reinterpret_as_signed(),
                ),
            );
        }
    }

    let tls = unsafe { &*get_tls_ptr().expect("TLS not initialized") };
    assert!(!tls.is_in_guest.get());

    assert!(
        guest_context_is_plausible(ctx),
        "switch_to_guest: refusing to resume with an implausible guest address \
         (rip={:#x} rsp={:#x}) -- this would otherwise jump/switch onto a corrupted value with \
         no further checks",
        ctx.rip,
        ctx.rsp,
    );

    WindowsUserland::restore_thread_fs_base();

    WindowsUserland::restore_thread_gs_base_if_cleared();

    {
        let xmm = tls.guest_xmm0_5.get();
        unsafe {
            core::arch::asm!(
                "movups xmm0, [{p} + 0*16]",
                "movups xmm1, [{p} + 1*16]",
                "movups xmm2, [{p} + 2*16]",
                "movups xmm3, [{p} + 3*16]",
                "movups xmm4, [{p} + 4*16]",
                "movups xmm5, [{p} + 5*16]",
                p = in(reg) xmm.as_ptr(),
                out("xmm0") _, out("xmm1") _, out("xmm2") _,
                out("xmm3") _, out("xmm4") _, out("xmm5") _,
                options(nostack, readonly),
            );
        }
    }

    if ctx.rcx == ctx.rip && tls.has_entered_guest.get() && !fork_verify::is_verifying(tls) {
        tls.is_in_guest.set(true);
        switch_to_guest_sysret(ctx)
    } else {
        tls.has_entered_guest.set(true);
        switch_to_guest_ntcontinue(tls, ctx)
    }
}

fn thread_start(
    init_thread: Box<dyn line::shim::InitThread<ExecutionContext = line_common_linux::PtRegs>>,
    mut ctx: line_common_linux::PtRegs,
    tls_state: TlsState,
) {
    tls_state
        .guest_context_top
        .set(std::ptr::from_mut(&mut ctx).wrapping_add(1));

    ThreadHandle::run_with_handle(&tls_state, || {
        let shim = init_thread.init();

        let mut thread_ctx = ThreadContext {
            shim: shim.as_ref(),
            ctx: &mut ctx,
            tls: &tls_state,
        };
        unsafe { run_thread_arch(&mut thread_ctx, &tls_state) };
    });
}

impl line::platform::ThreadProvider for WindowsUserland {
    type ExecutionContext = line_common_linux::PtRegs;
    type ThreadSpawnError = std::io::Error;
    type ThreadHandle = ThreadHandle;

    unsafe fn spawn_thread(
        &self,
        ctx: &line_common_linux::PtRegs,
        init_thread: Box<dyn line::shim::InitThread<ExecutionContext = line_common_linux::PtRegs>>,
    ) -> Result<(), Self::ThreadSpawnError> {
        const GUEST_THREAD_STACK_SIZE: usize = 32 * 1024 * 1024;
        let ctx = ctx.clone();
        let guest_pid = NEXT_SPAWNED_THREAD_GUEST_PID.take();
        let parent_owner_for_fork = guest_pid.is_some().then(current_claim_owner);
        let tls_state = TlsState::new();
        let thread_name = match guest_pid {
            Some(pid) => alloc::format!("line-guest-pid{pid}"),
            None => "line-guest-thread".to_owned(),
        };
        let _handle = std::thread::Builder::new()
            .name(thread_name)
            .stack_size(GUEST_THREAD_STACK_SIZE)
            .spawn(move || {
                if let Some(pid) = guest_pid {
                    CURRENT_GUEST_PID.set(Some(pid));
                }
                if let Some(parent_owner) = parent_owner_for_fork {
                    reclaim_ranges_for_fork_child(parent_owner);
                }
                thread_start(init_thread, ctx, tls_state);
            })?;

        Ok(())
    }

    fn current_thread(&self) -> Self::ThreadHandle {
        CURRENT_THREAD_HANDLE.with_borrow(|current| {
            current
                .clone()
                .expect("current thread is not managed by Line")
        })
    }

    fn interrupt_thread(&self, thread: &Self::ThreadHandle) {
        CURRENT_THREAD_HANDLE.with_borrow(|current| {
            thread.interrupt(current.as_ref());
        });
    }

    fn run_test_thread<R>(f: impl FnOnce() -> R) -> R {
        ensure_tls_index();
        let tls = TlsState::new();
        ThreadHandle::run_with_handle(&tls, f)
    }

    fn host_debug_tid(&self) -> u64 {
        u64::from(unsafe { windows_sys::Win32::System::Threading::GetCurrentThreadId() })
    }

    fn set_next_spawned_thread_guest_pid(&self, pid: i32) {
        NEXT_SPAWNED_THREAD_GUEST_PID.set(Some(pid));
    }

    fn note_spawned_guest_thread_stack(&self, stack_top: usize) {
        ALL_THREAD_STACK_RSPS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(stack_top);
    }

    fn current_guest_pid(&self) -> Option<i32> {
        CURRENT_GUEST_PID.get()
    }

    fn with_fork_duplicate_claim_owner<R>(&self, child_pid: i32, f: impl FnOnce() -> R) -> R {
        let prior = CURRENT_GUEST_PID.get();
        CURRENT_GUEST_PID.set(Some(child_pid));
        let result = f();
        CURRENT_GUEST_PID.set(prior);
        result
    }
}

impl line::platform::TimerProvider for WindowsUserland {
    type TimerHandle = TimerHandle;
    type Signal = line_common_linux::signal::Signal;

    fn create_timer(
        &self,
        signal: Self::Signal,
    ) -> Result<Self::TimerHandle, line::platform::TimerCreationError> {
        let target = CURRENT_THREAD_HANDLE
            .with_borrow(Clone::clone)
            .expect("create_timer called from a thread not managed by Line");
        let ctx = Box::new(TimerCallbackContext { signal, target });

        let tp_timer = unsafe {
            Win32_Threading::CreateThreadpoolTimer(
                Some(threadpool_timer_callback),
                &raw const *ctx as *mut c_void,
                std::ptr::null(),
            )
        };
        assert!(
            tp_timer != 0,
            "CreateThreadpoolTimer failed: {}",
            std::io::Error::last_os_error()
        );
        Ok(TimerHandle {
            tp_timer,
            _ctx: ctx,
        })
    }
}

pub struct TimerHandle {
    tp_timer: Win32_Threading::PTP_TIMER,
    _ctx: Box<TimerCallbackContext>,
}

impl Drop for TimerHandle {
    fn drop(&mut self) {
        unsafe {
            Win32_Threading::SetThreadpoolTimer(self.tp_timer, std::ptr::null(), 0, 0);
            Win32_Threading::WaitForThreadpoolTimerCallbacks(self.tp_timer, 1);
            Win32_Threading::CloseThreadpoolTimer(self.tp_timer);
        }
    }
}

impl line::platform::TimerHandle for TimerHandle {
    fn set_timer(&self, duration: core::time::Duration) {
        if duration.is_zero() {
            unsafe {
                Win32_Threading::SetThreadpoolTimer(self.tp_timer, std::ptr::null(), 0, 0);
            }
            return;
        }

        let due_time_100ns: i64 = {
            let intervals = duration.as_nanos() / 100;
            -(i64::try_from(intervals).unwrap_or(i64::MAX))
        };
        let due_time = FILETIME {
            dwLowDateTime: due_time_100ns.cast_unsigned().trunc(),
            dwHighDateTime: (due_time_100ns >> 32).cast_unsigned().trunc(),
        };

        unsafe {
            Win32_Threading::SetThreadpoolTimer(self.tp_timer, &raw const due_time, 0, 0);
        }
    }
}

struct TimerCallbackContext {
    signal: line_common_linux::signal::Signal,
    target: ThreadHandle,
}

unsafe extern "system" fn threadpool_timer_callback(
    _instance: Win32_Threading::PTP_CALLBACK_INSTANCE,
    context: *mut c_void,
    _timer: Win32_Threading::PTP_TIMER,
) {
    let ctx = unsafe { &*context.cast::<TimerCallbackContext>() };
    ctx.target.deliver_signal(ctx.signal);
}

unsafe extern "system" fn ctrl_c_handler(ctrl_type: u32) -> i32 {
    use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT};

    let signal = match ctrl_type {
        CTRL_C_EVENT => line_common_linux::signal::Signal::SIGINT,
        CTRL_BREAK_EVENT => line_common_linux::signal::Signal::SIGTSTP,
        _ => return 0,
    };

    let threads: alloc::vec::Vec<ThreadHandle> =
        ACTIVE_THREADS.lock().unwrap().iter().cloned().collect();
    for thread in threads {
        thread.deliver_signal(signal);
    }

    1
}

fn console_resize_watcher_thread_body() {
    use windows_sys::Win32::System::Console::{
        CONSOLE_SCREEN_BUFFER_INFO, GetConsoleScreenBufferInfo, GetStdHandle, STD_OUTPUT_HANDLE,
    };

    let handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    if handle.is_null() || handle == Win32_Foundation::INVALID_HANDLE_VALUE {
        return;
    }

    let read_size = || -> Option<(i16, i16)> {
        let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { core::mem::zeroed() };
        if unsafe { GetConsoleScreenBufferInfo(handle, &raw mut info) } == 0 {
            return None;
        }
        Some((
            info.srWindow.Right - info.srWindow.Left + 1,
            info.srWindow.Bottom - info.srWindow.Top + 1,
        ))
    };

    let Some(mut last_size) = read_size() else {
        return;
    };

    loop {
        std::thread::sleep(core::time::Duration::from_millis(250));

        let Some(size) = read_size() else {
            continue;
        };
        if size != last_size {
            last_size = size;
            let threads: alloc::vec::Vec<ThreadHandle> =
                ACTIVE_THREADS.lock().unwrap().iter().cloned().collect();
            for thread in threads {
                thread.deliver_signal(line_common_linux::signal::Signal::SIGWINCH);
            }
        }
    }
}

fn fault_terminate_watchdog_thread_body() {
    const POLL_INTERVAL: core::time::Duration = core::time::Duration::from_millis(200);
    const GRACE_PERIOD: core::time::Duration = core::time::Duration::from_secs(3);
    let mut armed_ticks_seen: u32 = 0;
    let grace_ticks = u32::try_from(GRACE_PERIOD.as_millis() / POLL_INTERVAL.as_millis())
        .expect("grace period fits in a u32 tick count");
    loop {
        std::thread::sleep(POLL_INTERVAL);
        let armed_tick = FAULT_TERMINATE_ARMED_TICK.load(Ordering::Relaxed);
        if armed_tick == 0 {
            armed_ticks_seen = 0;
            continue;
        }
        armed_ticks_seen += 1;
        if armed_ticks_seen < grace_ticks {
            continue;
        }
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                1,
            );
        }
        std::process::exit(1);
    }
}

fn lock_two<'a, T, U>(
    left: &'a Mutex<T>,
    right: &'a Mutex<U>,
) -> (std::sync::MutexGuard<'a, T>, std::sync::MutexGuard<'a, U>) {
    if std::ptr::from_ref(left).addr() < std::ptr::from_ref(right).addr() {
        let l = left.lock().unwrap();
        let r = right.lock().unwrap();
        (l, r)
    } else {
        let r = right.lock().unwrap();
        let l = left.lock().unwrap();
        (l, r)
    }
}

#[derive(Clone)]
pub struct ThreadHandle(Arc<Mutex<Option<ThreadHandleInner>>>);

struct ThreadHandleInner {
    handle: std::os::windows::io::OwnedHandle,
    tls: SendConstPtr<TlsState>,
}

struct SendConstPtr<T>(*const T);
unsafe impl<T> Send for SendConstPtr<T> {}

thread_local! {
    static CURRENT_THREAD_HANDLE: RefCell<Option<ThreadHandle>> = const { RefCell::new(None) };
}

thread_local! {
    static CURRENT_GUEST_PID: Cell<Option<i32>> = const { Cell::new(None) };
}

thread_local! {
    static NEXT_SPAWNED_THREAD_GUEST_PID: Cell<Option<i32>> = const { Cell::new(None) };
}

fn current_claim_owner() -> ClaimOwner {
    match CURRENT_GUEST_PID.get() {
        Some(pid) => ClaimOwner::GuestPid(pid),
        None => ClaimOwner::ThreadId(std::thread::current().id()),
    }
}

static ACTIVE_THREADS: Mutex<alloc::vec::Vec<ThreadHandle>> = Mutex::new(alloc::vec::Vec::new());

static ALL_THREAD_STACK_RSPS: Mutex<alloc::vec::Vec<usize>> = Mutex::new(alloc::vec::Vec::new());

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ClaimOwner {
    ThreadId(std::thread::ThreadId),
    GuestPid(i32),
}

type ClaimSlot = Option<(
    core::ops::Range<usize>,
    ClaimOwner,
    std::thread::ThreadId,
    u64,
)>;

const MAX_CLAIMS: usize = 2048;

static CLAIMED_RANGES: Mutex<[ClaimSlot; MAX_CLAIMS]> = Mutex::new([const { None }; MAX_CLAIMS]);

static NEXT_CLAIM_SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

static CLAIM_HIGH_WATER: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static CLAIM_HIGH_WATER_REPORTED: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
const CLAIM_HIGH_WATER_STEP: usize = 128;

static FORK_CHILD_HOST: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn mark_fork_child_host() {
    FORK_CHILD_HOST.store(true, core::sync::atomic::Ordering::Release);
}

fn find_foreign_claim(
    range: core::ops::Range<usize>,
    exclude_owner: ClaimOwner,
) -> Option<(core::ops::Range<usize>, ClaimOwner)> {
    let this_thread = std::thread::current().id();
    let fork_child_host = FORK_CHILD_HOST.load(core::sync::atomic::Ordering::Acquire);
    let claims = CLAIMED_RANGES.lock().unwrap();
    let foreign = claims.iter().find_map(|slot| {
        slot.as_ref().and_then(|(claimed, owner, tid, _seq)| {
            (*owner != exclude_owner
                && !(fork_child_host && matches!(owner, ClaimOwner::ThreadId(_)))
                && *tid != this_thread
                && claimed.start < range.end
                && claimed.end > range.start)
                .then(|| (claimed.clone(), *owner))
        })
    })?;
    let mut cursor = range.start;
    while cursor < range.end {
        let covering_end = claims.iter().find_map(|slot| {
            slot.as_ref().and_then(|(claimed, owner, tid, _seq)| {
                ((*owner == exclude_owner || *tid == this_thread)
                    && claimed.start <= cursor
                    && claimed.end > cursor)
                    .then_some(claimed.end)
            })
        });
        match covering_end {
            Some(end) => cursor = end,
            None => return Some(foreign),
        }
    }
    None
}

static LIVE_THREAD_STACKS: Mutex<
    alloc::vec::Vec<(core::ops::Range<usize>, std::thread::ThreadId)>,
> = Mutex::new(alloc::vec::Vec::new());

fn register_current_thread_stack() {
    let stack_base: u64;
    let dealloc_stack: u64;
    unsafe {
        core::arch::asm!(
            "mov {0}, gs:[0x08]",
            "mov {1}, gs:[0x1478]",
            out(reg) stack_base,
            out(reg) dealloc_stack,
        );
    }
    let range = word_as_usize(dealloc_stack)..word_as_usize(stack_base);
    if range.is_empty() {
        return;
    }
    let tid = std::thread::current().id();
    line_util_log::debug!(
        start:% = range.start, end:% = range.end, tid:? = tid;
        "register_current_thread_stack"
    );
    LIVE_THREAD_STACKS.lock().unwrap().push((range, tid));
}

fn unregister_current_thread_stack() {
    let tid = std::thread::current().id();
    LIVE_THREAD_STACKS
        .lock()
        .unwrap()
        .retain(|(_, t)| *t != tid);
}

fn find_live_stack_overlap(range: core::ops::Range<usize>) -> Option<core::ops::Range<usize>> {
    let self_tid = std::thread::current().id();
    let stacks = LIVE_THREAD_STACKS.lock().unwrap();
    stacks.iter().find_map(|(stack, tid)| {
        (*tid != self_tid && stack.start < range.end && stack.end > range.start)
            .then(|| stack.clone())
    })
}

fn claim_range(range: core::ops::Range<usize>) {
    if range.is_empty() {
        return;
    }
    let owner = current_claim_owner();
    let tid = std::thread::current().id();
    let mut claims = CLAIMED_RANGES.lock().unwrap();
    let mut merged = range;
    let mut occupied = 0usize;
    for slot in claims.iter_mut() {
        if let Some((claimed, o, _tid, _seq)) = slot
            && *o == owner
            && claimed.start <= merged.end
            && claimed.end >= merged.start
        {
            merged.start = merged.start.min(claimed.start);
            merged.end = merged.end.max(claimed.end);
            *slot = None;
        }
        if slot.is_some() {
            occupied += 1;
        }
    }
    let occupancy = occupied + 1;
    if CLAIM_HIGH_WATER.fetch_max(occupancy, core::sync::atomic::Ordering::Relaxed) < occupancy {
        let reported = CLAIM_HIGH_WATER_REPORTED.load(core::sync::atomic::Ordering::Relaxed);
        if occupancy >= reported.saturating_add(CLAIM_HIGH_WATER_STEP) {
            CLAIM_HIGH_WATER_REPORTED.store(occupancy, core::sync::atomic::Ordering::Relaxed);
            line_util_log::warn!(
                occupancy:% = occupancy, max:% = MAX_CLAIMS;
                "claim_range: CLAIMED_RANGES high-water mark rose"
            );
        }
    }
    let seq = NEXT_CLAIM_SEQ.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    if let Some(empty_slot) = claims.iter_mut().find(|s| s.is_none()) {
        *empty_slot = Some((merged, owner, tid, seq));
    } else {
        let oldest_idx = claims
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().map(|(_, _, _tid, seq)| (i, *seq)))
            .min_by_key(|(_, seq)| *seq)
            .map(|(i, _)| i);
        if let Some(idx) = oldest_idx {
            line_util_log::warn!(
                start:% = merged.start, end:% = merged.end, owner:? = owner,
                max:% = MAX_CLAIMS;
                "claim_range: registry full, evicting oldest entry (a live claim may be lost)"
            );
            claims[idx] = Some((merged, owner, tid, seq));
        }
    }
}

fn range_holds_real_memory(range: &core::ops::Range<usize>) -> bool {
    let mut address = range.start;
    while address < range.end {
        let mut mbi = Win32_Memory::MEMORY_BASIC_INFORMATION::default();
        let ok = unsafe {
            Win32_Memory::VirtualQuery(
                address as *const c_void,
                &raw mut mbi,
                core::mem::size_of::<Win32_Memory::MEMORY_BASIC_INFORMATION>(),
            ) != 0
        };
        if !ok {
            return true;
        }
        if mbi.State == Win32_Memory::MEM_RESERVE || mbi.State == Win32_Memory::MEM_COMMIT {
            return true;
        }
        let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
        if next <= address {
            return true;
        }
        address = next;
    }
    false
}

fn purge_stale_claims(range: &core::ops::Range<usize>) {
    for slot in CLAIMED_RANGES.lock().unwrap().iter_mut() {
        if let Some((claimed, ..)) = slot
            && claimed.start < range.end
            && claimed.end > range.start
        {
            *slot = None;
        }
    }
}

fn unclaim_range(range: core::ops::Range<usize>) {
    if range.is_empty() {
        return;
    }
    let owner = current_claim_owner();
    let mut guard = None;
    for _ in 0..256 {
        if let Ok(g) = CLAIMED_RANGES.try_lock() {
            guard = Some(g);
            break;
        }
        core::hint::spin_loop();
    }
    let Some(mut claims) = guard else {
        return;
    };
    for slot in claims.iter_mut() {
        let Some((claimed, o, _tid, _seq)) = slot else {
            continue;
        };
        if *o != owner || claimed.end <= range.start || claimed.start >= range.end {
            continue;
        }
        if range.start <= claimed.start && range.end >= claimed.end {
            *slot = None;
            continue;
        }
        if range.start <= claimed.start {
            claimed.start = range.end;
        } else {
            claimed.end = range.start;
        }
        if claimed.start >= claimed.end {
            *slot = None;
        }
    }
}

fn reclaim_ranges_for_fork_child(parent_owner: ClaimOwner) {
    let matching: alloc::vec::Vec<core::ops::Range<usize>> = {
        let claims = CLAIMED_RANGES.lock().unwrap();
        claims
            .iter()
            .filter_map(|slot| {
                slot.as_ref().and_then(|(range, owner, _tid, _seq)| {
                    (*owner == parent_owner).then(|| range.clone())
                })
            })
            .collect()
    };
    for range in matching {
        claim_range(range);
    }
}

fn release_all_claims_for_current_thread() {
    let tid = std::thread::current().id();
    for slot in CLAIMED_RANGES.lock().unwrap().iter_mut() {
        if matches!(slot, Some((_, _owner, t, _seq)) if *t == tid) {
            *slot = None;
        }
    }
}

fn rip_in_global_allocator(rip: usize) -> bool {
    const WINDOW: usize = 128 * 1024;
    let alloc_addr = <line::mm::allocator::SafeZoneAllocator<'static, 34, WindowsUserland> as core::alloc::GlobalAlloc>::alloc as *const () as usize;
    let dealloc_addr = <line::mm::allocator::SafeZoneAllocator<'static, 34, WindowsUserland> as core::alloc::GlobalAlloc>::dealloc as *const () as usize;
    if rip.abs_diff(alloc_addr) < WINDOW || rip.abs_diff(dealloc_addr) < WINDOW {
        return true;
    }
    if line::mm::allocator::slab_allocator_code_addrs()
        .iter()
        .any(|&a| rip.abs_diff(a) < WINDOW)
    {
        return true;
    }
    line::mm::allocator::buddy_allocator_code_addrs::<34>()
        .iter()
        .any(|&a| rip.abs_diff(a) < WINDOW)
}

impl ThreadHandle {
    fn for_current_thread(tls: &TlsState) -> ThreadHandle {
        let win_handle = unsafe {
            std::os::windows::io::BorrowedHandle::borrow_raw(
                windows_sys::Win32::System::Threading::GetCurrentThread(),
            )
        };
        ThreadHandle(Arc::new(Mutex::new(Some(ThreadHandleInner {
            handle: win_handle
                .try_clone_to_owned()
                .expect("failed to clone current thread handle"),
            tls: SendConstPtr(tls),
        }))))
    }

    fn run_with_handle<R>(tls: &TlsState, f: impl FnOnce() -> R) -> R {
        unsafe { install_tls(tls) };

        WindowsUserland::init_thread_gs_base();

        register_current_thread_stack();

        let handle = Self::for_current_thread(tls);
        ACTIVE_THREADS.lock().unwrap().push(handle.clone());
        CURRENT_THREAD_HANDLE.with_borrow_mut(|current| {
            assert!(current.is_none(), "thread is already registered with Line",);
            *current = Some(handle.clone());
        });
        let _guard = line::utils::defer(move || {
            let current = CURRENT_THREAD_HANDLE.take().unwrap();
            ACTIVE_THREADS
                .lock()
                .unwrap()
                .retain(|h| !Arc::ptr_eq(&h.0, &current.0));
            release_all_claims_for_current_thread();
            unregister_current_thread_stack();
            *current.0.lock().unwrap() = None;
            uninstall_tls();
        });
        f()
    }

    fn deliver_signal(&self, signal: line_common_linux::signal::Signal) {
        let bit: u32 = 1 << (signal.as_i32() - 1);

        {
            let inner = self.0.lock().unwrap();
            if let Some(inner) = inner.as_ref() {
                let tls = unsafe { &*inner.tls.0 };
                tls.pending_host_signals.fetch_or(bit, Ordering::SeqCst);

                let waker = tls.waiting_waker.load(Ordering::Acquire);
                if !waker.is_null() {
                    let waker = unsafe { &*waker };
                    waker.wake();
                }
            }
        }

        self.interrupt(None);
    }

    fn interrupt(&self, current: Option<&ThreadHandle>) {
        const MAX_ALLOCATOR_SUSPEND_RETRIES: u32 = 64;
        let (_current_guard, target) = if let Some(current) = current {
            if Arc::ptr_eq(&current.0, &self.0) {
                (unsafe { &*get_tls_ptr().unwrap() }).interrupt.set(true);
                return;
            }

            let (c, t) = lock_two(&current.0, &self.0);
            (Some(c), t)
        } else {
            (None, self.0.lock().unwrap())
        };
        let Some(inner) = target.as_ref() else {
            return;
        };

        let _ = is_in_ntdll_or_this(0);

        let mut attempt = 0u32;
        let mut still_in_allocator = false;
        loop {
            unsafe {
                windows_sys::Win32::System::Threading::SuspendThread(inner.handle.as_raw_handle());
            }
            attempt += 1;
            if attempt > MAX_ALLOCATOR_SUSPEND_RETRIES {
                still_in_allocator = true;
                break;
            }
            let mut probe_context = windows_sys::Win32::System::Diagnostics::Debug::CONTEXT {
                ContextFlags: windows_sys::Win32::System::Diagnostics::Debug::CONTEXT_CONTROL_AMD64,
                ..Default::default()
            };
            let probe_ok = unsafe {
                windows_sys::Win32::System::Diagnostics::Debug::GetThreadContext(
                    inner.handle.as_raw_handle(),
                    &raw mut probe_context,
                )
            };
            let rip = if probe_ok != 0 {
                probe_context.Rip.trunc()
            } else {
                0
            };
            if probe_ok == 0 || !rip_in_global_allocator(rip) {
                break;
            }
            unsafe {
                windows_sys::Win32::System::Threading::ResumeThread(inner.handle.as_raw_handle());
            }
            if attempt <= 4 {
                std::thread::yield_now();
            } else {
                std::thread::sleep(core::time::Duration::from_micros(50));
            }
        }
        let _resume_guard = line::utils::defer(|| unsafe {
            windows_sys::Win32::System::Threading::ResumeThread(inner.handle.as_raw_handle());
        });

        let target_tls = unsafe { &*inner.tls.0 };

        target_tls.interrupt.set(true);

        if still_in_allocator {
            return;
        }

        if !target_tls.is_in_guest.get() {
            return;
        }

        let guest_context = target_tls.guest_context_top.get().wrapping_sub(1);

        let mut context = windows_sys::Win32::System::Diagnostics::Debug::CONTEXT {
            ContextFlags: windows_sys::Win32::System::Diagnostics::Debug::CONTEXT_CONTROL_AMD64
                | windows_sys::Win32::System::Diagnostics::Debug::CONTEXT_INTEGER_AMD64
                | windows_sys::Win32::System::Diagnostics::Debug::CONTEXT_FLOATING_POINT_AMD64,
            ..Default::default()
        };
        let r = unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::GetThreadContext(
                inner.handle.as_raw_handle(),
                &raw mut context,
            )
        };
        assert_ne!(
            r,
            0,
            "GetThreadContext failed: {}",
            std::io::Error::last_os_error()
        );

        let run_interrupt_callback = if (switch_to_guest_start as *const () as usize
            ..switch_to_guest_end as *const () as usize)
            .contains(&(context.Rip.trunc()))
        {
            true
        } else if is_in_ntdll_or_this(context.Rip.trunc())
            || !rip_in_guest_range(context.Rip.trunc())
        {
            let continue_context = unsafe { &mut *target_tls.continue_context.get() };
            set_context_to_interrupt_callback(target_tls, continue_context);
            false
        } else {
            save_guest_context(unsafe { &mut *guest_context }, &context);
            {
                let regs = unsafe { &context.Anonymous.Anonymous };
                let pack = |reg: &windows_sys::Win32::System::Diagnostics::Debug::M128A| {
                    (u128::from(reg.High.cast_unsigned()) << 64) | u128::from(reg.Low)
                };
                target_tls.guest_xmm0_5.set([
                    pack(&regs.Xmm0),
                    pack(&regs.Xmm1),
                    pack(&regs.Xmm2),
                    pack(&regs.Xmm3),
                    pack(&regs.Xmm4),
                    pack(&regs.Xmm5),
                ]);
            }
            true
        };
        if run_interrupt_callback {
            context.ContextFlags &= !0x8;
            set_context_to_interrupt_callback(target_tls, &mut context);
            unsafe {
                windows_sys::Win32::System::Diagnostics::Debug::SetThreadContext(
                    inner.handle.as_raw_handle(),
                    &raw const context,
                );
            }
        }
    }
}

fn set_context_to_interrupt_callback(
    tls: &TlsState,
    context: &mut windows_sys::Win32::System::Diagnostics::Debug::CONTEXT,
) {
    let required_flags = windows_sys::Win32::System::Diagnostics::Debug::CONTEXT_CONTROL_AMD64
        | windows_sys::Win32::System::Diagnostics::Debug::CONTEXT_INTEGER_AMD64;
    assert_eq!(context.ContextFlags & required_flags, required_flags);
    context.Rip = interrupt_callback as *const () as usize as u64;
    context.Rsp = tls.host_sp.get().addr() as u64;
    context.Rbp = tls.host_bp.get().addr() as u64;
}

fn rip_in_guest_range(rip: usize) -> bool {
    use line::platform::PageManagementProvider;
    (<WindowsUserland as PageManagementProvider<0x1000>>::TASK_ADDR_MIN
        ..<WindowsUserland as PageManagementProvider<0x1000>>::TASK_ADDR_MAX)
        .contains(&rip)
}

fn is_in_ntdll_or_this(ip: usize) -> bool {
    static BOUNDS: OnceLock<[std::ops::Range<usize>; 2]> = const { OnceLock::new() };

    let bounds = BOUNDS.get_or_init(|| {
        unsafe extern "C" {
            safe static __ImageBase: c_void;
        }
        fn module_bounds(module: *const c_void) -> std::ops::Range<usize> {
            let mut module_info = windows_sys::Win32::System::ProcessStatus::MODULEINFO::default();
            let r = unsafe {
                windows_sys::Win32::System::ProcessStatus::GetModuleInformation(
                    windows_sys::Win32::System::Threading::GetCurrentProcess(),
                    module.cast_mut(),
                    &raw mut module_info,
                    size_of_val(&module_info).try_into().unwrap(),
                )
            };
            assert_ne!(
                r,
                0,
                "GetModuleInformation failed: {}",
                std::io::Error::last_os_error()
            );
            let start = module_info.lpBaseOfDll.addr();
            let end = start + module_info.SizeOfImage as usize;
            start..end
        }

        let ntdll = unsafe {
            windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(windows_sys::w!(
                "ntdll.dll"
            ))
        };
        [module_bounds(ntdll), module_bounds(&raw const __ImageBase)]
    });

    bounds.iter().any(|b| b.contains(&ip))
}

impl line::platform::RawMutexProvider for WindowsUserland {
    type RawMutex = RawMutex;

    fn update_waker(&self, waker: Option<line::event::wait::Waker<Self>>)
    where
        Self: line::sync::RawSyncPrimitivesProvider,
    {
        if let Some(tls) = get_tls_ptr().map(|p| unsafe { &*p }) {
            let waker_ptr = waker.map_or(std::ptr::null_mut(), |w| Box::into_raw(Box::new(w)));
            let old = tls.waiting_waker.swap(waker_ptr, Ordering::AcqRel);
            if !old.is_null() {
                CURRENT_THREAD_HANDLE.with_borrow(|handle| {
                    let _guard = handle.as_ref().map(|handle| handle.0.lock().unwrap());
                    unsafe { drop(Box::from_raw(old)) };
                });
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct WaiterRecord {
    pid: u32,
    event: isize,
}

const WAITER_SLOT_EMPTY: u32 = 0;

const MAX_INLINE_WAITERS: usize = 128;

const QUEUE_FULL_POLL_MIN_INTERVAL: Duration = Duration::from_micros(200);

const QUEUE_FULL_POLL_MAX_INTERVAL: Duration = Duration::from_millis(5);

const QUEUE_FULL_WARN_INTERVAL: Duration = Duration::from_secs(5);

const LIVENESS_CHECK_INTERVAL: Duration = Duration::from_secs(2);

const STILL_ACTIVE: u32 = 259;

struct WaiterSlot {
    pid: AtomicU32,
    event: core::sync::atomic::AtomicIsize,
}

impl WaiterSlot {
    const fn empty() -> Self {
        Self {
            pid: AtomicU32::new(WAITER_SLOT_EMPTY),
            event: core::sync::atomic::AtomicIsize::new(0),
        }
    }
}

struct WaiterQueue {
    lock: core::sync::atomic::AtomicU32,
    slots: [WaiterSlot; MAX_INLINE_WAITERS],
}

impl WaiterQueue {
    const fn new() -> Self {
        #[allow(
            clippy::declare_interior_mutable_const,
            reason = "used only as the array-repeat element for the waiter table; every slot receives its own copy, so the shared-const interior mutability is never observed"
        )]
        const EMPTY: WaiterSlot = WaiterSlot::empty();
        Self {
            lock: core::sync::atomic::AtomicU32::new(0),
            slots: [EMPTY; MAX_INLINE_WAITERS],
        }
    }

    fn holder_process_dead(holder: u32) -> bool {
        if holder == 0 {
            return false;
        }
        let handle = unsafe {
            Win32_Threading::OpenProcess(
                Win32_Threading::PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                holder,
            )
        };
        if handle.is_null() {
            return true;
        }
        let mut exit_code: u32 = 0;
        let ok = unsafe { Win32_Threading::GetExitCodeProcess(handle, &raw mut exit_code) };
        unsafe {
            Win32_Foundation::CloseHandle(handle);
        }
        ok != 0 && exit_code != STILL_ACTIVE
    }

    fn with_lock<R>(&self, f: impl FnOnce(&Self) -> R) -> R {
        let me = std::process::id();
        let mut spins: u32 = 0;
        loop {
            match self.lock.compare_exchange_weak(
                0,
                me,
                core::sync::atomic::Ordering::Acquire,
                core::sync::atomic::Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(holder) => {
                    if holder != me
                        && spins & 0xFFF == 0x800
                        && Self::holder_process_dead(holder)
                        && self
                            .lock
                            .compare_exchange(
                                holder,
                                me,
                                core::sync::atomic::Ordering::Acquire,
                                core::sync::atomic::Ordering::Relaxed,
                            )
                            .is_ok()
                    {
                        line_util_log::warn!(
                            holder_pid:% = holder, me:% = me;
                            "WaiterQueue::with_lock: holder process is dead, recovering the orphaned queue lock"
                        );
                        break;
                    }
                    spins = spins.wrapping_add(1);
                    core::hint::spin_loop();
                }
            }
        }
        let _release_guard = line::utils::defer(|| {
            self.lock.store(0, core::sync::atomic::Ordering::Release);
        });
        f(self)
    }

    #[must_use]
    fn push_locked(&self, record: WaiterRecord) -> bool {
        for slot in &self.slots {
            if slot.pid.load(core::sync::atomic::Ordering::Relaxed) == WAITER_SLOT_EMPTY {
                slot.event
                    .store(record.event, core::sync::atomic::Ordering::Relaxed);
                slot.pid
                    .store(record.pid, core::sync::atomic::Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    fn remove_locked(&self, record: WaiterRecord) -> bool {
        if record.pid == WAITER_SLOT_EMPTY {
            return false;
        }
        for slot in &self.slots {
            if slot.pid.load(core::sync::atomic::Ordering::Relaxed) == record.pid
                && slot.event.load(core::sync::atomic::Ordering::Relaxed) == record.event
            {
                slot.pid
                    .store(WAITER_SLOT_EMPTY, core::sync::atomic::Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    fn drain_locked(&self, n: usize) -> Vec<WaiterRecord> {
        let mut popped = Vec::new();
        for slot in &self.slots {
            if popped.len() >= n {
                break;
            }
            let pid = slot.pid.load(core::sync::atomic::Ordering::Relaxed);
            if pid != WAITER_SLOT_EMPTY {
                let event = slot.event.load(core::sync::atomic::Ordering::Relaxed);
                slot.pid
                    .store(WAITER_SLOT_EMPTY, core::sync::atomic::Ordering::Relaxed);
                popped.push(WaiterRecord { pid, event });
            }
        }
        popped
    }
}

struct ThreadWaiterEvent(Win32_Foundation::HANDLE);

impl Drop for ThreadWaiterEvent {
    fn drop(&mut self) {
        unsafe {
            Win32_Foundation::CloseHandle(self.0);
        }
    }
}

thread_local! {
    static THREAD_WAITER_EVENT: RefCell<Option<ThreadWaiterEvent>> = const { RefCell::new(None) };
}

fn thread_waiter_event() -> Win32_Foundation::HANDLE {
    THREAD_WAITER_EVENT.with(|slot| {
        let mut slot = slot.borrow_mut();
        if let Some(existing) = slot.as_ref() {
            return existing.0;
        }
        let handle =
            unsafe { Win32_Threading::CreateEventW(core::ptr::null(), 0, 0, core::ptr::null()) };
        assert!(
            !handle.is_null(),
            "CreateEventW for thread waiter event failed: {}",
            unsafe { GetLastError() }
        );
        *slot = Some(ThreadWaiterEvent(handle));
        handle
    })
}

pub struct RawMutex {
    inner: AtomicU32,
    waiters: WaiterQueue,
    holder_pid: AtomicU32,
    holder_tid: AtomicU32,
    poisoned: core::sync::atomic::AtomicBool,
}

static REMOTE_WAITER_HANDLES: OnceLock<Mutex<Vec<(usize, WaiterRecord, isize)>>> = OnceLock::new();

impl RawMutex {
    const fn new() -> Self {
        Self {
            inner: AtomicU32::new(0),
            waiters: WaiterQueue::new(),
            holder_pid: AtomicU32::new(0),
            holder_tid: AtomicU32::new(0),
            poisoned: core::sync::atomic::AtomicBool::new(false),
        }
    }

    fn resolve_waiter_event(&self, record: WaiterRecord) -> Option<Win32_Foundation::HANDLE> {
        let self_pid = unsafe { Win32_Threading::GetCurrentProcessId() };
        if record.pid == self_pid {
            return Some(record.event as Win32_Foundation::HANDLE);
        }

        let self_addr = core::ptr::from_ref(self) as usize;
        let cache = REMOTE_WAITER_HANDLES.get_or_init(|| Mutex::new(Vec::new()));
        {
            let cache = cache.lock().unwrap();
            if let Some((_, _, local)) = cache
                .iter()
                .find(|(addr, r, _)| *addr == self_addr && *r == record)
            {
                return Some(*local as Win32_Foundation::HANDLE);
            }
        }

        let owner = unsafe {
            Win32_Threading::OpenProcess(Win32_Threading::PROCESS_DUP_HANDLE, 0, record.pid)
        };
        if owner.is_null() {
            let last_error = unsafe { GetLastError() };
            line_util_log::warn!(
                pid:% = record.pid,
                win32_error:% = last_error;
                "resolve_waiter_event: OpenProcess(PROCESS_DUP_HANDLE) failed -- waiter's process is gone, skipping its wake"
            );
            return None;
        }

        let mut local: Win32_Foundation::HANDLE = core::ptr::null_mut();
        let ok = unsafe {
            Win32_Foundation::DuplicateHandle(
                owner,
                record.event as Win32_Foundation::HANDLE,
                GetCurrentProcess(),
                &raw mut local,
                0,
                0,
                Win32_Foundation::DUPLICATE_SAME_ACCESS,
            )
        };
        unsafe {
            Win32_Foundation::CloseHandle(owner);
        }
        if ok == 0 {
            let last_error = unsafe { GetLastError() };
            line_util_log::warn!(
                pid:% = record.pid,
                win32_error:% = last_error;
                "resolve_waiter_event: DuplicateHandle(waiter event) failed -- waiter's process is gone, skipping its wake"
            );
            return None;
        }

        cache
            .lock()
            .unwrap()
            .push((self_addr, record, local as isize));
        Some(local)
    }

    fn block_or_maybe_timeout(
        &self,
        val: u32,
        timeout: Option<Duration>,
    ) -> Result<UnblockedOrTimedOut, ImmediatelyWokenUp> {
        enum Registration {
            AlreadyChanged,
            Registered,
            QueueFull,
        }
        let event = thread_waiter_event();
        let pid = unsafe { Win32_Threading::GetCurrentProcessId() };
        let record = WaiterRecord {
            pid,
            event: event as isize,
        };

        let registration = self.waiters.with_lock(|queue| {
            if self.inner.load(Ordering::SeqCst) != val {
                Registration::AlreadyChanged
            } else if queue.push_locked(record) {
                Registration::Registered
            } else {
                Registration::QueueFull
            }
        });
        match registration {
            Registration::AlreadyChanged => return Ok(UnblockedOrTimedOut::Unblocked),
            Registration::Registered => {}
            Registration::QueueFull => {
                warn_waiter_queue_full();
                if let Some(outcome) = self.poll_until_value_changes(val, timeout) {
                    return Ok(outcome);
                }
            }
        }

        let overall_deadline = timeout.map(|t| std::time::Instant::now() + t);
        let mut idle_chunks = 0u32;
        let result = loop {
            let remaining = overall_deadline
                .map(|deadline| deadline.saturating_duration_since(std::time::Instant::now()));
            if remaining == Some(Duration::ZERO) {
                break self.finish_real_timeout(record, event);
            }
            let chunk =
                remaining.map_or(LIVENESS_CHECK_INTERVAL, |r| r.min(LIVENESS_CHECK_INTERVAL));
            let chunk_ms = u32::try_from(chunk.as_millis().min(u128::from(u32::MAX)))
                .unwrap_or(u32::MAX)
                .max(1);

            let rc = unsafe { Win32_Threading::WaitForSingleObject(event, chunk_ms) };

            WindowsUserland::restore_thread_gs_base_if_cleared();

            WindowsUserland::restore_thread_fs_base();

            match rc {
                Win32_Foundation::WAIT_OBJECT_0 => break Ok(UnblockedOrTimedOut::Unblocked),
                Win32_Foundation::WAIT_TIMEOUT => {
                    let real_deadline_passed = overall_deadline
                        .is_some_and(|deadline| deadline <= std::time::Instant::now());
                    if real_deadline_passed {
                        break self.finish_real_timeout(record, event);
                    }
                    if self.try_recover_from_dead_holder(val, record) {
                        break Ok(UnblockedOrTimedOut::Unblocked);
                    }
                    if self.inner.load(Ordering::SeqCst) != val {
                        break self
                            .finish_real_timeout(record, event)
                            .map(|_| UnblockedOrTimedOut::Unblocked);
                    }
                    idle_chunks += 1;
                    let holder = self.holder_pid.load(Ordering::Relaxed);
                    if (holder != 0 || val == 2) && idle_chunks.is_multiple_of(15) {
                        line_util_log::warn!(
                            lock:% = (core::ptr::from_ref(self) as usize), val:% = val, now:% = self.inner.load(Ordering::Relaxed), holder_pid:% = holder,
                            holder_tid:% = self.holder_tid.load(Ordering::Relaxed),
                            waited_s:% = u64::from(idle_chunks) * LIVENESS_CHECK_INTERVAL.as_secs(),
                            my_pid:% = std::process::id();
                            "RawMutex held by a live process for a long time"
                        );
                    }
                }
                Win32_Foundation::WAIT_FAILED => {
                    let err = unsafe { GetLastError() };
                    panic!("Unexpected error={err} for WaitForSingleObject")
                }
                other => panic!("Unexpected WaitForSingleObject return {other:#x}"),
            }
        };

        result
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "keeps the Result shape shared with the sibling wait paths, whose call sites chain the result with map and break"
    )]
    fn finish_real_timeout(
        &self,
        record: WaiterRecord,
        event: Win32_Foundation::HANDLE,
    ) -> Result<UnblockedOrTimedOut, ImmediatelyWokenUp> {
        let still_queued = self.waiters.with_lock(|queue| queue.remove_locked(record));
        if still_queued {
            Ok(UnblockedOrTimedOut::TimedOut)
        } else {
            let rc2 =
                unsafe { Win32_Threading::WaitForSingleObject(event, Win32_Threading::INFINITE) };
            WindowsUserland::restore_thread_gs_base_if_cleared();
            WindowsUserland::restore_thread_fs_base();
            assert_eq!(
                rc2,
                Win32_Foundation::WAIT_OBJECT_0,
                "waiter event not signaled after wake_many committed to signaling it"
            );
            Ok(UnblockedOrTimedOut::Unblocked)
        }
    }

    fn try_recover_from_dead_holder(&self, val: u32, record: WaiterRecord) -> bool {
        if !self.try_recover_from_dead_holder_unregistered(val) {
            return false;
        }
        self.waiters.with_lock(|queue| queue.remove_locked(record));
        true
    }

    fn try_recover_from_dead_holder_unregistered(&self, val: u32) -> bool {
        let holder = self.holder_pid.load(Ordering::Acquire);
        if holder == 0 {
            return false;
        }
        let handle = unsafe {
            Win32_Threading::OpenProcess(
                Win32_Threading::PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                holder,
            )
        };
        let dead = if handle.is_null() {
            true
        } else {
            let mut exit_code: u32 = 0;
            let ok = unsafe { Win32_Threading::GetExitCodeProcess(handle, &raw mut exit_code) };
            unsafe {
                Win32_Foundation::CloseHandle(handle);
            }
            ok != 0 && exit_code != STILL_ACTIVE
        };
        if !dead {
            return false;
        }
        line_util_log::warn!(
            holder_pid:% = holder, val:% = val;
            "RawMutex::poll_until_value_changes: recorded holder process is dead -- recovering orphaned lock (queue-full fallback path)"
        );
        let current = self.inner.load(Ordering::Acquire);
        let released = current != 0
            && self
                .inner
                .compare_exchange(current, 0, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok();
        if released {
            let _ =
                self.holder_pid
                    .compare_exchange(holder, 0, Ordering::AcqRel, Ordering::Relaxed);
        }
        if released {
            self.poisoned.store(true, Ordering::Release);
        }
        released
    }

    fn take_poison(&self) -> bool {
        self.poisoned.swap(false, Ordering::AcqRel)
    }

    fn poll_until_value_changes(
        &self,
        val: u32,
        timeout: Option<Duration>,
    ) -> Option<UnblockedOrTimedOut> {
        let pid = unsafe { Win32_Threading::GetCurrentProcessId() };
        let record = WaiterRecord {
            pid,
            event: thread_waiter_event() as isize,
        };
        let deadline = timeout.map(|t| std::time::Instant::now() + t);
        let mut last_liveness_check = std::time::Instant::now();
        let mut backoff = QUEUE_FULL_POLL_MIN_INTERVAL;
        loop {
            match self.waiters.with_lock(|queue| {
                if self.inner.load(Ordering::SeqCst) != val {
                    QueueFullPoll::Resolved(UnblockedOrTimedOut::Unblocked)
                } else if queue.push_locked(record) {
                    QueueFullPoll::Registered
                } else {
                    QueueFullPoll::StillFull
                }
            }) {
                QueueFullPoll::Resolved(outcome) => return Some(outcome),
                QueueFullPoll::Registered => return None,
                QueueFullPoll::StillFull => {}
            }
            if let Some(deadline) = deadline
                && std::time::Instant::now() >= deadline
            {
                return Some(UnblockedOrTimedOut::TimedOut);
            }
            let now = std::time::Instant::now();
            if now.duration_since(last_liveness_check) >= LIVENESS_CHECK_INTERVAL {
                last_liveness_check = now;
                if self.try_recover_from_dead_holder_unregistered(val) {
                    return Some(UnblockedOrTimedOut::Unblocked);
                }
            }
            WindowsUserland::restore_thread_gs_base_if_cleared();
            WindowsUserland::restore_thread_fs_base();
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(QUEUE_FULL_POLL_MAX_INTERVAL);
        }
    }
}

enum QueueFullPoll {
    Resolved(UnblockedOrTimedOut),
    Registered,
    StillFull,
}

fn warn_waiter_queue_full() {
    use core::sync::atomic::AtomicU64;
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let window = u64::try_from(QUEUE_FULL_WARN_INTERVAL.as_millis()).unwrap_or(u64::MAX);
    let last = LAST.load(Ordering::Relaxed);
    if last != 0 && now_ms.saturating_sub(last) < window {
        return;
    }
    if LAST
        .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    line_util_log::warn!(
        max_waiters:% = MAX_INLINE_WAITERS,
        suppressed_for:? = QUEUE_FULL_WARN_INTERVAL;
        "RawMutex::block_or_maybe_timeout: waiter queue full, falling back to polling (further reports suppressed for this interval)"
    );
}

impl Drop for RawMutex {
    fn drop(&mut self) {
        let self_addr = core::ptr::from_ref(self) as usize;
        if let Some(cache) = REMOTE_WAITER_HANDLES.get() {
            let mut cache = cache.lock().unwrap();
            let mut i = 0;
            while i < cache.len() {
                if cache[i].0 == self_addr {
                    let (_, _, handle) = cache.swap_remove(i);
                    unsafe {
                        Win32_Foundation::CloseHandle(handle as Win32_Foundation::HANDLE);
                    }
                } else {
                    i += 1;
                }
            }
        }
    }
}

impl line::platform::RawMutex for RawMutex {
    const INIT: Self = Self::new();

    fn underlying_atomic(&self) -> &AtomicU32 {
        &self.inner
    }

    fn wake_many(&self, n: usize) -> usize {
        assert!(n > 0, "wake_many should be called with n > 0");

        let popped: Vec<WaiterRecord> = self.waiters.with_lock(|queue| queue.drain_locked(n));

        let mut woken = 0;
        for record in popped {
            let Some(handle) = self.resolve_waiter_event(record) else {
                continue;
            };
            unsafe {
                Win32_Threading::SetEvent(handle);
            }
            woken += 1;
        }

        woken
    }

    fn block(&self, val: u32) -> Result<(), ImmediatelyWokenUp> {
        match self.block_or_maybe_timeout(val, None) {
            Ok(UnblockedOrTimedOut::Unblocked) => Ok(()),
            Ok(UnblockedOrTimedOut::TimedOut) => unreachable!(),
            Err(ImmediatelyWokenUp) => Err(ImmediatelyWokenUp),
        }
    }

    fn block_or_timeout(
        &self,
        val: u32,
        timeout: Duration,
    ) -> Result<UnblockedOrTimedOut, ImmediatelyWokenUp> {
        self.block_or_maybe_timeout(val, Some(timeout))
    }

    fn note_locked(&self) {
        let pid = unsafe { Win32_Threading::GetCurrentProcessId() };
        self.holder_pid.store(pid, Ordering::Release);
        let tid = unsafe { Win32_Threading::GetCurrentThreadId() };
        self.holder_tid.store(tid, Ordering::Release);
    }

    fn note_unlocked(&self) {
        self.holder_tid.store(0, Ordering::Release);
        self.holder_pid.store(0, Ordering::Release);
    }

    fn take_poison(&self) -> bool {
        self.take_poison()
    }
}

impl line::platform::IPInterfaceProvider for WindowsUserland {
    fn send_ip_packet(&self, packet: &[u8]) -> Result<(), line::platform::SendError> {
        net::send_ip_packet(&self.net_gateway, packet)
    }

    fn receive_ip_packet(&self, packet: &mut [u8]) -> Result<usize, line::platform::ReceiveError> {
        net::receive_ip_packet(&self.net_gateway, packet)
    }

    fn owns_ip_interface(&self) -> bool {
        net::owns_ip_interface()
    }
}

impl WindowsUserland {
    pub fn wait_on_tun(&self, timeout: Option<Duration>) {
        net::wait_on_tun(&self.net_gateway, timeout);
    }
}

static NETWORK_WORKER_STOPPED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
static NETWORK_WORKER_ROUND_IN_FLIGHT: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

const NETWORK_WORKER_QUIESCE_LIMIT: Duration = Duration::from_secs(2);

struct NetworkRoundInFlight;

impl Drop for NetworkRoundInFlight {
    fn drop(&mut self) {
        NETWORK_WORKER_ROUND_IN_FLIGHT.store(false, core::sync::atomic::Ordering::SeqCst);
    }
}

pub fn run_network_worker_round<R>(round: impl FnOnce() -> R) -> Option<R> {
    NETWORK_WORKER_ROUND_IN_FLIGHT.store(true, core::sync::atomic::Ordering::SeqCst);
    let _in_flight = NetworkRoundInFlight;
    if NETWORK_WORKER_STOPPED.load(core::sync::atomic::Ordering::SeqCst) {
        return None;
    }
    Some(round())
}

pub fn quiesce_network_worker() {
    NETWORK_WORKER_STOPPED.store(true, core::sync::atomic::Ordering::SeqCst);
    let started = std::time::Instant::now();
    while NETWORK_WORKER_ROUND_IN_FLIGHT.load(core::sync::atomic::Ordering::SeqCst) {
        if started.elapsed() >= NETWORK_WORKER_QUIESCE_LIMIT {
            line_util_log::warn!(
                "quiesce_network_worker: a network round is still in flight after the wait limit"
            );
            return;
        }
        std::thread::sleep(Duration::from_micros(200));
    }
}

pub fn exit_process_quiesced(exit_code: i32) -> ! {
    quiesce_network_worker();
    std::process::exit(exit_code)
}

impl line::platform::TimeProvider for WindowsUserland {
    type Instant = Instant;
    type SystemTime = SystemTime;

    fn now(&self) -> Self::Instant {
        let mut ts = 0;
        unsafe { QueryUnbiasedInterruptTimePrecise(&raw mut ts) };
        Instant(ts)
    }

    fn current_time(&self) -> Self::SystemTime {
        let mut filetime = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        unsafe {
            GetSystemTimePreciseAsFileTime(&raw mut filetime);
        }
        let FILETIME {
            dwLowDateTime: low,
            dwHighDateTime: high,
        } = filetime;
        let filetime = (u64::from(high) << 32) | u64::from(low);
        SystemTime { filetime }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant(u64);

impl line::platform::Instant for Instant {
    fn checked_duration_since(&self, earlier: &Self) -> Option<core::time::Duration> {
        let diff = self.0.checked_sub(earlier.0)?;
        Some(Duration::from_nanos(diff * 100))
    }

    fn checked_add(&self, duration: core::time::Duration) -> Option<Self> {
        let duration_100ns: u64 = (duration.as_nanos() / 100).try_into().ok()?;
        let new = self.0.checked_add(duration_100ns)?;
        Some(Instant(new))
    }
}

pub struct SystemTime {
    filetime: u64,
}

impl line::platform::SystemTime for SystemTime {
    const UNIX_EPOCH: Self = SystemTime {
        filetime: 11_644_473_600 * 10_000_000,
    };

    fn duration_since(&self, earlier: &Self) -> Result<core::time::Duration, core::time::Duration> {
        if self.filetime >= earlier.filetime {
            let diff_100ns = self.filetime - earlier.filetime;
            let nanos = diff_100ns * 100;
            let secs = nanos / 1_000_000_000;
            let remaining_nanos = nanos % 1_000_000_000;
            Ok(core::time::Duration::new(secs, remaining_nanos as u32))
        } else {
            let diff_100ns = earlier.filetime - self.filetime;
            let nanos = diff_100ns * 100;
            let secs = nanos / 1_000_000_000;
            let remaining_nanos = nanos % 1_000_000_000;
            Err(core::time::Duration::new(secs, remaining_nanos as u32))
        }
    }
}

impl line::platform::ArchSpecificProvider for WindowsUserland {
    fn set_arch_specific_register(
        &self,
        reg: &line::platform::ArchSpecificRegister,
        val: usize,
    ) -> Result<(), line::platform::ArchSpecificError> {
        match reg {
            line::platform::ArchSpecificRegister::FsBase => {
                let task_addr_max = <Self as line::platform::PageManagementProvider<
                    { line::mm::linux::PAGE_SIZE },
                >>::TASK_ADDR_MAX;
                if line_common_linux::arch::is_valid_user_fs_base(val) && val < task_addr_max {
                    Self::set_thread_fs_base(val);
                    Ok(())
                } else {
                    Err(line::platform::ArchSpecificError::RegisterUnpermittedValue)
                }
            }
            line::platform::ArchSpecificRegister::GsBase => {
                Err(line::platform::ArchSpecificError::RegisterReserved)
            }
            _ => Err(line::platform::ArchSpecificError::RegisterUnsupported),
        }
    }

    fn get_arch_specific_register(
        &self,
        reg: &line::platform::ArchSpecificRegister,
    ) -> Result<usize, line::platform::ArchSpecificError> {
        match reg {
            line::platform::ArchSpecificRegister::FsBase => Ok(Self::get_thread_fs_base()),
            line::platform::ArchSpecificRegister::GsBase => {
                Err(line::platform::ArchSpecificError::RegisterReserved)
            }
            _ => Err(line::platform::ArchSpecificError::RegisterUnsupported),
        }
    }

    fn get_fp_state(&self, out: &mut [u8]) -> Result<(), line::platform::ArchSpecificError> {
        const XMM_BYTES: usize = 16 * 16;
        if out.len() < XMM_BYTES {
            return Err(line::platform::ArchSpecificError::RegisterUnpermittedValue);
        }
        let Some(tls) = get_tls_ptr() else {
            return Err(line::platform::ArchSpecificError::RegisterUnsupported);
        };
        let tls = unsafe { &*tls };
        out[0..96].copy_from_slice(tls.guest_xmm0_5.get().as_bytes());
        let p = out.as_mut_ptr();
        unsafe {
            core::arch::asm!(
                "movups [{p} + 6*16], xmm6",
                "movups [{p} + 7*16], xmm7",
                "movups [{p} + 8*16], xmm8",
                "movups [{p} + 9*16], xmm9",
                "movups [{p} + 10*16], xmm10",
                "movups [{p} + 11*16], xmm11",
                "movups [{p} + 12*16], xmm12",
                "movups [{p} + 13*16], xmm13",
                "movups [{p} + 14*16], xmm14",
                "movups [{p} + 15*16], xmm15",
                p = in(reg) p,
                options(nostack),
            );
        }
        Ok(())
    }

    fn set_fp_state(&self, state: &[u8]) -> Result<(), line::platform::ArchSpecificError> {
        const XMM_BYTES: usize = 16 * 16;
        if state.len() < XMM_BYTES {
            return Err(line::platform::ArchSpecificError::RegisterUnpermittedValue);
        }
        let Some(tls) = get_tls_ptr() else {
            return Err(line::platform::ArchSpecificError::RegisterUnsupported);
        };
        let tls = unsafe { &*tls };
        let mut xmm0_5 = [0u128; 6];
        xmm0_5.as_mut_bytes().copy_from_slice(&state[0..96]);
        tls.guest_xmm0_5.set(xmm0_5);
        let p = state.as_ptr();
        unsafe {
            core::arch::asm!(
                "movups xmm6, [{p} + 6*16]",
                "movups xmm7, [{p} + 7*16]",
                "movups xmm8, [{p} + 8*16]",
                "movups xmm9, [{p} + 9*16]",
                "movups xmm10, [{p} + 10*16]",
                "movups xmm11, [{p} + 11*16]",
                "movups xmm12, [{p} + 12*16]",
                "movups xmm13, [{p} + 13*16]",
                "movups xmm14, [{p} + 14*16]",
                "movups xmm15, [{p} + 15*16]",
                p = in(reg) p,
                out("xmm6") _, out("xmm7") _, out("xmm8") _, out("xmm9") _, out("xmm10") _,
                out("xmm11") _, out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                options(nostack, readonly),
            );
        }
        Ok(())
    }
}

type UserConstPtr<T> = line::platform::common_providers::userspace_pointers::UserConstPtr<
    line::platform::common_providers::userspace_pointers::NoValidation,
    T,
>;
type UserMutPtr<T> = line::platform::common_providers::userspace_pointers::UserMutPtr<
    line::platform::common_providers::userspace_pointers::NoValidation,
    T,
>;

impl line::platform::RawPointerProvider for WindowsUserland {
    type RawConstPointer<T: FromBytes> = UserConstPtr<T>;
    type RawMutPointer<T: FromBytes + IntoBytes> = UserMutPtr<T>;
}

#[allow(
    clippy::match_same_arms,
    reason = "Iterate over all cases for prot_flags."
)]
fn prot_flags(flags: MemoryRegionPermissions) -> Win32_Memory::PAGE_PROTECTION_FLAGS {
    let cow = flags.contains(MemoryRegionPermissions::COPY_ON_WRITE)
        && flags.contains(MemoryRegionPermissions::WRITE);
    match (
        flags.contains(MemoryRegionPermissions::READ),
        flags.contains(MemoryRegionPermissions::WRITE),
        flags.contains(MemoryRegionPermissions::EXEC),
        cow,
    ) {
        (false, false, false, _) => Win32_Memory::PAGE_NOACCESS,
        (true, false, false, _) => Win32_Memory::PAGE_READONLY,
        (false, true, false, false) => Win32_Memory::PAGE_READWRITE,
        (false, true, false, true) => Win32_Memory::PAGE_WRITECOPY,
        (true, true, false, false) => Win32_Memory::PAGE_READWRITE,
        (true, true, false, true) => Win32_Memory::PAGE_WRITECOPY,
        (false, false, true, _) => Win32_Memory::PAGE_EXECUTE_READ,
        (true, false, true, _) => Win32_Memory::PAGE_EXECUTE_READ,
        (false, true, true, false) => Win32_Memory::PAGE_EXECUTE_READWRITE,
        (false, true, true, true) => Win32_Memory::PAGE_EXECUTE_WRITECOPY,
        (true, true, true, false) => Win32_Memory::PAGE_EXECUTE_READWRITE,
        (true, true, true, true) => Win32_Memory::PAGE_EXECUTE_WRITECOPY,
    }
}

fn do_prefetch_on_range(start: usize, size: usize) {
    let ok = unsafe {
        let prefetch_entry = Win32_Memory::WIN32_MEMORY_RANGE_ENTRY {
            VirtualAddress: start as *mut c_void,
            NumberOfBytes: size,
        };
        PrefetchVirtualMemory(GetCurrentProcess(), 1, &raw const prefetch_entry, 0) != 0
    };
    assert!(ok, "PrefetchVirtualMemory failed with error: {}", unsafe {
        GetLastError()
    });
}

fn do_query_on_region(mbi: &mut Win32_Memory::MEMORY_BASIC_INFORMATION, base_addr: *mut c_void) {
    let ok = unsafe {
        Win32_Memory::VirtualQuery(
            base_addr,
            mbi,
            core::mem::size_of::<Win32_Memory::MEMORY_BASIC_INFORMATION>(),
        ) != 0
    };
    assert!(ok, "VirtualQuery addr={:p} failed: {}", base_addr, unsafe {
        GetLastError()
    });
}

fn process_memory_range_by_regions<F, E>(
    mut range: core::ops::Range<usize>,
    mut operation: F,
) -> Result<(), E>
where
    F: FnMut(core::ops::Range<usize>, Win32_Memory::VIRTUAL_ALLOCATION_TYPE) -> Result<bool, E>,
{
    while !range.is_empty() {
        let mut mbi = Win32_Memory::MEMORY_BASIC_INFORMATION::default();
        do_query_on_region(&mut mbi, range.start as *mut c_void);
        let region_end_from_query_base = mbi.BaseAddress as usize + mbi.RegionSize;
        let region_remaining_from_range_start =
            region_end_from_query_base.saturating_sub(range.start);
        let len = region_remaining_from_range_start.min(range.len());
        debug_assert!(
            len > 0,
            "process_memory_range_by_regions: computed a zero-length operation at {:p} \
             (query base={:p}, region_size={:#x}) -- would loop forever",
            range.start as *mut c_void,
            mbi.BaseAddress,
            mbi.RegionSize
        );
        let success = operation(range.start..range.start + len, mbi.State)?;
        assert!(
            success,
            "operation failed on region {:p}-{:p}: {}",
            range.start as *mut c_void,
            (range.start + len) as *mut c_void,
            std::io::Error::last_os_error()
        );
        range = (range.start + len)..range.end;
    }
    Ok(())
}

macro_rules! debug_assert_alignment {
    ($r:ident, $page_size:expr) => {
        debug_assert!($r.start.is_multiple_of($page_size));
        debug_assert!($r.end.is_multiple_of($page_size));
    };
}

const HOST_ALLOCATOR_REGION_MIN: usize = 0x7FF0_0000_0000;

const RESERVE_ONLY_THRESHOLD: usize = 64 << 20;

impl<const ALIGN: usize> line::platform::PageManagementProvider<ALIGN> for WindowsUserland {
    const TASK_ADDR_MIN: usize = 0x1_0000;
    const TASK_ADDR_MAX: usize = HOST_ALLOCATOR_REGION_MIN - 0x1_0000;
    fn allocate_pages(
        &self,
        suggested_range: core::ops::Range<usize>,
        initial_permissions: MemoryRegionPermissions,
        can_grow_down: bool,
        populate_pages_immediately: bool,
        fixed_address_behavior: FixedAddressBehavior,
    ) -> Result<Self::RawMutPointer<u8>, AllocationError> {
        debug_assert!(ALIGN.is_multiple_of(self.sys_info.read().unwrap().dwPageSize as usize));
        debug_assert_alignment!(suggested_range, ALIGN);
        if suggested_range.start != 0
            && matches!(fixed_address_behavior, FixedAddressBehavior::Replace)
        {
            crate::lazy_file_map::forget(suggested_range.clone());
        }

        let reserve_only =
            initial_permissions.is_empty() && suggested_range.len() >= RESERVE_ONLY_THRESHOLD;
        let reserve_and_commit = |r: core::ops::Range<usize>,
                                  flags: Win32_Memory::PAGE_PROTECTION_FLAGS,
                                  floor: usize|
         -> *mut c_void {
            let aligned_start_addr = self.round_down_to_granu(r.start);
            let aligned_end_addr = self.round_up_to_granu(r.end);

            let lowest_start = core::cmp::max(
                <WindowsUserland as line::platform::PageManagementProvider<ALIGN>>::TASK_ADDR_MIN,
                self.round_down_to_granu(floor),
            );
            let mut addr_req = MEM_ADDRESS_REQUIREMENTS {
                LowestStartingAddress: lowest_start as *mut c_void,
                HighestEndingAddress: (<WindowsUserland as line::platform::PageManagementProvider<
                    ALIGN,
                >>::TASK_ADDR_MAX - 1) as *mut c_void,
                Alignment: 0,
            };
            let mut ext_param = MEM_EXTENDED_PARAMETER {
                Anonymous1: MEM_EXTENDED_PARAMETER_0 {
                    _bitfield: MemExtendedParameterAddressRequirements as u64,
                },
                Anonymous2: windows_sys::Win32::System::Memory::MEM_EXTENDED_PARAMETER_1 {
                    Pointer: (&raw mut addr_req).cast::<c_void>(),
                },
            };
            let ptr = if r.start == 0 {
                unsafe {
                    VirtualAlloc2(
                        GetCurrentProcess(),
                        core::ptr::null_mut(),
                        aligned_end_addr - aligned_start_addr,
                        Win32_Memory::MEM_RESERVE,
                        Win32_Memory::PAGE_NOACCESS,
                        &raw mut ext_param,
                        1,
                    )
                }
            } else {
                unsafe {
                    VirtualAlloc2(
                        GetCurrentProcess(),
                        aligned_start_addr as *mut c_void,
                        aligned_end_addr - aligned_start_addr,
                        Win32_Memory::MEM_RESERVE,
                        Win32_Memory::PAGE_NOACCESS,
                        core::ptr::null_mut(),
                        0,
                    )
                }
            };
            let maybe_already_reserved = ptr.is_null()
                && r.start != 0
                && unsafe { GetLastError() }
                    == windows_sys::Win32::Foundation::ERROR_INVALID_ADDRESS;
            if ptr.is_null() && !maybe_already_reserved {
                core::ptr::null_mut()
            } else {
                let commit_addr = if r.start == 0 {
                    ptr
                } else {
                    r.start as *mut c_void
                };
                if reserve_only {
                    let mut mbi = Win32_Memory::MEMORY_BASIC_INFORMATION::default();
                    let queried = unsafe {
                        Win32_Memory::VirtualQuery(
                            commit_addr,
                            &raw mut mbi,
                            core::mem::size_of::<Win32_Memory::MEMORY_BASIC_INFORMATION>(),
                        )
                    } != 0;
                    return if queried && mbi.State != Win32_Memory::MEM_FREE {
                        commit_addr
                    } else {
                        core::ptr::null_mut()
                    };
                }
                unsafe {
                    VirtualAlloc2(
                        GetCurrentProcess(),
                        commit_addr,
                        r.len(),
                        Win32_Memory::MEM_COMMIT,
                        flags,
                        core::ptr::null_mut(),
                        0,
                    )
                }
            }
        };

        let mut base_addr = suggested_range.start as *mut c_void;
        let mut placement_floor = 0usize;
        let size = suggested_range.len();
        let _ = can_grow_down;

        if suggested_range.start != 0 {
            assert!(suggested_range.start >= <WindowsUserland as line::platform::PageManagementProvider<ALIGN>>::
                                                            TASK_ADDR_MIN);
            assert!(suggested_range.end <= <WindowsUserland as line::platform::PageManagementProvider<ALIGN>>::
                                                            TASK_ADDR_MAX);

            let _fixed_addr_guard = ALLOCATE_PAGES_FIXED_ADDR_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let has_committed_page =
                process_memory_range_by_regions(suggested_range.clone(), |_, state| {
                    if state == Win32_Memory::MEM_COMMIT {
                        Err(())
                    } else {
                        Ok(true)
                    }
                })
                .is_err();
            let hint_foreign_claim = fixed_address_behavior == FixedAddressBehavior::Hint
                && find_foreign_claim(suggested_range.clone(), current_claim_owner()).is_some();
            let hint_shared_heap_hit = fixed_address_behavior == FixedAddressBehavior::Hint
                && overlaps_shared_kernel_heap(&suggested_range);
            if (has_committed_page || hint_foreign_claim || hint_shared_heap_hit)
                && fixed_address_behavior == FixedAddressBehavior::Hint
            {
                placement_floor = suggested_range.start;
                base_addr = core::ptr::null_mut();
            } else if (has_committed_page || overlaps_shared_kernel_heap(&suggested_range))
                && fixed_address_behavior == FixedAddressBehavior::NoReplace
            {
                return Err(AllocationError::AddressInUse);
            } else if fixed_address_behavior == FixedAddressBehavior::Replace
                && overlaps_shared_kernel_heap(&suggested_range)
            {
                return Err(AllocationError::AddressInUse);
            } else if fixed_address_behavior == FixedAddressBehavior::Replace && {
                let mut collision = None;
                for attempt in 0..5u32 {
                    let fc = find_foreign_claim(suggested_range.clone(), current_claim_owner());
                    let stack_overlap = find_live_stack_overlap(suggested_range.clone());
                    line_util_log::debug!(
                        start:% = suggested_range.start, end:% = suggested_range.end,
                        attempt:% = attempt,
                        found:% = fc.is_some(), has_committed_page:% = has_committed_page,
                        self_owner:? = current_claim_owner(),
                        foreign_owner:? = fc.as_ref().map(|(_, owner)| *owner),
                        foreign_range:? = fc.as_ref().map(|(r, _)| (r.start, r.end)),
                        stack_overlap:? = stack_overlap.as_ref().map(|r| (r.start, r.end));
                        "allocate_pages: Replace-mode foreign-claim check"
                    );
                    if fc.is_none() && stack_overlap.is_none() {
                        collision = None;
                        break;
                    }
                    collision = Some(());
                    if attempt + 1 < 5 {
                        std::thread::sleep(core::time::Duration::from_millis(2));
                    }
                }
                collision.is_some()
            } {
                if range_holds_real_memory(&suggested_range) {
                    base_addr = core::ptr::null_mut();
                } else {
                    purge_stale_claims(&suggested_range);
                }
            } else {
                let diag_requested_start = suggested_range.start;
                let mut out_of_commit = false;
                let mut placement_blocked = false;
                process_memory_range_by_regions(
                    suggested_range,
                    |r, state| -> Result<bool, std::convert::Infallible> {
                        let ok = match state {
                            Win32_Memory::MEM_RESERVE | Win32_Memory::MEM_COMMIT => {
                                let mut was_mapped_view = false;
                                let mut view_mbi = Win32_Memory::MEMORY_BASIC_INFORMATION::default();
                                let mut flank_before: Option<core::ops::Range<usize>> = None;
                                let mut flank_after: Option<core::ops::Range<usize>> = None;
                                let mut view_span: Option<core::ops::Range<usize>> = None;
                                if state == Win32_Memory::MEM_COMMIT {
                                    assert_eq!(
                                        fixed_address_behavior,
                                        FixedAddressBehavior::Replace,
                                        "raced with another memory allocator"
                                    );
                                    do_query_on_region(&mut view_mbi, r.start as *mut c_void);
                                    let mbi_type = view_mbi.Type;
                                    was_mapped_view = mbi_type == Win32_Memory::MEM_MAPPED
                                        || mbi_type == Win32_Memory::MEM_IMAGE;
                                    let view_base = view_mbi.AllocationBase as usize;
                                    let mut view_limit = view_base;
                                    if was_mapped_view && view_base != 0 {
                                        loop {
                                            let mut m = Win32_Memory::MEMORY_BASIC_INFORMATION::default();
                                            let queried = unsafe {
                                                Win32_Memory::VirtualQuery(
                                                    view_limit as *mut c_void,
                                                    &raw mut m,
                                                    core::mem::size_of::<
                                                        Win32_Memory::MEMORY_BASIC_INFORMATION,
                                                    >(),
                                                )
                                            } != 0;
                                            if !queried || m.AllocationBase as usize != view_base {
                                                break;
                                            }
                                            let next = m.BaseAddress as usize + m.RegionSize;
                                            if next <= view_limit {
                                                break;
                                            }
                                            view_limit = next;
                                        }
                                    }
                                    if was_mapped_view
                                        && view_base != 0
                                        && view_base <= r.start
                                        && view_limit >= r.end
                                    {
                                        view_span = Some(view_base..view_limit);
                                        flank_before = if view_base < r.start {
                                            Some(view_base..r.start)
                                        } else {
                                            None
                                        };
                                        flank_after = if view_limit > r.end {
                                            Some(r.end..view_limit)
                                        } else {
                                            None
                                        };
                                    } else {
                                        let view_start = view_mbi.BaseAddress as usize;
                                        let view_end = view_start + view_mbi.RegionSize;
                                        flank_before = if was_mapped_view && view_start < r.start {
                                            Some(view_start..r.start)
                                        } else {
                                            None
                                        };
                                        flank_after = if was_mapped_view && view_end > r.end {
                                            Some(r.end..view_end)
                                        } else {
                                            None
                                        };
                                    }
                                    let decommit_ok = if was_mapped_view {
                                        (unsafe {
                                            UnmapViewOfFileEx(
                                                Win32_Memory::MEMORY_MAPPED_VIEW_ADDRESS {
                                                    Value: r.start as *mut c_void,
                                                },
                                                0,
                                            )
                                        }) != 0
                                    } else {
                                        fn decommit_bisecting(range: core::ops::Range<usize>) -> bool {
                                            const PAGE: usize = 0x1000;
                                            if range.is_empty() {
                                                return true;
                                            }
                                            let ok = unsafe {
                                                VirtualFree(
                                                    range.start as *mut c_void,
                                                    range.len(),
                                                    Win32_Memory::MEM_DECOMMIT,
                                                )
                                            } != 0;
                                            if ok {
                                                return true;
                                            }
                                            if unsafe { GetLastError() } != windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER
                                            {
                                                return false;
                                            }
                                            if range.len() <= PAGE {
                                                return false;
                                            }
                                            let mid = range.start
                                                + ((range.len() / 2) / PAGE).max(1) * PAGE;
                                            decommit_bisecting(range.start..mid)
                                                && decommit_bisecting(mid..range.end)
                                        }
                                        decommit_bisecting(r.clone())
                                    };
                                    if !decommit_ok {
                                        let mut mbi =
                                            Win32_Memory::MEMORY_BASIC_INFORMATION::default();
                                        do_query_on_region(&mut mbi, r.start as *mut c_void);
                                    }
                                    assert!(
                                        decommit_ok,
                                        "VirtualFree(DECOMMIT) failed: {}",
                                        unsafe { GetLastError() }
                                    );
                                }
                                let ptr = if was_mapped_view {
                                    let anon_prot = match view_mbi.Protect {
                                        0 | Win32_Memory::PAGE_WRITECOPY => Win32_Memory::PAGE_READWRITE,
                                        Win32_Memory::PAGE_EXECUTE_WRITECOPY => {
                                            Win32_Memory::PAGE_EXECUTE_READWRITE
                                        }
                                        other => other,
                                    };
                                    let reserved_whole = view_span.clone().is_some_and(|span| {
                                        let lo = span.start;
                                        let hi = self.round_up_to_granu(span.end);
                                        let got = unsafe {
                                            VirtualAlloc2(
                                                GetCurrentProcess(),
                                                lo as *mut c_void,
                                                hi - lo,
                                                Win32_Memory::MEM_RESERVE,
                                                Win32_Memory::PAGE_NOACCESS,
                                                core::ptr::null_mut(),
                                                0,
                                            )
                                        };
                                        if got.is_null() {
                                            false
                                        } else {
                                            true
                                        }
                                    });
                                    if reserved_whole {
                                        for flank in
                                            [&flank_before, &flank_after].into_iter().flatten()
                                        {
                                            let _ = unsafe {
                                                VirtualAlloc2(
                                                    GetCurrentProcess(),
                                                    flank.start as *mut c_void,
                                                    flank.len(),
                                                    Win32_Memory::MEM_COMMIT,
                                                    anon_prot,
                                                    core::ptr::null_mut(),
                                                    0,
                                                )
                                            };
                                        }
                                        unsafe {
                                            VirtualAlloc2(
                                                GetCurrentProcess(),
                                                r.start as *mut c_void,
                                                r.len(),
                                                Win32_Memory::MEM_COMMIT,
                                                prot_flags(initial_permissions),
                                                core::ptr::null_mut(),
                                                0,
                                            )
                                        }
                                    } else {
                                        reserve_and_commit(
                                            r.clone(),
                                            prot_flags(initial_permissions),
                                            0,
                                        )
                                    }
                                } else {
                                    if reserve_only {
                                        r.start as *mut c_void
                                    } else {
                                        unsafe {
                                            VirtualAlloc2(
                                                GetCurrentProcess(),
                                                r.start as *mut c_void,
                                                r.len(),
                                                Win32_Memory::MEM_COMMIT,
                                                prot_flags(initial_permissions),
                                                core::ptr::null_mut(),
                                                0,
                                            )
                                        }
                                    }
                                };
                                !ptr.is_null()
                            }
                            Win32_Memory::MEM_FREE => {
                                if placement_blocked {
                                    return Ok(true);
                                }
                                let ptr =
                                    reserve_and_commit(r.clone(), prot_flags(initial_permissions), 0);
                                if ptr.is_null() {
                                    placement_blocked = true;
                                    return Ok(true);
                                }
                                true
                            }
                            _ => unimplemented!(
                                "Unexpected memory state: {:?} when allocating pages",
                                state
                            ),
                        };
                        if !ok {
                            let err = unsafe { GetLastError() };
                            if err == windows_sys::Win32::Foundation::ERROR_COMMITMENT_LIMIT
                                || err == windows_sys::Win32::Foundation::ERROR_NOT_ENOUGH_MEMORY
                                || err == windows_sys::Win32::Foundation::ERROR_COMMITMENT_MINIMUM
                            {
                                out_of_commit = true;
                                return Ok(true);
                            }
                        }
                        if ok && populate_pages_immediately {
                            do_prefetch_on_range(r.start, r.len());
                        }
                        Ok(ok)
                    },
                )
                .unwrap();
                if out_of_commit {
                    return Err(AllocationError::OutOfMemory);
                }
                if placement_blocked {
                    match fixed_address_behavior {
                        FixedAddressBehavior::Hint => {
                            placement_floor = diag_requested_start;
                            base_addr = core::ptr::null_mut();
                        }
                        FixedAddressBehavior::NoReplace => {
                            return Err(AllocationError::AddressInUse);
                        }
                        FixedAddressBehavior::Replace => {
                            return Err(AllocationError::OutOfMemory);
                        }
                    }
                }
                if !base_addr.is_null() {
                    claim_range(base_addr as usize..(base_addr as usize + size));
                    return Ok(UserMutPtr::from_ptr(base_addr.cast()));
                }
            }
        }

        debug_assert!(base_addr.is_null());
        let _fixed_addr_guard = ALLOCATE_PAGES_FIXED_ADDR_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut ptr = reserve_and_commit(0..size, prot_flags(initial_permissions), placement_floor);
        if ptr.is_null() && placement_floor != 0 {
            ptr = reserve_and_commit(0..size, prot_flags(initial_permissions), 0);
        }
        if ptr.is_null() {
            line_util_log::error!(
                size:% = size,
                os_error:% = std::io::Error::last_os_error();
                "allocate_pages: VirtualAlloc2(RESERVE|COMMIT) failed, reporting OutOfMemory"
            );
            return Err(AllocationError::OutOfMemory);
        }

        if populate_pages_immediately {
            do_prefetch_on_range(ptr as usize, size);
        }
        line_util_log::debug!(
            start:% = ptr as usize, end:% = (ptr as usize + size);
            "allocate_pages: claiming fresh-address (start==0 path) range"
        );
        claim_range(ptr as usize..(ptr as usize + size));
        Ok(UserMutPtr::from_ptr(ptr.cast::<u8>()))
    }

    fn release_mapping_claim(&self, range: core::ops::Range<usize>) {
        unclaim_range(range);
    }

    fn reserve_pages_without_commit(&self, range: core::ops::Range<usize>) -> bool {
        if range.start == 0 || range.start >= range.end {
            return false;
        }
        let aligned_start = self.round_down_to_granu(range.start);
        let aligned_end = self.round_up_to_granu(range.end);
        let _fixed_addr_guard = ALLOCATE_PAGES_FIXED_ADDR_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        unsafe {
            VirtualAlloc2(
                GetCurrentProcess(),
                aligned_start as *mut c_void,
                aligned_end - aligned_start,
                Win32_Memory::MEM_RESERVE,
                Win32_Memory::PAGE_NOACCESS,
                core::ptr::null_mut(),
                0,
            )
        };
        let mut address = range.start;
        while address < range.end {
            let mut mbi = Win32_Memory::MEMORY_BASIC_INFORMATION::default();
            let queried = unsafe {
                Win32_Memory::VirtualQuery(
                    address as *const c_void,
                    &raw mut mbi,
                    core::mem::size_of::<Win32_Memory::MEMORY_BASIC_INFORMATION>(),
                ) != 0
            };
            if !queried {
                return false;
            }
            let region_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
            if mbi.State == Win32_Memory::MEM_FREE {
                let free_start = address.max(mbi.BaseAddress as usize);
                let free_end = range.end.min(region_end);
                let outer_start = self.round_down_to_granu(free_start);
                let outer_end = self.round_up_to_granu(free_end);
                let reserved = unsafe {
                    VirtualAlloc2(
                        GetCurrentProcess(),
                        outer_start as *mut c_void,
                        outer_end - outer_start,
                        Win32_Memory::MEM_RESERVE,
                        Win32_Memory::PAGE_NOACCESS,
                        core::ptr::null_mut(),
                        0,
                    )
                };
                if reserved.is_null() {
                    let inner_start = self.round_up_to_granu(free_start);
                    let inner_end = self.round_down_to_granu(free_end);
                    if inner_start < inner_end {
                        unsafe {
                            VirtualAlloc2(
                                GetCurrentProcess(),
                                inner_start as *mut c_void,
                                inner_end - inner_start,
                                Win32_Memory::MEM_RESERVE,
                                Win32_Memory::PAGE_NOACCESS,
                                core::ptr::null_mut(),
                                0,
                            )
                        };
                    }
                }
            }
            if region_end <= address {
                return false;
            }
            address = region_end;
        }
        let mut address = range.start;
        while address < range.end {
            let mut mbi = Win32_Memory::MEMORY_BASIC_INFORMATION::default();
            let queried = unsafe {
                Win32_Memory::VirtualQuery(
                    address as *const c_void,
                    &raw mut mbi,
                    core::mem::size_of::<Win32_Memory::MEMORY_BASIC_INFORMATION>(),
                ) != 0
            };
            if !queried {
                return false;
            }
            if mbi.State == Win32_Memory::MEM_FREE {
                return false;
            }
            let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
            if next <= address {
                return false;
            }
            address = next;
        }
        true
    }

    unsafe fn deallocate_pages(
        &self,
        range: core::ops::Range<usize>,
    ) -> Result<(), line::platform::page_mgmt::DeallocationError> {
        debug_assert_alignment!(range, ALIGN);
        crate::lazy_fork_commit::invalidate_guarded_range(&range);
        crate::lazy_file_map::forget(range.clone());
        let _fixed_addr_guard = ALLOCATE_PAGES_FIXED_ADDR_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        process_memory_range_by_regions(
            range.clone(),
            |r, state| -> Result<bool, std::convert::Infallible> {
                if state == Win32_Memory::MEM_FREE {
                    return Ok(true);
                }
                let mut mbi = Win32_Memory::MEMORY_BASIC_INFORMATION::default();
                let queried = unsafe {
                    Win32_Memory::VirtualQuery(
                        r.start as *const c_void,
                        &raw mut mbi,
                        core::mem::size_of::<Win32_Memory::MEMORY_BASIC_INFORMATION>(),
                    ) != 0
                };
                if queried && mbi.Type == Win32_Memory::MEM_MAPPED {
                    return Ok(true);
                }
                let _ = unsafe {
                    VirtualFree(r.start as *mut c_void, r.len(), Win32_Memory::MEM_DECOMMIT)
                };
                Ok(true)
            },
        )
        .expect("deallocate_pages failed");
        Ok(())
    }

    fn try_lazy_file_pages(
        &self,
        range: core::ops::Range<usize>,
        source_data: &'static [u8],
        permissions: MemoryRegionPermissions,
    ) -> bool {
        crate::lazy_file_map::enabled()
            && crate::lazy_file_map::register(range, source_data, prot_flags(permissions))
    }

    unsafe fn update_permissions(
        &self,
        range: core::ops::Range<usize>,
        new_permissions: MemoryRegionPermissions,
    ) -> Result<(), line::platform::page_mgmt::PermissionUpdateError> {
        debug_assert_alignment!(range, ALIGN);
        let flags = prot_flags(new_permissions);
        crate::lazy_fork_commit::invalidate_guarded_range(&range);
        let protect_now = crate::lazy_file_map::permission_update_ranges(range, flags);
        let _guard = VIRTUAL_PROTECT_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut denied = false;
        for range in protect_now {
            process_memory_range_by_regions(
                range,
                |r, state| -> Result<bool, std::convert::Infallible> {
                    if state == Win32_Memory::MEM_RESERVE {
                        if flags == Win32_Memory::PAGE_NOACCESS {
                            return Ok(true);
                        }
                        let committed = unsafe {
                            VirtualAlloc2(
                                GetCurrentProcess(),
                                r.start as *mut c_void,
                                r.len(),
                                Win32_Memory::MEM_COMMIT,
                                flags,
                                core::ptr::null_mut(),
                                0,
                            )
                        };
                        if committed.is_null() {
                            denied = true;
                        }
                        return Ok(true);
                    }
                    let mut old_protect: u32 = 0;
                    let ok = unsafe {
                        VirtualProtect(r.start as *mut c_void, r.len(), flags, &raw mut old_protect)
                    } != 0;
                    if !ok {
                        denied = true;
                    }
                    Ok(true)
                },
            )
            .expect("update_permissions failed");
        }
        if denied {
            return Err(line::platform::page_mgmt::PermissionUpdateError::OutOfMemory);
        }
        Ok(())
    }

    fn reserved_pages(&self) -> impl Iterator<Item = &std::ops::Range<usize>> {
        self.reserved_pages.iter()
    }

    fn try_allocate_cow_pages(
        &self,
        suggested_start: usize,
        source_data: &'static [u8],
        permissions: MemoryRegionPermissions,
        fixed_address_behavior: FixedAddressBehavior,
        verified_safe_padding: usize,
    ) -> Result<(Self::RawMutPointer<u8>, Option<(usize, usize)>), CowAllocationError> {
        const ALLOCATION_GRANULARITY: usize = 0x1_0000;

        let Some((file_path, file_offset)) = self.lookup_cow_region(source_data) else {
            return Err(CowAllocationError::UnsupportedSourceRegion);
        };
        let aligned_offset = file_offset - (file_offset % ALLOCATION_GRANULARITY);
        let needed_padding = file_offset - aligned_offset;
        if needed_padding > verified_safe_padding {
            return Err(CowAllocationError::Unaligned);
        }
        let view_padding = needed_padding;

        let file_path_wide: alloc::vec::Vec<u16> = file_path
            .as_os_str()
            .encode_wide()
            .chain(core::iter::once(0))
            .collect();

        let file_handle = unsafe {
            CreateFileW(
                file_path_wide.as_ptr(),
                Win32_Foundation::GENERIC_READ,
                FILE_SHARE_READ,
                core::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                Win32_Foundation::HANDLE::default(),
            )
        };
        if file_handle == Win32_Foundation::INVALID_HANDLE_VALUE {
            return Err(CowAllocationError::InternalFailure);
        }

        let map_protect = if permissions.contains(MemoryRegionPermissions::EXEC) {
            Win32_Memory::PAGE_EXECUTE_WRITECOPY
        } else {
            Win32_Memory::PAGE_WRITECOPY
        };
        let mapping_handle = unsafe {
            CreateFileMappingW(
                file_handle,
                core::ptr::null(),
                map_protect,
                0,
                0,
                core::ptr::null(),
            )
        };
        unsafe {
            let _ = windows_sys::Win32::Foundation::CloseHandle(file_handle);
        }
        if mapping_handle.is_null() {
            return Err(CowAllocationError::InternalFailure);
        }

        let mut addr_req = MEM_ADDRESS_REQUIREMENTS {
            LowestStartingAddress: <WindowsUserland as line::platform::PageManagementProvider<
                ALIGN,
            >>::TASK_ADDR_MIN as *mut c_void,
            HighestEndingAddress: (<WindowsUserland as line::platform::PageManagementProvider<
                ALIGN,
            >>::TASK_ADDR_MAX
                - 1) as *mut c_void,
            Alignment: 0,
        };
        let mut ext_param = MEM_EXTENDED_PARAMETER {
            Anonymous1: MEM_EXTENDED_PARAMETER_0 {
                _bitfield: MemExtendedParameterAddressRequirements as u64,
            },
            Anonymous2: windows_sys::Win32::System::Memory::MEM_EXTENDED_PARAMETER_1 {
                Pointer: (&raw mut addr_req).cast::<c_void>(),
            },
        };
        let view_protect = prot_flags(permissions);
        let map_offset = aligned_offset as u64;
        let map_len = source_data.len() + view_padding;
        let mut try_map = |base_addr: *const c_void, constrained: bool| unsafe {
            if constrained {
                MapViewOfFile3(
                    mapping_handle,
                    GetCurrentProcess(),
                    base_addr,
                    map_offset,
                    map_len,
                    0,
                    view_protect,
                    &raw mut ext_param,
                    1,
                )
            } else {
                MapViewOfFile3(
                    mapping_handle,
                    GetCurrentProcess(),
                    base_addr,
                    map_offset,
                    map_len,
                    0,
                    view_protect,
                    core::ptr::null_mut(),
                    0,
                )
            }
        };
        let base_addr = if suggested_start == 0 {
            core::ptr::null()
        } else {
            (suggested_start - view_padding) as *const c_void
        };
        let mut view = try_map(base_addr, base_addr.is_null());
        if view.Value.is_null()
            && !base_addr.is_null()
            && fixed_address_behavior == FixedAddressBehavior::Hint
        {
            view = try_map(core::ptr::null(), true);
        }
        unsafe {
            let _ = windows_sys::Win32::Foundation::CloseHandle(mapping_handle);
        }
        if view.Value.is_null() {
            let err = unsafe { GetLastError() };
            if fixed_address_behavior == FixedAddressBehavior::NoReplace
                && (err == Win32_Foundation::ERROR_INVALID_ADDRESS
                    || err == Win32_Foundation::ERROR_MAPPED_ALIGNMENT)
            {
                return Err(CowAllocationError::InternalFailure);
            }
            return Err(CowAllocationError::InternalFailure);
        }
        let content_ptr = unsafe { view.Value.cast::<u8>().add(view_padding) };
        let padding_range = if view_padding == 0 {
            None
        } else {
            Some((view.Value as usize, view_padding))
        };
        Ok((UserMutPtr::from_ptr(content_ptr), padding_range))
    }

    type SharedMemoryHandle = usize;

    fn create_shared_memory(
        &self,
        size: usize,
    ) -> Result<Self::SharedMemoryHandle, SharedMemoryError> {
        let n = ANON_SHM_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("Local\\line_anon_shm_{}_{n:x}", std::process::id());
        <WindowsUserland as line::platform::PageManagementProvider<ALIGN>>::create_named_shared_memory(
            self, &name, size,
        )
    }

    fn shared_memory_object_name(
        &self,
        handle: Self::SharedMemoryHandle,
    ) -> Option<(SharedMemoryName, SharedObjectKind)> {
        let names = SHM_OBJECT_NAMES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (name, kind) = names.get(&handle)?;
        Some((SharedMemoryName::new(name)?, *kind))
    }

    fn export_fork_shared_regions(&self, regions: &[SharedRegionCarry]) {
        let mut slot = FORK_SHARED_EXPORT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = regions.to_vec();
    }

    fn carried_fork_shared_regions(&self) -> alloc::vec::Vec<SharedRegionCarry> {
        let Some(raw) = std::env::var_os(FORK_CHILD_SHARED_REGIONS_ENV_VAR) else {
            return alloc::vec::Vec::new();
        };
        unsafe {
            std::env::remove_var(FORK_CHILD_SHARED_REGIONS_ENV_VAR);
        }
        let Some(raw) = raw.to_str() else {
            return alloc::vec::Vec::new();
        };
        let mut out = alloc::vec::Vec::new();
        for entry in raw.split(';') {
            if entry.is_empty() {
                continue;
            }
            let mut f = entry.split(':');
            let (
                Some(start),
                Some(end),
                Some(size),
                Some(flags),
                Some(perms),
                Some(kind),
                Some(name_hex),
            ) = (
                f.next(),
                f.next(),
                f.next(),
                f.next(),
                f.next(),
                f.next(),
                f.next(),
            )
            else {
                continue;
            };
            if f.next().is_some() {
                continue;
            }
            let (Ok(start), Ok(end), Ok(size), Ok(flags), Ok(perms)) = (
                usize::from_str_radix(start, 16),
                usize::from_str_radix(end, 16),
                usize::from_str_radix(size, 16),
                u32::from_str_radix(flags, 16),
                u8::from_str_radix(perms, 16),
            ) else {
                continue;
            };
            if start >= end {
                continue;
            }
            let kind = match kind {
                "N" => SharedObjectKind::Named,
                "F" => SharedObjectKind::FileBacked,
                _ => continue,
            };
            let Some(bytes) = unhex(name_hex) else {
                continue;
            };
            let Ok(name) = std::str::from_utf8(&bytes) else {
                continue;
            };
            let Some(name) = SharedMemoryName::new(name) else {
                continue;
            };
            out.push(SharedRegionCarry {
                range: start..end,
                name,
                kind,
                size,
                perms: MemoryRegionPermissions::from_bits_truncate(perms),
                flags,
            });
        }
        out
    }

    fn create_named_shared_memory(
        &self,
        name: &str,
        size: usize,
    ) -> Result<Self::SharedMemoryHandle, SharedMemoryError> {
        let size_u64 = size as u64;
        let wide: std::vec::Vec<u16> = name.encode_utf16().chain(core::iter::once(0)).collect();
        #[expect(clippy::cast_possible_truncation)]
        let handle = unsafe {
            CreateFileMappingW(
                Win32_Foundation::INVALID_HANDLE_VALUE,
                core::ptr::null(),
                Win32_Memory::PAGE_EXECUTE_READWRITE,
                (size_u64 >> 32) as u32,
                size_u64 as u32,
                wide.as_ptr(),
            )
        };
        if handle.is_null() {
            return Err(SharedMemoryError::OutOfMemory);
        }
        register_shm_name(handle as usize, name.to_string(), SharedObjectKind::Named);
        Ok(handle as usize)
    }

    fn create_file_backed_named_shared_memory(
        &self,
        name: &str,
        size: usize,
    ) -> Result<Self::SharedMemoryHandle, SharedMemoryError> {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem as Win32_Storage;
        let Some(path) = sysvshm_file_path(name) else {
            return Err(SharedMemoryError::UnsupportedByPlatform);
        };
        let Some(directory) = path.parent() else {
            return Err(SharedMemoryError::UnsupportedByPlatform);
        };
        if std::fs::create_dir_all(directory).is_err() {
            return Err(SharedMemoryError::OutOfMemory);
        }
        let file = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .access_mode(
                Win32_Storage::FILE_GENERIC_READ
                    | Win32_Storage::FILE_GENERIC_WRITE
                    | Win32_Storage::FILE_GENERIC_EXECUTE,
            )
            .open(&path)
        {
            Ok(file) => file,
            Err(_) => {
                return Err(SharedMemoryError::OutOfMemory);
            }
        };
        let current = file.metadata().map_or(0, |meta| meta.len());
        if current < size as u64 && file.set_len(size as u64).is_err() {
            return Err(SharedMemoryError::OutOfMemory);
        }
        let section_name = alloc::format!("Local\\{name}");
        let wide: std::vec::Vec<u16> = section_name
            .encode_utf16()
            .chain(core::iter::once(0))
            .collect();
        let size_u64 = size as u64;
        #[expect(clippy::cast_possible_truncation)]
        let (size_high, size_low) = ((size_u64 >> 32) as u32, size_u64 as u32);
        let mut handle = unsafe {
            CreateFileMappingW(
                file.as_raw_handle(),
                core::ptr::null(),
                Win32_Memory::PAGE_EXECUTE_READWRITE,
                size_high,
                size_low,
                wide.as_ptr(),
            )
        };
        if handle.is_null() {
            handle = unsafe {
                CreateFileMappingW(
                    file.as_raw_handle(),
                    core::ptr::null(),
                    Win32_Memory::PAGE_READWRITE,
                    size_high,
                    size_low,
                    wide.as_ptr(),
                )
            };
        }
        drop(file);
        if handle.is_null() {
            return Err(SharedMemoryError::OutOfMemory);
        }
        register_shm_name(
            handle as usize,
            name.to_string(),
            SharedObjectKind::FileBacked,
        );
        Ok(handle as usize)
    }

    fn delete_file_backed_named_shared_memory(&self, name: &str) -> bool {
        let Some(path) = sysvshm_file_path(name) else {
            return false;
        };
        if let Ok(()) = std::fs::remove_file(&path) {
            true
        } else {
            false
        }
    }

    fn map_shared_memory(
        &self,
        handle: Self::SharedMemoryHandle,
        suggested_range: core::ops::Range<usize>,
        initial_permissions: MemoryRegionPermissions,
        fixed_address_behavior: FixedAddressBehavior,
    ) -> Result<Self::RawMutPointer<u8>, SharedMemoryError> {
        const ERROR_INVALID_ADDRESS: u32 = 487;
        debug_assert_alignment!(suggested_range, ALIGN);
        let mut addr_req = MEM_ADDRESS_REQUIREMENTS {
            LowestStartingAddress: <WindowsUserland as line::platform::PageManagementProvider<
                ALIGN,
            >>::TASK_ADDR_MIN as *mut c_void,
            HighestEndingAddress: (<WindowsUserland as line::platform::PageManagementProvider<
                ALIGN,
            >>::TASK_ADDR_MAX
                - 1) as *mut c_void,
            Alignment: 0,
        };
        let mut ext_param = MEM_EXTENDED_PARAMETER {
            Anonymous1: MEM_EXTENDED_PARAMETER_0 {
                _bitfield: MemExtendedParameterAddressRequirements as u64,
            },
            Anonymous2: windows_sys::Win32::System::Memory::MEM_EXTENDED_PARAMETER_1 {
                Pointer: (&raw mut addr_req).cast::<c_void>(),
            },
        };
        let requested_protection = prot_flags(initial_permissions);
        let map_protection = if requested_protection == Win32_Memory::PAGE_NOACCESS {
            Win32_Memory::PAGE_READONLY
        } else {
            requested_protection
        };
        let mut try_map = |base_addr: *const c_void, constrained: bool| unsafe {
            if constrained {
                MapViewOfFile3(
                    handle as *mut c_void,
                    GetCurrentProcess(),
                    base_addr,
                    0,
                    suggested_range.len(),
                    0,
                    map_protection,
                    &raw mut ext_param,
                    1,
                )
            } else {
                MapViewOfFile3(
                    handle as *mut c_void,
                    GetCurrentProcess(),
                    base_addr,
                    0,
                    suggested_range.len(),
                    0,
                    map_protection,
                    core::ptr::null_mut(),
                    0,
                )
            }
        };
        let base_addr = if suggested_range.start == 0 {
            core::ptr::null()
        } else {
            suggested_range.start as *const c_void
        };
        let mut view = try_map(base_addr, base_addr.is_null());
        if view.Value.is_null() && !base_addr.is_null() {
            let first_err = unsafe { GetLastError() };
            let address_failure = matches!(
                first_err,
                ERROR_INVALID_ADDRESS | Win32_Foundation::ERROR_MAPPED_ALIGNMENT
            );
            if fixed_address_behavior == FixedAddressBehavior::Hint && address_failure {
                view = try_map(core::ptr::null(), true);
            }
        }
        if view.Value.is_null() {
            let err = unsafe { GetLastError() };
            if fixed_address_behavior == FixedAddressBehavior::NoReplace
                && (err == Win32_Foundation::ERROR_INVALID_ADDRESS
                    || err == Win32_Foundation::ERROR_MAPPED_ALIGNMENT)
            {
                return Err(SharedMemoryError::AddressInUse);
            }
            return Err(SharedMemoryError::OutOfMemory);
        }
        if map_protection != requested_protection {
            let mut previous: u32 = 0;
            let protected = unsafe {
                VirtualProtect(
                    view.Value,
                    suggested_range.len(),
                    requested_protection,
                    &raw mut previous,
                )
            } != 0;
            if !protected {
                unsafe { UnmapViewOfFileEx(view, 0) };
                return Err(SharedMemoryError::OutOfMemory);
            }
        }
        Ok(UserMutPtr::from_ptr(view.Value.cast::<u8>()))
    }

    unsafe fn unmap_shared_memory(
        &self,
        range: core::ops::Range<usize>,
    ) -> Result<(), SharedMemoryError> {
        debug_assert_alignment!(range, ALIGN);
        {
            let mut live = ADV_SHM_VIEWS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for views in live.values_mut() {
                views.retain(|(addr, _)| *addr != range.start);
            }
        }
        let _guard = VIRTUAL_PROTECT_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ok = unsafe {
            UnmapViewOfFileEx(
                Win32_Memory::MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: range.start as *mut c_void,
                },
                0,
            )
        } != 0;
        if !ok {
            const ERROR_INVALID_ADDRESS: u32 = 487;
            const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
            const ERROR_OUTOFMEMORY: u32 = 14;
            let win_err = unsafe { GetLastError() };
            return Err(match win_err {
                ERROR_INVALID_ADDRESS => SharedMemoryError::AddressInUse,
                ERROR_NOT_ENOUGH_MEMORY | ERROR_OUTOFMEMORY => SharedMemoryError::OutOfMemory,
                _ => SharedMemoryError::Unaligned,
            });
        }
        Ok(())
    }

    fn close_shared_memory(
        &self,
        handle: Self::SharedMemoryHandle,
    ) -> Result<(), SharedMemoryError> {
        let _ = unsafe { Win32_Foundation::CloseHandle(handle as *mut c_void) };
        let mut names = SHM_OBJECT_NAMES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        names.remove(&handle);
        Ok(())
    }

    fn memory_is_shared_view(&self, range: core::ops::Range<usize>) -> bool {
        let mut info: Win32_Memory::MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
        let queried = unsafe {
            Win32_Memory::VirtualQuery(
                range.start as *const c_void,
                &raw mut info,
                core::mem::size_of::<Win32_Memory::MEMORY_BASIC_INFORMATION>(),
            )
        };
        if queried == 0 {
            return false;
        }
        let covers_whole_range = info.BaseAddress as usize <= range.start
            && info.BaseAddress as usize + info.RegionSize >= range.end;
        covers_whole_range
            && info.State == Win32_Memory::MEM_COMMIT
            && info.Type == Win32_Memory::MEM_MAPPED
    }
}

struct ConsoleStdinReader {
    buffer: std::sync::Mutex<std::collections::VecDeque<u8>>,
    ready: std::sync::Condvar,
    eof: core::sync::atomic::AtomicBool,
}

impl ConsoleStdinReader {
    fn get(platform: &'static WindowsUserland) -> &'static Self {
        platform.console_stdin_reader.get_or_init(|| {
            const GUEST_THREAD_STACK_SIZE: usize = 32 * 1024 * 1024;
            let reader = ConsoleStdinReader {
                buffer: std::sync::Mutex::new(std::collections::VecDeque::new()),
                ready: std::sync::Condvar::new(),
                eof: core::sync::atomic::AtomicBool::new(false),
            };
            std::thread::Builder::new()
                .name("line-console-stdin-reader".to_owned())
                .stack_size(GUEST_THREAD_STACK_SIZE)
                .spawn(move || Self::reader_thread_body(platform))
                .expect("failed to spawn console stdin reader thread");
            reader
        })
    }

    const CHUNK_LEN: u32 = 4096;

    fn disable_line_input_mode() {
        use windows_sys::Win32::System::Console::{
            ENABLE_LINE_INPUT, GetConsoleMode, STD_INPUT_HANDLE, SetConsoleMode,
        };

        let handle = unsafe { windows_sys::Win32::System::Console::GetStdHandle(STD_INPUT_HANDLE) };
        if handle.is_null() || handle == Win32_Foundation::INVALID_HANDLE_VALUE {
            return;
        }
        let mut mode: u32 = 0;
        if unsafe { GetConsoleMode(handle, &raw mut mode) } == 0 {
            return;
        }
        let _ = unsafe { SetConsoleMode(handle, mode & !ENABLE_LINE_INPUT) };
    }

    fn reader_thread_body(platform: &'static WindowsUserland) {
        use windows_sys::Win32::Storage::FileSystem::ReadFile;
        use windows_sys::Win32::System::Console::STD_INPUT_HANDLE;

        let this = Self::get(platform);
        Self::disable_line_input_mode();
        loop {
            let handle =
                unsafe { windows_sys::Win32::System::Console::GetStdHandle(STD_INPUT_HANDLE) };
            if handle.is_null() || handle == Win32_Foundation::INVALID_HANDLE_VALUE {
                this.eof.store(true, Ordering::SeqCst);
                this.ready.notify_all();
                return;
            }
            let mut chunk = [0u8; Self::CHUNK_LEN as usize];
            let mut read: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    handle,
                    chunk.as_mut_ptr(),
                    Self::CHUNK_LEN,
                    &raw mut read,
                    core::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == Win32_Foundation::ERROR_BROKEN_PIPE {
                    this.eof.store(true, Ordering::SeqCst);
                    this.ready.notify_all();
                    return;
                }
                line_util_log::error!(
                    err:% = err;
                    "ReadFile(STD_INPUT_HANDLE) failed in the console pump; ending stdin as EOF"
                );
                this.eof.store(true, Ordering::SeqCst);
                this.ready.notify_all();
                return;
            }
            if read == 0 {
                this.eof.store(true, Ordering::SeqCst);
                this.ready.notify_all();
                return;
            }
            let read = usize::try_from(read).unwrap_or(chunk.len());
            let mut buffer = this.buffer.lock().unwrap();
            let was_empty = buffer.is_empty();
            buffer.extend(&chunk[..read]);
            drop(buffer);
            if was_empty {
                this.ready.notify_all();
            }
        }
    }

    fn read(&self, buf: &mut [u8]) -> usize {
        let mut buffer = self.buffer.lock().unwrap();
        loop {
            if !buffer.is_empty() {
                let len = buffer.len().min(buf.len());
                for slot in &mut buf[..len] {
                    *slot = buffer.pop_front().unwrap();
                }
                return len;
            }
            if self.eof.load(Ordering::SeqCst) {
                return 0;
            }
            buffer = self.ready.wait(buffer).unwrap();
        }
    }

    fn is_ready(&self) -> bool {
        !self.buffer.lock().unwrap().is_empty() || self.eof.load(Ordering::SeqCst)
    }
}

fn read_from_raw_handle(
    platform: &'static WindowsUserland,
    buf: &mut [u8],
) -> Result<usize, line::platform::StdioReadError> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_CHAR, GetFileType, ReadFile};
    use windows_sys::Win32::System::Console::STD_INPUT_HANDLE;

    let handle = unsafe { windows_sys::Win32::System::Console::GetStdHandle(STD_INPUT_HANDLE) };
    if handle.is_null() || handle == Win32_Foundation::INVALID_HANDLE_VALUE {
        return Ok(0);
    }
    if unsafe { GetFileType(handle) } == FILE_TYPE_CHAR {
        return Ok(ConsoleStdinReader::get(platform).read(buf));
    }
    let mut read: u32 = 0;
    let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    let ok = unsafe {
        ReadFile(
            handle,
            buf.as_mut_ptr(),
            len,
            &raw mut read,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err == Win32_Foundation::ERROR_BROKEN_PIPE {
            return Ok(0);
        }
        line_util_log::error!(
            err:% = err;
            "ReadFile(STD_INPUT_HANDLE) failed; reporting EIO to the guest"
        );
        return Err(line::platform::StdioReadError::Io);
    }
    Ok(read as usize)
}

fn stdin_ready_raw_handle(platform: &'static WindowsUserland) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_CHAR, FILE_TYPE_PIPE, GetFileType};
    use windows_sys::Win32::System::Console::STD_INPUT_HANDLE;
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;

    let handle = unsafe { windows_sys::Win32::System::Console::GetStdHandle(STD_INPUT_HANDLE) };
    if handle.is_null() || handle == Win32_Foundation::INVALID_HANDLE_VALUE {
        return true;
    }

    match unsafe { GetFileType(handle) } {
        FILE_TYPE_CHAR => ConsoleStdinReader::get(platform).is_ready(),
        FILE_TYPE_PIPE => {
            let mut available: u32 = 0;
            let ok = unsafe {
                PeekNamedPipe(
                    handle,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    &raw mut available,
                    core::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return true;
            }
            available > 0
        }
        _ => true,
    }
}

static STDOUT_WRITE_LOCK: Mutex<()> = Mutex::new(());
static STDERR_WRITE_LOCK: Mutex<()> = Mutex::new(());

pub(crate) static VIRTUAL_PROTECT_LOCK: Mutex<()> = Mutex::new(());

static ADV_SHM_VIEWS: Mutex<std::collections::BTreeMap<usize, Vec<(usize, usize)>>> =
    Mutex::new(std::collections::BTreeMap::new());

static SHM_OBJECT_NAMES: Mutex<
    std::collections::BTreeMap<usize, (std::string::String, SharedObjectKind)>,
> = Mutex::new(std::collections::BTreeMap::new());

static ANON_SHM_COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub const FORK_CHILD_SHARED_REGIONS_ENV_VAR: &str = "LINE_FORK_SHARED_REGIONS";

static FORK_SHARED_EXPORT: Mutex<alloc::vec::Vec<SharedRegionCarry>> =
    Mutex::new(alloc::vec::Vec::new());

pub fn take_fork_shared_regions() -> alloc::vec::Vec<SharedRegionCarry> {
    core::mem::take(
        &mut *FORK_SHARED_EXPORT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

fn register_shm_name(handle: usize, name: std::string::String, kind: SharedObjectKind) {
    let mut names = SHM_OBJECT_NAMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    names.insert(handle, (name, kind));
}

pub fn shm_section_handle(name: &str) -> Option<usize> {
    let names = SHM_OBJECT_NAMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    names
        .iter()
        .find(|(_, (n, _))| n == name)
        .map(|(handle, _)| *handle)
}

pub(crate) fn encode_fork_shared_regions(regions: &[SharedRegionCarry]) -> std::string::String {
    use std::fmt::Write as _;
    let mut out = std::string::String::new();
    for (i, r) in regions.iter().enumerate() {
        if i != 0 {
            out.push(';');
        }
        let kind = match r.kind {
            SharedObjectKind::Named => "N",
            SharedObjectKind::FileBacked => "F",
        };
        let _ = write!(
            out,
            "{:x}:{:x}:{:x}:{:x}:{:x}:{}:{}",
            r.range.start,
            r.range.end,
            r.size,
            r.flags,
            r.perms.bits(),
            kind,
            hex(r.name.as_str().as_bytes()),
        );
    }
    out
}

fn hex(bytes: &[u8]) -> std::string::String {
    let mut s = std::string::String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn unhex(s: &str) -> Option<alloc::vec::Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

pub(crate) static FORK_VERIFY_HEAL_LOCK: Mutex<()> = Mutex::new(());

thread_local! {
    static FORK_VERIFY_HEAL_DEPTH: Cell<u32> = const { Cell::new(0) };
}

pub(crate) struct ForkVerifyHealGuard {
    _outer: Option<std::sync::MutexGuard<'static, ()>>,
}

impl Drop for ForkVerifyHealGuard {
    fn drop(&mut self) {
        FORK_VERIFY_HEAL_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

pub(crate) fn lock_fork_verify_heal_reentrant() -> ForkVerifyHealGuard {
    let already_held = FORK_VERIFY_HEAL_DEPTH.with(|d| {
        let previous = d.get();
        d.set(previous.saturating_add(1));
        previous > 0
    });
    let outer = if already_held {
        None
    } else {
        Some(
            FORK_VERIFY_HEAL_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    };
    ForkVerifyHealGuard { _outer: outer }
}

const ALLOCATE_PAGES_FIXED_ADDR_LOCK: &Mutex<()> = &VIRTUAL_PROTECT_LOCK;

fn write_to_raw_handle(
    handle: windows_sys::Win32::Foundation::HANDLE,
    buf: &[u8],
    lock: &Mutex<()>,
) -> Result<usize, line::platform::StdioWriteError> {
    use windows_sys::Win32::Storage::FileSystem::WriteFile;

    if handle.is_null() || handle == Win32_Foundation::INVALID_HANDLE_VALUE {
        return Ok(buf.len());
    }
    let mut written: u32 = 0;
    let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    let _guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let ok = unsafe {
        WriteFile(
            handle,
            buf.as_ptr(),
            len,
            &raw mut written,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err == Win32_Foundation::ERROR_BROKEN_PIPE || err == Win32_Foundation::ERROR_NO_DATA {
            return Err(line::platform::StdioWriteError::Closed);
        }
        line_util_log::error!(
            err:% = err;
            "WriteFile(stdio handle) failed; reporting EIO to the guest"
        );
        return Err(line::platform::StdioWriteError::Io);
    }
    Ok(written as usize)
}

impl line::platform::StdioProvider for WindowsUserland {
    fn read_from_stdin(&self, buf: &mut [u8]) -> Result<usize, line::platform::StdioReadError> {
        read_from_raw_handle(self.as_static(), buf)
    }

    fn write_to(
        &self,
        stream: line::platform::StdioOutStream,
        buf: &[u8],
    ) -> Result<usize, line::platform::StdioWriteError> {
        use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};

        let (std_handle, lock) = match stream {
            line::platform::StdioOutStream::Stdout => (STD_OUTPUT_HANDLE, &STDOUT_WRITE_LOCK),
            line::platform::StdioOutStream::Stderr => (STD_ERROR_HANDLE, &STDERR_WRITE_LOCK),
        };
        let handle = unsafe { windows_sys::Win32::System::Console::GetStdHandle(std_handle) };
        write_to_raw_handle(handle, buf, lock)
    }

    fn is_a_tty(&self, stream: line::platform::StdioStream) -> bool {
        use line::platform::StdioStream;
        use std::io::IsTerminal as _;
        match stream {
            StdioStream::Stdin => std::io::stdin().is_terminal(),
            StdioStream::Stdout => std::io::stdout().is_terminal(),
            StdioStream::Stderr => std::io::stderr().is_terminal(),
        }
    }

    fn stdin_ready(&self) -> bool {
        stdin_ready_raw_handle(self.as_static())
    }

    fn tty_window_size(&self) -> Option<(u16, u16)> {
        use windows_sys::Win32::System::Console::{
            CONSOLE_SCREEN_BUFFER_INFO, GetConsoleScreenBufferInfo, STD_OUTPUT_HANDLE,
        };

        let handle =
            unsafe { windows_sys::Win32::System::Console::GetStdHandle(STD_OUTPUT_HANDLE) };
        if handle.is_null() || handle == Win32_Foundation::INVALID_HANDLE_VALUE {
            return None;
        }
        let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { core::mem::zeroed() };
        if unsafe { GetConsoleScreenBufferInfo(handle, &raw mut info) } == 0 {
            return None;
        }
        let cols = info
            .srWindow
            .Right
            .saturating_sub(info.srWindow.Left)
            .saturating_add(1);
        let rows = info
            .srWindow
            .Bottom
            .saturating_sub(info.srWindow.Top)
            .saturating_add(1);
        let cols = u16::try_from(cols).ok()?;
        let rows = u16::try_from(rows).ok()?;
        if cols == 0 || rows == 0 {
            return None;
        }
        Some((rows, cols))
    }
}

#[global_allocator]
static SLAB_ALLOC: line::mm::allocator::SafeZoneAllocator<'static, 34, WindowsUserland> =
    line::mm::allocator::SafeZoneAllocator::new();

fn raw_env_read_usize(name: &[u8]) -> Option<usize> {
    let mut buf = [0u8; 24];
    let len = unsafe {
        windows_sys::Win32::System::Environment::GetEnvironmentVariableA(
            name.as_ptr(),
            buf.as_mut_ptr(),
            u32::try_from(buf.len()).unwrap_or(u32::MAX),
        )
    };
    if len == 0 || len as usize >= buf.len() {
        return None;
    }
    let mut value: usize = 0;
    for &b in &buf[..len as usize] {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(usize::from(b - b'0'))?;
    }
    Some(value)
}

const SHARED_KERNEL_HEAP_BASE: usize = 0x7FF8_0000_0000;

const SHARED_KERNEL_HEAP_SIZE: usize = 128 * 1024 * 1024;

const SHARED_KERNEL_HEAP_STATE_UNINIT: u8 = 0;
const SHARED_KERNEL_HEAP_STATE_INITIALIZING: u8 = 1;
const SHARED_KERNEL_HEAP_STATE_READY: u8 = 2;

static SHARED_KERNEL_HEAP_STATE: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(SHARED_KERNEL_HEAP_STATE_UNINIT);

const SHARED_KERNEL_HEAP_CURSOR_OFFSET: usize = 0;

const SHARED_KERNEL_HEAP_DATA_OFFSET: usize = 0x1000;

fn shared_heap_cursor() -> &'static core::sync::atomic::AtomicUsize {
    let base = SHARED_KERNEL_HEAP_ACTUAL_BASE.load(Ordering::Acquire);
    debug_assert_ne!(base, 0, "shared_heap_cursor() called before heap init");
    unsafe {
        &*((base + SHARED_KERNEL_HEAP_CURSOR_OFFSET) as *const core::sync::atomic::AtomicUsize)
    }
}

static SHARED_KERNEL_HEAP_ACTUAL_BASE: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

fn shared_kernel_heap_occupied_range() -> Option<core::ops::Range<usize>> {
    let base = SHARED_KERNEL_HEAP_ACTUAL_BASE.load(Ordering::Acquire);
    if base == 0 {
        None
    } else {
        Some(base..base + SHARED_KERNEL_HEAP_SIZE)
    }
}

fn overlaps_shared_kernel_heap(range: &core::ops::Range<usize>) -> bool {
    shared_kernel_heap_occupied_range().is_some_and(|h| h.start < range.end && h.end > range.start)
}

static SHARED_KERNEL_HEAP_SECTION_HANDLE: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

pub(crate) const FORK_CHILD_SHARED_HEAP_SECTION_ENV_VAR: &str =
    "LINE_INTERNAL_FORK_CHILD_SHARED_HEAP_SECTION";

pub(crate) const FORK_CHILD_SHARED_HEAP_BASE_ENV_VAR: &str =
    "LINE_INTERNAL_FORK_CHILD_SHARED_HEAP_BASE";

fn init_shared_kernel_heap() {
    const MAX_ATTEMPTS: u32 = 8;
    loop {
        match SHARED_KERNEL_HEAP_STATE.compare_exchange(
            SHARED_KERNEL_HEAP_STATE_UNINIT,
            SHARED_KERNEL_HEAP_STATE_INITIALIZING,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(SHARED_KERNEL_HEAP_STATE_READY) => return,
            Err(_) => {
                core::hint::spin_loop();
            }
        }
    }

    if let (Some(handle_val), Some(base)) = (
        raw_env_read_usize(b"LINE_INTERNAL_FORK_CHILD_SHARED_HEAP_SECTION\0"),
        raw_env_read_usize(b"LINE_INTERNAL_FORK_CHILD_SHARED_HEAP_BASE\0"),
    ) {
        let inherited_section = handle_val as Win32_Foundation::HANDLE;
        let view = unsafe {
            MapViewOfFile3(
                inherited_section,
                GetCurrentProcess(),
                base as *const c_void,
                0,
                SHARED_KERNEL_HEAP_SIZE,
                0,
                Win32_Memory::PAGE_READWRITE,
                core::ptr::null_mut(),
                0,
            )
        };
        let landed = view.Value as usize;
        if !view.Value.is_null() && landed == base {
            SHARED_KERNEL_HEAP_SECTION_HANDLE.store(handle_val, Ordering::Release);
            SHARED_KERNEL_HEAP_ACTUAL_BASE.store(landed, Ordering::Release);
            SHARED_KERNEL_HEAP_STATE.store(SHARED_KERNEL_HEAP_STATE_READY, Ordering::Release);
            SHARED_KERNEL_HEAP_INHERITED_CHILD.store(true, Ordering::Release);
            return;
        }
    }

    let size_u64 = SHARED_KERNEL_HEAP_SIZE as u64;
    let size_high = (size_u64 >> 32) as u32;
    #[expect(clippy::cast_possible_truncation)]
    let size_low = size_u64 as u32;
    let mut section = core::ptr::null_mut();
    for attempt in 0..MAX_ATTEMPTS {
        section = unsafe {
            CreateFileMappingW(
                Win32_Foundation::INVALID_HANDLE_VALUE,
                core::ptr::null(),
                Win32_Memory::PAGE_READWRITE | Win32_Memory::SEC_RESERVE,
                size_high,
                size_low,
                core::ptr::null(),
            )
        };
        if !section.is_null() {
            break;
        }
        if attempt + 1 < MAX_ATTEMPTS {
            unsafe {
                windows_sys::Win32::System::Threading::Sleep(10 * (attempt + 1));
            }
        }
    }
    if section.is_null() {
        std::process::abort();
    }

    let mut view = unsafe {
        MapViewOfFile3(
            section,
            GetCurrentProcess(),
            SHARED_KERNEL_HEAP_BASE as *const c_void,
            0,
            SHARED_KERNEL_HEAP_SIZE,
            0,
            Win32_Memory::PAGE_READWRITE,
            core::ptr::null_mut(),
            0,
        )
    };
    let mut landed = view.Value as usize;
    if view.Value.is_null() || landed != SHARED_KERNEL_HEAP_BASE {
        view = unsafe {
            MapViewOfFile3(
                section,
                GetCurrentProcess(),
                core::ptr::null(),
                0,
                SHARED_KERNEL_HEAP_SIZE,
                0,
                Win32_Memory::PAGE_READWRITE,
                core::ptr::null_mut(),
                0,
            )
        };
        landed = view.Value as usize;
        if view.Value.is_null() {
            std::process::abort();
        }
    }

    SHARED_KERNEL_HEAP_SECTION_HANDLE.store(section as usize, Ordering::Release);
    SHARED_KERNEL_HEAP_ACTUAL_BASE.store(landed, Ordering::Release);

    let cursor_page_committed = unsafe {
        VirtualAlloc2(
            GetCurrentProcess(),
            landed as *mut c_void,
            SHARED_KERNEL_HEAP_DATA_OFFSET,
            Win32_Memory::MEM_COMMIT,
            Win32_Memory::PAGE_READWRITE,
            core::ptr::null_mut(),
            0,
        )
    };
    if cursor_page_committed.is_null() {
        std::process::abort();
    }
    unsafe {
        (*((landed + SHARED_KERNEL_HEAP_CURSOR_OFFSET) as *const core::sync::atomic::AtomicUsize))
            .store(landed + SHARED_KERNEL_HEAP_DATA_OFFSET, Ordering::Release);
    }
    SHARED_KERNEL_HEAP_STATE.store(SHARED_KERNEL_HEAP_STATE_READY, Ordering::Release);
}

pub(crate) fn shared_kernel_heap_export_for_fork_child() -> Option<(usize, usize)> {
    const HANDLE_FLAG_INHERIT: u32 = 1;
    if SHARED_KERNEL_HEAP_STATE.load(Ordering::Acquire) != SHARED_KERNEL_HEAP_STATE_READY {
        init_shared_kernel_heap();
    }
    if SHARED_KERNEL_HEAP_STATE.load(Ordering::Acquire) != SHARED_KERNEL_HEAP_STATE_READY {
        return None;
    }
    let handle_val = SHARED_KERNEL_HEAP_SECTION_HANDLE.load(Ordering::Acquire);
    let base = SHARED_KERNEL_HEAP_ACTUAL_BASE.load(Ordering::Acquire);
    if handle_val == 0 {
        return None;
    }
    let ok = unsafe {
        windows_sys::Win32::Foundation::SetHandleInformation(
            handle_val as Win32_Foundation::HANDLE,
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    };
    if ok == 0 {
        return None;
    }
    Some((handle_val, base))
}

pub(crate) fn shared_kernel_arena_alloc(layout: &std::alloc::Layout) -> Option<(usize, usize)> {
    let size = core::cmp::max(
        layout.size().next_power_of_two(),
        core::cmp::max(layout.align(), 0x1000) << 1,
    );

    if SHARED_KERNEL_HEAP_STATE.load(Ordering::Acquire) != SHARED_KERNEL_HEAP_STATE_READY {
        init_shared_kernel_heap();
    }

    let actual_base = SHARED_KERNEL_HEAP_ACTUAL_BASE.load(Ordering::Acquire);
    let cursor = shared_heap_cursor();
    let mut cur = cursor.load(Ordering::Acquire);
    let addr = loop {
        let next = cur.checked_add(size)?;
        if next > actual_base + SHARED_KERNEL_HEAP_SIZE {
            return None;
        }
        match cursor.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break cur,
            Err(actual) => cur = actual,
        }
    };

    let committed = unsafe {
        VirtualAlloc2(
            GetCurrentProcess(),
            addr as *mut c_void,
            size,
            Win32_Memory::MEM_COMMIT,
            Win32_Memory::PAGE_READWRITE,
            core::ptr::null_mut(),
            0,
        )
    };
    if committed.is_null() {
        std::process::abort();
    }
    Some((addr, size))
}

#[repr(C)]
struct SharedArcInner<T> {
    strong: core::sync::atomic::AtomicUsize,
    value: T,
}

pub struct SharedArc<T> {
    ptr: core::ptr::NonNull<SharedArcInner<T>>,
}

unsafe impl<T: Sync + Send> Send for SharedArc<T> {}
unsafe impl<T: Sync + Send> Sync for SharedArc<T> {}

impl<T> SharedArc<T> {
    fn new(value: T) -> Option<(Self, usize)> {
        let layout = std::alloc::Layout::new::<SharedArcInner<T>>();
        let (addr, _size) = shared_kernel_arena_alloc(&layout)?;
        let inner_ptr = addr as *mut SharedArcInner<T>;
        unsafe {
            inner_ptr.write(SharedArcInner {
                strong: core::sync::atomic::AtomicUsize::new(1),
                value,
            });
        }
        let base = SHARED_KERNEL_HEAP_ACTUAL_BASE.load(Ordering::Acquire);
        let offset = inner_ptr as usize - base;
        let ptr = unsafe { core::ptr::NonNull::new_unchecked(inner_ptr) };
        Some((SharedArc { ptr }, offset))
    }

    unsafe fn attach(offset: usize) -> Self {
        let base = SHARED_KERNEL_HEAP_ACTUAL_BASE.load(Ordering::Acquire);
        let inner_ptr = (base + offset) as *mut SharedArcInner<T>;
        let inner = unsafe { &*inner_ptr };
        inner.strong.fetch_add(1, Ordering::Relaxed);
        let ptr = unsafe { core::ptr::NonNull::new_unchecked(inner_ptr) };
        SharedArc { ptr }
    }
}

impl<T> Clone for SharedArc<T> {
    fn clone(&self) -> Self {
        unsafe { self.ptr.as_ref() }
            .strong
            .fetch_add(1, Ordering::Relaxed);
        SharedArc { ptr: self.ptr }
    }
}

impl<T> core::ops::Deref for SharedArc<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &unsafe { self.ptr.as_ref() }.value
    }
}

impl<T> Drop for SharedArc<T> {
    fn drop(&mut self) {
        unsafe { self.ptr.as_ref() }
            .strong
            .fetch_sub(1, Ordering::Release);
    }
}

static SHARED_LINEX_OFFSET: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(usize::MAX);
static SHARED_GLOBALSTATE_OFFSET: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(usize::MAX);

static SHARED_KERNEL_HEAP_INHERITED_CHILD: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

pub(crate) fn shared_kernel_state_slot_env_var(
    slot: line::platform::SharedKernelStateSlot,
) -> &'static str {
    match slot {
        line::platform::SharedKernelStateSlot::LineX => "LINE_INTERNAL_FORK_CHILD_LINEX_OFFSET",
        line::platform::SharedKernelStateSlot::ShimGlobalState => {
            "LINE_INTERNAL_FORK_CHILD_GLOBALSTATE_OFFSET"
        }
    }
}

pub(crate) fn shared_kernel_state_offset(
    slot: line::platform::SharedKernelStateSlot,
) -> Option<usize> {
    let cell = match slot {
        line::platform::SharedKernelStateSlot::LineX => &SHARED_LINEX_OFFSET,
        line::platform::SharedKernelStateSlot::ShimGlobalState => &SHARED_GLOBALSTATE_OFFSET,
    };
    let v = cell.load(Ordering::Acquire);
    (v != usize::MAX).then_some(v)
}

impl line::platform::SharedKernelStateProvider for WindowsUserland {
    type Handle<T: Send + Sync + 'static> = SharedArc<T>;

    fn is_shared_kernel_state_attach_child(
        &self,
        _slot: line::platform::SharedKernelStateSlot,
    ) -> bool {
        if SHARED_KERNEL_HEAP_STATE.load(Ordering::Acquire) != SHARED_KERNEL_HEAP_STATE_READY {
            init_shared_kernel_heap();
        }
        SHARED_KERNEL_HEAP_INHERITED_CHILD.load(Ordering::Acquire)
    }

    fn create_shared_kernel_state<T: Send + Sync + 'static>(
        &self,
        slot: line::platform::SharedKernelStateSlot,
        value: T,
    ) -> Self::Handle<T> {
        let (arc, offset) = SharedArc::new(value)
            .expect("shared_kernel_state: arena_alloc failed (arena exhausted)");
        let offset_cell = match slot {
            line::platform::SharedKernelStateSlot::LineX => &SHARED_LINEX_OFFSET,
            line::platform::SharedKernelStateSlot::ShimGlobalState => &SHARED_GLOBALSTATE_OFFSET,
        };
        offset_cell.store(offset, Ordering::Release);
        arc
    }

    fn attach_shared_kernel_state<T: Send + Sync + 'static>(
        &self,
        slot: line::platform::SharedKernelStateSlot,
    ) -> Option<Self::Handle<T>> {
        if SHARED_KERNEL_HEAP_STATE.load(Ordering::Acquire) != SHARED_KERNEL_HEAP_STATE_READY {
            init_shared_kernel_heap();
        }
        if !SHARED_KERNEL_HEAP_INHERITED_CHILD.load(Ordering::Acquire) {
            return None;
        }
        let offset = match slot {
            line::platform::SharedKernelStateSlot::LineX => {
                raw_env_read_usize(b"LINE_INTERNAL_FORK_CHILD_LINEX_OFFSET\0")
            }
            line::platform::SharedKernelStateSlot::ShimGlobalState => {
                raw_env_read_usize(b"LINE_INTERNAL_FORK_CHILD_GLOBALSTATE_OFFSET\0")
            }
        }?;
        let offset_cell = match slot {
            line::platform::SharedKernelStateSlot::LineX => &SHARED_LINEX_OFFSET,
            line::platform::SharedKernelStateSlot::ShimGlobalState => &SHARED_GLOBALSTATE_OFFSET,
        };
        offset_cell.store(offset, Ordering::Release);
        Some(unsafe { SharedArc::<T>::attach(offset) })
    }

    fn shared_kernel_arena_alloc_bytes(
        &self,
        layout: core::alloc::Layout,
    ) -> Option<core::ptr::NonNull<u8>> {
        let (addr, _size) = shared_kernel_arena_alloc(&layout)?;
        core::ptr::NonNull::new(addr as *mut u8)
    }
}

impl line::mm::allocator::MemoryProvider for WindowsUserland {
    fn alloc(layout: &std::alloc::Layout) -> Option<(usize, usize)> {
        let alignment = core::cmp::max(layout.align(), 0x1000);
        let size = core::cmp::max(layout.size().next_power_of_two(), alignment);

        let mut addr_req = MEM_ADDRESS_REQUIREMENTS {
            LowestStartingAddress: HOST_ALLOCATOR_REGION_MIN as *mut c_void,
            HighestEndingAddress: core::ptr::null_mut(),
            Alignment: alignment,
        };
        let mut ext_param = MEM_EXTENDED_PARAMETER {
            Anonymous1: MEM_EXTENDED_PARAMETER_0 {
                _bitfield: MemExtendedParameterAddressRequirements as u64,
            },
            Anonymous2: windows_sys::Win32::System::Memory::MEM_EXTENDED_PARAMETER_1 {
                Pointer: (&raw mut addr_req).cast::<c_void>(),
            },
        };

        let mut result = match unsafe {
            VirtualAlloc2(
                GetCurrentProcess(),
                core::ptr::null_mut(),
                size,
                Win32_Memory::MEM_COMMIT | Win32_Memory::MEM_RESERVE,
                Win32_Memory::PAGE_READWRITE,
                &raw mut ext_param,
                1,
            )
        } {
            addr if addr.is_null() => None,
            addr => Some((addr as usize, size)),
        };

        if result.is_none() {
            let fallback_size = size << 1;
            #[allow(unused_assignments)]
            {
                addr_req.Alignment = 0;
            }
            result = match unsafe {
                VirtualAlloc2(
                    GetCurrentProcess(),
                    core::ptr::null_mut(),
                    fallback_size,
                    Win32_Memory::MEM_COMMIT | Win32_Memory::MEM_RESERVE,
                    Win32_Memory::PAGE_READWRITE,
                    &raw mut ext_param,
                    1,
                )
            } {
                addr if addr.is_null() => None,
                addr => Some((addr as usize, fallback_size)),
            };
        }
        result
    }

    unsafe fn release_pages(addr: usize, len: usize) {
        unsafe {
            windows_sys::Win32::System::Memory::DiscardVirtualMemory(addr as *mut c_void, len);
        }
    }

    unsafe fn free(addr: usize) {
        let ok = unsafe { VirtualFree(addr as *mut c_void, 0, Win32_Memory::MEM_RELEASE) } != 0;
        assert!(ok, "VirtualFree(RELEASE) failed: {}", unsafe {
            GetLastError()
        });
    }
}

unsafe extern "C" {
    fn syscall_callback() -> isize;
    fn exception_callback() -> isize;
    fn interrupt_callback();
    fn switch_to_guest_start();
    fn switch_to_guest_end();
}

unsafe extern "C-unwind" fn init_handler(thread_ctx: &mut ThreadContext<'_>) {
    {
        let host_sp = thread_ctx.tls.host_sp.get().cast::<u8>();
        let page_size = 4096usize;
        let mut offset = page_size;
        while offset <= EXCEPTION_RECORD_RESERVE {
            let probe_addr = host_sp.wrapping_byte_sub(offset);
            unsafe {
                core::ptr::write_volatile(probe_addr, core::ptr::read_volatile(probe_addr));
            }
            offset += page_size;
        }
    }
    thread_ctx.call_shim(|shim, ctx, _interrupt| shim.init(ctx));
}

unsafe extern "C-unwind" fn syscall_handler(thread_ctx: &mut ThreadContext<'_>) {
    WindowsUserland::restore_thread_gs_base_if_cleared();
    thread_ctx.call_shim(|shim, ctx, _interrupt| shim.syscall(ctx));
}

unsafe extern "C-unwind" fn exception_handler(
    thread_ctx: &mut ThreadContext<'_>,
    exception_record: &EXCEPTION_RECORD,
) {
    let (exception, error_code, cr2) = match exception_record.ExceptionCode {
        Win32_Foundation::EXCEPTION_ACCESS_VIOLATION => {
            let info = exception_record.ExceptionInformation;
            let read_write_flag = info[0];
            let faulting_address = info[1];
            if read_write_flag == 0 && faulting_address == !0 {
                (Exception::GENERAL_PROTECTION_FAULT, 0, 0)
            } else {
                let present = {
                    let mut mbi = Win32_Memory::MEMORY_BASIC_INFORMATION::default();
                    let queried = unsafe {
                        Win32_Memory::VirtualQuery(
                            faulting_address as *const c_void,
                            &raw mut mbi,
                            core::mem::size_of::<Win32_Memory::MEMORY_BASIC_INFORMATION>(),
                        )
                    };
                    queried != 0 && mbi.State == Win32_Memory::MEM_COMMIT
                };
                let error_code: u32 = u32::from(present)
                    | (1 << 2)
                    | if read_write_flag == 1 { 1 << 1 } else { 0 }
                    | if read_write_flag == 8 { 1 << 4 } else { 0 };
                (Exception::PAGE_FAULT, error_code, faulting_address)
            }
        }
        Win32_Foundation::EXCEPTION_ILLEGAL_INSTRUCTION => (Exception::INVALID_OPCODE, 0, 0),
        Win32_Foundation::EXCEPTION_BREAKPOINT => (Exception::BREAKPOINT, 0, 0),
        Win32_Foundation::EXCEPTION_INT_DIVIDE_BY_ZERO => (Exception::DIVIDE_ERROR, 0, 0),
        code if code == 0xc0000096u32.cast_signed() => (Exception::INVALID_OPCODE, 0, 0),
        code if code == 0x80000001u32.cast_signed() => (Exception::PAGE_FAULT, 0b110, 0),
        code if code == 0xc00000fdu32.cast_signed() => (Exception::PAGE_FAULT, 0b110, 0),
        code if code == 0xc0000006u32.cast_signed() => (Exception::PAGE_FAULT, 0b100, 0),
        code if code == 0x80000004u32.cast_signed() => (Exception::BREAKPOINT, 0, 0),
        code if (0xc000008e..=0xc0000093).contains(&(code.cast_unsigned())) => {
            (Exception::DIVIDE_ERROR, 0, 0)
        }
        code => {
            static UNHANDLED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
            let seen = UNHANDLED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            if seen < 8 || seen.is_multiple_of(1024) {
                line_util_log::error!(
                    code:% = code, seen:% = seen + 1;
                    "unhandled Win32 exception code; delivering SIGSEGV to the guest"
                );
            }
            (Exception::PAGE_FAULT, 0b110, 0)
        }
    };

    let info = line::shim::ExceptionInfo {
        exception,
        error_code,
        cr2,
        kernel_mode: false,
    };

    thread_ctx.call_shim(|shim, ctx, _interrupt| shim.exception(ctx, &info));
}

unsafe extern "C-unwind" fn interrupt_handler(thread_ctx: &mut ThreadContext<'_>) {
    thread_ctx.tls.is_in_guest.set(false);
    thread_ctx.call_shim(|shim, ctx, interrupt| {
        if interrupt {
            shim.interrupt(ctx)
        } else {
            ContinueOperation::Resume
        }
    });
}

struct ThreadContext<'a> {
    shim: &'a dyn line::shim::EnterShim<ExecutionContext = line_common_linux::PtRegs>,
    ctx: &'a mut line_common_linux::PtRegs,
    tls: &'a TlsState,
}

impl ThreadContext<'_> {
    fn call_shim(
        &mut self,
        f: impl FnOnce(
            &dyn line::shim::EnterShim<ExecutionContext = line_common_linux::PtRegs>,
            &mut line_common_linux::PtRegs,
            bool,
        ) -> ContinueOperation,
    ) {
        let op = f(self.shim, self.ctx, self.tls.interrupt.replace(false));
        match op {
            ContinueOperation::Resume => {
                if !guest_context_is_plausible(self.ctx) {
                    line_util_log::error!(
                        rip:% = self.ctx.rip, rsp:% = self.ctx.rsp;
                        "implausible guest context on resume -- delivering SIGSEGV to the guest \
                         task instead of terminating the host"
                    );
                    let info = line::shim::ExceptionInfo {
                        exception: line::shim::Exception::PAGE_FAULT,
                        error_code: 0x14,
                        cr2: self.ctx.rip,
                        kernel_mode: false,
                    };
                    match self.shim.exception(self.ctx, &info) {
                        ContinueOperation::Resume if guest_context_is_plausible(self.ctx) => unsafe {
                            switch_to_guest(self.ctx)
                        },
                        _ => return,
                    }
                }
                unsafe { switch_to_guest(self.ctx) }
            }
            ContinueOperation::Terminate => {}
        }
    }
}

impl line::platform::ForkChildVerificationProvider for WindowsUserland {
    fn begin_fork_child_verification(
        &self,
        relocations: Arc<line::mm::AddressRelocations>,
        sigreturn_trampoline: usize,
    ) {
        fork_verify::begin(relocations, sigreturn_trampoline);
    }

    fn end_fork_child_verification(&self) {
        fork_verify::end();
        lazy_fork_commit::disarm_on_execve();
    }

    fn lock_fork_verify_heal(&self) -> impl Sized {
        lock_fork_verify_heal_reentrant()
    }

    fn current_thread_fork_relocations(&self) -> Option<Arc<line::mm::AddressRelocations>> {
        let tls = get_tls_ptr()?;
        let tls = unsafe { &*tls };
        tls.fork_verify.borrow().clone()
    }

    fn wait_for_cross_process_exit(&self, handle: line::platform::CrossProcessChildHandle) -> u32 {
        unsafe {
            process_fork::wait_for_thread_exit(handle.0 as windows_sys::Win32::Foundation::HANDLE)
        }
    }

    fn try_wait_for_cross_process_exit(
        &self,
        handle: line::platform::CrossProcessChildHandle,
    ) -> Option<u32> {
        unsafe {
            process_fork::try_wait_for_thread_exit(
                handle.0 as windows_sys::Win32::Foundation::HANDLE,
            )
        }
    }

    fn spawn_cross_process_exit_notifier(
        &'static self,
        handle: line::platform::CrossProcessChildHandle,
        on_exit: alloc::boxed::Box<dyn FnOnce(u32) + Send>,
    ) {
        let spawn_result = std::thread::Builder::new()
            .name("line-xproc-exit-notifier".to_owned())
            .spawn(move || {
                let raw_exit_code = self.wait_for_cross_process_exit(handle);
                on_exit(raw_exit_code);
            });
        if let Err(e) = spawn_result {
            line_util_log::warn!(
                err:% = e;
                "spawn_cross_process_exit_notifier: failed to spawn wait thread, exit notification for this child will never fire"
            );
        }
    }

    fn current_host_pid(&self) -> u32 {
        std::process::id()
    }

    fn cross_process_child_host_pid(
        &self,
        handle: line::platform::CrossProcessChildHandle,
    ) -> Option<u32> {
        let pid = unsafe {
            windows_sys::Win32::System::Threading::GetProcessIdOfThread(
                handle.0 as windows_sys::Win32::Foundation::HANDLE,
            )
        };
        (pid != 0).then_some(pid)
    }

    fn start_signal_wake_listener(
        &'static self,
        on_wake: alloc::boxed::Box<dyn Fn() + Send + Sync>,
    ) -> bool {
        static STARTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *STARTED.get_or_init(|| {
            let name = signal_wake_event_name(std::process::id());
            let event = unsafe {
                Win32_Threading::CreateEventW(core::ptr::null(), 0, 0, name.as_ptr())
            };
            if event.is_null() {
                line_util_log::warn!(
                    err:% = std::io::Error::last_os_error();
                    "start_signal_wake_listener: CreateEventW failed, cross-process signals to                      this process are only noticed at its next signal check"
                );
                return false;
            }
            let event = event as usize;
            let spawn_result = std::thread::Builder::new()
                .name("line-signal-wake-listener".to_owned())
                .spawn(move || {
                on_wake();
                loop {
                    let r = unsafe {
                        windows_sys::Win32::System::Threading::WaitForSingleObject(
                            event as windows_sys::Win32::Foundation::HANDLE,
                            windows_sys::Win32::System::Threading::INFINITE,
                        )
                    };
                    if r != 0 {
                        return;
                    }
                    on_wake();
                }
            });
            spawn_result.is_ok()
        })
    }

    fn wake_signal_listener(&self, host_pid: u32) -> bool {
        static HANDLES: std::sync::Mutex<Option<std::collections::HashMap<u32, usize>>> =
            std::sync::Mutex::new(None);
        for _ in 0..2 {
            let cached = HANDLES
                .lock()
                .unwrap()
                .get_or_insert_with(Default::default)
                .get(&host_pid)
                .copied();
            let handle = if let Some(h) = cached {
                h
            } else {
                let name = signal_wake_event_name(host_pid);
                let event = unsafe {
                    Win32_Threading::OpenEventW(
                        Win32_Threading::EVENT_MODIFY_STATE,
                        0,
                        name.as_ptr(),
                    )
                };
                if event.is_null() {
                    return false;
                }
                let mut map = HANDLES.lock().unwrap();
                let map = map.get_or_insert_with(Default::default);
                if map.len() >= 256 {
                    for (_, stale) in map.drain() {
                        unsafe {
                            Win32_Foundation::CloseHandle(stale as _);
                        }
                    }
                }
                map.insert(host_pid, event as usize);
                event as usize
            };
            if unsafe { Win32_Threading::SetEvent(handle as _) } != 0 {
                return true;
            }
            if let Some(map) = HANDLES.lock().unwrap().as_mut()
                && let Some(stale) = map.remove(&host_pid)
            {
                unsafe {
                    Win32_Foundation::CloseHandle(stale as _);
                }
            }
        }
        false
    }

    fn wait_for_host_process_exit(&self, host_pid: u32, timeout_ms: u32) -> bool {
        const SYNCHRONIZE: u32 = 0x0010_0000;
        let handle = unsafe { Win32_Threading::OpenProcess(SYNCHRONIZE, 0, host_pid) };
        if handle.is_null() {
            return true;
        }
        let exited = unsafe { Win32_Threading::WaitForSingleObject(handle, timeout_ms) } == 0;
        unsafe {
            Win32_Foundation::CloseHandle(handle);
        }
        exited
    }

    fn exit_host_process_quiesced(&self, exit_code: u32) -> bool {
        quiesce_network_worker();
        unsafe { Win32_Threading::ExitProcess(exit_code) }
    }

    fn terminate_host_process(&self, host_pid: u32, exit_code: u32) -> bool {
        if host_pid == 0 || host_pid == std::process::id() {
            return false;
        }
        let handle = unsafe {
            Win32_Threading::OpenProcess(Win32_Threading::PROCESS_TERMINATE, 0, host_pid)
        };
        if handle.is_null() {
            return false;
        }
        let ok = unsafe { Win32_Threading::TerminateProcess(handle, exit_code) } != 0;
        unsafe {
            Win32_Foundation::CloseHandle(handle);
        }
        ok
    }

    fn take_cross_process_writable_layer_export(
        &self,
        handle: line::platform::CrossProcessChildHandle,
    ) -> Option<alloc::vec::Vec<u8>> {
        let raw_handle = handle.0 as windows_sys::Win32::Foundation::HANDLE;
        let pid =
            unsafe { windows_sys::Win32::System::Threading::GetProcessIdOfThread(raw_handle) };
        if pid == 0 {
            return None;
        }
        let tar_path =
            std::env::var_os(process_fork::FORK_CHILD_TAR_PATH_ENV_VAR).or_else(|| {
                std::env::var_os(process_fork::FORK_CHILD_OCI_IMAGE_ENV_VAR)
                    .map(|_| std::ffi::OsString::from("oci-image"))
            })?;
        let export_path =
            process_fork::cross_process_writable_export_path(std::path::Path::new(&tar_path), pid);
        let bytes = std::fs::read(&export_path).ok()?;
        let _ = std::fs::remove_file(&export_path);
        Some(bytes)
    }

    fn spawn_cross_process_fork_child(
        &'static self,
        relocations: &line::mm::AddressRelocations,
        full_gprs: line::platform::ForkFullGprSnapshot,
        inherited_pipes: std::vec::Vec<(i32, line::platform::ForkPipeBridge)>,
        inherited_files: std::vec::Vec<line::platform::ForkInheritedFile>,
        inherited_eventfds: std::vec::Vec<line::platform::ForkInheritedEventfd>,
        inherited_shim_fds: std::vec::Vec<line::platform::ForkInheritedShimFd>,
        comm: [u8; 16],
        sigreturn_trampoline: usize,
        identity: line::platform::ForkChildIdentity,
    ) -> Option<line::platform::CrossProcessChildHandle> {
        std::env::var_os("LINE_PROCESS_FORK")?;
        let (lazy_file_map_path, pristine_spans) = crate::lazy_file_map::export_for_fork();
        let group_relocations = relocations.group_relocations();
        let vma_layout = relocations.vma_layout();
        let mut cached_region: Option<core::ops::Range<usize>> = None;
        let mut dead_region: Option<core::ops::Range<usize>> = None;
        let read_source_bytes = |range: core::ops::Range<usize>| {
            use line::platform::RawConstPointer as _;
            const PAGE: usize = line::mm::linux::PAGE_SIZE;
            let len = range.len();
            let mut out = vec![0u8; len];
            let mut any_readable = false;
            let mut off = 0usize;
            while off < len {
                let addr = range.start.wrapping_add(off);
                let chunk = (PAGE - (addr % PAGE)).min(len - off);
                let index = pristine_spans.partition_point(|span| span.end <= addr);
                if pristine_spans
                    .get(index)
                    .is_some_and(|span| span.start <= addr)
                {
                    off += chunk;
                    continue;
                }
                let in_cached_region = cached_region.as_ref().is_some_and(|r| r.contains(&addr));
                if dead_region.as_ref().is_some_and(|r| r.contains(&addr)) {
                    off += chunk;
                    continue;
                }
                if !in_cached_region {
                    let (readable, region) = fork_verify::region_readability(addr);
                    if readable {
                        cached_region = Some(region);
                    } else {
                        cached_region = None;
                        dead_region = Some(region);
                    }
                }
                if cached_region.is_some() {
                    let ptr = <Self as line::platform::RawPointerProvider>::RawConstPointer::<
                        u8,
                    >::from_usize(addr);
                    if let Some(bytes) = ptr.to_owned_slice(chunk) {
                        out[off..off + chunk].copy_from_slice(&bytes);
                        any_readable = true;
                    }
                }
                off += chunk;
            }
            any_readable.then_some(out)
        };
        let relocations_line = relocations
            .identity_for_cross_process()
            .serialize_for_diagnostic();
        let mut child_pipe_handles: std::vec::Vec<(
            i32,
            windows_sys::Win32::Foundation::HANDLE,
            process_fork::ChildPipeEnd,
        )> = std::vec::Vec::new();
        let mut pumps: std::vec::Vec<(usize, line::platform::ForkPipeBridge)> =
            std::vec::Vec::new();
        for (fd, bridge) in inherited_pipes {
            let which = match &bridge {
                line::platform::ForkPipeBridge::Sink(_) => process_fork::ChildPipeEnd::ChildWrites,
                line::platform::ForkPipeBridge::Source(_) => process_fork::ChildPipeEnd::ChildReads,
            }
            .with_cloexec(bridge.cloexec());
            match process_fork::create_inheritable_child_pipe(which) {
                Ok((local, child)) => {
                    child_pipe_handles.push((fd, child, which));
                    pumps.push((local as usize, bridge));
                }
                Err(e) => {
                    line_util_log::warn!(
                        err:% = e;
                        "spawn_cross_process_fork_child: could not create an inheritable pipe for a guest fd, caller should fall back to thread-based fork"
                    );
                    for (_, h, _) in &child_pipe_handles {
                        unsafe { windows_sys::Win32::Foundation::CloseHandle(*h) };
                    }
                    for (h, _) in &pumps {
                        unsafe {
                            windows_sys::Win32::Foundation::CloseHandle(
                                *h as windows_sys::Win32::Foundation::HANDLE,
                            )
                        };
                    }
                    return None;
                }
            }
        }

        let spawn_result = process_fork::spawn_process_fork_child(
            group_relocations,
            &vma_layout,
            read_source_bytes,
            full_gprs,
            relocations_line,
            &child_pipe_handles,
            &inherited_files,
            &inherited_eventfds,
            &inherited_shim_fds,
            comm,
            sigreturn_trampoline,
            identity,
            lazy_file_map_path.as_deref(),
        );
        match spawn_result {
            Ok(Some((pid, process_handle, thread_handle))) => {
                line_util_log::debug!(
                    pid:% = pid;
                    "spawn_cross_process_fork_child: child spawned and resumed successfully"
                );
                for (local, bridge) in pumps {
                    spawn_fork_child_pipe_pump(local, bridge, process_handle as usize);
                }
                Some(line::platform::CrossProcessChildHandle(
                    thread_handle as usize,
                ))
            }
            Ok(None) => {
                line_util_log::warn!(
                    "spawn_cross_process_fork_child: spawn/resume failed, caller should fall back to thread-based fork"
                );
                close_unused_pipe_ends(pumps);
                None
            }
            Err(e) => {
                line_util_log::warn!(
                    err:% = e;
                    "spawn_cross_process_fork_child: setup error, caller should fall back to thread-based fork"
                );
                close_unused_pipe_ends(pumps);
                None
            }
        }
    }

    fn spawn_exec_collision_child(
        &self,
        path: &str,
        argv: &[alloc::ffi::CString],
        envp: &[alloc::ffi::CString],
    ) -> Option<line::platform::ExecCollisionChildResult> {
        static EXEC_COLLISION_SEQ: core::sync::atomic::AtomicU64 =
            core::sync::atomic::AtomicU64::new(0);
        const EXEC_COLLISION_POLL_INTERVAL: std::time::Duration =
            std::time::Duration::from_millis(500);
        const EXEC_COLLISION_STALL_GRACE: std::time::Duration = std::time::Duration::from_secs(20);
        const EXEC_COLLISION_ABSOLUTE_CAP: std::time::Duration =
            std::time::Duration::from_secs(120);

        fn child_cpu_time_100ns(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<u64> {
            let mut creation = windows_sys::Win32::Foundation::FILETIME::default();
            let mut exit = windows_sys::Win32::Foundation::FILETIME::default();
            let mut kernel = windows_sys::Win32::Foundation::FILETIME::default();
            let mut user = windows_sys::Win32::Foundation::FILETIME::default();
            let ok = unsafe {
                windows_sys::Win32::System::Threading::GetProcessTimes(
                    handle,
                    &raw mut creation,
                    &raw mut exit,
                    &raw mut kernel,
                    &raw mut user,
                )
            };
            if ok == 0 {
                return None;
            }
            let as_u64 = |ft: windows_sys::Win32::Foundation::FILETIME| -> u64 {
                (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
            };
            Some(as_u64(kernel) + as_u64(user))
        }

        const MEANINGFUL_CPU_DELTA_100NS: u64 = 100_000;

        let exe = std::env::current_exe().ok()?;
        let mut cmd = std::process::Command::new(exe);

        if let Ok(image_ref) = std::env::var(process_fork::FORK_CHILD_OCI_IMAGE_ENV_VAR)
            && !image_ref.is_empty()
        {
            cmd.arg("--oci-image").arg(image_ref);
        } else if let Ok(tar_path) = std::env::var(process_fork::FORK_CHILD_TAR_PATH_ENV_VAR)
            && !tar_path.is_empty()
        {
            cmd.arg("--initial-files").arg(tar_path);
        } else {
            line_util_log::warn!(
                oci_image_env_var:% = process_fork::FORK_CHILD_OCI_IMAGE_ENV_VAR,
                tar_path_env_var:% = process_fork::FORK_CHILD_TAR_PATH_ENV_VAR;
                "spawn_exec_collision_child: neither env var is set on this process's own \
                 environment -- this process did not boot from an OCI image or a tar, so there is \
                 no rootfs to hand the child"
            );
            return None;
        }

        if let Some(snapshot) = process_fork::export_parent_writable_layer_for_child() {
            cmd.arg("--resume-from").arg(snapshot);
        }

        let export_path = std::env::temp_dir().join(format!(
            "line-execwrite-{}-{}.tar",
            std::process::id(),
            EXEC_COLLISION_SEQ.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
        ));
        cmd.arg("--export-writable-layer").arg(&export_path);

        for entry in envp {
            let Ok(entry) = entry.to_str() else {
                line_util_log::warn!(
                    "spawn_exec_collision_child: a guest envp entry was not valid UTF-8, dropping it"
                );
                continue;
            };
            cmd.arg("--env").arg(entry);
        }

        cmd.arg(path);
        for arg in argv.iter().skip(1) {
            let Ok(arg) = arg.to_str() else {
                line_util_log::warn!(
                    "spawn_exec_collision_child: a guest argv entry was not valid UTF-8, dropping it"
                );
                continue;
            };
            cmd.arg(arg);
        }

        cmd.env("LINE_PUBLISH", "");
        cmd.env(process_fork::EXEC_COLLISION_CHILD_ENV_VAR, "1");

        line_util_log::warn!(
            path:% = path;
            "spawn_exec_collision_child: this process's own address space cannot load this \
             image (a fixed-address collision with a still-live guest process) -- spawning a \
             fresh process instead of killing the guest, matching real Linux's own execve() \
             guarantee of a fresh address space"
        );

        let status = match cmd.spawn() {
            Ok(mut child) => {
                let handle = child.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
                let start = std::time::Instant::now();
                let mut cpu_at_stall_start = child_cpu_time_100ns(handle);
                let mut stall_started = start;
                loop {
                    match child.try_wait() {
                        Ok(Some(status)) => break Ok(status),
                        Ok(None) => {}
                        Err(e) => break Err(e),
                    }
                    let elapsed = start.elapsed();
                    if elapsed >= EXEC_COLLISION_ABSOLUTE_CAP {
                        line_util_log::warn!(
                            path:% = path, elapsed:? = elapsed;
                            "spawn_exec_collision_child: replacement process exceeded the absolute \
                             time cap even while making CPU progress -- killing it rather than \
                             blocking this guest thread forever"
                        );
                        let _ = child.kill();
                        let _ = child.wait();
                        break Err(std::io::Error::other(
                            "spawn_exec_collision_child: absolute time cap exceeded",
                        ));
                    }
                    let cpu_now = child_cpu_time_100ns(handle);
                    let made_progress = match (cpu_at_stall_start, cpu_now) {
                        (Some(before), Some(after)) => {
                            after.saturating_sub(before) > MEANINGFUL_CPU_DELTA_100NS
                        }
                        _ => false,
                    };
                    if made_progress {
                        cpu_at_stall_start = cpu_now;
                        stall_started = std::time::Instant::now();
                    } else if stall_started.elapsed() >= EXEC_COLLISION_STALL_GRACE {
                        line_util_log::warn!(
                            path:% = path, stalled_for:? = stall_started.elapsed();
                            "spawn_exec_collision_child: replacement process made no CPU progress \
                             for the whole grace period -- treating it as wedged (most likely \
                             blocked forever on a sibling guest process's AF_UNIX socket this \
                             genuinely separate OS process cannot reach) and killing it rather than \
                             blocking this guest thread forever"
                        );
                        let _ = child.kill();
                        let _ = child.wait();
                        break Err(std::io::Error::other(
                            "spawn_exec_collision_child: stalled with no CPU progress",
                        ));
                    }
                    std::thread::sleep(EXEC_COLLISION_POLL_INTERVAL);
                }
            }
            Err(e) => Err(e),
        };
        match status {
            Ok(status) => {
                let raw_status = status.code().unwrap_or(-1);
                let exported_writable_layer = match std::fs::read(&export_path) {
                    Ok(bytes) => {
                        line_util_log::warn!(
                            path:% = path, bytes:% = bytes.len();
                            "spawn_exec_collision_child: read back the child's exported writable layer"
                        );
                        Some(bytes)
                    }
                    Err(e) => {
                        line_util_log::warn!(
                            path:% = path, export_path:? = export_path, error:% = e;
                            "spawn_exec_collision_child: no exported writable layer to read back \
                             (the child may not have reached its own exit path)"
                        );
                        None
                    }
                };
                if exported_writable_layer.is_some() {
                    let _ = process_fork::publish_as_container_fs_snapshot(export_path);
                }
                Some(line::platform::ExecCollisionChildResult {
                    raw_status,
                    exported_writable_layer,
                })
            }
            Err(e) => {
                line_util_log::warn!(
                    path:% = path, error:% = e;
                    "spawn_exec_collision_child: the replacement process did not exit normally -- \
                     falling back to killing the guest with SIGSEGV, matching a real execve() \
                     failure"
                );
                None
            }
        }
    }
}

fn close_unused_pipe_ends(pumps: std::vec::Vec<(usize, line::platform::ForkPipeBridge)>) {
    for (local, _bridge) in pumps {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(
                local as windows_sys::Win32::Foundation::HANDLE,
            )
        };
    }
}

fn spawn_fork_child_pipe_pump(
    local: usize,
    bridge: line::platform::ForkPipeBridge,
    child_process: usize,
) {
    const GUEST_THREAD_STACK_SIZE: usize = 32 * 1024 * 1024;
    std::thread::Builder::new()
        .name("line-fork-pipe-pump-parent".to_owned())
        .stack_size(GUEST_THREAD_STACK_SIZE)
        .spawn(move || {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};

        match bridge {
            line::platform::ForkPipeBridge::Sink(mut end) => {
                let mut buf = [0u8; 4096];
                loop {
                    let read = process_fork::read_from_inherited_handle(local, &mut buf);
                    if read == 0 {
                        line_util_log::debug!(
                            handle:% = local, owners:% = end.owners();
                            "fork-child pipe pump (parent): end of stream, releasing the guest pipe's write end so the guest's reader sees EOF"
                        );
                        break;
                    }
                    let mut off = 0usize;
                    while off < read {
                        match end.write(&buf[off..read]) {
                            Some(0) | None => break,
                            Some(n) => off += n,
                        }
                    }
                }
                drop(end);
            }
            line::platform::ForkPipeBridge::Source(mut end) => {
                const POLL: core::time::Duration = core::time::Duration::from_millis(2);
                const UNDRAINED_GRACE: core::time::Duration =
                    core::time::Duration::from_millis(500);
                const SNAPSHOT_BYTES: usize = 64 * 1024;
                let may_forward_buffered = end.buffered_belongs_to_child();
                let mut last_pending = usize::MAX;
                let mut undrained_since: Option<std::time::Instant> = None;

                let mut already_forwarded = 0usize;
                let mut snapshot = vec![0u8; SNAPSHOT_BYTES];
                let peeked = end.peek(&mut snapshot);
                if peeked > 0 {
                    if process_fork::write_all_to_inherited_handle(local, &snapshot[..peeked]) {
                        already_forwarded = peeked;
                        line_util_log::debug!(
                            handle:% = local, owners:% = end.owners(), bytes:% = peeked;
                            "fork-child pipe pump (parent): copied the bytes the guest pipe held at fork time into the child's inherited read end"
                        );
                    } else {
                        line_util_log::debug!(
                            handle:% = local, bytes:% = peeked;
                            "fork-child pipe pump (parent): the child was gone before it could take the bytes its parent held at fork time"
                        );
                    }
                }
                while end.owners() > 1 {
                    if end.peer_shutdown() {
                        break;
                    }
                    let pending = end.pending_bytes();
                    if !may_forward_buffered {
                        undrained_since = None;
                    } else if pending == 0 {
                        undrained_since = None;
                    } else if pending != last_pending {
                        last_pending = pending;
                        undrained_since = None;
                    } else {
                        let since = *undrained_since.get_or_insert_with(std::time::Instant::now);
                        if since.elapsed() >= UNDRAINED_GRACE {
                            line_util_log::debug!(
                                handle:% = local, owners:% = end.owners(), pending:% = pending;
                                "fork-child pipe pump (parent): the guest holds this pipe's read end without draining it, forwarding the buffered bytes to the child"
                            );
                            break;
                        }
                    }
                    if process_fork::process_has_exited(child_process) {
                        line_util_log::debug!(
                            handle:% = local;
                            "fork-child pipe pump (parent): child exited while the guest still held its own copy of this pipe's read end; nothing was forwarded"
                        );
                        unsafe { CloseHandle(local as HANDLE) };
                        return;
                    }
                    std::thread::sleep(POLL);
                }
                let mut buf = [0u8; 4096];
                loop {
                    match end.read(&mut buf) {
                        line::platform::ForkPipeRead::Bytes(n) => {
                            let already = already_forwarded.min(n);
                            already_forwarded -= already;
                            if already < n
                                && !process_fork::write_all_to_inherited_handle(
                                    local,
                                    &buf[already..n],
                                )
                            {
                                break;
                            }
                        }
                        line::platform::ForkPipeRead::Empty => {
                            if process_fork::process_has_exited(child_process) {
                                line_util_log::debug!(
                                    handle:% = local;
                                    "fork-child pipe pump (parent): child exited before the guest pipe produced anything more, closing its inherited read end"
                                );
                                break;
                            }
                        }
                        line::platform::ForkPipeRead::Eof => {
                            line_util_log::debug!(
                                handle:% = local;
                                "fork-child pipe pump (parent): guest pipe reached EOF, closing the child's inherited read end"
                            );
                            break;
                        }
                    }
                }
                drop(end);
            }
        }
        unsafe { CloseHandle(local as HANDLE) };
    })
        .expect("failed to spawn cross-process fork parent's pipe pump thread");
}

impl line::platform::SystemInfoProvider for WindowsUserland {
    fn get_syscall_entry_point(&self) -> usize {
        syscall_callback as *const () as usize
    }

    fn get_vdso_address(&self) -> Option<usize> {
        None
    }

    fn current_pid(&self) -> u32 {
        unsafe { Win32_Threading::GetCurrentProcessId() }
    }

    fn env_flag(&self, name: &str) -> bool {
        thread_local! {
            static CACHE: RefCell<std::vec::Vec<(std::string::String, bool)>> =
                const { RefCell::new(std::vec::Vec::new()) };
        }
        CACHE.with(|c| {
            let hit = c.borrow().iter().find(|(k, _)| k == name).map(|&(_, v)| v);
            if let Some(v) = hit {
                return v;
            }
            let v = std::env::var_os(name).is_some_and(|v| !v.is_empty());
            c.borrow_mut().push((name.into(), v));
            v
        })
    }

    fn env_value(&self, name: &str) -> Option<std::string::String> {
        thread_local! {
            static VALUE_CACHE: RefCell<
                std::vec::Vec<(std::string::String, Option<std::string::String>)>,
            > = const { RefCell::new(std::vec::Vec::new()) };
        }
        VALUE_CACHE.with(|c| {
            if let Some(v) = c
                .borrow()
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
            {
                return v;
            }
            let v = std::env::var_os(name)
                .and_then(|v| v.into_string().ok())
                .filter(|v| !v.is_empty());
            c.borrow_mut().push((name.into(), v.clone()));
            v
        })
    }

    fn spill_available(&self) -> bool {
        spill_directory().is_some()
    }

    fn spill_write(&self, slot: u32, offset: u64, bytes: &[u8]) -> bool {
        open_spill_file(slot)
            .and_then(|file| write_all_at(&file, offset, bytes))
            .is_some()
    }

    fn spill_set_len(&self, slot: u32, length: u64) -> bool {
        open_spill_file(slot)
            .and_then(|file| file.set_len(length).ok())
            .is_some()
    }

    fn spill_read_at(&self, slot: u32, offset: u64, buf: &mut [u8]) -> usize {
        use std::os::windows::fs::FileExt as _;
        open_spill_file(slot)
            .and_then(|file| file.seek_read(buf, offset).ok())
            .unwrap_or(0)
    }

    fn cpu_count(&self) -> usize {
        let count = self.sys_info.read().unwrap().dwNumberOfProcessors;
        usize::try_from(count).unwrap_or(1).max(1)
    }

    fn is_process_alive(&self, pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        let handle = unsafe {
            Win32_Threading::OpenProcess(Win32_Threading::PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        };
        if handle.is_null() {
            return false;
        }
        let mut exit_code: u32 = 0;
        let ok = unsafe { Win32_Threading::GetExitCodeProcess(handle, &raw mut exit_code) };
        unsafe {
            Win32_Foundation::CloseHandle(handle);
        }
        let alive = ok != 0 && exit_code == STILL_ACTIVE;
        alive
    }

    fn memory_info_kb(&self) -> (u64, u64) {
        const AVAIL_CEILING_KB: u64 = 2 * 1024 * 1024;
        let mut status = windows_sys::Win32::System::SystemInformation::MEMORYSTATUSEX {
            dwLength: u32::try_from(core::mem::size_of::<
                windows_sys::Win32::System::SystemInformation::MEMORYSTATUSEX,
            >())
            .unwrap_or(64),
            ..Default::default()
        };
        let ok = unsafe {
            windows_sys::Win32::System::SystemInformation::GlobalMemoryStatusEx(&raw mut status)
        };
        if ok == 0 {
            return (1024 * 1024, 512 * 1024);
        }
        let total_kb = status.ullTotalPhys / 1024;
        let avail_kb = (status.ullAvailPhys / 1024 / 2).min(AVAIL_CEILING_KB);
        (total_kb.max(1), avail_kb.max(64 * 1024))
    }
}

thread_local! {
    static PLATFORM_TLS: Cell<*mut ()> = const { Cell::new(core::ptr::null_mut()) };
}

unsafe impl line::platform::ThreadLocalStorageProvider for WindowsUserland {
    fn get_thread_local_storage() -> *mut () {
        PLATFORM_TLS.get()
    }

    unsafe fn replace_thread_local_storage(new_tls: *mut ()) -> *mut () {
        PLATFORM_TLS.replace(new_tls)
    }
}

impl line::platform::CrngProvider for WindowsUserland {
    fn fill_bytes_crng(&self, buf: &mut [u8]) {
        getrandom::fill(buf).expect("getrandom failed");
    }
}

impl line::mm::linux::VmemPageFaultHandler for WindowsUserland {
    unsafe fn handle_page_fault(
        &self,
        _fault_addr: usize,
        _flags: line::mm::linux::VmFlags,
        _error_code: u64,
    ) -> Result<(), line::mm::linux::PageFaultError> {
        unreachable!("host kernel handles page faults for Windows userland")
    }

    fn access_error(_error_code: u64, _flags: line::mm::linux::VmFlags) -> bool {
        unreachable!("host kernel handles page faults for Windows userland")
    }
}

fn signal_wake_event_name(host_pid: u32) -> std::vec::Vec<u16> {
    format!(r"Local\line-sigwake-{host_pid}")
        .encode_utf16()
        .chain(core::iter::once(0))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::thread::sleep;

    use crate::WindowsUserland;
    use crate::process_memory_range_by_regions;
    use line::platform::PageManagementProvider;
    use line::platform::RawConstPointer;
    use line::platform::RawMutex;
    use line::platform::page_mgmt::FixedAddressBehavior;
    use line::platform::page_mgmt::MemoryRegionPermissions;

    #[test]
    fn test_raw_mutex() {
        let mutex = std::sync::Arc::new(super::RawMutex::new());

        let copied_mutex = mutex.clone();
        std::thread::spawn(move || {
            sleep(core::time::Duration::from_millis(500));
            copied_mutex
                .inner
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            copied_mutex.wake_many(10);
        });

        assert!(mutex.block(0).is_ok());
    }

    #[test]
    fn test_reserved_pages() {
        let platform = WindowsUserland::new();
        let reserved_pages: Vec<_> =
            <WindowsUserland as PageManagementProvider<4096>>::reserved_pages(platform).collect();

        assert!(!reserved_pages.is_empty(), "No reserved pages found");

        let mut prev = 0;
        for page in reserved_pages {
            assert!(page.start >= prev);
            assert!(page.end > page.start);
            prev = page.end;
        }
    }

    #[test]
    fn test_page_provider() {
        let collect_regions = |r| {
            let mut regions = Vec::new();
            process_memory_range_by_regions(
                r,
                |region, state| -> Result<bool, core::convert::Infallible> {
                    regions.push((region, state));
                    Ok(true)
                },
            )
            .unwrap();
            regions
        };

        let platform = WindowsUserland::new();
        let system_allocation_granularity =
            platform.sys_info.read().unwrap().dwAllocationGranularity as usize;
        let addr = <WindowsUserland as PageManagementProvider<4096>>::allocate_pages(
            platform,
            0..0x1000,
            MemoryRegionPermissions::WRITE,
            false,
            true,
            FixedAddressBehavior::Hint,
        )
        .unwrap()
        .as_usize();
        assert_eq!(
            collect_regions(addr..addr + system_allocation_granularity),
            vec![
                (
                    addr..addr + 0x1000,
                    windows_sys::Win32::System::Memory::MEM_COMMIT
                ),
                (
                    addr + 0x1000..addr + system_allocation_granularity,
                    windows_sys::Win32::System::Memory::MEM_RESERVE
                ),
            ]
        );

        assert!(system_allocation_granularity >= 0x1_0000);
        let addr2 = <WindowsUserland as PageManagementProvider<4096>>::allocate_pages(
            platform,
            (addr + 0x8000)..(addr + 0x1_0000),
            MemoryRegionPermissions::WRITE,
            false,
            true,
            FixedAddressBehavior::Hint,
        )
        .unwrap()
        .as_usize();
        assert_eq!(addr2, addr + 0x8000);
        assert_eq!(
            collect_regions(addr..addr + 0x1_0000),
            vec![
                (
                    addr..addr + 0x1000,
                    windows_sys::Win32::System::Memory::MEM_COMMIT
                ),
                (
                    addr + 0x1000..addr + 0x8000,
                    windows_sys::Win32::System::Memory::MEM_RESERVE
                ),
                (
                    addr + 0x8000..addr + 0x1_0000,
                    windows_sys::Win32::System::Memory::MEM_COMMIT
                ),
            ]
        );

        let addr3 = <WindowsUserland as PageManagementProvider<4096>>::allocate_pages(
            platform,
            (addr + 0x4000)..(addr + 0x1_0000),
            MemoryRegionPermissions::WRITE,
            false,
            true,
            FixedAddressBehavior::Hint,
        )
        .unwrap()
        .as_usize();
        assert_ne!(addr3, addr + 0x4000);
    }

    #[test]
    fn test_stdin_ready_pipe_and_regular_file() {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Storage::FileSystem::WriteFile;
        use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE, SetStdHandle};
        use windows_sys::Win32::System::Pipes::CreatePipe;

        struct RestoreStdin(HANDLE);
        impl Drop for RestoreStdin {
            fn drop(&mut self) {
                unsafe {
                    SetStdHandle(STD_INPUT_HANDLE, self.0);
                }
            }
        }
        let _restore = RestoreStdin(unsafe { GetStdHandle(STD_INPUT_HANDLE) });

        let platform = WindowsUserland::new();

        let (mut read_handle, mut write_handle): (HANDLE, HANDLE) =
            (core::ptr::null_mut(), core::ptr::null_mut());
        let ok = unsafe {
            CreatePipe(
                &raw mut read_handle,
                &raw mut write_handle,
                core::ptr::null(),
                0,
            )
        };
        assert_ne!(ok, 0, "CreatePipe failed: {}", unsafe {
            windows_sys::Win32::Foundation::GetLastError()
        });
        unsafe {
            SetStdHandle(STD_INPUT_HANDLE, read_handle);
        }
        assert!(
            !super::stdin_ready_raw_handle(platform),
            "an empty pipe with no writer output yet must not report ready"
        );

        let mut written: u32 = 0;
        let ok = unsafe {
            WriteFile(
                write_handle,
                [7u8].as_ptr(),
                1,
                &raw mut written,
                core::ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0);
        assert!(
            super::stdin_ready_raw_handle(platform),
            "a pipe with data already written must report ready"
        );

        unsafe {
            CloseHandle(read_handle);
            CloseHandle(write_handle);
        }

        unsafe {
            SetStdHandle(STD_INPUT_HANDLE, core::ptr::null_mut());
        }
        assert!(
            super::stdin_ready_raw_handle(platform),
            "no stdin handle attached at all must report ready (matches EOF semantics)"
        );
    }
}
