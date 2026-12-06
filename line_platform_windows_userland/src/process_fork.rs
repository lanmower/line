// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Diagnostic-only, standalone `CreateProcess`-based child-spawn primitive: pass 111 of
//! `scratchpad/jqrepro/FINDINGS.txt`'s investigation into an intermittent, guest-visible crash
//! that passes 107-110 root-caused to today's `fork()` running the child as a `std::thread`
//! inside the SAME host process as the parent, which cannot preserve the parent's own virtual
//! addresses for the child (they are already occupied by the parent's own live mappings).
//!
//! Pass 108 designed the real fix: give the child a genuine separate Windows process (a real
//! `CreateProcess`-spawned address space), then force-allocate each of the parent's reservation
//! groups at the SAME address in the child (empty except for its own freshly-loaded image) and
//! `WriteProcessMemory` the parent's actual bytes into it. Pass 109 empirically validated the
//! mechanism in a standalone throwaway program, against synthetic addresses, and found the one
//! sharp platform constraint that shapes it: `VirtualAlloc2`/`MEM_ADDRESS_REQUIREMENTS` can only
//! force a NEW reservation's base onto a 64KB (`dwAllocationGranularity`) boundary -- which is
//! exactly why pass 110 preserved each reservation GROUP's aligned base (not each individual,
//! frequently sub-granularity-offset guest VMA address) in `line::mm::AddressRelocations::
//! group_relocations`.
//!
//! This module is pass 111's first LIVE exercise of that mechanism: [`diagnostic_spawn_and_copy`]
//! spawns a real, `CREATE_SUSPENDED` child process re-executing this same line runner binary
//! (so the child has the line runtime linked in and ready, though it is never actually resumed
//! into it -- see below), forces an allocation at each of the caller's `group_relocations` bases,
//! `WriteProcessMemory`s the corresponding source bytes into it, and reports success/failure per
//! group. It is gated behind `LINE_DIAG_PROCESS_FORK_SPAWN=1` and NEVER runs otherwise; even
//! when it runs, it is purely a side experiment that runs ALONGSIDE the real, unmodified,
//! thread-based `fork()` path in `do_clone` -- the guest's actual execution is unaffected. The
//! child is always `TerminateProcess`'d at the end, never resumed: resuming it into real guest
//! execution needs VEH re-registration, fd inheritance, and signal IPC (pass 108 SECTION 1, Q1/
//! Q3/Q4), none of which this pass builds. This module proves the memory-reservation-and-copy leg
//! of the design against REAL production guest memory layouts (not pass 109's synthetic
//! addresses) -- it does not yet make fork() itself faster, safer, or address-preserving.
//!
//! # The re-exec marker
//!
//! A `CreateProcess`-spawned child must be distinguishable from an ordinary fresh invocation of
//! the line runner (a guest binary path, e.g. `alpine-rootfs.tar`'s own `/usr/bin/python3`,
//! must never be misread as this marker). [`REEXEC_CHILD_ENV_VAR`] is an internal-only
//! environment variable line's own re-exec sets and checks for -- never guest-visible, never
//! part of any documented CLI surface. This pass's child never actually branches on it (it is
//! `CREATE_SUSPENDED` and torn down before it would run any line startup code that might), but
//! setting it now establishes the marker contract a future resuming implementation will rely on.

use core::ffi::c_void;
use std::ops::Range;

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::Memory::{
    MEM_ADDRESS_REQUIREMENTS, MEM_COMMIT, MEM_EXTENDED_PARAMETER, MEM_EXTENDED_PARAMETER_0,
    MEM_EXTENDED_PARAMETER_1, MEM_RELEASE, MEM_RESERVE, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile3,
    MemExtendedParameterAddressRequirements, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, UnmapViewOfFile2, VirtualFreeEx,
    VirtualProtectEx,
};
// The placeholder family: reserve address space as a PLACEHOLDER, split it, then replace each
// piece either with a real section view (`MEM_REPLACE_PLACEHOLDER`) or with ordinary committed
// memory. This is the ONLY way a shared mapping can be given to another process at a fixed
// address -- `MapViewOfFile3` cannot be made to overlay memory the child already holds, in any
// state (`ERROR_INVALID_ADDRESS`, 487, measured for committed, decommitted and merely-reserved
// alike), so the address must still be FREE-but-reserved at the moment the view is placed.
// Spelled out here rather than imported so this file does not depend on the exact names
// `windows-sys` exports for them.
const PLACEHOLDER_RESERVE: u32 = 0x0004_0000; // MEM_RESERVE_PLACEHOLDER
const PLACEHOLDER_REPLACE: u32 = 0x0000_4000; // MEM_REPLACE_PLACEHOLDER
const PLACEHOLDER_PRESERVE: u32 = 0x0000_0002; // MEM_PRESERVE_PLACEHOLDER

use crate::{
    FORK_CHILD_SHARED_REGIONS_ENV_VAR, encode_fork_shared_regions, shm_section_handle,
    take_fork_shared_regions,
};
use line::platform::page_mgmt::{MemoryRegionPermissions, SharedRegionCarry};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, GetExitCodeThread, GetProcessId,
    GetProcessIdOfThread, GetProcessTimes, GetThreadTimes, INFINITE,
    InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION,
    ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

/// Converts a `FILETIME` (100ns ticks since 1601-01-01) to a raw `u64`, matching how the two
/// halves are meant to be combined (`dwLowDateTime`/`dwHighDateTime` per MSDN, not a native
/// 64-bit read -- the struct is not guaranteed 8-byte aligned).
fn filetime_to_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

/// 53rd-pass diagnostic (`docs/AGENTS_ARCHIVE_2026-09-22.md`'s own pickup): real, independent
/// Windows-level evidence for whether a cross-process-forked child's process HANDLE is being
/// reported exited/signaled prematurely, ahead of `WaitForSingleObject`'s own return value --
/// `dbus-daemon`'s activation babysitter was observed reporting "Process X exited, reason
/// unknown" under 1ms after `fork()`, while the real target binary's `execve` did not appear
/// until thousands of log lines (and materially later wall-clock time) afterward. Reads the
/// process's OWN `GetProcessTimes` creation timestamp (set by the kernel at `CreateProcessW`
/// time, independent of anything line's own code believes) and diffs it against
/// `GetSystemTimeAsFileTime`'s "now" to report a real, kernel-sourced elapsed-ms-since-creation
/// figure alongside the wait outcome -- this is NOT `Instant::now()` bookkeeping that could itself
/// be wrong, it is what Windows itself says about this exact process. `eprintln!` (not
/// `line_util_log`) deliberately: this module's other diagnostics use the same convention, and
/// it must be visible with zero log-filter configuration required (see this pass's exact
/// AGENTS.md-recorded default `EnvFilter`, which silences most `debug!` call sites by default).
fn diag_log_wait_evidence(tag: &str, handle: HANDLE, wait_result: u32, get_last_error: u32) {
    unsafe {
        const WAIT_OBJECT_0: u32 = 0;
        const WAIT_TIMEOUT_V: u32 = 258;
        const WAIT_FAILED_V: u32 = u32::MAX;
        let pid = GetProcessId(handle);
        let mut creation = core::mem::zeroed::<FILETIME>();
        let mut exit = core::mem::zeroed::<FILETIME>();
        let mut kernel = core::mem::zeroed::<FILETIME>();
        let mut user = core::mem::zeroed::<FILETIME>();
        let got_times = GetProcessTimes(
            handle,
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        ) != 0;
        let mut now = core::mem::zeroed::<FILETIME>();
        GetSystemTimeAsFileTime(&raw mut now);
        let now_ticks = filetime_to_u64(now);
        let creation_ticks = filetime_to_u64(creation);
        let elapsed_ms_since_creation = if got_times && now_ticks >= creation_ticks {
            (now_ticks - creation_ticks) / 10_000
        } else {
            u64::MAX
        };
        let mut exit_code: u32 = 0;
        let got_exit_code = GetExitCodeProcess(handle, &raw mut exit_code) != 0;
        let wait_str = match wait_result {
            WAIT_OBJECT_0 => "WAIT_OBJECT_0(signaled/exited)",
            WAIT_TIMEOUT_V => "WAIT_TIMEOUT(still running)",
            WAIT_FAILED_V => "WAIT_FAILED",
            _ => "WAIT_OTHER",
        };
        eprintln!(
            "[wait4_diag] {tag} pid={pid} handle={handle:p} wait_result={wait_result:#x}({wait_str}) \
             GetLastError={get_last_error} got_process_times={got_times} \
             elapsed_ms_since_CreateProcessW={elapsed_ms_since_creation} got_exit_code={got_exit_code} \
             exit_code={exit_code}({}) exit_code_is_STILL_ACTIVE={}",
            if exit_code == STILL_ACTIVE {
                "STILL_ACTIVE"
            } else {
                "real_exit_code"
            },
            exit_code == STILL_ACTIVE
        );
    }
}

/// Thread-handle counterpart to [`diag_log_wait_evidence`] (pass 59) -- same evidence shape, but
/// through the THREAD-scoped Win32 APIs (`GetProcessIdOfThread`/`GetThreadTimes`/
/// `GetExitCodeThread`) instead of their process-scoped namesakes, which either fail outright or
/// answer a different question entirely when given a thread handle (`GetProcessId` on a thread
/// handle does not return the owning process's pid; `GetExitCodeProcess` on a thread handle is a
/// straight `HANDLE`-kind mismatch). Used by [`wait_for_thread_exit`]/[`try_wait_for_thread_exit`]
/// only -- the process-handle-based callers keep using [`diag_log_wait_evidence`] unchanged.
fn diag_log_thread_wait_evidence(tag: &str, handle: HANDLE, wait_result: u32, get_last_error: u32) {
    unsafe {
        const WAIT_OBJECT_0: u32 = 0;
        const WAIT_TIMEOUT_V: u32 = 258;
        const WAIT_FAILED_V: u32 = u32::MAX;
        let pid = GetProcessIdOfThread(handle);
        let mut creation = core::mem::zeroed::<FILETIME>();
        let mut exit = core::mem::zeroed::<FILETIME>();
        let mut kernel = core::mem::zeroed::<FILETIME>();
        let mut user = core::mem::zeroed::<FILETIME>();
        let got_times = GetThreadTimes(
            handle,
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        ) != 0;
        let mut now = core::mem::zeroed::<FILETIME>();
        GetSystemTimeAsFileTime(&raw mut now);
        let now_ticks = filetime_to_u64(now);
        let creation_ticks = filetime_to_u64(creation);
        let elapsed_ms_since_creation = if got_times && now_ticks >= creation_ticks {
            (now_ticks - creation_ticks) / 10_000
        } else {
            u64::MAX
        };
        let mut exit_code: u32 = 0;
        let got_exit_code = GetExitCodeThread(handle, &raw mut exit_code) != 0;
        let wait_str = match wait_result {
            WAIT_OBJECT_0 => "WAIT_OBJECT_0(signaled/exited)",
            WAIT_TIMEOUT_V => "WAIT_TIMEOUT(still running)",
            WAIT_FAILED_V => "WAIT_FAILED",
            _ => "WAIT_OTHER",
        };
        eprintln!(
            "[wait4_diag] {tag} owning_pid={pid} thread_handle={handle:p} wait_result={wait_result:#x}({wait_str}) \
             GetLastError={get_last_error} got_thread_times={got_times} \
             elapsed_ms_since_thread_start={elapsed_ms_since_creation} got_exit_code={got_exit_code} \
             exit_code={exit_code}({}) exit_code_is_STILL_ACTIVE={}",
            if exit_code == STILL_ACTIVE {
                "STILL_ACTIVE"
            } else {
                "real_exit_code"
            },
            exit_code == STILL_ACTIVE
        );
    }
}

/// Windows' `STILL_ACTIVE` sentinel (`GetExitCodeProcess` returns this as the "exit code" for a
/// process that has not yet terminated) -- not re-exported by `windows_sys` at this crate's
/// pinned version, so defined here matching the documented Win32 constant value.
const STILL_ACTIVE: u32 = 259;

/// Internal-only marker env var: set (never read as guest-visible) on a `CreateProcess`-spawned
/// line child so a future resuming implementation can distinguish "I am being set up as a
/// forked child" from "I am a normal fresh line invocation". Pass 114 is the first consumer:
/// the runner's own `main()` checks [`is_diagnostic_resume_child`] before clap-parsing argv (a
/// resume-diagnostic child is spawned with NO argv at all, so it must never reach the normal
/// `CliArgs::parse()` path, which requires a program path and `--initial-files`).
const REEXEC_CHILD_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD";

/// Internal-only marker env var (pass 120), set alongside [`REEXEC_CHILD_ENV_VAR`] only when the
/// real-guest-resume probe (`LINE_DIAG_PROCESS_FORK_REAL_RESUME=1`) is active for this `fork()`
/// call. Distinguishes "park after my own init, waiting to be injected with a real guest context"
/// from every other resume-diagnostic child shape (pass 114's plain survive-startup child, and pass
/// 118/119's never-run-thread minimal-stub-injection child, neither of which ever reaches
/// [`run_diagnostic_resume_child`]'s park point).
const REAL_RESUME_CHILD_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_REAL_RESUME";

/// Whether the CURRENT process is a pass-120 real-guest-resume diagnostic child -- see
/// [`REAL_RESUME_CHILD_ENV_VAR`]'s doc comment.
#[must_use]
fn is_real_resume_child() -> bool {
    std::env::var_os(REAL_RESUME_CHILD_ENV_VAR).is_some()
}

/// Parks the current (child) thread in a bounded kernel wait so the parent can safely
/// `SuspendThread` + `SetThreadContext` it -- see [`run_diagnostic_resume_child`]'s call site doc
/// comment for why this is safe (the thread has already run, unlike pass 118/119's never-run-thread
/// target) and necessary (the parent cannot inject into a thread that is not suspended). Bounded to
/// 10 seconds so a child that is somehow never injected into (e.g. the parent crashed, or the probe
/// is disabled after all) still exits instead of hanging forever; the parent unconditionally
/// `TerminateProcess`'s this child on drop regardless, so this bound is a courtesy, not a
/// correctness requirement.
fn park_for_real_resume_injection() {
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
    let event = unsafe { CreateEventW(core::ptr::null(), 1, 0, core::ptr::null()) };
    if event.is_null() {
        return;
    }
    unsafe {
        WaitForSingleObject(event, 10_000);
    }
}

/// Marker line the resume-diagnostic child prints to its (pipe-redirected) stdout once it has
/// reached its own normal process initialization -- i.e. once `WindowsUserland::new()` has run
/// and registered its own VEH via `AddVectoredExceptionHandler`. The parent reads this line back
/// out of the pipe as the live proof the child's own startup completed without crashing despite
/// its address space having been pre-populated with the parent's guest bytes before the OS loader
/// and CRT/Rust runtime init ran. Never emitted by a normal line invocation (guarded by
/// [`is_diagnostic_resume_child`]), so it cannot be confused with ordinary guest output.
pub const RESUME_CHILD_READY_MARKER: &str = "LINE_DIAG_RESUME_CHILD_READY";

/// Marker line the resume-diagnostic child prints, THROUGH a `DuplicateHandle`'d copy of the
/// parent's own `STD_OUTPUT_HANDLE` rather than its own inherited stdout pipe, when pass 115's
/// fd-inheritance probe ([`diag_process_fork_fds_enabled`]) is also enabled. Distinct from
/// [`RESUME_CHILD_READY_MARKER`] specifically so the parent can tell the two proofs apart: this
/// marker traveling through a duplicated HANDLE and successfully reaching whatever the parent's
/// own stdout is wired to (a real console, a pipe, `NUL`) is the live, end-to-end evidence that
/// `DuplicateHandle`-based fd inheritance works, not merely that the marker text exists somewhere.
pub const RESUME_CHILD_FD_MARKER: &str = "LINE_DIAG_RESUME_CHILD_FD_OK";

/// Whether the CURRENT process is a `CreateProcess`-spawned diagnostic resume child (pass 114),
/// checked by the runner's `main()` before clap-parsing argv.
#[must_use]
pub fn is_diagnostic_resume_child() -> bool {
    std::env::var_os(REEXEC_CHILD_ENV_VAR).is_some()
}

/// Entry point the runner's `main()` calls instead of the normal `CliArgs::parse()` + `run()`
/// path when [`is_diagnostic_resume_child`] is true. Deliberately does NOT construct `CliArgs`,
/// load a guest tar, or touch `line_shim_linux` at all -- this pass's whole point is proving
/// the child survives its OWN process startup (loader, CRT, `WindowsUserland::new()`'s VEH
/// registration) with pre-populated foreign memory already sitting in its address space, not
/// resuming the ORIGINAL parent's guest execution (which needs fd inheritance and signal IPC that
/// do not exist yet -- pass 108 Q3/Q4, explicitly out of scope here).
pub fn run_diagnostic_resume_child() -> Result<(), std::convert::Infallible> {
    use std::io::Write as _;

    let _platform = line_platform_windows_userland_new_for_diagnostic_resume();
    println!("{RESUME_CHILD_READY_MARKER}");
    let _ = std::io::stdout().flush();

    // Pass 120: if the parent requested the real-guest-resume probe, park THIS thread (via a
    // blocking wait on an event the parent never signals) immediately after `WindowsUserland::new()`
    // completes -- i.e. after VEH registration, matching pass 114's proven-safe "child survives its
    // own startup" shape -- so the parent can `SuspendThread` it (safe: this thread is blocked in a
    // kernel wait, not mid-instruction) and inject the REAL translated guest context via
    // `SetThreadContext`. Unlike pass 118/119's probe (which targets a NEVER-RUN thread, unconditionally
    // hitting ntdll's loader-init thunk first), this thread HAS already run -- it reached this wait via
    // ordinary execution -- so the loader-thunk hazard pass 119 found does not apply here; this is
    // the same "resume an already-run thread via SetThreadContext" shape `ThreadHandle::interrupt`'s
    // own already-proven-working cross-thread injection uses. Never blocks in the pass-114-only or
    // pass-118/119-only resume paths (no writer ever signals this env var there).
    if is_real_resume_child() {
        if diag_process_fork_tls_enabled() {
            install_minimal_tls_for_diagnostic_resume();
            // Pass 122: if the parent also opted into the relocations probe, read the
            // `AddressRelocations` line it wrote to our stdin pipe BEFORE parking -- `park_for_
            // real_resume_injection` never returns once the parent's `SetThreadContext` injects a
            // real guest context and resumes us into it, so this is the only point at which
            // ordinary post-init code on this thread still runs. Reconstructs and arms
            // `fork_verify` exactly the way the real, working thread-based fork path's
            // `ForkChildVerificationProvider::begin_fork_child_verification` call does, just fed
            // cross-process-transmitted data instead of a same-process `Arc` move -- see
            // `diag_process_fork_relocations_enabled`'s doc comment for the full mechanism.
            if diag_process_fork_relocations_enabled() {
                if let Some(line) = read_relocations_line_from_stdin() {
                    match line::mm::AddressRelocations::deserialize_for_diagnostic(&line) {
                        Some(relocations) => {
                            eprintln!(
                                "[process_fork_diag] relocations-probe (child): reconstructed AddressRelocations \
                                 with {} range(s), arming fork_verify",
                                relocations.ranges().len()
                            );
                            // Diagnostic-only probe: no real sigreturn trampoline address is
                            // transmitted over this channel, so `0` (the documented "none
                            // established" sentinel `is_sigreturn_trampoline` always rejects) is
                            // the honest value -- never a real trampoline page to protect here.
                            crate::fork_verify::begin(alloc::sync::Arc::new(relocations), 0);
                        }
                        None => {
                            eprintln!(
                                "[process_fork_diag] relocations-probe (child): failed to parse relocations line \
                                 (len={}), fork_verify stays unarmed",
                                line.len()
                            );
                        }
                    }
                } else {
                    eprintln!(
                        "[process_fork_diag] relocations-probe (child): no relocations line arrived on stdin, \
                         fork_verify stays unarmed"
                    );
                }
            }
        }
        park_for_real_resume_injection();
    }

    // Pass 115's fd-inheritance probe: if the parent handed us (via our own inherited stdin pipe --
    // see `SuspendedChildGuard::stdin_write`'s doc comment for why a pipe carries this rather than
    // the environment/argv) a `DuplicateHandle`'d copy of ITS own `STD_OUTPUT_HANDLE`, write a
    // SEPARATE marker directly through that duplicated handle via a raw `WriteFile` -- proving,
    // from the CHILD's own side, that a HANDLE explicitly duplicated into this process at spawn
    // time is valid and immediately usable for real I/O, not merely present in the handle table.
    // This is deliberately independent of the `RESUME_CHILD_READY_MARKER` print above (which goes
    // through this child's own INHERITED stdout pipe, not a duplicated handle) so the two proofs
    // cannot be confused with one another. Silently does nothing if no line arrives quickly (the
    // pass-114-only resume path, fds probe not requested, never writes to this child's stdin at
    // all, so a blocking read would hang forever -- a short bounded read avoids that).
    if let Some(handle_value) = try_read_duplicated_handle_value_from_stdin() {
        write_marker_through_duplicated_handle(handle_value as HANDLE);
    }

    Ok(())
}

/// Reads one newline-terminated decimal line from this child's own inherited `STD_INPUT_HANDLE`,
/// bounded to a short timeout via a byte-at-a-time non-blocking-ish poll loop (this child has no
/// async I/O available at this point in startup) -- returns `None` if no line arrives in time
/// (the ordinary case when pass 115's fds probe was not requested, so the parent never writes
/// anything to this pipe) or if the line does not parse as a handle value.
fn try_read_duplicated_handle_value_from_stdin() -> Option<isize> {
    let stdin = unsafe {
        windows_sys::Win32::System::Console::GetStdHandle(
            windows_sys::Win32::System::Console::STD_INPUT_HANDLE,
        )
    };
    if stdin.is_null() || stdin == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return None;
    }
    // Bounded wait: peek for available bytes rather than a blocking ReadFile, since a normal
    // pass-114-only resume child has NO writer on this pipe at all and would hang forever
    // otherwise.
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
    let mut collected = Vec::new();
    loop {
        let mut avail = 0u32;
        let peek_ok = unsafe {
            windows_sys::Win32::System::Pipes::PeekNamedPipe(
                stdin,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                &raw mut avail,
                core::ptr::null_mut(),
            )
        };
        if peek_ok == 0 {
            // Not a pipe (e.g. a real console STD_INPUT_HANDLE, or the write end already closed
            // with nothing buffered) -- nothing to read.
            return None;
        }
        if avail > 0 {
            let mut buf = [0u8; 64];
            let mut read = 0u32;
            let read_ok = unsafe {
                windows_sys::Win32::Storage::FileSystem::ReadFile(
                    stdin,
                    buf.as_mut_ptr(),
                    u32::try_from(buf.len().min(avail as usize))
                        .expect("bounded by fixed-size buf.len()"),
                    &raw mut read,
                    core::ptr::null_mut(),
                )
            };
            if read_ok == 0 {
                return None;
            }
            collected.extend_from_slice(&buf[..read as usize]);
            if collected.contains(&b'\n') {
                break;
            }
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
    }
    let line = String::from_utf8_lossy(&collected);
    line.trim().parse::<isize>().ok()
}

/// Pass 122's own stdin read: reads one newline-terminated line from this child's own inherited
/// `STD_INPUT_HANDLE` and returns it verbatim (trimmed), the same bounded-poll shape as
/// [`try_read_duplicated_handle_value_from_stdin`] just above (a separate function rather than a
/// shared generic helper, so each probe's own timeout/buffer sizing can be tuned independently --
/// a relocations line for a guest process with many VMAs can run to several hundred bytes, wider
/// than the fixed 64-byte buffer that function uses for a single decimal HANDLE value). Called
/// EARLY (before [`park_for_real_resume_injection`] blocks this thread), at a point in the child's
/// own startup where the parent has already written the line (see
/// [`write_relocations_line_into_child`]'s doc comment for why the parent writes it before ever
/// resuming this thread) -- so, unlike the fds probe's own read (deliberately placed AFTER the
/// real-resume park, and therefore dead code on that path), this one has a real chance to observe
/// the line the real-resume path actually needs.
fn read_relocations_line_from_stdin() -> Option<String> {
    let stdin = unsafe {
        windows_sys::Win32::System::Console::GetStdHandle(
            windows_sys::Win32::System::Console::STD_INPUT_HANDLE,
        )
    };
    if stdin.is_null() || stdin == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return None;
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
    let mut collected = Vec::new();
    loop {
        let mut avail = 0u32;
        let peek_ok = unsafe {
            windows_sys::Win32::System::Pipes::PeekNamedPipe(
                stdin,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                &raw mut avail,
                core::ptr::null_mut(),
            )
        };
        if peek_ok == 0 {
            return None;
        }
        if avail > 0 {
            let mut buf = [0u8; 4096];
            let mut read = 0u32;
            let read_ok = unsafe {
                windows_sys::Win32::Storage::FileSystem::ReadFile(
                    stdin,
                    buf.as_mut_ptr(),
                    u32::try_from(buf.len().min(avail as usize))
                        .expect("bounded by fixed-size buf.len()"),
                    &raw mut read,
                    core::ptr::null_mut(),
                )
            };
            if read_ok == 0 {
                return None;
            }
            collected.extend_from_slice(&buf[..read as usize]);
            if collected.contains(&b'\n') {
                break;
            }
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
    }
    let line = String::from_utf8_lossy(&collected);
    let trimmed = line.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Writes [`RESUME_CHILD_FD_MARKER`] (newline-terminated) directly via `WriteFile` on the given
/// HANDLE value -- interpreted as a raw Win32 `HANDLE` already valid IN THIS (child) process's own
/// handle table, exactly the shape `DuplicateHandle(..., dest_process = child, ...)` produces.
/// Never panics: a stale/invalid handle value simply fails the `WriteFile` call, which is reported
/// via `GetLastError` on stderr (the resume-diagnostic child's stderr is also pipe-captured by the
/// parent alongside stdout) rather than crashing the child.
fn write_marker_through_duplicated_handle(handle: HANDLE) {
    let msg = alloc_marker_bytes();
    let mut written = 0u32;
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::WriteFile(
            handle,
            msg.as_ptr(),
            u32::try_from(msg.len()).expect("small fixed marker fits in u32"),
            &raw mut written,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 {
        eprintln!(
            "[process_fork_diag] fd-probe (child): WriteFile through duplicated handle FAILED, GetLastError={}",
            unsafe { GetLastError() }
        );
    } else if written as usize != msg.len() {
        eprintln!(
            "[process_fork_diag] fd-probe (child): WriteFile through duplicated handle short write ({written}/{})",
            msg.len()
        );
    }
}

fn alloc_marker_bytes() -> Vec<u8> {
    let mut v = RESUME_CHILD_FD_MARKER.as_bytes().to_vec();
    v.push(b'\n');
    v
}

/// Thin indirection so this module (which the child's own `main()` calls into) does not need a
/// circular dependency on the `WindowsUserland` type it lives alongside in the same crate --
/// calls `WindowsUserland::new()` directly, which is the exact same per-process initialization
/// (VEH registration included) every normal line invocation already performs once.
fn line_platform_windows_userland_new_for_diagnostic_resume() -> &'static crate::WindowsUserland {
    crate::WindowsUserland::new()
}

/// Pass 121: installs a bare-minimum, STUB `TlsState` (see `crate::TlsState`, private to `lib.rs`
/// but visible here as a descendant module) into this thread's Windows TLS slot so
/// `crate::get_tls_ptr()` -- and hence `vectored_exception_handler`'s very first check -- resolves
/// to `Some(...)` once the parent injects a real guest context and resumes this thread.
///
/// What this stub genuinely provides: every `TlsState` field `vectored_exception_handler` reads
/// on its early path (`tls.is_in_guest`, `fork_verify::is_verifying(tls)` which reads
/// `tls.fork_verify`) is present and well-formed, because `TlsState::new()` default-constructs the
/// whole struct with no dependency on any `Task`/process object -- confirmed by reading its
/// definition, which holds only `Cell`s, a `RefCell<Option<Arc<..>>>`, atomics, and a boxed
/// `CONTEXT`, none of them requiring guest/process state to exist first.
///
/// What remains a STUB, not real state: `fork_verify` is left `None` (this diagnostic child has no
/// `AddressRelocations` map -- that requires the fuller cross-process `Vmem`/`Task` reconstruction
/// subsystem #2 is scoped to build), so `fork_verify::is_verifying` reports `false` and none of
/// `vectored_exception_handler`'s fork-child-specific repair branches engage. `guest_context_top`
/// is left null (no real guest stack has been established for this diagnostic thread). This is
/// deliberately the SMALLEST stand-in that clears the pass-120 `None` bail-out, not a correct or
/// complete per-thread state -- a future pass building full `Task` reconstruction replaces this
/// entire function, not just extends it.
///
/// Leaked (`Box::leak`) rather than kept as a stack local: `run_diagnostic_resume_child` returns
/// (dropping any stack local) after this call while the thread itself keeps running inside
/// `park_for_real_resume_injection`'s wait and, if injected, the resumed real guest code -- both of
/// which outlive this function's own stack frame, so the `TlsState` must outlive it too. This
/// diagnostic child process is unconditionally `TerminateProcess`'d by the parent (never a normal
/// exit), so the leak is bounded to the process's own short diagnostic lifetime.
fn install_minimal_tls_for_diagnostic_resume() {
    let tls: &'static crate::TlsState = Box::leak(Box::new(crate::TlsState::new()));
    unsafe { crate::install_tls(tls) };
}

/// Whether the pass-111 `CreateProcess`-based fork diagnostic is enabled
/// (`LINE_DIAG_PROCESS_FORK_SPAWN=1`). Never runs otherwise -- see this module's doc comment.
#[must_use]
pub fn diag_process_fork_spawn_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_SPAWN").is_some()
}

/// Whether pass 114's further, riskier step -- actually `ResumeThread`-ing the diagnostic child
/// after its memory has been pre-populated, to see whether it survives its OWN process
/// initialization -- is enabled (`LINE_DIAG_PROCESS_FORK_RESUME=1`). Deliberately a SEPARATE
/// gate from [`diag_process_fork_spawn_enabled`]: the memory-copy probe (pass 111/112) is fully
/// proven and safe (the child is never resumed), while actually resuming a real child process
/// into execution is this pass's own, narrower, higher-risk addition -- an operator/CI run can
/// opt into the proven memory-copy probe without also opting into the resume step, or vice versa
/// (though in practice this flag is only meaningful when the spawn flag is also set, since resume
/// happens after the same spawn+copy sequence). Only checked when
/// [`diag_process_fork_spawn_enabled`] is already true.
#[must_use]
pub fn diag_process_fork_resume_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_RESUME").is_some()
}

/// Whether pass 115's fd/HANDLE-inheritance probe (Q3 of pass 108's design) is enabled
/// (`LINE_DIAG_PROCESS_FORK_FDS=1`). A THIRD, separate gate from
/// [`diag_process_fork_spawn_enabled`]/[`diag_process_fork_resume_enabled`]: this probe needs the
/// resume step to already be live (there is no child to hand a duplicated HANDLE to otherwise), so
/// it is only meaningful -- and only checked -- when both of those are also set, but keeping it a
/// distinct flag lets an operator opt into the proven memory-copy-and-resume probes without also
/// opting into this pass's own, narrower fd-duplication addition.
///
/// # Scope (see this module's and `duplicate_stdio_into_child`'s doc comments for the full
/// investigation)
///
/// Reading `line::fd::RawDescriptorStorage`/`fork_duplicate` and every one of the 7 fd
/// subsystems it dispatches to (FS, Network, Pipes, Eventfd, Epoll, UnixSocket, Pty) found that
/// **none** of line's guest file descriptors are directly backed by a real Windows `HANDLE`:
/// every subsystem's `Entry` type is pure in-process Rust state (mutexes, atomics, ring buffers,
/// `smoltcp` virtual sockets, `BTreeMap`s) with no `OwnedHandle`/raw `HANDLE` field anywhere,
/// transitively. `OwnedFd` itself (`line/src/fd/mod.rs`) is just `{ raw: u32, closed:
/// AtomicBool }` -- an index into `Descriptors`' own in-process `Vec<Option<IndividualEntry<_>>>`
/// table, not a HANDLE wrapper. This means pass 108's Q3 proposal ("explicit per-fd
/// `DuplicateHandle` calls, building on `fork_duplicate`'s already-fork-aware per-subsystem
/// duplication design") does not apply to guest fds as originally framed -- there is no HANDLE
/// backing a guest fd for `DuplicateHandle` to duplicate; a real cross-process fork would instead
/// need to re-establish each subsystem's in-process object graph in the child some other way
/// (shared memory, a real IPC channel, or literally proxying reads/writes back to the parent),
/// which is a materially different, and NOT yet designed, mechanism -- named explicitly as the
/// genuine limitation this pass found, not glossed over.
///
/// The ONE class of real Windows `HANDLE` this investigation found anywhere near the guest process
/// boundary is the host's own `STD_OUTPUT_HANDLE`/`STD_ERROR_HANDLE`/`STD_INPUT_HANDLE` -- used
/// directly via `GetStdHandle`/`WriteFile`/`ReadFile` in `lib.rs`'s `write_stdio`/console-reader
/// paths, entirely OUTSIDE the guest fd-table abstraction (it is how line's OWN platform layer
/// talks to the real console/pipe the line process itself was launched with, not a per-guest-fd
/// mechanism). This probe scopes itself to exactly that straightforward, genuinely HANDLE-backed
/// case: it duplicates the CURRENT process's real `STD_OUTPUT_HANDLE` into the diagnostic resume
/// child and verifies, from the child's own side, that the duplicated handle is valid and usable
/// for real I/O -- proving the `DuplicateHandle` mechanism itself works end-to-end for the one
/// concrete HANDLE-backed case that exists, while documenting precisely why it does NOT generalize
/// to guest fds without further, materially different design work.
#[must_use]
pub fn diag_process_fork_fds_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_FDS").is_some()
}

/// Whether pass 118's cross-process register-injection probe is enabled
/// (`LINE_DIAG_PROCESS_FORK_REGISTERS=1`). A FOURTH, separate gate layered on top of
/// [`diag_process_fork_spawn_enabled`]/[`diag_process_fork_resume_enabled`]: this probe replaces
/// pass 114/115's "resume into the child's own normal entry point" step with "inject a translated
/// register context via `SetThreadContext`, pointing `Rip` at a tiny diagnostic stub THIS module
/// writes into the child's memory, and resume into THAT instead" -- so it only makes sense, and is
/// only checked, when the resume gate is also set (there is no suspended thread to inject into
/// otherwise). Kept independent so an operator can opt into the proven spawn+copy+resume-into-own-
/// startup probes without also opting into this pass's own, narrower, purpose-built register-
/// injection addition.
///
/// # Scope (pass 118 of `scratchpad/jqrepro/FINDINGS.txt`)
///
/// This probe deliberately does NOT attempt to resume the real guest's actual next instruction via
/// the full `switch_to_guest` machinery -- pass 117 measured that gap and found it needs cross-
/// process `Task` reconstruction (fs/files/signals/process-tree state) and process-local runtime
/// state (VEH, TLS, `fork_verify`) neither of which exist for a `CreateProcess`-spawned child yet.
/// Instead this probe answers ONE narrow, previously-completely-untested question: does
/// `SetThreadContext`, targeting a cross-process `CREATE_SUSPENDED` thread that has NEVER run any
/// instruction yet, with a translated register context whose `Rip` points into memory this module
/// itself wrote via `WriteProcessMemory` (the same shape the real `switch_to_guest`-based injection
/// would eventually need), actually take effect -- i.e. does the CPU start executing AT the injected
/// context, not at the loader's normal entry point? The injected stub is a handful of bytes THIS
/// module controls (not real guest code), ending in a marker write to its own memory followed by
/// `NtTerminateProcess` with a distinctive exit code (see `inject_and_observe`'s doc comment for
/// why NOT a stdout-pipe marker, unlike this module's other probes -- kernel32.dll, which
/// `WriteFile` needs, is not even loaded yet in a `CREATE_SUSPENDED` child that has never run its
/// own first instruction) -- it never touches `switch_to_guest`, `Task`, `WindowsUserland::new()`,
/// or any of the missing subsystems pass 117 identified.
#[must_use]
pub fn diag_process_fork_registers_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_REGISTERS").is_some()
}

/// Whether pass 120's real-guest-resume probe is enabled (`LINE_DIAG_PROCESS_FORK_REAL_RESUME=1`).
/// A FIFTH gate, layered on top of SPAWN/RESUME/REGISTERS: unlike pass 118/119's probe (which
/// injects a tiny, purpose-built diagnostic stub -- never real guest code -- into a fresh
/// `CREATE_SUSPENDED` child and never lets the child reach its own `main()`), this probe lets the
/// child run its OWN normal `run_diagnostic_resume_child()` init first (so `WindowsUserland::new()`
/// registers this child process's own VEH, matching pass 114's proven-safe shape), THEN -- after
/// that init completes but before the child's `main()` would otherwise return -- injects the REAL
/// translated guest register context (every GPR, `eflags`, `cs`/`ss`, the exact values `do_clone`'s
/// own `child_ctx` carries) via the same `SetThreadContext` mechanism pass 118/119 proved reliable,
/// with `Rip` pointing at a stub that immediately parks (not `switch_to_guest` itself -- see this
/// module's `real_resume` doc comment for why). Mutually exclusive with the pass 118/119 minimal-stub
/// probe for a given `fork()` call (see `diagnostic_spawn_and_copy`'s dispatch): the two probe two
/// different questions and must not race the same suspended thread.
#[must_use]
pub fn diag_process_fork_real_resume_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_REAL_RESUME").is_some()
}

/// Whether pass 121's minimal-`TlsState` probe is enabled (`LINE_DIAG_PROCESS_FORK_TLS=1`). A
/// SIXTH gate, layered on top of REAL_RESUME: pass 120 found that the injected real guest context,
/// once resumed, hits `vectored_exception_handler`'s very first line -- `get_tls_ptr()` -- which
/// returns `None` because `TlsState` is normally installed by `ThreadHandle::run_with_handle` as
/// part of the thread-based fork/exec path, which this diagnostic child's park-and-inject shape
/// never runs. When this gate is set (only meaningful alongside REAL_RESUME, since there is no
/// injected resume without it), the child installs a bare-minimum `TlsState` for its own parked
/// thread, via `install_tls`, before parking for injection -- so `get_tls_ptr()` resolves to
/// `Some(...)` once the parent's `SetThreadContext`-injected real guest register context resumes
/// this same thread, and `vectored_exception_handler` can reach its actual repair logic instead of
/// bailing out immediately. This `TlsState` is NOT the real guest thread's state: `fork_verify` is
/// `None` (no `AddressRelocations` map has been threaded through to this diagnostic child), so any
/// repair logic gated on `fork_verify::is_verifying` will not engage -- only the `get_tls_ptr()`
/// bail-out itself is addressed. See `run_diagnostic_resume_child`'s call site for the exact
/// sequencing this stub is installed at.
#[must_use]
pub fn diag_process_fork_tls_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_TLS").is_some()
}

/// Whether pass 122's real-`AddressRelocations` probe is enabled
/// (`LINE_DIAG_PROCESS_FORK_RELOCATIONS=1`). A SEVENTH gate, layered on top of TLS: pass 121
/// found that once `TlsState` exists, `fork_verify`'s real single-step verification loop genuinely
/// engages (`is_in_guest=true is_verifying=true` in the VEH trace) -- but `fork_verify` was still
/// `None` (the TLS gate's own stub leaves it that way, see [`diag_process_fork_tls_enabled`]'s doc
/// comment), so none of the loop's actual healing logic could run, and the child crashed on a
/// guest instruction the loop never got a chance to repair.
///
/// This gate closes that gap using a diagnostic-only-but-structurally-sound shortcut: pass 109's
/// `MEM_ADDRESS_REQUIREMENTS`-forced `VirtualAlloc2` (see [`copy_one_group`]) guarantees every
/// group this diagnostic copies lands in the child at EXACTLY its parent (source) address --
/// `dest_base == source_group.start`, always, by construction (a mismatch is treated as a hard
/// failure, not silently tolerated). `AddressRelocations::translate` is therefore the identity
/// function on every range this diagnostic's child actually has: `dest_base + (addr -
/// source_range.start) == source_range.start + (addr - source_range.start) == addr`. So the SAME
/// real `AddressRelocations` object `relocations()` the parent's actual `fork()` call already built
/// (the exact data the working thread-based path hands to `fork_verify::begin` today) is already
/// correct for this diagnostic child too -- no new relocation math is needed, only transmission:
/// the parent serializes that same object's raw fields into a single text line and writes it
/// through the same `guard.stdin_write` pipe [`duplicate_stdio_into_child`] already proves works
/// for cross-process data transfer, before ever resuming the child's thread; the child reads it
/// back (via [`read_relocations_from_stdin`]) and reconstructs an equivalent object via
/// [`line::mm::AddressRelocations::from_raw_parts_for_diagnostic`], then calls
/// `fork_verify::begin` with it -- the SAME call the real, working thread-based fork path makes,
/// just fed cross-process-transmitted data instead of a same-process `Arc` move. Only meaningful
/// alongside TLS (there is no `fork_verify` slot to populate otherwise).
#[must_use]
pub fn diag_process_fork_relocations_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_RELOCATIONS").is_some()
}

/// Whether pass 116's fd-complexity classification log (a pure, read-only report of whether the
/// fork()ing process's fd table is "simple" -- only stdio slots 0/1/2 occupied -- or "complex" --
/// any other fd open, which per pass 115's finding cannot yet be inherited by a process-based
/// fork at all, since none of line's fd subsystems are backed by a real Windows HANDLE) is
/// enabled (`LINE_DIAG_PROCESS_FORK_FD_COMPLEXITY=1`). Deliberately independent of every other
/// gate in this module: unlike the spawn/resume/fds probes, this one performs NO process
/// creation, memory copy, or HANDLE duplication at all -- it only logs a count `do_clone` already
/// computed -- so it is safe to enable on its own, without also opting into any of the heavier,
/// child-process-spawning probes.
/// Whether pass 124's copy-time zero-slot probe is enabled
/// (`LINE_DIAG_PROCESS_FORK_COPY_ZEROES=1`). Pass 123's STEP 6 named the precise open question
/// left after pass 122's diagnostic crash (a genuinely-zero mallocng `group->meta` back-link slot
/// at a real, correctly identity-mapped heap address): was that slot ALREADY zero in the PARENT's
/// own live memory at the exact moment [`copy_one_group`] read it via `read_source_bytes`, or did
/// something mutate it between copy-time and the later crash (a sampling race, not a genuine
/// guest-timing artifact)? This gate logs, for every page copied in every group, every 8-byte-
/// aligned all-zero word found in the PARENT-side bytes JUST READ (before they are
/// `WriteProcessMemory`'d into the child) -- tagged with its absolute source address -- so a
/// later crash's `[rdi-0x10]` address can be grep'd against this log to see whether that exact
/// address was already logged as zero at copy time. Independent of every other gate: like
/// `diag_process_fork_fd_complexity_enabled`, this performs no additional process/memory
/// operations of its own, only logs bytes already read for the real copy.
#[must_use]
pub fn diag_process_fork_copy_zeroes_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_COPY_ZEROES").is_some()
}

#[must_use]
pub fn diag_process_fork_fd_complexity_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_FD_COMPLEXITY").is_some()
}

/// Whether pass 136's standalone `GlobalState`-construction probe is enabled
/// (`LINE_DIAG_PROCESS_FORK_GLOBALSTATE=1`). Pass 135 found the real remaining blocker to
/// wiring process-based fork into production is not fd/`Task` plumbing (already handled) but
/// `Task::global: Arc<GlobalState<Platform, FS>>` -- the entire shim-wide runtime state
/// (`Line`/`PageManager`, filesystem+tar mount, network subsystem, futex manager, pipes,
/// unix-socket table, elf-patch-cache, flock registry, pty registry), constructed exactly once
/// per host OS process via `LinuxShimBuilder::build()`. A process-fork child is a separate OS
/// process and cannot share the parent's `Arc<GlobalState>` (a pointer meaningless across a
/// process boundary) -- it needs a real reconstruction. This gate, consumed by the RUNNER
/// crate's own `main()` (not by this platform crate, which has no dependency on
/// `line_shim_linux` and so cannot construct a `GlobalState` itself -- see this module's own
/// doc comment on crate layering), controls whether the diagnostic resume child attempts to
/// construct a REAL, standalone `GlobalState` after `WindowsUserland::new()` completes, using
/// the tar path carried across the process boundary via [`FORK_CHILD_TAR_PATH_ENV_VAR`].
/// Independent of every other gate in this module: performs no memory copy or register
/// injection of its own, only a shim-level construction attempt.
#[must_use]
pub fn diag_process_fork_globalstate_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_GLOBALSTATE").is_some()
}

/// Internal-only marker env var (pass 136): carries the absolute path to the `--initial-files`
/// tar archive across the `CreateProcessW`-spawned diagnostic child boundary, so a child built
/// with [`diag_process_fork_globalstate_enabled`] set can remount the SAME rootfs the parent's
/// own `GlobalState` was built from (a fresh `LinuxShimBuilder::default_fs` call needs the tar's
/// bytes, not merely a reference to the parent's already-constructed filesystem, since the whole
/// point of this probe is proving GlobalState construction succeeds standalone in the child's own
/// process). Set once by the runner crate's own `run()` at startup (the parent, which already
/// knows this path from `CliArgs::initial_files`) -- inherited automatically by any
/// `CreateProcessW`-spawned child via `lpEnvironment: null`, exactly like [`REEXEC_CHILD_ENV_VAR`].
/// Never guest-visible; not read anywhere except the runner crate's own diagnostic-child startup
/// path.
pub const FORK_CHILD_TAR_PATH_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_TAR_PATH";

/// Pass 157: the deterministic filesystem path a cross-process `fork()` child exports its
/// writable upper layer to just before exiting (see `diag_process_fork_task_resume_probe`'s
/// export call in the runner crate), and the SAME path the parent's `sys_wait4` cross-process
/// branch later reads back from once it observes that child's real exit -- closing the gap pass
/// 156 (STEP 7/8 of `scratchpad/jqrepro/FINDINGS.txt`) documented: a cross-process child's
/// filesystem writes (e.g. `apk`'s installed packages) previously vanished with the child's
/// process, invisible to the parent shell's subsequent `&&`/pipeline commands.
///
/// Keyed by the child's own real Windows pid (not the guest `tid`/`child_tid` the shim uses --
/// this function runs on the PLATFORM side, which only knows the real OS pid, and the pid is
/// already guaranteed unique among concurrently-running processes on this machine, which is
/// exactly the uniqueness this path needs). Lives under the system temp directory rather than
/// next to `--initial-files` (which may be read-only or on a path the child has no reason to
/// have write access to) and is named from the tar's own file stem so concurrent, unrelated
/// line invocations against different rootfs archives on the same machine cannot collide.
#[must_use]
pub fn cross_process_writable_export_path(
    tar_path: &std::path::Path,
    pid: u32,
) -> std::path::PathBuf {
    let stem = tar_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("line");
    std::env::temp_dir().join(format!("line-forkwrite-{stem}-{pid}.tar"))
}

/// Whether the operator opted into the `Vmem`-adoption probe
/// (`LINE_DIAG_PROCESS_FORK_VMEM_ADOPT=1`). A NINTH gate, layered on top of
/// [`diag_process_fork_globalstate_enabled`] (pass 136 proved a standalone `GlobalState` can be
/// constructed a second time in the diagnostic child; this gate is inert unless that one is also
/// set, since it has nothing to adopt into otherwise).
///
/// Pass 137: the `GlobalState` pass 136 builds in the child contains a `PageManager` built by the
/// ORDINARY `PageManager::new` -- empty, describing nothing, and about to be grown by an ELF load
/// that never happens for a fork child. Meanwhile the child's address space ALREADY holds the
/// parent's full guest memory, at the parent's own addresses, courtesy of pass 111/112's
/// `VirtualAlloc2`-at-a-forced-base + `WriteProcessMemory` step. This gate exercises
/// `line::mm::PageManager::new_adopting_existing_memory`, which builds a `PageManager` whose
/// bookkeeping DESCRIBES that already-present memory (VMA boundaries, permissions/flags,
/// file-backing) instead of allocating anything -- and then verifies, region by region, that the
/// reconstruction round-trips the parent's real layout exactly.
///
/// The layout itself rides across the process boundary in
/// [`FORK_CHILD_VMA_LAYOUT_ENV_VAR`], carrying the SAME serialized `AddressRelocations` line the
/// pass-122 relocations probe already transmits (extended in pass 137 with each region's raw
/// `VmFlags` word) -- deliberately via the environment rather than the child's stdin pipe, because
/// this probe runs in the runner crate BEFORE `run_diagnostic_resume_child`, and reading the pipe
/// there would consume the line the pass-122 probe expects to read later inside it.
#[must_use]
pub fn diag_process_fork_vmem_adopt_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_VMEM_ADOPT").is_some()
}

/// Internal-only marker env var (pass 137): carries the parent's serialized `AddressRelocations`
/// line -- whose per-range records now include each source region's raw `VmFlags` word, i.e. the
/// parent's REAL `Vmem` layout at `fork()` time -- across the `CreateProcessW`-spawned diagnostic
/// child boundary, for [`diag_process_fork_vmem_adopt_enabled`]'s probe to adopt.
///
/// Set (and cleared again immediately) around the spawn in [`diagnostic_spawn_and_copy`], the same
/// way [`REEXEC_CHILD_ENV_VAR`] is, so it is inherited via `lpEnvironment: null` without
/// hand-building an environment block. See [`diag_process_fork_vmem_adopt_enabled`]'s doc comment
/// for why the environment rather than the existing stdin pipe carries this. Never guest-visible.
pub const FORK_CHILD_VMA_LAYOUT_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_VMA_LAYOUT";

/// Whether the operator opted into the pass-139 in-process `Task`-resume probe
/// (`LINE_DIAG_PROCESS_FORK_TASK_RESUME=1`). A TENTH gate, layered on top of
/// [`diag_process_fork_vmem_adopt_enabled`] (this probe consumes that one's adopted
/// `PageManager`, so it is inert unless that gate is also set).
///
/// Pass 138 found that the pass 118-122 cross-process `SetThreadContext`-injection mechanism
/// cannot compose with a real `Task`/`switch_to_guest` resume: the target thread never runs
/// `spawn_thread`/`thread_start`/`run_thread_arch`, so `TlsState`'s `HOST_SP`/`HOST_BP` and the
/// `syscall_callback` return-address contract -- established only as those functions' own first
/// instructions -- are never in place, meaning an injected guest `Rip` would fault on its very
/// first syscall with no diagnostic value (per FINDINGS.txt PASS 138 STEP 3).
///
/// This gate takes the alternative path 138 named: rather than externally injecting a register
/// context into an already-parked, externally-controlled thread, the diagnostic child instead
/// builds a real `Task` (via `line_shim_linux::LinuxShim::adopt_forked_process`, using pass
/// 136's `GlobalState` and pass 137's adopted `PageManager`) and calls the PUBLIC, ordinary
/// `line_platform_windows_userland::run_thread` entry point on ITS OWN current thread --
/// exactly the same function the real, unmodified, non-fork initial-process-load path already
/// calls (`line_runner_linux_on_windows_userland::run`'s own `run_thread(program.entrypoints,
/// ..)` call). No cross-process `SetThreadContext` is used for this leg at all: the child already
/// has the real translated `PtRegs` locally (carried across the process boundary via
/// [`FORK_CHILD_GPRS_ENV_VAR`], not injected into an external thread), so it can start its own
/// guest execution the normal way `run_thread_arch`'s naked-asm prologue expects.
#[must_use]
pub fn diag_process_fork_task_resume_enabled() -> bool {
    std::env::var_os("LINE_DIAG_PROCESS_FORK_TASK_RESUME").is_some()
}

/// Internal-only marker env var (pass 139): carries the parent's `ForkFullGprSnapshot` -- the
/// already-translated guest register state at the instant `fork()` returns in the child, the SAME
/// data [`real_resume_and_observe`]'s cross-process `SetThreadContext` injection uses -- as a
/// newline-free, comma-separated decimal-hex line, across the `CreateProcessW`-spawned diagnostic
/// child boundary. Consumed by [`diag_process_fork_task_resume_enabled`]'s probe to build the
/// child's own initial `PtRegs` for an in-process `run_thread` call, instead of being injected
/// into an externally suspended thread. Set (and cleared again immediately) around the spawn in
/// [`diagnostic_spawn_and_copy`], the same way [`FORK_CHILD_VMA_LAYOUT_ENV_VAR`] is. Never
/// guest-visible.
pub const FORK_CHILD_GPRS_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_GPRS";

/// Carries the PARENT's own already-established `Task::ensure_sigreturn_trampoline` address (hex,
/// `0` if never established) across the `CreateProcessW`-spawned child boundary -- see
/// `line::platform::PlatformExtensions::spawn_cross_process_fork_child`'s own doc comment on
/// its `sigreturn_trampoline` parameter for the full bug this closes (found live investigating the
/// `LINE_LAZY_FORK_COMMIT=1` subshell crash: a fork-without-`execve()` child's own freshly-built
/// `SignalState` starts this at `0`, even though the real trampoline PAGE CONTENT at that address
/// is already correctly present via the ordinary group-copy mechanism -- the host's own
/// sigreturn-recognition logic needs the ADDRESS, not just the bytes, so a signal return the child
/// needs to service crashes as a genuine, unhandled `SIGSEGV` instead of being recognized and
/// serviced). Never guest-visible.
pub const FORK_CHILD_SIGRETURN_TRAMPOLINE_ENV_VAR: &str =
    "LINE_INTERNAL_FORK_CHILD_SIGRETURN_TRAMPOLINE";

/// Carries the PARENT's own current `Task::comm` bytes (hex-encoded, so an embedded NUL byte
/// survives the env-var boundary intact) across the `CreateProcessW`-spawned child boundary -- see
/// `line::platform::PlatformExtensions::spawn_cross_process_fork_child`'s own doc comment on its
/// `comm` parameter for the full bug this closes (found investigating the same lazy-fork-commit
/// SIGABRT crash `FORK_CHILD_SIGRETURN_TRAMPOLINE_ENV_VAR` was: `LinuxShim::adopt_forked_process`
/// unconditionally builds the child's own freshly-built `Task` with an EMPTY `comm`, unlike the
/// thread-based `clone()` path's correct `comm: self.comm.clone()`, so every cross-process fork
/// child showed a blank `comm` in `DIAG_TIMELINE`/`LINE_DIAG_SYSCALL_TIMELINE` until its own
/// `execve` -- masquerading as "comm is never inherited at fork" in general before this env var
/// closed the gap for this one path). Never guest-visible.
pub const FORK_CHILD_COMM_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_COMM";

/// Path of the descriptor file a fork child re-arms its demand-paged file mappings from.
pub const FORK_CHILD_LAZY_FILE_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_LAZY_FILE";

/// Carries the child's guest identity as `pid:ppid:pgid:pidns:nspid:nstid` (decimal): the pid the
/// parent's `fork()` returned, so the child's `getpid()` agrees with the parent's `$!`/`wait4()`/
/// `kill()` view of it instead of being the child's unrelated Windows process id, plus the PID
/// namespace the child was born into and the pid/tid it holds there (a `clone(CLONE_NEWPID)` child
/// is pid 1 even though its parent knows it by a different number). The last three are absent from
/// an older parent's line, which parses as the initial namespace. Never guest-visible.
pub const FORK_CHILD_GUEST_IDENTITY_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_GUEST_IDENTITY";

/// Carries shim-level fds (unix sockets) a cross-process fork child must rebuild, as
/// `fd:hexspec` pairs separated by commas; each spec is opaque to the platform (see
/// `line::platform::ForkInheritedShimFd`). Never guest-visible.
pub const FORK_CHILD_SHIM_FDS_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_SHIM_FDS";

/// Parses [`FORK_CHILD_GUEST_IDENTITY_ENV_VAR`] from this process's environment.
pub fn fork_child_guest_identity() -> Option<line::platform::ForkChildIdentity> {
    let raw = std::env::var(FORK_CHILD_GUEST_IDENTITY_ENV_VAR).ok()?;
    let mut parts = raw.split(':').map(str::parse::<i32>);
    let pid = parts.next()?.ok()?;
    let parent_pid = parts.next()?.ok()?;
    let process_group = parts.next()?.ok()?;
    let pid_ns = parts.next().and_then(Result::ok).unwrap_or(0);
    let ns_pid = parts.next().and_then(Result::ok).unwrap_or(pid);
    let namespace_tid = parts.next().and_then(Result::ok).unwrap_or(ns_pid);
    (pid > 0).then_some(line::platform::ForkChildIdentity {
        pid,
        ppid: parent_pid,
        pgid: process_group,
        pid_ns,
        ns_pid,
        ns_tid: namespace_tid,
    })
}

/// Carries the guest pipe fds a cross-process `fork()` child must come up holding, as
/// `fd:handle:direction` triples separated by commas (e.g. `3:1a4:w,0:1b0:r`), where `handle` is
/// the hex value of an inheritable Windows pipe handle already present in the child by virtue of
/// `CreateProcessW`'s `bInheritHandles`, and `direction` is [`ChildPipeEnd::tag`] -- `w` if the
/// child writes that fd, `r` if it reads it.
///
/// A handle value passed through the environment looks alarming and is not: handle values are
/// per-process, and inheritance is what actually makes this one valid in the child -- the number
/// only says WHICH of the handles it already owns belongs at which fd. It travels the same way
/// [`FORK_CHILD_GPRS_ENV_VAR`] does, in the child's own environment block, never by mutating this
/// process's environment. Never guest-visible.
pub const FORK_CHILD_PIPE_FDS_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_PIPE_FDS";

/// Carries the path of a tar holding the PARENT's writable filesystem layer at the instant of a
/// cross-process `fork()`, for the child to import over its own freshly-built rootfs.
///
/// A cross-process child re-execs this binary and rebuilds its filesystem from the original
/// `--initial-files` tar plus an empty in-memory upper layer, so without this it starts from a
/// pristine rootfs and cannot see a single write the parent (or an earlier sibling, via the
/// child-to-parent export this mirrors) has made. Real `fork()` gives the child the parent's exact
/// filesystem view, and this is what restores that. Observed the gap directly: `/init`'s `preinit`
/// creates `/run/s6` in one forked child, that child's export lands back in the parent, and then
/// `s6-linux-init-maker` in the NEXT child died with `unable to mkdir /run/s6/basedir: No such
/// file or directory`, because its rootfs had never heard of `/run/s6`.
///
/// The importing child must NOT delete this path after reading it: since
/// [`export_parent_writable_layer_for_child`] started routing every export through
/// [`publish_as_container_fs_snapshot`], the path this variable carries is almost always the ONE
/// canonical, well-known [`CONTAINER_FS_SNAPSHOT_ENV_VAR`] file shared by the entire boot tree, not
/// a fresh single-consumer temp file -- several children spawned in the same narrow window are
/// routinely hex-identical on this path, and a deleting importer race-deletes the file out from
/// under every sibling/cousin that has not yet gotten around to opening it, producing `The system
/// cannot find the file specified. (os error 2)`. Confirmed live 2026-09-17 (seventh pass): the
/// importer used to `remove_file` it on the mistaken assumption ("Single-use, and this child is
/// its only reader") that predates the shared-canonical-path mechanism. The file is safe to leave
/// on disk indefinitely -- every future exporter atomically replaces it in place (`rename` or
/// `copy` over the same path), exactly like `--resume-from` at the top-level `run()`, which never
/// deleted it either. Never guest-visible.
pub const FORK_CHILD_PARENT_LAYER_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_PARENT_LAYER";

/// Carries the regular-file fds a cross-process `fork()` child must come up holding, as
/// `fd:offset:flags:path` entries separated by commas, all four fields hex (the path is the hex of
/// its UTF-8 bytes).
///
/// The path is hex-encoded rather than quoted because a filesystem path may contain any byte at
/// all, `:` and `,` included, and an escaping scheme that has to be got right in two places is a
/// bug waiting to happen for no benefit -- these entries are written and read by the same binary
/// and never seen by anything else.
///
/// Unlike a pipe there is no handle to inherit: the child's filesystem is already the parent's
/// (see [`FORK_CHILD_PARENT_LAYER_ENV_VAR`]), so it reopens the path and seeks. See
/// `line::platform::ForkInheritedFile` for what that preserves. Never guest-visible.
pub const FORK_CHILD_FILE_FDS_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_FILE_FDS";

/// Eventfds the child must recreate, as `fd:count:flags` hex triples joined by `,`.
///
/// Same channel and shape as [`FORK_CHILD_FILE_FDS_ENV_VAR`], because an eventfd needs even less
/// than a file does: no reopen, no bridge, just the counter and its two behaviour bits. See
/// `line::platform::ForkInheritedEventfd`.
pub const FORK_CHILD_EVENTFDS_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_EVENTFDS";

/// Set (to any non-empty value) on a child spawned by
/// [`line::platform::ForkChildVerificationProvider::spawn_exec_collision_child`], read by the
/// runner's own `run()` to skip `acquire_boot_lock()` for this one, specific case.
///
/// The boot lock's own purpose is real and unrelated to this: it exists to make two
/// INDEPENDENT, accidental concurrent boots of this host's own line instances structurally
/// impossible, because they would silently starve each other for host memory/CPU. A collision
/// child is not that -- it is one deliberate, synchronous continuation of the SAME logical boot,
/// and the spawning thread is BLOCKED waiting for it (`Command::status()`), contending for
/// nothing while the child runs. Without this, the child's own `run()` would hit the SAME
/// host-wide lock the still-live parent already holds and exit immediately with the lock's own
/// "another boot is already in progress" error -- confirmed live: exactly this, `raw_status=1`,
/// before `s6-mkdir` ever ran.
pub const EXEC_COLLISION_CHILD_ENV_VAR: &str = "LINE_INTERNAL_EXEC_COLLISION_CHILD";

/// One fixed, well-known tar path, shared by EVERY real OS process this boot ever spawns
/// (the top-level process sets it once; `Command`'s default env inheritance carries it to
/// every descendant automatically, fork or exec-collision alike) -- the container's ONE
/// filesystem, approximated.
///
/// **Why this exists, stated precisely.** A real Linux container's processes all share ONE
/// mount namespace: any process's write is immediately visible to every other, no matter how
/// the process tree branches. Line's cross-process fork and exec-collision hand-offs instead
/// give each new real OS process a POINT-IN-TIME snapshot (`--resume-from` at spawn,
/// `--export-writable-layer` at exit) -- correct for a short-lived, run-to-completion child with
/// no live siblings (`s6-mkdir`, a command-substitution subshell), but wrong the moment two
/// branches diverge and BOTH stay alive: each keeps writing to its own frozen fork of the
/// filesystem, invisible to the other, forever. Confirmed live as a real defect, not a
/// hypothetical one: `s6-svscan`'s long-lived supervision children never saw a servicedir `pid 1`
/// created well after they were spawned, and kept failing "No such file or directory" on every
/// retry, each retry re-importing the SAME stale snapshot rather than `pid 1`'s current state.
///
/// **The fix, and its honest limit.** Route EVERY hand-off's export and import through this ONE
/// path instead of a fresh per-call file, and -- critically -- export the SPAWNING process's own
/// current state to it immediately before every spawn, not only at a child's own exit. This
/// makes every `--resume-from` as fresh as the most recent spawn or exit ANYWHERE in the tree,
/// which is exactly right for the sequential, one-event-at-a-time shape almost all of a container
/// boot actually has. It is NOT a general solution to live, concurrent, continuous filesystem
/// sharing across real OS processes: two branches that are BOTH independently writing at
/// overlapping instants can still race (last exporter wins), and nothing propagates to an
/// already-running long-lived process between ITS OWN spawns -- only a true shared-memory or
/// IPC-backed filesystem (a real, separate, much larger undertaking) closes that gap completely.
/// This is the right-sized fix for what the boot actually does, not a claim of full POSIX shared-
/// filesystem semantics.
pub const CONTAINER_FS_SNAPSHOT_ENV_VAR: &str = "LINE_INTERNAL_CONTAINER_FS_SNAPSHOT";

/// Whether THIS process's own writable-layer view is known to be a faithful continuation of the
/// shared boot-tree snapshot it was supposed to adopt (`true`, the default) or a degraded
/// fallback because that adoption genuinely failed (`false`, set by
/// [`mark_writable_layer_import_degraded`]).
///
/// Exists so [`publish_as_container_fs_snapshot`]'s own regression guard can tell "this export is
/// smaller because it is a legitimately different, independent branch of the boot tree" (common,
/// harmless, must publish) apart from "this export is smaller because THIS process itself never
/// got the real prior state and is about to clobber it with a near-empty view" (rare, the one
/// case the guard exists for). A raw byte-size comparison alone cannot distinguish these -- see
/// `publish_as_container_fs_snapshot`'s own fix history for the real, live-observed defect this
/// caused: a completely healthy sibling's smaller-but-fresher export (e.g. one that legitimately
/// has fewer bytes than an unrelated branch's own larger one) was silently discarded in favor of a
/// stale snapshot, live-observed dropping a just-created `/tmp/empty` for several forks in a row
/// on a real `de_only.sh` boot (66th-67th pass).
static WRITABLE_LAYER_IMPORT_OK: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(true);

/// Record that this process's own adoption of a shared writable-layer snapshot it was actually
/// handed (a real, previously-published archive, not merely "none existed yet") failed to parse
/// or apply -- so this process is now running from a base rootfs it should NOT trust as complete,
/// and [`publish_as_container_fs_snapshot`] must not let this process's own future exports
/// silently outrank a real prior snapshot on size alone; the OLD, cruder size-based guard becomes
/// this flag's fallback behavior specifically for THIS process's own publishes from here on.
///
/// Never call this for the ordinary, expected "nothing to import yet" case (the very first spawn
/// in a fresh boot, or a `--resume-from` path that legitimately does not exist) -- that process's
/// view is NOT degraded, it simply has nothing to have missed.
pub fn mark_writable_layer_import_degraded() {
    WRITABLE_LAYER_IMPORT_OK.store(false, core::sync::atomic::Ordering::Relaxed);
}

/// Publishes a freshly-written export as this boot tree's new canonical "latest" filesystem
/// snapshot (see [`CONTAINER_FS_SNAPSHOT_ENV_VAR`]'s own doc comment), and returns the path a
/// caller should actually hand to whatever reads it back -- the shared path on success, or
/// `written_to` itself unchanged if there is no shared path to publish to (the env var was never
/// set -- should not happen in practice, since `run()` always sets it, but a caller with no
/// shared destination is no worse off than before this mechanism existed).
///
/// `rename`, not copy: atomic on the same volume (both paths are under `std::env::temp_dir()`),
/// so a concurrent reader of the shared path never observes a half-written file -- at worst,
/// under genuinely concurrent exports, the LAST rename to land wins, this mechanism's disclosed,
/// bounded limitation, not silent corruption.
///
/// `pub`, not `pub(crate)`: the runner crate's own exiting-child export path (`task-resume-probe`)
/// used to publish via a raw `std::fs::copy(export_path, shared)` directly onto this same
/// canonical path instead of going through here -- `copy` is NOT atomic (it overwrites the
/// destination's bytes in place over real wall-clock time), so a sibling concurrently importing
/// `shared` could open it mid-copy and read a torn file: part old content, part new, which
/// `import_writable_layer`'s tar reader then reports as `failed to read tar entry: numeric field
/// was not a number` rather than a clean success or a clean "file missing". Confirmed live
/// 2026-09-17 (seventh pass), one occurrence in ~180 adopts across a repro run, immediately
/// following an exiting child's copy-based publish. Callers outside this crate must route their
/// publish through this function (copying to a fresh scratch path first, `written_to`, then
/// calling this) rather than writing to [`CONTAINER_FS_SNAPSHOT_ENV_VAR`]'s path directly, so
/// every writer shares the one atomic-rename discipline.
pub fn publish_as_container_fs_snapshot(written_to: std::path::PathBuf) -> std::path::PathBuf {
    let Some(shared) = std::env::var_os(CONTAINER_FS_SNAPSHOT_ENV_VAR) else {
        return written_to;
    };
    let shared = std::path::PathBuf::from(shared);

    // Non-regression guard, not a real merge (see this module's own doc comment's honest limit on
    // CONTAINER_FS_SNAPSHOT_ENV_VAR: this is not live, concurrent, continuous sharing).
    //
    // Originally a bare byte-size comparison (kept ANY existing snapshot larger than the fresh
    // export, unconditionally) -- REAL, LIVE-OBSERVED DEFECT, 66th-67th pass: on a real
    // `de_only.sh` boot, this fired 17 times discarding a perfectly healthy process's own
    // genuinely fresher, smaller export (its own real writable-layer view, including a
    // just-created `/tmp/empty`) purely because an UNRELATED sibling branch's own larger export
    // happened to be the current "shared" value -- a smaller-but-different branch is not a
    // "regression" at all, and raw size cannot tell the two cases apart. Gating the guard on
    // [`WRITABLE_LAYER_IMPORT_OK`] instead: the guard's entire justification (s6-supervise
    // instances re-publishing a near-empty view after losing the shared-file-briefly-missing
    // import race, oscillating a real snapshot 55808 -> 7680 -> 55808 bytes) is specifically a
    // process whose OWN import of the shared state it needed just failed. Restrict the size veto
    // to exactly that self-reported condition; every process whose own import succeeded (or never
    // needed one -- the boot's very first spawn) always gets to publish its own real, current
    // view, matching this module's own already-accepted "last exporter wins" semantics for the
    // common case instead of overriding it with a proxy that was wrong most of the time it fired.
    let diag = std::env::var_os("LINE_DIAG_FORK_SNAPSHOT").is_some();
    let this_process_degraded =
        !WRITABLE_LAYER_IMPORT_OK.load(core::sync::atomic::Ordering::Relaxed);
    if this_process_degraded
        && let Ok(existing) = std::fs::metadata(&shared)
        && let Ok(new) = std::fs::metadata(&written_to)
        && existing.len() > new.len()
    {
        if diag {
            eprintln!(
                "[diag-fork-snapshot] REGRESSION GUARD FIRED pid={} existing_len={} new_len={} \
                 -- discarding {} (fresh export), keeping stale {} (shared)",
                std::process::id(),
                existing.len(),
                new.len(),
                written_to.display(),
                shared.display()
            );
        }
        let _ = std::fs::remove_file(&written_to);
        return shared;
    }
    if diag {
        eprintln!(
            "[diag-fork-snapshot] publishing pid={} {} -> {} (new_len={:?}, prev_len={:?})",
            std::process::id(),
            written_to.display(),
            shared.display(),
            std::fs::metadata(&written_to).map(|m| m.len()).ok(),
            std::fs::metadata(&shared).map(|m| m.len()).ok(),
        );
    }

    match std::fs::rename(&written_to, &shared) {
        Ok(()) => shared,
        Err(e) => {
            eprintln!(
                "[process_fork] could not publish {} as the container's shared filesystem \
                 snapshot {} ({e}); handing over the unpublished export instead",
                written_to.display(),
                shared.display()
            );
            written_to
        }
    }
}

/// The `--oci-image` reference this run booted from, so a cross-process child can rebuild the same
/// rootfs.
///
/// [`FORK_CHILD_TAR_PATH_ENV_VAR`] carries the `--initial-files` path, and a child re-execs with
/// NO command line of its own -- it reconstructs everything from its environment. So on the
/// `--oci-image` path a child arrived with no rootfs source at all and could not `execve` anything;
/// every cross-process fork of an OCI-booted guest failed, which is why enabling
/// `LINE_PROCESS_FORK` broke a webtop boot outright (`XVFB_FAILED`, `DBUS_FAILED`).
///
/// The reference, not a materialised rootfs: the child re-derives its layers from the
/// digest-keyed on-disk layer cache the parent has already warmed. No image is modified, nothing
/// extra is written, and the two processes agree by construction because they run the same code
/// over the same digests -- see [`FORK_CHILD_OCI_LAYER_DIGESTS_ENV_VAR`] for why the child skips
/// re-DISCOVERING those digests via its own manifest fetch, using this reference only as a
/// fallback identifier (error messages, and the rare case a referenced layer is missing from the
/// cache and must be pulled fresh).
pub const FORK_CHILD_OCI_IMAGE_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_OCI_IMAGE";

/// The parent's already-resolved OCI manifest layer list (media type + digest + size, JSON via
/// `line_packager::oci::pull_layers_in_memory_with_resolved_digests`'s return value), so a
/// cross-process fork child can skip its own manifest fetch entirely
/// (`line_packager::oci::pull_layers_with_known_digests`).
///
/// # Why this exists
///
/// Measured live (`LINE_DIAG_FORK_TIMING=1`, see `docs/track-b-fork-fix-progress.md`'s
/// matching entry): `pull_image_manifest` -- a real, unconditional HTTPS round-trip to the
/// registry, with NO connection reuse across forks since each one is a fresh process with its own
/// fresh `Client` -- took 2.2-3.1 SECONDS per call against a real public registry from this
/// project's own dev host, while the entire per-layer cache-check loop that follows it (all 17
/// layers already `[cache] HIT`) took 3-15 MILLISECONDS. The manifest fetch was, by a factor of
/// roughly 200-700x, the dominant cost of every single cross-process fork of an `--oci-image`
/// boot -- for a value (WHICH layer digests exist) the parent had already resolved, correctly,
/// moments earlier in the exact same run. Handing it over removes that cost from every fork after
/// the first resolution, exactly as [`FORK_CHILD_OCI_IMAGE_ENV_VAR`] already removes the need to
/// re-specify which image to boot.
pub const FORK_CHILD_OCI_LAYER_DIGESTS_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_OCI_DIGESTS";

/// Encode `bytes` as lowercase hex, for [`FORK_CHILD_FILE_FDS_ENV_VAR`].
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Decode what [`hex_encode`] produced. `None` on anything malformed.
#[must_use]
pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let s = core::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

/// Serializes the parent's current writable layer to `path`, or explains why it could not.
type ParentWritableLayerExporter =
    Box<dyn Fn(&std::path::Path) -> Result<(), String> + Send + Sync + 'static>;

static PARENT_WRITABLE_LAYER_EXPORTER: std::sync::OnceLock<ParentWritableLayerExporter> =
    std::sync::OnceLock::new();

/// Teach this crate how to serialize the parent's writable filesystem layer for a cross-process
/// `fork()` child (see [`FORK_CHILD_PARENT_LAYER_ENV_VAR`]).
///
/// A registration seam rather than a direct call because the filesystem lives in the runner crate,
/// which depends on this one -- and because the archive format is the runner's `tar` writer, the
/// exact counterpart of the `import_writable_layer` the child will use to read it back. Called
/// once from the runner's bootstrap; a second call is ignored.
pub fn register_parent_writable_layer_exporter(exporter: ParentWritableLayerExporter) {
    let _ = PARENT_WRITABLE_LAYER_EXPORTER.set(exporter);
}

/// Export the parent's writable layer for a child about to be spawned, returning the file's path.
///
/// Best-effort, and deliberately so: a failure here means the child sees only the base rootfs,
/// which is exactly the behaviour before this existed -- strictly worse than a correct fork, but
/// never worse than failing the fork outright.
pub(crate) fn export_parent_writable_layer_for_child() -> Option<std::path::PathBuf> {
    use core::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);

    let exporter = PARENT_WRITABLE_LAYER_EXPORTER.get()?;
    // Named by this process's pid plus a sequence number: several forks can be in flight from
    // different guest threads, and a fixed name would let one overwrite another's archive mid-
    // write (the write itself, not the canonical "latest" pointer below, which tolerates it).
    let path = std::env::temp_dir().join(format!(
        "line-forkparent-{}-{}.tar",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let diag_timing = std::env::var_os("LINE_DIAG_FORK_TIMING").is_some();
    let export_t0 = std::time::Instant::now();
    let export_result = exporter(&path);
    if diag_timing {
        eprintln!(
            "[diag-fork-timing] (parent) export_parent_writable_layer_for_child: exporter() returned ok={} at {:?}",
            export_result.is_ok(),
            export_t0.elapsed()
        );
    }
    match export_result {
        Ok(()) => {
            let publish_t0 = std::time::Instant::now();
            let published = publish_as_container_fs_snapshot(path);
            if diag_timing {
                eprintln!(
                    "[diag-fork-timing] (parent) publish_as_container_fs_snapshot returned at {:?}",
                    publish_t0.elapsed()
                );
            }
            Some(published)
        }
        Err(e) => {
            eprintln!(
                "[process_fork] could not export the parent's writable layer for the fork child                  ({e}); it will start from the base rootfs only"
            );
            let _ = std::fs::remove_file(&path);
            None
        }
    }
}

/// Write `buf` in full to an inherited Windows handle named by its raw value, returning whether
/// every byte landed.
///
/// Exists so the cross-process fork child's pipe pump (in the runner crate, which deliberately
/// does not depend on `windows-sys`) can drive the inherited handle without reaching for the Win32
/// API itself. Short writes are ordinary on a pipe, so this loops; `false` means the parent's end
/// is gone and nothing further is deliverable.
///
/// The handle is taken as `usize` because a Windows `HANDLE` is a raw pointer and therefore
/// `!Send`, while the value itself is process-wide and thread-agnostic.
#[must_use]
pub fn write_all_to_inherited_handle(handle: usize, buf: &[u8]) -> bool {
    use windows_sys::Win32::Storage::FileSystem::WriteFile;

    let handle = handle as HANDLE;
    let mut off = 0usize;
    while off < buf.len() {
        let mut written: u32 = 0;
        // Safety: `handle` is a live inherited pipe write handle and `buf` outlives the call.
        let ok = unsafe {
            WriteFile(
                handle,
                buf[off..].as_ptr().cast(),
                u32::try_from(buf.len() - off).unwrap_or(u32::MAX),
                &raw mut written,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 || written == 0 {
            return false;
        }
        off += written as usize;
    }
    true
}

/// Close an inherited Windows handle named by its raw value. See
/// [`write_all_to_inherited_handle`] for why the value travels as a `usize`.
///
/// For a cross-process fork child's pipe this is what actually delivers EOF: it drops the last
/// writer, so the parent's pump sees a zero-byte `ReadFile` and releases its own end.
///
/// # Safety
/// The caller must own `handle` and must not close it again.
pub unsafe fn close_inherited_handle(handle: usize) {
    unsafe { CloseHandle(handle as HANDLE) };
}

/// Which end of a bridging OS pipe the cross-process `fork()` child inherits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildPipeEnd {
    /// The child inherits the WRITE end and writes; the parent keeps the read end.
    ChildWrites,
    /// The child inherits the READ end and reads; the parent keeps the write end.
    ChildReads,
    /// [`Self::ChildWrites`] for a guest fd that is close-on-exec: the child's rebuilt fd must
    /// carry `FD_CLOEXEC`, or a `posix_spawn`-style error pipe stays open through `exec` and the
    /// parent blocks reading it until the exec'd program exits.
    ChildWritesCloexec,
    /// [`Self::ChildReads`] for a close-on-exec guest fd.
    ChildReadsCloexec,
}

impl ChildPipeEnd {
    /// The one-character tag this direction travels under in
    /// [`FORK_CHILD_PIPE_FDS_ENV_VAR`].
    #[must_use]
    pub fn tag(self) -> char {
        match self {
            Self::ChildWrites => 'w',
            Self::ChildReads => 'r',
            Self::ChildWritesCloexec => 'W',
            Self::ChildReadsCloexec => 'R',
        }
    }

    #[must_use]
    pub fn child_writes(self) -> bool {
        matches!(self, Self::ChildWrites | Self::ChildWritesCloexec)
    }

    #[must_use]
    pub fn cloexec(self) -> bool {
        matches!(self, Self::ChildWritesCloexec | Self::ChildReadsCloexec)
    }

    #[must_use]
    pub fn with_cloexec(self, cloexec: bool) -> Self {
        match (self.child_writes(), cloexec) {
            (true, false) => Self::ChildWrites,
            (true, true) => Self::ChildWritesCloexec,
            (false, false) => Self::ChildReads,
            (false, true) => Self::ChildReadsCloexec,
        }
    }

    #[must_use]
    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "w" => Some(Self::ChildWrites),
            "r" => Some(Self::ChildReads),
            "W" => Some(Self::ChildWritesCloexec),
            "R" => Some(Self::ChildReadsCloexec),
            _ => None,
        }
    }
}

/// Create an anonymous pipe with exactly one end inheritable by a `CreateProcessW` child, the
/// other staying private to this process.
///
/// Returns `(local, child)`. Both must be closed by the caller: `child` right after the spawn (the
/// child has its own copy by then, and every extra copy of a pipe end counts as a live
/// writer/reader, which turns EOF into a hang), `local` when its pump thread finishes.
///
/// `bInheritHandle` on the `SECURITY_ATTRIBUTES` marks BOTH ends inheritable, so the local end is
/// explicitly un-marked afterwards -- a pipe end live in the wrong process is a subtle hang rather
/// than a visible error.
pub fn create_inheritable_child_pipe(which: ChildPipeEnd) -> Result<(HANDLE, HANDLE), String> {
    use windows_sys::Win32::Foundation::SetHandleInformation;
    const HANDLE_FLAG_INHERIT: u32 = 1;

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(core::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: core::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let mut read_handle: HANDLE = core::ptr::null_mut();
    let mut write_handle: HANDLE = core::ptr::null_mut();
    // Safety: both out-params are valid local `HANDLE` slots and `sa` outlives the call.
    let ok = unsafe { CreatePipe(&raw mut read_handle, &raw mut write_handle, &raw mut sa, 0) };
    if ok == 0 {
        return Err(format!(
            "CreatePipe for an inherited fork-child pipe failed, GetLastError={}",
            unsafe { GetLastError() }
        ));
    }
    let (local, child) = if which.child_writes() {
        (read_handle, write_handle)
    } else {
        (write_handle, read_handle)
    };
    // Safety: `local` was just returned by `CreatePipe`.
    if unsafe { SetHandleInformation(local, HANDLE_FLAG_INHERIT, 0) } == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            CloseHandle(read_handle);
            CloseHandle(write_handle);
        }
        return Err(format!(
            "SetHandleInformation(parent-side end, INHERIT=0) failed, GetLastError={err}"
        ));
    }
    Ok((local, child))
}

/// Read up to `buf.len()` bytes from an inherited Windows handle named by its raw value.
///
/// `Some(0)` is end-of-file (or `ERROR_BROKEN_PIPE`, which means the same thing for a pipe). The
/// counterpart of [`write_all_to_inherited_handle`]; see that function for why the handle travels
/// as a `usize`.
#[must_use]
pub fn read_from_inherited_handle(handle: usize, buf: &mut [u8]) -> usize {
    use windows_sys::Win32::Storage::FileSystem::ReadFile;

    let mut read: u32 = 0;
    // Safety: `handle` is a live pipe read handle and `buf` outlives the call.
    let ok = unsafe {
        ReadFile(
            handle as HANDLE,
            buf.as_mut_ptr().cast(),
            u32::try_from(buf.len()).unwrap_or(u32::MAX),
            &raw mut read,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 { 0 } else { read as usize }
}

/// Whether a process handle refers to a process that has already exited.
///
/// Used by the parent-side pump for a pipe end the child READS: that pump has to wait for the
/// guest parent to close its own copy of the descriptor before it may drain anything, and if the
/// parent never does, the child exiting is what tells the pump to give up instead of waiting for
/// ever.
#[must_use]
pub fn process_has_exited(process: usize) -> bool {
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    // Safety: `process` is a live process handle owned by the caller.
    unsafe { WaitForSingleObject(process as HANDLE, 0) == WAIT_OBJECT_0 }
}

/// Serializes a [`line::platform::ForkFullGprSnapshot`] as one comma-separated line of
/// hex fields, in a fixed field order matching [`deserialize_full_gprs`] exactly. Mirrors
/// `AddressRelocations::serialize_for_diagnostic`'s own "both ends are always the same binary"
/// reasoning: this format is never persisted or read by any other tool.
#[must_use]
pub fn serialize_full_gprs(g: &line::platform::ForkFullGprSnapshot) -> String {
    format!(
        "{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x},{:x}",
        g.r15,
        g.r14,
        g.r13,
        g.r12,
        g.rbp,
        g.rbx,
        g.r11,
        g.r10,
        g.r9,
        g.r8,
        g.rax,
        g.rcx,
        g.rdx,
        g.rsi,
        g.rdi,
        g.orig_rax,
        g.rip,
        g.cs,
        g.eflags,
        g.rsp,
        g.ss,
        g.fs_base,
    )
}

/// Inverse of [`serialize_full_gprs`]. Returns `None` on any malformed input (field count
/// mismatch or a non-hex field) rather than panicking -- data crossing a process boundary must
/// degrade gracefully, matching every other `deserialize_for_diagnostic`-style helper in this
/// investigation.
///
/// `fs_base` is additionally validated here (`is_valid_user_fs_base` + `TASK_ADDR_MAX`), the same
/// two checks `WindowsUserland::set_arch_specific_register`'s `FsBase` arm applies to
/// `arch_prctl`/`clone` -- defense in depth for the fork-resume path: today's only production
/// caller (`spawn_process_fork_child` -> the re-exec'd child's `diag_process_fork_task_resume_
/// probe` -> `set_arch_specific_register`) already re-validates this value before it is ever
/// applied to the child's real FS base, but that downstream re-validation is indirect (a
/// consequence of routing through the same function, not a guarantee of THIS deserializer's
/// contract), so this deserializer rejects a corrupted value at the earliest point it enters this
/// crate rather than relying solely on a later caller happening to revalidate it. A rejection here
/// is logged via `diag_raw_print` (never `eprintln!`, which is known to re-fault on the corrupted
/// thread state this exact bug produces -- see `lib.rs`'s `vectored_exception_handler_entry` doc
/// comment) so a corrupted cross-process line is never silently swallowed.
#[must_use]
pub fn deserialize_full_gprs(line: &str) -> Option<line::platform::ForkFullGprSnapshot> {
    let mut it = line.split(',');
    let mut next = || usize::from_str_radix(it.next()?, 16).ok();
    let g = line::platform::ForkFullGprSnapshot {
        r15: next()?,
        r14: next()?,
        r13: next()?,
        r12: next()?,
        rbp: next()?,
        rbx: next()?,
        r11: next()?,
        r10: next()?,
        r9: next()?,
        r8: next()?,
        rax: next()?,
        rcx: next()?,
        rdx: next()?,
        rsi: next()?,
        rdi: next()?,
        orig_rax: next()?,
        rip: next()?,
        cs: next()?,
        eflags: next()?,
        rsp: next()?,
        ss: next()?,
        fs_base: next()?,
    };
    if it.next().is_some() {
        return None;
    }
    let task_addr_max = <crate::WindowsUserland as line::platform::PageManagementProvider<
        { line::mm::linux::PAGE_SIZE },
    >>::TASK_ADDR_MAX;
    if !line_common_linux::arch::is_valid_user_fs_base(g.fs_base) || g.fs_base >= task_addr_max {
        crate::diag_raw_print(
            b"[fsbase-reject] deserialize_full_gprs: fs_base=0x",
            g.fs_base,
            b" task_addr_max=0x",
            task_addr_max,
        );
        return None;
    }
    Some(g)
}

/// Per-group outcome reported by [`diagnostic_spawn_and_copy`].
pub struct GroupCopyResult {
    /// The group's span in the (real, live) parent address space, exactly as `Vmem::duplicate`
    /// recorded it.
    pub source_group: Range<usize>,
    /// Whether reserving this exact span at this exact address in the fresh child process, then
    /// `WriteProcessMemory`-ing the parent's real bytes into it, succeeded.
    pub succeeded: bool,
    /// `GetLastError()` from whichever Win32 call failed, if `succeeded` is `false`.
    pub last_error: u32,
}

/// RAII guard for the diagnostic child process's handles: guarantees `TerminateProcess` +
/// `CloseHandle` run on every exit path (including an early `?`-propagated failure partway
/// through the per-group loop), matching this pass's "never resume the child" invariant even
/// when something goes wrong before the loop finishes.
struct SuspendedChildGuard {
    process: HANDLE,
    thread: HANDLE,
    /// Read end of the child's stdout pipe, present whenever pass 114's resume step might read
    /// the child's readiness marker back. `None` keeps the pre-pass-114 no-pipe shape when the
    /// resume gate is off, so the memory-copy-only probe stays byte-identical to pass 111/112.
    stdout_read: Option<HANDLE>,
    /// Write end of a SEPARATE inheritable pipe wired to the child's stdin, present only when
    /// pass 115's fd-inheritance probe is active. Used to hand the child the (child-process-
    /// relative) `HANDLE` VALUE that `duplicate_stdio_into_child` produced -- there is no argv (a
    /// resume-diagnostic child is spawned with none) and the environment block is fixed at
    /// `CreateProcessW` time, before the child process (and hence a valid `DuplicateHandle` target)
    /// exists, so this pipe is the simplest correct way to deliver a value computed AFTER spawn.
    stdin_write: Option<HANDLE>,
}

impl Drop for SuspendedChildGuard {
    fn drop(&mut self) {
        // Best-effort, unconditional cleanup regardless of whether the child was ever resumed:
        // TerminateProcess is a no-op-equivalent for a process that already exited on its own
        // (pass 114's resumed child exits cleanly after printing its marker), and is the correct,
        // safe teardown for a child still suspended or still running (pass 111/112's untouched
        // memory-copy-only path, and pass 114's resume path if the child hangs).
        unsafe {
            TerminateProcess(self.process, 0);
            if let Some(read) = self.stdout_read {
                CloseHandle(read);
            }
            if let Some(write) = self.stdin_write {
                CloseHandle(write);
            }
            CloseHandle(self.thread);
            CloseHandle(self.process);
        }
    }
}

/// Spawns a real, `CREATE_SUSPENDED` Windows child process re-executing the current line
/// runner binary, then for each `(source_group, _)` pair in `group_relocations` (as produced by
/// `line::mm::AddressRelocations::group_relocations`, i.e. pass 110's per-reservation-group
/// aligned-base bookkeeping) attempts to:
///
///  1. Force-reserve+commit `source_group`'s exact span at the SAME address in the child, via
///     `VirtualAllocEx` + `MEM_ADDRESS_REQUIREMENTS` (a hard requirement, not a hint -- see pass
///     109's finding that a plain hint can silently round to the wrong address with no error).
///  2. `WriteProcessMemory` `read_source_bytes(source_group)`'s bytes into that reservation.
///
/// The child is `TerminateProcess`'d (never resumed) when this function returns, regardless of
/// outcome -- see this module's doc comment for why resuming it is out of scope for this pass.
///
/// `read_source_bytes` reads the CALLER's (parent's) own live memory at the given range -- the
/// caller supplies it rather than this function reaching into `line::platform::RawConstPointer`
/// directly, keeping this platform-crate module free of a dependency on `line`'s guest-memory
/// abstraction it does not otherwise need.
///
/// Returns one [`GroupCopyResult`] per input group, in the same order, even if some fail -- a
/// failure on one group does not abort the rest, so the diagnostic reports the FULL picture for
/// this fork() call's actual guest memory layout, not just the first failure.
pub fn diagnostic_spawn_and_copy(
    group_relocations: &[(Range<usize>, usize)],
    mut read_source_bytes: impl FnMut(Range<usize>) -> Option<Vec<u8>>,
    inject_gprs: Option<line::platform::ForkGprSnapshot>,
    inject_full_gprs: Option<line::platform::ForkFullGprSnapshot>,
    relocations_line: Option<String>,
) -> Result<Vec<GroupCopyResult>, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe() failed: {e}"))?;
    let mut exe_wide: Vec<u16> = exe
        .as_os_str()
        .encode_wide_for_windows()
        .chain(std::iter::once(0))
        .collect();

    // Mark the child, for a future resuming implementation's benefit -- see
    // `REEXEC_CHILD_ENV_VAR`'s doc comment. `CreateProcessW`'s `lpEnvironment: null` means
    // "inherit the parent's environment block", so setting this on the CURRENT process's
    // environment before spawning (and clearing it right after, since this diagnostic's own
    // process must not appear to be a fork child to anything else checking this var) is the
    // simplest correct way to propagate it without hand-building a full environment block.
    // Safety: `std::env::set_var`/`remove_var` are documented as not thread-safe against
    // concurrent reads of the environment on this platform; `do_clone`'s caller already holds
    // whatever process-wide serialization real fork() requires (see `Vmem::duplicate`'s own
    // safety contract: "no other code is concurrently mutating memory ... other threads must be
    // stopped"), so this diagnostic, invoked from exactly that same call site, inherits the same
    // guarantee.
    let want_resume = diag_process_fork_resume_enabled();
    let want_fds = want_resume && diag_process_fork_fds_enabled();
    let want_real_resume =
        want_resume && diag_process_fork_real_resume_enabled() && inject_full_gprs.is_some();
    let want_relocations =
        want_real_resume && diag_process_fork_relocations_enabled() && relocations_line.is_some();
    // Pass 137: the `Vmem`-adoption probe needs the parent's real VMA layout, and runs in the
    // runner crate BEFORE `run_diagnostic_resume_child` ever touches the stdin pipe -- so it rides
    // the environment instead, set here and cleared immediately after the spawn exactly like
    // `REEXEC_CHILD_ENV_VAR`. See `FORK_CHILD_VMA_LAYOUT_ENV_VAR`'s doc comment.
    let want_vmem_adopt = diag_process_fork_vmem_adopt_enabled()
        && diag_process_fork_globalstate_enabled()
        && relocations_line.is_some();
    // Pass 139: the in-process `Task`-resume probe supersedes `want_real_resume`'s cross-process
    // `SetThreadContext` injection for this fork() call when opted into -- it needs everything
    // `want_vmem_adopt` needs (a real adopted `PageManager` to build the `Task` from) PLUS the
    // translated `PtRegs` itself, transmitted via the environment (not injected into an external
    // thread) so the child can build its own initial context and call `run_thread` locally. The
    // two are mutually exclusive: injecting a context into a park-then-inject child and ALSO
    // starting a real `Task`'s own `run_thread` on that same thread would race two different
    // resume mechanisms against one another.
    let want_task_resume =
        diag_process_fork_task_resume_enabled() && want_vmem_adopt && inject_full_gprs.is_some();
    unsafe {
        std::env::set_var(REEXEC_CHILD_ENV_VAR, "1");
        if want_real_resume && !want_task_resume {
            std::env::set_var(REAL_RESUME_CHILD_ENV_VAR, "1");
        }
        if want_vmem_adopt && let Some(line) = relocations_line.as_deref() {
            std::env::set_var(FORK_CHILD_VMA_LAYOUT_ENV_VAR, line);
        }
        if want_task_resume && let Some(g) = inject_full_gprs.as_ref() {
            std::env::set_var(FORK_CHILD_GPRS_ENV_VAR, serialize_full_gprs(g));
        }
    }
    // The relocations line needs the same stdin pipe the fds probe uses -- request it whenever
    // EITHER probe wants it, not just `want_fds`, so `LINE_DIAG_PROCESS_FORK_RELOCATIONS` works
    // whether or not `LINE_DIAG_PROCESS_FORK_FDS` is also set (the two are otherwise unrelated
    // gates -- see each one's own doc comment).
    let want_stdin_pipe = want_fds || want_relocations;
    let spawn_result = spawn_suspended(&mut exe_wide, want_resume, want_stdin_pipe, false, &[]);
    unsafe {
        std::env::remove_var(REEXEC_CHILD_ENV_VAR);
        std::env::remove_var(REAL_RESUME_CHILD_ENV_VAR);
        std::env::remove_var(FORK_CHILD_VMA_LAYOUT_ENV_VAR);
        std::env::remove_var(FORK_CHILD_GPRS_ENV_VAR);
    }
    let (process, thread, _pid, stdout_read, stdin_write) = spawn_result?;
    let guard = SuspendedChildGuard {
        process,
        thread,
        stdout_read,
        stdin_write,
    };

    let mut results = Vec::with_capacity(group_relocations.len());
    for (source_group, dest_base) in group_relocations {
        results.push(copy_one_group(
            guard.process,
            source_group,
            *dest_base,
            &mut read_source_bytes,
            &[],
        ));
    }

    if want_fds {
        duplicate_stdio_into_child(&guard);
    }

    if want_relocations && let Some(line) = relocations_line.as_deref() {
        write_relocations_line_into_child(&guard, line);
    }

    if want_resume {
        // Pass 120's real-guest-resume probe takes priority when active (it already required
        // `want_resume` and a full snapshot above): the child was spawned with
        // `REAL_RESUME_CHILD_ENV_VAR` set, so it will run its OWN normal init then park, rather
        // than either pass 114's "print marker and return" shape or pass 118/119's "never resumed
        // into its own entry point at all" shape -- none of the other three probes are meaningful
        // for this same child, so they are mutually exclusive for a given `fork()` call.
        if want_task_resume {
            // The child never parks for injection in this configuration (its own `main()` runs
            // the task-resume probe -- which calls `run_thread` directly, in-process -- BEFORE
            // `run_diagnostic_resume_child` would print the ready marker or park at all), so
            // there is nothing to inject from the parent side: just resume the thread past
            // `CREATE_SUSPENDED` and observe its own outcome (see `task_resume_and_observe`'s doc
            // comment for why this needs a dedicated, longer-timeout observer rather than the
            // ready-marker-based `resume_and_observe`).
            task_resume_and_observe(&guard);
        } else if want_real_resume {
            if let Some(full_gprs) = inject_full_gprs {
                real_resume_and_observe(&guard, full_gprs);
            }
        } else {
            // Pass 118: when an operator opts into BOTH the resume gate and the register-injection
            // gate AND `do_clone` supplied a translated snapshot (only present on `target_arch =
            // "x86_64"`, this whole crate's only supported architecture, so always `Some` in
            // practice when the gate is on), take the injection path instead of pass 114's "resume
            // into the child's own normal entry point" path -- the two are mutually exclusive for a
            // given fork() call: injecting a context and then also letting the loader's entry point
            // run would race two completely different execution paths in the same suspended thread,
            // which is not a sensible thing to attempt.
            match inject_gprs {
                Some(gprs) => inject_and_observe(&guard, gprs),
                None => resume_and_observe(&guard, want_fds),
            }
        }
    }

    Ok(results)
}

/// Production (pass 142) counterpart to [`diagnostic_spawn_and_copy`]: performs the SAME proven
/// mechanism (`CREATE_SUSPENDED` spawn, per-group forced-address `VirtualAlloc2` +
/// `WriteProcessMemory` copy via [`copy_one_group`], relocations-line and translated-GPR
/// transmission via the environment -- [`FORK_CHILD_VMA_LAYOUT_ENV_VAR`]/
/// [`FORK_CHILD_GPRS_ENV_VAR`], the same channel pass 137/139's diagnostic probes already proved
/// -- `Task`-resume via [`ResumeThread`]) but WITHOUT [`SuspendedChildGuard`]'s unconditional
/// `TerminateProcess`-on-drop: on success the child is resumed into real, ongoing guest execution
/// and this function returns its real pid and process `HANDLE` to the caller, alive and running,
/// for registration into `Process::cross_process_children` (see `do_clone`'s
/// `LINE_PROCESS_FORK=1` call site).
///
/// No stdout/stdin pipe is created (unlike the diagnostic probes, which need one to observe the
/// child's readiness marker) -- `CreateProcessW` is called with `bInheritHandles=0` and no
/// `STARTF_USESTDHANDLES`, so the child inherits the parent's real console session's stdio the
/// ordinary way a genuine `fork()` child would, letting a subsequent guest `execve` (e.g.
/// `/bin/echo`) produce real, visible output -- there is no diagnostic marker to observe here;
/// success is "the child was spawned, memory copied, and resumed without error."
///
/// Every failure path explicitly `TerminateProcess`+`CloseHandle`s the child itself before
/// returning `Err`/`Ok(None)` -- there is deliberately no `Drop`-based guard here, since the
/// success path's entire point is to hand back a live, un-closed handle.
#[allow(
    clippy::too_many_arguments,
    reason = "public entry point called from other modules of this crate; its parameters are the fork inputs, and reshaping the signature is out of scope for a lint pass"
)]
pub fn spawn_process_fork_child(
    group_relocations: &[(Range<usize>, usize)],
    vma_layout: &[(Range<usize>, u32, bool)],
    mut read_source_bytes: impl FnMut(Range<usize>) -> Option<Vec<u8>>,
    full_gprs: line::platform::ForkFullGprSnapshot,
    relocations_line: String,
    child_pipe_handles: &[(i32, HANDLE, ChildPipeEnd)],
    inherited_files: &[line::platform::ForkInheritedFile],
    inherited_eventfds: &[line::platform::ForkInheritedEventfd],
    inherited_shim_fds: &[line::platform::ForkInheritedShimFd],
    comm: [u8; 16],
    sigreturn_trampoline: usize,
    identity: line::platform::ForkChildIdentity,
    lazy_file_map_path: Option<&str>,
) -> Result<Option<(u32, HANDLE, HANDLE)>, String> {
    static EXTERNAL_DEBUGGER_FORK_COUNT: std::sync::atomic::AtomicU32 =
        std::sync::atomic::AtomicU32::new(0);
    let exe = std::env::current_exe().map_err(|e| format!("current_exe() failed: {e}"))?;
    let mut exe_wide: Vec<u16> = exe
        .as_os_str()
        .encode_wide_for_windows()
        .chain(std::iter::once(0))
        .collect();

    // Safety: same reasoning as `diagnostic_spawn_and_copy`'s identical block -- `do_clone`'s
    // caller already holds whatever process-wide serialization real fork() requires.
    //
    // Reuses passes 136/137/139's own diagnostic dispatch chain in the child (`diag_process_fork_
    // globalstate_probe` -> `diag_process_fork_vmem_adopt_probe` -> `diag_process_fork_task_resume_
    // probe`, wired in the runner crate's `main()`) by setting the SAME three gate env vars those
    // passes introduced as opt-in flags -- this production path always wants that exact chain, so
    // it sets all three unconditionally rather than exposing them as separately-toggleable knobs.
    // Handed to the child through its OWN environment block -- never by mutating this process's
    // environment. See `build_child_environment_block` for why that distinction is load-bearing.
    let mut child_env: Vec<(&str, String)> = vec![
        (REEXEC_CHILD_ENV_VAR, "1".to_string()),
        ("LINE_DIAG_PROCESS_FORK_GLOBALSTATE", "1".to_string()),
        ("LINE_DIAG_PROCESS_FORK_VMEM_ADOPT", "1".to_string()),
        ("LINE_DIAG_PROCESS_FORK_TASK_RESUME", "1".to_string()),
        (FORK_CHILD_VMA_LAYOUT_ENV_VAR, relocations_line.clone()),
        (FORK_CHILD_GPRS_ENV_VAR, serialize_full_gprs(&full_gprs)),
        (
            FORK_CHILD_SIGRETURN_TRAMPOLINE_ENV_VAR,
            format!("{sigreturn_trampoline:x}"),
        ),
        (FORK_CHILD_COMM_ENV_VAR, hex_encode(&comm)),
        (
            FORK_CHILD_GUEST_IDENTITY_ENV_VAR,
            format!(
                "{}:{}:{}:{}:{}:{}",
                identity.pid,
                identity.ppid,
                identity.pgid,
                identity.pid_ns,
                identity.ns_pid,
                identity.ns_tid
            ),
        ),
        (
            FORK_CHILD_SHIM_FDS_ENV_VAR,
            inherited_shim_fds
                .iter()
                .map(|f| format!("{:x}:{}", f.fd, hex_encode(f.spec.as_bytes())))
                .collect::<Vec<_>>()
                .join(","),
        ),
        // A fork child must never publish host ports.
        //
        // `LINE_PUBLISH` would otherwise be inherited (the block below copies this process's
        // environment), and every cross-process child then raced to bind the same
        // `127.0.0.1:<port>` the parent already holds -- observed as a burst of
        // `failed to bind 127.0.0.1:3000: Only one usage of each socket address ...` on every
        // fork. Losing that race is the harmless outcome; WINNING it would be worse, because the
        // child would then be answering connections meant for the guest's real listener.
        //
        // Publishing is a property of the top-level run, exactly as it is of a `docker run`, not of
        // every process the guest happens to fork. Overridden to empty rather than merely omitted,
        // because omission means inherit here.
        ("LINE_PUBLISH", String::new()),
    ];
    if let Some(path) = lazy_file_map_path {
        child_env.push((FORK_CHILD_LAZY_FILE_ENV_VAR, path.to_string()));
    }
    // Lazy (reserve-then-commit-on-first-fault) group classification -- see
    // `crate::lazy_fork_commit`'s own module doc comment for the full design and correctness
    // argument. `lazy_eligible[i]` tells the group-copy loop below whether
    // `group_relocations[i]` should be RESERVED ONLY here (population deferred to the child's own
    // VEH, on first real access) instead of eagerly `copy_one_group`-copied. Always all-`false`
    // unless `LINE_LAZY_FORK_COMMIT=1` is set -- see `lazy_fork_commit_enabled`'s doc comment
    // for why that makes this whole mechanism provably inert by default.
    // 114th pass: every currently-live thread's own stack pointer, not just this fork-calling
    // thread's -- see `ALL_THREAD_STACK_RSPS`'s own doc comment (`lib.rs`) for the live-`cdb`-
    // confirmed bug this closes. `full_gprs.rsp` is included explicitly too, defensively, in case
    // this exact thread's own registration (via `run_thread_inner`, which runs before any guest
    // code including this syscall) is ever missing for some reason not yet anticipated -- a
    // harmless, idempotent duplicate when it is already present, per `classify_lazy_eligible_
    // groups`'s own `.any(...)` check.
    let active_rsps: Vec<usize> = {
        let mut v = crate::ALL_THREAD_STACK_RSPS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        v.push(full_gprs.rsp);
        v
    };
    if std::env::var_os("LINE_DIAG_LAZY_FORK_COMMIT").is_some() {
        eprintln!("[lazy_fork_commit] 114th-pass DIAG: active_rsps at fork = {active_rsps:x?}");
    }
    // Taken HERE, not at the `child_env.push` below, because it also decides which groups may stay
    // lazy -- see the `lazy_eligible` filter right after this call.
    let carried_shared: Vec<SharedRegionCarry> = take_fork_shared_regions();
    let mut lazy_eligible = crate::lazy_fork_commit::classify_lazy_eligible_groups(
        group_relocations,
        vma_layout,
        &active_rsps,
        sigreturn_trampoline,
    );
    // A group that carries a shared region may NOT stay lazy. The child's lazy installer reserves
    // the group's whole span and faults its pages in on first access, which for a shared range
    // means faulting in a PRIVATE copy of the object's bytes -- and reserving over the view the
    // parent mapped there would clobber it outright. Sharing wins over laziness: such a group is
    // built eagerly (the placeholder route commits its non-shared part instead of deferring it).
    for (i, eligible) in lazy_eligible.iter_mut().enumerate() {
        if !*eligible {
            continue;
        }
        let group = &group_relocations[i].0;
        if carried_shared
            .iter()
            .any(|c| c.range.start < group.end && group.start < c.range.end)
        {
            *eligible = false;
        }
    }
    let mut lazy_group_ranges: Vec<Range<usize>> = group_relocations
        .iter()
        .zip(lazy_eligible.iter())
        .filter(|(_, eligible)| **eligible)
        .map(|((group, _dest_base), _)| group.clone())
        .collect();
    // Guard-cow (88th pass single-generation; 89th pass generalized to any number of concurrent
    // generations per parent -- see `lazy_fork_commit`'s own module doc comment, "89th pass"
    // section, for the derivation). `try_claim_guard_cow_table` no longer gates on a single
    // outstanding-child slot; it only ever declines for the degenerate zero-page case (never
    // reachable here, since `lazy_group_ranges` is checked non-empty just above). Kept as an
    // `Option`/`match` for interface stability and as a defensive hook for a future resource cap.
    let mut guard_cow_claim: Option<crate::lazy_fork_commit::GuardCowClaim> = None;
    if crate::lazy_fork_commit::guard_cow_enabled() && !lazy_group_ranges.is_empty() {
        let total_pages: usize = lazy_group_ranges
            .iter()
            .map(|r| r.len().div_ceil(4096))
            .sum();
        if let Some(claim) = crate::lazy_fork_commit::try_claim_guard_cow_table(total_pages) {
            child_env.push((
                crate::lazy_fork_commit::FORK_CHILD_GUARD_COW_TABLE_ENV_VAR,
                crate::lazy_fork_commit::guard_cow_claim_table_base(&claim).to_string(),
            ));
            guard_cow_claim = Some(claim);
        } else {
            // Another live child from this same parent still holds the slot -- fall this
            // whole fork back to fully eager (every group), not partially lazy.
            lazy_eligible = vec![false; lazy_eligible.len()];
            lazy_group_ranges.clear();
        }
    }
    if !lazy_group_ranges.is_empty() {
        child_env.push((
            crate::lazy_fork_commit::FORK_CHILD_LAZY_RANGES_ENV_VAR,
            crate::lazy_fork_commit::serialize_lazy_ranges(&lazy_group_ranges),
        ));
        child_env.push((
            crate::lazy_fork_commit::FORK_CHILD_PARENT_PID_ENV_VAR,
            std::process::id().to_string(),
        ));
    }
    // Exported BEFORE the spawn: the path has to be in the child's environment block, and the
    // contents have to reflect the parent as of this `fork()`, not as of whenever the child gets
    // around to reading it.
    let parent_layer = export_parent_writable_layer_for_child();
    // `build_child_environment_block` copies this process's own environment and skips whatever is
    // being overridden -- so an entry that is merely omitted here is inherited instead. A
    // cross-process child is itself a fork parent for its own children, and it already carries
    // this variable from its own spawn, so omitting it let a grandchild inherit its GRANDparent's
    // path: an archive that had already been consumed and deleted. Observed exactly that, five
    // children in a row reporting `could not adopt the parent's writable layer from
    // ...forkparent-8760-8.tar: failed to open`, every one of them naming the same stale file.
    child_env.push((
        FORK_CHILD_PARENT_LAYER_ENV_VAR,
        parent_layer
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default(),
    ));
    if !inherited_files.is_empty() {
        let spec = inherited_files
            .iter()
            .map(|f| {
                format!(
                    "{:x}:{:x}:{:x}:{}",
                    f.fd,
                    f.offset,
                    f.flags,
                    hex_encode(f.path.as_bytes())
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        child_env.push((FORK_CHILD_FILE_FDS_ENV_VAR, spec));
    }
    // Bug found live 2026-09-17 (Track B step 4 investigation): `spawn_cross_process_fork_child`
    // has received `inherited_eventfds` since pass 116 and the runner-side child already knows how
    // to consume `FORK_CHILD_EVENTFDS_ENV_VAR` (`line_runner_linux_on_windows_userland::main`,
    // `install_eventfd_at_fd`) -- but nothing on the PARENT side ever set the env var, so every
    // fork the gate accepted as eligible because it carried only eventfds beyond stdio still
    // resumed the child with that fd simply missing. A guest process whose GLib main loop wakes
    // itself via an eventfd (the common case for every desktop daemon in the XFCE/D-Bus path) then
    // hit `EBADF` on first use. Same encode-as-hex-triples shape as `inherited_files` above.
    if !inherited_eventfds.is_empty() {
        let spec = inherited_eventfds
            .iter()
            .map(|e| format!("{:x}:{:x}:{:x}", e.fd, e.count, e.flags))
            .collect::<Vec<_>>()
            .join(",");
        child_env.push((FORK_CHILD_EVENTFDS_ENV_VAR, spec));
    }
    if !child_pipe_handles.is_empty() {
        let spec = child_pipe_handles
            .iter()
            .map(|(fd, h, dir)| format!("{fd}:{:x}:{}", *h as usize, dir.tag()))
            .collect::<Vec<_>>()
            .join(",");
        child_env.push((FORK_CHILD_PIPE_FDS_ENV_VAR, spec));
    }
    // An omitted entry is INHERITED, and a cross-process child is itself a fork parent, so
    // omitting it would let a grandchild adopt its grandparent's shared regions -- addresses this
    // child never mapped and objects it may not even hold.
    //
    // This is the whole point of the mechanism: `carried_shared` names the shared objects behind
    // this process's `VM_SHARED` mappings, and the child re-opens them BY NAME to get its own
    // handle to the very same bytes. Only the ranges the parent actually manages to map (below,
    // while the child is suspended) turn into real sharing; the child verifies each one itself
    // rather than taking the name on faith (see `Vmem::adopt_carried_shared`).
    child_env.push((
        FORK_CHILD_SHARED_REGIONS_ENV_VAR,
        encode_fork_shared_regions(&carried_shared),
    ));
    // Track B step 4 (ADVISORY-002 3.3): hand the child a real, live handle to the SAME shared
    // kernel heap section this process itself maps, instead of letting it reserve its own,
    // content-independent 8 GiB mapping (the deliberate, previously-incomplete step-3 shape --
    // see `SHARED_KERNEL_HEAP_BASE`'s own doc comment in `lib.rs`). No `DuplicateHandle`/
    // pid-discovery round-trip needed here (unlike the presenter's scanout handshake in
    // `control_server.rs`): this parent already calls `CreateProcessW` for the child directly, and
    // ordinary Windows handle INHERITANCE (`spawn_suspended`'s `force_inherit_handles` below)
    // preserves the exact numeric handle value into the child's own handle table, so the decimal
    // value read back from this env var in the child is already correct with no further IPC.
    //
    // STILL GATED behind `LINE_DIAG_SHARED_HEAP_INHERIT=1`, deliberately NOT the unconditional
    // production default, despite Track B step 5 (ADVISORY-002 3.3) closing the bug this gate was
    // ORIGINALLY added for: the bump-allocation cursor (`shared_heap_cursor` in `lib.rs`) now
    // lives INSIDE the shared section itself and is advanced with a single cross-process-visible
    // atomic CAS, and that fix IS live-verified correct under real concurrent allocation pressure
    // from both parent and child simultaneously (71 real cross-process forks, zero corruption, zero
    // crash, zero colliding offsets -- see AGENTS.md's "Real cross-process content sharing"
    // section). But making it the default and then live-booting the actual target workload
    // (`.wfgy/webtop_stack.sh`, `docker.io/linuxserver/webtop:debian-xfce`, 17 layers, one alone
    // 736 MiB) surfaced a SEPARATE, real regression this fix does not touch: every plain external
    // command this script execs (`sed`, `ln`, `mkdir`, ...) reconstructs its own full in-memory
    // merged rootfs from the OCI layer cache (`globalstate-probe (child): rebuilding rootfs from
    // OCI image ...`), a single ~173 MiB-plus host allocation THROUGH THIS SAME shared heap. With
    // sharing OFF, each such process's entire 8 GiB reservation (rootfs buffer included) is a
    // PRIVATE section Windows reclaims the instant that short-lived process exits -- effectively
    // unlimited cumulative capacity across a long boot. With sharing ON, all of them draw from the
    // SAME ONE 8 GiB pool for as long as the eldest ancestor (this whole boot's PID 1) stays alive,
    // and this bump allocator never frees/decommits a claimed range on ANY process's exit (see
    // `WindowsUserland::free`'s own "dead in practice" doc comment) -- so roughly 45-90 plain execs
    // into a real `debian-xfce` webtop boot, the shared pool is permanently exhausted and every
    // subsequent forked command aborts with a genuine host-side Rust allocation failure (live
    // log: `memory allocation of 181493744 bytes failed`, repeating, well before Xvfb/dbus even
    // start) -- WORSE than the sharing-off default, which reaches `NGINX_STARTED`/
    // `NGINX_SELFTEST_FAILED` and beyond without ever hitting this class. Real per-process content
    // sharing therefore still needs either a reclaim mechanism (decommit/return a process's claimed
    // ranges back to the shared pool on its exit) or routing the one-shot rootfs-rebuild buffer
    // through a private, non-shared allocation instead of this shared heap, before it is safe as
    // the default for a real multi-exec workload -- neither exists yet. Full evidence, exact repro,
    // and the precise byte accounting: `docs/AGENTS_ARCHIVE_2026-09-17.md`.
    // Unconditional (no longer gated behind `LINE_DIAG_SHARED_HEAP_INHERIT`, unlike this
    // export's original Track B step 4/5 purpose): that gate existed solely because routing
    // EVERY ordinary host-heap allocation through this shared section regressed real multi-exec
    // boots into commit-limit exhaustion (see `SLAB_ALLOC`'s doc comment) -- a regression that no
    // longer applies, since that routing was fully reverted and ordinary `GlobalAlloc` traffic
    // no longer touches `init_shared_kernel_heap` at all. The ONLY remaining consumer of this
    // export is the small, bounded `shared_kernel_arena_alloc`/`SharedArc<T>` mechanism backing
    // `line::platform::SharedKernelStateProvider`'s real create-vs-attach protocol for
    // `LineX`/`GlobalState` (2026-09-17 pass) -- every cross-process-fork child needs this
    // section mapped at the SAME address as its ancestor for that protocol's `attach` calls to
    // have anything to attach to, so exporting it is now simply part of spawning such a child at
    // all, not an opt-in diagnostic.
    let shared_heap_export = crate::shared_kernel_heap_export_for_fork_child();
    if let Some((section_handle, base)) = shared_heap_export {
        child_env.push((
            crate::FORK_CHILD_SHARED_HEAP_SECTION_ENV_VAR,
            section_handle.to_string(),
        ));
        child_env.push((crate::FORK_CHILD_SHARED_HEAP_BASE_ENV_VAR, base.to_string()));
        // Diagnostic-only (`LINE_DIAG_SHARED_HEAP_PROBE=1`), a no-op otherwise: writes a known
        // sentinel the child reads back once it maps the same section, the most direct live proof
        // that this mechanism genuinely shares content and not just address layout.
        crate::shared_kernel_heap_probe_parent_write(base);
        // Live cross-process `SharedArc<T>` proof (`LINE_DIAG_SHARED_ARC_PROBE=1`), riding on
        // this same shared-heap-inherit export: creates (once per parent process) an isolated
        // `SharedArc<SharedArcProbeData>` test allocation and hands the child its arena offset, so
        // the child can attach, read the parent's write through the wrapper, and exercise
        // clone/drop -- see `shared_arc_probe_parent_prepare`'s doc comment.
        if std::env::var_os("LINE_DIAG_SHARED_ARC_PROBE").is_some() {
            let arc_offset = crate::shared_arc_probe_parent_prepare();
            child_env.push((
                crate::FORK_CHILD_SHARED_ARC_PROBE_OFFSET_ENV_VAR,
                arc_offset.to_string(),
            ));
        }
        // Real (non-diagnostic) `SharedKernelStateProvider` create-vs-attach export: hand the
        // child THIS process's own `SharedArc` offset for every slot this process has actually
        // CREATED (never one it only attached to -- an attaching child re-exports the SAME
        // offset it itself attached with, transitively propagating the root's allocation down
        // an arbitrarily deep fork tree, exactly like `SHARED_KERNEL_HEAP_SECTION_HANDLE`'s own
        // "content-sharing composes transitively across nested forks" property above).
        for slot in [
            line::platform::SharedKernelStateSlot::LineX,
            line::platform::SharedKernelStateSlot::ShimGlobalState,
        ] {
            if let Some(offset) = crate::shared_kernel_state_offset(slot) {
                child_env.push((
                    crate::shared_kernel_state_slot_env_var(slot),
                    offset.to_string(),
                ));
            }
        }
    }
    if std::env::var_os("LINE_DIAG_ALLOC_VEC").is_some() {
        eprintln!(
            "[diag_alloc_vec] pre-spawn exe_wide len={} cap={} ptr={:p}",
            exe_wide.len(),
            exe_wide.capacity(),
            exe_wide.as_ptr()
        );
    }
    // Explicit allow-list for THIS child's `CreateProcessW` call: its own bridge-pipe ends plus
    // (when exported) the shared-kernel-heap section handle -- never rely on ambient
    // `bInheritHandles=TRUE` picking up whatever else happens to be marked inheritable
    // process-wide at this moment (see `spawn_suspended_impl`'s doc comment: that ambient
    // over-broad inheritance is the confirmed root cause of the nginx-self-test pipe-EOF hang).
    let mut extra_inheritable_handles: std::vec::Vec<HANDLE> =
        child_pipe_handles.iter().map(|(_, h, _)| *h).collect();
    if let Some((section_handle, _base)) = shared_heap_export {
        extra_inheritable_handles.push(section_handle as HANDLE);
    }
    // Only forced when the shared-heap gate above actually exported a handle -- an unconditional
    // `bInheritHandles=TRUE` would inherit every OTHER currently-inheritable handle in this
    // process into the child too, a behavior change to the DEFAULT path this pass has no reason
    // to make when there is nothing new for the child to inherit.
    let spawn_result = if shared_heap_export.is_some() {
        spawn_suspended_forcing_handle_inheritance(
            &mut exe_wide,
            &child_env,
            &extra_inheritable_handles,
        )
    } else {
        spawn_suspended_with_extra_handles(
            &mut exe_wide,
            false,
            false,
            true,
            &child_env,
            &extra_inheritable_handles,
        )
    };
    if std::env::var_os("LINE_DIAG_ALLOC_VEC").is_some() {
        eprintln!(
            "[diag_alloc_vec] post-spawn exe_wide len={} cap={} ptr={:p}",
            exe_wide.len(),
            exe_wide.capacity(),
            exe_wide.as_ptr()
        );
    }
    // Nothing to undo: this process's own environment was never touched.
    //
    // Close this process's copies of the child-side pipe write handles as soon as the spawn is
    // decided, on BOTH the success and failure paths. The child has its own inherited copies by
    // now (or does not exist at all), and every copy left open here counts as a live writer on
    // that pipe -- so keeping one would mean the parent's pump thread never sees `ReadFile`
    // return zero and the guest's reader never sees EOF, which presents as a hang rather than as
    // an error.
    let close_child_side = || {
        for (_, h, _) in child_pipe_handles {
            if !h.is_null() {
                // Safety: each handle came from `create_inheritable_child_write_pipe` and is
                // closed exactly once, here.
                unsafe { CloseHandle(*h) };
            }
        }
    };
    // The CHILD deletes the parent-layer archive once it has imported it, so it is removed here
    // only when there will be no child to do so.
    let spawn_result = spawn_result.inspect_err(|_| {
        close_child_side();
        if let Some(path) = &parent_layer {
            let _ = std::fs::remove_file(path);
        }
        // The spawn itself never happened -- no group was ever guarded under this claim (if one
        // was made pre-spawn for the table's env-var address). Abort it now rather than leaking
        // this process's single guard-cow slot forever.
        if let Some(claim) = guard_cow_claim.take() {
            crate::lazy_fork_commit::abort_guard_cow_claim(claim);
        }
    });
    let (process, thread, pid, _stdout_read, _stdin_write) = spawn_result?;
    close_child_side();
    if std::env::var_os("LINE_DIAG_ALLOC_VEC").is_some() {
        eprintln!("[diag_alloc_vec] spawned child pid={pid} process={process:p} thread={thread:p}");
    }

    // From here on, any early-return path must explicitly tear the child down itself -- there is
    // no `Drop` guard doing it implicitly, by design (see this function's doc comment).
    macro_rules! fail_teardown {
        ($($arg:tt)*) => {{
            unsafe {
                TerminateProcess(process, 1);
                CloseHandle(thread);
                CloseHandle(process);
            }
            // The child is being torn down before it ever ran, so it will never import (and
            // therefore never delete) the parent-layer archive. Do it here instead.
            if let Some(path) = &parent_layer {
                let _ = std::fs::remove_file(path);
            }
            eprintln!($($arg)*);
            return Ok(None);
        }};
    }

    let diag_copy_timing = std::env::var_os("LINE_DIAG_FORK_TIMING").is_some();
    let copy_all_t0 = std::time::Instant::now();
    // Running page-count cursor into the guard-cow table, matching the CHILD's own identical
    // computation in `install_if_configured` -- both walk `group_relocations`/`lazy_eligible` (or
    // `FORK_CHILD_LAZY_RANGES_ENV_VAR`, which was serialized from the SAME filtered sequence) in
    // the same order, advancing only across LAZY groups.
    let mut next_guard_slot: usize = 0;
    for ((source_group, dest_base), lazy) in group_relocations.iter().zip(lazy_eligible.iter()) {
        let process = core::hint::black_box(process);
        if std::env::var_os("LINE_DIAG_ALLOC_VEC").is_some() {
            let process_addr = &raw const process as usize;
            let dummy = 0u8;
            let stack_addr = &raw const dummy as usize;
            eprintln!(
                "[diag_alloc_vec] pre-call process={:p} process_slot_addr={:#x} current_stack_addr={:#x} group={:#x}..{:#x} lazy={lazy}",
                process, process_addr, stack_addr, source_group.start, source_group.end
            );
        }
        let group_t0 = std::time::Instant::now();
        let has_shared = carried_shared
            .iter()
            .any(|c| c.range.start < source_group.end && source_group.start < c.range.end);
        let result = if *lazy && !has_shared {
            if let Some(claim) = guard_cow_claim.as_mut() {
                let group_slot_base = next_guard_slot;
                next_guard_slot += source_group.len().div_ceil(4096);
                crate::lazy_fork_commit::guard_cow_reserve_group(
                    claim,
                    pid,
                    process,
                    source_group,
                    group_slot_base,
                )
            } else {
                // SAFETY: `process` is the child handle this fork just created and still holds.
                unsafe { crate::lazy_fork_commit::reserve_group_lazy(process, source_group) }
            }
        } else {
            copy_one_group(
                process,
                source_group,
                *dest_base,
                &mut read_source_bytes,
                &carried_shared,
            )
        };
        if diag_copy_timing {
            eprintln!(
                "[diag-fork-timing] (parent) {}group={:#x}..{:#x} len={:#x} succeeded={} took {:?}",
                if *lazy {
                    "reserve_group_lazy "
                } else {
                    "copy_one_group "
                },
                source_group.start,
                source_group.end,
                source_group.len(),
                result.succeeded,
                group_t0.elapsed()
            );
        }
        if !result.succeeded {
            if let Some(claim) = guard_cow_claim.take() {
                crate::lazy_fork_commit::abort_guard_cow_claim(claim);
            }
            fail_teardown!(
                "[process_fork] spawn_process_fork_child: group {} FAILED group={:#x}..{:#x} GetLastError={}",
                if *lazy { "reserve" } else { "copy" },
                result.source_group.start,
                result.source_group.end,
                result.last_error
            );
        }
    }
    // Every group succeeded -- commit the guard-cow claim (if any) under the real child pid now
    // that it is known. From this point on, `guard_cow_write_fault_veh` actively services this
    // parent's own future writes to whatever was actually guarded above.
    if let Some(claim) = guard_cow_claim.take() {
        crate::lazy_fork_commit::finalize_guard_cow_table(claim, pid);
    }
    if diag_copy_timing {
        eprintln!(
            "[diag-fork-timing] (parent) ALL group copies done, {} group(s), took {:?} total",
            group_relocations.len(),
            copy_all_t0.elapsed()
        );
    }
    // DIAGNOSTIC ONLY, this pass's own investigation (never leave enabled by default): artificial
    // delay to test whether the lazy-commit crash (a 100%-reproducible "Killed" on a bash subshell
    // fork, in an address range OUTSIDE every lazy-reserved group, only when
    // LINE_LAZY_FORK_COMMIT=1) is a genuine logic bug in the lazy mechanism itself, or a
    // PRE-EXISTING race elsewhere in child startup that the eager path's own ~100ms of
    // WriteProcessMemory calls happened to mask simply by taking that long. If reintroducing this
    // delay (which does no useful work) makes the crash disappear, that is strong evidence for the
    // latter.
    if let Ok(ms) = std::env::var("LINE_DIAG_LAZY_FORK_ARTIFICIAL_DELAY_MS")
        && let Ok(ms) = ms.parse::<u64>()
    {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }

    // PASS 144: `copy_one_group` above commits every reservation-group span as blanket
    // `PAGE_READWRITE` (see that function's own `VirtualAlloc2` call) -- it has no per-region
    // permission information, only the coarse group span. This is fine for DATA pages but WRONG for
    // CODE pages: a guest code region (the same, byte-identical, `WriteProcessMemory`-copied bytes
    // as the parent's own code) is never marked executable in the child. This was NOT, on its own,
    // this pass's actual root cause (see the `do_clone` fix in `line_shim_linux/src/syscalls/
    // process.rs`, which fixes a coordinate-space mismatch between where `copy_one_group` places
    // memory -- SOURCE addresses -- and where the resumed guest registers used to point --
    // dest-relocated addresses computed for the thread-based fork path -- causing the very first
    // instruction fetch to land entirely outside every copied region). With that coordinate fix
    // alone, the resumed `Rip` correctly lands inside a real copied region again -- but that region
    // is still only `PAGE_READWRITE`, so the fetch would still fault on DEP once the coordinates are
    // correct. This EXEC-permission fixup is therefore a real, necessary, ADDITIONAL fix, applied
    // together with the coordinate fix, not a fix for a separate crash: after every group's bytes
    // are copied (still under the uniform `PAGE_READWRITE` `copy_one_group` left them at), walk
    // `vma_layout` -- the SAME per-region `(range, raw VmFlags, is_file_backed)` triples
    // `PageManager::new_adopting_existing_memory` already uses to reconstruct this child's
    // bookkeeping (see `AddressRelocations::vma_layout`'s doc comment) -- and `VirtualProtectEx`
    // each range to match its SOURCE permissions exactly (`VM_READ`=bit0, `VM_WRITE`=bit1,
    // `VM_EXEC`=bit2, matching `linux::VmFlags`' bit layout verbatim, mirrored here as raw bit tests
    // since this crate does not depend on the `line` crate's private `VmFlags` type). A region
    // with none of READ/WRITE/EXEC set is left at the group's default `PAGE_READWRITE` rather than
    // narrowed to `PAGE_NOACCESS` -- narrowing is not needed to fix this crash and additively
    // narrowing every region here risks a DIFFERENT regression this pass has no evidence for; only
    // the EXEC bit is actionable/necessary from this fault's own evidence.
    let diag_exec_fixup = std::env::var_os("LINE_DIAG_PROCESS_FORK_EXEC_FIXUP").is_some();
    if diag_exec_fixup {
        eprintln!(
            "[process_fork] spawn_process_fork_child: exec-fixup covering {} vma_layout range(s), \
             {} group_relocation span(s)",
            vma_layout.len(),
            group_relocations.len()
        );
        for (source_group, dest_base) in group_relocations {
            eprintln!(
                "[process_fork]   group source={:#x}..{:#x} dest_base={:#x}",
                source_group.start, source_group.end, dest_base
            );
        }
    }
    for (range, flags, _is_file_backed) in vma_layout {
        const VM_READ: u32 = 1 << 0;
        const VM_WRITE: u32 = 1 << 1;
        const VM_EXEC: u32 = 1 << 2;
        if diag_exec_fixup {
            let covered = group_relocations
                .iter()
                .any(|(g, _)| g.start <= range.start && range.end <= g.end);
            eprintln!(
                "[process_fork]   vma range={:#x}..{:#x} flags={:#x} exec={} covered_by_group={}",
                range.start,
                range.end,
                flags,
                flags & VM_EXEC != 0,
                covered
            );
        }
        if flags & VM_EXEC == 0 {
            continue;
        }
        let readable = flags & VM_READ != 0;
        let writable = flags & VM_WRITE != 0;
        let protect = match (readable, writable) {
            (_, true) => windows_sys::Win32::System::Memory::PAGE_EXECUTE_READWRITE,
            _ => windows_sys::Win32::System::Memory::PAGE_EXECUTE_READ,
        };
        let mut old_protect = 0u32;
        let ok = unsafe {
            windows_sys::Win32::System::Memory::VirtualProtectEx(
                process,
                range.start as *mut c_void,
                range.len(),
                protect,
                &raw mut old_protect,
            )
        };
        if diag_exec_fixup {
            eprintln!(
                "[process_fork]   VirtualProtectEx range={:#x}..{:#x} protect={protect:#x} ok={} \
                 old_protect={old_protect:#x}",
                range.start,
                range.end,
                ok != 0
            );
        }
        if ok == 0 {
            fail_teardown!(
                "[process_fork] spawn_process_fork_child: VirtualProtectEx (exec fixup) FAILED \
                 range={:#x}..{:#x} protect={protect:#x} GetLastError={}",
                range.start,
                range.end,
                unsafe { GetLastError() }
            );
        }
    }
    // PASS 144 (external-observer diagnostic, kept alongside the fix above): pass 143 found the cross-process child crashing with a genuine
    // `STATUS_ACCESS_VIOLATION` (raw=0xc0000005) AFTER `fork_verify` correctly arms and the FS base
    // is correctly propagated, yet with ZERO corresponding VEH trace output -- not even under
    // `LINE_DIAG_FATALDUMP=1`'s broadened gate. This means line's OWN in-process VEH never
    // sees the fault at all. `DebugActiveProcess` sees every exception delivered to the debuggee
    // regardless of whether the debuggee's own in-process handlers ever run (a Windows kernel-level
    // debug-event channel, entirely independent of VEH/SEH registration state in the target) -- so
    // attaching as an external debugger BEFORE `ResumeThread` and observing here reveals the fault's
    // real `Rip`/exception code/address even when the guest's own VEH is bypassed, not yet
    // registered, or declines the exception. Gated behind
    // `LINE_DIAG_PROCESS_FORK_EXTERNAL_DEBUGGER=1` (opt-in, diagnostic-only): the debug loop below
    // blocks this call until the child either hits a fault or exits, so it must never run in the
    // default/production path.
    //
    // 113th pass: on a real desktop boot there are dozens of cross-process forks before the one
    // under investigation, and this diagnostic's own blocking wait multiplies real per-fork
    // latency badly enough to change boot timing -- `LINE_DIAG_PROCESS_FORK_EXTERNAL_DEBUGGER_
    // SKIP=<n>` (diagnostic-only, defaults to 0 = unchanged prior behavior) lets the first `n`
    // cross-process forks proceed with no debugger attached at all, so only the fork actually
    // under investigation pays this cost.
    //
    // 113th pass, real cost finding (corrected from an earlier, WRONG draft of this same comment
    // that claimed `ContinueDebugEvent`'s status here bypasses this process's own VEH -- it does
    // not: `observe_real_resume_fault`'s own loop below already uses `DBG_EXCEPTION_NOT_HANDLED`
    // for every real exception, precisely so the guest's own VEH gets the normal second-chance
    // dispatch, exactly as its own existing comment there already documented; only the ONE
    // synthetic `DbgBreakPoint` attach breakpoint gets `DBG_CONTINUE`). The REAL cost is simpler:
    // each observed exception pays a real `WaitForDebugEvent` round trip plus `OpenThread`/
    // `GetThreadContext`/a multi-field `eprintln!`/`CloseHandle` before `ContinueDebugEvent` lets
    // VEH proceed -- for a lazy-fork-commit/guard-cow child, which can legitimately take MANY
    // deliberate page faults during ordinary startup, this per-fault overhead compounds into a
    // real, measured slowdown (live-confirmed: enabling this diagnostic on a lazy-mode boot made
    // the RAM crater arrive faster than the same boot with no diagnostic attached,
    // `.wfgy/pass113_extdebug{2,3}.poll.log` vs `pass113_lazy_final.poll.log`'s clean 200s run) --
    // a slower-running observed child holds its own memory longer while more concurrent siblings
    // pile up. Use the `_SKIP` env var above to keep this cost off every fork except the one under
    // investigation; for a lazy-fork-commit bug specifically, prefer unperturbed logging over this
    // diagnostic where possible, since even a correctly-passed-through exception still costs real
    // wall-clock time this mechanism's own timing-sensitive bugs may be exposed by.
    let external_debugger_skip: u32 =
        std::env::var_os("LINE_DIAG_PROCESS_FORK_EXTERNAL_DEBUGGER_SKIP")
            .and_then(|v| v.to_str().and_then(|s| s.parse().ok()))
            .unwrap_or(0);
    let external_debugger_fork_index =
        EXTERNAL_DEBUGGER_FORK_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let external_debugger_requested = std::env::var_os("LINE_DIAG_PROCESS_FORK_EXTERNAL_DEBUGGER")
        .is_some()
        && external_debugger_fork_index >= external_debugger_skip;
    if external_debugger_requested {
        eprintln!(
            "[process_fork_diag] real-resume: external debugger attaching for fork_index={external_debugger_fork_index} (skip={external_debugger_skip})"
        );
    }
    let debug_attached = external_debugger_requested
        && unsafe { windows_sys::Win32::System::Diagnostics::Debug::DebugActiveProcess(pid) } != 0;
    if external_debugger_requested && !debug_attached {
        eprintln!(
            "[process_fork] spawn_process_fork_child: LINE_DIAG_PROCESS_FORK_EXTERNAL_DEBUGGER=1 \
             requested but DebugActiveProcess FAILED, GetLastError={} -- proceeding without external \
             observation",
            unsafe { GetLastError() }
        );
    }

    let resumed = unsafe { ResumeThread(thread) };
    if resumed == u32::MAX {
        if debug_attached {
            unsafe {
                windows_sys::Win32::System::Diagnostics::Debug::DebugActiveProcessStop(pid);
            }
        }
        fail_teardown!(
            "[process_fork] spawn_process_fork_child: ResumeThread failed, GetLastError={}",
            unsafe { GetLastError() }
        );
    }

    if debug_attached {
        observe_real_resume_fault(pid);
        unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::DebugActiveProcessStop(pid);
        }
    }

    // Success: the child is now running real, ongoing guest execution (pass 139's `Task`-resume
    // path, taken because `FORK_CHILD_GPRS_ENV_VAR`/`FORK_CHILD_VMA_LAYOUT_ENV_VAR` and the three
    // gate env vars above are set -- see `run_diagnostic_resume_child`'s and `main()`'s dispatch).
    //
    // Pass 59: `thread` is NO LONGER closed here -- it used to be, on the theory that "the
    // process handle alone is enough to wait/kill by pid". That theory is exactly what broke
    // `xfce4-session`'s `wait4()` on a real desktop boot: this child's OWN Windows process can
    // outlive its ONE original guest task (`exit_group()` on that task's thread is not the same
    // event as the whole Windows process exiting, the moment the child spawns any further OS
    // thread of its own that outlives that task -- e.g. `ssh-agent`'s self-daemonizing `fork()`
    // falling back to the thread-based path because it holds a bound `AF_UNIX` listening socket,
    // an uncarriable fd). The caller now hands `thread` to
    // `line::platform::CrossProcessChildHandle` instead of `process`, so
    // `wait_for_thread_exit`/`try_wait_for_thread_exit` (task-scoped) are what `wait4()` actually
    // blocks on -- see those functions' own doc comments for the full mechanism. `process` is
    // still handed back too: `spawn_fork_child_pipe_pump` and
    // `take_cross_process_writable_layer_export` (`GetProcessIdOfThread` aside, the writable-layer
    // export path is keyed by the real Windows pid, not by either handle) still need it.
    if std::env::var_os("LINE_DIAG_ALLOC_VEC").is_some() {
        eprintln!(
            "[diag_alloc_vec] pre-return exe_wide len={} cap={} ptr={:p}",
            exe_wide.len(),
            exe_wide.capacity(),
            exe_wide.as_ptr()
        );
    }
    Ok(Some((pid, process, thread)))
}

/// Pass 115's fd-inheritance probe: `DuplicateHandle`s the CURRENT (parent) process's real
/// `STD_OUTPUT_HANDLE` into `guard.process` (still suspended at this point -- called before
/// [`resume_and_observe`]'s `ResumeThread`), then writes the resulting child-process-relative
/// `HANDLE` value as a decimal line through `guard.stdin_write` so the child can read it back and
/// use it once resumed (see [`SuspendedChildGuard::stdin_write`]'s doc comment for why a pipe,
/// not argv/env, carries this post-spawn-computed value). A `DuplicateHandle` failure is reported
/// but not fatal to the rest of the diagnostic -- the memory-copy-and-resume probes above already
/// completed and their own results stand regardless of whether this additional fd probe succeeds.
fn duplicate_stdio_into_child(guard: &SuspendedChildGuard) {
    use windows_sys::Win32::Foundation::DUPLICATE_SAME_ACCESS;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let Some(stdin_write) = guard.stdin_write else {
        eprintln!(
            "[process_fork_diag] fd-probe: no stdin pipe available, cannot hand child a duplicated handle"
        );
        return;
    };

    let source_stdout = unsafe {
        windows_sys::Win32::System::Console::GetStdHandle(
            windows_sys::Win32::System::Console::STD_OUTPUT_HANDLE,
        )
    };
    if source_stdout.is_null()
        || source_stdout == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE
    {
        eprintln!(
            "[process_fork_diag] fd-probe: GetStdHandle(STD_OUTPUT_HANDLE) returned no real handle \
             (GetLastError={}) -- skipping (e.g. no console/redirected-to-nothing environment)",
            unsafe { GetLastError() }
        );
        return;
    }

    let mut dest_handle: HANDLE = core::ptr::null_mut();
    let ok = unsafe {
        windows_sys::Win32::Foundation::DuplicateHandle(
            GetCurrentProcess(),
            source_stdout,
            guard.process,
            &raw mut dest_handle,
            0,
            0, // bInheritHandle: irrelevant here, we hand the value over explicitly via the pipe
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        eprintln!(
            "[process_fork_diag] fd-probe: DuplicateHandle(STD_OUTPUT_HANDLE -> child) FAILED, GetLastError={}",
            unsafe { GetLastError() }
        );
        return;
    }
    eprintln!(
        "[process_fork_diag] fd-probe: DuplicateHandle(STD_OUTPUT_HANDLE -> child) succeeded, \
         child-relative handle value={dest_handle:#x?}"
    );

    let line = format!("{}\n", dest_handle as isize);
    let mut written = 0u32;
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::WriteFile(
            stdin_write,
            line.as_ptr(),
            u32::try_from(line.len()).expect("small line fits in u32"),
            &raw mut written,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 {
        eprintln!(
            "[process_fork_diag] fd-probe: WriteFile(child stdin, handle value) FAILED, GetLastError={}",
            unsafe { GetLastError() }
        );
    }
}

/// Pass 122's `AddressRelocations` transfer: writes `line` (a single
/// `line::mm::AddressRelocations::serialize_for_diagnostic`-produced line, newline-terminated
/// here) through `guard.stdin_write`, the SAME pipe [`duplicate_stdio_into_child`] already proves
/// carries cross-process data reliably to this diagnostic child, before the child's thread is ever
/// resumed (called from [`diagnostic_spawn_and_copy`] before its `want_resume` block, exactly like
/// that sibling function). The child reads it back via [`read_relocations_line_from_stdin`], early
/// in [`run_diagnostic_resume_child`] -- well before [`park_for_real_resume_injection`] blocks --
/// and reconstructs an `AddressRelocations` from it. A `WriteFile` failure is reported but not
/// fatal to the rest of the diagnostic, matching [`duplicate_stdio_into_child`]'s own style: the
/// memory-copy probe above already completed and its own results stand regardless.
fn write_relocations_line_into_child(guard: &SuspendedChildGuard, line: &str) {
    let Some(stdin_write) = guard.stdin_write else {
        eprintln!(
            "[process_fork_diag] relocations-probe: no stdin pipe available, cannot hand child the relocations line"
        );
        return;
    };
    let payload = format!("{line}\n");
    let mut written = 0u32;
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::WriteFile(
            stdin_write,
            payload.as_ptr(),
            u32::try_from(payload.len()).unwrap_or(u32::MAX),
            &raw mut written,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 {
        eprintln!(
            "[process_fork_diag] relocations-probe: WriteFile(child stdin, relocations line) FAILED, GetLastError={}",
            unsafe { GetLastError() }
        );
    } else if written as usize != payload.len() {
        eprintln!(
            "[process_fork_diag] relocations-probe: WriteFile(child stdin, relocations line) short write ({written}/{})",
            payload.len()
        );
    } else {
        eprintln!(
            "[process_fork_diag] relocations-probe: wrote {} byte relocations line into child stdin",
            payload.len()
        );
    }
}

/// Pass 114's own step, gated entirely behind [`diag_process_fork_resume_enabled`]: resumes the
/// child's main thread (its memory already pre-populated with the parent's guest bytes at the
/// SAME addresses by the per-group copy loop above) and checks whether it reaches its own
/// [`RESUME_CHILD_READY_MARKER`] -- i.e. whether it survives its own process initialization
/// (loader, CRT, Rust runtime init, `WindowsUserland::new()`'s VEH registration) despite that
/// foreign memory already sitting in its address space before any of that init ran. Bounded wait
/// (2 seconds): if the marker never arrives, this is reported as a hang/crash, not left to block
/// indefinitely -- the caller's `guard` unconditionally terminates the child immediately
/// afterward regardless of the outcome either way.
/// Pass 139's observer for the in-process `Task`-resume probe: unlike every other probe in this
/// module, a child running this probe never prints [`RESUME_CHILD_READY_MARKER`] on this path at
/// all -- `run_diagnostic_resume_child` (which prints it) is only reached AFTER the runner crate's
/// own `main()` calls the task-resume probe first, and that probe's own `run_thread` call BLOCKS
/// until the newly-started guest thread terminates (by design: `run_thread`'s own doc comment,
/// "this will run until the thread terminates"). So the only useful terminal conditions to wait
/// for here are the pipe closing (the child process exited, whether cleanly or via a crash) or the
/// probe's own "run_thread returned" line appearing (guest thread terminated but the process
/// itself has not yet exited) -- both are much slower to arrive than the other probes' near-
/// instant readiness marker, hence the longer timeout.
fn task_resume_and_observe(guard: &SuspendedChildGuard) {
    const TASK_RESUME_TIMEOUT_MS: u64 = 15_000;
    const RUN_THREAD_RETURNED: &str = "run_thread returned";

    let resumed = unsafe { ResumeThread(guard.thread) };
    if resumed == u32::MAX {
        eprintln!(
            "[process_fork_diag] task-resume: ResumeThread failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return;
    }

    let Some(stdout_read) = guard.stdout_read else {
        eprintln!(
            "[process_fork_diag] task-resume: no stdout pipe available, cannot observe outcome"
        );
        return;
    };

    let deadline =
        std::time::Instant::now() + std::time::Duration::from_millis(TASK_RESUME_TIMEOUT_MS);
    let mut collected = Vec::new();
    let mut buf = [0u8; 256];
    let mut child_exited = false;
    loop {
        if std::time::Instant::now() >= deadline {
            break;
        }
        let mut read = 0u32;
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::ReadFile(
                stdout_read,
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).expect("small fixed-size buffer fits in u32"),
                &raw mut read,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == 109 {
                // ERROR_BROKEN_PIPE: child's stdout closed -- it exited (or crashed and was torn
                // down), the real terminal condition this probe is watching for.
                child_exited = true;
            } else {
                eprintln!(
                    "[process_fork_diag] task-resume: ReadFile on child stdout failed, GetLastError={err}"
                );
            }
            break;
        }
        if read == 0 {
            child_exited = true;
            break;
        }
        collected.extend_from_slice(&buf[..read as usize]);
        if collected
            .windows(RUN_THREAD_RETURNED.len())
            .any(|w| w == RUN_THREAD_RETURNED.as_bytes())
        {
            break;
        }
    }

    let saw_return = collected
        .windows(RUN_THREAD_RETURNED.len())
        .any(|w| w == RUN_THREAD_RETURNED.as_bytes());

    eprintln!(
        "[process_fork_diag] task-resume: observation window ended (child_stdout_closed={child_exited}, \
         saw_run_thread_returned={saw_return})\n[process_fork_diag] task-resume: child's full output:\n{}",
        String::from_utf8_lossy(&collected)
    );
}

fn resume_and_observe(guard: &SuspendedChildGuard, want_fds: bool) {
    const TIMEOUT_MS: u32 = 2000;

    let resumed = unsafe { ResumeThread(guard.thread) };
    if resumed == u32::MAX {
        eprintln!(
            "[process_fork_diag] resume: ResumeThread failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return;
    }

    let Some(stdout_read) = guard.stdout_read else {
        eprintln!("[process_fork_diag] resume: no stdout pipe available, cannot observe marker");
        return;
    };

    let deadline =
        std::time::Instant::now() + std::time::Duration::from_millis(u64::from(TIMEOUT_MS));
    let mut collected = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        if std::time::Instant::now() >= deadline {
            eprintln!(
                "[process_fork_diag] resume: TIMED OUT waiting for child readiness marker after {TIMEOUT_MS}ms \
                 (collected so far: {:?})",
                String::from_utf8_lossy(&collected)
            );
            return;
        }
        let mut read = 0u32;
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::ReadFile(
                stdout_read,
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).expect("small fixed-size buffer fits in u32"),
                &raw mut read,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            // ERROR_BROKEN_PIPE (109): child exited (closed its stdout) -- expected exit path for
            // a well-behaved resume child that printed its marker and returned from main().
            if err == 109 {
                break;
            }
            eprintln!(
                "[process_fork_diag] resume: ReadFile on child stdout failed, GetLastError={err}"
            );
            return;
        }
        if read == 0 {
            break;
        }
        collected.extend_from_slice(&buf[..read as usize]);
        if collected
            .windows(RESUME_CHILD_READY_MARKER.len())
            .any(|w| w == RESUME_CHILD_READY_MARKER.as_bytes())
        {
            break;
        }
    }

    let saw_marker = collected
        .windows(RESUME_CHILD_READY_MARKER.len())
        .any(|w| w == RESUME_CHILD_READY_MARKER.as_bytes());

    if saw_marker {
        eprintln!(
            "[process_fork_diag] resume: child reached its own startup successfully (marker observed) \
             -- pre-populated foreign memory did NOT interfere with child process init"
        );
        // Pass 136: surface whatever the child itself printed BEFORE the ready marker (e.g. the
        // globalstate-probe's own diagnostic lines, which run before `run_diagnostic_resume_child`
        // prints this marker -- see `diag_process_fork_globalstate_probe`'s doc comment) rather
        // than silently discarding `collected`'s content once the marker is found. A prior version
        // of this function only logged "marker observed" and dropped the buffer, which meant any
        // diagnostic the child emitted before printing the marker was captured off this pipe but
        // never actually surfaced to the operator.
        let pre_marker: &[u8] = collected
            .windows(RESUME_CHILD_READY_MARKER.len())
            .position(|w| w == RESUME_CHILD_READY_MARKER.as_bytes())
            .map_or(&collected[..], |pos| &collected[..pos]);
        if !pre_marker.is_empty() {
            eprintln!(
                "[process_fork_diag] resume: child's own pre-marker output:\n{}",
                String::from_utf8_lossy(pre_marker)
            );
        }
        if want_fds {
            // The fd-probe marker (`RESUME_CHILD_FD_MARKER`) was written by the child through a
            // `DuplicateHandle`'d copy of the PARENT's own `STD_OUTPUT_HANDLE` -- i.e. it travels
            // to wherever the PARENT's real stdout is wired to (this diagnostic process's own
            // console/pipe/NUL), NOT through the pass-114 stdout-capture pipe this function is
            // reading from. There is nothing further to read here; the live proof is that the
            // marker text appears on THIS process's own real stdout stream (verified externally by
            // the operator/CI capturing this process's stdout, exactly as pass 115's FINDINGS.txt
            // entry documents doing for its live verification runs).
            eprintln!(
                "[process_fork_diag] fd-probe: duplicated-HANDLE marker was requested -- check this \
                 process's own real stdout (not this diagnostic's stderr) for {RESUME_CHILD_FD_MARKER:?}"
            );
        }
    } else {
        // Give the process a brief moment to actually finish exiting/crashing so the exit code is
        // meaningful, then report it -- a crash inside the child's own init (loader collision,
        // CRT init failure, VEH registration failure) is exactly what this probe exists to catch.
        let wait_result = unsafe { WaitForSingleObject(guard.process, 500) };
        eprintln!(
            "[process_fork_diag] resume: child did NOT print its readiness marker \
             (collected stdout: {:?}, WaitForSingleObject={wait_result})",
            String::from_utf8_lossy(&collected)
        );
    }
}

/// Pass 120: lets the child run its OWN normal `run_diagnostic_resume_child()` init (VEH
/// registration via `WindowsUserland::new()`, matching pass 114's proven-safe shape) by
/// `ResumeThread`-ing it exactly as [`resume_and_observe`] does, waits for
/// [`RESUME_CHILD_READY_MARKER`] to confirm that init completed, then -- BEFORE the child's own
/// `main()` would otherwise return -- `SuspendThread`s it (safe: the child is parked in a bounded
/// kernel wait via [`park_for_real_resume_injection`], not mid-instruction) and injects the REAL
/// translated guest register context via `SetThreadContext`, mirroring `switch_to_guest_ntcontinue`'s
/// own `CONTEXT` field mapping exactly (`lib.rs`), with `Rip` set directly to the real, translated
/// guest instruction address `do_clone`'s own `child_ctx.rip` computed for this `fork()` call --
/// not a diagnostic stub, unlike pass 118/119's probe.
///
/// # Why this does NOT call the real `switch_to_guest` function
///
/// `switch_to_guest` is a private `unsafe extern "C" fn` in `lib.rs`, callable only from within this
/// SAME process on the CURRENT thread (its own doc comment: "This can only be called if
/// `run_thread_arch` is on the stack"). There is no cross-process calling convention for invoking
/// another process's private function -- the only cross-process mechanism this whole investigation
/// has ever had available is `SetThreadContext`, which is exactly `switch_to_guest_ntcontinue`'s OWN
/// underlying mechanism (it builds a `CONTEXT` and calls `NtContinue`, itself just a same-process,
/// same-thread `SetThreadContext`-equivalent). This function therefore reuses `switch_to_guest_ntcontinue`'s
/// `CONTEXT`-construction logic AS DATA (the exact same field mapping, mirrored here since it cannot
/// be called as code across the process boundary) rather than its code, and injects that `CONTEXT`
/// via the literal cross-process `SetThreadContext` pass 118/119 already proved reliable for an
/// ALREADY-RUN thread (this child's thread has run its own init and reached the park point, unlike
/// pass 118/119's never-run thread) -- see [`set_child_context`]'s doc comment for why `Rsp` must
/// never be substituted on a never-run thread; that hazard does not apply here (this thread's `Rsp`
/// IS already the child's own loader-established, already-in-use stack, and this function does not
/// touch it, deliberately, to remain on the safe side of that finding either way).
///
/// This deliberately does NOT attempt cross-process `Task` reconstruction (fs/files/signals/
/// process-tree state) -- the child's own `WindowsUserland::new()` set up a BLANK slate, not a copy
/// of the parent's real `Task`. Injecting the real guest `Rip` into that blank-slate child and
/// observing exactly where/how it fails is this function's whole purpose -- see this module's
/// `FINDINGS.txt` PASS 120 section for what was actually observed.
fn real_resume_and_observe(guard: &SuspendedChildGuard, gprs: line::platform::ForkFullGprSnapshot) {
    use windows_sys::Win32::System::Threading::SuspendThread;

    const READY_TIMEOUT_MS: u32 = 2000;

    let resumed = unsafe { ResumeThread(guard.thread) };
    if resumed == u32::MAX {
        eprintln!(
            "[process_fork_diag] real-resume: initial ResumeThread failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return;
    }

    let Some(stdout_read) = guard.stdout_read else {
        eprintln!(
            "[process_fork_diag] real-resume: no stdout pipe available, cannot observe marker"
        );
        return;
    };
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_millis(u64::from(READY_TIMEOUT_MS));
    let mut collected = Vec::new();
    let mut buf = [0u8; 256];
    let mut saw_ready = false;
    loop {
        if std::time::Instant::now() >= deadline {
            break;
        }
        let mut read = 0u32;
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::ReadFile(
                stdout_read,
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).expect("small fixed-size buffer fits in u32"),
                &raw mut read,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 || read == 0 {
            break;
        }
        collected.extend_from_slice(&buf[..read as usize]);
        if collected
            .windows(RESUME_CHILD_READY_MARKER.len())
            .any(|w| w == RESUME_CHILD_READY_MARKER.as_bytes())
        {
            saw_ready = true;
            break;
        }
    }
    if !saw_ready {
        eprintln!(
            "[process_fork_diag] real-resume: child never reached its own readiness marker \
             (collected stdout: {:?}) -- cannot proceed to injection",
            String::from_utf8_lossy(&collected)
        );
        return;
    }
    eprintln!(
        "[process_fork_diag] real-resume: child reached its own readiness marker (VEH registered); \
         giving it a brief moment to reach its park point before suspending"
    );
    // Pass 136: surface whatever the child printed BEFORE the ready marker (e.g. the
    // globalstate-probe's own diagnostic lines, which run before `run_diagnostic_resume_child`
    // prints this marker) -- mirrors the identical fix in `resume_and_observe` above; previously
    // this function reported "marker observed" and silently dropped `collected`'s content.
    let pre_marker: &[u8] = collected
        .windows(RESUME_CHILD_READY_MARKER.len())
        .position(|w| w == RESUME_CHILD_READY_MARKER.as_bytes())
        .map_or(&collected[..], |pos| &collected[..pos]);
    if !pre_marker.is_empty() {
        eprintln!(
            "[process_fork_diag] real-resume: child's own pre-marker output:\n{}",
            String::from_utf8_lossy(pre_marker)
        );
    }
    // The child prints its marker, THEN calls `park_for_real_resume_injection` -- a short, bounded
    // sleep here is a pragmatic wait for it to actually reach the blocking `WaitForSingleObject`
    // (a handful of instructions after the marker print) rather than racing `SuspendThread` against
    // that brief window. `SuspendThread` on a thread NOT yet in the wait would still be safe (it
    // would simply suspend at whatever instruction it is executing instead), but waiting first keeps
    // the observed state consistent and easy to reason about run-to-run.
    std::thread::sleep(std::time::Duration::from_millis(200));

    let suspend_count = unsafe { SuspendThread(guard.thread) };
    if suspend_count == u32::MAX {
        eprintln!(
            "[process_fork_diag] real-resume: SuspendThread failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return;
    }

    if !set_child_full_context(guard.thread, &gprs) {
        eprintln!(
            "[process_fork_diag] real-resume: SetThreadContext (full guest context) failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return;
    }

    eprintln!(
        "[process_fork_diag] real-resume: injected REAL translated guest context Rip={:#x} Rsp={:#x} \
         Rax={:#x} -- resuming into real guest execution on a blank-slate child (no Task reconstruction)",
        gprs.rip, gprs.rsp, gprs.rax
    );

    let child_pid = unsafe { windows_sys::Win32::System::Threading::GetProcessId(guard.process) };
    let debug_attached =
        unsafe { windows_sys::Win32::System::Diagnostics::Debug::DebugActiveProcess(child_pid) }
            != 0;

    let resumed = unsafe { ResumeThread(guard.thread) };
    if resumed == u32::MAX {
        eprintln!(
            "[process_fork_diag] real-resume: post-injection ResumeThread failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        if debug_attached {
            unsafe {
                windows_sys::Win32::System::Diagnostics::Debug::DebugActiveProcessStop(child_pid);
            }
        }
        return;
    }

    if debug_attached {
        observe_real_resume_fault(child_pid);
        unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::DebugActiveProcessStop(child_pid);
        }
    }

    let wait_result = unsafe { WaitForSingleObject(guard.process, 5000) };
    let mut exit_code = 0u32;
    let got_exit_code = unsafe {
        windows_sys::Win32::System::Threading::GetExitCodeProcess(guard.process, &raw mut exit_code)
    };
    eprintln!(
        "[process_fork_diag] real-resume: post-resume WaitForSingleObject={wait_result} exit_code={} ({:#x})",
        if got_exit_code != 0 {
            exit_code.to_string()
        } else {
            "?".to_string()
        },
        exit_code
    );

    // Drain and surface whatever the child itself wrote to its (pipe-captured, stdout+stderr
    // combined) output after the readiness marker -- in particular its OWN VEH's `LINE_VEH_TRACE`
    // output and/or panic message when it hits an unhandled exception, which is exactly the evidence
    // needed to characterize precisely where real guest execution against a blank-slate `Task`
    // breaks down. The child has already exited (or the wait above timed out) by this point, so a
    // short bounded read is safe and will not hang.
    let mut post_injection_output = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let mut avail = 0u32;
        let peek_ok = unsafe {
            windows_sys::Win32::System::Pipes::PeekNamedPipe(
                stdout_read,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                &raw mut avail,
                core::ptr::null_mut(),
            )
        };
        if peek_ok == 0 || avail == 0 {
            break;
        }
        let mut read = 0u32;
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::ReadFile(
                stdout_read,
                buf.as_mut_ptr(),
                u32::try_from(buf.len().min(avail as usize)).unwrap_or(0),
                &raw mut read,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 || read == 0 {
            break;
        }
        post_injection_output.extend_from_slice(&buf[..read as usize]);
    }
    if !post_injection_output.is_empty() {
        eprintln!(
            "[process_fork_diag] real-resume: child's own post-injection output:\n{}",
            String::from_utf8_lossy(&post_injection_output)
        );
    }
}

/// Builds the FULL `CONTEXT` (every GPR, `eflags`, `cs`/`ss`, `rsp`) from `gprs` and injects it via
/// `SetThreadContext` -- the same `CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64` flag shape and
/// field mapping `switch_to_guest_ntcontinue` (`lib.rs`) uses for its own, same-process `NtContinue`
/// call, mirrored here as the cross-process equivalent (see `real_resume_and_observe`'s doc comment
/// for why the real function cannot be called directly across the process boundary). Unlike
/// [`set_child_context`] (pass 118/119's minimal-stub injector, which deliberately leaves `Rsp`
/// untouched because its target thread has NEVER run), this DOES set `Rsp` to the real, translated
/// guest stack pointer -- this target thread has already run (it reached the park point via ordinary
/// execution), so the pass-119 loader-thunk hazard (which only applies to a thread's very FIRST-EVER
/// resume) does not apply.
fn set_child_full_context(thread: HANDLE, gprs: &line::platform::ForkFullGprSnapshot) -> bool {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_INTEGER_AMD64, SetThreadContext,
    };
    #[allow(
        clippy::cast_possible_truncation,
        reason = "segment selectors are always 16-bit values (USER_CS/USER_DS)"
    )]
    let context = CONTEXT {
        ContextFlags: CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64,
        R15: gprs.r15 as u64,
        R14: gprs.r14 as u64,
        R13: gprs.r13 as u64,
        R12: gprs.r12 as u64,
        Rbp: gprs.rbp as u64,
        Rbx: gprs.rbx as u64,
        R11: gprs.r11 as u64,
        R10: gprs.r10 as u64,
        R9: gprs.r9 as u64,
        R8: gprs.r8 as u64,
        Rax: gprs.rax as u64,
        Rcx: gprs.rcx as u64,
        Rdx: gprs.rdx as u64,
        Rsi: gprs.rsi as u64,
        Rdi: gprs.rdi as u64,
        Rip: gprs.rip as u64,
        Rsp: gprs.rsp as u64,
        EFlags: gprs.eflags as u32,
        SegCs: gprs.cs as u16,
        SegSs: gprs.ss as u16,
        ..unsafe { core::mem::zeroed() }
    };
    unsafe { SetThreadContext(thread, &raw const context) != 0 }
}

/// Bounded debug-event observation loop for [`real_resume_and_observe`] -- unlike
/// [`capture_first_exception_context`] (pass 118/119's version, which also reads a specific
/// diagnostic-stub marker address), this has no stub-specific marker to check: it simply logs every
/// exception's faulting `CONTEXT` (address, code, register state) so the exact failure point of a
/// REAL guest instruction executing against a blank-slate `Task` is captured precisely. Continues
/// every event via `ContinueDebugEvent` either way (the child's own VEH, registered by its own
/// `WindowsUserland::new()`, gets first crack at any exception through the normal, un-debugged
/// dispatch path -- this observer only watches, never handles).
fn observe_real_resume_fault(child_pid: u32) {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_INTEGER_AMD64, ContinueDebugEvent, DEBUG_EVENT,
        EXCEPTION_DEBUG_EVENT, GetThreadContext, WaitForDebugEvent,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, THREAD_ALL_ACCESS};

    // `DebugActiveProcess` unconditionally delivers ONE synthetic `EXCEPTION_BREAKPOINT` (the
    // well-known `ntdll!DbgBreakPoint` attach breakpoint every Windows debugger sees immediately
    // on attach, entirely independent of anything this probe's own injected context does) as part
    // of the very first batch of debug events after attaching -- this is NOT a fault produced by
    // the injected guest context, and must be skipped, not reported as this probe's own result.
    let mut skipped_attach_breakpoint = false;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            eprintln!(
                "[process_fork_diag] real-resume: debug-attach observation timed out with no exception event \
                 (may mean the child is still running, or exited cleanly without a fault)"
            );
            return;
        }
        let mut event: DEBUG_EVENT = unsafe { core::mem::zeroed() };
        let got = unsafe {
            WaitForDebugEvent(
                &raw mut event,
                u32::try_from(remaining.as_millis().min(u128::from(u32::MAX))).unwrap_or(u32::MAX),
            )
        };
        if got == 0 {
            eprintln!(
                "[process_fork_diag] real-resume: WaitForDebugEvent failed/timed out, GetLastError={}",
                unsafe { GetLastError() }
            );
            return;
        }
        if event.dwProcessId != child_pid {
            unsafe {
                ContinueDebugEvent(
                    event.dwProcessId,
                    event.dwThreadId,
                    windows_sys::Win32::Foundation::DBG_CONTINUE,
                );
            }
            continue;
        }
        if event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT {
            let record = unsafe { &event.u.Exception.ExceptionRecord };
            if !skipped_attach_breakpoint
                && record.ExceptionCode == EXCEPTION_BREAKPOINT
                && unsafe { event.u.Exception.dwFirstChance } != 0
            {
                skipped_attach_breakpoint = true;
                eprintln!(
                    "[process_fork_diag] real-resume: skipping DebugActiveProcess's own synthetic \
                     attach breakpoint (addr={:#x}, ntdll!DbgBreakPoint) -- not this probe's own fault",
                    record.ExceptionAddress as usize
                );
                unsafe {
                    ContinueDebugEvent(
                        event.dwProcessId,
                        event.dwThreadId,
                        windows_sys::Win32::Foundation::DBG_CONTINUE,
                    );
                }
                continue;
            }
            eprintln!(
                "[process_fork_diag] real-resume: EXCEPTION_DEBUG_EVENT code={:#x} addr={:#x} \
                 tid={} first_chance={}",
                record.ExceptionCode,
                record.ExceptionAddress as usize,
                event.dwThreadId,
                unsafe { event.u.Exception.dwFirstChance }
            );
            // For `STATUS_ACCESS_VIOLATION` (0xc0000005), `ExceptionAddress` above is the faulting
            // INSTRUCTION's address (Rip at fault) -- it does NOT say whether the fault was a
            // read/write/execute, nor the actual memory address touched when that differs from Rip
            // (e.g. a data read/write fault at some OTHER address than the instruction itself).
            // `ExceptionInformation[0]` carries the access type (0=read, 1=write, 8=DEP/execute) and
            // `ExceptionInformation[1]` the actual faulting address -- decode both explicitly so a
            // "faults on entry" signature (fetch access violation AT Rip, e.g. an unmapped/
            // non-executable code page) can be told apart from a data access violation (e.g. a wild
            // pointer dereference reachable from the entry instruction).
            if record.ExceptionCode == 0xc0000005_u32.cast_signed() && record.NumberParameters >= 2
            {
                let access_type = record.ExceptionInformation[0];
                let fault_addr = record.ExceptionInformation[1];
                let kind = match access_type {
                    0 => "READ",
                    1 => "WRITE",
                    8 => "EXECUTE/DEP",
                    other => {
                        eprintln!(
                            "[process_fork_diag] real-resume: unrecognized access-violation type {other}"
                        );
                        "UNKNOWN"
                    }
                };
                eprintln!(
                    "[process_fork_diag] real-resume: STATUS_ACCESS_VIOLATION detail: {kind} at \
                     address={fault_addr:#x} (instruction Rip={:#x}) -- {}",
                    record.ExceptionAddress as usize,
                    if fault_addr == record.ExceptionAddress as usize {
                        "fault address EQUALS the faulting instruction's own address (an \
                         instruction-FETCH fault: the code page at Rip is unmapped, not committed, \
                         or not executable in this process)"
                    } else {
                        "fault address DIFFERS from the faulting instruction's address (a data \
                         access fault: the instruction at Rip dereferenced a bad pointer)"
                    }
                );
            }
            let thread_handle = unsafe { OpenThread(THREAD_ALL_ACCESS, 0, event.dwThreadId) };
            if !thread_handle.is_null() {
                let mut ctx = CONTEXT {
                    ContextFlags: CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64,
                    ..unsafe { core::mem::zeroed() }
                };
                let ok = unsafe { GetThreadContext(thread_handle, &raw mut ctx) };
                eprintln!(
                    "[process_fork_diag] real-resume: faulting-thread CONTEXT ok={} Rip={:#x} Rsp={:#x} \
                     Rax={:#x} Rcx={:#x} Rdx={:#x} Rbx={:#x} Rsi={:#x} Rdi={:#x}",
                    ok != 0,
                    ctx.Rip,
                    ctx.Rsp,
                    ctx.Rax,
                    ctx.Rcx,
                    ctx.Rdx,
                    ctx.Rbx,
                    ctx.Rsi,
                    ctx.Rdi,
                );
                unsafe {
                    CloseHandle(thread_handle);
                }
            }
            // Let the child's OWN VEH (registered by its own `WindowsUserland::new()`) see this
            // exception through the normal, un-debugged dispatch path -- this observer only watches.
            unsafe {
                ContinueDebugEvent(
                    event.dwProcessId,
                    event.dwThreadId,
                    windows_sys::Win32::Foundation::DBG_EXCEPTION_NOT_HANDLED,
                );
            }
            // Keep watching: a VEH-handled exception may be followed by a SECOND, unhandled one
            // (e.g. the guest instruction retried and faulted again, or a different guest
            // instruction faults next).
            continue;
        }
        unsafe {
            ContinueDebugEvent(
                event.dwProcessId,
                event.dwThreadId,
                windows_sys::Win32::Foundation::DBG_CONTINUE,
            );
        }
    }
}

/// Pass 118: injects a translated register context into the still-suspended child's main thread
/// via `SetThreadContext`, pointing `Rip` at a tiny diagnostic stub this function first writes into
/// the child's own memory, then `ResumeThread`s and observes whether the stub's marker word landed
/// in the child's memory AND its exit code matches -- the live proof the CPU actually started
/// executing AT the injected context rather than the loader's normal entry point.
///
/// # Why this does NOT use a stdout-pipe marker (unlike every other probe in this module)
///
/// GENUINE PLATFORM FINDING (pass 118, empirically confirmed): a `CREATE_SUSPENDED` child's initial
/// thread, before it has EVER executed a single instruction, has only its own EXE image and
/// `ntdll.dll` mapped -- confirmed live via a `VirtualQueryEx`-based scan of the child's address
/// space, which found exactly those two images and nothing else (not kernel32.dll, not any other
/// DLL). `kernel32.dll` (and hence `WriteFile`/`GetStdHandle`/every Win32-layer API this module's
/// OTHER probes call from a child that DID reach its own `main()`) is loaded by ntdll's OWN loader
/// code running AS the thread's first execution -- which, for this probe specifically, never
/// happens, because the whole point is to redirect that first execution somewhere else entirely.
/// `K32EnumProcessModules`/`Ex` also fail (`ERROR_PARTIAL_COPY`, persistent, not a timing race) for
/// the same underlying reason: they walk the PEB's `Ldr` list, which is populated by that same
/// loader code. This means the injected stub CANNOT safely call `WriteFile` (or anything else
/// exported only by kernel32) -- only `ntdll.dll` exports are guaranteed present. This probe's stub
/// therefore does the simplest thing that is still genuinely conclusive: write a distinctive marker
/// DWORD into a fixed, known address in the child's own memory (a plain `mov`, no external call at
/// all), then call `NtTerminateProcess` (an ntdll export, always present) with a distinctive exit
/// code. The parent verifies BOTH independently after the child exits: [`INJECTED_STUB_MARKER_WORD`]
/// read back via `ReadProcessMemory` at the known address, AND the process exit code via
/// `GetExitCodeProcess` -- two independent channels, neither of which depends on kernel32 being
/// loaded in the child at all.
fn inject_and_observe(guard: &SuspendedChildGuard, gprs: line::platform::ForkGprSnapshot) {
    let Some((stub_addr, marker_addr)) = write_injected_stub(guard.process) else {
        eprintln!(
            "[process_fork_diag] register-inject: failed to write diagnostic stub into child"
        );
        return;
    };

    if !set_child_context(guard.thread, stub_addr, &gprs) {
        eprintln!(
            "[process_fork_diag] register-inject: SetThreadContext failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return;
    }

    eprintln!(
        "[process_fork_diag] register-inject: injected context Rip={stub_addr:#x} (stub) \
         Rsp left at the child's own loader-established value (pass 119: substituting it crashes \
         the loader's activation-context init thunk before the stub ever runs) Rax={:#x} -- \
         resuming (guest rsp would have been {:#x})",
        gprs.rax, gprs.rsp
    );

    // Temporary pass-118 debugging aid: attach as a debugger BEFORE resuming so a fault inside the
    // stub is caught live (full faulting CONTEXT available) instead of only being visible after the
    // fact as an opaque `STATUS_ACCESS_VIOLATION` exit code. Best-effort -- if `DebugActiveProcess`
    // fails, fall through to the normal (non-debugged) resume+wait path unchanged.
    let child_pid = unsafe { windows_sys::Win32::System::Threading::GetProcessId(guard.process) };
    let debug_attached =
        unsafe { windows_sys::Win32::System::Diagnostics::Debug::DebugActiveProcess(child_pid) }
            != 0;

    let resumed = unsafe { ResumeThread(guard.thread) };
    if resumed == u32::MAX {
        eprintln!(
            "[process_fork_diag] register-inject: ResumeThread failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        if debug_attached {
            unsafe {
                windows_sys::Win32::System::Diagnostics::Debug::DebugActiveProcessStop(child_pid);
            }
        }
        return;
    }

    let mut saw_marker_in_memory = false;
    if debug_attached {
        saw_marker_in_memory =
            capture_first_exception_context(child_pid, guard.process, marker_addr);
        unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::DebugActiveProcessStop(child_pid);
        }
    }

    // Bounded wait for the child to run the stub and self-terminate -- the stub is a handful of
    // instructions with no I/O and no external call target beyond `NtTerminateProcess`, so 2s is
    // generous, not tight.
    let wait_result = unsafe { WaitForSingleObject(guard.process, 2000) };

    let mut exit_code = 0u32;
    let got_exit_code = unsafe {
        windows_sys::Win32::System::Threading::GetExitCodeProcess(guard.process, &raw mut exit_code)
    };
    let saw_expected_exit_code = got_exit_code != 0 && exit_code == INJECTED_STUB_EXIT_CODE;

    if !saw_marker_in_memory || !saw_expected_exit_code {
        // Diagnostic-only: the thread is likely already gone (process terminated on fault), so
        // this GetThreadContext call is expected to fail in the common crash case -- logged either
        // way for completeness, not treated as an additional failure signal.
        use windows_sys::Win32::System::Diagnostics::Debug::{
            CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_INTEGER_AMD64, GetThreadContext,
        };
        let mut post_context = CONTEXT {
            ContextFlags: CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64,
            ..unsafe { core::mem::zeroed() }
        };
        let ok = unsafe { GetThreadContext(guard.thread, &raw mut post_context) };
        eprintln!(
            "[process_fork_diag] register-inject: post-mortem GetThreadContext ok={} Rip={:#x} Rsp={:#x}",
            ok != 0,
            post_context.Rip,
            post_context.Rsp
        );
    }

    if saw_marker_in_memory && saw_expected_exit_code {
        eprintln!(
            "[process_fork_diag] register-inject: SUCCESS -- child executed the INJECTED stub \
             (marker word {INJECTED_STUB_MARKER_WORD:#x} observed in child memory at {marker_addr:#x}, \
             exit_code={exit_code:#x} matches expected {INJECTED_STUB_EXIT_CODE:#x}), \
             not its own normal entry point (WaitForSingleObject={wait_result})"
        );
    } else {
        eprintln!(
            "[process_fork_diag] register-inject: FAILURE or INCONCLUSIVE -- \
             saw_marker_in_memory={saw_marker_in_memory} (expected={INJECTED_STUB_MARKER_WORD:#x}) \
             saw_expected_exit_code={saw_expected_exit_code} (exit_code={} ({exit_code:#x}), expected={INJECTED_STUB_EXIT_CODE:#x}) \
             WaitForSingleObject={wait_result}",
            if got_exit_code != 0 {
                exit_code.to_string()
            } else {
                "?".to_string()
            }
        );
    }
}

/// Debugging aid (see [`inject_and_observe`]'s call site): waits, bounded, for debug events on the
/// attached child (a `DebugActiveProcess`-attached process delivers its own process-start/DLL-load
/// noise first), logging the faulting thread's full `CONTEXT` (via `GetThreadContext`, valid while
/// the exception is live and the thread has not been resumed past it) whenever an exception event
/// arrives, and returning whether the injected stub's own `int3` checkpoint (which fires right
/// after its marker-write instruction) was ever hit WITH the marker DWORD correctly observed in
/// memory at that moment -- pass 119 finding: reading the marker only AFTER the child has gone on
/// to call `NtTerminateProcess` and exit (this function's original, pass-118 ordering) can never
/// succeed, since a process's address space is unreadable once it has exited; this function reads
/// it live, at the int3 checkpoint, while the child is still alive and stopped.
/// `DBG_CONTINUE`/`DBG_EXCEPTION_NOT_HANDLED` is passed back via `ContinueDebugEvent` for every
/// event either way (a debugger MUST continue every event before the debuggee's thread can proceed
/// again), so the child's own crash/exit still happens exactly as it would un-debugged -- this is
/// purely an observation layer, not a behavior change.
fn capture_first_exception_context(
    _child_pid: u32,
    child_process: HANDLE,
    marker_addr: usize,
) -> bool {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_INTEGER_AMD64, ContinueDebugEvent, DEBUG_EVENT,
        EXCEPTION_DEBUG_EVENT, GetThreadContext, ReadProcessMemory, WaitForDebugEvent,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, THREAD_ALL_ACCESS};

    let mut saw_marker = false;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            eprintln!(
                "[process_fork_diag] register-inject: debug-attach observation timed out with no exception event"
            );
            return saw_marker;
        }
        let mut event: DEBUG_EVENT = unsafe { core::mem::zeroed() };
        let got = unsafe {
            WaitForDebugEvent(
                &raw mut event,
                u32::try_from(remaining.as_millis().min(u128::from(u32::MAX))).unwrap_or(u32::MAX),
            )
        };
        if got == 0 {
            eprintln!(
                "[process_fork_diag] register-inject: WaitForDebugEvent failed/timed out, GetLastError={}",
                unsafe { GetLastError() }
            );
            return saw_marker;
        }

        if event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT {
            let record = unsafe { &event.u.Exception.ExceptionRecord };
            let is_breakpoint = record.ExceptionCode == EXCEPTION_BREAKPOINT;
            eprintln!(
                "[process_fork_diag] register-inject: EXCEPTION_DEBUG_EVENT code={:#x} addr={:#x} tid={} is_breakpoint={is_breakpoint}",
                record.ExceptionCode, record.ExceptionAddress as usize, event.dwThreadId
            );
            let thread_handle = unsafe { OpenThread(THREAD_ALL_ACCESS, 0, event.dwThreadId) };
            if !thread_handle.is_null() {
                let mut ctx = CONTEXT {
                    ContextFlags: CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64,
                    ..unsafe { core::mem::zeroed() }
                };
                let ok = unsafe { GetThreadContext(thread_handle, &raw mut ctx) };
                eprintln!(
                    "[process_fork_diag] register-inject: faulting-thread CONTEXT ok={} Rip={:#x} Rsp={:#x} Rax={:#x} Rcx={:#x} Rdx={:#x}",
                    ok != 0,
                    ctx.Rip,
                    ctx.Rsp,
                    ctx.Rax,
                    ctx.Rcx,
                    ctx.Rdx
                );
                unsafe {
                    CloseHandle(thread_handle);
                }
            }
            if is_breakpoint {
                // Read the marker DWORD NOW, while the child is still alive and stopped -- reading
                // it only AFTER the child has gone on to call `NtTerminateProcess` and exit (pass
                // 118's original ordering) is structurally unable to ever observe it, since a
                // process's address space is gone the moment it exits. This int3 checkpoint fires
                // right after the stub's marker-write instruction, so this is the correct, and
                // only reliable, place to observe it.
                let mut marker_readback = 0u32;
                let mut bytes_read = 0usize;
                let read_ok = unsafe {
                    ReadProcessMemory(
                        child_process,
                        marker_addr as *const c_void,
                        (&raw mut marker_readback).cast::<c_void>(),
                        core::mem::size_of::<u32>(),
                        &raw mut bytes_read,
                    )
                };
                if read_ok != 0
                    && bytes_read == core::mem::size_of::<u32>()
                    && marker_readback == INJECTED_STUB_MARKER_WORD
                {
                    saw_marker = true;
                }
                eprintln!(
                    "[process_fork_diag] register-inject: marker readback at int3 checkpoint: read_ok={} value={marker_readback:#x} (expected {INJECTED_STUB_MARKER_WORD:#x})",
                    read_ok != 0
                );
                // Our own `int3` debugging checkpoint (pass 118): confirms execution reached this
                // exact point in the stub. Continue past it (DBG_CONTINUE -- the debugger IS
                // handling this exception, by design) and keep watching for the REAL crash, if any,
                // further along in the stub.
                unsafe {
                    ContinueDebugEvent(
                        event.dwProcessId,
                        event.dwThreadId,
                        windows_sys::Win32::Foundation::DBG_CONTINUE,
                    );
                }
                continue;
            }
            unsafe {
                ContinueDebugEvent(
                    event.dwProcessId,
                    event.dwThreadId,
                    windows_sys::Win32::Foundation::DBG_EXCEPTION_NOT_HANDLED,
                );
            }
            return saw_marker;
        }

        // Every other event kind (process/thread create, DLL load, OUTPUT_DEBUG_STRING, RIP) is
        // uninteresting to this probe -- continue it and keep waiting for the exception (or for the
        // bounded deadline above).
        unsafe {
            ContinueDebugEvent(
                event.dwProcessId,
                event.dwThreadId,
                windows_sys::Win32::Foundation::DBG_CONTINUE,
            );
        }
    }
}

/// The distinctive 4-byte value the injected stub writes into its own memory (at a known,
/// parent-computed address) as ONE of the two independent proofs [`inject_and_observe`] checks --
/// see that function's doc comment for why memory-write + exit-code, rather than a stdout-pipe
/// marker, is used for this specific probe.
const INJECTED_STUB_MARKER_WORD: u32 = 0x1187_1187;

/// The distinctive exit code the injected stub passes to `NtTerminateProcess` -- the SECOND of the
/// two independent proofs [`inject_and_observe`] checks.
const INJECTED_STUB_EXIT_CODE: u32 = 0x1187_2118;

// Layout (all offsets from the reserved stub page's base):
//   0x000..: code
//   0x100..: scratch marker DWORD (4 bytes, zero-initialized by MEM_COMMIT until the stub writes it)
// (pass 119: no scratch-stack region here any more -- the stub runs on the child's own
// loader-established stack; see `set_child_context`'s doc comment.)
const STUB_CODE_OFF: usize = 0x000;
const STUB_MARKER_OFF: usize = 0x100;
const STUB_PAGE_LEN: usize = 0x1000;

/// `EXCEPTION_BREAKPOINT` (`0x80000003`), used by [`capture_first_exception_context`] to
/// distinguish this module's own `int3` debugging checkpoint from a genuine crash.
const EXCEPTION_BREAKPOINT: i32 = 0x8000_0003_u32.cast_signed();

/// Writes a tiny, hand-assembled x86-64 diagnostic stub into a freshly reserved page in `child`,
/// returning `(stub_rip, marker_addr)` on success, or `None` on any Win32 failure.
///
/// The stub does exactly two things, using ONLY `ntdll.dll` export addresses (see
/// [`inject_and_observe`]'s doc comment for why kernel32-exported APIs like `WriteFile` are NOT
/// usable here) resolved relative to the CHILD's own `ntdll.dll` base (kernel32 is not even loaded
/// in the child yet at this point, but per pass 118's own live finding, `ntdll.dll` is -- mapped by
/// kernel-mode process creation before any usermode code runs; see [`find_child_module_base`]'s doc
/// comment):
///
///   1. `mov dword [marker_addr], INJECTED_STUB_MARKER_WORD`
///   2. `NtTerminateProcess(NtCurrentProcess(), INJECTED_STUB_EXIT_CODE)`
///
/// Runs on the child thread's own loader-established stack -- NOT a scratch stack inside this
/// stub's own page (see [`set_child_context`]'s doc comment for pass 119's live-confirmed finding
/// that substituting `Rsp` crashes the loader's own activation-context init thunk before the stub
/// ever runs). The stub's `sub rsp, 0x28` shadow-space reservation for its `NtTerminateProcess`
/// call operates against that real, valid, generously-sized stack.
fn write_injected_stub(child: HANDLE) -> Option<(usize, usize)> {
    let nt_terminate_process_addr = resolve_ntdll_proc(child, c"NtTerminateProcess")?;

    let reserved = unsafe {
        windows_sys::Win32::System::Memory::VirtualAlloc2(
            child,
            core::ptr::null_mut(),
            STUB_PAGE_LEN,
            MEM_RESERVE | MEM_COMMIT,
            windows_sys::Win32::System::Memory::PAGE_EXECUTE_READWRITE,
            core::ptr::null_mut(),
            0,
        )
    };
    if reserved.is_null() {
        eprintln!(
            "[process_fork_diag] register-inject: VirtualAlloc2 (stub page) failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return None;
    }
    let base = reserved as usize;
    let marker_addr = base + STUB_MARKER_OFF;

    // Hand-assembled x86-64, Win64 calling convention:
    //
    //   movabs rax, marker_addr
    //   mov dword [rax], INJECTED_STUB_MARKER_WORD
    //   sub  rsp, 0x28
    //   mov  ecx, -1                    ; NtCurrentProcess() == (HANDLE)-1
    //   mov  edx, INJECTED_STUB_EXIT_CODE
    //   movabs rax, <nt_terminate_process_addr>
    //   call rax
    //   ud2                             ; NtTerminateProcess(-1, ...) never returns; fault safely if it did
    let mut code = Vec::<u8>::new();
    code.extend_from_slice(&[0x48, 0xB8]); // movabs rax, imm64 (marker_addr)
    code.extend_from_slice(&(marker_addr as u64).to_le_bytes());
    code.extend_from_slice(&[0xC7, 0x00]); // mov dword [rax], imm32
    code.extend_from_slice(&INJECTED_STUB_MARKER_WORD.to_le_bytes());
    code.extend_from_slice(&[0xCC]); // int3 (pass-118 debugging checkpoint: did we get THIS far?)
    code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]); // sub rsp, 0x28
    code.extend_from_slice(&[0x48, 0x83, 0xC9, 0xFF]); // or rcx, -1 (rcx := 0xFFFFFFFFFFFFFFFF, i.e. NtCurrentProcess())
    code.extend_from_slice(&[0xBA]); // mov edx, imm32
    code.extend_from_slice(&INJECTED_STUB_EXIT_CODE.to_le_bytes());
    code.extend_from_slice(&[0x48, 0xB8]); // movabs rax, imm64 (NtTerminateProcess)
    code.extend_from_slice(&(nt_terminate_process_addr as u64).to_le_bytes());
    code.extend_from_slice(&[0xFF, 0xD0]); // call rax
    code.extend_from_slice(&[0x0F, 0x0B]); // ud2 (unreachable in the success case)
    debug_assert!(STUB_CODE_OFF + code.len() <= STUB_MARKER_OFF);

    let mut written = 0usize;
    let ok = unsafe {
        WriteProcessMemory(
            child,
            (base + STUB_CODE_OFF) as *mut c_void,
            code.as_ptr().cast::<c_void>(),
            code.len(),
            &raw mut written,
        )
    };
    if ok == 0 || written != code.len() {
        eprintln!(
            "[process_fork_diag] register-inject: WriteProcessMemory (stub code) failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return None;
    }
    // Diagnostic readback (pass 118): confirm the exact bytes landed, ruling out a silent partial
    // write or an `ok != 0` short-write not caught by the `written != code.len()` check above.
    {
        let mut readback = vec![0u8; code.len()];
        let mut n_bytes_read = 0usize;
        let rok = unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory(
                child,
                (base + STUB_CODE_OFF) as *const c_void,
                readback.as_mut_ptr().cast::<c_void>(),
                readback.len(),
                &raw mut n_bytes_read,
            )
        };
        let matches = rok != 0 && n_bytes_read == code.len() && readback == code;
        eprintln!(
            "[process_fork_diag] register-inject: stub code readback matches written bytes: {matches} ({} bytes)",
            code.len()
        );
        let mut mbi: windows_sys::Win32::System::Memory::MEMORY_BASIC_INFORMATION =
            unsafe { core::mem::zeroed() };
        let n = unsafe {
            windows_sys::Win32::System::Memory::VirtualQueryEx(
                child,
                (base + STUB_CODE_OFF) as *const c_void,
                &raw mut mbi,
                core::mem::size_of::<windows_sys::Win32::System::Memory::MEMORY_BASIC_INFORMATION>(
                ),
            )
        };
        eprintln!(
            "[process_fork_diag] register-inject: stub page VirtualQueryEx -> n={n} State={:#x} Protect={:#x} Type={:#x}",
            mbi.State, mbi.Protect, mbi.Type
        );
    }

    Some((base + STUB_CODE_OFF, marker_addr))
}

/// Finds `module_file_name`'s (e.g. `"ntdll.dll"`) load base in `child` by scanning `VirtualQueryEx`
/// regions directly and matching each distinct `MEM_IMAGE` allocation's mapped filename via
/// `K32GetMappedFileNameW`, rather than `K32EnumProcessModules`/`Ex`.
///
/// GENUINE PLATFORM FINDING (pass 118, empirically confirmed, not assumed): `K32EnumProcessModules`
/// and `K32EnumProcessModulesEx` (even with `LIST_MODULES_ALL`) both fail with `ERROR_PARTIAL_COPY`
/// (299) against a `CREATE_SUSPENDED` child whose initial thread has NEVER run a single instruction
/// yet -- confirmed persistent across a 500ms bounded retry loop, not a transient race. Both K32
/// APIs walk the PEB's `Ldr->InMemoryOrderModuleList`, which is populated by ntdll's OWN loader
/// init code (`LdrInitializeThunk`) running as part of the thread's first execution -- kernel-mode
/// process creation (`NtCreateUserProcess`) maps the EXE image and `ntdll.dll` into the address
/// space BEFORE the thread ever runs (confirmed live: a raw `VirtualQueryEx` scan of a freshly
/// `CREATE_SUSPENDED` child found EXACTLY its own EXE and `ntdll.dll` mapped, and nothing else --
/// notably NOT kernel32.dll, which is loaded by ntdll's usermode loader code, i.e. by that same
/// first-execution-dependent mechanism), but the USERMODE PEB bookkeeping describing those mappings
/// is not written until that first execution happens. A `CREATE_SUSPENDED` thread, by definition,
/// has not done that yet -- so the module LIST is genuinely empty/inconsistent from the K32 APIs'
/// point of view, not merely slow to populate.
///
/// `VirtualQueryEx` + `K32GetMappedFileNameW`, in contrast, only depend on the underlying VAD
/// (kernel virtual-address-descriptor) mapping, which DOES exist from the moment
/// `NtCreateUserProcess` returns -- entirely independent of the PEB/Ldr usermode bookkeeping. This
/// is exactly why this probe's injected stub only ever calls `ntdll.dll`-exported functions
/// ([`write_injected_stub`]'s doc comment): `ntdll.dll` is the ONE module guaranteed present in a
/// `CREATE_SUSPENDED` child's address space this early, found via this same mechanism.
fn find_child_module_base(child: HANDLE, module_file_name: &str) -> Option<usize> {
    use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, VirtualQueryEx};
    use windows_sys::Win32::System::ProcessStatus::K32GetMappedFileNameW;

    let mut addr: usize = 0;
    let mbi_size = core::mem::size_of::<MEMORY_BASIC_INFORMATION>();
    let mut image_regions_seen = Vec::new();
    // Bounded to a sane number of distinct regions -- a fresh, never-run process's address space
    // has only its own image and ntdll.dll mapped at this point (plus whatever this diagnostic's
    // own group-copy loop force-reserved earlier), nowhere near this bound in practice.
    for _ in 0..4096 {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
        let n = unsafe { VirtualQueryEx(child, addr as *const c_void, &raw mut mbi, mbi_size) };
        if n == 0 {
            break;
        }
        if mbi.Type == windows_sys::Win32::System::Memory::MEM_IMAGE {
            let mut name_buf = [0u16; 260];
            let len = unsafe {
                K32GetMappedFileNameW(child, mbi.BaseAddress, name_buf.as_mut_ptr(), 260)
            };
            let name = if len > 0 {
                String::from_utf16_lossy(&name_buf[..len as usize])
            } else {
                format!("<K32GetMappedFileNameW failed, GetLastError={}>", unsafe {
                    GetLastError()
                })
            };
            image_regions_seen.push(format!("{:#x}:{name}", mbi.BaseAddress as usize));
            let file_component = name.rsplit(['\\', '/']).next().unwrap_or(&name);
            if file_component.eq_ignore_ascii_case(module_file_name) {
                return Some(mbi.AllocationBase as usize);
            }
        }
        let region_end = (mbi.BaseAddress as usize).wrapping_add(mbi.RegionSize);
        if region_end <= addr {
            // Defensive: avoid an infinite loop if `RegionSize` is ever `0` or wraps.
            break;
        }
        addr = region_end;
    }
    eprintln!(
        "[process_fork_diag] register-inject: {module_file_name} MEM_IMAGE region not found while scanning child's address space; MEM_IMAGE regions seen: {image_regions_seen:?}"
    );
    None
}

/// Resolves `proc_name`'s address in `ntdll.dll` as loaded in the CHILD, via
/// `RVA = parent_addr - parent_ntdll_base; child_addr = child_ntdll_base + RVA` -- valid because a
/// single `ntdll.dll` BINARY's own internal RVA layout is identical across every process that loads
/// it on a given machine/OS build, only the load BASE differs (confirmed live to differ between
/// parent and a `CREATE_SUSPENDED` child on this platform -- see [`find_child_module_base`]'s doc
/// comment). `GetProcAddress` itself is only ever called on the PARENT's own already-loaded
/// `ntdll.dll` (always safe -- the parent is a normal, fully-initialized running process), never on
/// the child.
fn resolve_ntdll_proc(child: HANDLE, proc_name: &core::ffi::CStr) -> Option<usize> {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
    let parent_ntdll = unsafe { GetModuleHandleA(c"ntdll.dll".as_ptr().cast()) };
    if parent_ntdll.is_null() {
        eprintln!(
            "[process_fork_diag] register-inject: GetModuleHandleA(ntdll.dll) in parent failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return None;
    }
    let parent_addr = unsafe { GetProcAddress(parent_ntdll, proc_name.as_ptr().cast()) };
    let Some(parent_addr) = parent_addr else {
        eprintln!(
            "[process_fork_diag] register-inject: GetProcAddress({proc_name:?}) in parent failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return None;
    };
    let parent_ntdll_base = parent_ntdll as usize;
    let child_ntdll_base = find_child_module_base(child, "ntdll.dll")?;
    let rva = (parent_addr as usize) - parent_ntdll_base;
    let child_addr = child_ntdll_base + rva;
    eprintln!(
        "[process_fork_diag] register-inject: parent ntdll={parent_ntdll_base:#x} child ntdll={child_ntdll_base:#x} \
         {proc_name:?} rva={rva:#x} -> child_addr={child_addr:#x}"
    );
    Some(child_addr)
}

/// Sets the still-suspended child thread's `Rip`/`Rsp`/`Rax` via `GetThreadContext` +
/// `SetThreadContext`, using the SAME `ContextFlags` shape (`CONTEXT_CONTROL_AMD64 |
/// CONTEXT_INTEGER_AMD64`) `switch_to_guest`'s own `NtContinue` path (`lib.rs`'s
/// `switch_to_guest_ntcontinue`) and `ThreadHandle::interrupt`'s own cross-thread `SetThreadContext`
/// call already use -- this is deliberately the SAME flag shape a future real cross-process
/// injection would need. Only `Rip` (the stub's address) and `Rax` (the `fork()` return-value
/// register; set for completeness even though the stub's own code never reads it) are overwritten.
/// Starts from a `GetThreadContext`-read base (rather than a bare zeroed `CONTEXT`) so `Rsp`,
/// segment registers, and every other field the stub does not care about retain the loader-
/// established values from the child's own real Windows process startup.
///
/// PASS 119 GENUINE PLATFORM FINDING, empirically confirmed (not the pass 118 CFG/CET hypothesis,
/// which this pass's PE-header inspection of the runner binary REFUTED --
/// `IMAGE_DLLCHARACTERISTICS_GUARD_CF`, 0x4000, is absent from `DllCharacteristics`, and no CET
/// bit is set either; the actual root cause is entirely unrelated to CFG/CET): `Rsp` MUST be left
/// at its loader-established value, never overwritten with a substitute (e.g. the stub's own
/// scratch stack). A `CREATE_SUSPENDED` thread's very FIRST resume -- regardless of what
/// `SetThreadContext` wrote to `Rip` -- unconditionally runs ntdll's own loader-init thunk first
/// (confirmed live: `DebugActiveProcess` observation caught the fault inside an unexported ntdll
/// function, called with `Rcx` pointing at an `ACTIVATION_CONTEXT_DATA`-tagged structure --
/// `"Actx"` magic bytes read back via `ReadProcessMemory` at the crash -- i.e. SxS/manifest
/// activation-context processing, which the loader always performs before ever transferring
/// control to the resumed thread's nominal entry point). That loader-init code reads/writes data
/// at stack-relative offsets from the ORIGINAL, kernel-established `Rsp`; substituting a foreign
/// `Rsp` (even a valid, committed, writable page) corrupts those reads and crashes the loader
/// thunk itself -- BEFORE the injected `Rip` is ever reached, which is exactly the previously
/// unexplained "stub never executes even its first instruction" symptom. Leaving `Rsp` untouched
/// (the original loader-established stack is a real, valid, generously-sized stack -- the stub's
/// own `sub rsp, 0x28` before its `NtTerminateProcess` call works against it unmodified) resolves
/// this completely; live-verified 5/5 runs (see this pass's `FINDINGS.txt` section).
fn set_child_context(
    thread: HANDLE,
    stub_rip: usize,
    gprs: &line::platform::ForkGprSnapshot,
) -> bool {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_INTEGER_AMD64, GetThreadContext, SetThreadContext,
    };
    let mut context = CONTEXT {
        ContextFlags: CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64,
        ..unsafe { core::mem::zeroed() }
    };
    let ok = unsafe { GetThreadContext(thread, &raw mut context) };
    if ok == 0 {
        eprintln!(
            "[process_fork_diag] register-inject: GetThreadContext failed, GetLastError={}",
            unsafe { GetLastError() }
        );
        return false;
    }
    eprintln!(
        "[process_fork_diag] register-inject: pre-injection (loader-established) context: Rip={:#x} Rsp={:#x}",
        context.Rip, context.Rsp
    );

    context.Rip = stub_rip as u64;
    context.Rax = gprs.rax as u64;
    context.ContextFlags = CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64;

    let ok = unsafe { SetThreadContext(thread, &raw const context) };
    if ok == 0 {
        return false;
    }

    // Diagnostic readback (pass 118): confirm the CONTEXT we just wrote is what `GetThreadContext`
    // reports back, BEFORE resuming -- isolates "SetThreadContext silently did not take" from
    // "the CPU took the context but then faulted executing the stub itself".
    let mut readback = CONTEXT {
        ContextFlags: CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64,
        ..unsafe { core::mem::zeroed() }
    };
    let ok = unsafe { GetThreadContext(thread, &raw mut readback) };
    if ok != 0 {
        eprintln!(
            "[process_fork_diag] register-inject: readback after SetThreadContext: Rip={:#x} (expected {stub_rip:#x}) Rsp={:#x} (unmodified, loader-established) SegCs={:#x} SegSs={:#x} EFlags={:#x}",
            readback.Rip, readback.Rsp, readback.SegCs, readback.SegSs, readback.EFlags
        );
    }

    true
}

/// Trait-free helper: `OsStr::encode_wide` is already available via
/// `std::os::windows::ffi::OsStrExt`, imported locally to keep this module's top-level `use`
/// block Windows-specific-import-free at a glance (this whole crate is Windows-only per its
/// crate-level `#![cfg(...)]`, but keeping the platform-specific extension trait import scoped to
/// its one call site matches this module's own narrow, diagnostic-only footprint).
trait EncodeWideExt {
    fn encode_wide_for_windows(&self) -> std::os::windows::ffi::EncodeWide<'_>;
}
impl EncodeWideExt for std::ffi::OsStr {
    fn encode_wide_for_windows(&self) -> std::os::windows::ffi::EncodeWide<'_> {
        use std::os::windows::ffi::OsStrExt as _;
        self.encode_wide()
    }
}

/// Spawns the `CREATE_SUSPENDED` diagnostic child. When `want_stdout_pipe` is true (pass 114's
/// resume step only -- the pass 111/112 memory-copy-only probe never sets this), also creates an
/// inheritable stdout pipe and wires it into the child via `STARTF_USESTDHANDLES`, returning the
/// PARENT's own read end so [`resume_and_observe`] can read the child's readiness marker back.
/// When `want_stdin_pipe` is ALSO true (pass 115's fd-inheritance probe only), additionally creates
/// a second inheritable pipe wired to the child's stdin, returning the PARENT's own write end so
/// [`duplicate_stdio_into_child`] can hand the child the duplicated-handle value it needs (see
/// [`SuspendedChildGuard::stdin_write`]'s doc comment for why a pipe, not the environment/argv, is
/// used for this).
/// `(process, thread, pid, stdout_read_end, stdin_write_end)`.
type SpawnSuspendedResult = (HANDLE, HANDLE, u32, Option<HANDLE>, Option<HANDLE>);

/// Builds a `CREATE_UNICODE_ENVIRONMENT` block: this process's current environment plus `extra`,
/// as UTF-16 `NAME=VALUE\0` records terminated by an extra `\0`.
///
/// This exists so a child can be handed extra variables WITHOUT the parent calling
/// `std::env::set_var`. The previous approach set six variables, spawned, and removed them again,
/// relying on `lpEnvironment: null` inheritance. Mutating the environment is undefined behaviour
/// in a multi-threaded process (which is why `set_var` is `unsafe` in current Rust), and line
/// is emphatically multi-threaded: ~20 host threads, several of which read environment variables.
/// Windows implements those reads and writes against one process-wide structure guarded by
/// ntdll's environment critical section, so the write storm raced every concurrent reader.
///
/// This is the write-side twin of a bug already fixed on the read side: `ThreadHandle::interrupt`
/// used to call `std::env::var_os` between its `SuspendThread` and `ResumeThread`, and could
/// deadlock against a thread suspended while holding that same lock. Reading the environment
/// (`vars_os` below) is safe and is all this needs.
fn build_child_environment_block(extra: &[(&str, String)]) -> Vec<u16> {
    let mut block: Vec<u16> = Vec::new();
    let mut push_entry = |name: &std::ffi::OsStr, value: &std::ffi::OsStr| {
        // Skip anything we are about to override, so the child never sees a stale duplicate --
        // Windows resolves duplicates by first occurrence, so a leftover would win.
        let name_lossy = name.to_string_lossy();
        if extra
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(&name_lossy))
        {
            return;
        }
        block.extend(name.encode_wide_for_windows());
        block.push(u16::from(b'='));
        block.extend(value.encode_wide_for_windows());
        block.push(0);
    };
    for (name, value) in std::env::vars_os() {
        push_entry(&name, &value);
    }
    for (name, value) in extra {
        block.extend(std::ffi::OsStr::new(name).encode_wide_for_windows());
        block.push(u16::from(b'='));
        block.extend(std::ffi::OsStr::new(value.as_str()).encode_wide_for_windows());
        block.push(0);
    }
    // An empty environment still needs its own terminating NUL before the block terminator.
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

fn spawn_suspended(
    exe_wide: &mut [u16],
    want_stdout_pipe: bool,
    want_stdin_pipe: bool,
    inherit_stdio: bool,
    extra_env: &[(&str, String)],
) -> Result<SpawnSuspendedResult, String> {
    spawn_suspended_with_extra_handles(
        exe_wide,
        want_stdout_pipe,
        want_stdin_pipe,
        inherit_stdio,
        extra_env,
        &[],
    )
}

/// Same as [`spawn_suspended`], plus an explicit list of extra handles this ONE child should
/// inherit -- see [`spawn_suspended_impl`]'s doc comment on `extra_inheritable_handles` for why
/// this matters even outside the `force_inherit_handles` (shared-heap) path: any cross-process
/// fork spawn that carries pipe fds into its child needs its bridge-pipe `child` ends listed here
/// too, or they fall back to ambient (over-broad) `bInheritHandles=TRUE` inheritance.
fn spawn_suspended_with_extra_handles(
    exe_wide: &mut [u16],
    want_stdout_pipe: bool,
    want_stdin_pipe: bool,
    inherit_stdio: bool,
    extra_env: &[(&str, String)],
    extra_inheritable_handles: &[HANDLE],
) -> Result<SpawnSuspendedResult, String> {
    spawn_suspended_impl(
        exe_wide,
        want_stdout_pipe,
        want_stdin_pipe,
        inherit_stdio,
        extra_env,
        false,
        extra_inheritable_handles,
    )
}

/// Production counterpart of [`spawn_suspended`] that additionally forces `bInheritHandles=TRUE`
/// on the `CreateProcessW` call regardless of what `inherit_stdio`'s own stdio-handle wiring
/// happened to decide -- needed because [`spawn_process_fork_child`] marks the shared-kernel-heap
/// section handle inheritable and relies on THIS process's handle inheritance (not any
/// `DuplicateHandle` step) to carry it into the child at the same numeric value (see that
/// function's own doc comment on `FORK_CHILD_SHARED_HEAP_SECTION_ENV_VAR`). Without this, a run
/// whose real stdio handles all happened to be invalid/non-inheritable (e.g. fully redirected to
/// `NUL`) would silently leave `inherit_handles` at `0` and drop the shared-heap handle on the
/// floor even though `spawn_process_fork_child` had already set it up.
///
/// `extra_inheritable_handles` are handles this ONE child is specifically meant to inherit
/// (the shared-kernel-heap section handle, this child's own bridge-pipe ends) -- see
/// [`spawn_suspended_impl`]'s doc comment for why they are threaded all the way through instead
/// of just relying on ambient `bInheritHandles=TRUE` process-wide inheritance.
fn spawn_suspended_forcing_handle_inheritance(
    exe_wide: &mut [u16],
    extra_env: &[(&str, String)],
    extra_inheritable_handles: &[HANDLE],
) -> Result<SpawnSuspendedResult, String> {
    spawn_suspended_impl(
        exe_wide,
        false,
        false,
        true,
        extra_env,
        true,
        extra_inheritable_handles,
    )
}

/// `extra_inheritable_handles`: handles this call additionally wants ONE new child to inherit
/// (e.g. `spawn_process_fork_child`'s per-fd bridge-pipe "child" ends, or the shared-kernel-heap
/// section handle), each of which the CALLER has already marked `HANDLE_FLAG_INHERIT` on.
///
/// FIX (pipe-handle-leak investigation, 2026-09-17): plain `bInheritHandles=TRUE` inherits EVERY
/// currently-inheritable handle open anywhere in THIS process into the new child -- not just the
/// ones this call intends. That is over-broad by construction: any OTHER handle this process
/// happens to have marked inheritable at the moment of this `CreateProcessW` call (most
/// concretely, another concurrently-in-flight `spawn_process_fork_child` call's own per-fd bridge
/// pipe `child` end, marked inheritable earlier in `create_inheritable_child_pipe` and not yet
/// closed by that OTHER call's own `close_child_side`) gets silently duplicated into THIS child
/// too, purely because Windows handle inheritance is scoped to the whole process, never to one
/// `CreateProcessW` call. A sibling cross-process-fork child holding a stray inherited duplicate
/// of another child's pipe write end keeps that pipe's underlying kernel object alive after its
/// real, intended writer exits -- the reader never sees EOF, presenting as a permanent hang
/// (root-caused live against the `webtop_stack.sh` nginx self-test hang; see
/// `docs/AGENTS_ARCHIVE_2026-09-17.md`). `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` scopes inheritance
/// to an explicit allow-list for exactly this ONE `CreateProcessW` call, immune to whatever else
/// is concurrently marked inheritable elsewhere in the process -- the same mechanism Microsoft's
/// own docs recommend over broad `bInheritHandles=TRUE` for this reason (MSDN "Constrained
/// process handle inheritance"), and the only way to match real `fork()`+`exec()` semantics
/// (child gets exactly the fds it should, nothing else) rather than the "inherit everything"
/// Windows default.
#[allow(
    clippy::fn_params_excessive_bools,
    reason = "four independent spawn switches (stdout pipe, stdin pipe, stdio inheritance, handle inheritance) read at this private helper's call sites; a parameter type would only rename them"
)]
fn spawn_suspended_impl(
    exe_wide: &mut [u16],
    want_stdout_pipe: bool,
    want_stdin_pipe: bool,
    inherit_stdio: bool,
    extra_env: &[(&str, String)],
    force_inherit_handles: bool,
    extra_inheritable_handles: &[HANDLE],
) -> Result<SpawnSuspendedResult, String> {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // Built up-front so the pointer handed to `CreateProcessW` stays valid for the whole call.
    let mut env_block = build_child_environment_block(extra_env);
    let mut startup_info: STARTUPINFOW = unsafe { core::mem::zeroed() };
    startup_info.cb =
        u32::try_from(core::mem::size_of::<STARTUPINFOW>()).expect("STARTUPINFOW fits in u32");
    let mut process_info: PROCESS_INFORMATION = unsafe { core::mem::zeroed() };

    let mut stdout_read: HANDLE = core::ptr::null_mut();
    let mut stdin_write: HANDLE = core::ptr::null_mut();
    let mut inherit_handles = 0i32;
    if want_stdout_pipe {
        let mut sec_attrs: SECURITY_ATTRIBUTES = unsafe { core::mem::zeroed() };
        sec_attrs.nLength =
            u32::try_from(core::mem::size_of::<SECURITY_ATTRIBUTES>()).expect("fits in u32");
        sec_attrs.bInheritHandle = 1;
        let mut stdout_write: HANDLE = core::ptr::null_mut();
        let pipe_ok = unsafe {
            CreatePipe(
                &raw mut stdout_read,
                &raw mut stdout_write,
                &raw const sec_attrs,
                0,
            )
        };
        if pipe_ok == 0 {
            return Err(format!("CreatePipe failed: GetLastError={}", unsafe {
                GetLastError()
            }));
        }
        // Ensure the PARENT's own read end is never inherited by the child (it must only ever
        // hold the write end) -- a leaked read-end handle in the child would keep the pipe open
        // even after the child's own write end closes, defeating the ERROR_BROKEN_PIPE-on-exit
        // signal `resume_and_observe` relies on to detect the child exiting.
        unsafe {
            windows_sys::Win32::Foundation::SetHandleInformation(stdout_read, 1, 0);
        }
        startup_info.dwFlags |= STARTF_USESTDHANDLES;
        startup_info.hStdOutput = stdout_write;
        startup_info.hStdError = stdout_write;
        inherit_handles = 1;

        if want_stdin_pipe {
            let mut stdin_read: HANDLE = core::ptr::null_mut();
            let pipe_ok = unsafe {
                CreatePipe(
                    &raw mut stdin_read,
                    &raw mut stdin_write,
                    &raw const sec_attrs,
                    0,
                )
            };
            if pipe_ok == 0 {
                let err = unsafe { GetLastError() };
                unsafe {
                    CloseHandle(stdout_read);
                    CloseHandle(stdout_write);
                }
                return Err(format!("CreatePipe (stdin) failed: GetLastError={err}"));
            }
            // Symmetric to the stdout read end above: the PARENT's own write end must never be
            // inherited by the child.
            unsafe {
                windows_sys::Win32::Foundation::SetHandleInformation(stdin_write, 1, 0);
            }
            startup_info.hStdInput = stdin_read;
        }
    } else if inherit_stdio {
        // FIX (track-b investigation, confirmed live): this function's own doc comment used to
        // claim "the child inherits the parent's real console session's stdio the ordinary way a
        // genuine `fork()` child would" via `bInheritHandles=0` and no `STARTF_USESTDHANDLES` --
        // but that reasoning is backwards. `bInheritHandles=0` means NONE of the parent's open
        // handles (including its stdio) are inherited; omitting `STARTF_USESTDHANDLES` then just
        // leaves the child's stdio unset, which `CreateProcessW` only fills in with a fresh
        // console/NUL default, never the parent's real stream. A real POSIX `fork()` child always
        // keeps the exact same fd table (including stdio) as its parent -- this was silently
        // dropping every cross-process fork child's stdout/stderr, live-confirmed against the
        // `tcache_fork_repro.sh`-equivalent `bash -c` repro under `LINE_PROCESS_FORK=1`: the
        // child's own `echo`-produced `TCACHE_REPRO_*` marker lines, and every `eprintln!` in this
        // module's own child-side diagnostic chain, never appeared anywhere -- not lost output
        // from a hang, genuinely never delivered anywhere observable. Explicitly duplicate the
        // CURRENT process's real `STD_OUTPUT_HANDLE`/`STD_ERROR_HANDLE`/`STD_INPUT_HANDLE` into
        // the child via `STARTF_USESTDHANDLES` with `bInheritHandles=1`, matching real `fork()`
        // semantics, so the child's own stdout writes (and any guest `write(1, ..)`/`write(2, ..)`
        // this platform routes through the real Windows stdio handles) become visible the same way
        // a normal, non-fork guest program's output already is.
        //
        // BUG FIXED HERE (found this session): this branch used to run unconditionally whenever
        // `!want_stdout_pipe`, ignoring `inherit_stdio` entirely -- so even the memory-copy-only
        // diagnostic probe (`inherit_stdio=false`, pass 111/112) got the parent's stdio wired in
        // against its own explicit request. Worse, a SECOND, later block in this function
        // (removed here) re-ran the identical `GetStdHandle` lookups and then unconditionally
        // wrote `startup_info.hStdInput/hStdOutput/hStdError = h` and forced
        // `dwFlags |= STARTF_USESTDHANDLES` / `inherit_handles = 1` with NO null/
        // `INVALID_HANDLE_VALUE` guard at all -- unlike this block, which only assigns a stream
        // when the handle is actually valid. Whenever the parent's own `STD_INPUT_HANDLE` (or
        // stdout/stderr) was null or `INVALID_HANDLE_VALUE` -- a real condition for a
        // non-interactively-launched/redirected runner process, live-confirmed via `GetStdHandle`
        // in this exact spawn path -- that second block clobbered this block's correct "leave it
        // unset" decision and hand the child a `STARTUPINFOW` naming a genuinely invalid HANDLE as
        // one of its standard streams, which is then what the child's own fd 0/1/2 plumbing (and
        // in turn the guest's dynamically-linked glibc probing those fds at startup) inherits.
        // Fixed by keeping exactly one such block, gated on `inherit_stdio` (so the diagnostic
        // probe's explicit `inherit_stdio=false` is respected again), and preserving this block's
        // per-handle validity guard as the only place `STARTF_USESTDHANDLES`/`hStd*` get set.
        unsafe {
            const HANDLE_FLAG_INHERIT: u32 = 1;
            let stdout_h = windows_sys::Win32::System::Console::GetStdHandle(
                windows_sys::Win32::System::Console::STD_OUTPUT_HANDLE,
            );
            let stderr_h = windows_sys::Win32::System::Console::GetStdHandle(
                windows_sys::Win32::System::Console::STD_ERROR_HANDLE,
            );
            let stdin_h = windows_sys::Win32::System::Console::GetStdHandle(
                windows_sys::Win32::System::Console::STD_INPUT_HANDLE,
            );
            // `GetStdHandle` returns THIS process's own stdio handles, which may not themselves be
            // marked inheritable (e.g. when a pipe was created upstream, by a shell or another
            // launcher, without `bInheritHandle` set) -- `CreateProcessW`'s `bInheritHandles=1`
            // below only propagates handles that are ALREADY marked inheritable, silently skipping
            // any that are not, so mark each one explicitly (`HANDLE_FLAG_INHERIT = 1`) before
            // relying on it; a failed `SetHandleInformation` just leaves that handle exactly as
            // inheritable as it already was, no worse than the pre-fix behavior. Each stream is
            // ONLY wired into `startup_info` -- and only then counts toward `STARTF_USESTDHANDLES`
            // -- when it is neither null nor `INVALID_HANDLE_VALUE`; an invalid stream is left at
            // its zeroed default rather than ever being copied into the child's `STARTUPINFOW`.
            if !stdout_h.is_null()
                && stdout_h != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE
            {
                windows_sys::Win32::Foundation::SetHandleInformation(
                    stdout_h,
                    HANDLE_FLAG_INHERIT,
                    HANDLE_FLAG_INHERIT,
                );
                startup_info.hStdOutput = stdout_h;
                startup_info.dwFlags |= STARTF_USESTDHANDLES;
            }
            if !stderr_h.is_null()
                && stderr_h != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE
            {
                windows_sys::Win32::Foundation::SetHandleInformation(
                    stderr_h,
                    HANDLE_FLAG_INHERIT,
                    HANDLE_FLAG_INHERIT,
                );
                startup_info.hStdError = stderr_h;
                startup_info.dwFlags |= STARTF_USESTDHANDLES;
            }
            if !stdin_h.is_null() && stdin_h != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE
            {
                windows_sys::Win32::Foundation::SetHandleInformation(
                    stdin_h,
                    HANDLE_FLAG_INHERIT,
                    HANDLE_FLAG_INHERIT,
                );
                startup_info.hStdInput = stdin_h;
                startup_info.dwFlags |= STARTF_USESTDHANDLES;
            }
        }
        if startup_info.dwFlags & STARTF_USESTDHANDLES != 0 {
            inherit_handles = 1;
        }
    }
    // else (`!want_stdout_pipe && !inherit_stdio`): the diagnostic memory-copy-only probe's own
    // explicit request -- leave the child's stdio completely unset (fresh console/NUL default),
    // matching its documented intent instead of silently overriding it.

    if force_inherit_handles {
        // See `spawn_suspended_forcing_handle_inheritance`'s doc comment: the shared-kernel-heap
        // section handle must be inherited even on a run whose own stdio handles happened not to
        // be inheritable.
        inherit_handles = 1;
    }

    // `CREATE_NO_WINDOW`: every caller of this function redirects the child's stdio itself
    // (`want_stdout_pipe`/`want_stdin_pipe`'s pipes, or `inherit_stdio`'s inherited handles) --
    // there is never a case where this child needs its OWN visible console. Without this flag,
    // Windows allocates a fresh console window for each spawn regardless of stdio redirection
    // (redirecting the streams and suppressing the window are independent knobs), which is
    // exactly what made every `LINE_PROCESS_FORK=1` child (nginx, curl, mkdir, sed, ... --
    // every one of this session's dozens of test runs) flash a new terminal window on screen.
    // Mirrors the fault-watchdog spawn's own `CREATE_NO_WINDOW` use elsewhere in this file.

    // Build the explicit inheritance allow-list this call intends: its own wired stdio handles
    // plus whatever `extra_inheritable_handles` the caller asked for (bridge-pipe child ends,
    // the shared-heap section handle). See `spawn_suspended_impl`'s own doc comment for why this
    // exists instead of trusting plain `bInheritHandles=TRUE`.
    let mut allow_list: std::vec::Vec<HANDLE> = std::vec::Vec::new();
    for h in [
        startup_info.hStdOutput,
        startup_info.hStdError,
        startup_info.hStdInput,
    ] {
        if !h.is_null() && !allow_list.contains(&h) {
            allow_list.push(h);
        }
    }
    for h in extra_inheritable_handles {
        if !h.is_null() && !allow_list.contains(h) {
            allow_list.push(*h);
        }
    }

    // `attr_list_buf` must outlive the `CreateProcessW` call below; `DeleteProcThreadAttributeList`
    // is called on every exit path (the `ok` branch below and both early-return failure branches),
    // matching the paired-cleanup shape every other resource in this function already follows.
    let mut attr_list_buf: std::vec::Vec<u8> = std::vec::Vec::new();
    let mut startup_info_ex: STARTUPINFOEXW = unsafe { core::mem::zeroed() };
    let mut creation_flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW;
    let mut attr_list_initialized = false;
    let use_explicit_list = inherit_handles == 1 && !allow_list.is_empty();
    if use_explicit_list {
        let mut size: usize = 0;
        // Safety: first call with a null list is documented to fail with
        // `ERROR_INSUFFICIENT_BUFFER` while still writing the required size into `size`.
        unsafe {
            InitializeProcThreadAttributeList(core::ptr::null_mut(), 1, 0, &raw mut size);
        }
        if size > 0 {
            attr_list_buf.resize(size, 0);
            let list_ptr = attr_list_buf.as_mut_ptr().cast::<c_void>();
            // Safety: `attr_list_buf` is sized exactly `size` bytes per the query above and
            // outlives every use of `list_ptr` below.
            let init_ok =
                unsafe { InitializeProcThreadAttributeList(list_ptr, 1, 0, &raw mut size) };
            if init_ok != 0 {
                attr_list_initialized = true;
                // Safety: `allow_list` outlives the `UpdateProcThreadAttribute`/`CreateProcessW`
                // pair below; `list_ptr` was just initialized above.
                let update_ok = unsafe {
                    UpdateProcThreadAttribute(
                        list_ptr,
                        0,
                        PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                        allow_list.as_ptr().cast::<c_void>(),
                        allow_list.len() * core::mem::size_of::<HANDLE>(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                if update_ok != 0 {
                    startup_info_ex.StartupInfo = startup_info;
                    startup_info_ex.StartupInfo.cb =
                        u32::try_from(core::mem::size_of::<STARTUPINFOEXW>())
                            .expect("STARTUPINFOEXW fits in u32");
                    startup_info_ex.lpAttributeList = list_ptr;
                    creation_flags |= EXTENDED_STARTUPINFO_PRESENT;
                } else {
                    // Setup failed -- fall back to the old ambient-inheritance behavior rather
                    // than hard-failing the whole spawn; still strictly no worse than before this
                    // fix. `attr_list_initialized` stays true so cleanup still runs.
                    eprintln!(
                        "spawn_suspended_impl: UpdateProcThreadAttribute(HANDLE_LIST) failed, GetLastError={} -- falling back to bInheritHandles=TRUE with no explicit list",
                        unsafe { GetLastError() }
                    );
                }
            } else {
                eprintln!(
                    "spawn_suspended_impl: InitializeProcThreadAttributeList failed, GetLastError={} -- falling back to bInheritHandles=TRUE with no explicit list",
                    unsafe { GetLastError() }
                );
            }
        }
    }
    let startup_info_ptr: *const STARTUPINFOW =
        if creation_flags & EXTENDED_STARTUPINFO_PRESENT != 0 {
            (&raw const startup_info_ex).cast::<STARTUPINFOW>()
        } else {
            &raw const startup_info
        };
    let ok = unsafe {
        CreateProcessW(
            core::ptr::null(),
            exe_wide.as_mut_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            inherit_handles,
            creation_flags,
            env_block.as_mut_ptr().cast(),
            core::ptr::null(),
            startup_info_ptr,
            &raw mut process_info,
        )
    };
    if attr_list_initialized {
        // Safety: `list_ptr` (== `attr_list_buf.as_mut_ptr()`) was successfully initialized above
        // and `CreateProcessW` has already returned, so the list is no longer needed.
        unsafe {
            DeleteProcThreadAttributeList(attr_list_buf.as_mut_ptr().cast::<c_void>());
        }
    }
    // The child's own inherited copy of the write/read handles keeps them open in the child; the
    // parent must close ITS copies regardless of CreateProcessW's outcome so each pipe only stays
    // open via the child's handle (needed for ERROR_BROKEN_PIPE to fire correctly once the child
    // exits, and to avoid leaking the parent's copy of the child's stdin read end either way).
    if want_stdout_pipe && !startup_info.hStdOutput.is_null() {
        unsafe {
            CloseHandle(startup_info.hStdOutput);
        }
    }
    if want_stdin_pipe && !startup_info.hStdInput.is_null() {
        unsafe {
            CloseHandle(startup_info.hStdInput);
        }
    }
    if ok == 0 {
        if !stdout_read.is_null() {
            unsafe {
                CloseHandle(stdout_read);
            }
        }
        if !stdin_write.is_null() {
            unsafe {
                CloseHandle(stdin_write);
            }
        }
        return Err(format!(
            "CreateProcessW(CREATE_SUSPENDED) failed: GetLastError={}",
            unsafe { GetLastError() }
        ));
    }
    Ok((
        process_info.hProcess,
        process_info.hThread,
        process_info.dwProcessId,
        if want_stdout_pipe {
            Some(stdout_read)
        } else {
            None
        },
        if want_stdin_pipe {
            Some(stdin_write)
        } else {
            None
        },
    ))
}

/// Rebuilds `source_group` in the child with its `VM_SHARED` sub-ranges as REAL views of the real
/// shared objects, and everything else as ordinary copied bytes.
///
/// # Why a placeholder, and why only the parent can do the mapping
///
/// `MapViewOfFile3` cannot be made to overlay address space the child already holds -- measured:
/// committed, decommitted and merely-reserved targets all answer `ERROR_INVALID_ADDRESS` (487). A
/// view can only *replace a placeholder*. So the group is reserved as ONE placeholder, split into
/// per-segment placeholders with `VirtualFreeEx(MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER)`, each
/// shared segment replaced by `MapViewOfFile3(..., MEM_REPLACE_PLACEHOLDER, ...)`, and each
/// remaining segment replaced by `MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER` plus the
/// parent's bytes. The layout is unchanged -- the group still covers exactly `source_group`, at
/// exactly that address -- only the shared sub-ranges are backed differently.
///
/// Only the parent can do it: by the time the child runs, its address space already exists, and a
/// `SharedMemoryHandle` is a `HANDLE` value that means nothing in another process. The child's own
/// route to the same bytes is the NAME, which it re-opens in `Vmem::adopt_carried_shared`.
///
/// Returns `Err(win32_err)` when this group cannot be carried. The caller then rebuilds the group
/// as copied bytes -- loudly, never silently: the parent logs the region it failed to share, and
/// the child refuses to book it as shared (`memory_is_shared_view` sees PRIVATE pages), so a
/// degraded group is never mistaken for real sharing.
///
/// A refusal must leave the child's address space exactly as the caller's byte-copy fallback
/// expects it -- FREE at this span. Every check that can refuse runs before the placeholder is
/// reserved, and every failure after it runs `cleanup`; a hole left here is what broke chrD62,
/// where the fallback's re-reserve hit `ERROR_INVALID_ADDRESS` (487) and the whole cross-process
/// spawn was abandoned.
fn copy_one_group_with_shared(
    child: HANDLE,
    source_group: &Range<usize>,
    shared: &[SharedRegionCarry],
    read_source_bytes: &mut impl FnMut(Range<usize>) -> Option<Vec<u8>>,
) -> Result<(), u32> {
    const PAGE_SIZE: usize = 4096;
    const GRAN: usize = 64 * 1024;
    // `ERROR_INVALID_HANDLE`: this process holds no live handle to the object it is trying to hand
    // the child, so there is nothing to map.
    const NO_SECTION_HANDLE: u32 = 6;
    let len = source_group.len();
    if !source_group.start.is_multiple_of(GRAN) || !len.is_multiple_of(GRAN) {
        // A placeholder must be granularity-aligned and granularity-sized. Reservation groups are
        // by construction (pass 110), so reaching this means the group bookkeeping changed, not
        // that this region is uncarriable.
        return Err(0);
    }

    // Step 1: cut the group into segments along the shared ranges. Pure bookkeeping, done BEFORE
    // anything exists in the child, so every refusal up to here leaves the child's address space
    // byte-for-byte untouched and the caller's byte-copy fallback re-reserves a FREE span.
    // That ordering is what chrD62 broke: the check used to run AFTER the reserve, so a refused
    // group left a live placeholder over the very span the fallback then re-reserved --
    // `ERROR_INVALID_ADDRESS` (487), `spawn/resume failed`, and every child pushed onto the
    // same-process thread-based fork where it faults before its first instruction.
    let mut segments: std::vec::Vec<(Range<usize>, Option<&SharedRegionCarry>)> =
        std::vec::Vec::new();
    let mut cursor = source_group.start;
    for carry in shared {
        let start = carry.range.start.max(source_group.start);
        let end = carry.range.end.min(source_group.end);
        if start >= end {
            continue;
        }
        if start > cursor {
            segments.push((cursor..start, None));
        }
        segments.push((start..end, Some(carry)));
        cursor = end;
    }
    if cursor < source_group.end {
        segments.push((cursor..source_group.end, None));
    }
    // Only PAGE alignment is required: a placeholder splits at any page boundary and a view starts
    // at any page boundary. Allocation-granularity alignment is NOT -- measured,
    // `.wfgy/xproc_sparse.py`, which reproduces chrD62's sparse group exactly (28672 shared at
    // +0x0, a 36864 private gap, 4096 shared at +0x10000): the split at the UNALIGNED +0x7000
    // boundary and both non-granularity-sized views succeed. Requiring 64KB alignment there is
    // what made every real group holding an odd-sized shared region uncarriable, which is the
    // whole regression -- a shared range is always page-aligned because it is an mmap.
    if segments
        .iter()
        .any(|(segment, _)| segment.start % PAGE_SIZE != 0)
    {
        return Err(0);
    }

    // Step 2: the whole group as ONE placeholder -- reserved, nothing committed, so still
    // replaceable.
    let mut addr_req = MEM_ADDRESS_REQUIREMENTS {
        LowestStartingAddress: source_group.start as *mut c_void,
        HighestEndingAddress: (source_group.end - 1) as *mut c_void,
        Alignment: 0,
    };
    let mut ext_param = MEM_EXTENDED_PARAMETER {
        Anonymous1: MEM_EXTENDED_PARAMETER_0 {
            _bitfield: MemExtendedParameterAddressRequirements as u64,
        },
        Anonymous2: MEM_EXTENDED_PARAMETER_1 {
            Pointer: (&raw mut addr_req).cast::<c_void>(),
        },
    };
    let reserved = unsafe {
        windows_sys::Win32::System::Memory::VirtualAlloc2(
            child,
            core::ptr::null_mut(),
            len,
            MEM_RESERVE | PLACEHOLDER_RESERVE,
            PAGE_NOACCESS,
            &raw mut ext_param,
            1,
        )
    };
    if reserved.is_null() {
        return Err(unsafe { GetLastError() });
    }
    if reserved as usize != source_group.start {
        unsafe {
            VirtualFreeEx(child, reserved, 0, MEM_RELEASE);
        }
        return Err(0);
    }

    // Step 3: split the placeholder to match the segments. One `VirtualFreeEx(...,
    // MEM_PRESERVE_PLACEHOLDER)` per segment, in address order, carves each segment out of whatever
    // placeholder currently covers it.
    // Best-effort undo, run before every failure return below that has already placed something.
    // Freeing each segment's base with `MEM_RELEASE` (size 0) releases the whole allocation that
    // contains it -- after a split every segment is its own allocation, and an unsplit remainder's
    // allocation base is the first segment inside it, so covering every segment base covers the
    // whole group. It has to be undone because the caller's byte-copy fallback re-reserves the
    // group at this SAME address, and reserving over live memory answers 487 (measured,
    // `.wfgy/xproc_placeholder2.py` case D/G).
    let cleanup = || {
        for (segment, _) in &segments {
            unsafe {
                // A section view answers `VirtualFreeEx(..., MEM_RELEASE)` with 87 and has to be
                // unmapped with `UnmapViewOfFile2` instead; a placeholder or a committed private
                // range ignores that and is released by the `VirtualFreeEx` after it. Both are
                // best-effort, and together they cover every state a segment can be left in when
                // a later step fails. Measured: `.wfgy/xproc_placeholder5.py`.
                let _ = UnmapViewOfFile2(
                    child,
                    MEMORY_MAPPED_VIEW_ADDRESS {
                        Value: segment.start as *mut c_void,
                    },
                    0,
                );
                let _ = VirtualFreeEx(child, segment.start as *mut c_void, 0, MEM_RELEASE);
            }
        }
    };
    let diag = std::env::var_os("LINE_DIAG_FORK_SHARED").is_some();
    // A split has to leave a remainder. `VirtualFreeEx(MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER)`
    // over a range that is ALREADY the whole placeholder covering it is rejected with
    // `ERROR_INVALID_ADDRESS` (487) -- measured, `.wfgy/xproc_placeholder3.py` case J: splitting
    // an entire 12-granule placeholder returns 487, splitting only its first granule returns 0.
    // Once segment `i` has been split off, the leftover placeholder begins exactly at segment
    // `i + 1` and ends at the group end, so the LAST segment is already exactly one placeholder
    // and must not be split again. This was the whole 487 in run shmf2: group=12 granules with
    // the shared range as its first granule, so the loop's second split covered the entire
    // remaining 11-granule placeholder and failed.
    for (index, (segment, _)) in segments.iter().enumerate() {
        if index + 1 == segments.len() {
            break;
        }
        let ok = unsafe {
            VirtualFreeEx(
                child,
                segment.start as *mut c_void,
                segment.len(),
                MEM_RELEASE | PLACEHOLDER_PRESERVE,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if diag {
                eprintln!(
                    "[diag-fork-shared] SPLIT FAILED group={:#x}..{:#x} segment={:#x}..{:#x} err={}",
                    source_group.start, source_group.end, segment.start, segment.end, err
                );
            }
            cleanup();
            return Err(err);
        }
    }

    // Step 3: replace each placeholder segment with what actually belongs there.
    for (segment, carry) in &segments {
        if let Some(carry) = carry {
            let Some(section) = shm_section_handle(carry.name.as_str()) else {
                cleanup();
                return Err(NO_SECTION_HANDLE);
            };
            // Widest first: a view can never exceed the section's protection ceiling, so the
            // narrow retries are what a file-backed section whose ceiling fell back to
            // `PAGE_READWRITE` needs. The widest protection is NOT what the guest asked for,
            // so the view is narrowed back to `carry.perms` right after it is placed --
            // `adopt_carried_shared` on the child side only does bookkeeping, and the child
            // runs no instruction of its own before it is resumed, so this is the only place
            // the child's initial protection can be made to equal the parent's.
            //
            // A `COPY_ON_WRITE` carry -- a guest `MAP_PRIVATE` file mapping, which one section
            // serves for every process that maps that file -- must be mapped COPY-ON-WRITE, or
            // the child's writes land in the shared object and every other mapper (including
            // the parent) sees them: a "private" mapping that is not private. The child's own
            // `mprotect(PROT_WRITE)` succeeds either way, so nothing but the bytes tells the
            // two apart -- hence `cb70.sh`.
            let protections: &[u32] =
                if carry.perms.contains(MemoryRegionPermissions::COPY_ON_WRITE) {
                    &[PAGE_EXECUTE_WRITECOPY, PAGE_WRITECOPY, PAGE_READONLY]
                } else {
                    &[PAGE_EXECUTE_READWRITE, PAGE_READWRITE, PAGE_READONLY]
                };
            let mut view = 0usize;
            let mut granted = 0u32;
            for protection in protections {
                let mapped = unsafe {
                    MapViewOfFile3(
                        section as *mut c_void,
                        child,
                        segment.start as *mut c_void,
                        0,
                        segment.len(),
                        PLACEHOLDER_REPLACE,
                        *protection,
                        core::ptr::null_mut(),
                        0,
                    )
                };
                if !mapped.Value.is_null() {
                    view = mapped.Value as usize;
                    granted = *protection;
                    break;
                }
            }
            if view == 0 {
                let err = unsafe { GetLastError() };
                if diag {
                    eprintln!(
                        "[diag-fork-shared] MAP FAILED group={:#x}..{:#x} segment={:#x}..{:#x} name={} err={}",
                        source_group.start,
                        source_group.end,
                        segment.start,
                        segment.end,
                        carry.name.as_str(),
                        err
                    );
                }
                cleanup();
                return Err(err);
            }
            if view != segment.start {
                // Should be unreachable: `MEM_REPLACE_PLACEHOLDER` with an explicit base
                // either replaces exactly that placeholder or fails.
                cleanup();
                return Err(0);
            }
            // Handing the child a wider view than its own mapping is not harmless: a guest
            // `PROT_READ` `MAP_SHARED` region mapped `PAGE_EXECUTE_READWRITE` lets the child
            // write into the object every other mapper -- including the parent -- sees, and
            // leaves a guest write there unfaulted. `PROT_READ|PROT_EXEC` likewise must not
            // arrive writable. Narrowing can legitimately fail (the same section ceiling that
            // forced the wide map), and a too-wide view stays correct in the direction that
            // matters -- nothing is taken away that the mapping needs -- so the failure is
            // reported, not fatal.
            let narrowed = crate::prot_flags(carry.perms);
            if narrowed != granted {
                let mut previous = 0u32;
                let ok = unsafe {
                    VirtualProtectEx(
                        child,
                        view as *mut c_void,
                        segment.len(),
                        narrowed,
                        &raw mut previous,
                    )
                };
                if ok == 0 && diag {
                    eprintln!(
                        "[diag-fork-shared] NARROW FAILED group={:#x}..{:#x} segment={:#x}..{:#x} name={} granted={:#x} wanted={:#x} err={}",
                        source_group.start,
                        source_group.end,
                        segment.start,
                        segment.end,
                        carry.name.as_str(),
                        granted,
                        narrowed,
                        unsafe { GetLastError() }
                    );
                }
            }
        } else {
            let placed = unsafe {
                windows_sys::Win32::System::Memory::VirtualAlloc2(
                    child,
                    segment.start as *mut c_void,
                    segment.len(),
                    MEM_RESERVE | MEM_COMMIT | PLACEHOLDER_REPLACE,
                    PAGE_READWRITE,
                    core::ptr::null_mut(),
                    0,
                )
            };
            if placed.is_null() {
                let err = unsafe { GetLastError() };
                cleanup();
                return Err(err);
            }
            // The parent's real bytes for the non-shared part of the group: the same
            // page-by-page copy `copy_one_group` does, restricted to this segment so an
            // unreadable padding page stays zero-filled instead of failing the whole group.
            if let Some(err) = copy_pages_into(child, segment, read_source_bytes) {
                cleanup();
                return Err(err);
            }
        }
    }
    // Measurement only: `LINE_DIAG_FORK_SHARED_FORCE_FAIL=1` fails every carry AFTER the group
    // is fully placed in the child, so the degradation can be proven to rebuild the child exactly
    // as the byte-copy path does -- a forced failure must reproduce the no-carry baseline result
    // for every probe. Without it the degradation is exercised only by whichever real group happens to
    // fail, which is how chrD62 shipped a hole in the child's address space untested.
    if std::env::var_os("LINE_DIAG_FORK_SHARED_FORCE_FAIL").is_some() {
        cleanup();
        return Err(0);
    }
    if std::env::var_os("LINE_DIAG_FORK_SHARED").is_some() {
        for (segment, carry) in &segments {
            eprintln!(
                "[diag-fork-shared] group={:#x}..{:#x} segment={:#x}..{:#x} {}",
                source_group.start,
                source_group.end,
                segment.start,
                segment.end,
                match carry {
                    Some(c) => alloc::format!("SHARED view of {}", c.name.as_str()),
                    None => "private copy".to_string(),
                }
            );
        }
    }
    Ok(())
}

/// `WriteProcessMemory`s the parent's live bytes for every page of `range` into `child` at the same
/// addresses. Unreadable pages (real guest padding inside a granularity-rounded group) are left
/// zero-filled, and all-zero pages are skipped because `MEM_COMMIT` already zero-fills them.
/// Returns `Some(win32_err)` on the first write failure.
fn copy_pages_into(
    child: HANDLE,
    range: &Range<usize>,
    read_source_bytes: &mut impl FnMut(Range<usize>) -> Option<Vec<u8>>,
) -> Option<u32> {
    const PAGE_SIZE: usize = 4096;
    let mut cursor = range.start;
    while cursor < range.end {
        let page_end = (cursor + PAGE_SIZE).min(range.end);
        if let Some(bytes) = read_source_bytes(cursor..page_end)
            && !bytes.iter().all(|b| *b == 0)
        {
            let mut written = 0usize;
            let ok = unsafe {
                WriteProcessMemory(
                    child,
                    cursor as *mut c_void,
                    bytes.as_ptr().cast::<c_void>(),
                    bytes.len(),
                    &raw mut written,
                )
            };
            if ok == 0 || written != bytes.len() {
                return Some(unsafe { GetLastError() });
            }
        }
        cursor = page_end;
    }
    None
}

/// Attempts steps 1-2 of [`diagnostic_spawn_and_copy`]'s doc comment for a single reservation
/// group. Never panics on failure -- a failed group is reported in the returned
/// [`GroupCopyResult`], not propagated as an error, so the caller sees every group's outcome.
///
/// `carried_shared` are the parent's `VM_SHARED` mappings; any that fall inside this group are
/// mapped as real views by [`copy_one_group_with_shared`] instead of being copied as bytes.
fn copy_one_group(
    child: HANDLE,
    source_group: &Range<usize>,
    _dest_base: usize,
    read_source_bytes: &mut impl FnMut(Range<usize>) -> Option<Vec<u8>>,
    carried_shared: &[SharedRegionCarry],
) -> GroupCopyResult {
    const PAGE_SIZE: usize = 4096;
    if std::env::var_os("LINE_DIAG_ALLOC_VEC").is_some() {
        eprintln!(
            "[diag_alloc_vec] copy_one_group ENTRY child={:p} group={:#x}..{:#x}",
            child, source_group.start, source_group.end
        );
    }
    let len = source_group.len();
    let fail = |err: u32| GroupCopyResult {
        source_group: source_group.clone(),
        succeeded: false,
        last_error: err,
    };

    // A `VM_SHARED` mapping inside this group is NOT bytes to copy. Copying the parent's bytes
    // gives the child its own private pages that merely start out equal, and then every write the
    // child makes lands where the parent cannot see it -- which is the bug. The shared sub-ranges
    // get a real view of the real object instead; everything else in the group is copied as bytes
    // exactly as before.
    let mut shared: std::vec::Vec<SharedRegionCarry> = carried_shared
        .iter()
        .filter(|c| c.range.start < source_group.end && source_group.start < c.range.end)
        .cloned()
        .collect();
    shared.sort_by_key(|c| c.range.start);
    if !shared.is_empty() {
        match copy_one_group_with_shared(child, source_group, &shared, read_source_bytes) {
            Ok(()) => {
                return GroupCopyResult {
                    source_group: source_group.clone(),
                    succeeded: true,
                    last_error: 0,
                };
            }
            Err(err) => {
                // NAMED, never silent: this is a region the child will NOT genuinely share, and
                // the child says so too when it refuses to book it (`Vmem::adopt_carried_shared`).
                line_util_log::error!(
                    group:? = source_group, regions:? = shared.iter().map(|c| (c.range.start, c.range.end, c.name.as_str())).collect::<std::vec::Vec<_>>(), win32_err:% = err;
                    "fork: a shared region could not be mapped into the child, so this fork loses \
                     real sharing for it -- parent and child will NOT observe each other's writes"
                );
                // NOT fatal to the fork. Losing sharing for one region is the pre-existing bug
                // this carry exists to fix; a fork that abandons the cross-process spawn is
                // strictly worse -- it lands on the same-process thread-based fallback, where
                // every child faults before its first instruction, which also makes the carry
                // impossible to test. So: fall through and rebuild this group as copied bytes,
                // exactly as it was before the carry existed. The child still refuses to book
                // the range as shared (`memory_is_shared_view` sees PRIVATE pages), so the
                // degradation is loud on both sides and never mistaken for real sharing.
            }
        }
    }

    // Step 1: force-reserve+commit the group's exact span, at its exact SOURCE address, in the
    // child. `MEM_ADDRESS_REQUIREMENTS` makes this a hard requirement -- per pass 109, either it
    // lands EXACTLY here or the call fails outright (ERROR_INVALID_PARAMETER if the address isn't
    // 64KB-aligned, which a reservation-GROUP base per pass 110's own bookkeeping always is;
    // otherwise typically ERROR_INVALID_ADDRESS if something in the child's own fresh image/DLL
    // layout already occupies it -- exactly the collision class this diagnostic exists to check
    // for against REAL, not synthetic, guest addresses).
    let mut addr_req = MEM_ADDRESS_REQUIREMENTS {
        LowestStartingAddress: source_group.start as *mut c_void,
        HighestEndingAddress: (source_group.end - 1) as *mut c_void,
        Alignment: 0,
    };
    let mut ext_param = MEM_EXTENDED_PARAMETER {
        Anonymous1: MEM_EXTENDED_PARAMETER_0 {
            _bitfield: MemExtendedParameterAddressRequirements as u64,
        },
        Anonymous2: MEM_EXTENDED_PARAMETER_1 {
            Pointer: (&raw mut addr_req).cast::<c_void>(),
        },
    };
    // `VirtualAllocEx` is the cross-process sibling of `VirtualAlloc2` used elsewhere in this
    // crate (see `lib.rs`'s `reserve_and_commit`); `windows-sys` 0.60.2's `VirtualAllocEx`
    // signature does not itself take extended parameters, so route through the raw
    // `VirtualAlloc2` entry point with an explicit process handle instead of the no-handle
    // `VirtualAlloc2`-via-current-process helper `lib.rs` uses -- both are the same underlying
    // Win32 API, `VirtualAlloc2`, just called with a non-current-process handle here.
    let reserved = unsafe {
        windows_sys::Win32::System::Memory::VirtualAlloc2(
            child,
            core::ptr::null_mut(),
            len,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
            &raw mut ext_param,
            1,
        )
    };
    if reserved.is_null() {
        let err = unsafe { GetLastError() };
        if std::env::var_os("LINE_DIAG_ALLOC_VEC").is_some() {
            eprintln!(
                "[diag_alloc_vec] copy_one_group VirtualAlloc2 FAILED child={:p} group={:#x}..{:#x} len={:#x} err={}",
                child, source_group.start, source_group.end, len, err
            );
        }
        return fail(err);
    }
    if reserved as usize != source_group.start {
        // Should be unreachable given `MEM_ADDRESS_REQUIREMENTS` is a hard requirement (pass 109
        // observed silent rounding ONLY under the plain-hint API, never under this one) -- but
        // treat a mismatch as a failure rather than trusting the assumption blindly, since this
        // is exactly the class of bug ("silently landed at the wrong address") the whole design
        // exists to eliminate.
        unsafe {
            VirtualFreeEx(child, reserved, 0, MEM_RELEASE);
        }
        return fail(0);
    }

    // Step 2: copy the parent's real, live bytes for this group into the child's newly reserved
    // span at the identical address.
    //
    // `source_group` here is `GroupRelocation::source_group` (see its doc comment in
    // `line::mm::linux`), rounded OUT to Windows allocation granularity so `VirtualAllocEx`
    // above can force-reserve it -- it may therefore extend beyond the actual mapped guest content
    // (padding pages the real, page-granularity `Vmem::duplicate` copy loop never touches and that
    // are genuinely unmapped/unreadable in the parent). A single whole-span
    // `read_source_bytes(source_group)` would fail outright the moment ANY page in that padding is
    // unreadable, even though every REAL content page copied fine -- read page-by-page instead so
    // an unreadable padding page is simply left as the zero-fill `VirtualAlloc2`/`MEM_COMMIT`
    // already guarantees for it, matching what a real fork() would produce there (nothing, since
    // no guest mapping exists in that padding either).
    let log_zeroes = diag_process_fork_copy_zeroes_enabled();
    // Accumulated as (start_addr, run_length_in_words) pairs, coalescing consecutive all-zero
    // 8-byte words into one run -- avoids one `eprintln!` per zero word (a real heap group can
    // have hundreds of thousands of zero words in its unused/uncommitted regions; per-word
    // logging was measured to stall the whole diagnostic past its wall-clock budget before it
    // ever reached the resume/injection step). The full per-address log is reconstructible from
    // (start_addr, run_length) at analysis time by grep'ing the printed range.
    let mut zero_runs: Vec<(usize, usize)> = Vec::new();

    // Batching consecutive pages into one larger `WriteProcessMemory` call was tried here and
    // MEASURED LIVE to make things WORSE, not better (see `docs/track-b-fork-fix-progress.md`'s
    // matching entry): ~24s became ~46s for the same real 173MB group. The per-page cost this
    // function pays is not dominated by `WriteProcessMemory`'s own call overhead -- it is
    // dominated by `read_source_bytes`'s own per-page `VirtualQuery` call (see
    // `fork_verify::is_readable`'s doc comment: cost scales with the process's total committed
    // memory), which batching the WRITE side does nothing to reduce while adding a real extra
    // buffer-copy cost on top. The actual fix belongs on the READ side, not here -- see
    // `read_source_bytes`'s own construction site in this crate's `lib.rs`
    // (`spawn_cross_process_fork_child`) for where that is addressed instead. Left as simple,
    // unbatched per-page writes here deliberately, now that batching is a confirmed non-fix.
    let (mut n_unreadable, mut n_zero, mut n_written) = (0usize, 0usize, 0usize);
    let mut cursor = source_group.start;
    while cursor < source_group.end {
        let page_end = (cursor + PAGE_SIZE).min(source_group.end);
        let page_range = cursor..page_end;
        let Some(bytes) = read_source_bytes(page_range.clone()) else {
            // Unreadable page: leave it as the child's already-zero-filled MEM_COMMIT content
            // (real guest padding pages are unmapped too, so this matches production behavior).
            if std::env::var_os("LINE_DIAG_FORK_SKIPPED_PAGE").is_some() {
                eprintln!(
                    "[diag-fork-skip] page treated as unreadable/padding, left zero-filled in child: addr={:#x}..{:#x} group={:#x}..{:#x}",
                    page_range.start, page_range.end, source_group.start, source_group.end
                );
            }
            n_unreadable += 1;
            cursor = page_end;
            continue;
        };
        debug_assert_eq!(
            bytes.len(),
            page_range.len(),
            "read_source_bytes returned wrong length"
        );
        if log_zeroes {
            for (word_offset, word) in bytes.as_chunks::<8>().0.iter().enumerate() {
                if word.iter().all(|b| *b == 0) {
                    let addr = page_range.start + word_offset * 8;
                    match zero_runs.last_mut() {
                        Some((run_start, run_words)) if *run_start + *run_words * 8 == addr => {
                            *run_words += 1;
                        }
                        _ => zero_runs.push((addr, 1)),
                    }
                }
            }
        }
        if bytes.iter().all(|b| *b == 0) {
            n_zero += 1;
            cursor = page_end;
            continue;
        }
        n_written += 1;
        let mut written = 0usize;
        let dest = (reserved as usize + (cursor - source_group.start)) as *mut c_void;
        let ok = unsafe {
            WriteProcessMemory(
                child,
                dest,
                bytes.as_ptr().cast::<c_void>(),
                bytes.len(),
                &raw mut written,
            )
        };
        if ok == 0 || written != bytes.len() {
            let err = unsafe { GetLastError() };
            if std::env::var_os("LINE_DIAG_ALLOC_VEC").is_some() {
                eprintln!(
                    "[diag_alloc_vec] copy_one_group WriteProcessMemory FAILED child={:p} addr={:#x} len={:#x} written={} err={}",
                    child,
                    reserved as usize + (cursor - source_group.start),
                    bytes.len(),
                    written,
                    err
                );
            }
            return fail(err);
        }
        cursor = page_end;
    }

    if std::env::var_os("LINE_DIAG_FORK_TIMING").is_some() && len >= (16 << 20) {
        eprintln!(
            "[diag-fork-timing] (parent) group {:#x} pages: unreadable_or_skipped={n_unreadable} zero={n_zero} written={n_written}",
            source_group.start
        );
    }
    if log_zeroes {
        for (run_start, run_words) in &zero_runs {
            let run_end = run_start + run_words * 8;
            eprintln!(
                "[process_fork_diag] copy-zero: addr={run_start:#x}..{run_end:#x} ({run_words} word(s), 8 bytes each) ALL ZERO at parent-read time (group={:#x}..{:#x})",
                source_group.start, source_group.end
            );
        }
    }

    GroupCopyResult {
        source_group: source_group.clone(),
        succeeded: true,
        last_error: 0,
    }
}

/// Blocks until the real Windows process behind `handle` terminates, then returns its raw exit
/// code -- the blocking half of pass 141's cross-process `wait4()` bridge (see
/// `line::platform::ForkChildVerificationProvider::wait_for_cross_process_exit`'s doc
/// comment). `handle` is a raw `HANDLE` value owned by the caller's cross-process-child registry
/// (`line_shim_linux::syscalls::process::Process::cross_process_children`), NOT closed here --
/// the registry entry's own removal (`sys_wait4`'s `reap_cross_process_child` call) is what
/// eventually drops it, matching how a thread-based child's `Arc<Process>` is dropped only once
/// reaped.
///
/// # Safety
///
/// `handle` must be a valid, open Windows process `HANDLE` (e.g. the value this module's own
/// `diagnostic_cross_process_wait4_probe` registers, or a real handle a future production
/// cross-process spawn primitive produces) that the caller has not already closed.
pub unsafe fn wait_for_process_exit(handle: HANDLE) -> u32 {
    unsafe {
        // 53rd-pass diagnostic: capture real Windows-level evidence (kernel process-creation
        // timestamp, actual WaitForSingleObject return value) BEFORE this call's own
        // GetExitCodeProcess, to settle whether this blocking wait is genuinely returning early
        // (a line-side bug) or genuinely correctly reporting a real, fast exit (pointing the
        // bug elsewhere, e.g. inside the spawned child itself). See `diag_log_wait_evidence`'s doc
        // comment for the full rationale and AGENTS_ARCHIVE_2026-09-22.md's 53rd-pass pickup.
        let wait_result = WaitForSingleObject(handle, INFINITE);
        let last_error = GetLastError();
        diag_log_wait_evidence(
            "wait_for_process_exit(blocking/INFINITE)",
            handle,
            wait_result,
            last_error,
        );
        let mut exit_code: u32 = 0;
        if GetExitCodeProcess(handle, &raw mut exit_code) == 0 {
            eprintln!(
                "[process_fork] wait_for_process_exit: GetExitCodeProcess failed, GetLastError={}",
                GetLastError()
            );
        }
        exit_code
    }
}

/// Non-blocking poll variant of [`wait_for_process_exit`] for `wait4(WNOHANG)` -- returns
/// `Some(exit_code)` if the process has already terminated, `None` if it is still running.
/// `WaitForSingleObject` with a zero timeout is the standard Win32 idiom for a non-blocking
/// liveness poll; `STILL_ACTIVE` from `GetExitCodeProcess` is the standard idiom for "process
/// object is signaled (terminated) but the OS hasn't finished tearing it down" vs. genuinely
/// still running -- treated the same as "still running" here since there is nothing meaningful
/// to report yet either way.
///
/// # Safety
///
/// Same contract as [`wait_for_process_exit`]: `handle` must be a valid, open, not-yet-closed
/// Windows process `HANDLE`.
pub unsafe fn try_wait_for_process_exit(handle: HANDLE) -> Option<u32> {
    unsafe {
        const WAIT_OBJECT_0: u32 = 0;
        let wait_result = WaitForSingleObject(handle, 0);
        // 53rd-pass diagnostic: this poll is called from tight repoll loops (see
        // `sys_wait4`'s callers in `line_shim_linux/src/syscalls/process.rs`) -- logging every
        // WAIT_TIMEOUT would flood the log and perturb timing, so only the transition that
        // matters for the premature-exit hypothesis (this poll concluding WAIT_OBJECT_0, i.e.
        // "I think this process is gone") is logged. See `diag_log_wait_evidence`'s doc comment.
        if wait_result == WAIT_OBJECT_0 {
            let last_error = GetLastError();
            diag_log_wait_evidence(
                "try_wait_for_process_exit(WNOHANG poll)->WAIT_OBJECT_0",
                handle,
                wait_result,
                last_error,
            );
        }
        if wait_result != WAIT_OBJECT_0 {
            return None;
        }
        let mut exit_code: u32 = 0;
        if GetExitCodeProcess(handle, &raw mut exit_code) == 0 {
            eprintln!(
                "[process_fork] try_wait_for_process_exit: GetExitCodeProcess failed, GetLastError={}",
                GetLastError()
            );
            return Some(0);
        }
        if exit_code == STILL_ACTIVE {
            return None;
        }
        Some(exit_code)
    }
}

/// Blocks until the specific OS thread behind `handle` terminates, then returns its raw exit
/// code -- the TASK-scoped counterpart to [`wait_for_process_exit`]'s PROCESS-scoped wait.
///
/// # Why this exists (pass 59)
///
/// [`wait_for_process_exit`] answers "has the whole Windows process exited", which a genuine
/// cross-process fork child normally satisfies at the exact moment its one guest task calls
/// `exit_group()` -- because that task's OS thread (see `run_thread`'s doc comment: "this will
/// run until the thread terminates") is normally that process's ONLY thread, so the thread
/// terminating and the process terminating are the same event. That equivalence breaks the
/// moment the cross-process child spawns ANY additional OS thread of its own that outlives the
/// original task -- concretely, a same-process (thread-based) fork-fallback child of ITS OWN
/// (e.g. `ssh-agent`'s self-daemonizing `fork()`, ineligible for cross-process treatment because
/// it holds a bound `AF_UNIX` listening socket, an uncarriable fd class -- see
/// `ThreadProvider::spawn_thread`/AGENTS.md's cross-process-fork eligibility scan). That
/// fallback's daemon thread runs forever inside the SAME Windows process, so the process itself
/// never exits even though the ORIGINAL task -- the one a parent's `wait4()` actually asked
/// about -- finished long ago. Waiting on that task's own initiating thread handle instead
/// (confirmed 1:1 with the task's lifetime: `spawn_thread`/`thread_start`'s OS thread runs
/// exactly one `run_thread_arch` call then the `std::thread::Builder` closure returns, ending
/// that thread, for both the root-process case and every `spawn_thread`-spawned case) answers
/// the question at the right granularity regardless of what sibling threads a misbehaving-by-
/// design child spawns afterward.
///
/// Deliberately a NEW, separate function rather than a `wait_for_process_exit` modification:
/// [`diagnostic_cross_process_wait4_probe`]'s own self-test registers a genuine
/// `std::process::Child`'s PROCESS handle (via `AsRawHandle`) to round-trip
/// `CROSS_PROCESS_EXIT_MARKER` through a real `ExitProcess` call -- `GetExitCodeThread` on that
/// handle would be a `HANDLE`-kind mismatch. Only the production
/// [`line::platform::PlatformProvider::wait_for_cross_process_exit`]/
/// `try_wait_for_cross_process_exit` call sites (`lib.rs`'s `WindowsUserland` impl) switch to
/// this pair; the diagnostic probe keeps using the process-handle functions above, unchanged.
///
/// # Safety
///
/// `handle` must be a valid, open Windows THREAD `HANDLE` (the child task's initiating thread,
/// as returned by [`spawn_process_fork_child`]) that the caller has not already closed.
pub unsafe fn wait_for_thread_exit(handle: HANDLE) -> u32 {
    unsafe {
        let wait_result = WaitForSingleObject(handle, INFINITE);
        let last_error = GetLastError();
        diag_log_thread_wait_evidence(
            "wait_for_thread_exit(blocking/INFINITE)",
            handle,
            wait_result,
            last_error,
        );
        let mut exit_code: u32 = 0;
        if GetExitCodeThread(handle, &raw mut exit_code) == 0 {
            eprintln!(
                "[process_fork] wait_for_thread_exit: GetExitCodeThread failed, GetLastError={}",
                GetLastError()
            );
        }
        exit_code
    }
}

/// Non-blocking poll variant of [`wait_for_thread_exit`] for `wait4(WNOHANG)` -- same relationship
/// to it as [`try_wait_for_process_exit`] has to [`wait_for_process_exit`].
///
/// # Safety
///
/// Same contract as [`wait_for_thread_exit`].
pub unsafe fn try_wait_for_thread_exit(handle: HANDLE) -> Option<u32> {
    unsafe {
        const WAIT_OBJECT_0: u32 = 0;
        let wait_result = WaitForSingleObject(handle, 0);
        if wait_result == WAIT_OBJECT_0 {
            let last_error = GetLastError();
            diag_log_thread_wait_evidence(
                "try_wait_for_thread_exit(WNOHANG poll)->WAIT_OBJECT_0",
                handle,
                wait_result,
                last_error,
            );
        }
        if wait_result != WAIT_OBJECT_0 {
            return None;
        }
        let mut exit_code: u32 = 0;
        if GetExitCodeThread(handle, &raw mut exit_code) == 0 {
            eprintln!(
                "[process_fork] try_wait_for_thread_exit: GetExitCodeThread failed, GetLastError={}",
                GetLastError()
            );
            return Some(0);
        }
        // `GetExitCodeThread` uses the SAME `STILL_ACTIVE` sentinel convention as
        // `GetExitCodeProcess` for "not finished yet" -- see `try_wait_for_process_exit`.
        if exit_code == STILL_ACTIVE {
            return None;
        }
        Some(exit_code)
    }
}

/// Internal-only marker env var (pass 141): set on a re-exec'd child spawned SOLELY to prove out
/// the cross-process `wait4()` exit-status bridge (`LINE_DIAG_PROCESS_FORK_WAIT4=1`). Fully
/// independent of [`REEXEC_CHILD_ENV_VAR`]/[`is_diagnostic_resume_child`]'s existing multi-branch
/// dispatch (pass 114/118/119/120/122/137/139's diagnostic child shapes) -- this child does
/// nothing but read [`WAIT4_PROBE_EXIT_CODE_ENV_VAR`] and `ExitProcess` with it immediately,
/// so it is checked and dispatched first, before any of that other machinery, to avoid any
/// interaction with it.
pub const WAIT4_PROBE_CHILD_ENV_VAR: &str = "LINE_INTERNAL_WAIT4_PROBE_CHILD";

/// Internal-only env var carrying the raw `u32` Windows exit code (as produced by
/// `line_shim_linux::syscalls::process::encode_cross_process_exit_status`) a
/// [`WAIT4_PROBE_CHILD_ENV_VAR`] child should exit with.
pub const WAIT4_PROBE_EXIT_CODE_ENV_VAR: &str = "LINE_INTERNAL_WAIT4_PROBE_EXIT_CODE";

#[must_use]
pub fn is_wait4_probe_child() -> bool {
    std::env::var_os(WAIT4_PROBE_CHILD_ENV_VAR).is_some()
}

/// Entry point the runner's `main()` calls instead of the normal `CliArgs::parse()` + `run()`
/// path when [`is_wait4_probe_child`] is true -- reads [`WAIT4_PROBE_EXIT_CODE_ENV_VAR`] and
/// exits with it immediately via `std::process::exit`, which lowers to a real `ExitProcess` Win32
/// call. Never returns.
pub fn run_wait4_probe_child() -> ! {
    let code: u32 = std::env::var(WAIT4_PROBE_EXIT_CODE_ENV_VAR)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    std::process::exit(code.cast_signed());
}

/// Diagnostic-only (pass 141, `LINE_DIAG_PROCESS_FORK_WAIT4=1`, off by default): spawns a
/// REAL, ordinary Windows child process (re-executing this same line runner binary, marked via
/// [`WAIT4_PROBE_CHILD_ENV_VAR`]) that immediately exits with an
/// `encode_cross_process_exit_status`-encoded exit code, registers its real `HANDLE` into the
/// caller's process via `register` (see `ForkChildVerificationProvider::
/// diagnostic_cross_process_wait4_probe`'s doc comment), then live-exercises BOTH
/// `wait_for_cross_process_exit` (blocking) and `try_wait_for_cross_process_exit` (`WNOHANG`
/// poll, run first while the child is very likely still alive, to prove the "still running"
/// `None` case too) against it, logging the decoded Linux wait status for external verification.
/// Uses a synthetic pid (`-1000000`, guaranteed never to collide with a real guest pid, which are
/// always positive) purely as this registry entry's key.
pub fn diagnostic_cross_process_wait4_probe(
    register: &mut dyn FnMut(i32, line::platform::CrossProcessChildHandle),
) {
    const DIAG_PID: i32 = -1_000_000;
    // Exit code encodes ExitStatus::Exit(42) via the SAME codec `sys_wait4` decodes with --
    // see `line_shim_linux::syscalls::process::encode_cross_process_exit_status`. Duplicated
    // here (rather than calling that function directly) because `line_platform_windows_userland`
    // sits BELOW `line_shim_linux` in the crate dependency graph and cannot depend on it --
    // matching this file's already-established layering (see `ForkGprSnapshot`'s doc comment for
    // the same reasoning applied to register snapshots).
    const ENCODED_EXIT_42: u32 = 0xC0DE_0000 | 0x2a;
    if std::env::var_os("LINE_DIAG_PROCESS_FORK_WAIT4").is_none() {
        return;
    }
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            eprintln!("[process_fork_diag] wait4-probe: current_exe() failed: {e}");
            return;
        }
    };
    let child = std::process::Command::new(&exe)
        .env(WAIT4_PROBE_CHILD_ENV_VAR, "1")
        .env(WAIT4_PROBE_EXIT_CODE_ENV_VAR, ENCODED_EXIT_42.to_string())
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(e) => {
            eprintln!("[process_fork_diag] wait4-probe: spawn failed: {e}");
            return;
        }
    };
    let raw_handle = {
        use std::os::windows::io::AsRawHandle as _;
        child.as_raw_handle() as usize
    };
    let handle = line::platform::CrossProcessChildHandle(raw_handle);
    register(DIAG_PID, handle);

    // Safety: `raw_handle` is `child`'s own just-spawned, still-open `HANDLE`, valid for as
    // long as `child` (a `std::process::Child`) is alive -- it is, until `child.wait()` below.
    let poll_result = unsafe { try_wait_for_process_exit(raw_handle as HANDLE) };
    eprintln!(
        "[process_fork_diag] wait4-probe: immediate WNOHANG poll -> {}",
        match poll_result {
            Some(code) => format!("already exited, raw_exit_code={code:#x}"),
            None => "still running (expected)".to_string(),
        }
    );

    // Safety: same handle, same liveness argument as the poll above.
    let raw_exit_code = unsafe { wait_for_process_exit(raw_handle as HANDLE) };
    let marker_ok = raw_exit_code & 0xFFFF_0000 == 0xC0DE_0000;
    let low = raw_exit_code & 0xff;
    let signaled = raw_exit_code & 0x0000_8000 != 0;
    eprintln!(
        "[process_fork_diag] wait4-probe: blocking wait -> raw_exit_code={raw_exit_code:#x} \
         marker_ok={marker_ok} decoded={} expected=Exit(42) MATCH={}",
        if signaled {
            format!("Signal({low})")
        } else {
            format!("Exit({low})")
        },
        marker_ok && !signaled && low == 42
    );

    let _ = child.wait();
}

/// Internal-only marker env var: set (never guest-visible), alongside [`WATCHDOG_TARGET_PID_ENV_VAR`],
/// on a `CreateProcess`-spawned child of THIS SAME binary that exists purely to watch its parent's
/// PID and force-terminate it externally if it ever wedges into the whole-process kernel-level
/// freeze this Track-B investigation session root-caused (see this module's own doc comment and
/// `run_external_fault_watchdog_child`'s for the full evidence trail). Named distinctly from
/// [`REEXEC_CHILD_ENV_VAR`] (an ordinary fork-child re-exec) since this process is never a guest
/// process at all -- it never touches `LinuxShim`, never loads a guest binary, and exits the
/// instant its parent does (successfully or otherwise).
const FAULT_WATCHDOG_CHILD_ENV_VAR: &str = "LINE_INTERNAL_FAULT_WATCHDOG_CHILD";

/// Companion to [`FAULT_WATCHDOG_CHILD_ENV_VAR`]: the parent's own PID, passed as a plain decimal
/// string since environment variables are the only data channel available before this child's own
/// `main()` has parsed any argv (this child is spawned with none, exactly like the diagnostic-
/// resume children elsewhere in this module).
const WATCHDOG_TARGET_PID_ENV_VAR: &str = "LINE_INTERNAL_FAULT_WATCHDOG_TARGET_PID";

/// Whether the CURRENT process is an external fault-terminate watchdog child -- see
/// [`FAULT_WATCHDOG_CHILD_ENV_VAR`]'s doc comment. Checked by the runner's own `main()` before
/// `CliArgs::parse()`, exactly like [`is_diagnostic_resume_child`]/[`is_wait4_probe_child`].
#[must_use]
pub fn is_fault_watchdog_child() -> bool {
    std::env::var_os(FAULT_WATCHDOG_CHILD_ENV_VAR).is_some()
}

/// Raw handle of this process's own "guest has started running" event (0 = none), created by
/// [`spawn_external_fault_watchdog`] and signalled by [`mark_guest_started`].
static GUEST_STARTED_EVENT: core::sync::atomic::AtomicIsize =
    core::sync::atomic::AtomicIsize::new(0);

fn guest_started_event_name(target_pid: u32) -> Vec<u16> {
    let mut name: Vec<u16> = format!(r"Local\line-guest-started-{target_pid}")
        .encode_utf16()
        .collect();
    name.push(0);
    name
}

static FAULT_ARMED_EVENT: core::sync::atomic::AtomicIsize = core::sync::atomic::AtomicIsize::new(0);

fn fault_armed_event_name(target_pid: u32) -> Vec<u16> {
    let mut name: Vec<u16> = format!(r"Local\line-fault-armed-{target_pid}")
        .encode_utf16()
        .collect();
    name.push(0);
    name
}

pub fn mark_fault_terminate_armed() {
    let handle = FAULT_ARMED_EVENT.load(core::sync::atomic::Ordering::Acquire);
    if handle != 0 {
        unsafe { windows_sys::Win32::System::Threading::SetEvent(handle as HANDLE) };
    }
}

/// Tells this process's external fault watchdog that guest code is now running. Until then the
/// watchdog does not count idle time as a wedge: everything before the guest starts (the OCI
/// manifest fetch and layer download, decompression, rootfs indexing) is legitimately idle on the
/// network or disk, and treating that as a freeze got the whole runner `TerminateProcess`'d with
/// exit code 1 and no message after ~15s of a slow layer download. The freeze this watchdog exists
/// for happens only during guest execution (a fault inside the VEH's recovered-AV resume).
pub fn mark_guest_started() {
    let handle = GUEST_STARTED_EVENT.load(core::sync::atomic::Ordering::Acquire);
    if handle != 0 {
        // SAFETY: `handle` is the event this process created in `spawn_external_fault_watchdog`
        // and never closes.
        unsafe { windows_sys::Win32::System::Threading::SetEvent(handle as HANDLE) };
    }
}

/// Spawns the external fault-terminate watchdog child described by
/// [`FAULT_WATCHDOG_CHILD_ENV_VAR`]'s doc comment. Called once, early in the real runner's own
/// `main()` (before any guest work begins), from the SAME process the child will go on to watch.
/// Best-effort: if spawning fails for any reason (a locked-down host, a broken `CreateProcessW`),
/// this returns without panicking -- an unwatched process is exactly today's pre-fix behavior, not
/// a regression, so failing to add supervision must never itself break an otherwise-working run.
/// Skippable via `LINE_DIAG_NO_EXTERNAL_FAULT_WATCHDOG=1` for an investigation that specifically
/// wants to observe the whole-process freeze without any external supervision collecting it.
///
/// # Panics
///
/// Panics only if `STARTUPINFOW` no longer fits in a `u32`, which the Win32 ABI guarantees it does.
pub fn spawn_external_fault_watchdog() {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    if std::env::var_os("LINE_DIAG_NO_EXTERNAL_FAULT_WATCHDOG").is_some() {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let mut exe_wide: Vec<u16> = exe
        .as_os_str()
        .encode_wide_for_windows()
        .chain(std::iter::once(0))
        .collect();

    let parent_pid = std::process::id();
    let started_name = guest_started_event_name(parent_pid);
    // Manual-reset, initially non-signalled. Deliberately never closed: it must outlive the spawn.
    // SAFETY: `started_name` is a valid NUL-terminated UTF-16 string.
    let started_event = unsafe {
        windows_sys::Win32::System::Threading::CreateEventW(
            core::ptr::null(),
            1,
            0,
            started_name.as_ptr(),
        )
    };
    if !started_event.is_null() {
        GUEST_STARTED_EVENT.store(
            started_event as isize,
            core::sync::atomic::Ordering::Release,
        );
    }
    let armed_name = fault_armed_event_name(parent_pid);
    let armed_event = unsafe {
        windows_sys::Win32::System::Threading::CreateEventW(
            core::ptr::null(),
            1,
            0,
            armed_name.as_ptr(),
        )
    };
    if !armed_event.is_null() {
        FAULT_ARMED_EVENT.store(armed_event as isize, core::sync::atomic::Ordering::Release);
    }
    unsafe {
        std::env::set_var(FAULT_WATCHDOG_CHILD_ENV_VAR, "1");
        std::env::set_var(WATCHDOG_TARGET_PID_ENV_VAR, parent_pid.to_string());
    }
    let mut startup_info: STARTUPINFOW = unsafe { core::mem::zeroed() };
    startup_info.cb =
        u32::try_from(core::mem::size_of::<STARTUPINFOW>()).expect("STARTUPINFOW fits in u32");
    let mut process_info: PROCESS_INFORMATION = unsafe { core::mem::zeroed() };
    // No `CREATE_SUSPENDED`: this child must start running its own watch loop immediately, and
    // unlike every other spawn in this module it is never a guest process, so none of the guest-
    // memory-copy/relocation machinery `spawn_process_fork_child` needs a suspended window for
    // applies here. `CREATE_NO_WINDOW` (`0x0800_0000`) keeps this invisible on a real console --
    // it has no user-facing output of its own (`diag_raw_print` only, gated on an env var).
    let ok = unsafe {
        CreateProcessW(
            core::ptr::null(),
            exe_wide.as_mut_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            0,
            CREATE_NO_WINDOW,
            core::ptr::null(),
            core::ptr::null(),
            &raw const startup_info,
            &raw mut process_info,
        )
    };
    unsafe {
        std::env::remove_var(FAULT_WATCHDOG_CHILD_ENV_VAR);
        std::env::remove_var(WATCHDOG_TARGET_PID_ENV_VAR);
    }
    if ok == 0 {
        return;
    }
    // Neither handle is needed past spawn: this watchdog child is deliberately unsupervised
    // (never waited on, never terminated by the parent) so it can keep running and watching even
    // if the parent later wedges in exactly the way it exists to detect.
    unsafe {
        CloseHandle(process_info.hProcess);
        CloseHandle(process_info.hThread);
    }
}

/// Entry point the runner's `main()` calls instead of the normal `CliArgs::parse()` + `run()` path
/// when [`is_fault_watchdog_child`] is true. Never returns under normal operation -- exits only
/// when the watched parent exits (cleanly or otherwise), matching its own lifetime to the
/// process it supervises.
///
/// # Why this process exists at all (Track-B investigation, this session)
///
/// Live evidence, this session: `LINE_PROCESS_FORK=1` repros deterministically hit a fault
/// during the in-process `vectored_exception_handler`'s recovered-AV resume (`context.Rip =
/// recover`, an `NtContinue`-driven synthetic control transfer with no matching `call`
/// instruction). On this host/Windows build, that fault sometimes freezes -- not just the
/// faulting thread, but EVERY thread in the process, confirmed directly: a same-process watchdog
/// thread (`fault_terminate_watchdog_thread_body`, `line_platform_windows_userland::lib`),
/// spawned specifically to force-terminate the process if its own in-VEH self-termination attempt
/// (`TerminateProcess`/`RaiseFailFastException`, both independently confirmed live to sometimes
/// not complete when called from the faulting thread itself) does not complete, was ALSO observed
/// to stop ticking entirely once this freeze occurs -- its own `std::thread::sleep`-driven poll
/// loop simply stops advancing, with no panic, no log line, nothing. This rules out a same-process
/// fix as sufficient: whatever freezes this process freezes the WHOLE process, watchdog thread
/// included. An EXTERNAL process (a real `Stop-Process -Force`/`TerminateProcess` call issued from
/// a DIFFERENT process against the frozen PID) was independently confirmed, every time this
/// session it was tried, to succeed immediately with no error -- this function is that same
/// working mechanism, automated and always-standing-by rather than manual.
///
/// # Panics
///
/// Panics only if the grace period divided by the poll interval no longer fits in a `u32` tick count;
/// both are compile-time constants, so this cannot happen.
pub fn run_external_fault_watchdog_child() -> ! {
    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    fn process_cpu_time_100ns(handle: HANDLE) -> Option<u64> {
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
    const POLL_INTERVAL: core::time::Duration = core::time::Duration::from_millis(500);
    const EXTERNAL_GRACE_PERIOD: core::time::Duration = core::time::Duration::from_secs(15);
    let target_pid: u32 = std::env::var(WATCHDOG_TARGET_PID_ENV_VAR)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if target_pid == 0 {
        std::process::exit(0);
    }
    let access = PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION;
    let handle =
        unsafe { windows_sys::Win32::System::Threading::OpenProcess(access, 0, target_pid) };
    if handle.is_null() {
        // The target has already exited (or never existed) by the time this watchdog got
        // scheduled -- nothing to watch. Not an error: a normal, fast-exiting run races this
        // child's own startup routinely.
        std::process::exit(0);
    }

    // Same poll cadence and CPU-progress safety gate as the in-process watchdog
    // (`fault_terminate_watchdog_thread_body`) -- see that function's own doc comment for the
    // full reasoning (a process spending real CPU time is legitimately busy/slow, per this
    // investigation's own separately-documented `copy_one_group`-under-memory-pressure findings,
    // not wedged). This watchdog's OWN threshold is intentionally longer than the in-process
    // one's -- it exists as the backstop for exactly the case where the in-process one could not
    // run at all, so it must tolerate that entire window plus the in-process watchdog's own grace
    // period elapsing first, without racing it.
    let grace_ticks = u32::try_from(EXTERNAL_GRACE_PERIOD.as_millis() / POLL_INTERVAL.as_millis())
        .expect("grace period fits in a u32 tick count");
    let mut stalled_ticks: u32 = 0;
    let mut cpu_time_at_stall_start: Option<u64> = None;
    let diag_enabled = std::env::var_os("LINE_DIAG_WATCHDOG").is_some();
    let started_name = guest_started_event_name(target_pid);
    let started_event = unsafe {
        windows_sys::Win32::System::Threading::OpenEventW(0x0010_0000, 0, started_name.as_ptr())
    };
    // An idle guest process is ORDINARY: a server waiting for a client sits at ~0% CPU, which is
    // exactly what the stall counter below measures. The arm is the ONLY thing separating that from
    // "wedged after an unrecoverable fault", so when the arm cannot be observed this watchdog must
    // not terminate anything. The in-process watchdog gates on its own internal flag rather than on
    // this event, so a genuine fault is still collected there.
    //
    // `LINE_DIAG_FAULT_WATCHDOG_UNOBSERVABLE_ARM=1` forces this path so the degradation is
    // measured rather than assumed.
    let unobservable_arm = std::env::var_os("LINE_DIAG_FAULT_WATCHDOG_UNOBSERVABLE_ARM").is_some();
    let armed_name = fault_armed_event_name(target_pid);
    let armed_event = if unobservable_arm {
        core::ptr::null_mut()
    } else {
        // `SYNCHRONIZE` access.
        unsafe {
            windows_sys::Win32::System::Threading::OpenEventW(0x0010_0000, 0, armed_name.as_ptr())
        }
    };
    if armed_event.is_null() {
        eprintln!(
            "[diag-external-watchdog-disarmed] target_pid={target_pid} arm={} -- not supervising",
            if unobservable_arm {
                "unobservable(simulated)"
            } else {
                "unobservable(open_failed)"
            }
        );
        unsafe { CloseHandle(handle) };
        std::process::exit(0);
    }
    loop {
        const MEANINGFUL_CPU_DELTA_100NS: u64 = 100_000;
        std::thread::sleep(POLL_INTERVAL);
        let arm_signalled =
            unsafe { windows_sys::Win32::System::Threading::WaitForSingleObject(armed_event, 0) }
                == 0;
        if !arm_signalled {
            let mut code: u32 = STILL_ACTIVE;
            if unsafe { GetExitCodeProcess(handle, &raw mut code) } == 0 || code != STILL_ACTIVE {
                unsafe { CloseHandle(handle) };
                std::process::exit(0);
            }
            stalled_ticks = 0;
            cpu_time_at_stall_start = None;
            continue;
        }
        if !started_event.is_null()
            && unsafe {
                windows_sys::Win32::System::Threading::WaitForSingleObject(started_event, 0)
            } != 0
        {
            // Guest has not started: the parent is still preparing its rootfs. Only bail out if
            // the parent itself is gone.
            let mut code: u32 = STILL_ACTIVE;
            if unsafe { GetExitCodeProcess(handle, &raw mut code) } == 0 || code != STILL_ACTIVE {
                unsafe { CloseHandle(handle) };
                std::process::exit(0);
            }
            stalled_ticks = 0;
            cpu_time_at_stall_start = None;
            continue;
        }
        let mut exit_code: u32 = STILL_ACTIVE;
        let alive = unsafe { GetExitCodeProcess(handle, &raw mut exit_code) } != 0
            && exit_code == STILL_ACTIVE;
        if !alive {
            // The target exited on its own (cleanly or via its own in-process termination path
            // succeeding after all) -- this watchdog's job is done.
            unsafe { CloseHandle(handle) };
            std::process::exit(0);
        }
        let cpu_now = process_cpu_time_100ns(handle);
        if stalled_ticks == 0 {
            cpu_time_at_stall_start = cpu_now;
        }
        // Threshold, not a bare `>` -- see the sibling in-process watchdog
        // (`fault_terminate_watchdog_thread_body`, `line_platform_windows_userland::lib`)'s
        // own comment for the live-confirmed false-positive this guards against (that watchdog's
        // OWN poll-loop overhead was enough to make a bare comparison always read "progress",
        // even against a target independently confirmed wedged at 0% CPU). This external
        // watchdog measures a DIFFERENT process's CPU time via `OpenProcess`, so it is not
        // self-contaminating the same way, but the same threshold is applied for consistency and
        // as a margin against ordinary scheduler/measurement noise.
        let made_progress = match (cpu_time_at_stall_start, cpu_now) {
            (Some(before), Some(after)) => {
                after.saturating_sub(before) > MEANINGFUL_CPU_DELTA_100NS
            }
            _ => false,
        };
        if made_progress {
            stalled_ticks = 0;
            cpu_time_at_stall_start = cpu_now;
            continue;
        }
        stalled_ticks += 1;
        if diag_enabled {
            eprintln!(
                "[diag-external-watchdog-tick] target_pid={target_pid} stalled_ticks={stalled_ticks}"
            );
        }
        if stalled_ticks < grace_ticks {
            continue;
        }
        // Zero CPU progress for the whole external grace period, and the in-process watchdog
        // (which gets a much shorter grace period and would have already acted if it were able
        // to) has not resolved this either: force it now, from this genuinely separate process,
        // exactly like the manual `Stop-Process -Force` this investigation confirmed always works
        // immediately against the same frozen PID.
        eprintln!(
            "[diag-external-watchdog-terminate] target_pid={target_pid} stalled_ticks={stalled_ticks}"
        );
        unsafe {
            TerminateProcess(handle, 1);
            CloseHandle(handle);
        }
        std::process::exit(0);
    }
}
