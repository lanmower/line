use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicIsize, AtomicU8, AtomicU32, AtomicUsize, Ordering};
use std::collections::HashMap;
use std::ops::Range;
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_SEARCH,
    EXCEPTION_POINTERS, ReadProcessMemory,
};
use windows_sys::Win32::System::Memory::{
    MEM_ADDRESS_REQUIREMENTS, MEM_COMMIT, MEM_EXTENDED_PARAMETER, MEM_EXTENDED_PARAMETER_0,
    MEM_EXTENDED_PARAMETER_1, MEM_RESERVE, MEMORY_BASIC_INFORMATION,
    MemExtendedParameterAddressRequirements, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY,
    PAGE_READWRITE, VirtualAlloc, VirtualAlloc2, VirtualProtect, VirtualQuery,
};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};

const STILL_ACTIVE: u32 = 259;

use crate::process_fork::GroupCopyResult;

pub type Handle = windows_sys::Win32::Foundation::HANDLE;

const PAGE_SIZE: usize = 4096;
const VM_EXEC: u32 = 1 << 2;

#[must_use]
pub fn lazy_fork_commit_enabled() -> bool {
    std::env::var_os("LINE_LAZY_FORK_COMMIT").is_some()
}

pub const FORK_CHILD_LAZY_RANGES_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_LAZY_RANGES";

pub const FORK_CHILD_PARENT_PID_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_PARENT_PID";

pub const FORK_CHILD_GUARD_COW_TABLE_ENV_VAR: &str = "LINE_INTERNAL_FORK_CHILD_GUARD_COW_TABLE";

#[must_use]
pub fn guard_cow_enabled() -> bool {
    std::env::var_os("LINE_LAZY_FORK_GUARD_COW").is_some()
}

#[must_use]
pub fn classify_lazy_eligible_groups(
    group_relocations: &[(Range<usize>, usize)],
    vma_layout: &[(Range<usize>, u32, bool)],
    active_rsps: &[usize],
    sigreturn_trampoline: usize,
) -> Vec<bool> {
    if !lazy_fork_commit_enabled() {
        return vec![false; group_relocations.len()];
    }
    group_relocations
        .iter()
        .map(|(group, _dest_base)| {
            let has_exec = vma_layout
                .iter()
                .any(|(range, flags, _)| ranges_overlap(range, group) && flags & VM_EXEC != 0);
            let is_active_stack = active_rsps.iter().filter(|&&rsp| rsp != 0).any(|&rsp| {
                group.contains(&rsp)
                    || vma_layout.iter().any(|(range, _, _)| {
                        (range.contains(&rsp) || range.contains(&(rsp - 1)))
                            && ranges_overlap(range, group)
                    })
            });
            let has_trampoline = sigreturn_trampoline != 0 && group.contains(&sigreturn_trampoline);
            !has_exec && !is_active_stack && !has_trampoline
        })
        .collect()
}

fn ranges_overlap(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

#[must_use]
pub fn serialize_lazy_ranges(ranges: &[Range<usize>]) -> String {
    ranges
        .iter()
        .map(|r| format!("{:x}-{:x}", r.start, r.end))
        .collect::<Vec<_>>()
        .join(",")
}

fn deserialize_lazy_ranges(s: &str) -> Vec<Range<usize>> {
    s.split(',')
        .filter(|part| !part.is_empty())
        .filter_map(|part| {
            let (a, b) = part.split_once('-')?;
            let start = usize::from_str_radix(a, 16).ok()?;
            let end = usize::from_str_radix(b, 16).ok()?;
            (start < end).then_some(start..end)
        })
        .collect()
}

#[must_use]
pub unsafe fn reserve_group_lazy(child: Handle, source_group: &Range<usize>) -> GroupCopyResult {
    let len = source_group.len();
    let fail = |err: u32| GroupCopyResult {
        source_group: source_group.clone(),
        succeeded: false,
        last_error: err,
    };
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
        VirtualAlloc2(
            child,
            core::ptr::null_mut(),
            len,
            MEM_RESERVE,
            PAGE_READWRITE,
            &raw mut ext_param,
            1,
        )
    };
    if reserved.is_null() {
        return fail(unsafe { windows_sys::Win32::Foundation::GetLastError() });
    }
    if reserved as usize != source_group.start {
        unsafe {
            windows_sys::Win32::System::Memory::VirtualFreeEx(
                child,
                reserved,
                0,
                windows_sys::Win32::System::Memory::MEM_RELEASE,
            );
        }
        return fail(0);
    }
    GroupCopyResult {
        source_group: source_group.clone(),
        succeeded: true,
        last_error: 0,
    }
}

static LAZY_RANGES: OnceLock<Vec<Range<usize>>> = OnceLock::new();
static PARENT_HANDLE: AtomicIsize = AtomicIsize::new(0);

thread_local! {
    static FAULT_SCRATCH_BUF: core::cell::RefCell<[u8; PAGE_SIZE]> =
        const { core::cell::RefCell::new([0u8; PAGE_SIZE]) };
}
static LAZY_FAULTS_SERVICED: AtomicUsize = AtomicUsize::new(0);
static LAZY_FAULTS_ZERO_FILLED: AtomicUsize = AtomicUsize::new(0);

static DISARMED_BY_EXECVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

pub fn disarm_on_execve() {
    DISARMED_BY_EXECVE.store(true, Ordering::SeqCst);
    let old = PARENT_HANDLE.swap(0, Ordering::SeqCst) as Handle;
    if !old.is_null() {
        unsafe { CloseHandle(old) };
    }
}

static GUARD_TABLE_BASE: AtomicUsize = AtomicUsize::new(0);
static GUARD_GROUP_BASES: OnceLock<Vec<(Range<usize>, usize)>> = OnceLock::new();

pub fn install_if_configured() {
    let Some(ranges_line) = std::env::var(FORK_CHILD_LAZY_RANGES_ENV_VAR).ok() else {
        return;
    };
    let ranges = deserialize_lazy_ranges(&ranges_line);
    if ranges.is_empty() {
        return;
    }
    let Some(parent_pid) = std::env::var(FORK_CHILD_PARENT_PID_ENV_VAR)
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
    else {
        eprintln!(
            "[lazy_fork_commit] {FORK_CHILD_LAZY_RANGES_ENV_VAR} set but {FORK_CHILD_PARENT_PID_ENV_VAR} \
             missing/unparseable -- disabling lazy commit for this child (falling back to whatever \
             the eager path already wrote, which is nothing for these ranges: they will fault as \
             genuine access violations). This should never happen outside a bug in the parent's own \
             spawn_process_fork_child."
        );
        return;
    };
    let parent_handle = unsafe { OpenProcess(PROCESS_VM_READ, 0, parent_pid) };
    if parent_handle.is_null() {
        eprintln!(
            "[lazy_fork_commit] OpenProcess(PROCESS_VM_READ, parent_pid={parent_pid}) FAILED \
             GetLastError={} -- disabling lazy commit for this child",
            unsafe { windows_sys::Win32::Foundation::GetLastError() }
        );
        return;
    }
    PARENT_HANDLE.store(parent_handle as isize, Ordering::SeqCst);
    if let Some(table_base) = std::env::var(FORK_CHILD_GUARD_COW_TABLE_ENV_VAR)
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        && table_base != 0
    {
        let mut bases = Vec::with_capacity(ranges.len());
        let mut next_slot = 0usize;
        for r in &ranges {
            bases.push((r.clone(), next_slot));
            next_slot += r.len().div_ceil(PAGE_SIZE);
        }
        let _ = GUARD_GROUP_BASES.set(bases);
        GUARD_TABLE_BASE.store(table_base, Ordering::SeqCst);
    }
    let _ = LAZY_RANGES.set(ranges);
    unsafe { AddVectoredExceptionHandler(1, Some(lazy_commit_veh)) };
}

unsafe extern "system" fn lazy_commit_veh(info: *mut EXCEPTION_POINTERS) -> i32 {
    const EXCEPTION_ACCESS_VIOLATION: u32 = 0xC000_0005;
    const EXECUTE_ACCESS: usize = 8;
    if DISARMED_BY_EXECVE.load(Ordering::SeqCst) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let Some(ranges) = LAZY_RANGES.get() else {
        return EXCEPTION_CONTINUE_SEARCH;
    };
    let rec = unsafe { &*(*info).ExceptionRecord };
    if rec.ExceptionCode.cast_unsigned() != EXCEPTION_ACCESS_VIOLATION {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let fault_addr = rec.ExceptionInformation[1];
    let Some(_matched) = ranges.iter().find(|r| r.contains(&fault_addr)) else {
        return EXCEPTION_CONTINUE_SEARCH;
    };
    if rec.ExceptionInformation.first().copied() == Some(EXECUTE_ACCESS) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let page_addr = fault_addr & !(PAGE_SIZE - 1);

    let committed = unsafe {
        VirtualAlloc(
            page_addr as *mut c_void,
            PAGE_SIZE,
            MEM_COMMIT,
            PAGE_READWRITE,
        )
    };
    if committed.is_null() {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    let parent_handle = PARENT_HANDLE.load(Ordering::SeqCst) as Handle;
    if !parent_handle.is_null() {
        let Ok(copied) = FAULT_SCRATCH_BUF.with(|cell| -> Result<bool, ()> {
            let mut buf = cell.try_borrow_mut().map_err(|_| ())?;
            let mut read_len: usize = 0;
            let live_ok = unsafe {
                ReadProcessMemory(
                    parent_handle,
                    page_addr as *const c_void,
                    buf.as_mut_ptr().cast(),
                    PAGE_SIZE,
                    &raw mut read_len,
                )
            } != 0
                && read_len == PAGE_SIZE;

            let mut used_snapshot = false;
            if let Some(bases) = GUARD_GROUP_BASES.get()
                && let table_base = GUARD_TABLE_BASE.load(Ordering::SeqCst)
                && table_base != 0
                && let Some((grange, gbase)) = bases.iter().find(|(r, _)| r.contains(&page_addr))
            {
                let slot_index = gbase + (page_addr - grange.start) / PAGE_SIZE;
                let slot_addr = table_base + slot_index * core::mem::size_of::<GuardSnapshotSlot>();
                let state_offset = core::mem::offset_of!(GuardSnapshotSlot, state);
                let bytes_offset = core::mem::offset_of!(GuardSnapshotSlot, bytes);
                let mut state_byte = [0u8; 1];
                let mut sl: usize = 0;
                let state_ok = unsafe {
                    ReadProcessMemory(
                        parent_handle,
                        (slot_addr + state_offset) as *const c_void,
                        state_byte.as_mut_ptr().cast(),
                        1,
                        &raw mut sl,
                    )
                } != 0
                    && sl == 1;
                if state_ok && state_byte[0] == 1 {
                    let mut snap_len: usize = 0;
                    let snap_ok = unsafe {
                        ReadProcessMemory(
                            parent_handle,
                            (slot_addr + bytes_offset) as *const c_void,
                            buf.as_mut_ptr().cast(),
                            PAGE_SIZE,
                            &raw mut snap_len,
                        )
                    } != 0
                        && snap_len == PAGE_SIZE;
                    if snap_ok {
                        used_snapshot = true;
                    }
                }
            }

            if used_snapshot || live_ok {
                unsafe {
                    core::ptr::copy_nonoverlapping(buf.as_ptr(), page_addr as *mut u8, PAGE_SIZE);
                }
            }
            Ok(used_snapshot || live_ok)
        }) else {
            LAZY_FAULTS_ZERO_FILLED.fetch_add(1, Ordering::Relaxed);
            LAZY_FAULTS_SERVICED.fetch_add(1, Ordering::Relaxed);
            return EXCEPTION_CONTINUE_EXECUTION;
        };
        if !copied {
            LAZY_FAULTS_ZERO_FILLED.fetch_add(1, Ordering::Relaxed);
        }
    }
    LAZY_FAULTS_SERVICED.fetch_add(1, Ordering::Relaxed);

    EXCEPTION_CONTINUE_EXECUTION
}

#[repr(C)]
struct GuardSnapshotSlot {
    state: AtomicU8,
    bytes: UnsafeCell<[u8; PAGE_SIZE]>,
}

unsafe impl Sync for GuardSnapshotSlot {}

impl GuardSnapshotSlot {
    fn zeroed() -> Self {
        GuardSnapshotSlot {
            state: AtomicU8::new(0),
            bytes: UnsafeCell::new([0u8; PAGE_SIZE]),
        }
    }
}

struct SharedChildHandle(Handle);

unsafe impl Send for SharedChildHandle {}
unsafe impl Sync for SharedChildHandle {}

impl Drop for SharedChildHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
        GUARD_COW_OPEN_CLAIMS.fetch_sub(1, Ordering::AcqRel);
    }
}

struct PendingGeneration {
    live_handle: std::sync::Arc<SharedChildHandle>,
    slot: &'static GuardSnapshotSlot,
}

unsafe impl Send for PendingGeneration {}
unsafe impl Sync for PendingGeneration {}

fn pending_generation_alive(p: &PendingGeneration) -> bool {
    let mut exit_code: u32 = 0;
    let ok = unsafe { GetExitCodeProcess(p.live_handle.0, &raw mut exit_code) };
    ok != 0 && exit_code == STILL_ACTIVE
}

fn open_liveness_handle(pid: u32) -> Option<Handle> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() { None } else { Some(handle) }
}

struct PageGuardEntry {
    true_original_protect: u32,
    pending: Vec<PendingGeneration>,
}

static GUARD_PAGE_REGISTRY: Mutex<Option<HashMap<usize, PageGuardEntry>>> = Mutex::new(None);

static GUARD_COW_OPEN_CLAIMS: AtomicU32 = AtomicU32::new(0);

const GUARD_COW_CONCURRENT_CLAIM_CAP: u32 = 3;
static GUARD_VEH_INSTALLED: OnceLock<()> = OnceLock::new();

fn ensure_guard_cow_veh_installed() {
    GUARD_VEH_INSTALLED.get_or_init(|| unsafe {
        AddVectoredExceptionHandler(1, Some(guard_cow_write_fault_veh));
    });
}

fn guard_one_page(claim: &mut GuardCowClaim, child_pid: u32, page: usize, slot_index: usize) {
    let Some(slot) = claim.table.get(slot_index) else {
        return;
    };
    let mut registry = GUARD_PAGE_REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let map = registry.get_or_insert_with(HashMap::new);

    if let Some(entry) = map.get_mut(&page) {
        entry.pending.retain(pending_generation_alive);
    }

    if let Some(entry) = map.get(&page)
        && entry.pending.is_empty()
    {
        let true_original_protect = entry.true_original_protect;
        map.remove(&page);
        let _vp_guard = crate::VIRTUAL_PROTECT_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut discard_old: u32 = 0;
        unsafe {
            VirtualProtect(
                page as *mut c_void,
                PAGE_SIZE,
                true_original_protect,
                &raw mut discard_old,
            );
        }
    }

    if map.get(&page).is_some_and(|e| !e.pending.is_empty()) {
        let Some(handle) = get_or_open_child_handle(claim, child_pid) else {
            return;
        };
        let entry = map.get_mut(&page).expect("checked non-empty just above");
        entry.pending.push(PendingGeneration {
            live_handle: handle,
            slot,
        });
        claim.joined_pages.push((page, slot));
        return;
    }

    let mut old_protect: u32 = 0;
    let protected = {
        let _vp_guard = crate::VIRTUAL_PROTECT_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        unsafe {
            VirtualProtect(
                page as *mut c_void,
                PAGE_SIZE,
                PAGE_READONLY,
                &raw mut old_protect,
            ) != 0
        }
    };
    if !protected {
        map.remove(&page);
        return;
    }
    match get_or_open_child_handle(claim, child_pid) {
        Some(handle) => {
            map.insert(
                page,
                PageGuardEntry {
                    true_original_protect: old_protect,
                    pending: vec![PendingGeneration {
                        live_handle: handle,
                        slot,
                    }],
                },
            );
            claim.joined_pages.push((page, slot));
        }
        None => {
            map.insert(
                page,
                PageGuardEntry {
                    true_original_protect: old_protect,
                    pending: Vec::new(),
                },
            );
        }
    }
}

fn try_guard_region_batched(
    claim: &mut GuardCowClaim,
    child_pid: u32,
    region_start: usize,
    region_end: usize,
    source_group: &Range<usize>,
    group_slot_base: usize,
) -> bool {
    let mut registry = GUARD_PAGE_REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let map = registry.get_or_insert_with(HashMap::new);

    let mut probe = region_start;
    while probe < region_end {
        if map.contains_key(&probe) {
            return false;
        }
        probe += PAGE_SIZE;
    }

    let mut old_protect: u32 = 0;
    let protected = {
        let _vp_guard = crate::VIRTUAL_PROTECT_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        unsafe {
            VirtualProtect(
                region_start as *mut c_void,
                region_end - region_start,
                PAGE_READONLY,
                &raw mut old_protect,
            ) != 0
        }
    };
    if !protected {
        return false;
    }

    let Some(handle) = get_or_open_child_handle(claim, child_pid) else {
        let mut page = region_start;
        while page < region_end {
            map.insert(
                page,
                PageGuardEntry {
                    true_original_protect: old_protect,
                    pending: Vec::new(),
                },
            );
            page += PAGE_SIZE;
        }
        return true;
    };

    let mut page = region_start;
    while page < region_end {
        let slot_index = group_slot_base + (page - source_group.start) / PAGE_SIZE;
        let Some(slot) = claim.table.get(slot_index) else {
            page += PAGE_SIZE;
            continue;
        };
        map.insert(
            page,
            PageGuardEntry {
                true_original_protect: old_protect,
                pending: vec![PendingGeneration {
                    live_handle: std::sync::Arc::clone(&handle),
                    slot,
                }],
            },
        );
        claim.joined_pages.push((page, slot));
        page += PAGE_SIZE;
    }
    true
}

#[must_use]
fn reserve_group_lazy_guarded(
    claim: &mut GuardCowClaim,
    child_pid: u32,
    child: Handle,
    source_group: &Range<usize>,
    group_slot_base: usize,
) -> GroupCopyResult {
    let result = unsafe { reserve_group_lazy(child, source_group) };
    if !result.succeeded {
        return result;
    }
    let mut addr = source_group.start;
    while addr < source_group.end {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let ok = unsafe {
            VirtualQuery(
                addr as *const c_void,
                &raw mut mbi,
                core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            ) != 0
        };
        if !ok || mbi.RegionSize == 0 {
            break;
        }
        let region_start = addr.max(mbi.BaseAddress as usize);
        let region_end =
            ((mbi.BaseAddress as usize).saturating_add(mbi.RegionSize)).min(source_group.end);
        if mbi.State == MEM_COMMIT
            && mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD) == 0
            && region_end > region_start
        {
            let batched = try_guard_region_batched(
                claim,
                child_pid,
                region_start,
                region_end,
                source_group,
                group_slot_base,
            );
            if !batched {
                let mut page = region_start;
                while page < region_end {
                    let slot_index = group_slot_base + (page - source_group.start) / PAGE_SIZE;
                    guard_one_page(claim, child_pid, page, slot_index);
                    page += PAGE_SIZE;
                }
            }
        }
        addr = region_end.max(addr + 1);
    }
    result
}

pub struct GuardCowClaim {
    table: &'static [GuardSnapshotSlot],
    joined_pages: Vec<(usize, &'static GuardSnapshotSlot)>,
    child_handle: Option<std::sync::Arc<SharedChildHandle>>,
}

impl Drop for GuardCowClaim {
    fn drop(&mut self) {
        if self.child_handle.is_none() {
            GUARD_COW_OPEN_CLAIMS.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

fn get_or_open_child_handle(
    claim: &mut GuardCowClaim,
    child_pid: u32,
) -> Option<std::sync::Arc<SharedChildHandle>> {
    if let Some(h) = &claim.child_handle {
        return Some(std::sync::Arc::clone(h));
    }
    let handle = open_liveness_handle(child_pid)?;
    let arc = std::sync::Arc::new(SharedChildHandle(handle));
    claim.child_handle = Some(std::sync::Arc::clone(&arc));
    Some(arc)
}

#[must_use]
pub fn try_claim_guard_cow_table(total_pages: usize) -> Option<GuardCowClaim> {
    if total_pages == 0 {
        return None;
    }
    let mut current = GUARD_COW_OPEN_CLAIMS.load(Ordering::Acquire);
    loop {
        if current >= GUARD_COW_CONCURRENT_CLAIM_CAP {
            return None;
        }
        match GUARD_COW_OPEN_CLAIMS.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(observed) => current = observed,
        }
    }
    let table: Vec<GuardSnapshotSlot> = (0..total_pages)
        .map(|_| GuardSnapshotSlot::zeroed())
        .collect();
    let table: &'static [GuardSnapshotSlot] = Box::leak(table.into_boxed_slice());
    Some(GuardCowClaim {
        table,
        joined_pages: Vec::new(),
        child_handle: None,
    })
}

#[must_use]
pub fn guard_cow_claim_table_base(claim: &GuardCowClaim) -> usize {
    claim.table.as_ptr() as usize
}

#[must_use]
pub fn guard_cow_reserve_group(
    claim: &mut GuardCowClaim,
    child_pid: u32,
    child: Handle,
    source_group: &Range<usize>,
    group_slot_base: usize,
) -> GroupCopyResult {
    reserve_group_lazy_guarded(claim, child_pid, child, source_group, group_slot_base)
}

pub fn finalize_guard_cow_table(claim: GuardCowClaim, _child_pid: u32) {
    ensure_guard_cow_veh_installed();
    drop(claim);
}

pub fn abort_guard_cow_claim(claim: GuardCowClaim) {
    let mut registry = GUARD_PAGE_REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(map) = registry.as_mut() else {
        return;
    };
    for (page_addr, slot) in &claim.joined_pages {
        let Some(entry) = map.get_mut(page_addr) else {
            continue;
        };
        entry.pending.retain(|p| !core::ptr::eq(p.slot, *slot));
        if entry.pending.is_empty() {
            let _vp_guard = crate::VIRTUAL_PROTECT_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut discard_old: u32 = 0;
            unsafe {
                VirtualProtect(
                    *page_addr as *mut c_void,
                    PAGE_SIZE,
                    entry.true_original_protect,
                    &raw mut discard_old,
                );
            }
        }
    }
}

pub fn invalidate_guarded_range(range: &Range<usize>) {
    if !guard_cow_enabled() {
        return;
    }
    let mut registry = GUARD_PAGE_REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(map) = registry.as_mut() else {
        return;
    };
    if map.is_empty() || range.start >= range.end {
        return;
    }
    let mut page = range.start & !(PAGE_SIZE - 1);
    while page < range.end {
        if let Some(entry) = map.remove(&page) {
            let pending_count = entry.pending.len();
            if pending_count > 0 {
                let mut buf = [0u8; PAGE_SIZE];
                unsafe {
                    core::ptr::copy_nonoverlapping(page as *const u8, buf.as_mut_ptr(), PAGE_SIZE);
                }
                for p in entry.pending {
                    if pending_generation_alive(&p) {
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                buf.as_ptr(),
                                (*p.slot.bytes.get()).as_mut_ptr(),
                                PAGE_SIZE,
                            );
                        }
                        p.slot.state.store(1, Ordering::Release);
                    }
                }
            }
        }
        page += PAGE_SIZE;
    }
}

unsafe extern "system" fn guard_cow_write_fault_veh(info: *mut EXCEPTION_POINTERS) -> i32 {
    const EXCEPTION_ACCESS_VIOLATION: u32 = 0xC000_0005;
    let rec = unsafe { &*(*info).ExceptionRecord };
    if rec.ExceptionCode.cast_unsigned() != EXCEPTION_ACCESS_VIOLATION {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if rec.ExceptionInformation.first().copied().unwrap_or(0) != 1 {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let fault_addr = rec.ExceptionInformation[1];
    let page_addr = fault_addr & !(PAGE_SIZE - 1);

    let mut registry = GUARD_PAGE_REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(map) = registry.as_mut() else {
        return EXCEPTION_CONTINUE_SEARCH;
    };
    let Some(entry) = map.get_mut(&page_addr) else {
        return EXCEPTION_CONTINUE_SEARCH;
    };

    let _vp_guard = crate::VIRTUAL_PROTECT_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    if !entry.pending.is_empty() {
        FAULT_SCRATCH_BUF.with(|cell| {
            let Ok(mut buf) = cell.try_borrow_mut() else {
                return;
            };
            unsafe {
                core::ptr::copy_nonoverlapping(page_addr as *const u8, buf.as_mut_ptr(), PAGE_SIZE);
            }
            for p in entry.pending.drain(..) {
                if pending_generation_alive(&p) {
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            buf.as_ptr(),
                            (*p.slot.bytes.get()).as_mut_ptr(),
                            PAGE_SIZE,
                        );
                    }
                    p.slot.state.store(1, Ordering::Release);
                }
            }
        });
    }

    let mut discard_old: u32 = 0;
    let restored = unsafe {
        VirtualProtect(
            page_addr as *mut c_void,
            PAGE_SIZE,
            entry.true_original_protect,
            &raw mut discard_old,
        ) != 0
    };
    if !restored {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    EXCEPTION_CONTINUE_EXECUTION
}
