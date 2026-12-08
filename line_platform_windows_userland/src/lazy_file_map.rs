use core::sync::atomic::{AtomicBool, Ordering};
use core::sync::atomic::{AtomicU32, AtomicU64};
use std::cell::UnsafeCell;
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::{Mutex, MutexGuard, Once, OnceLock};

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_SEARCH,
    EXCEPTION_POINTERS,
};
use windows_sys::Win32::System::Memory::{
    MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_PROTECTION_FLAGS, PAGE_READONLY,
    PAGE_READWRITE, PAGE_WRITECOPY, VirtualProtect, VirtualQuery, VirtualUnlock,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, GetCurrentThreadId, GetThreadTimes, OpenThread,
    THREAD_QUERY_LIMITED_INFORMATION, THREAD_SYNCHRONIZE, WaitForSingleObject,
};

const CHUNK_SHIFT: usize = 16;
const CHUNK_SIZE: usize = 1 << CHUNK_SHIFT;
const PAGE_BYTES: usize = 4096;
const STATUS_ACCESS_VIOLATION: i32 = 0xC000_0005_u32.cast_signed();
const ACCESS_KIND_WRITE: usize = 1;
const ACCESS_KIND_EXECUTE: usize = 8;

pub(crate) const MIN_LAZY_LEN: usize = 4 * CHUNK_SIZE;

static HAS_RANGES: AtomicBool = AtomicBool::new(false);
static INSTALL_HANDLER: Once = Once::new();
static TABLE: DeadHolderLock = DeadHolderLock::new();
static SOURCES: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());

struct LazyRange {
    end: usize,
    source: usize,
    source_len: usize,
    protection: PAGE_PROTECTION_FLAGS,
    first_chunk: usize,
    filled: Vec<bool>,
    dirty: Vec<bool>,
    origin: Option<(usize, usize)>,
}

impl LazyRange {
    fn chunk_indices(&self) -> Range<usize> {
        self.first_chunk..self.first_chunk + self.filled.len()
    }

    fn is_filled(&self, chunk: usize) -> bool {
        self.filled[chunk - self.first_chunk]
    }

    fn is_pristine(&self, chunk: usize) -> bool {
        self.is_filled(chunk) && !self.dirty[chunk - self.first_chunk]
    }
}

fn is_writable_protection(protection: PAGE_PROTECTION_FLAGS) -> bool {
    matches!(
        protection,
        PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
    )
}

pub(crate) fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("LINE_LAZY_FILE_MAP").is_some_and(|v| v != "0"))
}

struct DeadHolderLock {
    owner: AtomicU32,
    owner_start: AtomicU64,
    table: UnsafeCell<BTreeMap<usize, LazyRange>>,
}

unsafe impl Sync for DeadHolderLock {}

struct TableGuard(&'static DeadHolderLock);

impl DeadHolderLock {
    const fn new() -> Self {
        Self {
            owner: AtomicU32::new(0),
            owner_start: AtomicU64::new(0),
            table: UnsafeCell::new(BTreeMap::new()),
        }
    }

    fn held_by_current_thread(&self) -> bool {
        let me = unsafe { GetCurrentThreadId() };
        self.owner.load(Ordering::Acquire) == me
            && self.owner_start.load(Ordering::Acquire) == current_thread_start()
    }

    fn lock(&'static self) -> TableGuard {
        let me = unsafe { GetCurrentThreadId() };
        let my_start = current_thread_start();
        let mut spins = 0u32;
        loop {
            if self
                .owner
                .compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                self.owner_start.store(my_start, Ordering::Release);
                return TableGuard(self);
            }
            spins += 1;
            if spins.is_multiple_of(64) {
                let holder = self.owner.load(Ordering::Relaxed);
                let holder_start = self.owner_start.load(Ordering::Acquire);
                let stale = holder != 0
                    && if holder == me {
                        holder_start != 0 && holder_start != my_start
                    } else {
                        !thread_alive(holder, holder_start)
                    };
                if stale
                    && self
                        .owner
                        .compare_exchange(holder, me, Ordering::Acquire, Ordering::Relaxed)
                        .is_ok()
                {
                    self.owner_start.store(my_start, Ordering::Release);
                    return TableGuard(self);
                }
                if spins.is_multiple_of(64 * 5000) {
                    eprintln!(
                        "[lazy_file_map] lock wait: me={me} holder={holder} holder_start={holder_start} my_start={my_start} holder_alive={}",
                        holder != 0 && thread_alive(holder, holder_start)
                    );
                }
                std::thread::sleep(core::time::Duration::from_micros(200));
            } else {
                core::hint::spin_loop();
            }
        }
    }
}

fn filetime_to_u64(time: FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

fn current_thread_start() -> u64 {
    thread_local! {
        static START: u64 = {
            let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
            let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
            unsafe { GetThreadTimes(GetCurrentThread(), &raw mut created, &raw mut exited, &raw mut kernel, &raw mut user) };
            filetime_to_u64(created)
        };
    }
    START.with(|start| *start)
}

fn thread_alive(tid: u32, expected_start: u64) -> bool {
    unsafe {
        let handle = OpenThread(
            THREAD_SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION,
            0,
            tid,
        );
        if handle.is_null() {
            return false;
        }
        let mut alive = WaitForSingleObject(handle, 0) != 0;
        if alive && expected_start != 0 {
            let zero = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
            if GetThreadTimes(
                handle,
                &raw mut created,
                &raw mut exited,
                &raw mut kernel,
                &raw mut user,
            ) != 0
            {
                alive = filetime_to_u64(created) == expected_start;
            }
        }
        CloseHandle(handle);
        alive
    }
}

impl core::ops::Deref for TableGuard {
    type Target = BTreeMap<usize, LazyRange>;
    fn deref(&self) -> &Self::Target {
        unsafe { &*self.0.table.get() }
    }
}

impl core::ops::DerefMut for TableGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.0.table.get() }
    }
}

impl Drop for TableGuard {
    fn drop(&mut self) {
        self.0.owner_start.store(0, Ordering::Release);
        self.0.owner.store(0, Ordering::Release);
    }
}

fn table() -> TableGuard {
    TABLE.lock()
}

fn chunk_span(start: usize, range: &LazyRange, chunk: usize) -> Range<usize> {
    start.max(chunk << CHUNK_SHIFT)..range.end.min((chunk + 1) << CHUNK_SHIFT)
}

fn span_is_still_unfilled_lazy_memory(span: &Range<usize>) -> bool {
    [span.start, span.end - 1].into_iter().all(|addr| {
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
        let queried = unsafe {
            VirtualQuery(
                addr as *const _,
                &raw mut info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        queried != 0 && info.Protect == PAGE_NOACCESS
    })
}

fn discard_stale(map: &mut BTreeMap<usize, LazyRange>, range: &Range<usize>) {
    split_at(map, range.start);
    split_at(map, range.end);
    let inside: Vec<usize> = map.range(range.clone()).map(|(&s, _)| s).collect();
    for start in inside {
        map.remove(&start);
    }
}

fn fill_chunk(start: usize, range: &mut LazyRange, chunk: usize) {
    if range.is_filled(chunk) {
        return;
    }
    let span = chunk_span(start, range, chunk);
    if !span_is_still_unfilled_lazy_memory(&span) {
        range.filled[chunk - range.first_chunk] = true;
        range.dirty[chunk - range.first_chunk] = true;
        return;
    }
    let offset = span.start - start;
    let copy_len = range.source_len.saturating_sub(offset).min(span.len());
    let mut previous = 0;
    unsafe {
        if VirtualProtect(
            span.start as *const _,
            span.len(),
            PAGE_READWRITE,
            &raw mut previous,
        ) == 0
        {
            range.filled[chunk - range.first_chunk] = true;
            range.dirty[chunk - range.first_chunk] = true;
            return;
        }
        core::ptr::copy_nonoverlapping(
            (range.source + offset) as *const u8,
            span.start as *mut u8,
            copy_len,
        );
        let source_begin = (range.source + offset) & !(PAGE_BYTES - 1);
        let source_end = (range.source + offset + copy_len).next_multiple_of(PAGE_BYTES);
        VirtualUnlock(source_begin as *const _, source_end - source_begin);
        if range.protection != PAGE_READWRITE {
            VirtualProtect(
                span.start as *const _,
                span.len(),
                range.protection,
                &raw mut previous,
            );
        }
    }
    range.filled[chunk - range.first_chunk] = true;
    range.dirty[chunk - range.first_chunk] = is_writable_protection(range.protection);
}

fn fill_all(start: usize, range: &mut LazyRange) {
    for chunk in range.chunk_indices() {
        fill_chunk(start, range, chunk);
    }
}

fn split_at(map: &mut BTreeMap<usize, LazyRange>, addr: usize) {
    let Some((&start, range)) = map.range_mut(..addr).next_back() else {
        return;
    };
    if addr >= range.end {
        return;
    }
    let consumed = addr - start;
    let last_chunk = (range.end - 1) >> CHUNK_SHIFT;
    let upper_first = addr >> CHUNK_SHIFT;
    let upper = LazyRange {
        end: range.end,
        source: range.source + consumed,
        source_len: range.source_len.saturating_sub(consumed),
        protection: range.protection,
        first_chunk: upper_first,
        filled: range.filled[upper_first - range.first_chunk..=last_chunk - range.first_chunk]
            .to_vec(),
        dirty: range.dirty[upper_first - range.first_chunk..=last_chunk - range.first_chunk]
            .to_vec(),
        origin: range
            .origin
            .map(|(index, offset)| (index, offset + consumed)),
    };
    range.end = addr;
    range
        .filled
        .truncate(((addr - 1) >> CHUNK_SHIFT) - range.first_chunk + 1);
    range
        .dirty
        .truncate(((addr - 1) >> CHUNK_SHIFT) - range.first_chunk + 1);
    map.insert(addr, upper);
}

fn fill_partial_overlaps(map: &mut BTreeMap<usize, LazyRange>, range: &Range<usize>) {
    let cut: Vec<usize> = map
        .range(..range.end)
        .filter(|entry| {
            entry.1.end > range.start && (*entry.0 < range.start || entry.1.end > range.end)
        })
        .map(|(&start, _)| start)
        .collect();
    for start in cut {
        if let Some(lazy) = map.get_mut(&start) {
            let indices = lazy.chunk_indices();
            let edges = [
                range.start >> CHUNK_SHIFT,
                (range.end - 1) >> CHUNK_SHIFT,
                range.end >> CHUNK_SHIFT,
            ];
            for chunk in edges {
                if indices.contains(&chunk) {
                    fill_chunk(start, lazy, chunk);
                }
            }
        }
    }
}

fn push_merged(out: &mut Vec<Range<usize>>, next: Range<usize>) {
    if next.is_empty() {
        return;
    }
    match out.last_mut() {
        Some(last) if last.end == next.start => last.end = next.end,
        _ => out.push(next),
    }
}

fn access_now_allowed(addr: usize, kind: usize) -> bool {
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
    let queried = unsafe {
        VirtualQuery(
            addr as *const _,
            &raw mut info,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if queried == 0 || info.Protect & PAGE_GUARD != 0 {
        return false;
    }
    let allowed: &[PAGE_PROTECTION_FLAGS] = match kind {
        ACCESS_KIND_WRITE => &[
            PAGE_READWRITE,
            PAGE_WRITECOPY,
            PAGE_EXECUTE_READWRITE,
            PAGE_EXECUTE_WRITECOPY,
        ],
        ACCESS_KIND_EXECUTE => &[
            PAGE_EXECUTE,
            PAGE_EXECUTE_READ,
            PAGE_EXECUTE_READWRITE,
            PAGE_EXECUTE_WRITECOPY,
        ],
        _ => &[
            PAGE_READONLY,
            PAGE_READWRITE,
            PAGE_WRITECOPY,
            PAGE_EXECUTE_READ,
            PAGE_EXECUTE_READWRITE,
            PAGE_EXECUTE_WRITECOPY,
        ],
    };
    allowed.contains(&info.Protect)
}

unsafe extern "system" fn lazy_file_veh(info: *mut EXCEPTION_POINTERS) -> i32 {
    if !HAS_RANGES.load(Ordering::Acquire) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let record = unsafe { &*(*info).ExceptionRecord };
    if record.ExceptionCode != STATUS_ACCESS_VIOLATION || record.NumberParameters < 2 {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let kind = record.ExceptionInformation[0];
    let addr = record.ExceptionInformation[1];
    if TABLE.held_by_current_thread() {
        eprintln!(
            "[lazy_file_map] access violation at {addr:#x} (kind {kind}) raised while this thread holds the table lock; not handling it"
        );
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let mut map = table();
    let Some((&start, range)) = map.range_mut(..=addr).next_back() else {
        return EXCEPTION_CONTINUE_SEARCH;
    };
    if addr >= range.end {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let chunk = addr >> CHUNK_SHIFT;
    if range.is_filled(chunk) {
        return if access_now_allowed(addr, kind) {
            EXCEPTION_CONTINUE_EXECUTION
        } else {
            EXCEPTION_CONTINUE_SEARCH
        };
    }
    fill_chunk(start, range, chunk);
    EXCEPTION_CONTINUE_EXECUTION
}

pub(crate) fn register(
    range: Range<usize>,
    source: &'static [u8],
    protection: PAGE_PROTECTION_FLAGS,
) -> bool {
    if range.len() < MIN_LAZY_LEN || !range.start.is_multiple_of(4096) {
        return false;
    }
    let mut previous = 0;
    let armed = unsafe {
        VirtualProtect(
            range.start as *const _,
            range.len(),
            PAGE_NOACCESS,
            &raw mut previous,
        )
    };
    if armed == 0 {
        return false;
    }
    INSTALL_HANDLER.call_once(|| {
        unsafe { AddVectoredExceptionHandler(1, Some(lazy_file_veh)) };
    });
    let first_chunk = range.start >> CHUNK_SHIFT;
    let last_chunk = (range.end - 1) >> CHUNK_SHIFT;
    let mut map = table();
    discard_stale(&mut map, &range);
    map.insert(
        range.start,
        LazyRange {
            end: range.end,
            source: source.as_ptr() as usize,
            source_len: source.len(),
            protection,
            first_chunk,
            filled: vec![false; last_chunk - first_chunk + 1],
            dirty: vec![false; last_chunk - first_chunk + 1],
            origin: locate_source(source),
        },
    );
    HAS_RANGES.store(true, Ordering::Release);
    true
}

pub(crate) fn permission_update_ranges(
    range: Range<usize>,
    protection: PAGE_PROTECTION_FLAGS,
) -> Vec<Range<usize>> {
    if !HAS_RANGES.load(Ordering::Acquire) {
        return vec![range];
    }
    let mut map = table();
    fill_partial_overlaps(&mut map, &range);
    split_at(&mut map, range.start);
    split_at(&mut map, range.end);
    let starts: Vec<usize> = map.range(range.clone()).map(|(&s, _)| s).collect();
    let mut out = Vec::new();
    let mut cursor = range.start;
    for start in starts {
        let lazy = map.get_mut(&start).expect("start listed just above");
        push_merged(&mut out, cursor..start);
        lazy.protection = protection;
        if protection == PAGE_NOACCESS {
            fill_all(start, lazy);
        }
        if is_writable_protection(protection) {
            for chunk in lazy.chunk_indices() {
                if lazy.is_filled(chunk) {
                    lazy.dirty[chunk - lazy.first_chunk] = true;
                }
            }
        }
        for chunk in lazy.chunk_indices() {
            if lazy.is_filled(chunk) {
                push_merged(&mut out, chunk_span(start, lazy, chunk));
            }
        }
        cursor = lazy.end;
    }
    push_merged(&mut out, cursor..range.end);
    out
}

pub(crate) fn forget(range: Range<usize>) {
    if !HAS_RANGES.load(Ordering::Acquire) {
        return;
    }
    let mut map = table();
    fill_partial_overlaps(&mut map, &range);
    split_at(&mut map, range.start);
    split_at(&mut map, range.end);
    let inside: Vec<usize> = map.range(range).map(|(&s, _)| s).collect();
    for start in inside {
        map.remove(&start);
    }
}

fn sources() -> MutexGuard<'static, Vec<(usize, usize)>> {
    SOURCES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub fn register_source(index: usize, data: &'static [u8]) {
    let mut all = sources();
    if all.len() <= index {
        all.resize(index + 1, (0, 0));
    }
    all[index] = (data.as_ptr() as usize, data.len());
}

fn locate_source(slice: &[u8]) -> Option<(usize, usize)> {
    let start = slice.as_ptr() as usize;
    sources()
        .iter()
        .enumerate()
        .find_map(|(index, &(base, len))| {
            (len != 0 && start >= base && start + slice.len() <= base + len)
                .then_some((index, start - base))
        })
}

pub(crate) fn export_for_fork() -> (Option<String>, Vec<Range<usize>>) {
    use std::fmt::Write as _;
    static SEQUENCE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    if !HAS_RANGES.load(Ordering::Acquire) {
        return (None, Vec::new());
    }
    let mut map = table();
    let mut lines = String::new();
    let mut pristine_spans: Vec<Range<usize>> = Vec::new();
    for (&start, lazy) in map.iter_mut() {
        if lazy.origin.is_none() {
            fill_all(start, lazy);
            lazy.dirty.iter_mut().for_each(|dirty| *dirty = true);
        }
        let Some((index, offset)) = lazy.origin else {
            continue;
        };
        for chunk in lazy.chunk_indices() {
            if lazy.is_pristine(chunk) {
                push_merged(&mut pristine_spans, chunk_span(start, lazy, chunk));
            }
        }
        let bits: String = lazy
            .chunk_indices()
            .map(|chunk| {
                if lazy.is_filled(chunk) && !lazy.is_pristine(chunk) {
                    '1'
                } else {
                    '0'
                }
            })
            .collect();
        if !bits.contains('0') {
            continue;
        }
        let _ = writeln!(
            lines,
            "{start:x} {:x} {index} {offset:x} {:x} {:x} {bits}",
            lazy.end, lazy.source_len, lazy.protection
        );
    }
    drop(map);
    if lines.is_empty() {
        return (None, pristine_spans);
    }
    let path = std::env::temp_dir().join(format!(
        "line-lazyfile-{}-{}.txt",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    if std::fs::write(&path, lines).is_err() {
        return (None, Vec::new());
    }
    (Some(path.to_string_lossy().into_owned()), pristine_spans)
}

pub fn adopt_from_file(path: &str) {
    let Ok(text) = std::fs::read_to_string(path) else {
        panic!("lazy file map descriptor {path} unreadable");
    };
    let _ = std::fs::remove_file(path);
    let hex = |field: &str| usize::from_str_radix(field, 16).expect("descriptor hex field");
    INSTALL_HANDLER.call_once(|| {
        unsafe { AddVectoredExceptionHandler(1, Some(lazy_file_veh)) };
    });
    let mut map = table();
    for line in text.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let [start, end, index, offset, source_len, protection, bits] = fields[..] else {
            panic!("malformed lazy file map descriptor line: {line}");
        };
        let (start, end) = (hex(start), hex(end));
        let index: usize = index.parse().expect("descriptor source index");
        let offset = hex(offset);
        let (base, total) = sources()
            .get(index)
            .copied()
            .filter(|&(_, total)| total != 0)
            .unwrap_or_else(|| panic!("lazy file map source {index} not registered in fork child"));
        assert!(
            offset + hex(source_len) <= total,
            "lazy file map source {index} shorter in child"
        );
        let mut lazy = LazyRange {
            end,
            source: base + offset,
            source_len: hex(source_len),
            protection: u32::try_from(hex(protection)).expect("descriptor protection flags")
                as PAGE_PROTECTION_FLAGS,
            first_chunk: start >> CHUNK_SHIFT,
            filled: bits.chars().map(|bit| bit == '1').collect(),
            dirty: bits.chars().map(|bit| bit == '1').collect(),
            origin: Some((index, offset)),
        };
        for chunk in lazy.chunk_indices() {
            if !lazy.is_filled(chunk) {
                let span = chunk_span(start, &lazy, chunk);
                let mut previous = 0;
                unsafe {
                    VirtualProtect(
                        span.start as *const _,
                        span.len(),
                        PAGE_NOACCESS,
                        &raw mut previous,
                    );
                }
            }
        }
        lazy.filled.shrink_to_fit();
        map.insert(start, lazy);
    }
    HAS_RANGES.store(true, Ordering::Release);
}
