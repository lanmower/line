use alloc::{string::String, vec, vec::Vec};
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use line::{
    fs::{Mode, OFlags},
    platform::SystemInfoProvider,
};

use crate::{ShimFS, ShimPlatform, Task};

const SPILLED_PREFIXES: &[&str] = &[
    "/var/lib/apt/",
    "/var/cache/apt/",
    "/tmp/.config/chromium",
    "/tmp/.cache/chromium",
    "/root/.config/chromium",
    "/root/.cache/chromium",
    "/tmp/org.chromium.",
];
const SLOT_COUNT: usize = 1024;
const PATH_CAPACITY: usize = 192;
const TRANSFER_CHUNK: usize = 256 * 1024;
const LOCK_SPIN_LIMIT: u32 = 400_000_000;

const LOCK_TOKEN_NO_HOST_PID: u32 = u32::MAX;

const DEAD_HOLDER_CHECK_EVERY: u32 = 1 << 16;

const SLOT_EMPTY: u32 = 0;
const SLOT_LIVE: u32 = 1;
const SLOT_DELETED: u32 = 2;

static LOCALLY_SEEN_GENERATION: [AtomicU64; SLOT_COUNT] = [const { AtomicU64::new(0) }; SLOT_COUNT];

struct Slot {
    state: AtomicU32,
    path_len: AtomicU32,
    path: [AtomicU8; PATH_CAPACITY],
    generation: AtomicU64,
    length: AtomicU64,
}

impl Slot {
    fn new() -> Self {
        Self {
            state: AtomicU32::new(SLOT_EMPTY),
            path_len: AtomicU32::new(0),
            path: core::array::from_fn(|_| AtomicU8::new(0)),
            generation: AtomicU64::new(0),
            length: AtomicU64::new(0),
        }
    }

    fn holds(&self, path: &str) -> bool {
        self.state.load(Ordering::Acquire) != SLOT_EMPTY
            && self.path_len.load(Ordering::Relaxed) as usize == path.len()
            && path
                .bytes()
                .enumerate()
                .all(|(index, byte)| self.path[index].load(Ordering::Relaxed) == byte)
    }

    fn path_string(&self) -> String {
        let length = (self.path_len.load(Ordering::Relaxed) as usize).min(PATH_CAPACITY);
        let bytes: Vec<u8> = self.path[..length]
            .iter()
            .map(|byte| byte.load(Ordering::Relaxed))
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[allow(clippy::cast_possible_truncation)]
    fn assign(&self, path: &str) {
        for (index, byte) in path.bytes().enumerate() {
            self.path[index].store(byte, Ordering::Relaxed);
        }
        self.path_len.store(path.len() as u32, Ordering::Relaxed);
    }
}

pub(crate) struct SpillView {
    slot: usize,
    generation: u64,
    length: u64,
    deleted: bool,
}

pub(crate) struct SharedFileSpill {
    lock: AtomicU32,
    slots: [Slot; SLOT_COUNT],
}

pub(crate) enum SpillEdit<'a> {
    Write { start: usize, bytes: &'a [u8] },
    Append { bytes: &'a [u8], local_start: usize },
    Truncate(usize),
    Reset,
    Replace,
    Remove,
}

impl SpillEdit<'_> {
    fn needs_local_copy(&self, slot_was_live: bool) -> bool {
        match self {
            SpillEdit::Replace => true,
            SpillEdit::Remove => false,
            _ => !slot_was_live,
        }
    }
}

pub(crate) struct AppliedEdit {
    slot: usize,
    previous_generation: u64,
    new_generation: u64,
    local_diverged: bool,
}

enum Acquired {
    Fresh,
    Recovered { dead_owner: u32 },
}

impl SharedFileSpill {
    pub(crate) fn new() -> Self {
        Self {
            lock: AtomicU32::new(0),
            slots: core::array::from_fn(|_| Slot::new()),
        }
    }

    fn acquire(&self, me: u32, is_alive: &impl Fn(u32) -> bool) -> Acquired {
        let mut spins = 0u32;
        loop {
            match self
                .lock
                .compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed)
            {
                Ok(_) => return Acquired::Fresh,
                Err(owner) => {
                    let recoverable = me != LOCK_TOKEN_NO_HOST_PID
                        && owner != LOCK_TOKEN_NO_HOST_PID
                        && spins.is_multiple_of(DEAD_HOLDER_CHECK_EVERY)
                        && !is_alive(owner);
                    if recoverable
                        && self
                            .lock
                            .compare_exchange(owner, me, Ordering::Acquire, Ordering::Relaxed)
                            .is_ok()
                    {
                        return Acquired::Recovered { dead_owner: owner };
                    }
                    spins = spins.wrapping_add(1);
                    if spins.is_multiple_of(LOCK_SPIN_LIMIT) {
                        line_util_log::warn!(
                            owner:% = owner, me:% = me;
                            "spill-lock: a host process has held the shared file-spill lock across a very long wait"
                        );
                    }
                    core::hint::spin_loop();
                }
            }
        }
    }

    fn locked_body<R>(
        &self,
        me: u32,
        is_alive: &impl Fn(u32) -> bool,
        body: impl FnOnce() -> R,
    ) -> R {
        match self.acquire(me, is_alive) {
            Acquired::Fresh => {}
            Acquired::Recovered { dead_owner } => line_util_log::warn!(
                dead_owner:% = dead_owner, me:% = me;
                "spill-lock: a host process died holding the shared file-spill lock, ownership recovered"
            ),
        }
        let result = body();
        self.lock.store(0, Ordering::Release);
        result
    }

    fn locked<Platform: ShimPlatform, R>(
        &self,
        platform: &Platform,
        body: impl FnOnce() -> R,
    ) -> R {
        let me = match platform.current_host_pid() {
            0 => LOCK_TOKEN_NO_HOST_PID,
            pid => pid,
        };
        self.locked_body(me, &|pid| platform.is_process_alive(pid), body)
    }

    fn find(&self, path: &str) -> Option<usize> {
        self.slots.iter().position(|slot| slot.holds(path))
    }

    fn claim(&self, path: &str) -> Option<usize> {
        if let Some(index) = self.find(path) {
            return Some(index);
        }
        let reusable = |wanted: u32| {
            self.slots
                .iter()
                .position(|slot| slot.state.load(Ordering::Acquire) == wanted)
        };
        let index = reusable(SLOT_EMPTY).or_else(|| reusable(SLOT_DELETED))?;
        let slot = &self.slots[index];
        slot.assign(path);
        slot.length.store(0, Ordering::Relaxed);
        slot.state.store(SLOT_DELETED, Ordering::Release);
        Some(index)
    }

    fn move_slot<Platform: ShimPlatform>(
        &self,
        platform: &Platform,
        from: &str,
        to: &str,
    ) -> Option<AppliedEdit> {
        if from.len() > PATH_CAPACITY || to.len() > PATH_CAPACITY {
            return None;
        }
        self.locked(platform, || {
            let index = self.find(from)?;
            if let Some(victim) = self.find(to)
                && victim != index
            {
                let slot = &self.slots[victim];
                slot.path_len.store(0, Ordering::Relaxed);
                slot.length.store(0, Ordering::Relaxed);
                slot.state.store(SLOT_DELETED, Ordering::Release);
            }
            let slot = &self.slots[index];
            slot.assign(to);
            let previous_generation = slot.generation.load(Ordering::Relaxed);
            slot.generation
                .store(previous_generation + 1, Ordering::Relaxed);
            slot.state.store(SLOT_LIVE, Ordering::Release);
            Some(AppliedEdit {
                slot: index,
                previous_generation,
                new_generation: previous_generation + 1,
                local_diverged: false,
            })
        })
    }

    pub(crate) fn view<Platform: ShimPlatform>(
        &self,
        platform: &Platform,
        path: &str,
    ) -> Option<SpillView> {
        if path.len() > PATH_CAPACITY {
            return None;
        }
        self.locked(platform, || {
            let index = self.find(path)?;
            let slot = &self.slots[index];
            Some(SpillView {
                slot: index,
                generation: slot.generation.load(Ordering::Relaxed),
                length: slot.length.load(Ordering::Relaxed),
                deleted: slot.state.load(Ordering::Relaxed) == SLOT_DELETED,
            })
        })
    }

    pub(crate) fn paths_in_directory<Platform: ShimPlatform>(
        &self,
        platform: &Platform,
        directory: &str,
    ) -> Vec<String> {
        self.locked(platform, || {
            self.slots
                .iter()
                .filter(|slot| slot.state.load(Ordering::Relaxed) != SLOT_EMPTY)
                .map(Slot::path_string)
                .filter(|path| {
                    path.strip_prefix(directory)
                        .is_some_and(|name| !name.is_empty() && !name.contains('/'))
                })
                .collect()
        })
    }

    #[allow(clippy::cast_possible_truncation)]
    fn apply<Platform: ShimPlatform>(
        &self,
        platform: &Platform,
        path: &str,
        edit: SpillEdit<'_>,
        copy_local_file: impl FnOnce(u32) -> Option<u64>,
    ) -> Option<AppliedEdit> {
        if path.len() > PATH_CAPACITY {
            return None;
        }
        self.locked(platform, || {
            let index = self.claim(path)?;
            let slot = &self.slots[index];
            let slot_id = index as u32;
            let was_live = slot.state.load(Ordering::Relaxed) == SLOT_LIVE;
            let current_length = slot.length.load(Ordering::Relaxed);
            let mut diverged = false;
            let new_length = if edit.needs_local_copy(was_live) {
                copy_local_file(slot_id)?
            } else {
                match edit {
                    SpillEdit::Write { start, bytes } => {
                        platform
                            .spill_write(slot_id, start as u64, bytes)
                            .then_some(())?;
                        current_length.max((start + bytes.len()) as u64)
                    }
                    SpillEdit::Append { bytes, local_start } => {
                        platform
                            .spill_write(slot_id, current_length, bytes)
                            .then_some(())?;
                        diverged = local_start != current_length as usize;
                        current_length + bytes.len() as u64
                    }
                    SpillEdit::Truncate(length) => {
                        platform
                            .spill_set_len(slot_id, length as u64)
                            .then_some(())?;
                        length as u64
                    }
                    SpillEdit::Reset | SpillEdit::Remove | SpillEdit::Replace => {
                        platform.spill_set_len(slot_id, 0).then_some(())?;
                        0
                    }
                }
            };
            let previous_generation = slot.generation.load(Ordering::Relaxed);
            slot.length.store(new_length, Ordering::Relaxed);
            slot.generation
                .store(previous_generation + 1, Ordering::Relaxed);
            let state = if matches!(edit, SpillEdit::Remove) {
                SLOT_DELETED
            } else {
                SLOT_LIVE
            };
            slot.state.store(state, Ordering::Release);
            Some(AppliedEdit {
                slot: index,
                previous_generation,
                new_generation: previous_generation + 1,
                local_diverged: diverged,
            })
        })
    }
}

fn is_spilled_path(path: &str) -> bool {
    SPILLED_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

fn is_shared_write_path<Platform: SystemInfoProvider>(platform: &Platform, path: &str) -> bool {
    is_spilled_path(path)
        || platform
            .env_value("LINE_SHARED_WRITE_PREFIXES")
            .is_some_and(|prefixes| {
                prefixes
                    .split([';', ':'])
                    .any(|prefix| !prefix.is_empty() && path.starts_with(prefix))
            })
}

impl<Platform: ShimPlatform, FS: ShimFS> Task<Platform, FS> {
    pub(crate) fn spill_enabled_for(&self, path: &str) -> bool {
        is_shared_write_path(self.global.platform, path) && self.global.platform.spill_available()
    }

    pub(crate) fn spilled_path_of_fd(&self, raw_fd: usize) -> Option<String> {
        let path = self.files.borrow().lookup_fd_path(raw_fd)?;
        let path = path.to_str().ok()?;
        self.spill_enabled_for(path).then(|| String::from(path))
    }

    pub(crate) fn sync_spilled_fd(&self, raw_fd: usize) {
        if let Some(path) = self.spilled_path_of_fd(raw_fd) {
            self.refresh_from_spill(path.as_str());
        }
    }

    pub(crate) fn refresh_from_spill(&self, path: &str) {
        if !self.spill_enabled_for(path) {
            return;
        }
        let Some(view) = self
            .global
            .shared_file_spill
            .view(self.global.platform, path)
        else {
            return;
        };
        let seen = &LOCALLY_SEEN_GENERATION[view.slot];
        if seen.load(Ordering::Acquire) == view.generation {
            return;
        }
        line::fs::with_root_identity(|| {
            if view.deleted {
                let _ = self.files.borrow().fs.unlink(path);
            } else {
                self.install_spilled_content(path, &view);
            }
        });
        seen.store(view.generation, Ordering::Release);
    }

    pub(crate) fn refresh_spilled_directory(&self, directory: &str) {
        let directory = if directory.ends_with('/') {
            String::from(directory)
        } else {
            alloc::format!("{directory}/")
        };
        if !self.spill_enabled_for(&directory) {
            return;
        }
        for path in self
            .global
            .shared_file_spill
            .paths_in_directory(self.global.platform, &directory)
        {
            self.refresh_from_spill(&path);
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn install_spilled_content(&self, path: &str, view: &SpillView) {
        self.create_missing_parents(path);
        let mut chunk = vec![0u8; TRANSFER_CHUNK];
        let mut offset = 0u64;
        let mut opened: Option<_> = None;
        let files = self.files.borrow();
        while offset < view.length {
            let wanted = chunk.len().min((view.length - offset) as usize);
            let read =
                self.global
                    .platform
                    .spill_read_at(view.slot as u32, offset, &mut chunk[..wanted]);
            if read == 0 {
                break;
            }
            if opened.is_none() {
                self.create_missing_parents(path);
                let Ok(file) = files.fs.open(
                    path,
                    OFlags::WRONLY | OFlags::CREAT | OFlags::TRUNC,
                    Mode::from_bits_truncate(0o644),
                ) else {
                    return;
                };
                opened = Some(file);
            }
            let Some(file) = opened.as_ref() else {
                return;
            };
            if files.fs.write(file, &chunk[..read], None).is_err() {
                break;
            }
            offset += read as u64;
        }
        if let Some(file) = opened.as_ref() {
            let _ = files.fs.close(file);
        }
    }

    fn create_missing_parents(&self, path: &str) {
        let files = self.files.borrow();
        for (index, _) in path.match_indices('/').skip(1) {
            let _ = files
                .fs
                .mkdir(&path[..index], Mode::from_bits_truncate(0o755));
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn copier_of_local_file<'a>(&'a self, path: &'a str) -> impl FnOnce(u32) -> Option<u64> + 'a {
        move |slot| {
            line::fs::with_root_identity(|| {
                let files = self.files.borrow();
                let file = files.fs.open(path, OFlags::RDONLY, Mode::empty()).ok()?;
                let platform = self.global.platform;
                let mut chunk = vec![0u8; TRANSFER_CHUNK];
                let mut offset = 0u64;
                let mut complete = platform.spill_set_len(slot, 0);
                while complete {
                    let Ok(read) = files.fs.read(&file, &mut chunk, Some(offset as usize)) else {
                        complete = false;
                        break;
                    };
                    if read == 0 {
                        break;
                    }
                    complete = platform.spill_write(slot, offset, &chunk[..read]);
                    offset += read as u64;
                }
                let _ = files.fs.close(&file);
                complete.then_some(offset)
            })
        }
    }

    pub(crate) fn publish_spilled(&self, path: &str, edit: SpillEdit<'_>) {
        if !self.spill_enabled_for(path) {
            return;
        }
        let Some(applied) = self.global.shared_file_spill.apply(
            self.global.platform,
            path,
            edit,
            self.copier_of_local_file(path),
        ) else {
            return;
        };
        let seen = &LOCALLY_SEEN_GENERATION[applied.slot];
        if seen.load(Ordering::Acquire) == applied.previous_generation && !applied.local_diverged {
            seen.store(applied.new_generation, Ordering::Release);
        }
    }

    pub(crate) fn publish_spilled_rename(&self, from: &str, to: &str) {
        if !self.spill_enabled_for(from) && !self.spill_enabled_for(to) {
            return;
        }
        if let Some(applied) =
            self.global
                .shared_file_spill
                .move_slot(self.global.platform, from, to)
        {
            let seen = &LOCALLY_SEEN_GENERATION[applied.slot];
            if seen.load(Ordering::Acquire) == applied.previous_generation {
                seen.store(applied.new_generation, Ordering::Release);
            }
            return;
        }
        self.publish_spilled(from, SpillEdit::Remove);
        self.publish_spilled(to, SpillEdit::Replace);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: u32 = 91;
    const OTHER: u32 = 77;

    fn nobody_alive(_pid: u32) -> bool {
        false
    }

    fn everybody_alive(_pid: u32) -> bool {
        true
    }

    fn held_by(spill: &SharedFileSpill, owner: u32) {
        spill.lock.store(owner, Ordering::Relaxed);
    }

    #[test]
    fn a_free_lock_is_taken_immediately() {
        let spill = SharedFileSpill::new();
        assert!(matches!(
            spill.acquire(ME, &everybody_alive),
            Acquired::Fresh
        ));
        assert_eq!(spill.lock.load(Ordering::Relaxed), ME);
    }

    #[test]
    fn a_dead_holder_is_recovered_from() {
        let spill = SharedFileSpill::new();
        held_by(&spill, OTHER);
        assert!(matches!(
            spill.acquire(ME, &nobody_alive),
            Acquired::Recovered { dead_owner: OTHER }
        ));
        assert_eq!(spill.lock.load(Ordering::Relaxed), ME);
    }
}
