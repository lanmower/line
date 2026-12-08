use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};

pub(crate) const INITIAL_NS: u32 = 0;

const MAX_NAMESPACES: usize = 256;
const MAX_MEMBERS: usize = 2048;
const FREE_PID: i32 = 0;

struct NamespaceSlot {
    in_use: AtomicBool,
    parent: AtomicU32,
    next_pid: AtomicI32,
    sealed: AtomicBool,
}

impl NamespaceSlot {
    const fn new() -> Self {
        Self {
            in_use: AtomicBool::new(false),
            parent: AtomicU32::new(INITIAL_NS),
            next_pid: AtomicI32::new(1),
            sealed: AtomicBool::new(false),
        }
    }
}

struct MemberSlot {
    ns_pid: AtomicI32,
    ns: AtomicU32,
    internal_pid: AtomicI32,
}

impl MemberSlot {
    const fn new() -> Self {
        Self {
            ns_pid: AtomicI32::new(FREE_PID),
            ns: AtomicU32::new(INITIAL_NS),
            internal_pid: AtomicI32::new(FREE_PID),
        }
    }
}

pub(crate) struct PidNamespaceTable {
    namespaces: [NamespaceSlot; MAX_NAMESPACES],
    members: [MemberSlot; MAX_MEMBERS],
}

impl PidNamespaceTable {
    #[allow(
        clippy::large_stack_arrays,
        reason = "const-initialized into a static table, never a stack frame"
    )]
    pub(crate) const fn new() -> Self {
        Self {
            namespaces: [const { NamespaceSlot::new() }; MAX_NAMESPACES],
            members: [const { MemberSlot::new() }; MAX_MEMBERS],
        }
    }

    fn namespace(&self, ns: u32) -> Option<&NamespaceSlot> {
        if ns == INITIAL_NS {
            return None;
        }
        self.namespaces.get(ns as usize - 1)
    }

    pub(crate) fn create(&self, parent: u32, alive: &dyn Fn(i32) -> bool) -> Option<u32> {
        static CREATES: AtomicU32 = AtomicU32::new(0);
        let seen = CREATES.fetch_add(1, Ordering::Relaxed);
        if seen.wrapping_rem(64) == 0 {
            self.reclaim_dead(alive);
        }
        if let Some(id) = self.claim(parent, true) {
            return Some(id);
        }
        if let Some(id) = self.claim(parent, false) {
            return Some(id);
        }
        let reclaimed = self.reclaim_dead(alive);
        if reclaimed > 0 {
            line_util_log::debug!(
                reclaimed:% = reclaimed;
                "pidns: reclaimed dead namespace slots"
            );
            if let Some(id) = self.claim(parent, false) {
                return Some(id);
            }
        }
        line_util_log::warn!(
            max_namespaces:% = MAX_NAMESPACES, max_members:% = MAX_MEMBERS;
            "pidns: no free namespace slot -- clone(CLONE_NEWPID) refused with EAGAIN"
        );
        None
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "the slot index is below MAX_NAMESPACES, far under u32::MAX"
    )]
    fn claim(&self, parent: u32, skip_referenced: bool) -> Option<u32> {
        for (index, slot) in self.namespaces.iter().enumerate() {
            if slot.in_use.load(Ordering::Acquire) {
                continue;
            }
            let id = index as u32 + 1;
            if skip_referenced && self.is_referenced(id) {
                continue;
            }
            if slot
                .in_use
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }
            slot.parent.store(parent, Ordering::Release);
            slot.next_pid.store(1, Ordering::Release);
            slot.sealed.store(false, Ordering::Release);
            return Some(id);
        }
        None
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "the slot index is below MAX_NAMESPACES, far under u32::MAX"
    )]
    fn reclaim_dead(&self, alive: &dyn Fn(i32) -> bool) -> usize {
        let mut freed = 0;
        for (index, slot) in self.namespaces.iter().enumerate() {
            if !slot.in_use.load(Ordering::Acquire) || !slot.sealed.load(Ordering::Acquire) {
                continue;
            }
            let id = index as u32 + 1;
            let mut any_live = false;
            for row in &self.members {
                if row.ns_pid.load(Ordering::Acquire) == FREE_PID
                    || row.ns.load(Ordering::Acquire) != id
                {
                    continue;
                }
                let internal = row.internal_pid.load(Ordering::Acquire);
                if internal > 0 && alive(internal) {
                    any_live = true;
                    break;
                }
            }
            if any_live {
                continue;
            }
            for row in &self.members {
                if row.ns_pid.load(Ordering::Acquire) != FREE_PID
                    && row.ns.load(Ordering::Acquire) == id
                {
                    row.internal_pid.store(FREE_PID, Ordering::Release);
                    row.ns.store(INITIAL_NS, Ordering::Release);
                    row.ns_pid.store(FREE_PID, Ordering::Release);
                }
            }
            slot.parent.store(INITIAL_NS, Ordering::Release);
            slot.next_pid.store(1, Ordering::Release);
            slot.sealed.store(false, Ordering::Release);
            if slot
                .in_use
                .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                freed += 1;
            }
        }
        freed
    }

    pub(crate) fn init_exited(&self, ns: u32) {
        for row in &self.members {
            if row.ns.load(Ordering::Acquire) == ns
                && row.ns_pid.load(Ordering::Acquire) != FREE_PID
            {
                row.internal_pid.store(FREE_PID, Ordering::Release);
                row.ns.store(INITIAL_NS, Ordering::Release);
                row.ns_pid.store(FREE_PID, Ordering::Release);
            }
        }
        if !self.is_referenced(ns) {
            let Some(slot) = self.namespace(ns) else {
                return;
            };
            slot.parent.store(INITIAL_NS, Ordering::Release);
            slot.next_pid.store(1, Ordering::Release);
            slot.sealed.store(false, Ordering::Release);
            slot.in_use.store(false, Ordering::Release);
        }
    }

    pub(crate) fn parent_of(&self, ns: u32) -> u32 {
        match self.namespace(ns) {
            Some(slot) => slot.parent.load(Ordering::Acquire),
            None => INITIAL_NS,
        }
    }

    fn is_referenced(&self, ns: u32) -> bool {
        self.members.iter().any(|row| {
            row.ns_pid.load(Ordering::Acquire) != FREE_PID && row.ns.load(Ordering::Acquire) == ns
        })
    }

    pub(crate) fn allocate(&self, ns: u32, internal_pid: i32) -> Option<i32> {
        if internal_pid <= 0 {
            return None;
        }
        let mut current = ns;
        let mut own = None;
        loop {
            let allocated = match self.namespace(current) {
                None => internal_pid,
                Some(slot) => {
                    let pid = slot.next_pid.fetch_add(1, Ordering::AcqRel);
                    if pid <= 0 {
                        line_util_log::warn!(
                            ns:% = current;
                            "pidns: namespace pid counter exhausted"
                        );
                        return None;
                    }
                    if !self.register(pid, current, internal_pid) {
                        line_util_log::warn!(
                            ns:% = current,
                            max_members:% = MAX_MEMBERS;
                            "pidns: member table full -- clone refused with EAGAIN"
                        );
                        return None;
                    }
                    slot.sealed.store(true, Ordering::Release);
                    pid
                }
            };
            if own.is_none() {
                own = Some(allocated);
            }
            let parent = match self.namespace(current) {
                Some(slot) => slot.parent.load(Ordering::Acquire),
                None => break,
            };
            current = parent;
        }
        own.or(Some(internal_pid))
    }

    fn register(&self, ns_pid: i32, ns: u32, internal_pid: i32) -> bool {
        for row in &self.members {
            if row
                .ns_pid
                .compare_exchange(FREE_PID, ns_pid, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }
            row.ns.store(ns, Ordering::Release);
            row.internal_pid.store(internal_pid, Ordering::Release);
            return true;
        }
        false
    }

    pub(crate) fn release(&self, internal_pid: i32) {
        for row in &self.members {
            if row.internal_pid.load(Ordering::Acquire) == internal_pid
                && row.ns_pid.load(Ordering::Acquire) != FREE_PID
            {
                row.internal_pid.store(FREE_PID, Ordering::Release);
                row.ns.store(INITIAL_NS, Ordering::Release);
                row.ns_pid.store(FREE_PID, Ordering::Release);
            }
        }
    }

    pub(crate) fn pid_in(&self, internal_pid: i32, ns: u32) -> Option<i32> {
        if ns == INITIAL_NS {
            return Some(internal_pid);
        }
        self.members.iter().find_map(|row| {
            (row.ns_pid.load(Ordering::Acquire) != FREE_PID
                && row.ns.load(Ordering::Acquire) == ns
                && row.internal_pid.load(Ordering::Acquire) == internal_pid)
                .then(|| row.ns_pid.load(Ordering::Acquire))
        })
    }

    pub(crate) fn translate(&self, ns_pid: i32, ns: u32) -> Option<i32> {
        if ns_pid <= 0 {
            return None;
        }
        if ns == INITIAL_NS {
            return Some(ns_pid);
        }
        self.members.iter().find_map(|row| {
            (row.ns_pid.load(Ordering::Acquire) == ns_pid && row.ns.load(Ordering::Acquire) == ns)
                .then(|| row.internal_pid.load(Ordering::Acquire))
        })
    }
}
