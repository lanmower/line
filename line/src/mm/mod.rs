// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Memory management related functionality

pub mod allocator;
pub mod exception_table;
pub mod linux;

#[cfg(test)]
mod tests;

use core::ops::Range;

use alloc::vec::Vec;
use linux::{
    CreatePagesFlags, MappingError, PageFaultError, PageRange, VmArea, VmFlags, Vmem,
    VmemDuplicateError, VmemPageFaultHandler, VmemProtectError, VmemUnmapError,
};

use crate::{
    Line,
    mm::linux::{NonZeroAddress, NonZeroPageSize, VmemResetError},
    platform::{
        PageManagementProvider, RawConstPointer,
        page_mgmt::{MemoryRegionPermissions, RemapError, SharedRegionCarry},
    },
    sync::{RawSyncPrimitivesProvider, RwLock},
};

/// A page manager to support `mmap`, `munmap`, and etc.
pub struct PageManager<Platform, const ALIGN: usize>
where
    Platform: RawSyncPrimitivesProvider + PageManagementProvider<ALIGN>,
{
    vmem: RwLock<Platform, Vmem<Platform, ALIGN>>,
}

/// The address relocations produced by [`PageManager::duplicate`]: maps each duplicated
/// source-address-space range to the (possibly different) base address it landed at in the
/// destination.
///
/// Used to translate any address captured from the source's address space -- most importantly
/// CPU register state that will be resumed in the new process -- into the corresponding
/// destination address.
pub struct AddressRelocations {
    ranges: Vec<(Range<usize>, usize)>,
    /// Parallel to `ranges`: whether the corresponding range was executable (`VM_EXEC`) in the
    /// SOURCE address space at the moment of duplication. Populated alongside `ranges` in
    /// [`PageManager::duplicate`]; queried via [`Self::is_executable_range`] so a consumer that
    /// must scan destination memory for stale pointers (e.g. a fork-time proactive stack-slot
    /// fixup pass) can exclude code pages the same way it can exclude the heap -- see that
    /// consumer's own doc comment for why blindly scanning-and-rewriting ordinary program data
    /// (as opposed to the narrow, deliberately-bounded set of slots that pass exists to fix) is a
    /// false-positive hazard, which applies with even more severity to a scan that can rewrite
    /// individual bytes of a decoded instruction stream into a privileged or otherwise undefined
    /// opcode.
    executable: Vec<bool>,
    /// Parallel to `ranges`: whether the corresponding range is a *private writable data region*
    /// of the guest -- see [`Self::private_data_ranges`], which this exists to back.
    private_data: Vec<bool>,
    /// Parallel to `ranges`: whether the corresponding range was file-backed (`mmap`ped from a
    /// real file, e.g. an ELF's `PT_LOAD` segment reached via `MAP_PRIVATE`) in the SOURCE address
    /// space at the moment of duplication, as opposed to anonymous. Used together with
    /// `private_data` by [`Self::is_in_destination_heap_range`] to identify "heap-like" memory:
    /// anonymous, private, writable, non-executable, non-stack data the guest's allocator (not the
    /// loader) owns -- see that method's doc comment for why file-backed private data (an ELF's
    /// `.data`/`.got`/`.bss`) must stay excluded from this classification even though it also
    /// satisfies every other `is_private_data_range` condition.
    is_file_backed: Vec<bool>,
    /// Parallel to `ranges`: the SOURCE `VmArea`'s complete raw `VmFlags` bit word at the moment
    /// of duplication.
    ///
    /// `executable`/`private_data`/`is_file_backed` are each derived from this word but are not
    /// jointly sufficient to reconstruct it (`VM_READ`, `VM_GROWSDOWN`, `VM_SHARED` and every
    /// `VM_MAY*` bit are unrecoverable from those three booleans -- see `linux::DuplicatedRangeInfo`'s
    /// doc comment). Carried so that a consumer reconstructing an equivalent address-space
    /// description in ANOTHER process -- [`PageManager::new_adopting_existing_memory`], whose whole
    /// job is bookkeeping that matches memory already physically present at these addresses -- can
    /// restore each region's real flags rather than an approximation of them.
    flags: Vec<u32>,
    /// The source (parent) process's program break at the moment of duplication, i.e. the current
    /// upper bound of its heap (`brk`-allocated) region -- `0` if `set_initial_brk` was never
    /// called (no heap exists yet). By construction (`PageManager::brk`'s `create_pages` call),
    /// the heap VMA's tracked range always ends exactly here, which is what lets
    /// [`Self::heap_range`] identify it precisely rather than by heuristic.
    heap_top: usize,
    /// One `(source_group, dest_base)` pair per non-shared coherent reservation group duplicated
    /// during this call -- the same bookkeeping as `linux::GroupRelocation`, re-exposed here as a
    /// plain tuple so callers outside the `mm` module (currently: a diagnostic, `LINE_DIAG_
    /// PROCESS_FORK_SPAWN`-gated probe in `do_clone` proving out a future process-based `fork()`;
    /// see `scratchpad/jqrepro/FINDINGS.txt` passes 107-110) can read each group's aligned base
    /// without needing `linux`-module visibility. Unlike `ranges` (per individual guest-visible
    /// VMA, frequently a sub-64KB-granularity offset within a shared reservation), each entry here
    /// is independently `VirtualAlloc2`-at-a-forced-address-able -- see `linux::GroupRelocation`'s
    /// doc comment for why that distinction matters.
    group_relocations: Vec<(Range<usize>, usize)>,
}

impl AddressRelocations {
    /// Whether no address was moved, as for a `vfork` child that shares its parent's address space.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Reconstructs an [`AddressRelocations`] from its raw parallel-vector parts.
    ///
    /// Diagnostic-only (pass 122 of `scratchpad/jqrepro/FINDINGS.txt`'s investigation): the real
    /// constructor is [`PageManager::duplicate`], which always runs in the SAME process as its
    /// caller, so the normal thread-based `fork()` path never needs this -- it just moves the
    /// `Self` [`PageManager::duplicate`] already built, by value, into the new thread's closure
    /// (same address space, no serialization). A cross-PROCESS diagnostic child cannot receive
    /// that `Arc<AddressRelocations>` by reference at all (a different process has a different
    /// address space; the pointer is meaningless there), so the parent instead calls
    /// [`Self::serialize_for_diagnostic`] and transmits the resulting text line to the child
    /// through the same stdin pipe `duplicate_stdio_into_child` (in
    /// `line_platform_windows_userland::process_fork`) already proves works for cross-process
    /// data transfer, and the child calls this constructor to rebuild an equivalent object from
    /// the parsed line before calling
    /// [`crate::platform::ForkChildVerificationProvider::begin_fork_child_verification`] with it --
    /// see that module's `LINE_DIAG_PROCESS_FORK_RELOCATIONS` gate for the exact wire format and
    /// the diagnostic that drives both ends.
    ///
    /// `ranges`/`executable`/`private_data`/`is_file_backed` must all be the same length (the
    /// invariant [`Self::is_executable_range`] and friends already rely on); this constructor does
    /// not itself re-validate that beyond what indexing would panic on, since it is only ever
    /// called with data this same module serialized moments earlier.
    #[must_use]
    pub fn from_raw_parts_for_diagnostic(
        ranges: Vec<(Range<usize>, usize)>,
        executable: Vec<bool>,
        private_data: Vec<bool>,
        is_file_backed: Vec<bool>,
        heap_top: usize,
        group_relocations: Vec<(Range<usize>, usize)>,
        flags: Vec<u32>,
    ) -> Self {
        Self {
            ranges,
            executable,
            private_data,
            is_file_backed,
            flags,
            heap_top,
            group_relocations,
        }
    }

    /// The per-range `(range, raw VmFlags bits, is_file_backed)` triples describing the SOURCE
    /// address space's layout, in exactly the shape
    /// [`PageManager::new_adopting_existing_memory`] consumes.
    ///
    /// Ranges are returned in SOURCE coordinates. For the process-based-`fork()` case those are
    /// also the destination's coordinates (the child's reservations are forced to the parent's own
    /// bases, so translation is the identity) -- see that constructor's doc comment.
    #[must_use]
    pub fn vma_layout(&self) -> Vec<(Range<usize>, u32, bool)> {
        self.ranges
            .iter()
            .enumerate()
            .map(|(i, (range, _))| (range.clone(), self.flags[i], self.is_file_backed[i]))
            .collect()
    }

    /// The source process's program break at duplication time -- see the `heap_top` field.
    #[must_use]
    pub fn heap_top(&self) -> usize {
        self.heap_top
    }

    /// Returns a copy of this relocation map with every `dest_base` (both per-range and
    /// per-group) forced to equal its own `source_range.start`, i.e. [`Self::translate`] becomes
    /// the identity function everywhere.
    ///
    /// [`PageManager::duplicate`] always computes `dest_base` for the THREAD-based `fork()` case
    /// (a genuinely separate destination `Vmem` in the SAME OS process, at freshly-chosen
    /// addresses -- see that method's own doc comment on why non-shared regions are relocated in
    /// coherent groups). The cross-process `fork()` mechanism
    /// (`spawn_process_fork_child`/`copy_one_group`, `line_platform_windows_userland`) never
    /// uses those `dest_base` values to place memory -- by design, `copy_one_group` always
    /// `VirtualAllocEx`s and `WriteProcessMemory`s at each group's exact SOURCE address in the
    /// fresh child process (a fresh Windows process has nothing else occupying the parent's own
    /// addresses, so preserving them verbatim is the whole point -- see pass 108/109's design and
    /// pass 144's `FINDINGS.txt` section fixing the analogous bug in the initial register
    /// snapshot). But this SAME `AddressRelocations` object -- with its thread-based-path
    /// `dest_base` values still intact -- is also handed, unmodified, to `fork_verify`'s reactive
    /// single-step healer (`on_single_step`'s "stale CODE pointer" case), which calls
    /// [`Self::translate`] to repair a stale `rip`/`rbp`/data pointer it observes mid-execution.
    /// For a cross-process child, translating through the thread-based `dest_base` produces a
    /// coordinate that was NEVER populated in that child (nothing lives there -- `copy_one_group`
    /// only ever wrote source-coordinate addresses), causing the exact repeating
    /// `STATUS_ACCESS_VIOLATION: EXECUTE/DEP` instruction-fetch fault this method exists to fix
    /// (pass 150 of `scratchpad/jqrepro/FINDINGS.txt`: a source-coordinate `rip` inside group
    /// `0x7feffff40000..0x7fefffff0000` with real `dest_base=0xcf0000` was "healed" to
    /// `0xd5064b = 0xcf0000 + (rip - 0x7feffff40000)`, a fully unmapped address in the child).
    /// The caller building the cross-process child's relocation line (`spawn_cross_process_fork_
    /// child`) applies this transform before serializing, so every consumer downstream of that
    /// wire format -- `fork_verify` included -- sees a `translate()` that is a correct no-op for
    /// this fork mechanism, with zero change to the thread-based path's own `AddressRelocations`
    /// (constructed and used directly, never through this method).
    #[must_use]
    pub fn identity_for_cross_process(&self) -> Self {
        Self {
            ranges: self
                .ranges
                .iter()
                .map(|(range, _)| (range.clone(), range.start))
                .collect(),
            executable: self.executable.clone(),
            private_data: self.private_data.clone(),
            is_file_backed: self.is_file_backed.clone(),
            flags: self.flags.clone(),
            heap_top: self.heap_top,
            group_relocations: self
                .group_relocations
                .iter()
                .map(|(range, _)| (range.clone(), range.start))
                .collect(),
        }
    }

    /// Returns whether this relocation map is an identity mapping produced by
    /// [`Self::identity_for_cross_process`] (or, in principle, any map that happens to translate
    /// every range to itself) -- i.e. whether [`Self::translate`] is the identity function over
    /// every tracked range, so [`Self::is_in_source`] and [`Self::is_in_destination`] cover
    /// exactly the same addresses.
    ///
    /// The THREAD-based `fork()` path's own `AddressRelocations` (built directly by
    /// [`PageManager::duplicate`], never through [`Self::identity_for_cross_process`]) always
    /// relocates every range to a freshly, separately chosen `dest_base`, disjoint from its
    /// `source_range` by construction (see this struct's own "why this cannot produce false
    /// positives" reasoning, mirrored in `fork_verify`'s module doc) -- so this is always `false`
    /// there, `ranges.is_empty()` aside (an empty map is vacuously identity but never arises in
    /// practice: `PageManager::duplicate` always duplicates at least the stack). Existing purely
    /// so a consumer like `fork_verify::on_single_step` can tell whether `is_in_source(rip)` being
    /// true is a rare, meaningful "stale pre-fork pointer" signal (thread-based path) or the
    /// expected, unconditional state of essentially all guest code (cross-process/identity path,
    /// where source and destination are, by design, the SAME address range) -- see
    /// `scratchpad/jqrepro/FINDINGS.txt` pass 152 for why that distinction matters.
    #[must_use]
    pub fn is_identity(&self) -> bool {
        self.ranges
            .iter()
            .all(|(range, dest_base)| *dest_base == range.start)
            && self
                .group_relocations
                .iter()
                .all(|(range, dest_base)| *dest_base == range.start)
    }

    /// Serializes this object's raw fields into a single newline-free text line, the inverse of
    /// [`Self::from_raw_parts_for_diagnostic`].
    ///
    /// Diagnostic-only (pass 122, see that constructor's doc comment for the full cross-process
    /// motivation). Format, chosen for simplicity over compactness since this is a diagnostic-only,
    /// small-cardinality (a handful of VMAs per process in every repro this investigation has run)
    /// data path, not a hot one: semicolon-separated top-level fields, comma-separated within a
    /// field, one line total (so the receiving end's existing newline-delimited pipe-read loop --
    /// see `duplicate_stdio_into_child`'s sibling in `process_fork.rs` -- needs no changes):
    ///
    /// `heap_top;range_count;r0_start,r0_end,r0_dest,r0_exec,r0_priv,r0_filebacked,r0_flags;...;
    /// group_count;g0_start,g0_end,g0_dest;...`
    ///
    /// `r*_flags` is the source `VmArea`'s raw `VmFlags` bit word (see the `flags` field), added
    /// in pass 137 for [`PageManager::new_adopting_existing_memory`]'s benefit. Both ends of this
    /// wire format are always the SAME binary (the diagnostic child is a re-exec of
    /// `current_exe()`), so this is a synchronized-by-construction format change, not a
    /// compatibility break with any persisted or independently-versioned reader.
    ///
    /// `bool` fields serialize as `1`/`0`. Every numeric field is a plain decimal `usize`/`u64` --
    /// addresses in this investigation's repros are always well within `u64` range, and a
    /// diagnostic-only text format prioritizes being trivially greppable in a `LINE_VEH_TRACE`
    /// log over binary compactness.
    #[must_use]
    pub fn serialize_for_diagnostic(&self) -> alloc::string::String {
        use alloc::string::String;
        use core::fmt::Write as _;

        let mut out = String::new();
        let _ = write!(out, "{};{}", self.heap_top, self.ranges.len());
        for (i, (range, dest_base)) in self.ranges.iter().enumerate() {
            let _ = write!(
                out,
                ";{},{},{},{},{},{},{}",
                range.start,
                range.end,
                dest_base,
                u8::from(self.executable[i]),
                u8::from(self.private_data[i]),
                u8::from(self.is_file_backed[i]),
                self.flags[i],
            );
        }
        let _ = write!(out, ";{}", self.group_relocations.len());
        for (range, dest_base) in &self.group_relocations {
            let _ = write!(out, ";{},{},{}", range.start, range.end, dest_base);
        }
        out
    }

    /// Parses a line produced by [`Self::serialize_for_diagnostic`] back into an
    /// [`AddressRelocations`]. Diagnostic-only (pass 122); returns `None` on any malformed input
    /// rather than panicking, since this parses data that crossed a process boundary over a pipe --
    /// a transmission glitch or a stale/mismatched sender must degrade to "no relocations
    /// available" (the pass-121 status quo), never a crash in the child being diagnosed.
    #[must_use]
    pub fn deserialize_for_diagnostic(line: &str) -> Option<Self> {
        let mut parts = line.trim().split(';');
        let heap_top: usize = parts.next()?.parse().ok()?;
        let range_count: usize = parts.next()?.parse().ok()?;
        let mut ranges = Vec::with_capacity(range_count);
        let mut executable = Vec::with_capacity(range_count);
        let mut private_data = Vec::with_capacity(range_count);
        let mut is_file_backed = Vec::with_capacity(range_count);
        let mut flags = Vec::with_capacity(range_count);
        for _ in 0..range_count {
            let field = parts.next()?;
            let mut f = field.split(',');
            let start: usize = f.next()?.parse().ok()?;
            let end: usize = f.next()?.parse().ok()?;
            let dest_base: usize = f.next()?.parse().ok()?;
            let exec: u8 = f.next()?.parse().ok()?;
            let priv_: u8 = f.next()?.parse().ok()?;
            let file_backed: u8 = f.next()?.parse().ok()?;
            let flag_bits: u32 = f.next()?.parse().ok()?;
            if f.next().is_some() {
                return None;
            }
            ranges.push((start..end, dest_base));
            executable.push(exec != 0);
            private_data.push(priv_ != 0);
            is_file_backed.push(file_backed != 0);
            flags.push(flag_bits);
        }
        let group_count: usize = parts.next()?.parse().ok()?;
        let mut group_relocations = Vec::with_capacity(group_count);
        for _ in 0..group_count {
            let field = parts.next()?;
            let mut f = field.split(',');
            let start: usize = f.next()?.parse().ok()?;
            let end: usize = f.next()?.parse().ok()?;
            let dest_base: usize = f.next()?.parse().ok()?;
            if f.next().is_some() {
                return None;
            }
            group_relocations.push((start..end, dest_base));
        }
        if parts.next().is_some() {
            return None;
        }
        Some(Self::from_raw_parts_for_diagnostic(
            ranges,
            executable,
            private_data,
            is_file_backed,
            heap_top,
            group_relocations,
            flags,
        ))
    }

    /// Translate `addr` (assumed to be a valid address in the source address space at the time
    /// of duplication) into the corresponding address in the destination address space.
    ///
    /// Returns `None` if `addr` does not fall within any duplicated range (e.g. it is 0, or it
    /// points into a `VM_SHARED` mapping that duplication itself would have already rejected, or
    /// it is simply not a pointer at all and happens to not fall in any tracked range).
    #[must_use]
    pub fn translate(&self, addr: usize) -> Option<usize> {
        self.ranges
            .iter()
            .find(|(source_range, _)| source_range.contains(&addr))
            .map(|(source_range, dest_base)| dest_base + (addr - source_range.start))
    }

    /// Returns whether `addr` falls within one of the SOURCE (pre-duplication, i.e. parent)
    /// ranges.
    ///
    /// After `fork()`, the parent's original mappings are never unmapped, so any such address is
    /// still live, mapped host memory in the child's process too -- which is exactly why a stale,
    /// untranslated pointer copied verbatim into the child does not fault the way it would on
    /// real hardware. This predicate is the basis for detecting such stale pointers.
    #[must_use]
    pub fn is_in_source(&self, addr: usize) -> bool {
        self.ranges
            .iter()
            .any(|(source_range, _)| source_range.contains(&addr))
    }

    /// Returns whether `addr` falls within one of the DESTINATION (post-duplication, i.e. child)
    /// ranges.
    #[must_use]
    pub fn is_in_destination(&self, addr: usize) -> bool {
        self.ranges.iter().any(|(source_range, dest_base)| {
            (*dest_base..dest_base + source_range.len()).contains(&addr)
        })
    }

    /// Returns the `(source range, destination base)` pairs, for consumers (such as a platform's
    /// post-`fork()` execution verifier) that need to hold onto a snapshot of the mapping
    /// independently of this object.
    #[must_use]
    pub fn ranges(&self) -> &[(Range<usize>, usize)] {
        &self.ranges
    }

    /// Returns the `(source reservation-group span, destination group base)` pairs -- see this
    /// struct's `group_relocations` field doc comment for why this is a coarser granularity than
    /// [`Self::ranges`] and who currently consumes it.
    #[must_use]
    pub fn group_relocations(&self) -> &[(Range<usize>, usize)] {
        &self.group_relocations
    }

    /// Returns whether the range at `ranges()[index]` was executable (`VM_EXEC`) in the source
    /// address space at the moment of duplication.
    ///
    /// Panics if `index` is out of bounds for `ranges()` -- the two slices are always the same
    /// length by construction (`PageManager::duplicate` pushes to both in lockstep).
    #[must_use]
    pub fn is_executable_range(&self, index: usize) -> bool {
        self.executable[index]
    }

    /// Folds `ancestor`'s own tracked ranges into `self`, producing a map that transitively
    /// covers every earlier fork generation `ancestor` itself already covered -- the fix for the
    /// nested-fork (fork-of-a-fork) grandparent-generation staleness gap: a grandchild's own
    /// `AddressRelocations` (built fresh by [`PageManager::duplicate`] at ITS fork call) only
    /// knows about its immediate parent's current address space, with no visibility into
    /// generations the parent inherited from ITS OWN parent in turn. `self` is the map this
    /// fork's own `duplicate()` call just produced (child-relative-to-parent); `ancestor` is the
    /// PARENT's own currently-active relocation map (parent-relative-to-grandparent, and so on
    /// transitively -- already folded by this SAME method when the parent's own fork happened, if
    /// the parent was itself a fork descendant under verification).
    ///
    /// Each `ancestor` range is carried forward one of two ways:
    /// - If its `dest_base` (the address it lives at IN THE PARENT, which is also where it lives
    ///   in the freshly-forked child right up until this fork's own duplication may have moved
    ///   it) falls inside one of `self`'s own SOURCE ranges, that address was itself relocated
    ///   again by this fork -- translate it through `self` so the ancestor's entry ends up
    ///   pointing at its CURRENT destination in the new child, not a now-stale mid-generation one.
    /// - Otherwise that ancestor-owned memory was untouched by this specific fork (it is not part
    ///   of what `duplicate()` just relocated) and is still valid at its old translated location
    ///   -- appended as-is.
    ///
    /// A range translated through `self` this way keeps its ORIGINAL (oldest-known) source range
    /// and its now-current destination base, so `is_in_source`/`translate` continue to recognize
    /// the value in whatever ancestor-generation form it might still appear in verbatim, exactly
    /// as they already do for `self`'s own one-generation ranges. All parallel per-range
    /// metadata (`executable`/`private_data`/`is_file_backed`/`flags`) is carried over verbatim
    /// from `ancestor`, preserving the index-alignment invariant `is_executable_range` and
    /// friends depend on. `group_relocations` and `heap_top` are left as `self`'s own (the
    /// current fork's own group/heap-top bookkeeping remains authoritative for this generation;
    /// ancestor groups are not currently consumed by any caller that would need them chained).
    #[must_use]
    pub fn merge_ancestor_ranges(mut self, ancestor: &Self) -> Self {
        for (i, (ancestor_source_range, ancestor_dest_base)) in ancestor.ranges.iter().enumerate() {
            let dest_base = self
                .translate(*ancestor_dest_base)
                .unwrap_or(*ancestor_dest_base);
            self.ranges.push((ancestor_source_range.clone(), dest_base));
            self.executable.push(ancestor.executable[i]);
            self.private_data.push(ancestor.private_data[i]);
            self.is_file_backed.push(ancestor.is_file_backed[i]);
            self.flags.push(ancestor.flags[i]);
        }
        self
    }

    /// Returns whether `addr` falls within a DESTINATION range that was executable (`VM_EXEC`) in
    /// the SOURCE address space at the moment of duplication -- i.e. `addr` is inside the child's
    /// own relocated copy of guest code.
    ///
    /// A write landing here is never legitimate guest behavior: ordinary program code does not
    /// self-modify, so any write an instruction's *own* operand computes into this range is itself
    /// evidence of a stale/corrupted address-forming register, exactly the class of bug this
    /// module exists to catch -- distinct from [`Self::is_in_source`], which only catches a write
    /// through an address that is *still untranslated* (literally in a source range); a
    /// corrupted-but-already-"valid"-looking destination address (e.g. off by a small amount from
    /// a genuinely translated one) would slip past that check while still being exactly as
    /// dangerous, since it corrupts the child's own instruction stream instead of the parent's
    /// live state.
    #[must_use]
    pub fn is_in_destination_executable_range(&self, addr: usize) -> bool {
        self.ranges
            .iter()
            .enumerate()
            .any(|(i, (source_range, dest_base))| {
                self.executable[i] && (*dest_base..dest_base + source_range.len()).contains(&addr)
            })
    }

    /// Returns the destination-space range of the source process's heap (`brk`-allocated region)
    /// at the moment of duplication, if it has one (`set_initial_brk` was called and at least one
    /// successful `brk()` growth has happened, so a heap VMA actually exists and was duplicated).
    ///
    /// Identified precisely, not heuristically: `PageManager::brk`'s `create_pages` call always
    /// creates the heap VMA to end exactly at the current program break, so the (unique) tracked
    /// source range whose end equals the program break captured at duplication time -- *is* the
    /// heap, by construction of how that range came to exist. Used by
    /// [`crate`]'s consumers that need to exclude the heap from a broad memory scan (e.g. a
    /// fork-time stale-pointer fixup pass): a `call`-instruction return address, a spilled
    /// register, or a TCB field can never legitimately live in `brk`-allocated memory, so any
    /// pattern-matched "looks like a pointer" value found there is guaranteed to be ordinary
    /// program data (e.g. a shell's stack-string/argv-construction buffer) instead.
    #[must_use]
    pub fn heap_range(&self) -> Option<(Range<usize>, usize)> {
        if self.heap_top == 0 {
            return None;
        }
        self.ranges
            .iter()
            .find(|(source_range, _)| source_range.end == self.heap_top)
            .cloned()
    }

    /// Returns whether `addr` falls within any DESTINATION-space "heap-like" range: the `brk`
    /// heap (see [`Self::heap_range`]) *or* any anonymous (not file-backed), private, writable,
    /// non-executable, non-stack range -- i.e. exactly [`Self::private_data_ranges`]'s
    /// classification minus file-backed regions (an ELF's `.data`/`.got`/`.bss`, reached via
    /// `MAP_PRIVATE` over a file, which must stay eligible for healing below).
    ///
    /// Used by consumers that must exclude heap-like memory from a broad DESTINATION-space memory
    /// scan or heal, for the same reason [`Self::private_data_ranges`] excludes the `brk` heap
    /// from the proactive fork-time fixup pass: it is dominated by live, allocator-managed payload
    /// data (argv copies, strings, arbitrary buffers, allocator metadata) that a scan cannot
    /// distinguish from a genuine stale pointer by inspecting a single 8-byte word's bit pattern
    /// alone. Confirmed live: line's post-`fork()` single-step verifier (`fork_verify`, in
    /// `line_platform_windows_userland`) was found healing a DESTINATION-range heap slot
    /// holding a live argv string's tail bytes during ash's `fork()`-then-`execve()` window,
    /// corrupting the string's NUL terminator -- the same false-positive hazard as the (already
    /// heap-excluded) `.data`/`.bss` fixup pass, just reached through the verifier's indirect-
    /// call/jmp-target healing instead.
    ///
    /// The anonymous-range half of this predicate closes a second, later-discovered instance of
    /// the identical hazard: `heap_range` alone only identifies the single VMA `PageManager::brk`
    /// grows, which is `None` (or excludes everything) for a process whose allocator never calls
    /// `brk` at all -- musl's mallocng, the allocator every repro in this investigation actually
    /// runs under, allocates its slab groups via anonymous `mmap`, not `sbrk`. For such a process
    /// `heap_top == 0`, so the old `heap_range`-only check was a permanent no-op and every one of
    /// mallocng's live slab-group/meta-object allocations was fully exposed to case (3)/(4)
    /// healing -- confirmed live via `python3 -c "import pty; pty.spawn(['/bin/echo','x'])"`
    /// (`os.fork()` under mallocng): a case (3) heal fired on a `call [mem]` target slot
    /// milliseconds before the child crashed in mallocng's own `get_meta` back-link integrity
    /// check (`cmp [rax+0x10],rcx; je +1; hlt`, `rax` holding `0x65`, a small integer -- not a
    /// pointer in either address space -- consistent with a heap-metadata slot having been
    /// overwritten by an unrelated healing write rather than a genuine stale pointer ever having
    /// been there).
    #[must_use]
    pub fn is_in_destination_heap_range(&self, addr: usize) -> bool {
        if self.heap_range().is_some_and(|(source_range, dest_base)| {
            (dest_base..dest_base + source_range.len()).contains(&addr)
        }) {
            return true;
        }
        self.ranges
            .iter()
            .zip(self.private_data.iter().zip(&self.is_file_backed))
            .any(
                |((source_range, dest_base), (is_private_data, is_file_backed))| {
                    *is_private_data
                        && !*is_file_backed
                        && (*dest_base..dest_base + source_range.len()).contains(&addr)
                },
            )
    }

    /// Returns the `(source range, destination base)` pairs of every tracked range classified as
    /// a *private writable data region* of the guest at the moment of duplication: private
    /// (non-`MAP_SHARED`), writable, non-executable, and not the stack -- i.e. a loaded ELF
    /// image's `.data`/`.got`/`.bss`-style segment or an anonymous private mapping, never code,
    /// read-only data, a shared mapping, the stack, or (see `linux::is_private_data_range`'s doc
    /// comment) the `brk` heap. That conjunction (not any inspection of contents) is what makes it
    /// precise enough to scan and rewrite unconditionally, unlike a heuristic whole-region sweep.
    ///
    /// Used by a fork-time fixup pass that must translate stale, untranslated SOURCE-space
    /// pointers a loaded ELF image's `.data`/`.got`/`.bss` segment stored before duplication (e.g.
    /// an `R_X86_64_RELATIVE`/`RELR`-initialized global pointing at another symbol in the same
    /// image) into their DESTINATION equivalents.
    pub fn private_data_ranges(&self) -> impl Iterator<Item = (Range<usize>, usize)> + '_ {
        self.ranges
            .iter()
            .zip(&self.private_data)
            .filter(|(_, is_private)| **is_private)
            .map(|((source_range, dest_base), _)| (source_range.clone(), *dest_base))
    }

    /// Returns the `(source range, destination base)` pairs [`Self::private_data_ranges`] would,
    /// *excluding* any anonymous (non-file-backed) range other than the `brk` heap itself.
    ///
    /// **Not currently used by `fixup_stale_elf_data_pointers`** (tried and reverted three times --
    /// see below). Kept, tested, and documented for a future attempt.
    ///
    /// The first revert (see "Why wiring this into `fixup_stale_elf_data_pointers` was reverted"
    /// below) traded the crash this method fixes for a livelock in `fork_verify`'s reactive
    /// healer, caused by case (2c)/(4) being unable to recognize a stale value reached through
    /// more than one memory load, or through a load followed by pointer arithmetic. That gap was
    /// closed by `fork_verify::LastLoad`, which traces a chain of constant-offset arithmetic
    /// applied to a value read from a tracked slot, not just an exact single-load match.
    ///
    /// Re-attempting the narrowing with that fix in place surfaced a SECOND, independent
    /// soundness gap instead of the livelock: case (2c) was not restricted to call/jmp targets the
    /// way case (3)/(4) are (see that case's own doc comment in `fork_verify.rs`), so on a slot
    /// this narrower scan no longer proactively covers, it could "heal" (mistranslate) an ordinary
    /// non-pointer, non-16-byte-aligned tagged value that merely coincides with a tracked source
    /// range -- observed live producing a bogus, still-misaligned address subsequently passed to
    /// `free()`, tripping its alignment assertion. That gap was closed too: case (2c) now
    /// additionally requires the loaded value to satisfy `fork_verify::MIN_POINTER_ALIGN` (16-byte
    /// alignment, matching every allocation mallocng's own allocator ever hands out) before
    /// healing -- see that constant's doc comment for the full soundness argument.
    ///
    /// A THIRD attempt, with both of those fixes in place, traded the first crash for a genuine,
    /// deterministic, unbounded livelock on a DIFFERENT repro than the first revert's (the pty
    /// smoke test, `python3 -c "import pty; pty.spawn(['/bin/echo','x'])"`): `LINE_VEH_TRACE=1`
    /// showed `rip` cycling through the exact same ~120-instruction sequence forever, never
    /// terminating even after 2+ minutes (the broad sweep lets the identical repro finish in well
    /// under a second). Both the multi-hop chain and the alignment gate are real, sound,
    /// independently verified improvements to case (2c) -- but neither, together or alone, closes
    /// the deeper multi-indirection gap this narrowing exposes: some base pointer this loop
    /// reloads is reached through more indirection (or a different traversal shape entirely) than
    /// one memory-load chain can trace, and the broad sweep's proactive coverage of it is load-
    /// bearing. Landing this narrowing again requires a genuinely deeper reactive trace (not just
    /// one more hop, as the constant-offset chain added) or a different, still-narrower proactive
    /// strategy that keeps covering whatever this loop's base pointer needs.
    ///
    /// [`Self::private_data_ranges`] deliberately includes the `brk` heap alongside a loaded ELF's
    /// `.data`/`.got`/`.bss` -- see that method's doc comment and `fixup_stale_elf_data_pointers`'s
    /// (in `line_shim_linux`) for why: excluding the heap there reopened a real crash where
    /// busybox `ash`'s `brk`-resident file-stack sentinel needed the same proactive translation an
    /// ELF's `.data` segment gets. But `private_data_ranges` also, necessarily, includes every
    /// *other* anonymous private-writable mapping -- in particular every one of an mmap-based
    /// allocator's own slab/arena groups (musl's mallocng allocates this way exclusively; it never
    /// calls `brk` at all). Those are not ELF globals or a `brk`-grown heap: they are dense,
    /// allocator-owned metadata -- bitmasks, size classes, indices -- packed with small integers
    /// that can coincidentally fall inside some *other* tracked range's numeric span (ranges can
    /// be megabytes wide), which `translate`'s range-membership check (not a value-identity check,
    /// despite `private_data_ranges`' doc comment describing it as "precise") then "translates" and
    /// overwrites in place, corrupting live allocator bookkeeping.
    ///
    /// Confirmed live: `python3 -c "import pty; pty.spawn(['/bin/echo','x'])"` (`os.fork()` under
    /// mallocng, which never calls `brk`) crashed deterministically in mallocng's own `get_meta`
    /// back-link integrity check (`cmp [rax+0x10],rcx; je +1; hlt`) moments after `fork()`, with
    /// the checked slot holding a small integer (`0x65`) rather than a pointer in either address
    /// space -- consistent with exactly this class of miscategorized overwrite, not a genuine
    /// stale pointer.
    ///
    /// # Why wiring this into `fixup_stale_elf_data_pointers` was reverted
    ///
    /// Narrowing that pass to use this method DOES eliminate the crash above, but trades it for a
    /// worse failure: a genuine infinite livelock in `fork_verify`'s reactive single-step healer,
    /// observed live on the identical repro -- two instructions (a `Cmp` and a `Movzx`) alternate
    /// forever, `fork_verify`'s case (2b)/(2c) each retrying and (for 2c) attempting to heal the
    /// memory slot the stale register was loaded from, but never converging. The proactive sweep
    /// this method would narrow was, it turns out, ALSO incidentally pre-healing a heap-resident
    /// slot that case (2b)/(2c)'s narrower, single-slot-at-a-time healing cannot reach on its own
    /// (most likely a base pointer reached through more than one level of indirection, or advanced
    /// by pointer arithmetic rather than a single fixed load) -- removing that incidental coverage
    /// exposes a second, previously-latent gap in the reactive healer that a future pass should
    /// close (e.g. extending case (2b)/(2c) to trace back further than one memory load, or a
    /// different proactive strategy that is narrower than a full range sweep but still covers
    /// whatever this loop's base pointer needs) BEFORE re-attempting this narrowing.
    pub fn private_data_ranges_excluding_anonymous_mmap(
        &self,
    ) -> impl Iterator<Item = (Range<usize>, usize)> + '_ {
        let heap_range = self.heap_range();
        self.ranges
            .iter()
            .zip(self.private_data.iter().zip(&self.is_file_backed))
            .filter(
                move |((source_range, dest_base), (is_private, is_file_backed))| {
                    **is_private
                        && (**is_file_backed
                            || heap_range.as_ref().is_some_and(|(hr, hd)| {
                                hr.start == source_range.start
                                    && hr.end == source_range.end
                                    && hd == dest_base
                            }))
                },
            )
            .map(|((source_range, dest_base), _)| (source_range.clone(), *dest_base))
    }
}

impl<Platform, const ALIGN: usize> PageManager<Platform, ALIGN>
where
    Platform: RawSyncPrimitivesProvider + PageManagementProvider<ALIGN>,
{
    /// Create a new `PageManager` instance.
    pub fn new(line: &Line<Platform>) -> Self {
        // Same reason as in `duplicate`: this address space is placed around whatever the host
        // has mapped, and the host keeps mapping memory after the platform was constructed.
        line.x.platform.refresh_reserved_pages();
        let vmem = RwLock::new(linux::Vmem::new(line.x.platform));
        Self { vmem }
    }

    /// Like [`Self::new`], but for the ONE case where that is not enough: a `CLONE_VFORK` child
    /// detaching into its own fresh address space at `execve()` time, via
    /// `detach_pm_for_vfork_execve` in `line_shim_linux`. See
    /// `linux::Vmem::new_for_vfork_execve_detach`'s doc comment for the full bug this closes
    /// (a real, delayed `STATUS_ACCESS_VIOLATION` in a still-live parent whose memory a vfork
    /// child's own `execve` silently overwrote) and why [`Self::new`] alone -- sufficient for
    /// every OTHER caller, including a plain `fork()` child's `execve` -- is not sufficient here.
    ///
    /// `parent_occupied` should be `self`'s own [`Self::tracked_regions`] -- i.e. the OLD
    /// `PageManager` this child is about to detach from -- read and passed BEFORE the swap, while
    /// the ranges it describes are still this same shared, live address space.
    pub fn new_for_vfork_execve_detach(
        line: &Line<Platform>,
        parent_occupied: impl Iterator<Item = Range<usize>>,
    ) -> Self {
        line.x.platform.refresh_reserved_pages();
        let vmem = RwLock::new(linux::Vmem::new_for_vfork_execve_detach(
            line.x.platform,
            parent_occupied,
        ));
        Self { vmem }
    }

    /// Create a `PageManager` whose guest-tracked address space ADOPTS memory that already exists,
    /// at exactly these addresses, in the CURRENT process -- allocating, reserving, committing and
    /// copying nothing.
    ///
    /// This is the process-based-`fork()` counterpart to [`Self::new`] (which starts empty and is
    /// grown by a real ELF load plus the guest's own `mmap`/`brk` calls) and to [`Self::duplicate`]
    /// (which allocates and copies every destination page itself, within a single host process).
    /// A process-based-fork child's guest memory is already fully populated at the parent's own
    /// addresses before any `PageManager` exists there at all, so what it needs is bookkeeping that
    /// DESCRIBES that layout, not machinery that recreates it -- see
    /// `linux::Vmem::new_adopting_existing_memory`'s doc comment for the full rationale and for why
    /// the platform's `reserved_pages()` must deliberately not be folded in here.
    ///
    /// `regions` is `(range, raw VmFlags bits, is_file_backed)` per already-present region, in this
    /// process's own coordinates -- exactly what [`AddressRelocations::vma_layout`] returns (the
    /// process-fork case's source-to-destination translation being the identity). `brk` is the
    /// parent's program break, i.e. [`AddressRelocations::heap_top`].
    ///
    /// Returns the `PageManager` plus `(regions adopted, of which VM_SHARED)`; a `VM_SHARED`
    /// region is adopted with its flags but WITHOUT a usable platform shared-memory handle (the
    /// parent's handle is meaningless in this process), so a caller should surface a non-zero
    /// second count rather than treat such a region as fully reconstructed.
    ///
    /// `group_spans` is the set of coarser, 64KiB-rounded reservation-group spans the CALLER
    /// actually reserved+committed real host memory for (Windows cross-process fork only --
    /// `line_platform_windows_userland::process_fork`'s `copy_one_group`/`reserve_group_lazy`;
    /// empty for a real, native-`fork()`-COW adoption, which has no such rounding at all). Each
    /// span may extend up to 65535 bytes past its own real, page-granular guest VMAs on either
    /// side -- alignment padding `regions` has no entry for at all, since `regions` is real,
    /// per-VMA guest layout with no notion of the coarser group rounding. Recorded here as
    /// `VmFlags::VM_OWN_FORK_PADDING` placeholders so this process's own later guest `mmap()`
    /// bookkeeping never mistakes that real, already-committed host memory for free address
    /// space -- see `linux::Vmem::new_adopting_existing_memory`'s own doc comment for the full
    /// bug this closes (found live investigating the `LINE_LAZY_FORK_COMMIT=1` subshell
    /// crash).
    pub fn new_adopting_existing_memory(
        line: &Line<Platform>,
        regions: impl Iterator<Item = (Range<usize>, u32, bool)>,
        brk: usize,
        group_spans: impl Iterator<Item = Range<usize>>,
    ) -> (Self, usize, usize) {
        let (vmem, adopted, shared) =
            linux::Vmem::new_adopting_existing_memory(line.x.platform, regions, brk, group_spans);
        (
            Self {
                vmem: RwLock::new(vmem),
            },
            adopted,
            shared,
        )
    }

    /// [`Self::new_adopting_existing_memory`] for a child that inherited the parent's address
    /// space natively: every region, `PROT_NONE` reservations and shared mappings included, is
    /// tracked because each really exists in the child.
    pub fn new_adopting_inherited_memory(
        line: &Line<Platform>,
        regions: impl Iterator<Item = (Range<usize>, u32, bool)>,
        brk: usize,
        group_spans: impl Iterator<Item = Range<usize>>,
    ) -> (Self, usize, usize) {
        let (vmem, adopted, shared) =
            linux::Vmem::new_adopting_inherited_memory(line.x.platform, regions, brk, group_spans);
        (
            Self {
                vmem: RwLock::new(vmem),
            },
            adopted,
            shared,
        )
    }

    /// The number of guest regions currently tracked, and the current program break -- a cheap
    /// read-only summary for a caller that needs to verify a reconstructed address-space
    /// description matches the one it was built from (see
    /// [`Self::new_adopting_existing_memory`]).
    #[must_use]
    pub fn tracked_region_summary(&self) -> (usize, usize) {
        let vmem = self.vmem.read();
        (vmem.iter().count(), vmem.brk)
    }

    /// Every tracked guest region as `(range, raw VmFlags bits, is_file_backed)`, in ascending
    /// address order -- the exact shape [`Self::new_adopting_existing_memory`] consumes, so a
    /// caller can compare a reconstructed `PageManager` against the layout data it was built from
    /// region by region rather than only by count.
    #[must_use]
    pub fn tracked_regions(&self) -> Vec<(Range<usize>, u32, bool)> {
        self.vmem
            .read()
            .iter()
            .map(|(r, vma)| (r.clone(), vma.flags().bits(), vma.is_file_backed()))
            .collect()
    }

    /// Create a new `PageManager` for the same `Platform`, whose guest-tracked address space is
    /// an eager, independent copy of `self`'s current guest-tracked address space.
    ///
    /// This is the `fork()` primitive: intended to be called once, at the point a child process
    /// is created, with the parent's `PageManager`. Writes made through the returned
    /// `PageManager` (or through `self`) after this call do not affect the other.
    ///
    /// Also returns a [`AddressRelocations`], since the destination generally CANNOT be given
    /// the same addresses as the source (the platform may already have the source's addresses
    /// committed for its own use, e.g. on Windows) -- the caller MUST use it to translate any
    /// address captured from the source's address space (most importantly, CPU register state
    /// like `rsp`/`rbp` that will be resumed in the new process) into the corresponding
    /// destination address before using it, or the child will resume with dangling pointers into
    /// memory it does not own.
    ///
    /// # Errors
    ///
    /// Returns [`VmemDuplicateError`] if any tracked mapping cannot be duplicated -- in
    /// particular, a `VM_SHARED` mapping currently always fails this way.
    ///
    /// # Safety
    ///
    /// The caller must ensure no other code is concurrently mutating memory tracked by `self`
    /// for the duration of this call (e.g. other threads of the same process must be stopped).
    pub unsafe fn duplicate(
        &self,
        line: &Line<Platform>,
    ) -> Result<(Self, AddressRelocations), VmemDuplicateError> {
        let source_vmem = self.vmem.read();
        let heap_top = source_vmem.brk;
        // The host's own mappings are what the destination must be placed around, and they are
        // not fixed: on Linux the `--gui` presenter loads a Vulkan driver and spawns worker
        // threads long after this provider was constructed. Reading them once at startup let a
        // forked child's address space land on top of live host memory, which showed up as the
        // child's heap being corrupted from underneath it -- glibc's own
        // `malloc.c:2601 (sysmalloc): assertion failed` in a `dbus-daemon` forked under `--gui`,
        // and not once in the identical run without it.
        //
        // The destination `Vmem` used to be built with the PARENT's own live ranges excluded
        // from the platform's reserved set (`Vmem::new_excluding`), on the reasoning that the
        // child was going to claim those exact addresses as its own copy. It does not, and
        // cannot: the copy is placed wherever the platform finds room (this function's own
        // group placement, below). What the exclusion did instead was leave the child believing
        // the parent's live memory was free, so after the child's own `execve` its new image
        // could be loaded straight on top of it. See `Vmem::new`'s own doc comment.
        line.x.platform.refresh_reserved_pages();
        let mut dest_vmem = linux::Vmem::new(line.x.platform);
        let linux::DuplicateOutcome {
            relocations,
            group_relocations,
        } = unsafe { source_vmem.duplicate(&mut dest_vmem) }?;
        let mut ranges = Vec::with_capacity(relocations.len());
        let mut executable = Vec::with_capacity(relocations.len());
        let mut private_data = Vec::with_capacity(relocations.len());
        let mut is_file_backed = Vec::with_capacity(relocations.len());
        let mut flags = Vec::with_capacity(relocations.len());
        for (range, dest_base, is_executable, is_private_data, was_file_backed, flag_bits) in
            relocations
        {
            ranges.push((range, dest_base));
            executable.push(is_executable);
            private_data.push(is_private_data);
            is_file_backed.push(was_file_backed);
            flags.push(flag_bits);
        }
        // Re-exposed as a plain tuple (see `AddressRelocations::group_relocations`'s doc
        // comment) -- consumed only by the `LINE_DIAG_PROCESS_FORK_SPAWN`-gated diagnostic in
        // `do_clone`, not by today's same-host-process fork path itself.
        let group_relocations = group_relocations
            .into_iter()
            .map(|g| (g.source_group, g.dest_base))
            .collect();
        Ok((
            Self {
                vmem: RwLock::new(dest_vmem),
            },
            AddressRelocations {
                ranges,
                executable,
                private_data,
                is_file_backed,
                flags,
                heap_top,
                group_relocations,
            },
        ))
    }

    /// Create a mapping with the given flags.
    ///
    /// `suggested_new_address` is the hint address for where to create the pages if it is not `None`.
    /// Otherwise, let the kernel choose an available memory region.
    ///
    /// `length` is the size of the pages to be created.
    ///
    /// Set `flags` to control options such as fixed address, stack, and populate pages.
    ///
    /// `op` is a callback for caller to initialize the created pages.
    ///
    /// `before_perms` and `after_perms` are the permissions to set before and after the call to `op`.
    ///
    /// # Safety
    ///
    /// Note that if the suggested address is given and [`CreatePagesFlags::FIXED_ADDR`] is set,
    /// the kernel uses it directly without checking if it is available, causing overlapping
    /// mappings to be unmapped. Caller must ensure any overlapping mappings are not used by any other.
    ///
    /// Also, caller must ensure flags are set correctly.
    unsafe fn create_pages<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        before_perms: MemoryRegionPermissions,
        after_perms: MemoryRegionPermissions,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        let addr = {
            let mut vmem = self.vmem.write();
            unsafe { vmem.create_pages(suggested_address, length, flags, before_perms) }?
        };
        // call the user function with the pages
        // Note `op` may trigger page fault handler which requires write lock to `vmem`.
        if let Err(e) = op(addr) {
            // remove the mapping if the user function fails
            let mut vmem = self.vmem.write();
            unsafe {
                vmem.remove_mapping(
                    PageRange::new(addr.as_usize(), addr.as_usize() + length.as_usize()).unwrap(),
                )
            }
            .unwrap();
            return Err(e);
        }
        if before_perms != after_perms {
            let range =
                PageRange::new(addr.as_usize(), addr.as_usize() + length.as_usize()).unwrap();
            // `protect` should succeed, as we just created the mapping.
            let mut vmem = self.vmem.write();
            unsafe { vmem.protect_mapping(range, after_perms, "create_mapping") }
                .expect("failed to protect mapping");
        }
        Ok(addr)
    }

    /// Create readable and executable pages.
    ///
    /// `suggested_address` is the hint address for where to create the pages if it is not `None`.
    /// Otherwise, let the kernel choose an available memory region.
    ///
    /// `length` is the size of the pages to be created.
    ///
    /// Set `flags` to control options such as fixed address, stack, and populate pages.
    ///
    /// `op` is a callback for caller to initialize the created pages.
    ///
    /// # Safety
    ///
    /// If the suggested start address is given (i.e., not zero) and `fixed_addr` is set to `true`,
    /// the kernel uses it directly without checking if it is available, causing overlapping
    /// mappings to be unmapped. Caller must ensure any overlapping mappings are not used by any other.
    pub unsafe fn create_executable_pages<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        unsafe {
            self.create_pages(
                suggested_address,
                length,
                flags,
                // create READ | WRITE pages (as `op` may need to write to them, e.g., fill in the code)
                MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE,
                // keep READ, turn off WRITE and turn on EXEC
                MemoryRegionPermissions::READ | MemoryRegionPermissions::EXEC,
                op,
            )
        }
    }

    /// Create readable and writable pages.
    ///
    /// `suggested_address` is the hint address for where to create the pages if it is not `None`.
    /// Otherwise, let the kernel choose an available memory region.
    ///
    /// `length` is the size of the pages to be created.
    ///
    /// Set `flags` to control options such as fixed address, stack, and populate pages.
    ///
    /// `op` is a callback for caller to initialize the created pages.
    ///
    /// # Safety
    ///
    /// If the suggested start address is given (i.e., not zero) and `fixed_addr` is set to `true`,
    /// the kernel uses it directly without checking if it is available, causing overlapping
    /// mappings to be unmapped. Caller must ensure any overlapping mappings are not used by any other.
    pub unsafe fn create_writable_pages<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        let perms = MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE;
        unsafe { self.create_pages(suggested_address, length, flags, perms, perms, op) }
    }

    /// Every `VM_SHARED` mapping this address space holds, described well enough for a fork child
    /// on another host process to attach to the SAME object.
    ///
    /// This is the parent half of carrying a real shared mapping across a cross-process `fork()`.
    /// Hand the result to `Platform::export_fork_shared_regions` immediately before the spawn;
    /// the child's own `PageManager::new_adopting_existing_memory` picks it up from there. A
    /// mapping whose object has no host-wide name is simply absent from the list: it cannot be
    /// reconstructed elsewhere, and the child reports it as unrestorable rather than quietly
    /// mapping a private copy of it.
    #[must_use]
    pub fn shared_region_carry(&self) -> Vec<SharedRegionCarry> {
        self.vmem.read().shared_region_carry()
    }

    /// Map an already-existing shared-memory handle (from a prior real allocation this platform
    /// made, e.g. a device emulation layer's own backing storage for a virtual resource) into a
    /// second, independent address range in this same address space -- read-write, no
    /// content-initializing `op` callback, since the pages already hold real, meaningful content
    /// from whichever earlier allocation created the handle.
    ///
    /// See `crate::mm::linux::Vmem::map_existing_shared_pages`'s doc comment for the exact
    /// scenario this exists for and how it differs from [`Self::create_writable_pages`] (which
    /// always mints a brand-new handle rather than re-exposing an existing one).
    ///
    /// # Safety
    ///
    /// Same contract as [`Self::create_writable_pages`]: if the suggested start address is given
    /// and `fixed_addr` is set in `flags`, the caller must ensure any overlapping mappings are
    /// not used by anyone else.
    pub unsafe fn map_existing_shared_pages(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        shared_handle: Platform::SharedMemoryHandle,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError> {
        let perms = MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE;
        let mut vmem = self.vmem.write();
        unsafe {
            vmem.map_existing_shared_pages(suggested_address, length, flags, perms, shared_handle)
        }
    }

    /// Map a shared-memory object read-only as a guest `MAP_PRIVATE` file mapping: one object
    /// serves every process that maps the same large file, and the view is copy-on-write, so this
    /// process can later `mprotect` it writable and write privately (see
    /// [`Self::map_existing_shared_pages`] for the genuinely shared, writable counterpart).
    ///
    /// # Safety
    ///
    /// Same contract as [`Self::map_existing_shared_pages`].
    pub unsafe fn map_existing_shared_pages_file_private_cow(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        shared_handle: Platform::SharedMemoryHandle,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError> {
        let mut vmem = self.vmem.write();
        unsafe {
            vmem.map_existing_shared_pages_file_private_cow(
                suggested_address,
                length,
                flags,
                shared_handle,
            )
        }
    }

    /// Create read-only pages.
    ///
    /// `suggested_address` is the hint address for where to create the pages if it is not `None`.
    /// Otherwise, let the kernel choose an available memory region.
    ///
    /// `length` is the size of the pages to be created.
    ///
    /// Set `flags` to control options such as fixed address, stack, and populate pages.
    ///
    /// `op` is a callback for caller to initialize the created pages.
    ///
    /// # Safety
    ///
    /// If the suggested start address is given (i.e., not zero) and `fixed_addr` is set to `true`,
    /// the kernel uses it directly without checking if it is available, causing overlapping
    /// mappings to be unmapped. Caller must ensure any overlapping mappings are not used by any other.
    pub unsafe fn create_readable_pages<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        unsafe {
            self.create_pages(
                suggested_address,
                length,
                flags,
                // create READ | WRITE pages (as `op` may need to write to them, e.g., fill in the data)
                MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE,
                // keep READ, turn off WRITE
                MemoryRegionPermissions::READ,
                op,
            )
        }
    }

    /// Create inaccessible pages.
    ///
    /// `suggested_address` is the hint address for where to create the pages if it is not `None`.
    /// Otherwise, let the kernel choose an available memory region.
    ///
    /// `length` is the size of the pages to be created.
    ///
    /// Set `flags` to control options such as fixed address, stack, and populate pages.
    ///
    /// `op` is a callback for caller to initialize the created pages.
    ///
    /// # Safety
    ///
    /// If the suggested start address is given (i.e., not zero) and `fixed_addr` is set to `true`,
    /// the kernel uses it directly without checking if it is available, causing overlapping
    /// mappings to be unmapped. Caller must ensure any overlapping mappings are not used by any other.
    pub unsafe fn create_inaccessible_pages<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        unsafe {
            self.create_pages(
                suggested_address,
                length,
                flags,
                MemoryRegionPermissions::empty(),
                MemoryRegionPermissions::empty(),
                op,
            )
        }
    }

    /// Create pages with an arbitrary combination of read/write/exec permissions.
    ///
    /// Real `mmap(2)` accepts any combination of `PROT_READ`/`PROT_WRITE`/`PROT_EXEC` -- not just
    /// the four combinations [`create_executable_pages`](Self::create_executable_pages),
    /// [`create_writable_pages`](Self::create_writable_pages),
    /// [`create_readable_pages`](Self::create_readable_pages) and
    /// [`create_inaccessible_pages`](Self::create_inaccessible_pages) each hardcode.
    /// `PROT_READ|PROT_WRITE|PROT_EXEC` in particular is the combination every GTK program asks
    /// for to hold its closure trampolines. Pages are created writable so `op` can populate them,
    /// then protected down to whatever was actually asked for. The one exception is an anonymous
    /// mapping with no permissions at all, which is created inaccessible and never committed --
    /// see the note on `before_perms` in the body.
    ///
    /// `suggested_address` is the hint address for where to create the pages if it is not `None`.
    /// Otherwise, let the kernel choose an available memory region.
    ///
    /// `length` is the size of the pages to be created.
    ///
    /// Set `flags` to control options such as fixed address, stack, and populate pages.
    ///
    /// `op` is a callback for caller to initialize the created pages.
    ///
    /// # Safety
    ///
    /// If the suggested start address is given (i.e., not zero) and `fixed_addr` is set to `true`,
    /// the kernel uses it directly without checking if it is available, causing overlapping
    /// mappings to be unmapped. Caller must ensure any overlapping mappings are not used by any other.
    pub unsafe fn create_pages_with_permissions<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        permissions: MemoryRegionPermissions,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        // A file-backed mapping is populated by `op`, so its pages must be committed and writable
        // while `op` runs even when the guest asked for NO access at all: `mmap(PROT_NONE)` on a
        // large file is a reservation the guest `mprotect`s into use later (the dynamic loader's
        // shape), and the file bytes have to be there by then. Without this, the request reaches
        // the platform with empty permissions, which on the Windows backend reserves the range
        // without committing it, so every write from `op` failed and `mmap()` panicked the whole
        // guest session instead of returning an errno. Anonymous `PROT_NONE` keeps the
        // never-committed path -- there is nothing to populate and a guard reservation must stay
        // free.
        let before_perms = if permissions.is_empty() && !flags.contains(CreatePagesFlags::MAP_FILE)
        {
            MemoryRegionPermissions::empty()
        } else {
            MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE
        };
        unsafe {
            self.create_pages(
                suggested_address,
                length,
                flags,
                before_perms,
                permissions,
                op,
            )
        }
    }

    /// Create stack pages.
    ///
    /// `suggested_address` is the hint address for where to create the pages if it is not `None`.
    /// Otherwise, let the kernel choose an available memory region.
    ///
    /// `length` is the size of the pages to be created.
    ///
    /// Set `flags` to control options such as fixed address, stack, and populate pages.
    ///
    /// # Safety
    ///
    /// If the suggested start address is given (i.e., not zero) and `fixed_addr` is set to `true`,
    /// the kernel uses it directly without checking if it is available, causing overlapping
    /// mappings to be unmapped. Caller must ensure any overlapping mappings are not used by any other.
    pub unsafe fn create_stack_pages(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError> {
        let perms = MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE;
        let flags = CreatePagesFlags::IS_STACK | flags;
        unsafe { self.create_pages(suggested_address, length, flags, perms, perms, |_| Ok(0)) }
    }

    /// Set the initial program break address.
    ///
    /// This function should be called once to set the initial program break,
    /// which is usually the end of the data segment.
    ///
    /// # Panics
    ///
    /// Panics if the initial program break is already set.
    pub fn set_initial_brk(&self, brk: usize) {
        let mut vmem = self.vmem.write();
        assert_eq!(vmem.brk, 0, "initial brk is already set");
        vmem.brk = brk;
    }

    /// Set the program break to the given address.
    ///
    /// Increasing the program break has the effect of allocating memory to the process;
    /// decreasing the break deallocates memory.
    /// Calling `brk` with 0 can be used to find the current location of the program break.
    ///
    /// Note the initial program break is set to zero and the first call to `brk` would set it
    /// to the given address, which is usually the end of the data segment.
    ///
    /// ## Returns
    ///
    /// The program break after the call: the requested address when the change was made, and the
    /// UNCHANGED break when it could not be. Growth that cannot be satisfied is not an error --
    /// real Linux's `brk(2)` returns an address on every path (`SYSCALL_DEFINE1(brk, ...)` falls
    /// through to `out: return origbrk` for each of its failure cases) and never a negative
    /// errno, and glibc's `__brk` relies on exactly that: it stores whatever the syscall returned
    /// into `__curbrk` and only *then* compares it against the address it asked for to decide
    /// whether to report `ENOMEM`. An `Err` here reaches that wrapper as `-12`, which it records
    /// as the process's current break, and every subsequent heap computation runs off that
    /// garbage -- observed as `malloc(): corrupted top size` and an abort in a guest whose only
    /// real problem was a heap with no room above it to grow into.
    ///
    /// # Panics
    ///
    /// Panics if the initial program break is not set yet.
    ///
    /// # Safety
    ///
    /// If shrinking the program break, the caller must ensure that the released memory region is no longer used.
    pub unsafe fn brk(&self, brk: usize) -> Result<usize, MappingError> {
        let mut vmem = self.vmem.write();
        assert_ne!(vmem.brk, 0, "initial brk is not set yet");
        if brk == 0 {
            // Calling `brk` with 0 can be used to find the current location of the program break.
            return Ok(vmem.brk);
        }

        let old_brk = vmem.brk.next_multiple_of(linux::PAGE_SIZE);
        let new_brk = brk.next_multiple_of(linux::PAGE_SIZE);
        if vmem.brk >= brk {
            // Shrink the memory region
            let brk = match unsafe {
                vmem.remove_mapping(
                    PageRange::new(new_brk, old_brk).ok_or(MappingError::UnAligned)?,
                )
            } {
                Ok(()) => {
                    vmem.brk = brk;
                    brk
                }
                Err(_) => {
                    vmem.brk // No change, return the old brk
                }
            };
            return Ok(brk);
        }

        if vmem.overlapping(old_brk..new_brk).next().is_some() {
            return Ok(vmem.brk);
        }
        if let Some(range) = PageRange::<ALIGN>::new(old_brk, new_brk) {
            let (suggested_address, length) = range.start_and_length();
            let perms = MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE;
            let Ok(placed) = (unsafe {
                vmem.create_pages(
                    Some(suggested_address),
                    length,
                    CreatePagesFlags::FIXED_ADDR | CreatePagesFlags::POPULATE_PAGES_IMMEDIATELY,
                    perms,
                )
            }) else {
                return Ok(vmem.brk);
            };
            // `create_pages`'s `FIXED_ADDR` request is `FixedAddressBehavior::Replace`, which the
            // platform is allowed to silently RELOCATE away from the requested address (e.g. when
            // a sibling guest process's live claim occupies the target range -- see
            // `allocate_pages`'s own foreign-claim relocation, added to fix a real cross-process
            // heap-corruption bug live-confirmed via a weston + weston-desktop-shell repro: one
            // thread's heap growth silently landed on and corrupted a DIFFERENT, unrelated
            // thread's already-committed memory). `brk()`'s own contract requires CONTIGUOUS
            // growth from the existing break -- a relocated placement is unusable as heap space
            // (the guest's own allocator tracks a single linear break address, not a scattered set
            // of regions), so silently accepting a relocated placement and reporting success at
            // the ORIGINAL requested address (as this code previously did) leaves the guest
            // believing memory it never actually got is live, heap-immediately-adjacent memory --
            // exactly the same class of silent corruption the foreign-claim check exists to catch,
            // just surfacing here instead of at the allocation site itself. Treat a relocation as
            // an allocation failure: release the misplaced pages and fail the whole `brk()` call
            // rather than accepting it.
            if placed.as_usize() != suggested_address.as_usize() {
                unsafe {
                    vmem.remove_mapping(
                        PageRange::new(placed.as_usize(), placed.as_usize() + length.as_usize())
                            .ok_or(MappingError::UnAligned)?,
                    )
                }
                .ok();
                return Ok(vmem.brk);
            }
        }
        vmem.brk = brk;
        Ok(brk)
    }

    /// Release memory mappings that satisfy the given condition and reset the program break.
    ///
    /// # Safety
    ///
    /// The caller must ensure that the released memory regions are no longer used.
    pub unsafe fn release_memory(
        &self,
        releasable: fn(Range<usize>, VmFlags) -> bool,
    ) -> Result<(), VmemUnmapError> {
        for (r, vma) in self.mappings() {
            if !releasable(r.clone(), vma) {
                continue;
            }
            let mut vmem = self.vmem.write();
            let Some(range) = PageRange::new(r.start, r.end) else {
                return Err(VmemUnmapError::UnAligned);
            };
            unsafe { vmem.remove_mapping(range) }?;
        }

        // reset brk
        let mut vmem = self.vmem.write();
        vmem.brk = 0;

        Ok(())
    }

    /// Expands (or shrinks) an existing memory mapping
    ///
    /// `old_addr` is the old address of the virtual memory block that you want to expand (or shrink).
    ///
    /// `old_size` is the size of the old memory block.
    ///
    /// `new_size` is the new size of the memory block.
    ///
    /// `may_move` indicates whether the memory block can be moved to a new address if there is not sufficient
    /// space to expand the old memory block at its current location.
    ///
    /// ## Returns
    ///
    /// If the operation is successful, it returns the new address of the memory block.
    ///
    /// # Safety
    ///
    /// The caller must ensure that the memory region is no longer used by any other.
    pub unsafe fn remap_pages(
        &self,
        old_addr: Platform::RawMutPointer<u8>,
        old_size: usize,
        new_size: usize,
        may_move: bool,
    ) -> Result<Platform::RawMutPointer<u8>, RemapError> {
        let mut vmem = self.vmem.write();
        let old_range = PageRange::new(old_addr.as_usize(), old_addr.as_usize() + old_size)
            .ok_or(RemapError::Unaligned)?;
        match unsafe {
            vmem.resize_mapping(
                old_range,
                linux::NonZeroPageSize::new(new_size).ok_or(RemapError::Unaligned)?,
            )
        } {
            Ok(()) => Ok(old_addr),
            Err(linux::VmemResizeError::RangeOccupied(_)) => {
                // trying to remap a subset of an existing mapping
                if !may_move {
                    return Err(RemapError::OutOfMemory);
                }
                match unsafe {
                    vmem.move_mappings(
                        old_range,
                        None,
                        NonZeroPageSize::new(new_size).ok_or(RemapError::Unaligned)?,
                    )
                } {
                    Ok(new_addr) => Ok(new_addr),
                    Err(linux::VmemMoveError::OutOfMemory) => Err(RemapError::OutOfMemory),
                    Err(linux::VmemMoveError::UnAligned) => Err(RemapError::Unaligned),
                    Err(linux::VmemMoveError::RemapError(err)) => Err(err),
                }
            }
            Err(linux::VmemResizeError::NotExist(_)) => Err(RemapError::AlreadyUnallocated),
            Err(linux::VmemResizeError::InvalidAddr { .. }) => Err(RemapError::AlreadyAllocated),
            Err(linux::VmemResizeError::OutOfMemory) => Err(RemapError::OutOfMemory),
        }
    }

    /// Remove pages from the mapping.
    ///
    /// # Safety
    ///
    /// The caller must ensure that the memory region is no longer used by any other.
    pub unsafe fn remove_pages(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemUnmapError> {
        let mut vmem = self.vmem.write();
        let start = ptr.as_usize();
        let range = PageRange::new(start, start + len).ok_or(VmemUnmapError::UnAligned)?;
        unsafe { vmem.remove_mapping(range) }
    }

    /// Reset pages without removing its mapping.
    ///
    /// If `anonymous_only` is true and any part of the range is non‑anonymous (i.e., file‑backed),
    /// returns `Err(VmemResetError::FileBacked)`.
    ///
    /// After calling this function, the memory region remains mapped, but its contents are invalidated.
    /// Subsequent accesses to the region will result in repopulating the memory contents, either from
    /// the underlying mapped file (for file-backed mappings, which is supported) or as zero-filled pages
    /// (for anonymous mappings).
    ///
    /// # Safety
    ///
    /// The caller must ensure that the memory contents in the affected region are no longer accessed or
    /// relied upon. Any pointers or references to the previous contents become invalid.
    pub unsafe fn reset_pages(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
        anonymous_only: bool,
    ) -> Result<(), VmemResetError> {
        let mut vmem = self.vmem.write();
        let start = ptr.as_usize();
        let range = PageRange::new(start, start + len).ok_or(VmemResetError::UnAligned)?;
        unsafe { vmem.reset_pages(range, anonymous_only) }
    }

    /// Changes page permissions to an arbitrary combination of read/write/exec.
    ///
    /// This is the general primitive underlying `make_pages_*` -- prefer one of those named
    /// helpers when the desired permission set is one of the common cases they cover. Callers
    /// needing a combination without a named helper (e.g. directly implementing a real Linux
    /// `mprotect(2)`, which accepts any of the 8 legal `PROT_READ`/`PROT_WRITE`/`PROT_EXEC`
    /// combinations, not just the ones with a named helper here) should call this directly.
    ///
    /// # Safety
    ///
    /// The caller must ensure there is no concurrent access to the memory region that the new
    /// permissions would not allow (e.g. no concurrent execute access when narrowing away
    /// `EXEC`, no concurrent write access when narrowing away `WRITE`).
    pub unsafe fn change_page_permissions(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
        new_permissions: MemoryRegionPermissions,
        caller: &'static str,
    ) -> Result<(), VmemProtectError> {
        let mut vmem = self.vmem.write();
        let start = ptr.as_usize();
        let range = PageRange::new(start, start + len)
            .ok_or(VmemProtectError::InvalidRange(start..start + len))?;
        unsafe { vmem.protect_mapping(range, new_permissions, caller) }
    }

    /// Set or clear the `MADV_DONTFORK` advice on a range (see [`VmFlags::VM_DONT_FORK`]).
    ///
    /// This is what `madvise(MADV_DONTFORK)` / `MADV_DOFORK` actually do. The advice is a
    /// property of the VMA rather than of the pages, so unlike `change_page_permissions` this
    /// does not re-protect anything -- it only records whether a later `fork()` should copy the
    /// range into the child.
    ///
    /// # Safety
    ///
    /// The caller must ensure the range is one whose inheritance semantics it owns (an
    /// allocator's own arena, say): marking a region another component expects to find in a child
    /// makes that child's address space differ from what that component assumes.
    pub unsafe fn set_range_dont_fork(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
        dont_fork: bool,
    ) -> Result<(), VmemProtectError> {
        let mut vmem = self.vmem.write();
        let start = ptr.as_usize();
        let range = PageRange::new(start, start + len)
            .ok_or(VmemProtectError::InvalidRange(start..start + len))?;
        let (set, clear) = if dont_fork {
            (linux::VmFlags::VM_DONT_FORK, linux::VmFlags::empty())
        } else {
            (linux::VmFlags::empty(), linux::VmFlags::VM_DONT_FORK)
        };
        vmem.update_range_flags(range, set, clear)
    }

    /// Make pages readable and writable.
    ///
    /// # Safety
    ///
    /// The caller must ensure there is no concurrent `execute` access to the memory region.
    pub unsafe fn make_pages_writable(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemProtectError> {
        // SAFETY: caller upholds this function's own documented precondition (no
        // concurrent `execute` access), which is equal to or stronger than
        // `change_page_permissions`'s precondition.
        unsafe {
            self.change_page_permissions(
                ptr,
                len,
                MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE,
                "make_pages_writable",
            )
        }
    }

    /// Make pages readable and executable.
    ///
    /// # Safety
    ///
    /// The caller must ensure there is no concurrent `write` access to the memory region.
    pub unsafe fn make_pages_executable(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemProtectError> {
        // SAFETY: caller upholds this function's own documented precondition (no
        // concurrent `write` access), which is equal to or stronger than
        // `change_page_permissions`'s precondition.
        unsafe {
            self.change_page_permissions(
                ptr,
                len,
                MemoryRegionPermissions::READ | MemoryRegionPermissions::EXEC,
                "make_pages_executable",
            )
        }
    }

    /// Make pages readable only.
    ///
    /// # Safety
    ///
    /// The caller must ensure there is no concurrent `write/execute` access to the memory region.
    pub unsafe fn make_pages_readable(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemProtectError> {
        // SAFETY: caller upholds this function's own documented precondition (no
        // concurrent `write`/`execute` access), which is equal to or stronger than
        // `change_page_permissions`'s precondition.
        unsafe {
            self.change_page_permissions(
                ptr,
                len,
                MemoryRegionPermissions::READ,
                "make_pages_readable",
            )
        }
    }

    /// Make pages inaccessible.
    ///
    /// # Safety
    ///
    /// The caller must ensure there is no concurrent access to the memory region.
    pub unsafe fn make_pages_inaccessible(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemProtectError> {
        // SAFETY: caller upholds this function's own documented precondition (no
        // concurrent access at all), which is equal to or stronger than
        // `change_page_permissions`'s precondition.
        unsafe {
            self.change_page_permissions(
                ptr,
                len,
                MemoryRegionPermissions::empty(),
                "make_pages_inaccessible",
            )
        }
    }

    /// Make pages readable, writable and executable.
    ///
    /// # Safety
    ///
    /// This operation is inherently dangerous and should be used with extreme caution.
    /// Allowing pages to be both writable and executable can lead to severe security vulnerabilities,
    /// such as code injection attacks or exploitation of memory corruption bugs.
    ///
    /// The caller must ensure the following:
    /// 1. The memory region is only used for legitimate purposes, such as JIT compilation,
    ///    where writable and executable permissions are strictly necessary.
    /// 2. The memory region is properly sanitized and does not contain malicious or unintended code.
    ///
    /// It is highly recommended to minimize the use of this function and to prefer safer alternatives
    /// whenever possible. If this function must be used, ensure that the memory region is locked down
    /// and access is strictly controlled.
    pub unsafe fn make_pages_rwx(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemProtectError> {
        // SAFETY: caller upholds this function's own documented preconditions above
        // (legitimate use, sanitized/controlled memory region), which are equal to
        // or stronger than `change_page_permissions`'s precondition.
        unsafe {
            self.change_page_permissions(
                ptr,
                len,
                MemoryRegionPermissions::READ
                    | MemoryRegionPermissions::WRITE
                    | MemoryRegionPermissions::EXEC,
                "make_pages_rwx",
            )
        }
    }

    /// Register an already-allocated memory region in the VMA tracker.
    ///
    /// This is used when memory has been allocated by some means other than the normal
    /// `create_*_pages` path (e.g., CoW mappings created directly by the platform), so that the
    /// page manager tracks the region for future `mprotect`, `munmap`, etc.
    ///
    /// If `replace` is `true`, any overlapping tracked mappings are evicted from the tracker
    /// (without calling the platform deallocator) before inserting. Otherwise, returns `None`
    /// without registering if the provided `range` overlaps with any existing mapping.
    ///
    /// # Safety
    ///
    /// The `range` must be an already-mapped region with the given `permissions`.
    #[must_use]
    pub unsafe fn register_existing_mapping(
        &self,
        range: PageRange<ALIGN>,
        permissions: MemoryRegionPermissions,
        is_file_backed: bool,
        replace: bool,
        shared: bool,
    ) -> Option<()> {
        let vma = VmArea::new(
            VmFlags::from(permissions) | VmFlags::may_flags_for_mapping(shared, is_file_backed),
            is_file_backed,
        );
        let mut vmem = self.vmem.write();
        if !replace && vmem.overlapping(range.into()).next().is_some() {
            return None;
        }
        vmem.register_existing_mapping_overwrite(range, vma);
        Some(())
    }

    /// Returns all mappings in a vector.
    pub fn mappings(&self) -> Vec<(Range<usize>, VmFlags)> {
        self.vmem
            .read()
            .iter()
            .map(|(r, vma)| (r.start..r.end, vma.flags()))
            .collect()
    }

    /// Get the memory permissions of a given address range.
    ///
    /// `ptr` specifies the start address of the memory range.
    /// `len` specifies the length of the memory range.
    /// This function returns `MemoryRegionPermissions` only if the range is valid.
    /// A memory range is invalid if it contains:
    /// - Unmapped pages
    /// - Memory pages with different permissions
    pub fn get_memory_permissions(
        &self,
        ptr: NonZeroAddress<ALIGN>,
        len: NonZeroPageSize<ALIGN>,
    ) -> Option<MemoryRegionPermissions> {
        let vmem = self.vmem.read();
        let start = ptr.as_usize();
        let end = start + len.as_usize();
        let page_range = PageRange::<ALIGN>::new(start, end)?;
        vmem.get_memory_permissions(page_range)
    }
}

/// If Backend also implements [`VmemPageFaultHandler`], it can handle page faults.
impl<Platform, const ALIGN: usize> PageManager<Platform, ALIGN>
where
    Platform: RawSyncPrimitivesProvider + PageManagementProvider<ALIGN>,
    Platform: VmemPageFaultHandler,
{
    /// Handle page fault at the given address.
    ///
    /// # Safety
    ///
    /// This should only be called from the kernel page fault handler.
    pub unsafe fn handle_page_fault(
        &self,
        fault_addr: usize,
        error_code: u64,
    ) -> Result<(), PageFaultError> {
        let fault_addr = fault_addr & !(ALIGN - 1);
        if !(Platform::TASK_ADDR_MIN..Platform::TASK_ADDR_MAX).contains(&fault_addr) {
            return Err(PageFaultError::AccessError("Invalid address"));
        }

        let mut vmem = self.vmem.write();
        // Find the range closest to the fault address
        let (start, vma) = {
            let (r, vma) = vmem
                .overlapping(fault_addr..Platform::TASK_ADDR_MAX)
                .next()
                .ok_or(PageFaultError::AccessError("no mapping"))?;
            (r.start, *vma)
        };
        if fault_addr < start {
            // address is out of range, test if it is next to a stack
            if !vma.flags().contains(VmFlags::VM_GROWSDOWN) {
                return Err(PageFaultError::AccessError("no mapping"));
            }

            if !vmem
                .overlapping(Platform::TASK_ADDR_MIN..fault_addr)
                .next_back()
                .is_none_or(|(prev_range, prev_vma)| {
                    // Enforce gap between stack and other preceding non-stack mappings.
                    // Either the previous mapping is also a stack mapping w/ some access flags
                    // or the previous mapping is far enough from the fault address
                    (prev_vma.flags().contains(VmFlags::VM_GROWSDOWN)
                        && !(prev_vma.flags() & VmFlags::VM_ACCESS_FLAGS).is_empty())
                        || fault_addr - prev_range.end >= Vmem::<Platform, ALIGN>::STACK_GUARD_GAP
                })
            {
                return Err(PageFaultError::AllocationFailed);
            }
            let Some(range) = PageRange::new(fault_addr, start) else {
                unreachable!()
            };
            if let Err(err) = unsafe {
                vmem.insert_mapping(
                    range,
                    vma,
                    false,
                    crate::platform::page_mgmt::FixedAddressBehavior::NoReplace,
                )
            } {
                unimplemented!("failed to grow stack: {:?}", err)
            }
        }

        if <Platform as VmemPageFaultHandler>::access_error(error_code, vma.flags()) {
            return Err(PageFaultError::AccessError("access error"));
        }

        unsafe {
            vmem.platform
                .handle_page_fault(fault_addr, vma.flags(), error_code)
        }
    }
}

#[cfg(test)]
mod address_relocations_tests {
    use super::AddressRelocations;

    /// Regression coverage for the builtin-then-`execve` argv corruption this investigation
    /// root-caused: `fixup_stale_stack_pointers` (in `line_shim_linux`) must be able to
    /// identify and skip the heap range so its broad "does this 8-byte slot look like a
    /// translatable pointer" scan never touches live guest heap data (e.g. a shell's
    /// `stalloc`-style stack-string arena, confirmed live to live there in one investigated
    /// case) -- `heap_range` is the primitive that makes that possible, so its own
    /// identify-by-construction logic (matching on the tracked range whose end equals the
    /// captured `heap_top`) needs to be correct independent of the full `PageManager::duplicate`
    /// machinery (which cannot be exercised in a plain unit test without a real platform).
    #[test]
    fn heap_range_identifies_the_range_ending_at_heap_top() {
        let relocations = AddressRelocations {
            ranges: alloc::vec![
                // A stack-like range, much larger than the heap, whose end does NOT match
                // heap_top -- must never be mistaken for the heap.
                (0x7000_0000..0x7080_0000, 0x9000_0000),
                // The heap: ends exactly at heap_top, by construction of how PageManager::brk
                // creates it.
                (0x1000_0000..0x1010_0000, 0x2000_0000),
                // A small TCB-like range, also not ending at heap_top.
                (0x8000_0000..0x8000_2000, 0xa000_0000),
            ],
            executable: alloc::vec![false, false, false],
            private_data: alloc::vec![false, true, false],
            is_file_backed: alloc::vec![false, false, false],
            heap_top: 0x1010_0000,
            flags: alloc::vec![],
            group_relocations: alloc::vec![],
        };

        assert_eq!(
            relocations.heap_range(),
            Some((0x1000_0000..0x1010_0000, 0x2000_0000)),
            "must identify the range whose end matches heap_top, not any other range"
        );
    }

    /// `heap_top == 0` means `set_initial_brk` was never called for this process (no heap VMA
    /// exists at all yet) -- `heap_range` must report "no heap" rather than spuriously matching
    /// some unrelated range that happens to end at address 0 (which cannot happen for a real
    /// range, but the explicit early-return must still be exercised, not relied upon by
    /// coincidence).
    #[test]
    fn heap_range_is_none_when_no_heap_exists_yet() {
        let relocations = AddressRelocations {
            ranges: alloc::vec![(0x7000_0000..0x7080_0000, 0x9000_0000)],
            executable: alloc::vec![false],
            private_data: alloc::vec![false],
            is_file_backed: alloc::vec![false],
            heap_top: 0,
            flags: alloc::vec![],
            group_relocations: alloc::vec![],
        };

        assert_eq!(relocations.heap_range(), None);
    }

    /// If no tracked range's end happens to match `heap_top` (should not occur in practice, since
    /// `PageManager::brk` always creates the heap range to end there -- but `heap_range` must
    /// degrade gracefully rather than panicking or matching the wrong range if it ever does, e.g.
    /// a future refactor changing how the heap range is created).
    #[test]
    fn heap_range_is_none_when_no_range_matches_heap_top() {
        let relocations = AddressRelocations {
            ranges: alloc::vec![(0x7000_0000..0x7080_0000, 0x9000_0000)],
            executable: alloc::vec![false],
            private_data: alloc::vec![false],
            is_file_backed: alloc::vec![false],
            heap_top: 0x1234_5678,
            flags: alloc::vec![],
            group_relocations: alloc::vec![],
        };

        assert_eq!(relocations.heap_range(), None);
    }

    /// `private_data_ranges` must return exactly the ranges flagged `true` in the parallel
    /// `private_data` vec (source range and destination base preserved verbatim), in original
    /// order, skipping every non-private-data range (e.g. code, stack, or a shared mapping) --
    /// this is the primitive `fixup_stale_elf_data_pointers` (in `line_shim_linux`) relies on
    /// to scan precisely, so a wrong filter here would either miss a genuine stale pointer or
    /// rewrite a range it must not touch.
    #[test]
    fn private_data_ranges_returns_only_flagged_ranges_in_order() {
        let relocations = AddressRelocations {
            ranges: alloc::vec![
                (0x1000_0000..0x1000_1000, 0x2000_0000), // code: excluded
                (0x1000_1000..0x1000_2000, 0x2000_1000), // .data: included
                (0x7000_0000..0x7080_0000, 0x9000_0000), // stack: excluded
                (0x1000_2000..0x1000_3000, 0x2000_2000), // anon private mapping: included
            ],
            executable: alloc::vec![true, false, false, false],
            private_data: alloc::vec![false, true, false, true],
            // The `.data` segment is file-backed (mmap'd from the ELF); the anon private mapping
            // is not -- see the new `is_in_destination_heap_range` test below, which relies on
            // exactly this distinction.
            is_file_backed: alloc::vec![true, true, false, false],
            heap_top: 0x1000_3000,
            flags: alloc::vec![],
            group_relocations: alloc::vec![],
        };

        let got: alloc::vec::Vec<_> = relocations.private_data_ranges().collect();
        assert_eq!(
            got,
            alloc::vec![
                (0x1000_1000..0x1000_2000, 0x2000_1000),
                (0x1000_2000..0x1000_3000, 0x2000_2000),
            ]
        );
    }

    /// Regression coverage for the mallocng/`os.fork()` `hlt` crash this investigation
    /// root-caused: a process whose allocator never calls `brk` at all (musl's mallocng, which
    /// allocates its slab groups via anonymous `mmap`) has `heap_top == 0`, so `heap_range()`
    /// alone can never identify any range as heap-like -- `is_in_destination_heap_range` must
    /// still recognize an anonymous, private, writable, non-executable range as heap-like via the
    /// `private_data`/`is_file_backed` classification, while continuing to treat a file-backed
    /// private range (an ELF's `.data`/`.got`/`.bss`) as NOT heap-like, since `fork_verify`'s
    /// case (3)/(4) healing must still be able to patch stale GOT/PLT-style pointers living there.
    #[test]
    fn is_in_destination_heap_range_covers_anonymous_private_data_even_without_a_brk_heap() {
        let relocations = AddressRelocations {
            ranges: alloc::vec![
                (0x1000_0000..0x1000_1000, 0x2000_0000), // .data (file-backed): NOT heap-like
                (0x3000_0000..0x3000_2000, 0x4000_0000), // mallocng slab group (anon mmap): heap-like
                (0x7000_0000..0x7080_0000, 0x9000_0000), // stack: NOT heap-like
            ],
            executable: alloc::vec![false, false, false],
            private_data: alloc::vec![true, true, false],
            is_file_backed: alloc::vec![true, false, false],
            heap_top: 0, // mallocng never calls brk: no brk-heap VMA exists at all.
            flags: alloc::vec![],
            group_relocations: alloc::vec![],
        };

        assert!(
            !relocations.is_in_destination_heap_range(0x2000_0500),
            "a file-backed private range (.data/.got/.bss) must stay eligible for healing"
        );
        assert!(
            relocations.is_in_destination_heap_range(0x4000_1000),
            "an anonymous private-writable range must be treated as heap-like even with no brk heap"
        );
        assert!(!relocations.is_in_destination_heap_range(0x9000_0100));
    }

    /// Regression coverage for the same mallocng/`os.fork()` bug from the consuming side:
    /// `private_data_ranges_excluding_anonymous_mmap` must still include a file-backed private
    /// range (ELF `.data`/`.got`/`.bss`, needed for the ordinary RELR/RELATIVE-relocation fixup
    /// case) and the `brk` heap itself (needed for the `ash` file-stack-sentinel case this pass
    /// was originally written for), while excluding every OTHER anonymous private-writable range
    /// -- i.e. an mmap-based allocator's own slab/arena groups, which is what `private_data_ranges`
    /// alone (no exclusion) would still incorrectly sweep.
    #[test]
    fn private_data_ranges_excluding_anonymous_mmap_keeps_brk_heap_and_elf_data_only() {
        let relocations = AddressRelocations {
            ranges: alloc::vec![
                (0x1000_0000..0x1000_1000, 0x2000_0000), // .data (file-backed): included
                (0x1000_3000..0x1000_5000, 0x2000_3000), // brk heap: included
                (0x3000_0000..0x3000_2000, 0x4000_0000), // mallocng slab group (anon, non-brk): excluded
                (0x7000_0000..0x7080_0000, 0x9000_0000), // stack: excluded (not private_data at all)
            ],
            executable: alloc::vec![false, false, false, false],
            private_data: alloc::vec![true, true, true, false],
            is_file_backed: alloc::vec![true, false, false, false],
            heap_top: 0x1000_5000,
            flags: alloc::vec![],
            group_relocations: alloc::vec![],
        };

        let got: alloc::vec::Vec<_> = relocations
            .private_data_ranges_excluding_anonymous_mmap()
            .collect();
        assert_eq!(
            got,
            alloc::vec![
                (0x1000_0000..0x1000_1000, 0x2000_0000),
                (0x1000_3000..0x1000_5000, 0x2000_3000),
            ],
            "must keep the file-backed ELF-data range and the brk heap range, excluding the \
             anonymous non-brk mmap range"
        );
    }
}
