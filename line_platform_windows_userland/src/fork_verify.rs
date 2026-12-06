// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Post-`fork()` execution verification for `fork()`-created child threads.
//!
//! # The problem
//!
//! Line's `fork()` duplicates the parent's guest address space into *fresh, different* host
//! addresses (see [`line::mm::PageManager::duplicate`]) and translates the child's captured
//! CPU registers into the new address space. Raw pointer values that were already sitting in
//! *memory* at the moment of the `fork()`, however, are copied verbatim and are therefore stale
//! in the child:
//!
//! * return addresses the parent's `call` instructions pushed onto the stack,
//! * pointers spilled into stack slots, globals, or heap structures.
//!
//! On real Linux this is harmless: the child gets its own address space at the *same* virtual
//! addresses, so a copied pointer is still correct. Under Line it is not -- and, critically,
//! it does not fault either, because `fork()` only ever *adds* mappings and never unmaps the
//! parent's, so the stale address is still live, mapped, and (for code) executable memory
//! belonging to the *still-running parent*. A child that `ret`s to a stale return address
//! genuinely resumes executing the parent's copy of the code, and any store that code performs
//! relative to that (unrelocated) `rip` -- or through any other stale pointer -- lands directly in
//! the parent's live state, silently corrupting a process that is still running.
//!
//! This is exactly the case the `Vmem::duplicate` doc comment flags as unsupported, and it is
//! reachable in practice: `ash`'s `fork()` -> `forkchild()` cleanup -> `execve()` sequence (i.e.
//! any `sh -c "a; b"`) hits it every time, corrupting the parent's `g_parsefile` and hanging the
//! shell forever.
//!
//! # What this module does
//!
//! It does **not** try to repair *arbitrary* stale pointers. Enumerating every place a stale
//! pointer could surface (code pointers, data pointers, syscall arguments, ...) is unbounded, and
//! guessing the "right" translation for a value that may not even be a pointer introduces
//! corruption of its own -- an earlier, more ambitious repair attempt that also tried to fix up
//! syscall arguments confirmed this the hard way (see `.gm/prd.yml`): the child ultimately
//! executed into invalid code anyway.
//!
//! What it *does* repair is one narrow, fully-bounded case: `line_shim_linux`'s `fork()`
//! handler already translates every CPU register at the instant `fork()` returns
//! (`sys_clone`'s `translate_reg!`) and proactively rewrites the small, deterministic set of
//! stale pointers libc's own post-`fork()` unwind reads back out of the child's stack/TCB before
//! it ever resumes (`fixup_stale_stack_pointers`). This module is what catches the same class of
//! value reached a different way (e.g. copied into a register from a location that proactive pass
//! does not cover, then used or re-spilled by the child's own code) -- from the moment a `fork()`
//! child resumes until it reaches `execve`/`exit`/`exit_group` (after which the parent's addresses
//! are unreachable and the danger is over), the child runs with `EFLAGS.TF` set. On each
//! single-step trap, before the next instruction runs:
//!
//! 1. **Code pointers.** If `rip` itself has landed inside one of the *source* (parent) ranges,
//!    the child is about to execute the parent's code -- almost always a `ret` to a return
//!    address a `call` pushed before `fork()`. Since the source ranges are exactly what
//!    `duplicate()` relocated, `rip` (and `rbp`, equally a live register at this exact trap) is
//!    deterministically translatable the same way any other register is; translate and resume
//!    at the destination address instead of killing.
//! 2. **Data pointers.** Otherwise the instruction at `rip` is decoded (via `iced-x86`), and if
//!    it writes memory, its effective address is computed from the operand plus the live register
//!    values in the trapped context. If that address falls inside a source range, the register(s)
//!    the instruction names as its memory base/index are themselves translated (never a blind
//!    scan of unrelated registers or memory) and the *same* instruction is retried.
//! 3. **Stale pointers reachable through a memory read.** Any instruction with an explicit memory
//!    operand -- not only a `call [mem]`/`jmp [mem]` -- whose effective address is in a
//!    destination range (a slot the child legitimately owns) and whose *stored value* is itself a
//!    stale, untranslated source-range pointer gets that slot healed in place, unconditionally. A
//!    plain load (`mov reg, [slot]`) that stashes the stale value in a register for a *later*
//!    `call reg` is exactly as much of a stale-pointer vector as a direct `call [slot]` -- case (1)
//!    above still eventually catches the resulting stale `rip`, but has no memory operand at that
//!    later instruction to trace back to the slot it came from, so the slot itself never gets
//!    healed and every subsequent read/call through it re-triggers the identical trap. Healing at
//!    the read closes that gap: once the slot holds the correct destination pointer, every later
//!    read through it (a `dtv`/TCB-style field or GOT/PLT entry reread on every call, the common
//!    case, not the exception) is already correct.
//!
//! Every repair only ever substitutes a value already proven translatable via the exact relocation
//! map used for every other register at `fork()` time -- never a guess. If a stale `rip` or
//! effective address is *not* translatable (falls in a source range `duplicate()` never recorded,
//! which should not happen but is not assumed), the child is killed: synthesizing an access
//! violation and letting it flow through the platform's ordinary exception path, so the shim
//! raises a perfectly normal `SIGSEGV` on the child; the child's exit status is recorded and the
//! parent's `wait4()` unblocks as usual.
//!
//! # Why this cannot produce false positives
//!
//! The source ranges are the parent's *pre-`fork()`* mappings, and duplication allocates the
//! child's copies specifically *excluding* them (`Vmem::new_excluding`), so source and destination
//! ranges are disjoint by construction. Consequently:
//!
//! * writes to the child's own relocated stack, `.data`, or heap are in a *destination* range and
//!   are never flagged;
//! * writes to memory the child `mmap`s after the `fork()` are in neither range and are never
//!   flagged;
//! * `rip` inside Line's own syscall trampoline (`call syscall_callback`, which the syscall
//!   rewriter emits in place of every `syscall` instruction) is a *host* address, in neither
//!   range, and is never flagged.
//!
//! The only thing that lands in a source range is an address that was never translated -- which
//! is precisely the bug.
//!
//! # `EFLAGS.TF` lifecycle -- why it must be cleared on every path out of guest mode
//!
//! `TF` is armed only while resuming a verified child (`switch_to_guest`) and is otherwise the
//! exclusive property of this module. Two places matter beyond the obvious single-step handling
//! in [`on_single_step`], because a `#DB` raised while `TF` is live but the current thread is not
//! `is_in_guest` is *unhandled* by [`crate::vectored_exception_handler`] and crashes the whole
//! host process (`STATUS_SINGLE_STEP`, `0x80000004`), not just the child:
//!
//! * When [`vectored_exception_handler`](crate::vectored_exception_handler) redirects a trapped
//!   context into `exception_callback`/`interrupt_callback` (whether for the access violation
//!   this module synthesizes on detection, or for an unrelated genuine exception that happens to
//!   occur mid-verification), `TF` must be cleared from that context first -- control never
//!   returns to [`on_single_step`] to do it once host code starts running.
//! * The syscall rewriter's trampoline reaches `syscall_callback` via an ordinary `call`
//!   instruction executed *as* the guest's single-stepped next instruction, not via the
//!   exception-handler redirect above -- so `TF` is still live in the CPU when `syscall_callback`
//!   starts running, and it clears it itself, first thing, before any other host instruction.

use iced_x86::{Decoder, DecoderOptions, Instruction, OpAccess, OpKind, Register};
use windows_sys::Win32::Foundation as Win32_Foundation;
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_FLOATING_POINT_AMD64, EXCEPTION_RECORD,
};

use crate::TlsState;

std::thread_local! {
    /// This thread's own address-space "generation" counter. Bumped only on THIS thread by
    /// [`end`] (whose only two call paths are `execve`, which replaces the address space wholesale
    /// on this thread, and `exit`/`exit_group`, which terminates this thread -- see `end`'s call
    /// sites in `line_shim_linux::syscalls::process`: `sys_execve`, `sys_exit`,
    /// `sys_exit_group`). Deliberately PER-THREAD, not a single process-wide counter: `fork_verify`
    /// is genuinely concurrent across threads (confirmed live: `ThreadId(6)` and `ThreadId(7)` both
    /// held live, independently-armed maps simultaneously, with `ThreadId(7)` ending at t=1.6344
    /// while `ThreadId(6)` was still legitimately verifying until t=1.7431) -- a global counter
    /// bumped on every `end()` would invalidate a DIFFERENT, still-valid thread's map the instant
    /// any other thread exited or exec'd, turning a rare silent-corruption bug into a frequent
    /// silent-failure-to-heal one.
    ///
    /// [`begin`] stamps the thread's current generation onto [`FORK_VERIFY_EPOCH`] when arming a
    /// map; [`current_map_is_valid`] compares that stamp against this counter's LIVE value.
    static FORK_VERIFY_GENERATION: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };

    /// The [`FORK_VERIFY_GENERATION`] value stamped by the most recent [`begin`] call on this
    /// thread. Compared against this thread's live generation by [`current_map_is_valid`].
    ///
    /// # Why this exists
    ///
    /// `end()`'s `tls.fork_verify.try_borrow_mut()` can find the `RefCell` already borrowed (a
    /// nested fault re-entering the exception handler while an outer `translate_stale_*` healer's
    /// own borrow is still alive) and skip clearing the map, on the documented assumption that the
    /// outer healer's own borrow is about to be dropped and the leftover map is harmless for "one
    /// exception cycle". Live log evidence disproved that: `ThreadId(18)` armed a 92-range map, hit
    /// the SKIPPED-clear path ~183ms later during a DIFFERENT guest process's (`dbus-launch`)
    /// fatal-signal termination, and never appeared in the log again -- the fatal-signal path does
    /// not return through the healer to retry the clear, so the map leaked permanently. Any LATER
    /// access violation on that thread would have found the four `translate_stale_*` healers still
    /// willing to consult that stale map and silently translate through address ranges that no
    /// longer describe anything real, corrupting whatever register or memory slot they touched.
    ///
    /// The generation stamp makes that a detectable, harmless refusal instead: even though the
    /// fatal-signal path never runs the guest's own `sys_exit`/`sys_exit_group`/`sys_execve` (so it
    /// cannot bump `FORK_VERIFY_GENERATION` itself), the SAME thread later being reused/torn down
    /// through one of those paths -- or simply never touching a live map again -- means the stamp
    /// recorded here stops mattering the moment this thread's own generation is next bumped by a
    /// genuine `end()` call for THIS thread. Combined with `current_map_is_valid`'s check, a map
    /// that survives a skipped clear is refused the instant this thread's own next `begin`/`end`
    /// cycle would have invalidated it, rather than being trusted indefinitely.
    static FORK_VERIFY_EPOCH: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };

    /// The PARENT's own `sigreturn_trampoline` address (`0` = none established), stamped by
    /// [`begin`] alongside [`FORK_VERIFY_EPOCH`] and consulted by every `is_in_source(rip)`-gated
    /// healer below (case (1) in [`on_single_step`], and its AV-path counterpart
    /// [`translate_stale_source_rip`]).
    ///
    /// # Why this exists (105th pass)
    ///
    /// This page is a REAL guest mapping (`Task::ensure_sigreturn_trampoline`), always non-`VM_EXEC`,
    /// deliberately unmapped/non-executable so an attempted fetch from it always hardware-faults --
    /// that permanent, unconditional fault is exactly how `LinuxShimEntrypoints::exception`
    /// recognizes "the guest just tried to return from a signal handler" (`line_shim_linux/
    /// src/lib.rs`: `ctx.rip == self.task.sigreturn_trampoline_addr()`). For a cross-process fork
    /// child verified with an IDENTITY relocation map (`AddressRelocations::is_identity`, real for
    /// every `LINE_PROCESS_FORK=1` child -- see `run_thread_with_fork_verification`'s own
    /// pass-143 doc comment), `is_in_source(addr)` is true for essentially every address the child
    /// legitimately owns (source and destination ranges are literally the same by construction), so
    /// without this exclusion the trampoline's own deliberate fault gets "healed" -- `translate()`
    /// on an identity map returns the SAME address, so the healer's translate-and-resume retries
    /// the identical instruction fetch, which faults again, identically, forever, and
    /// `LinuxShimEntrypoints::exception()` never gets a chance to see it. This is the exact same
    /// root cause `lazy_fork_commit::classify_lazy_eligible_groups`'s own "104th pass" trampoline
    /// exclusion fixed for the SEPARATE `lazy_commit_veh` mechanism -- this module has its own,
    /// independent `is_in_source`/AV-path healing that needed the identical exclusion, live-
    /// confirmed still crashing (`rip=translated_rip=0x7feffffef000`, "AV-path stale rip livelock
    /// detected") on a fresh build that already carried the 104th-pass lazy-commit fix, proving the
    /// two mechanisms are independent and both needed their own fix.
    static FORK_VERIFY_SIGRETURN_TRAMPOLINE: core::cell::Cell<usize> =
        const { core::cell::Cell::new(0) };
}

/// Whether `addr` is this thread's currently-armed sigreturn trampoline address (never `0`, which
/// is the "none established" sentinel and must never match). See
/// [`FORK_VERIFY_SIGRETURN_TRAMPOLINE`]'s own doc comment for the full root-cause argument this
/// exists to guard against.
fn is_sigreturn_trampoline(addr: usize) -> bool {
    addr != 0 && FORK_VERIFY_SIGRETURN_TRAMPOLINE.with(core::cell::Cell::get) == addr
}

/// Returns `true` iff `tls.fork_verify`'s currently-armed map (if any) was stamped with THIS
/// THREAD's generation still current -- i.e. no `execve`/task-termination [`end`] has run on this
/// same thread since its own [`begin`]. The four AV-path `translate_stale_*` healers must call this
/// before applying any translation from a borrowed map: a `false` result means the map is
/// known-stale (left behind by `end()`'s `try_borrow_mut` skip path) and must be treated as "not
/// handled" rather than trusted, converting what would otherwise be a silent corrupting translation
/// into a logged, harmless refusal. Deliberately per-thread (see [`FORK_VERIFY_GENERATION`]'s doc
/// comment) so one thread's own `execve`/exit never invalidates a different, still-verifying
/// thread's perfectly valid map.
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

/// The x86 `EFLAGS.TF` (trap flag) bit: when set, the CPU raises `#DB` after every instruction.
///
/// This bit is owned exclusively by this module. It is masked out of every guest-visible eflags
/// value (`line_common_linux::arch::SAFE_USER_EFLAGS` omits it, and `save_guest_context` clears
/// it), so a guest can never observe or arm it, and it can never survive into a context resumed
/// after verification has ended.
pub(crate) const EFLAGS_TF: usize = 1 << 8;

/// The maximum length of an x86-64 instruction, and hence how many bytes need to be readable at
/// `rip` to decode one.
const MAX_INSTRUCTION_LEN: usize = 15;

/// The maximum number of single-step traps [`on_single_step`] will process, on one thread, for a
/// child verified against an IDENTITY (`AddressRelocations::is_identity`) relocation map before
/// ending verification proactively, rather than re-arming `EFLAGS.TF` forever.
///
/// See the comment at this constant's use site in [`on_single_step`]. Chosen generously relative
/// to the size of a `fork()`-to-`execve()` unwind (observed live, `scratchpad/jqrepro/
/// FINDINGS.txt` pass 150, to be on the order of tens of instructions for apk/busybox's own
/// post-`fork()` cleanup) while staying far short of the tens of thousands of traps a real
/// interpreter's (CPython's) full post-`fork()` run would take to single-step to completion (pass
/// 151: 76768+ traps observed before the child was killed, still climbing) -- i.e. large enough to
/// never cut off genuine early-`fork()` healing, small enough that hitting it is itself strong
/// evidence execution has moved well past any pointer that could plausibly still be stale.
const MAX_IDENTITY_VERIFICATION_STEPS: u64 = 4096;

/// The maximum number of raw-access-violation heals the AV path in `vectored_exception_handler`
/// may perform on one thread before it ends verification and lets faults dispatch normally.
///
/// [`MAX_IDENTITY_VERIFICATION_STEPS`]/[`MAX_THREAD_VERIFICATION_STEPS`] only bound
/// [`on_single_step`], which counts `EXCEPTION_SINGLE_STEP` traps. A child that keeps faulting on
/// the same stale pointer instead re-enters the AV path, which never incremented any counter, so
/// verification stayed armed forever: measured live on a Chromium run, 99,455 heals of one
/// `(rip, fault_addr)` pair in 2.5 minutes with no forward progress and no end in sight. A heal
/// that has to be repeated this many times is not fixing the pointer (the slot re-supplying it is
/// beyond every healer's reach), so continuing only burns CPU and, at one `warn!` per pass, disk.
pub(crate) const MAX_AV_PATH_HEALS: u64 = 4096;

/// The same kind of proactive step bound as [`MAX_IDENTITY_VERIFICATION_STEPS`], but for the
/// THREAD-based `fork()` path (non-identity relocations). Originally this path had NO bound at
/// all: the reasoning was that `is_in_source(rip)` hits are rare there (disjoint source/destination
/// ranges by construction), so the trap count would naturally stay low. That reasoning conflated
/// two different things -- `is_in_source` hits ARE rare, but [`on_single_step`] re-arms `TF` and
/// takes a trap on *every* instruction the child executes while `is_verifying` is true, not just on
/// `is_in_source` hits. A child whose pre-`execve()` code runs a long, unrelated loop with zero
/// stale-pointer hits the entire time (confirmed live: `node`'s `child_process.spawn()` ->
/// `posix_spawn`, a plain `fork()` with no `CLONE_VFORK`, spins through a ~4-instruction loop --
/// never once hitting `is_in_source`/`HEAL`, confirmed via `LINE_VEH_TRACE=1` -- for what is, by
/// the evidence gathered so far, an unrelated bug the loop's own data is corrupted independent of
/// verification: ending verification early here does NOT make that loop terminate, only removes
/// the *additional* per-instruction Windows exception overhead verification was adding on top of
/// it) pays a full Windows exception round-trip per instruction for as long as verification stays
/// armed. Unlike the identity path's genuine post-fork stale-pointer-fixup work (bounded by real
/// call-stack unwind depth, hence a strict, comfortably-sized bound), THREAD-path verification's
/// job here is done as soon as the small, deterministic set of stale pointers from the moment of
/// `fork()` have been walked -- observed live (pass 150) to be on the order of tens to low hundreds
/// of instructions. This bound exists so verification cannot itself compound an unrelated hang (or
/// any other unexpectedly long post-fork run) with per-instruction single-step overhead on top of
/// it, not because it is known to fully resolve any specific hang on its own.
const MAX_THREAD_VERIFICATION_STEPS: u64 = 16384;

/// The minimum alignment a genuine heap/allocator-owned pointer is guaranteed to have under musl's
/// mallocng (this investigation's only allocator of interest -- see `AddressRelocations::
/// private_data_ranges_excluding_anonymous_mmap`'s doc comment), and hence the alignment case (2c)
/// requires of a loaded value before treating it as pointer-shaped enough to heal.
///
/// # Why this exists
///
/// Case (2c) heals the memory slot a stale-range-shaped register value was itself just loaded
/// from. Unlike case (3)/(4), which are restricted to values about to be used as an indirect
/// call/jmp target (a context that, on its own, proves the value is meant to be a pointer), case
/// (2c) fires on any read through a register that merely holds a value falling in a tracked source
/// range -- numeric range membership alone, with no proof the value was ever a pointer at all.
/// Live-confirmed to bite: `private_data_ranges_excluding_anonymous_mmap`'s doc comment records a
/// slot holding `0x100c55f8` -- 8-byte aligned but NOT 16-byte aligned, i.e. not a shape mallocng's
/// own allocator ever hands out -- that case (2c) "healed" into an equally non-16-byte-aligned bogus
/// destination value, which then reached `free()`'s own 16-byte alignment assertion and crashed via
/// a different mechanism than the bug the heal was trying to fix.
///
/// # Why this is narrow, not a repeat of the magnitude heuristics already rejected elsewhere
///
/// This is not a blanket "small values aren't pointers" rule (that shape was tried and rejected
/// earlier in this investigation for false-positive risk against legitimately small tracked
/// ranges). It is scoped to apply only inside case (2c)'s own already-narrow, chain-traced context
/// -- after `is_in_source` has already independently confirmed the value's numeric range membership,
/// and after the multi-hop `LastLoad` chain has already independently confirmed exactly which slot
/// it came from. Within that context, requiring 16-byte alignment costs nothing for a genuine
/// pointer (every allocation this allocator hands out already satisfies it) and rejects exactly the
/// class of tagged/packed small-integer value that produced the observed corruption.
const MIN_POINTER_ALIGN: usize = 16;

/// A bounded provenance chain: "the value currently in `register` equals the `usize` last read
/// from `load_address`, plus a constant offset accumulated since that read via simple
/// additive-constant pointer arithmetic on that same register".
///
/// This exists to close a real multi-hop gap the single-slot exact-match tracking it replaces
/// left open: `mov reg, [slot]` followed immediately by `call reg`/`jmp reg` (or a later
/// stale-pointer memory read through `reg`) is case (2c)/(4)'s bounded base case, but `mov reg,
/// [slot]` followed by `add reg, 8` (a genuine, extremely common shape -- indexing into a struct
/// through a base pointer that itself needs translating, e.g. musl mallocng's own `next`-link
/// arithmetic) changed the register's bit pattern, so a prior exact-match-only check
/// (`loaded_value == stale_value`) never recognized the connection: the chain broke the instant
/// any arithmetic touched the register, the slot the base pointer came from was never healed, and
/// the same stale base got reloaded and re-walked on every iteration of whatever loop was doing
/// the indexing -- an infinite single-step livelock, not a crash, since case (2b) keeps
/// "succeeding" at translating the *register* every time without ever fixing the *slot* it keeps
/// being reloaded from. See `AddressRelocations::private_data_ranges_excluding_anonymous_mmap`'s
/// doc comment for the concrete repro this closes.
///
/// # Why tracking an offset cannot reintroduce case (3)'s false-positive hazard
///
/// Case (3)'s doc comment describes the hazard of treating an arbitrary memory read as pointer
/// provenance: ordinary small-integer program data can coincidentally look like a tracked-range
/// address. This chain does not weaken that guard at all -- it only widens what counts as "the
/// same provenance" for a value *already independently confirmed* to be a translatable
/// source-range address at heal time (every call site below still requires
/// `relocations.is_in_source(stale_value)`/`is_in_source(target_value)` to hold before healing).
/// The chain merely answers "which slot, if any, is this specific already-flagged value derived
/// from" more completely than an exact-match check could -- it can never cause a value that is
/// NOT itself flagged as source-range to be healed, and never touches any register/slot other than
/// the one instruction operands explicitly name.
///
/// # Why this cannot become its own unbounded loop
///
/// The chain is a single `Cell` overwritten from scratch, in O(1), from the currently decoded
/// instruction's shape alone, on every single-step trap -- never a scan, never recursion, never
/// growing history. `offset` accumulates only while a run of qualifying arithmetic instructions
/// keeps naming the same tracked register with no other register involved; the very next
/// instruction that is not one of {qualifying load, qualifying constant-offset update of the
/// tracked register} replaces or clears the chain outright. There is no path by which tracking
/// this can prevent forward progress -- it is pure bookkeeping consulted only at heal time.
#[derive(Clone, Copy)]
pub(crate) struct LastLoad {
    /// The memory address the chain's value was originally read from.
    load_address: usize,
    /// The raw `usize` read from `load_address` at the moment of that read, untouched by any
    /// subsequent arithmetic -- this is what gets translated and written back at heal time, never
    /// the offset-adjusted current value.
    loaded_value: usize,
    /// Which register currently carries `loaded_value` plus `offset`. Cleared (chain dropped)
    /// the instant any instruction writes to this register through a form other than the
    /// qualifying constant-offset update recognized by [`Self::advance`].
    register: Register,
    /// The net constant offset applied to `loaded_value` via `add`/`sub`/`lea` instructions naming
    /// only `register` and an immediate, since the original read. `stale_value` at a call site
    /// below matches this chain when `stale_value == loaded_value.wrapping_add(offset as usize)`.
    offset: i64,
}

impl LastLoad {
    /// The value this chain's tracked register currently carries: the original load, advanced by
    /// every constant-offset update applied since.
    fn current_value(&self) -> usize {
        // A 64-bit sign-agnostic reinterpretation: `wrapping_add` on `usize` treats its argument
        // as a bit pattern, so casting the signed offset to `usize` first (rather than converting
        // its value) is exact and intentional -- this is two's-complement wraparound addition, not
        // a narrowing or a value-preserving conversion.
        #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
        let offset = self.offset as usize;
        self.loaded_value.wrapping_add(offset)
    }
}

/// Updates `tls.fork_verify_last_load` for the step about to execute `instruction`, extending,
/// replacing, or dropping the chain as appropriate:
///
/// * If `instruction` is an explicit-memory-operand read into a single named register (a `mov
///   reg, [mem]`-shaped load; anything wider, e.g. a two-register destination, is out of scope
///   and drops the chain rather than guess), that read starts a *fresh* chain from that register,
///   discarding whatever chain existed before -- matching this function's previous behaviour
///   exactly when no arithmetic intervenes.
/// * Else if `instruction` is a qualifying constant-offset update (`add`/`sub reg, imm` or `lea
///   reg, [reg+imm]`, the destination and the sole source register both equal to the chain's
///   currently tracked register, no other register or memory operand involved) of a register an
///   existing chain is already tracking, the chain's `offset` is updated and `register` stays the
///   same -- the chain survives, wider by one hop.
/// * Else if `instruction` writes to the chain's tracked register through any other form (a
///   different `mov`, `xor reg,reg`, a call clobbering it, ...), the chain is dropped: its
///   provenance claim about that register is no longer true.
/// * Otherwise (an instruction that touches neither the tracked register nor performs a fresh
///   qualifying load) the existing chain, if any, is left untouched.
///
/// A load target/chain register that is later found heap-resident is filtered out at heal time by
/// each case's own `is_in_destination_heap_range` check (unchanged from before this function
/// existed), not here -- this function's only job is provenance, not the heap exclusion policy.
fn advance_last_load(
    tls: &TlsState,
    instruction: &Instruction,
    context: &CONTEXT,
    relocations: &line::mm::AddressRelocations,
) {
    let existing = tls.fork_verify_last_load.get();

    // A fresh qualifying load: an explicit memory operand read into exactly one general-purpose
    // register destination.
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

    // A qualifying constant-offset update of the chain's currently tracked register: `add`/`sub
    // reg, imm` (register destination, register source identical to itself, immediate second
    // operand) or `lea reg, [reg+imm]` (memory operand whose base is that same register, no
    // index, displacement only).
    if let Some(chain) = existing
        && let Some(delta) = constant_offset_delta(instruction, chain.register)
    {
        tls.fork_verify_last_load.set(Some(LastLoad {
            offset: chain.offset.wrapping_add(delta),
            ..chain
        }));
        return;
    }

    // Any other write to the chain's tracked register invalidates the chain -- its provenance
    // claim no longer holds. `iced-x86`'s `InstructionInfoFactory` is the same mechanism `case
    // (2)`/`memory_write_address` above already trusts to enumerate written operands (registers
    // included, not just memory), so this reuses that rather than hand-rolling a second notion of
    // "does this instruction write this register".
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
        // Otherwise: instruction does not touch the tracked register at all -- leave the chain as
        // it is (matches the pre-existing behaviour for `last_memory_load` when a step had no
        // explicit memory operand of its own).
    }
}

/// A general-purpose 64/32/16/8-bit integer register [`advance_last_load`]/[`register_value`] can
/// read and write, normalized to its full 64-bit form -- i.e. exactly the set
/// [`register_value`]/[`write_register_value`] already support. `None` for anything else (vector,
/// segment, `RIP`, ...), so a load into an unsupported destination simply does not start a chain
/// rather than risk mis-tracking one.
fn qualifying_gpr(register: Register) -> Option<Register> {
    register_value_register_class(register)
}

/// Shared classification `qualifying_gpr` and [`register_value`]/[`write_register_value`] agree
/// on: the 16 integer GPRs, identified by their full 64-bit register.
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

/// If `instruction` is a constant-offset update of `register` this chain can safely fold in --
/// `add reg, imm`/`sub reg, imm` with `reg` as both destination and sole source, or `lea reg,
/// [reg+imm]` with no index register -- returns the signed delta it applies. `None` for anything
/// else, including any form naming a *different* register anywhere in the instruction (a second
/// register operand means the result no longer depends solely on the tracked chain, so folding it
/// in would be a guess, not a proof).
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
                    // Exact: interpreting the raw 64-bit encoding as `i64` is a lossless
                    // reinterpretation, never a truncation.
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
            // Exact on this crate's only target (`x86_64`): a 64-bit displacement always fits
            // `i64` as a lossless reinterpretation of the same bits.
            #[allow(clippy::cast_possible_wrap)]
            let displacement = instruction.memory_displacement64() as i64;
            Some(displacement)
        }
        _ => None,
    }
}

/// Whether the current thread is a `fork()` child whose execution is being verified.
pub(crate) fn is_verifying(tls: &TlsState) -> bool {
    tls.fork_verify.borrow().is_some()
}

/// Translate `rip` through this thread's relocation map iff it is an exact, genuine
/// `is_in_source` hit -- the same membership-gated primitive case (1) in [`on_single_step`]
/// uses, exposed for `vectored_exception_handler`'s AV-path healing (see its call site's own
/// doc comment for why a stale `rip` can reach that path instead of `on_single_step`). Returns
/// `None` for a non-verifying thread or a `rip` that is not a real relocation-map hit, so the
/// caller's fallback (the normal single-step/exception dispatch) is exactly as safe as if this
/// function had never been called.
///
/// Also heals the stack slot at `[rsp]`, if it still holds the identical stale (untranslated)
/// `rip` value, the same "patch the slot in place" pattern [`on_single_step`]'s case (2d) already
/// uses for a stale DATA pointer read off the stack. Without this, healing only the live register
/// (as this function originally did) fixes the CPU's current fetch but leaves the stack slot the
/// value was popped from (by the `ret` that produced this faulting `rip`) still holding the
/// original, untranslated address -- confirmed live via `xfwm4`'s own post-fork execution
/// (`LINE_LOG=debug`, no `LINE_VEH_TRACE` needed to see it): the identical
/// `rip=0x9d90733`/`translated_rip=0xa800733` pair repeated **333,441 times** in a single run,
/// one raw `EXCEPTION_ACCESS_VIOLATION` per iteration of what is evidently a tight `call`/`ret`
/// loop (a shared helper or vtable-dispatch site called repeatedly, matching case (3)'s own doc
/// comment on why a GOT/PLT-style slot needs in-place healing, not just in-register healing, to
/// avoid this exact repeated-refault shape) -- burning CPU indefinitely without making forward
/// progress, and without ever presenting as a normal, unhandled, terminating crash the way this
/// same stale pointer did before AV-path healing was left armed past the single-step bound (see
/// the caller's own `is_verifying`-lifetime fix). `[rsp]` is checked (not `[rsp-8]` or any other
/// offset) because this handler observes `context.Rsp` exactly as the CPU left it after
/// completing the faulting `ret`'s own pop -- `ret` decodes its target, pops the stack slot
/// (advancing `rsp` past it), and only then attempts to fetch from the popped (stale) address,
/// which is precisely where this AV-path healing intercepts it; the slot that produced the stale
/// value is therefore the one immediately below the pre-pop `rsp`, i.e. `rsp - 8` relative to the
/// CURRENT (post-pop) `rsp` this handler sees -- so `orig_rsp = rsp - size_of::<usize>()` is the
/// address checked and healed, not `rsp` itself.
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
    // 105th pass: never "heal" the sigreturn trampoline's own deliberate, permanent fault -- see
    // `FORK_VERIFY_SIGRETURN_TRAMPOLINE`'s doc comment for the full root-cause argument (real,
    // live-confirmed via this exact function's own "translating and resuming" log message
    // repeating forever at `rip=translated_rip=0x7feffffef000` on a cross-process/identity fork
    // child). Declining here (returning `None`) lets the caller's normal, unhandled-AV dispatch
    // run instead, which is what lets `LinuxShimEntrypoints::exception()` ever see this fault.
    if is_sigreturn_trampoline(rip) {
        return None;
    }
    let translated = relocations.translate(rip)?;
    // Not a heal if it leaves `rip` unchanged -- see `translate_memory_operand_registers`'s own
    // check. Resuming at the same `rip` with every slot and GPR below also rewritten to the same
    // value re-faults identically, forever.
    if translated == rip {
        return None;
    }
    #[allow(clippy::cast_possible_truncation)]
    let rsp = context.Rsp as usize;
    // Try `[rsp - 8]` first (the `ret`-just-popped case; see the doc comment above), then `[rsp]`
    // itself: confirmed live (the `weston-desktop-shell`/`xfwm4` repeating-loop repro) that a
    // `[rsp-8]`-only check leaves some instances of this exact loop unhealed -- the SAME stale
    // `rip`/`translated_rip` pair (`0x9d90733`/`0xa800733`) kept recurring 333,000+ times even
    // with the `[rsp-8]` fix in place, meaning the value driving this particular fault is not
    // sitting at `[rsp-8]`. `[rsp]` covers the sibling case: an ordinary `call [mem]`/`jmp [mem]`
    // (not a `ret`) whose own return address has already been correctly pushed (or is not
    // involved at all, for a `jmp`) but whose CALL TARGET came from a stale GOT/PLT-style slot
    // elsewhere -- for a `jmp`, `rsp` is unchanged by the transfer itself, so if the code at the
    // destination immediately re-derives the same stale value from a slot reachable at `[rsp]`
    // (e.g. its own first instruction reloads a saved pointer argument), healing that slot here
    // closes the loop the same way `[rsp-8]` does for a `ret`. This does not attempt every
    // possible addressing shape (case (3)/(4) exist for the general GOT/PLT-slot and
    // register-indirect forms, exposed separately for the AV path) -- only these two fixed,
    // well-understood, zero-ambiguity offsets relative to a register this handler already has.
    for candidate in [rsp.wrapping_sub(core::mem::size_of::<usize>()), rsp] {
        if let Some(slot_value) = read_usize_fault_tolerant(candidate)
            && slot_value == rip
        {
            write_usize_fault_tolerant(candidate, translated);
        }
    }
    // Heal every OTHER general-purpose register that currently holds the exact same stale value
    // as `rip` itself. Confirmed live (a fresh, otherwise-clean stock-Alpine `labwc` repro,
    // `LINE_DIAG_FATALDUMP=1`): the `[rsp-8]`/`[rsp]` slot healing above still leaves a
    // distinct instance of this exact repeating-loop bug unhealed -- 320,000+ identical faults at
    // `rip=addr=0x9850733`, with `rax` ALSO exactly equal to `rip` at every single occurrence
    // (`rax=0x9850733`), and `rbx` visibly decrementing by a fixed stride each iteration (a live
    // loop counter, ruling out mere coincidental repetition). This is neither the `ret`-popped-
    // return-address shape (`[rsp-8]`/`[rsp]` above) nor a memory-resident GOT/PLT slot (case
    // (3)/(4), which require a genuine memory READ to trace back to a healable slot) -- `rax`
    // here is a live register copy of the same stale value already established as a real,
    // translatable `is_in_source` hit via `rip` itself, with no memory access involved at all, so
    // the identical soundness argument that justifies healing `rip` (and `[rsp-8]`/`[rsp]` above)
    // applies directly: a register that is, right now, byte-for-byte the value already proven
    // stale is safe to correct to the same translated destination. `rsp` is excluded (it is never
    // itself a code pointer, and rewriting it would corrupt the live stack) but every other GPR
    // is checked and healed -- narrower cases (a single named register) were tried first in this
    // investigation and did not generalize past this one repro's own `rax`/`rbx` pairing, so this
    // checks the full GPR set rather than guessing which one(s) a future repro will use.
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

/// Decode the instruction at `rip` and heal any of its memory-operand base/index registers that
/// are a genuine `is_in_source` hit, exactly as case (2)/(2b) in [`on_single_step`] already does
/// -- exposed for `vectored_exception_handler`'s AV-path healing, the data-pointer counterpart to
/// [`translate_stale_source_rip`]'s code-pointer healing: a raw `EXCEPTION_ACCESS_VIOLATION` at a
/// non-stale `rip` whose faulting memory operand is formed from a stale base/index register (the
/// register itself went stale earlier -- via a register-to-register `mov` this module has no
/// general single-step case for, mirroring case (1)'s own AV-bypass problem for `rip`/`rbp`) never
/// reaches `on_single_step`'s case (2)/(2b) at all, since those are only ever invoked from the
/// `EXCEPTION_SINGLE_STEP` branch. Returns `true` iff at least one register was healed (the caller
/// should then retry the faulting instruction by NOT advancing `rip`, matching case (2)/(2b)'s own
/// "do not advance rip: retry" contract) and `false` for a non-verifying thread, an undecodable
/// instruction, or an instruction whose memory operand(s) hold no translatable register.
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

/// Decode the instruction at `rip` and, if it is an indirect `call [mem]`/`jmp [mem]` whose
/// explicit memory operand holds a stale, untranslated SOURCE-range code pointer, heal that
/// memory SLOT in place -- exactly case (3) in [`on_single_step`] already does (see its own doc
/// comment for the full soundness argument: `MIN_POINTER_ALIGN`, `is_in_destination` +
/// `!is_in_destination_heap_range` on the slot address itself, `relocations.translate` on the
/// loaded value), exposed here for `vectored_exception_handler`'s AV-path healing for the same
/// reason [`translate_stale_source_rip`]/[`translate_stale_source_memory_operand_registers`]
/// already are: a GOT/PLT-style indirect call/jmp reading a stale target through a memory operand
/// does not always announce itself as `EXCEPTION_SINGLE_STEP` (the loaded, stale SOURCE-range
/// address may not be resident at all, producing a raw `EXCEPTION_ACCESS_VIOLATION` on the
/// resulting instruction fetch instead, which never reaches `on_single_step`'s case (3) since
/// that only ever runs from the `EXCEPTION_SINGLE_STEP` branch).
///
/// Unlike [`translate_stale_source_rip`] (which heals `[rsp-8]`, the one fixed, always-correct
/// slot location for a `ret`), this case has no fixed offset from any register this handler
/// already has -- the slot IS the instruction's own explicit memory operand, decoded from `rip`
/// exactly as `on_single_step`'s case (3) does. Confirmed live as the SAME repeating stale-`rip`
/// pair (`rip=0x9d90733`/`translated_rip=0xa800733`) observed in both the `xfwm4` AND (driving
/// `sh`, before `weston-desktop-shell` is ever even spawned) `weston --shell=desktop-shell.so`
/// repros persisting even after [`translate_stale_source_rip`]'s `[rsp-8]` healing landed: the
/// `[rsp-8]` fix only covers a stale `ret` target, but this identical address pair kept repeating
/// unbounded, meaning the true origin is a GOT/PLT-style slot elsewhere (this case), not a return
/// address -- `[rsp-8]` never matched `rip` there, so the fix never fired for this instance,
/// exactly the same infinite-refault shape as before, just from a different addressing mode.
/// Returns `true` iff the slot was healed (the caller should retry the faulting instruction by
/// NOT advancing `rip`, so the CPU re-fetches through the now-healed slot) and `false` for a
/// non-verifying thread, an undecodable instruction, a non-indirect-call/jmp instruction, or one
/// whose memory operand does not pass every soundness check case (3) already requires.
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
    if crate::veh_trace_enabled() {
        eprintln!(
            "[veh] AV-path HEAL case=3 load_address={load_address:#x} old={stale_value:#x} new={translated:#x} rip={rip:#x}",
        );
    }
    line_util_log::warn!(
        rip:? = rip, load_address:? = load_address, stale_value:? = stale_value,
        translated:? = translated, mnemonic:? = instruction.mnemonic();
        "fork_verify: stale CODE pointer in indirect call/jmp target slot detected via raw access violation (no #DB delivered), patching slot in place"
    );
    write_usize_fault_tolerant(load_address, translated);
    true
}

/// Decode the instruction at `rip` and, if it is a REGISTER-indirect `call reg`/`jmp reg` whose
/// target register's value was ITSELF just loaded from a stale, untranslated SOURCE-range memory
/// slot (tracked via `tls.fork_verify_last_load`, the same load-chain `on_single_step`'s case (4)
/// already relies on), heal that memory SLOT in place -- exactly case (4) already does for the
/// single-step path (see its own doc comment for the full soundness argument this mirrors
/// verbatim: the target register's CURRENT value must exactly match the chain's `current_value()`,
/// the chain's `load_address` must be a genuine DESTINATION (never SOURCE/parent) address and
/// never heap-resident, and the chain's `loaded_value` must translate through the relocation map).
///
/// Exposed here for `vectored_exception_handler`'s AV-path healing for the identical reason
/// [`translate_stale_source_rip`] / [`translate_stale_source_memory_operand_registers`] /
/// [`translate_stale_source_indirect_call_target`] already are: a register-indirect call/jmp
/// through a stale target does not always announce itself as `EXCEPTION_SINGLE_STEP`.
///
/// Unlike those three siblings, this relies on `tls.fork_verify_last_load` -- a load-CHAIN built
/// up by consecutive single-steps via `advance_last_load`, not something derivable from a single
/// raw AV in isolation. This is sound here specifically because single-stepping runs CONTINUOUSLY
/// on a verifying thread right up until either the step bound is hit or this exact kind of raw AV
/// interrupts it -- so `tls.fork_verify_last_load` reflects a genuinely recent, correctly-ordered
/// memory read from THIS SAME thread's own immediately-preceding single-stepped instructions, not
/// stale leftover state from a different execution phase. Confirmed live as the actual remaining
/// gap behind the SAME `rip=0x9d90733`/`translated_rip=0xa800733` pair recurring across three
/// different threads/processes (a driving `sh`, `xfwm4`, and `weston-desktop-shell` itself, each
/// hit right after their own early post-exec startup) even after [`translate_stale_source_rip`]'s
/// `[rsp-8]`+`[rsp]` healing and [`translate_stale_source_indirect_call_target`]'s case-(3)
/// healing both landed and were verified not to close it -- ruling out a `ret`-popped return
/// address and a direct-memory-operand GOT/PLT slot, leaving this register-indirect,
/// previously-loaded-elsewhere shape as the remaining candidate.
///
/// Returns `true` iff the slot was healed (the caller should retry the faulting instruction by
/// NOT advancing `rip`) and `false` for a non-verifying thread, an undecodable instruction, a
/// non-register-indirect-call/jmp instruction, no recorded load chain, or one that fails any of
/// case (4)'s own soundness checks.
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
        // A direct memory operand is case (3)'s territory, not this one -- see that function.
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
    if crate::veh_trace_enabled() {
        eprintln!(
            "[veh] AV-path HEAL case=4 load_address={:#x} old={:#x} new={translated:#x} rip={rip:#x}",
            chain.load_address, chain.loaded_value,
        );
    }
    line_util_log::warn!(
        rip:? = rip, load_address:? = chain.load_address, stale_value:? = chain.loaded_value,
        translated:? = translated, mnemonic:? = instruction.mnemonic();
        "fork_verify: stale CODE pointer previously loaded from memory slot into register detected via raw access violation (no #DB delivered), patching slot in place"
    );
    write_usize_fault_tolerant(chain.load_address, translated);
    true
}

/// The `EFLAGS` bits to add when entering guest mode on this thread: `TF` if this thread is a
/// `fork()` child under verification, nothing otherwise.
pub(crate) fn entry_eflags_tf(tls: &TlsState) -> usize {
    if is_verifying(tls) { EFLAGS_TF } else { 0 }
}

/// What [`on_single_step`] decided about the trapped instruction.
pub(crate) enum StepOutcome {
    /// Nothing suspicious; the child has been re-armed and should resume directly.
    Continue,
    /// The child is about to execute at, or write through, a stale pointer into its parent's
    /// address space. It must be killed before the instruction runs.
    StalePointer {
        /// The offending address: `rip` for a code pointer, the write's effective address for a
        /// data pointer.
        address: usize,
        /// Whether the offending access is a write (as opposed to an instruction fetch).
        is_write: bool,
    },
}

/// Inspect a single-step trap taken in guest mode on a `fork()` child under verification.
///
/// Returns [`StepOutcome::Continue`] after re-arming `TF` if the instruction about to execute is
/// benign; see the module documentation for what "benign" means and why the check cannot produce
/// false positives.
pub(crate) fn on_single_step(tls: &TlsState, context: &mut CONTEXT) -> StepOutcome {
    // `EFLAGS_TF` is a small, fixed bit-mask constant (`1 << 8`); the truncating cast to `u32`
    // (the width of `CONTEXT::EFlags`) never actually loses any bits.
    #[allow(clippy::cast_possible_truncation)]
    let eflags_tf = EFLAGS_TF as u32;

    // The diagnostic code-page watchpoint borrows `TF` to step over a trapped write (see
    // `codewatch`). That step is not a verification step, and on a thread that is not otherwise
    // under verification it is the *only* reason `TF` is set -- so consume it here, re-arming the
    // page, and clear `TF` unless verification wants it kept armed.
    if codewatch::on_single_step_rearm() {
        if !is_verifying(tls) {
            context.EFlags &= !eflags_tf;
        }
        return StepOutcome::Continue;
    }

    if crate::veh_trace_enabled() {
        #[allow(clippy::cast_possible_truncation)]
        let diag_rip = context.Rip as usize;
        #[allow(clippy::cast_possible_truncation)]
        let diag_rdi = context.Rdi as usize;
        DIAG_RING.with_borrow_mut(|ring| {
            if ring.len() >= 128 {
                ring.pop_front();
            }
            ring.push_back((diag_rip, diag_rdi));
        });
    }

    let borrow = tls.fork_verify.borrow();
    let Some(relocations) = borrow.as_ref() else {
        // Not a thread under verification: TF must have leaked in from somewhere. Clear it and
        // resume rather than trapping forever.
        context.EFlags &= !eflags_tf;
        return StepOutcome::Continue;
    };

    // This module only builds for `target_arch = "x86_64"` (see the crate's top-level `cfg`), so
    // `usize` and `u64` are the same width here; the cast is exact, never truncating.
    #[allow(clippy::cast_possible_truncation)]
    let rip = context.Rip as usize;

    // Cross-process/identity children (`AddressRelocations::is_identity`, see its doc comment):
    // `is_in_source`/`is_in_destination` cover the SAME address range (source == destination by
    // design), so case (1) below fires on essentially every instruction the child executes, not
    // just genuine stale pre-`fork()` pointers -- unconditionally re-arming `TF` on every such
    // `Continue` turns the child's ENTIRE remaining execution into a permanent, one-instruction-
    // at-a-time trace. For a real workload with a long post-`fork()` run before
    // `execve`/`exit`/`exit_group` (confirmed live: any CPython `os.fork()`, with or without a
    // following `execv()`) that is not merely slow, it is functionally an indefinite hang
    // (`scratchpad/jqrepro/FINDINGS.txt` pass 151).
    //
    // The THREAD-based path is not immune to the same shape either, just via a different mechanism:
    // its `is_in_source` hits genuinely are rare (disjoint source/destination ranges by
    // construction), but [`on_single_step`] takes a trap -- and re-arms `TF` -- on every single
    // instruction the child executes while verification is active, hit or no hit. A child whose
    // pre-`execve` code runs a long loop with zero stale-pointer hits the entire time (confirmed
    // live: `node`'s `child_process.spawn()` -> `posix_spawn`, a plain `fork()`, spinning through a
    // ~4-instruction loop -- never once hitting `is_in_source`/`HEAL`) pays a full Windows exception
    // round-trip per instruction for as long as verification stays armed on top of whatever that
    // loop's own runtime already is. This bound exists to stop verification from being an
    // *additional* source of slowdown on top of an unrelated hang, not because ending verification
    // early is known to make such a loop itself terminate (see [`MAX_THREAD_VERIFICATION_STEPS`]'s
    // doc comment).
    //
    // The staleness this module exists to catch is inherently front-loaded: it comes from
    // pointers that were sitting in memory at the *moment* `fork()` was called (return addresses
    // on the stack, spilled TCB fields, ...) and gets exercised by the child's own post-`fork()`
    // unwind back through the frames that were live at that moment -- a bounded amount of code,
    // not something that recurs deep into a long-running child's unrelated later execution (new
    // stack frames/heap allocations the child makes AFTER `fork()` are never in a source range in
    // the first place -- `PageManager::duplicate`'s own "why this cannot produce false positives"
    // reasoning). So once a generous bound on the number of single-step traps taken *on this
    // thread* is exceeded, any further staleness this module could still catch is far less likely
    // than the risk of single-stepping the child forever -- end verification proactively (exactly
    // the same teardown `end()` performs) instead of re-arming `TF` again, rather than requiring
    // the child to reach `execve`/`exit`/`exit_group` on its own to escape the trace. The
    // THREAD-based bound is set much higher than the identity one (see
    // [`MAX_THREAD_VERIFICATION_STEPS`]'s doc comment) since real THREAD-path post-fork work can
    // legitimately include ordinary interpreter/libc loops the narrower identity bound never needs
    // to accommodate.
    let step_bound = if relocations.is_identity() {
        MAX_IDENTITY_VERIFICATION_STEPS
    } else {
        MAX_THREAD_VERIFICATION_STEPS
    };
    let steps = tls.fork_verify_step_count.get() + 1;
    tls.fork_verify_step_count.set(steps);
    if steps > step_bound {
        if crate::veh_trace_enabled() {
            eprintln!(
                "[fork_verify] tid={:?} on_single_step: step bound {step_bound} exceeded at rip={rip:#x}, ending single-step tracing early (AV-path healing stays armed)",
                std::thread::current().id(),
            );
        }
        drop(borrow);
        // Stop paying the per-instruction single-step cost, but deliberately do NOT clear
        // `tls.fork_verify` (i.e. do NOT make `is_verifying` false) here. The staleness this
        // module exists to catch is not always exercised before this bound is hit -- a value
        // sitting in heap/BSS memory (e.g. a `struct`'s pointer-typed field) can be written by
        // ordinary post-fork guest code well after this bound, then only later read back out and
        // dereferenced, faulting far past where single-step tracing stopped (confirmed live: a
        // `dbus-daemon` crash whose stale pointer -- symbolized via manual relocation-range
        // cross-referencing -- was proven to still read `0` at fork time, i.e. it is written by
        // the child's own code running after this exact point, so no bound increase here could
        // ever have caught it via single-stepping alone). `vectored_exception_handler`'s AV-path
        // healing (`translate_stale_source_rip` / `translate_stale_source_memory_operand_
        // registers`, see their doc comments) is gated on `is_verifying`, not on `TF`/single-
        // stepping being armed -- it costs nothing per-instruction and only ever runs on a
        // genuine, already-occurring access violation, so leaving it armed indefinitely after
        // ending the expensive trace is free and lets it catch exactly this later-surfacing case
        // instead of leaving the child to crash unhealed.
        context.EFlags &= !eflags_tf;
        return StepOutcome::Continue;
    }

    if crate::veh_trace_enabled() {
        let fsbase = unsafe { line_common_linux::rdfsbase() };
        if fsbase == 0 {
            // `vectored_exception_handler` repairs a zeroed FS_BASE for every `EXCEPTION_SINGLE_
            // STEP` unconditionally, immediately before calling this function (see its comment on
            // why this matters far more here than on the non-single-stepped path) -- so this should
            // now be unreachable in the common case where `WindowsUserland::get_thread_fs_base()`
            // holds a real saved value. Seeing this fire means either the repair's `saved != 0`
            // guard rejected a not-yet-initialized FS_BASE (benign, early in thread startup) or the
            // repair genuinely did not stick, which would be a new, distinct bug worth
            // investigating rather than the already-understood reset-under-scheduling-pressure
            // case this used to log routinely.
            eprintln!(
                "[fork_verify] tid={:?} on_single_step: rdfsbase()==0 at rip={rip:#x} (unexpected: FS_BASE repair should have already run)",
                std::thread::current().id(),
            );
        }
    }

    // (1) Code pointer: `rip` itself landed in the parent's pre-`fork()` code. This is almost
    // always a `ret` to a return address a `call` pushed onto the stack *before* `fork()` was
    // invoked -- e.g. musl's own post-`clone()` unwind back through its cancellation-point
    // wrapper into libc/CRT frames that existed above `fork()` on the call stack, something every
    // single `fork()` does, deterministically, before the child ever reaches `execve()`. Most of
    // these are already fixed up proactively, once, at `fork()` setup time (see
    // `fixup_stale_stack_pointers` in `line_shim_linux`), which handles the common case where
    // the stale value already sits in scannable stack/TCB memory before the child resumes. This
    // is the fallback for the same class of value reached a different way (e.g. copied into a
    // register from a source location the proactive scan does not cover, then pushed by the
    // child's own code after resuming) -- since the source ranges are exactly the ranges
    // `duplicate()` relocated, `rip` is deterministically translatable the same way register
    // state is (see `sys_clone`'s `translate_reg!`): resume at the translated destination rather
    // than killing. This is narrower than the "repair stale pointers in place" approach ruled out
    // earlier in this investigation (see module docs / `.gm/prd.yml`) -- that attempt tried to
    // additionally repair arbitrary data pointers and syscall arguments, an unbounded problem
    // that left the child executing invalid code. This handles only the one case that is fully
    // bounded and safe: `rip` (and, since it is equally a live register at this exact trap and
    // not a value read back out of arbitrary memory, `rbp`) translated via the exact same
    // relocation map already proven correct for CPU registers, landing on byte-identical
    // relocated code.
    if relocations.is_in_source(rip) && !is_sigreturn_trampoline(rip) {
        if crate::veh_trace_enabled() {
            eprintln!(
                "[fork_verify] tid={:?} on_single_step: rip={rip:#x} is_in_source=true",
                std::thread::current().id(),
            );
        }
        if let Some(translated_rip) = relocations.translate(rip) {
            // Livelock breaker, the single-step-path counterpart to `vectored_exception_handler`'s
            // `AV_RIP_LIVELOCK_THRESHOLD` (see `TlsState::fork_verify_step_rip_repeat`'s own doc
            // comment): translating `rip`/`rbp`/`rdi` and patching `[rsp-8]` below always resolves
            // THIS trap, but does nothing for a persistent slot outside those fixed locations (a
            // GOT/PLT-style memory operand, or a register-indirect load chain) that keeps
            // re-supplying the identical stale value on every loop iteration -- confirmed live: 357
            // consecutive identical `(rip, translated_rip)` heals in 216ms during one boot. Once the
            // same pair has repeated past the threshold, additionally run the deeper healers that
            // already close this exact gap on the AV path (`translate_stale_source_indirect_call_
            // target` / `translate_stale_source_register_indirect_call_target`, case (3)/(4)'s own
            // logic) so the slot actually feeding this loop is patched in place -- healed once, not
            // on every pass -- while the translate-and-resume below still always runs to resolve
            // this specific trap regardless of whether the deeper healers found anything to patch.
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
            // A translation that leaves `rip` where it was is not a heal -- it is the identity map
            // (or a range that happens to map to itself), and this case then fires on essentially
            // every instruction the child executes. chrF51: 3.6M of these in one 300 s run, every
            // single one with `translated_rip == rip`, 823 MB of log. Raise only a real heal to
            // warn; a no-op is debug, which `LINE_LOG=warn` then never prints.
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
            // `rdi` carries the first argument in the SysV ABI this trampoline's rewritten
            // indirect calls (GOT/PLT-slot function pointers, the common shape here) still
            // follow -- a stale value reaching it has the identical origin as the stale `rip`
            // this case already exists to heal (both were live registers at the moment
            // `fork()` was called, copied verbatim into the child), just propagated through an
            // intervening register-to-register `mov` this module has no general case for
            // (see the module's own doc comments on why a blanket register-to-register-mov
            // sweep is unsafe -- it fires on every such instruction regardless of whether the
            // value is actually stale-and-about-to-be-used, corrupting legitimate values that
            // only coincidentally overlap the tracked source range for identity-mapped
            // children). This is narrower and safe for the same reason `rbp` above is: it only
            // ever fires at THIS specific, well-understood transition (an indirect call landing
            // on a translated destination address, the same trap `rip` itself is being healed
            // at), translating a register whose failure mode (a stale argument reaching the
            // freshly-resumed target function) was confirmed live via
            // `LINE_DIAG_FATALDUMP=1`: `rip=0x92bcffa`'s indirect `call` landed on an
            // in-source `rip` (correctly healed by this case), and the very next instruction at
            // the healed destination dereferenced a still-stale `rdi`, faulting
            // (`STATUS_ACCESS_VIOLATION`, `addr` matching the stale `rdi` value plus a small
            // offset) -- confirmed a real, previously-uncovered gap, not a guess.
            #[allow(clippy::cast_possible_truncation)]
            let rdi = context.Rdi as usize;
            if let Some(translated_rdi) = relocations.translate(rdi) {
                context.Rdi = translated_rdi as u64;
            }
            // This trap fires *after* the CPU has already fetched (and, for a `ret`, already
            // popped) the stale value into `rip` -- fixing only the live register here repairs
            // this one execution but leaves the stack slot the value was read from still holding
            // the untranslated original. If the same call site executes again later (any
            // `call`/`ret` pair through the same code path, e.g. a loop or a shared helper called
            // more than once, which is the common case, not the exception), the next `ret` pops
            // that same never-healed slot and this exact trap fires again on the identical stale
            // value -- observed directly via `LINE_VEH_TRACE=1`: the same stale source-range
            // `rip` recurring verbatim across many single-step traps in one run, each time patched
            // only in-register. Left unaddressed, this repeated stale round-trip can desynchronize
            // other state and the child eventually executes into corrupted-looking code (observed
            // downstream as a `STATUS_PRIVILEGED_INSTRUCTION` fault). The overwhelmingly common
            // way this trap fires is a `ret`, which has already incremented `rsp` past the popped
            // slot by the time this handler runs -- so the slot, if it still holds the stale value
            // verbatim, is at `rsp - 8`; patch it in place (a destination-range stack slot the
            // child legitimately owns, so this is exactly as safe as `fixup_stale_stack_pointers`
            // patching the same class of slot proactively). A no-op for any other way this trap
            // could fire (e.g. an indirect `jmp` through a register that never touched the stack):
            // the slot below `rsp` simply won't hold the stale value, so the guarded write below
            // never fires.
            #[allow(clippy::cast_possible_truncation)]
            let rsp = context.Rsp as usize;
            if let Some(ret_addr_slot) = rsp.checked_sub(core::mem::size_of::<usize>())
                && relocations.is_in_destination(ret_addr_slot)
                && read_usize_fault_tolerant(ret_addr_slot) == Some(rip)
            {
                if crate::veh_trace_enabled() {
                    eprintln!(
                        "[fork_verify] HEAL case=1 ret_addr_slot={ret_addr_slot:#x} in_exec_range={} old={rip:#x} new={translated_rip:#x}",
                        relocations.is_in_destination_executable_range(ret_addr_slot),
                    );
                }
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

    // `rip` outside the child's own duplicated address space entirely is Line's own host code:
    // the syscall rewriter replaces every guest `syscall` instruction with a `call` to
    // `syscall_callback`'s host address, so this happens on every single syscall the child makes.
    // Single-stepping Line's own code would be both pointless and fatal, so disarm here; the
    // next `switch_to_guest` back into the child re-arms `TF` automatically.
    if !relocations.is_in_destination(rip) {
        // (1c) `rcx` at this exact disarm point is the guest's real return address --
        // `syscall_callback`'s own doc comment: "the register context is the guest context with
        // the return address in rcx" -- computed by the syscall rewriter's trampoline (guest code
        // that has already executed post-fork, hence itself in a destination range) and pushed
        // straight through as `pt_regs->ip` (`push rcx // pt_regs->ip`), later resumed into `rip`
        // verbatim by the syscall return path with no further translation performed anywhere else
        // in the syscall-handling pipeline. This is exactly case (1)'s class of value (a live
        // code-pointer-shaped register at the instant of a trap, deterministically translatable
        // via the same relocation map proven correct for every other register at `fork()` time) --
        // reached one instruction later than case (1) itself checks, because the trap that fires
        // here has already moved `rip` off the guest's `call syscall_callback` and onto
        // `syscall_callback`'s own host address, at which point `rip` no longer carries the
        // information (the disarm above already fires on it) but `rcx` still does.
        //
        // Deliberately narrower than a prior, reverted attempt at this same gap, which translated
        // all six Linux x86-64 syscall ABI argument registers (rdi/rsi/rdx/r10/r8/r9) unconditionally
        // and made the failure strictly worse (an earlier, much-closer-to-startup host-level crash)
        // -- exactly the unbounded-guessing hazard this module's own top-level doc comment already
        // warns about ("enumerating every place a stale pointer could surface ... introduces
        // corruption of its own"). Syscall arguments are guest-supplied values of genuinely unknown
        // shape (file descriptors, flags, small integers, real pointers) with no basis for assuming
        // pointer-ness, let alone staleness -- `rcx` is categorically different: it is guaranteed,
        // by this trampoline's own fixed calling convention, to be a code pointer, so the
        // `is_in_source` check below is a precise membership test, never a guess, exactly mirroring
        // case (1)'s own reasoning for `rip`/`rbp`.
        #[allow(clippy::cast_possible_truncation)]
        let rcx = context.Rcx as usize;
        if relocations.is_in_source(rcx)
            && let Some(translated_rcx) = relocations.translate(rcx)
        {
            // Same rule as case (1): a translation that leaves the value where it was is not a
            // heal. chrF55 (identity map, verification forced back on) emitted 4,847 of these in
            // 150 s and NOT ONE of them changed `rcx` -- `translated_rcx == rcx` in 4847/4847 --
            // because on an identity map `translate` is the identity function. Calling that
            // "stale pointer detected" is a lie that buries the cases that really do move.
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

    // Keep stepping. Note this must happen even on the paths below that return `Continue` early
    // (e.g. an instruction we cannot decode), or verification silently stops.
    context.EFlags |= eflags_tf;

    // (2) Data pointer: decode the instruction about to execute and check where it writes.
    //
    // `rip` here is guest code (or Line's own trampoline, which is host code that is equally
    // safe to read); reading `MAX_INSTRUCTION_LEN` bytes from it is safe in the same sense the
    // CPU fetching it is, except that the instruction may sit at the very end of a mapping. Read
    // it a byte at a time through a fault-tolerant read so a partial fetch simply yields a
    // shorter (still decodable, or harmlessly undecodable) buffer instead of faulting inside the
    // exception handler.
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

    // (2e) Stale DATA about to be stored by an SSE store. Every other case here heals an ADDRESS --
    // `rip`, or a memory operand's base/index register -- and a `movups [rax], xmm0` has a perfectly
    // valid address and stale DATA, so it faults nowhere and heals nowhere. See
    // `translate_stale_xmm_store_lanes` for the full argument; it fires before the store executes,
    // so healing the `xmm` lane here is what makes the store write the translated pointer.
    if translate_stale_xmm_store_lanes(&instruction, context, relocations) {
        line_util_log::warn!(
            host_tid:? = std::thread::current().id(), rip:? = rip;
            "fork_verify: stale DATA pointer detected in an SSE store's xmm source, lane translated"
        );
    }

    // (1b) Register-to-register propagation of a stale CODE/DATA pointer: a plain `mov reg, reg`
    // (or `movzx`/`movsx`-shaped move) with NO memory operand at all copies a stale source-range
    // value straight from one GPR into another. None of cases (2)/(2b)/(2c)/(2d)/(3)/(4) below
    // ever see this: every one of them is gated on `explicit_memory_operand_address`/
    // `memory_write_address` returning `Some`, which requires an `OpKind::Memory` operand to exist
    // on the instruction -- a bare two-register `mov` has none. Confirmed live (line-xfce-1,
    // dbus-daemon fork-child SIGSEGV): case (1) above translates `rip` (and, as a bonus, `rbp`)
    // when `rip` itself lands in the source range, but a `mov rdi, rbx`-shaped instruction executed
    // a few steps earlier in the SAME trapped run had already copied a still-untranslated
    // source-range value from `rbx` into `rdi` with no memory operand to trip any other case --
    // `rdi` was then dereferenced by a LATER (post-translation) instruction and faulted on the
    // real access violation this case exists to prevent. This also explains a delayed-by-real-
    // execution-time SIGSEGV (as opposed to one immediately following a logged heal, e.g. the
    // ~944ms gap between the last logged heal and `xfsettingsd`'s SIGSEGV in sub-session 23's
    // Run B): the stale register can sit unused for an arbitrary number of real instructions
    // between the propagating `mov` and the eventual dereference, since nothing about holding a
    // stale value in a register is itself observable without a case in this file re-checking it.
    //
    // Narrow and safe for the identical reason case (1)'s register translation is: fixing a live
    // register to the exact value `sys_clone`'s own `translate_reg!` would have produced for it is
    // not a guess, it is the same relocation map already proven correct for every other register at
    // fork-resume time. Restricted to a genuine data-movement mnemonic (`Mov`/`Movzx`/`Movsx` --
    // NOT `Test`/`Cmp`/`Xor`/etc, which merely happen to read a GPR operand that decodes the same
    // way `op0`/`OpKind::Register` does but carry no "this value becomes a live pointer" semantics;
    // an earlier draft of this case fired on those too and would have "translated" ordinary
    // comparison/flag operands that only coincidentally fall in the tracked source range, exactly
    // the false-positive shape every other case in this file already guards against). Also requires
    // the source value to be `MIN_POINTER_ALIGN`-aligned, the same tagged-integer guard case
    // (2c)/(2d) use, and no memory operand anywhere on the instruction (so this can never
    // double-fire alongside a case below that already handles the memory-operand form).
    //
    // Only `op1` (the sole source register for this narrow `dest, src` shape) is ever inspected or
    // translated here -- NEVER `op0`. `op0` is the write-only DESTINATION: reading its
    // pre-instruction value and "translating" it would translate whatever garbage happened to be
    // sitting in the destination register before this instruction overwrites it, corrupting an
    // unrelated register with no relationship to the actual stale pointer being propagated. An
    // earlier draft of this case iterated every `OpKind::Register` operand including `op0` and hit
    // exactly this: it silently truncated/corrupted a destination register's value on a `mov r32,
    // r32` reached with an incidentally source-range-shaped `op0`, an entirely different failure
    // than the one this case exists to fix, manifesting downstream as a host-level
    // `STATUS_ACCESS_VIOLATION` inside Line's own syscall dispatch (not the guest's ordinary
    // signal path) -- confirmed live and reverted before landing this narrower version.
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
        // Do not advance rip: retry the same instruction now that its source register holds the
        // translated value -- the CPU then performs the actual `dest <- src` copy/zero-extend
        // itself with correct semantics for the instruction's real operand width, exactly as if
        // the source register had never gone stale.
        return StepOutcome::Continue;
    }

    // (1c) `lea dest, [base+disp]` computing a new stale-range pointer from a stale base register.
    // `lea` never actually reads or writes memory (confirmed via `iced_x86`'s own
    // `InstructionInfoFactory::used_memory()`, which reports no access for it), so
    // `memory_write_address` below (which requires a real memory access) always returns `None` for
    // it, and case (2b)'s own gate -- `relocations.is_in_source(read_address)`, where
    // `read_address` is the COMPUTED `base+disp` result, not the base register's raw value --
    // silently fails to fire whenever `disp` is nonzero even though `base` itself is genuinely
    // stale: `base+disp` need not itself land in a tracked source range even when `base` does,
    // since `AddressRelocations`' source ranges are the parent's real pre-`fork()` mappings, not an
    // unbounded contiguous span, and a `disp` large enough to walk `base` out of its own mapping
    // (a common shape: `lea rdi, [rbx+0x18]` indexing into a struct field) breaks the false premise
    // that the destination address should be checked instead of the source register. Confirmed as
    // the specific remaining gap behind sub-session 23's `xfsettingsd` SIGSEGV surviving case
    // (1b) above: the repeating `rip=419518714`/`419518956` heal-storm pair immediately preceding
    // every observed crash never appeared as a "stale DATA pointer" WARN (case (2b)'s own log
    // line), ruling out case (2b) firing at all for this instruction.
    //
    // Narrow and safe for the same reason as case (1b): only the named base register is ever read
    // or translated, gated on the BASE register's own raw value (not any derived address) being a
    // genuine, aligned `is_in_source` hit -- never a guess. No index register handling: `lea`
    // shapes carrying a stale pointer in the index position rather than the base have not been
    // observed and would need independent justification before adding.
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
        // Do not advance rip: retry so the CPU recomputes `base+disp` from the now-translated base,
        // producing the correctly-relocated destination value itself.
        return StepOutcome::Continue;
    }

    let Some(address) = memory_write_address(&instruction, context) else {
        // (2b) The same stale-base-register case as (2) below, but for an instruction that only
        // READS through the stale pointer. `memory_write_address` deliberately reports only
        // operands `iced-x86` classifies as writes, so a plain `mov reg, [reg]` (or a `cmp`,
        // `test`, `movzx`, ...) whose base register still holds an untranslated PARENT-space
        // address was previously left completely alone -- and, because the parent's address space
        // is still mapped and live in the SAME host process, such a read does not fault. It
        // silently returns whatever the parent has since written at that address, so the child
        // proceeds on data the parent is concurrently mutating and freeing. Observed live in
        // bash's `list_length()` walking a linked list through a stale parent-space head pointer
        // in `r15`/`rbp`, loading a freed, allocator-poisoned `next` value
        // (`0xdfdfdfdfdfdfdfdf`) and faulting on the following dereference -- i.e. this
        // manifested as a use-after-free of the PARENT's memory, not as a fault at the stale
        // access itself, which is why every prior investigation pass saw only the downstream
        // poison value and never the stale read that produced it.
        //
        // The repair is exactly the one case (2) already performs and argues for: translate the
        // instruction's own named base/index register(s) through the same relocation map
        // `sys_clone` applies to every GPR at fork-resume time, then retry the same instruction.
        // It is strictly narrower than case (2) in the one way that matters for false positives:
        // there is no fallback kill here. If the address-forming registers cannot be translated
        // (i.e. no named register actually holds a translatable source-range address, so the
        // source-range hit was a coincidence of some other addressing form), this falls through
        // to `Continue` and the instruction executes exactly as it did before, unchanged.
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
                // (2c) Heal the slot the stale register value was itself just loaded from, exactly
                // as case (4) does for a register-indirect call/jmp target: without this, an
                // instruction reached via a genuine guest loop (e.g. a linked-list walk) that
                // reloads the same stale value from the same never-healed memory slot on every
                // iteration retries this instruction forever -- the register gets fixed each time,
                // but the SLOT it came from does not, so the next loop iteration reloads the exact
                // same stale value and re-triggers this identical trap. This closes a real,
                // independently confirmed gap: `AddressRelocations::
                // private_data_ranges_excluding_anonymous_mmap`'s doc comment records a live
                // repro (musl mallocng's own free-list/meta-object walk during `os.fork()`
                // startup) where narrowing the proactive fork-time heap sweep (which this case
                // does NOT depend on -- that narrowing was tried separately and reverted, see that
                // method's doc comment) exposed a livelock this case (2c) alone did not fully
                // close either, since that specific loop's stale base pointer is reached through
                // more indirection than one memory load can trace -- left as a known limitation
                // for a future pass, not claimed fixed here. Gated on the same soundness argument
                // as case (4): the value that made this trap fire (`stale_value`) must exactly
                // match the most recently recorded memory load, and the slot it came from must be
                // in the DESTINATION range (never the parent's own live memory) and not
                // heap-resident (`is_in_destination_heap_range`), the identical exclusion case
                // (3)/(4) apply, for the identical false-positive reason -- plus, when `offset != 0`
                // (the tracked register was advanced by `add`/`sub`/`lea` since the original load,
                // see `LastLoad::offset`'s own doc comment), a `MIN_POINTER_ALIGN` check on the
                // RAW loaded value itself (see that constant's doc comment): case (3)/(4) are
                // restricted to call/jmp targets, a context that on its own proves the value is
                // meant to be a pointer, but an OFFSET-CHAINED case (2c) hit only proves
                // `chain.current_value()` (`loaded_value + offset`) is genuinely in-source -- the
                // RAW `chain.loaded_value` on its own could still be an ordinary tagged/packed
                // integer that merely coincides numerically with a tracked source range once the
                // offset is added back in, so alignment on the raw value is the only guard against
                // "healed" into an equally bogus, misaligned destination -- observed live
                // corrupting mallocng bookkeeping this exact way.
                //
                // When `offset == 0`, `chain.loaded_value` and `chain.current_value()` (==
                // `stale_value`, already required by the check above) are the IDENTICAL value --
                // and `stale_value` itself was already established, at the OUTER case (2b) gate
                // this block is nested inside, as a genuine `is_in_source` hit on the register the
                // faulting instruction's own memory operand names as its base/index -- i.e. proof
                // the value is actively being used as a pointer, strictly stronger evidence than
                // the alignment heuristic exists to approximate. Requiring 16-byte alignment on
                // top of that already-proven case only rejects genuine mid-buffer pointers (e.g. a
                // running cursor into an `argv` string being copied byte-by-byte, never itself a
                // fresh allocator-chunk start) -- confirmed live (the `dbus-launch`/`sleep 8`
                // argv-corruption repro): 4 of 5 stale-DATA-pointer-read traps had a fully
                // zero-offset matching chain (`chain.current_value() == stale_value`,
                // `chain.offset == 0`) but were rejected purely on `MIN_POINTER_ALIGN`, leaving the
                // slot never healed and the identical stale value reloaded on the loop's next
                // byte-copy iteration. So the alignment gate now applies only when `offset != 0`,
                // where `chain.loaded_value` alone genuinely lacks the outer proof.
                if let Some(stale_value) = stale_value
                    && let Some(chain) = tls.fork_verify_last_load.get()
                    && chain.current_value() == stale_value
                    && relocations.is_in_destination(chain.load_address)
                    && !relocations.is_in_destination_heap_range(chain.load_address)
                    && (chain.offset == 0 || chain.loaded_value.is_multiple_of(MIN_POINTER_ALIGN))
                    && let Some(translated) = relocations.translate(chain.loaded_value)
                {
                    if crate::veh_trace_enabled() {
                        eprintln!(
                            "[fork_verify] HEAL case=2c load_address={:#x} offset={:#x} old={:#x} new={translated:#x} rip={rip:#x}",
                            chain.load_address, chain.offset, chain.loaded_value,
                        );
                    }
                    line_util_log::warn!(
                        rip:? = rip, load_address:? = chain.load_address, stale_value:? = chain.loaded_value,
                        translated:? = translated, mnemonic:? = instruction.mnemonic();
                        "fork_verify: stale DATA pointer previously loaded from memory slot (through zero or more constant-offset hops), patching slot in place"
                    );
                    write_usize_fault_tolerant(chain.load_address, translated);
                }
                // Do not advance rip: retry the same instruction now that its address-forming
                // register(s) have been corrected.
                return StepOutcome::Continue;
            }
        }

        // (2d) Stack-relative read of a stale VALUE (as opposed to (2b)'s stale ADDRESS): a plain
        // `mov reg, [rsp+disp]`/`[rbp+disp]` load whose *read address* is perfectly valid
        // destination-space memory (the child's own stack, never flagged by (2b) above) but whose
        // *loaded value* is itself an untranslated source-range pointer. This is the shallow-
        // post-fork-unwind case `fixup_stale_stack_pointers` already proactively targets, reached a
        // moment too late for that one-shot scan: a value that already sat in a to-be-scanned stack
        // slot at the instant `fork()` returned is caught there, but a value the child's OWN early
        // execution copies onto the stack a few instructions later (e.g. musl's `fork()` unwind
        // reloading a stale `self` pointer that was spilled to the stack by the CALLER, one frame
        // above where the proactive scan's margin ends, then re-pushed a few instructions further
        // down) is not -- the proactive pass only ever runs once, against memory as it existed at
        // that one moment.
        //
        // Confirmed live: musl's `fork()` (`src/process/fork.c`) reloads its own `self` argument
        // (cached across the `_Fork()` call in a stack slot) via `mov rcx, [rsp+8]` immediately
        // after resuming, then walks `self->next` in a loop comparing against this stale `rcx` --
        // the loop this case exists to close never terminates because `rcx` never becomes
        // reachable from any translated pointer, since it was never translated at all.
        //
        // Restricted to `[rsp+disp]`/`[rbp+disp]` addressing (no other base register, no index) --
        // the same narrow, structurally-safe addressing shape `fixup_stale_stack_pointers` already
        // trusts for exactly this reason: ordinary stack-relative locals/spills, not heap or
        // `.data` bookkeeping where a coincidentally-range-shaped small integer is a real risk (see
        // this module's and that function's own extensive false-positive history). The loaded value
        // must independently satisfy `is_in_source` (a genuine, exact relocation-map hit, not a
        // heuristic guess) and `MIN_POINTER_ALIGN` (the same tagged-integer guard case (2c) uses)
        // before the slot is healed.
        if matches!(instruction.memory_base(), Register::RSP | Register::RBP)
            && instruction.memory_index() == Register::None
            && let Some(read_address) = explicit_memory_operand_address(&instruction, context)
            && !relocations.is_in_source(read_address)
            && let Some(loaded_value) = read_usize_fault_tolerant(read_address)
            && loaded_value.is_multiple_of(MIN_POINTER_ALIGN)
            && relocations.is_in_source(loaded_value)
            && let Some(translated) = relocations.translate(loaded_value)
        {
            if crate::veh_trace_enabled() {
                eprintln!(
                    "[fork_verify] HEAL case=2d read_address={read_address:#x} old={loaded_value:#x} new={translated:#x} rip={rip:#x}",
                );
            }
            line_util_log::warn!(
                rip:? = rip, read_address:? = read_address, stale_value:? = loaded_value,
                translated:? = translated, mnemonic:? = instruction.mnemonic();
                "fork_verify: stack slot holding a stale DATA pointer detected on read, patching slot in place"
            );
            write_usize_fault_tolerant(read_address, translated);
            // Do not advance rip: retry the same instruction now that the slot it reads holds the
            // translated value.
            return StepOutcome::Continue;
        }

        advance_last_load(tls, &instruction, context, relocations);
        return StepOutcome::Continue;
    };

    if crate::veh_trace_enabled() && relocations.is_in_destination_executable_range(address) {
        eprintln!(
            "[fork_verify] tid={:?} on_single_step: WRITE INTO DESTINATION-EXECUTABLE range rip={rip:#x} address={address:#x} mnemonic={:?}",
            std::thread::current().id(),
            instruction.mnemonic(),
        );
    }

    if relocations.is_in_source(address) {
        // As with the code-pointer case above: the stale value driving this write is not
        // arbitrary guest data, it is the *base/index register* the instruction itself names
        // (`memory_base`/`memory_index`), most likely reloaded from one of the same pre-`fork()`
        // stack/TCB slots the proactive scan already covers for the common case, reached here a
        // different way (see the code-pointer case's comment). If that exact register is itself a
        // translatable source-range address, fixing the register (there is nowhere to write "the
        // address" back to after the fact) and retrying the *same* instruction is exactly as
        // sound as the register translation `sys_clone` already does for every GPR at fork-resume
        // time. Only do this for a register-relative form we can name and rewrite; anything else
        // still falls through to the kill below.
        if translate_memory_operand_registers(&instruction, context, relocations) {
            line_util_log::warn!(
                rip:? = rip, address:? = address, mnemonic:? = instruction.mnemonic();
                "fork_verify: stale DATA pointer detected, translating base/index register(s) and retrying"
            );
            // Do not advance rip: retry the same instruction now that its address-forming
            // register(s) have been corrected.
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

    // (3) Indirect control transfer through a stale GOT/function-pointer-style memory slot:
    // `call [mem]` / `jmp [mem]` reads (never writes) the target address from memory, so case (2)
    // above -- which only inspects operands `iced-x86` classifies as writes -- never sees it. If
    // that read's effective address is itself in a DESTINATION range (i.e. it is the child's own,
    // legitimately-owned copy of some `.got`/`.data`/vtable-style slot -- never the parent's, since
    // a stale *address of the slot itself* would already have been caught as an ordinary data-read
    // fault or handled by `fixup_stale_stack_pointers`'s proactive pass) and the *value* stored
    // there is a stale, untranslated SOURCE-range pointer, heal the slot in place immediately, so
    // every subsequent call through the same slot (a `call [rip+offset]` PLT/GOT stub is by far the
    // most common shape, and gets executed repeatedly, not just once) reads the already-correct
    // destination pointer directly.
    //
    // Restricted deliberately to instructions `iced-x86` classifies as an indirect call/jmp
    // (rather than firing on every memory read whose loaded value happens to fall in a source
    // range): an earlier version of this fix generalized to any explicit-memory-operand read,
    // reasoning that a plain `mov reg, [slot]` feeding a *later* `call reg` was an equally valid
    // stale-pointer vector case (1) alone could not trace back to its origin slot. That
    // generalization introduced a real false-positive hazard this narrower form avoids: ordinary
    // small-integer program data can coincidentally fall inside a tracked source range (source
    // ranges can include low addresses, e.g. a small `brk`-adjacent value) with no relation to a
    // pointer at all, and "translating" it is not a no-op -- it corrupts a legitimate data slot by
    // overwriting it with an unrelated destination address. Observed directly: a slot healed with
    // `stale_value=286028520` (not a plausible 64-bit pointer) got overwritten with a `translated`
    // value that then desynchronized later execution instead of fixing anything. Restricting back
    // to call/jmp targets keeps the same soundness argument as case (1) and case (2): the read is
    // only ever treated as a pointer when the instruction itself is about to use it as one.
    //
    // `load_address` is ALSO excluded when it falls in the DESTINATION heap
    // (`is_in_destination_heap_range`), for the same reason `fixup_stale_elf_data_pointers`
    // excludes the heap from its own proactive scan (see that function's doc comment in
    // `line_shim_linux::syscalls::process`): the heap is dominated by live, allocator-managed
    // payload data, not code-pointer-shaped slots, so even restricting to call/jmp *targets* is
    // not enough there -- a heap slot can transiently hold a small integer that both (a) is the
    // explicit memory operand of some unrelated indirect call/jmp reached via a mis-decoded or
    // coincidental control-flow shape, and (b) happens to numerically fall in a tracked source
    // range. Confirmed live: this exact case was found healing (i.e. corrupting) a live heap slot
    // holding the tail bytes -- including the NUL terminator -- of a freshly-`fork()`ed shell's
    // `argv` string being prepared for `execve()`, observed via a real interactive repro
    // (`apk add nodejs` then `node --version`, and independently reproduced with plain `busybox`
    // after heap-churning fork/exec cycles) that stopped reproducing whenever this module's own
    // `LINE_VEH_TRACE` tracing was enabled -- a timing-sensitivity signature consistent with a
    // narrow single-step healing false-positive, not a deterministic layout bug.
    if (instruction.is_call_near_indirect() || instruction.is_jmp_near_indirect())
        && let Some(load_address) = explicit_memory_operand_address(&instruction, context)
        && relocations.is_in_destination(load_address)
        && !relocations.is_in_destination_heap_range(load_address)
        && let Some(stale_value) = read_usize_fault_tolerant(load_address)
        // Case (2c)/(2d) both already require the loaded value to satisfy `MIN_POINTER_ALIGN`
        // before trusting `relocations.translate` -- this case never did, despite reading a value
        // out of memory the exact same way and having the exact same "an ordinary integer happens
        // to numerically fall in a tracked range" false-positive risk this constant exists to
        // close. Confirmed live (a separate `execve` argv-corruption repro, `node`
        // `child_process.spawn()` with 2+ arguments): a short C string's own trailing bytes,
        // reached via SOME indirect call/jmp target slot elsewhere on the stack, satisfied every
        // existing condition here (a real destination address, non-heap, `translate` succeeding)
        // while being an ordinary, misaligned, non-pointer value -- getting healed and destroying
        // the string. `MIN_POINTER_ALIGN` costs nothing for the genuine case this branch exists
        // for (every real GOT/PLT-style code pointer this allocator or linker ever hands out is at
        // least this aligned) and rejects exactly this shape of coincidental match.
        && stale_value.is_multiple_of(MIN_POINTER_ALIGN)
        && let Some(translated) = relocations.translate(stale_value)
    {
        if crate::veh_trace_enabled() {
            eprintln!(
                "[fork_verify] HEAL case=3 load_address={load_address:#x} in_exec_range={} old={stale_value:#x} new={translated:#x} rip={rip:#x}",
                relocations.is_in_destination_executable_range(load_address),
            );
        }
        line_util_log::warn!(
            host_tid:? = std::thread::current().id(),
            rip:? = rip, load_address:? = load_address, stale_value:? = stale_value,
            translated:? = translated, mnemonic:? = instruction.mnemonic();
            "fork_verify: stale CODE pointer in indirect call/jmp target slot detected, patching slot in place"
        );
        write_usize_fault_tolerant(load_address, translated);
    }

    // (4) Register-indirect control transfer (`call reg` / `jmp reg`) through a value that was
    // itself loaded from a stale GOT/TCB-style memory slot one or more instructions earlier. Case
    // (3) above only sees the read when it is the *explicit memory operand of the call/jmp itself*
    // (`call [mem]`); it cannot see a `mov reg, [slot]` followed later by `call reg`, since that
    // call's only operand is a register, with no memory operand to trace back to a slot at all.
    // Case (1) still catches the resulting stale `rip` once the transfer actually happens (a stale
    // `rip` is a stale `rip` regardless of how it got there) and heals the live register -- but
    // with no slot to patch, the same call site reads the identical stale value out of the same
    // slot again next time, and this trap re-fires on the exact same `rip` forever. This is
    // precisely the shape `.gm/prd.yml`'s `residual-second-fork-verify-corruption-bug` row
    // documents: the same stale source-range `rip` recurring verbatim across many single-step
    // traps even with case (1)'s `[rsp-8]` slot healing active.
    //
    // Closing this safely (without reintroducing case (3)'s false-positive hazard above) requires
    // knowing, with certainty, that the *specific* value about to be used as a call/jmp target was
    // itself just read from a *specific* memory slot -- not merely that some earlier instruction
    // read some source-range-shaped value from memory. `last_memory_load` (updated unconditionally
    // below at the end of every step, independent of whether this step turned out to be
    // suspicious) tracks exactly that: the `(address, value)` of the most recent explicit-memory-
    // operand read, from any instruction, from the previous single-step. If this step is a
    // register-indirect call/jmp whose target register's value matches that recorded value
    // exactly, the slot it came from is safe to heal -- the same soundness argument as case (3),
    // just with one more established fact (the value truly is about to be used as a control-
    // transfer target, not merely data that resembles a pointer).
    //
    // `load_address` must itself be in the DESTINATION (child) address space before we write
    // through it -- the identical requirement case (3) enforces via `is_in_destination` just above.
    // Without this check, `load_address` can be a SOURCE-space (parent) address: per
    // `AddressRelocations::is_in_source`'s doc comment, the parent's original mappings are never
    // unmapped after `fork()`, so a stale, not-yet-relocated GOT/TCB slot address is still live,
    // writable host memory in the child's own process too -- `write_usize_fault_tolerant` cannot
    // tell the difference and will happily patch it. That silently corrupts the PARENT's own
    // live GOT/PLT-style slot with a DESTINATION-space (child) pointer, which the parent later
    // reads back and jumps/calls through, itself faulting (typically at a stale or NULL address,
    // since the child's mappings may have since been torn down by `exec()`/exit) -- observed in
    // practice as the parent shell's own untouched OS thread taking a first-chance
    // `STATUS_ACCESS_VIOLATION` with `CONTEXT.Rip == 0` moments after an unrelated `fork()` child
    // exits, confirmed live via a debugger (`Rip == 0`, faulting address `0`, an "attempt to
    // execute non-executable address 0" record, and a walked stack whose top return-address slot
    // is literally `0x0`) despite the parent thread never itself running under verification.
    //
    // `load_address` is also excluded when it falls in the DESTINATION heap, for the identical
    // reason case (3) excludes it (see that case's comment) -- `last_memory_load` itself never
    // records a heap-resident load in the first place (see the tracking update below), so that
    // half of this check is technically redundant today, but kept here too as defense in depth
    // against a future change to that tracking that reintroduces heap addresses without noticing
    // this heal path.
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
        if crate::veh_trace_enabled() {
            eprintln!(
                "[fork_verify] HEAL case=4 load_address={:#x} offset={:#x} in_exec_range={} old={:#x} new={translated:#x} rip={rip:#x}",
                chain.load_address,
                chain.offset,
                relocations.is_in_destination_executable_range(chain.load_address),
                chain.loaded_value,
            );
        }
        line_util_log::warn!(
            rip:? = rip, load_address:? = chain.load_address, stale_value:? = chain.loaded_value,
            translated:? = translated, mnemonic:? = instruction.mnemonic();
            "fork_verify: stale CODE pointer previously loaded from memory slot (through zero or more constant-offset hops) into register, patching slot in place"
        );
        write_usize_fault_tolerant(chain.load_address, translated);
    }

    // Record this step's memory read (if any) for case (4) on the *next* step, regardless of
    // whether this step was itself flagged -- the read that matters is whichever one happened
    // most recently right before a register-indirect call/jmp, which may be several ordinary
    // (non-suspicious) steps earlier if intervening instructions don't also read memory.
    //
    // A heap-resident load is never recorded at all (rather than recorded and filtered out only
    // at heal time in case (4) above): the heap is live payload data, not a plausible source of a
    // genuine stale code pointer, so tracking it here serves no purpose case (4)'s exclusion check
    // doesn't already cover, and not recording it keeps this the single source of truth for "was
    // this ever a candidate slot" rather than splitting that decision across two places.
    advance_last_load(tls, &instruction, context, relocations);

    StepOutcome::Continue
}

/// If `instruction`'s memory operand's base and/or index register currently holds a value that
/// falls in one of `relocations`'s SOURCE ranges, rewrites that register (in `context`) to the
/// corresponding DESTINATION address and returns `true`. A no-op (returning `false`) if neither
/// register is translatable, so the caller can fall back to killing the child.
///
/// This deliberately only ever touches the specific register(s) `instruction` itself names as a
/// memory base/index -- never a blind scan of every register or of memory -- so it cannot "fix"
/// an unrelated register that happens to coincidentally look like a source-range address.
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
            // A translation that leaves the value unchanged is not a heal. Writing it back and
            // resuming (what this did before) re-executes the identical faulting instruction with
            // the identical register, forever: the caller sees "success" and retries, the CPU
            // faults again on the same address, and nothing ever changes -- an infinite loop that
            // presents as a hang, never as the real fault. Declining here lets the fault dispatch
            // normally instead.
            if translated == value {
                continue;
            }
            write_register_value(reg, translated, context);
            translated_any = true;
        }
    }
    translated_any
}

/// Writes `value` into the 64-bit register (or enclosing 64-bit register, for narrower
/// sub-registers) named by `register` in `context`.
fn write_register_value(register: Register, value: usize, context: &mut CONTEXT) {
    let full = register.full_register();
    // This crate's only target is `x86_64`, so `usize` and `u64` are the same width; exact, never
    // truncating.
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
        // `register_value` never returns `Some` for anything else, so `translate_memory_operand_
        // registers` never calls this with any other register.
        _ => {}
    }
}

/// The two 64-bit halves of `xmm[index]`, or `None` when `context` carries no floating-point state.
///
/// The `CONTEXT` a trap hands this module is the OS's own `EXCEPTION_POINTERS::ContextRecord`, which
/// `vectored_exception_handler` passes through verbatim and which Windows fills with
/// `CONTEXT_FLOATING_POINT` -- so in practice the XMM state is there. The flag is what says so, and
/// inventing an XMM value from a context that never captured one would silently corrupt the guest's
/// SIMD state, which is worse than the stale pointer this exists to heal. `ctxwatch.rs` reads the
/// same union field the same way.
fn xmm_lanes(context: &CONTEXT, index: usize) -> Option<[usize; 2]> {
    if context.ContextFlags & CONTEXT_FLOATING_POINT_AMD64 == 0 {
        return None;
    }
    // SAFETY: `FltSave` is only meaningful when `CONTEXT_FLOATING_POINT` is set, which the check
    // above just established; `XmmRegisters` is a fixed 16-element array of `M128A`.
    let registers = unsafe { context.Anonymous.FltSave.XmmRegisters };
    let lane = registers.get(index)?;
    // `M128A::High` is signed in `windows-sys`; the bit pattern is what matters, and `usize` is 64
    // bits wide on this crate's only target.
    #[allow(
        clippy::cast_sign_loss,
        clippy::cast_possible_truncation,
        reason = "usize is 64 bits on this crate's only target (x86_64 Windows), so u64 and i64 lanes map to usize without loss; the sign is the bit pattern, not a value"
    )]
    Some([lane.Low as usize, lane.High as usize])
}

/// Writes `value` into one 64-bit half of `xmm[index]`, returning `false` (and writing nothing) when
/// `context` carries no floating-point state -- see [`xmm_lanes`].
#[allow(
    clippy::cast_possible_wrap,
    reason = "usize is 64 bits on this crate's only target; the value is written as its bit pattern into the i64 lane"
)]
fn write_xmm_lane(context: &mut CONTEXT, index: usize, lane: usize, value: usize) -> bool {
    if context.ContextFlags & CONTEXT_FLOATING_POINT_AMD64 == 0 {
        return false;
    }
    // SAFETY: same union-field argument as [`xmm_lanes`], plus `get_mut` bounds-checking `index`.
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

/// Heals the stale source-range pointers an SSE *store* is about to write into memory -- the one
/// stale-pointer shape every other case in this module is structurally unable to reach.
///
/// Cases (1)/(1b)/(2)/(2b)/(2c)/(2d)/(3)/(4) all key off `rip` or off a *memory operand's*
/// base/index register: they heal the ADDRESS an instruction is about to use. A
/// `movups [rax], xmm0` has an already-valid address and stale DATA -- the 16 bytes in `xmm0` can
/// hold a pointer copied out of the pre-`fork()` source range, and the store writes it into the
/// child's memory without faulting at all. The corruption only surfaces later, when something
/// dereferences it: far past any single-step bound, and at a `rip` that is itself already
/// translated, so no AV-path healer recognises it either.
///
/// A `#DB` from `EFLAGS.TF` fires *before* the trapped instruction executes, so correcting `xmm0`
/// here means the store then writes the translated value.
///
/// Soundness is the same narrow argument case (1)'s register translation uses: a lane is rewritten
/// only when it is byte-for-byte a value inside the relocation map's own source range AND the map
/// sends it somewhere else -- the identical test [`translate_memory_operand_registers`] applies to a
/// GPR, applied per 64-bit lane. Returns `true` iff at least one lane was healed.
fn translate_stale_xmm_store_lanes(
    instruction: &Instruction,
    context: &mut CONTEXT,
    relocations: &line::mm::AddressRelocations,
) -> bool {
    if crate::veh_gates().forkverify_xmm_off {
        return false;
    }
    heal_xmm_store_lanes(instruction, context, |value| {
        if relocations.is_in_source(value) {
            relocations.translate(value)
        } else {
            None
        }
    })
}

/// The policy-free half of [`translate_stale_xmm_store_lanes`]: everything about the shape (which
/// mnemonics, which lanes) with the "is this lane a stale pointer, and where does it go" decision
/// injected as `translate`. Keeping the gate and the address-space map out of it is what makes the
/// shape unit-testable without a real `AddressRelocations`.
fn heal_xmm_store_lanes(
    instruction: &Instruction,
    context: &mut CONTEXT,
    translate: impl Fn(usize) -> Option<usize>,
) -> bool {
    use iced_x86::Mnemonic;
    // Store-shaped only: memory destination, register source.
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
    // `op1_register()`, NOT `.full_register()`: for an SSE store iced reports the *full* register
    // as `ZMM0`, so a match on `XMM0..XMM15` after `full_register()` never matches and the healer
    // silently never fires. The mnemonics matched above are the 128-bit forms (an EVEX-encoded
    // store decodes as `Vmovups`/`Vmovaps` and is deliberately not handled here), so the operand's
    // own register is the `xmm` one.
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
        // A translation that leaves the value where it was is not a heal, exactly as case (1)
        // treats a no-op `rip` translation.
        if translated == value {
            continue;
        }
        healed_any |= write_xmm_lane(context, index, lane, translated);
    }
    healed_any
}

/// Reads up to `buf.len()` bytes of instruction encoding at `rip`, stopping at the first byte
/// that cannot be read. Returns how many bytes were read.
///
/// Guards against the (rare, but real) case of an instruction sitting so close to the end of a
/// mapping that a full 15-byte fetch would run off the end of it -- which would otherwise fault
/// inside the vectored exception handler.
///
/// Exposed under a `pub(crate)` alias below for diagnostic use from [`crate::vectored_exception_handler`].
pub(crate) fn read_code_bytes_for_diagnostics(rip: usize, buf: &mut [u8]) -> usize {
    read_code_bytes(rip, buf)
}

/// Diagnostic-only: reads the `usize` at `addr`, or `None` if that address is not readable.
///
/// Used by [`crate::vectored_exception_handler`]'s `rip == 0` diagnostic to inspect the faulting
/// guest stack, distinguishing a guest-side `ret` off a zeroed stack slot from host-side
/// corruption of the saved guest context.
pub(crate) fn read_stack_word_for_diagnostics(addr: usize) -> Option<usize> {
    if addr == 0 || !addr.is_multiple_of(core::mem::align_of::<usize>()) || !is_readable(addr) {
        return None;
    }
    // SAFETY: `addr` is aligned and was just shown to be readable.
    Some(unsafe { core::ptr::read(addr as *const usize) })
}

fn read_code_bytes(rip: usize, buf: &mut [u8]) -> usize {
    // This function's original premise ("the CPU already fetched the instruction at `rip`, so at
    // minimum its own page is readable") only holds when `rip` really is the address the CPU just
    // faulted/trapped at. Every diagnostic call site in `vectored_exception_handler`'s
    // `LINE_VEH_TRACE`/`diag_fataldump_enabled` block instead passes an arbitrary COMPUTED
    // address (`rdi.wrapping_sub(0x10)` as a guest `meta_slot`, `context.Rsp`, a reverse-
    // translated fork_verify source address, ...) that the CPU never touched at all -- for those,
    // the old code skipped straight to `copy_nonoverlapping` whenever the read fit within the
    // remainder of `rip`'s containing page, with no check that `rip` itself was even mapped.
    // Confirmed live: a guest NULL-pointer dereference (`rdi == 0`) reaching this diagnostic block
    // computed `meta_slot = 0usize.wrapping_sub(0x10) == 0xfffffffffffffff0`, whose "page
    // remainder" (0x10 bytes) happened to exceed the 8-byte read length, so the missing check let
    // an unconditional `copy_nonoverlapping` dereference that wild pointer -- crashing a second
    // time *inside the exception handler itself*, with no exception frame set up to cleanly
    // recover, cascading into a garbage-register/stack-overflow crash of the whole host process
    // instead of the guest's original fault ever reaching the shim as an ordinary SIGSEGV.
    if buf.is_empty() || !is_readable(rip) {
        return 0;
    }
    let page_size = 0x1000usize;
    // `rip` itself is now confirmed readable. Bytes up to the end of `rip`'s own page are
    // therefore readable too; never read past that boundary unless the next page is demonstrably
    // part of the same committed region.
    let to_page_end = page_size - (rip & (page_size - 1));
    let readable = if to_page_end >= buf.len() || is_readable(rip + to_page_end) {
        buf.len()
    } else {
        to_page_end
    };
    // SAFETY: `rip` was just shown to be readable, and `readable` bytes starting there stay within
    // the same committed region per the checks above.
    unsafe {
        core::ptr::copy_nonoverlapping(rip as *const u8, buf.as_mut_ptr(), readable);
    }
    readable
}

/// Whether `addr` is in a committed, readable region of the host address space.
///
/// Single-byte question: callers that go on to read more than one byte must use
/// [`is_readable_range`] instead, or they reintroduce the straddling-access fault
/// [`readable_and_writable`] documents.
pub(crate) fn is_readable(addr: usize) -> bool {
    readable_and_writable(addr, 1).0
}

/// Whether every byte of `addr..addr + len` is in one committed, readable region.
pub(crate) fn is_readable_range(addr: usize, len: usize) -> bool {
    readable_and_writable(addr, len).0
}

/// A single `VirtualQuery` call answering both "is `addr` in a committed, readable region" and
/// "is `addr` in a committed, writable region" of the host address space -- the shared query
/// [`is_readable`] and [`write_usize_fault_tolerant`] both need, split out so a caller needing
/// both answers (like `write_usize_fault_tolerant`'s common RELRO/GOT-healing path) pays for one
/// Windows kernel round-trip instead of two. `VirtualQuery` walks the process's VAD tree, whose
/// cost scales with the process's total committed memory (confirmed independently: real-world
/// tools like Cheat Engine measure a visible slowdown from repeated `VirtualQuery`/
/// `VirtualQueryEx` calls against a large address space) -- this is called from `fork_verify`'s
/// single-step-triggered healing path, potentially thousands of times per verified `fork()`
/// child, so halving the syscall count here is a real, input-size-independent win on every call,
/// largest exactly where it matters most (a large guest process forking).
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
    // The region must cover the WHOLE access, not just its first byte.
    //
    // `VirtualQuery` describes the region containing `addr`; a caller then reading `len` bytes
    // from there straddles into the NEXT region whenever `addr` sits within `len` of this one's
    // end -- and the next region is routinely uncommitted (a guard gap, or simply the end of a
    // mapping). The check said "readable" and the access faulted, inside a vectored exception
    // handler, with no exception-table entry: fatal.
    //
    // This was long assumed impossible, on the grounds that callers "only ever pass addresses
    // inside a tracked destination range, always mapped with room for a full `usize`". That holds
    // for a return-address slot. It does NOT hold for `read_usize_fault_tolerant`'s other callers,
    // which pass an address DECODED FROM A GUEST INSTRUCTION'S MEMORY OPERAND -- an arbitrary
    // guest address with no relationship to any mapping boundary. `mate-session` died reproducibly
    // on exactly that load (`on_single_step+0x3da6`, confirmed by the fault moving when the load
    // was changed).
    //
    // Deliberately conservative: an access spanning two ADJACENT committed regions is reported
    // unreadable rather than walked region by region. Declining to heal a slot is always safe;
    // faulting inside the handler is not, and a straddling heal target is vanishingly rare next to
    // the boundary case this exists to reject.
    let region_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
    if addr.saturating_add(len) > region_end {
        return (false, false);
    }
    // A `MEM_IMAGE` region is a loaded module -- line's own executable or a DLL. Guest
    // mappings are never `MEM_IMAGE` (they come from `VirtualAlloc2`/`MapViewOfFile3`, i.e.
    // `MEM_PRIVATE`/`MEM_MAPPED`), so a heal that wants to WRITE one is always wrong. It is
    // reported as not-writable here rather than not-readable: this same query backs `is_readable`,
    // and reading an image page is perfectly legitimate (`read_code_bytes` does it for guest-code
    // diagnostics), so suppressing readability too would break unrelated callers.
    let is_image = mbi.Type == Win32_Memory::MEM_IMAGE;
    (
        mbi.Protect & NO_ACCESS == 0,
        !is_image && mbi.Protect & WRITABLE != 0,
    )
}

/// Like [`is_readable`], but additionally returns the FULL extent of the committed-and-readable
/// region `addr` falls in, so a caller walking many addresses can skip re-querying for every
/// subsequent one that falls in the SAME region it already has the bounds of.
///
/// # Why this exists
///
/// `VirtualQuery`'s cost scales with the process's total committed memory (see
/// `readable_and_writable`'s own doc comment) -- a real cost this function's only caller,
/// `spawn_cross_process_fork_child`'s page-by-page memory copy, was paying ONCE PER 4KiB PAGE of
/// every cross-process fork, even though a real guest mapping is typically many megabytes of ONE
/// contiguous committed region. Measured live (`LINE_DIAG_FORK_TIMING=1`): a single 173MB
/// region (one guest process's shared-library reservation group, ~42,000 pages) took 23-25 REAL
/// SECONDS to copy, reproducibly, on every single fork of that guest -- batching the destination
/// `WriteProcessMemory` calls instead (tried first) measured WORSE, not better, confirming the
/// `VirtualQuery`-per-page cost on this, the READ side, was the actual bottleneck all along. A
/// single query per region instead of per page turns ~42,000 kernel round-trips into one.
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

/// Like [`readable_region`] but also reports the extent of a NON-readable region, so a caller
/// walking many pages can skip the whole unreadable run with one query.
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

/// If `instruction` writes to memory, computes the effective address it writes to from its
/// operands plus the live register values in `context`.
///
/// Returns `None` for instructions that do not write memory at all, and for the handful of forms
/// whose effective address cannot be resolved from the trapped register state alone.
fn memory_write_address(instruction: &Instruction, context: &CONTEXT) -> Option<usize> {
    // Does any operand write memory?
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

    // Push/pop-style implicit stack writes target `rsp`, which is always translated for the
    // child, and are covered by the `rsp` value in the context anyway; the general path below
    // handles them via `OpKind::Memory` when they have an explicit memory operand, and via the
    // used-memory info otherwise. Compute the address from the explicit memory operand when there
    // is one -- that is the case that can carry a stale pointer.
    if let Some(address) = explicit_memory_operand_address(instruction, context) {
        return Some(address);
    }

    // No explicit memory operand: an implicit stack access (`push`, `call`, ...). Those target
    // `rsp`, which `fork()` translates, so they are not a stale-pointer vector -- and the
    // `is_in_source` check below would harmlessly reject them anyway. Report the stack address so
    // the check is still applied.
    let used = info.used_memory().first()?;
    if used.base() == Register::RSP || used.base() == Register::RBP {
        // Exact on this crate's only target (`x86_64`): a 64-bit displacement fits `usize` as-is.
        #[allow(clippy::cast_possible_truncation)]
        let displacement = used.displacement() as usize;
        return Some(register_value(used.base(), context)?.wrapping_add(displacement));
    }
    None
}

/// Computes the effective address of `instruction`'s explicit memory operand (if it has one) from
/// the live register values in `context`, regardless of whether that operand is read or written.
///
/// Returns `None` if `instruction` has no explicit `OpKind::Memory` operand, or its address cannot
/// be resolved from the trapped register state alone.
fn explicit_memory_operand_address(instruction: &Instruction, context: &CONTEXT) -> Option<usize> {
    for i in 0..instruction.op_count() {
        if instruction.op_kind(i) != OpKind::Memory {
            continue;
        }
        // Exact on this crate's only target (`x86_64`): a 64-bit displacement fits `usize` as-is.
        #[allow(clippy::cast_possible_truncation)]
        let mut address = instruction.memory_displacement64() as usize;
        match instruction.memory_base() {
            // `None`: no base register to add. `RIP`/`EIP`: RIP-relative addressing, and
            // `memory_displacement64` already folded in the instruction pointer -- both leave
            // `address` unchanged, but are kept as distinct arms since they mean different things.
            Register::None | Register::RIP | Register::EIP => {}
            base => address = address.wrapping_add(register_value(base, context)?),
        }
        if instruction.memory_index() != Register::None {
            let index = register_value(instruction.memory_index(), context)?;
            // `memory_index_scale()` is one of 1/2/4/8; always fits `usize`.
            #[allow(clippy::cast_possible_truncation)]
            let scale = instruction.memory_index_scale() as usize;
            address = address.wrapping_add(index.wrapping_mul(scale));
        }
        return Some(address);
    }
    None
}

/// Reads a `usize` from `addr` via a fault-tolerant access, returning `None` if `addr` is not in a
/// committed, readable region.
fn read_usize_fault_tolerant(addr: usize) -> Option<usize> {
    if !is_readable_range(addr, core::mem::size_of::<usize>()) {
        return None;
    }
    // SAFETY: the check above confirmed all `size_of::<usize>()` bytes at `addr` lie inside one
    // committed, readable region -- the whole access, not merely its first byte. Several of this
    // function's callers pass an address decoded from a guest instruction's memory operand, which
    // has no relationship to any mapping boundary, so the range form is required rather than
    // merely tidier; see `readable_and_writable`.
    Some(unsafe { core::ptr::read_unaligned(addr as *const usize) })
}

/// Writes `value` as a `usize` to `addr` via a fault-tolerant access, doing nothing if `addr` is
/// not in a committed region at all.
///
/// If `addr` is committed but currently read-only (e.g. a `.got`/`.data.rel.ro`-style slot RELRO
/// or the dynamic linker has already marked read-only post-relocation -- exactly the shape of a
/// GOT/PLT entry, one of the most common slots this module ever needs to heal), the region's
/// protection is temporarily switched to writable, the write performed, and the *original*
/// protection restored immediately after -- never left more permissive than it started. Without
/// this, healing a read-only slot silently no-ops (as a plain `is_writable` gate would), which is
/// exactly the residual this function's callers exist to close: a GOT/PLT-style slot healed once
/// by [`on_single_step`]'s memory-read case appeared to patch successfully (the call site logs
/// unconditionally) but the value silently never changed, so the identical stale pointer kept
/// being read back out on every subsequent call through the same slot.
fn write_usize_fault_tolerant(addr: usize, value: usize) {
    use windows_sys::Win32::System::Memory as Win32_Memory;

    // NEVER heal outside the guest's own address range.
    //
    // Everything this function exists to patch is guest memory: a stale pointer sitting in a
    // forked child's data. The address it is handed, though, is derived from decoded guest
    // instruction operands and live register values, so a misdecode or a register that does not
    // hold what the decoder assumed produces an address that is simply not guest memory at all.
    // The checks below this point only ask "is it committed and can I make it writable" -- and
    // line's OWN loaded image answers yes to both, because the widen step happily flips
    // `PAGE_EXECUTE_READ` to `PAGE_EXECUTE_READWRITE`. The result is this function scribbling a
    // guest pointer into the middle of line's own code.
    //
    // That is exactly what was observed: `mate-session` (via `dbus-launch`'s fork) died in
    // `[diag-unrecov-av] ... is_in_guest=false is_verifying=true` with the faulting address at
    // `0x7ff733827285` -- a `MEM_IMAGE` page with `PAGE_EXECUTE_READ`, well ABOVE
    // `TASK_ADDR_MAX` -- and a `rip` of `0xffff_ffff_ffff_ffff`, i.e. control had already
    // transferred into corrupted code by the time anything noticed.
    //
    // The guest occupies `TASK_ADDR_MIN..TASK_ADDR_MAX` by construction (see
    // `PageManagementProvider`), and line's own image and heap live above it. So a target
    // outside that window is never a legitimate heal, and refusing it costs nothing: the
    // alternative is not "heal something useful", it is "corrupt the host".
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

    // Hold the process-wide `VIRTUAL_PROTECT_LOCK` for the entire query-flip-write-restore span,
    // not just around the `VirtualProtect` calls: an ordinary guest `mprotect()` on an unrelated
    // thread (`WindowsUserland::update_permissions`, which takes the same lock) can otherwise
    // change this exact page's protection concurrently, racing both the `is_writable` fast-path
    // check and the temporary-widen-then-restore sequence below and leaving the page transiently
    // in whichever protection state won the race -- see `VIRTUAL_PROTECT_LOCK`'s doc comment for
    // the observed crash signature this produced.
    let _guard = crate::VIRTUAL_PROTECT_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    // See `readable_and_writable`'s doc comment for why this is one query instead of separate
    // `is_writable`/`is_readable` calls.
    let (readable, writable) = readable_and_writable(addr, core::mem::size_of::<usize>());

    if writable {
        // SAFETY: the query above confirmed `addr` is in a committed, writable region; see
        // `read_usize_fault_tolerant`'s comment on why a full `usize` is always in-bounds here.
        // Holding `VIRTUAL_PROTECT_LOCK` (above) keeps this check-then-write atomic with respect
        // to any concurrent `VirtualProtect` on the same page from another thread.
        unsafe { core::ptr::write_unaligned(addr as *mut usize, value) };
        return;
    }
    if !readable {
        // Not committed/accessible at all: nothing to patch.
        return;
    }
    // Readable but not writable can still mean "a loaded module's read-only page", which the
    // widen-and-write path below would happily flip to `PAGE_EXECUTE_READWRITE` and scribble
    // into. `readable_and_writable` already refuses to call an image page writable; re-check the
    // region type here so the fallback cannot route around that.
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

    // Committed and readable but not currently writable: temporarily flip to
    // `PAGE_EXECUTE_READWRITE` (a superset of every other protection this slot could legitimately
    // have -- read-only data, read-only+exec code, or already read-write, so widening to it and
    // back is always a strict round trip), write, then restore exactly what `VirtualProtect`
    // reports as the prior protection.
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
    // SAFETY: the `VirtualProtect` call above just made this region writable, and
    // `read_usize_fault_tolerant`'s comment covers why a full `usize` is always in-bounds here.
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

/// Reads the 64-bit value of `register` (or the enclosing 64-bit register, for narrower
/// sub-registers) from the trapped context.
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
        // Vector-index (`vsib`) registers, segment registers, and anything else cannot be
        // resolved from the integer context; skip the instruction rather than guess.
        _ => return None,
    };
    // A 32-bit base/index register is zero-extended to 64 bits, exactly as the CPU does. This
    // crate's only target is `x86_64`, so `usize` is 64 bits and neither conversion below actually
    // truncates: the first intentionally narrows to 32 bits before zero-extending back up, and the
    // second is a same-width reinterpretation.
    #[allow(clippy::cast_possible_truncation)]
    if register.size() == 4 {
        Some((value as u32) as usize)
    } else {
        Some(value as usize)
    }
}

/// Builds a synthetic `EXCEPTION_ACCESS_VIOLATION` record describing an access to `address`, so a
/// detected stale-pointer access flows through the platform's ordinary exception path and reaches
/// the shim as an ordinary `SIGSEGV` -- exactly what real hardware would have delivered.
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

/// Diagnostic-only `PAGE_GUARD` watchpoint over a `fork()` child's own destination *executable*
/// pages.
///
/// # Why this exists
///
/// [`on_single_step`] is structurally blind to any write performed while `rip` is outside the
/// child's destination ranges: it disarms `TF` unconditionally there (see the
/// `!relocations.is_in_destination(rip)` early return), which is exactly the window in which
/// Line's own host-side syscall servicing runs -- every guest `syscall` is rewritten into a
/// `call` to `syscall_callback`. A corruption of the child's *own copied code* that happens
/// during that window therefore produces no trace line at all, which is precisely what the
/// `base+0xa98a` `0xf4` (HLT) crash under investigation looks like.
///
/// A page-protection watchpoint has no such blind spot: it is a property of the *page*, not of
/// the thread's trap flag, so it fires for any write from any thread, host or guest code alike.
///
/// The protection used is `PAGE_EXECUTE_READ` (write permission simply dropped), **not**
/// `PAGE_GUard`-style one-shot guarding. `PAGE_GUARD` was tried first and is unusable here: it
/// traps on *every* access including instruction fetches, so the guest executing its own code
/// storms the handler thousands of times per millisecond and never makes forward progress
/// (observed directly -- the repro stalled indefinitely). Dropping only write access instead
/// lets execution and reads run at full speed and traps exclusively on the writes, which are the
/// only accesses that can corrupt.
///
/// On a trapped write the handler logs the faulting `rip`, restores write permission, and
/// single-steps the one faulting instruction via `EFLAGS.TF` so it can complete; the subsequent
/// `#DB` re-drops write permission. That is why [`on_single_step`] consults
/// [`codewatch::on_single_step_rearm`] before anything else.
///
/// Gated behind `LINE_CODEWATCH=1` and inert otherwise.
///
/// # What it established
///
/// Run against the `sh -c "ls /; ls /usr; ls /tmp; ls /bin | head -3"` repro, this watchpoint
/// **disproved** the long-running "something corrupts the child's copied code" theory that the
/// deterministic `0xC0000096` (`STATUS_PRIVILEGED_INSTRUCTION`) crash at destination offset
/// `+0xa98a` had been attributed to. With every executable destination range armed non-writable
/// for the whole run, *zero* writes ever trapped, the page was still `PAGE_EXECUTE_READ` at crash
/// time, and the bytes there matched the parent's source byte-for-byte. The `0xf4` at the crash
/// `rip` is original, unmodified musl code: `testb $0xf, %dil; je +1; hlt` -- mallocng's inline
/// "pointer is not 16-byte aligned" assertion inside `free()`, whose `hlt` is *designed* to be
/// jumped over and only executes when the check fails. Nothing self-modifies; the same bytes
/// simply execute with a bad `rdi` on a later pass.
///
/// The real defect is upstream: `rdi` holds an untranslated *source*-space pointer (observed as
/// `0x100c55f8`, inside a tracked source range, while every other live register held a correctly
/// relocated destination address), i.e. a stale post-`fork()` pointer that reached `free()`
/// without being translated. See `.gm/prd.yml`'s
/// `residual-second-fork-verify-corruption-bug` row.
pub(crate) use codewatch::State as CodewatchState;

mod codewatch {
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use windows_sys::Win32::System::Memory as Win32_Memory;

    /// A `fork()` child has a handful of executable destination ranges (three in practice for a
    /// busybox/musl guest) and all of them must be watched, since the crash site is not always in
    /// the first.
    const MAX_WATCHED: usize = 8;

    /// All of the watchpoint's mutable state. Lives as a field on [`crate::TlsState`] rather than
    /// in a bare `static`, matching how the rest of this crate keeps long-lived state off the
    /// `ratchet_globals` bare-static budget (see `WindowsUserland::console_stdin_reader`'s
    /// comment). Per-thread is also its natural scope: the `fork()` child arms the ranges on its
    /// own thread and is the thread that traps on them. Fixed-capacity and lock-free so the
    /// exception handler never allocates or blocks.
    pub(crate) struct State {
        /// Number of ranges currently armed. Non-zero only under `LINE_CODEWATCH=1`.
        armed: AtomicUsize,
        /// The watched regions, as parallel `[start, end)` pairs.
        start: [AtomicUsize; MAX_WATCHED],
        end: [AtomicUsize; MAX_WATCHED],
        /// The page awaiting re-arm after its faulting write was stepped over, or 0 if none.
        pending_rearm: AtomicUsize,
    }

    impl State {
        pub(crate) const fn new() -> Self {
            Self {
                armed: AtomicUsize::new(0),
                start: [const { AtomicUsize::new(0) }; MAX_WATCHED],
                end: [const { AtomicUsize::new(0) }; MAX_WATCHED],
                pending_rearm: AtomicUsize::new(0),
            }
        }
    }

    /// Runs `f` against the calling thread's watchpoint state, or returns `default` if this thread
    /// has no `TlsState` yet (the watchpoint is only ever armed from a thread that does).
    fn with<R>(default: R, f: impl FnOnce(&State) -> R) -> R {
        match crate::get_tls_ptr() {
            // SAFETY: `get_tls_ptr` returns this thread's live `TlsState`.
            Some(tls) => f(&unsafe { &*tls }.codewatch),
            None => default,
        }
    }

    /// Resolved once at startup; see [`crate::VehGates`] for why this must not read the
    /// environment at the use site.
    pub(super) fn enabled() -> bool {
        crate::veh_gates().codewatch
    }

    /// Whether `addr` falls inside any currently watched region.
    pub(super) fn contains(addr: usize) -> bool {
        with(false, |s| {
            let armed = s.armed.load(Ordering::Relaxed).min(MAX_WATCHED);
            (0..armed).any(|i| {
                (s.start[i].load(Ordering::Relaxed)..s.end[i].load(Ordering::Relaxed))
                    .contains(&addr)
            })
        })
    }

    /// Sets `[start, end)` to `protect`. Returns whether it succeeded.
    fn protect(start: usize, len: usize, protect: u32) -> bool {
        let mut old = 0u32;
        // SAFETY: `VirtualProtect` validates the range itself and reports failure via a zero
        // return; it never dereferences the range's contents.
        unsafe {
            Win32_Memory::VirtualProtect(start as *mut c_void, len, protect, &raw mut old) != 0
        }
    }

    /// Reports the region type and protection backing `addr`, to tell a private commit apart from
    /// a mapped section view (the latter can be aliased by a second view that this watchpoint's
    /// `VirtualProtect` does not cover).
    pub(super) fn describe(addr: usize) -> (u32, u32, usize) {
        let mut mbi = Win32_Memory::MEMORY_BASIC_INFORMATION::default();
        // SAFETY: `VirtualQuery` only reads process metadata and tolerates any address value.
        let ok = unsafe {
            Win32_Memory::VirtualQuery(
                addr as *const c_void,
                &raw mut mbi,
                core::mem::size_of::<Win32_Memory::MEMORY_BASIC_INFORMATION>(),
            ) != 0
        };
        if ok {
            (mbi.Type, mbi.Protect, mbi.AllocationBase.addr())
        } else {
            (0, 0, 0)
        }
    }

    /// Drops write permission from `[start, end)` so that writes -- and only writes -- trap.
    /// Returns whether the arm succeeded.
    pub(super) fn arm(start: usize, end: usize) -> bool {
        with(false, |s| {
            let slot = s.armed.load(Ordering::Relaxed);
            if slot >= MAX_WATCHED {
                return false;
            }
            let ok = protect(start, end - start, Win32_Memory::PAGE_EXECUTE_READ);
            if ok {
                s.start[slot].store(start, Ordering::Relaxed);
                s.end[slot].store(end, Ordering::Relaxed);
                s.armed.store(slot + 1, Ordering::Relaxed);
            }
            ok
        })
    }

    /// Temporarily restores write permission to the page containing `addr` so the faulting
    /// instruction can be replayed and complete.
    pub(super) fn unprotect_page(addr: usize) {
        protect(addr & !0xfff, 0x1000, Win32_Memory::PAGE_EXECUTE_READWRITE);
    }

    /// Re-drops write permission on the page containing `addr` once the faulting instruction has
    /// been stepped over.
    fn rearm_page(addr: usize) {
        protect(addr & !0xfff, 0x1000, Win32_Memory::PAGE_EXECUTE_READ);
    }

    /// Forgets all watched regions, so a subsequent `fork()` re-arms from a clean slate rather
    /// than exhausting the fixed slot table across many forks.
    pub(super) fn reset() {
        with((), |s| s.armed.store(0, Ordering::Relaxed));
    }

    pub(super) fn set_pending_rearm(addr: usize) {
        with((), |s| s.pending_rearm.store(addr, Ordering::Relaxed));
    }

    /// If a watched page had its protection temporarily lifted to let a faulting write complete,
    /// re-drops write permission now that the write has been single-stepped. Returns whether this
    /// single-step trap belonged to the watchpoint (and so should be consumed rather than treated
    /// as a `fork_verify` verification step).
    pub(super) fn on_single_step_rearm() -> bool {
        let addr = with(0, |s| s.pending_rearm.swap(0, Ordering::Relaxed));
        if addr == 0 {
            return false;
        }
        rearm_page(addr);
        true
    }
}

/// Handles an `EXCEPTION_ACCESS_VIOLATION` that is really a watched-code-page write trap.
///
/// Returns whether the exception was ours (and has been handled, so the caller should resume by
/// replaying the faulting instruction). See [`codewatch`] for why this exists and why it is
/// diagnostic-only.
pub(crate) fn on_codewatch_write(record: &EXCEPTION_RECORD, context: &mut CONTEXT) -> bool {
    unsafe extern "C" {
        safe static __ImageBase: core::ffi::c_void;
    }
    if !codewatch::enabled() && !watchaddr_data_enabled() {
        return false;
    }
    // `ExceptionInformation[0]` is the access type (0 read / 1 write / 8 execute) and `[1]` the
    // faulting address, per `EXCEPTION_ACCESS_VIOLATION`'s documented parameters. Only writes can
    // corrupt, and only writes are trapped by the `PAGE_EXECUTE_READ` arming, so anything else
    // reaching here is a genuine fault that must be left to the normal handling below.
    if record.ExceptionInformation[0] != 1 {
        return false;
    }
    let address = record.ExceptionInformation[1];
    if !codewatch::contains(address) {
        return false;
    }
    #[allow(
        clippy::cast_possible_truncation,
        reason = "diagnostic-only; this platform is x86_64-only, rip fits in usize"
    )]
    let rip = context.Rip as usize;

    let image_base = (&raw const __ImageBase).addr();
    let mut code = [0u8; MAX_INSTRUCTION_LEN];
    let len = read_code_bytes(rip, &mut code);
    let mnemonic = if len == 0 {
        None
    } else {
        let mut decoder = Decoder::with_ip(64, &code[..len], rip as u64, DecoderOptions::NONE);
        let instruction = decoder.decode();
        (!instruction.is_invalid()).then(|| instruction.mnemonic())
    };
    eprintln!(
        "[codewatch] tid={:?} WRITE into watched guest code page address={address:#x} rip={rip:#x} host_rva={:#x} mnemonic={mnemonic:?} bytes={:02x?}",
        std::thread::current().id(),
        rip.wrapping_sub(image_base),
        &code[..len],
    );

    // Let the faulting instruction complete: restore write permission and single-step it, so the
    // page can be re-armed immediately afterwards in `on_single_step`.
    codewatch::unprotect_page(address);
    codewatch::set_pending_rearm(address);
    #[allow(clippy::cast_possible_truncation)]
    let eflags_tf = EFLAGS_TF as u32;
    context.EFlags |= eflags_tf;
    true
}

/// Reports the region backing a crash `rip`, so a genuinely corrupted byte can be told apart from
/// execution having landed in a *different* mapping than the one the watchpoint armed.
/// Diagnostic-only: exposes `codewatch::describe` for an arbitrary address, used by
/// [`crate::vectored_exception_handler`]'s `rip == 0` stack walk to classify each word found on
/// the faulting guest stack (executable-region values look like return addresses; writable,
/// non-executable ones look like stack-local data).
pub(crate) fn describe_addr_for_diagnostics(addr: usize) -> (u32, u32, usize) {
    codewatch::describe(addr)
}

pub(crate) fn addr_is_codewatched_for_diagnostics(addr: usize) -> bool {
    codewatch::contains(addr)
}

/// Diagnostic-only (pass 129): reverse-lookup `dest_addr` (a DESTINATION/child-side address,
/// e.g. the BUG B meta-slot) against this thread's `AddressRelocations` ranges to find the
/// corresponding SOURCE/parent-side address `duplicate()` copied it from, then read the live
/// byte content still at that source address (the parent's original mapping is never unmapped
/// after `fork()`, so it stays live, readable host memory in this same process -- see
/// `AddressRelocations::is_in_source`'s doc comment). Returns `None` if `dest_addr` does not
/// fall within any tracked destination range, or if `tls` is not a verifying fork child.
/// Returns `(source_addr, None)` when `source_addr` could not actually be read (e.g. unmapped),
/// distinct from `(source_addr, Some([0u8; 8]))` when the read genuinely succeeded and returned
/// zero bytes -- a caller printing this diagnostic must be able to tell "the parent's memory
/// really is zero here" apart from "this diagnostic failed to read the parent's memory at all"
/// (an earlier revision silently conflated the two into an identical-looking `[0u8; 8]" in both
/// cases, which made every capture using this function's own output ambiguous about which one
/// actually happened -- see the investigation this fix is part of).
pub(crate) fn reverse_translate_and_read_for_diagnostics(
    tls: &TlsState,
    dest_addr: usize,
) -> Option<(usize, Option<[u8; 8]>)> {
    let borrow = tls.fork_verify.borrow();
    let relocations = borrow.as_ref()?;
    let (source_range, dest_base) =
        relocations
            .ranges()
            .iter()
            .find(|(source_range, dest_base)| {
                (*dest_base..dest_base + source_range.len()).contains(&dest_addr)
            })?;
    let source_addr = source_range.start + (dest_addr - dest_base);
    let mut buf = [0u8; 8];
    let n = read_code_bytes(source_addr, &mut buf);
    if n == 0 {
        return Some((source_addr, None));
    }
    Some((source_addr, Some(buf)))
}

pub(crate) fn describe_crash_page_for_diagnostics(rip: usize) {
    let (mtype, protect, alloc_base) = codewatch::describe(rip);
    eprintln!(
        "[codewatch] crash page rip={rip:#x} type={mtype:#x} protect={protect:#x} alloc_base={alloc_base:#x} watched={}",
        codewatch::contains(rip),
    );
    // Re-read the surrounding bytes relative to the *page*, so a `0xf4` at `rip` can be checked
    // against what the copy left there: if the page still holds the original instruction stream
    // and only `rip` disagrees, execution arrived at a misaligned address rather than the byte
    // having been overwritten.
    let page = rip & !0xfff;
    let offset = rip & 0xfff;
    let start = page + offset.saturating_sub(16);
    let mut window = [0u8; 32];
    let n = read_code_bytes(start, &mut window);
    eprintln!(
        "[codewatch] crash page window at {start:#x} (rip at +{}): {:02x?}",
        rip - start,
        &window[..n],
    );
}

/// Consumes the `TF` single-step the code-page watchpoint armed to let a trapped write complete,
/// when that step lands in *host* code (`is_in_guest == false`), where [`on_single_step`] is never
/// reached. Returns whether the step was the watchpoint's.
pub(crate) fn on_codewatch_step(context: &mut CONTEXT) -> bool {
    if (!codewatch::enabled() && !watchaddr_data_enabled()) || !codewatch::on_single_step_rearm() {
        return false;
    }
    #[allow(clippy::cast_possible_truncation)]
    let eflags_tf = EFLAGS_TF as u32;
    context.EFlags &= !eflags_tf;
    true
}

/// Arms the diagnostic code-page watchpoint over `relocations`' destination executable ranges.
fn arm_codewatch(relocations: &line::mm::AddressRelocations) {
    if !codewatch::enabled() {
        return;
    }
    codewatch::reset();
    for (index, (source_range, dest_base)) in relocations.ranges().iter().enumerate() {
        if !relocations.is_executable_range(index) {
            continue;
        }
        let start = *dest_base;
        let end = dest_base + source_range.len();
        let armed = codewatch::arm(start, end);
        let (mtype, protect, alloc_base) = codewatch::describe(start);
        eprintln!(
            "[codewatch] tid={:?} arm dest=[{start:#x},{end:#x}) len={:#x} ok={armed} type={mtype:#x} protect={protect:#x} alloc_base={alloc_base:#x}",
            std::thread::current().id(),
            source_range.len(),
        );
        // Self-test: a null result from this watchpoint ("no write ever trapped") is only
        // meaningful if a write provably *does* trap. `LINE_CODEWATCH=selftest` proves it by
        // writing one byte back to itself per armed range and checking the trap fires; it is a
        // separate mode because it deliberately perturbs the pages under investigation.
        if armed && crate::veh_gates().codewatch_selftest {
            let probe = start + 0x100;
            // SAFETY: `probe` is inside a committed, just-armed executable destination range, and
            // the value written is the one just read back, so guest state is left unchanged.
            unsafe {
                let byte = core::ptr::read_volatile(probe as *const u8);
                core::ptr::write_volatile(probe as *mut u8, byte);
            }
            eprintln!("[codewatch] selftest wrote to {probe:#x}");
        }
    }
}

/// Diagnostic-only: arms the SAME software (`VirtualProtect`-based) write watchpoint
/// `arm_codewatch` uses, but on the single 8-byte-aligned 4KiB page containing
/// `LINE_DIAG_WATCHADDR` (a child-side absolute address, hex, no `0x` prefix -- reuses
/// `ctxwatch`'s own env-var parsing convention). Exists because `ctxwatch::arm_fixed_on_current_thread`
/// (the hardware `Dr1`-register self-arm path) was confirmed live to always fail with
/// `ERROR_NOACCESS`/998 from both `GetThreadContext`/`SetThreadContext` on the calling thread's own
/// context, real handle (via `OpenThread`) or pseudo-handle alike -- Windows does not allow a
/// thread to read or write its OWN debug registers while it is the one running, full stop; only a
/// DIFFERENT (suspending) thread can do it via `arm_on_handle`, which is unavailable for a
/// fork()-child's brand-new host thread before its very first guest instruction without new
/// suspend-before-start plumbing. `VirtualProtect`-based page protection has no such restriction
/// since it is not CPU debug state at all, so this reuses `arm_codewatch`'s machinery instead of
/// building that cross-thread plumbing. Same env var also gates `ctxwatch`'s Dr1 mechanism, which
/// harmlessly still tries and fails to arm (logged, non-fatal) alongside this.
/// Resolved once at startup; see [`crate::VehGates`].
fn watchaddr_data_enabled() -> bool {
    crate::veh_gates().watchaddr.is_some()
}

fn arm_watchaddr_data() {
    let Some(addr) = crate::veh_gates().watchaddr else {
        return;
    };
    let page = addr & !0xfff;
    let end = page + 0x1000;
    let armed = codewatch::arm(page, end);
    let (mtype, protect, alloc_base) = codewatch::describe(page);
    // DIAG: read the raw content of `addr` at the exact moment the watch arms (immediately
    // after fork()'s memory duplication, before execve() has run) to see whether it is ALREADY
    // zero at this earliest observable point, or whether it holds real content that later
    // becomes zero (which the watch not trapping would otherwise leave ambiguous -- a watch
    // that never traps proves "no WRITE instruction touched it while armed", not "it was never
    // zero", since it could have been zero from before the watch armed at all).
    let mut buf = [0u8; 8];
    let n = read_code_bytes_for_diagnostics(addr, &mut buf);
    eprintln!(
        "[codewatch-data] tid={:?} arm page=[{page:#x},{end:#x}) for watchaddr={addr:#x} ok={armed} type={mtype:#x} protect={protect:#x} alloc_base={alloc_base:#x} content_at_arm({n})={:02x?}",
        std::thread::current().id(),
        &buf[..n],
    );
}

/// Per-thread arm/disarm entry points, called through
/// [`line::platform::ForkChildVerificationProvider`].
pub(crate) fn begin(
    relocations: alloc::sync::Arc<line::mm::AddressRelocations>,
    sigreturn_trampoline: usize,
) {
    // AGENTS.md pass 242: this whole diagnostic block (added passes 199-203) used to run
    // UNCONDITIONALLY on every single `begin()` call -- i.e. every `fork()`, not just while
    // actively debugging -- including a `CLAIMED_RANGES.try_lock()` (plus `ACTIVE_THREADS`/
    // `LIVE_THREAD_STACKS`) on the SAME lock `reclaim_ranges_for_fork_child` (pass 217/218)
    // already acquires on every newly-spawned thread's very first action. Pass 240 captured
    // live evidence that `CLAIMED_RANGES`'s mutex is genuinely contended at the EXACT `begin()`
    // call immediately preceding the still-unexplained whole-CONTEXT-corruption crash under a
    // real, heavily-forking XFCE session -- this diagnostic itself was adding a real, always-on
    // contention point on that same lock, on every single fork, for a debugging aid that should
    // never have been unconditional in production once its own investigation moved past the
    // narrow "why exactly the 8th call" question passes 199-203 were originally chasing. Gate it
    // behind `diag_fataldump_enabled()` (this file's own established convention for "only pay
    // this cost while actively investigating") so ordinary `fork()`s no longer pay this lock
    // acquisition at all.
    if crate::diag_fataldump_enabled() {
        static DIAG_BEGIN_COUNT: core::sync::atomic::AtomicUsize =
            core::sync::atomic::AtomicUsize::new(0);
        let diag_begin_count =
            DIAG_BEGIN_COUNT.fetch_add(1, core::sync::atomic::Ordering::SeqCst) + 1;
        // `try_lock`, not `lock`, since `begin()` may run in a context where one of these is
        // already held on this same thread -- a diagnostic must never risk deadlocking the very
        // call it's observing.
        let diag_claimed_ranges_occupied = crate::CLAIMED_RANGES
            .try_lock()
            .map_or(usize::MAX, |c| c.iter().filter(|s| s.is_some()).count());
        let diag_active_threads_len = crate::ACTIVE_THREADS
            .try_lock()
            .map_or(usize::MAX, |t| t.len());
        let diag_live_thread_stacks_len = crate::LIVE_THREAD_STACKS
            .try_lock()
            .map_or(usize::MAX, |t| t.len());
        let diag_next_claim_seq = crate::NEXT_CLAIM_SEQ.load(core::sync::atomic::Ordering::Relaxed);
        let diag_real_win_tid =
            unsafe { windows_sys::Win32::System::Threading::GetCurrentThreadId() };
        let mut diag_handle_count: u32 = 0;
        let diag_handle_count_ok = unsafe {
            windows_sys::Win32::System::Threading::GetProcessHandleCount(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                &raw mut diag_handle_count,
            )
        } != 0;
        eprintln!(
            "[diag-fv-count] tid={:?} win_tid={diag_real_win_tid} begin() call #{diag_begin_count} claimed_ranges={diag_claimed_ranges_occupied} active_threads={diag_active_threads_len} live_thread_stacks={diag_live_thread_stacks_len} next_claim_seq={diag_next_claim_seq} handle_count={diag_handle_count} handle_count_ok={diag_handle_count_ok}",
            std::thread::current().id(),
        );
    }
    if crate::diag_rip0_enabled() {
        eprintln!("[diag-fv] tid={:?} begin", std::thread::current().id());
    }
    if crate::veh_trace_enabled() {
        eprintln!(
            "[fork_verify] tid={:?} begin: ranges={:?}",
            std::thread::current().id(),
            relocations.ranges(),
        );
    }
    // Debug, not error: fork_verify begin/end is ordinary per-fork lifecycle bookkeeping, emitted
    // 3 times per exec (600 lines across 200 execs) on every successful run. See the
    // exec-path-27ms PRD row -- at error! these drowned out real faults entirely.
    line_util_log::debug!(
        tid:? = std::thread::current().id(),
        win_tid:% = unsafe { windows_sys::Win32::System::Threading::GetCurrentThreadId() },
        range_count:% = relocations.ranges().len();
        "diag-fv-lifecycle: begin"
    );
    arm_codewatch(&relocations);
    arm_watchaddr_data();
    if let Some(tls) = crate::get_tls_ptr() {
        // SAFETY: `get_tls_ptr` returns this thread's live `TlsState`.
        let tls = unsafe { &*tls };
        // A cross-process fork child is handed an IDENTITY relocation map
        // (`AddressRelocations::identity_for_cross_process`, see the call site in
        // `platform_fork`: the child's real memory always lives at SOURCE coordinates). For such a
        // map `translate` is the identity function, so there is no stale pointer to heal -- yet
        // verification still re-armed `TF` on every instruction and case (1) below still fired,
        // "healing" `rip` to itself: chrF51 measured 823 MB of `rip == translated_rip` warn lines
        // in one 300 s chromium run, one per single-step, capped at
        // `MAX_IDENTITY_VERIFICATION_STEPS` (4096) per child -- ~940 KB of log and 4096 Windows
        // exception round-trips per fork, buying nothing. Arming verification on a map that
        // cannot relocate anything is the whole cost and none of the benefit, so don't.
        // `LINE_FORKVERIFY_IDENTITY=1` restores the old behaviour (the OFF switch for this).
        let identity_is_vacuous =
            relocations.is_identity() && !crate::veh_gates().forkverify_identity;
        let armed = !crate::veh_gates().forkverify_off && !identity_is_vacuous;
        // Without this line the two paths are indistinguishable from outside: `fvid1` read
        // ok=30 in both arms with near-identical .err, and the only way to tell WHY was to guess.
        // `identity=true` says the child came through the cross-process fork (the sole
        // `identity_for_cross_process` call site, `lib.rs:14720`); `armed` says whether this fix
        // let it skip verification. Run with
        // `LINE_LOG=warn,line_platform_windows_userland::fork_verify=debug` to see it.
        line_util_log::debug!(
            host_tid:? = std::thread::current().id(), identity:? = relocations.is_identity(), armed:? = armed;
            "fork_verify: begin"
        );
        if armed {
            tls.fork_verify_step_count.set(0);
            tls.fork_verify_av_heal_count.set(0);
            tls.fork_verify_step_rip_repeat.set(None);
            // Stamp this thread with its OWN current generation before arming the map, so
            // `current_map_is_valid` can later detect a leftover map that survived this same
            // thread's own `end()`-triggered generation bump (execve, or a leaked skip-clear on
            // task termination -- see `FORK_VERIFY_GENERATION`'s doc comment) without needing to
            // track per-map validity any other way. Deliberately per-thread, not global.
            FORK_VERIFY_EPOCH.with(|e| e.set(FORK_VERIFY_GENERATION.with(core::cell::Cell::get)));
            FORK_VERIFY_SIGRETURN_TRAMPOLINE.with(|t| t.set(sigreturn_trampoline));
            *tls.fork_verify.borrow_mut() = Some(relocations);
        }
    }
}

std::thread_local! {
    static DIAG_RING: core::cell::RefCell<alloc::collections::VecDeque<(usize, usize)>> =
        const { core::cell::RefCell::new(alloc::collections::VecDeque::new()) };
}

pub(crate) fn end() {
    // Bump THIS thread's own generation unconditionally, regardless of whether the
    // `try_borrow_mut` below actually manages to clear `tls.fork_verify`. `end()`'s only two call
    // paths are `execve` (replaces this thread's address space wholesale) and
    // `exit`/`exit_group` (terminates this thread) -- see `line_shim_linux::syscalls::process`'s
    // `sys_execve`/`sys_exit`/`sys_exit_group`, the only callers of
    // `end_fork_child_verification()`, which is this function's only caller. So every `end()` call
    // genuinely IS one of the two address-space-invalidating events for the CALLING thread, making
    // an unconditional per-thread bump here correct: a map left behind by the `try_borrow_mut` skip
    // path below is immediately stamped-stale (its recorded generation no longer matches this
    // thread's live one) even though the `Option` itself is still `Some`. This is deliberately
    // per-thread (see `FORK_VERIFY_GENERATION`'s doc comment) so it never invalidates a different,
    // still-verifying thread's own live map.
    FORK_VERIFY_GENERATION.with(|g| g.set(g.get().wrapping_add(1)));
    FORK_VERIFY_SIGRETURN_TRAMPOLINE.with(|t| t.set(0));
    if crate::diag_rip0_enabled() {
        eprintln!("[diag-fv] tid={:?} end", std::thread::current().id());
    }
    if crate::veh_trace_enabled() {
        eprintln!("[fork_verify] tid={:?} end", std::thread::current().id());
        DIAG_RING.with_borrow(|ring| {
            eprintln!(
                "[DIAG-RING] tid={:?} last {} (rip,rdi) pairs: {:x?}",
                std::thread::current().id(),
                ring.len(),
                ring
            );
        });
    }
    if let Some(tls) = crate::get_tls_ptr() {
        // SAFETY: as above.
        let tls = unsafe { &*tls };
        // A nested fault during one of the AV-path stale-pointer healers (`translate_stale_*`)
        // can re-enter the exception handler while an outer `tls.fork_verify.borrow()` from that
        // healer is still alive on the same thread's stack -- if handling of that nested fault
        // ends up calling `end()` (e.g. verification is deemed complete/aborted mid-healing),
        // `borrow_mut()` here would panic on an already-borrowed `RefCell`. Confirmed live during
        // a real XFCE launch. Use `try_borrow_mut` and skip clearing in that rare case rather than
        // crashing the whole guest thread -- the outer healer's own borrow is about to be dropped
        // when it returns, so at worst this leaves `fork_verify` set one exception cycle longer
        // than ideal, never permanently.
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

    /// The healing policy a real fork supplies: a lane that names the source range is moved to
    /// where that range landed in the child, anything else is left for the guest to interpret.
    fn translate_parent_to_child(value: usize) -> Option<usize> {
        (value == PARENT).then_some(CHILD)
    }

    /// The shape this whole module could not reach before: `movups [rsi], xmm0` -- a valid address,
    /// stale DATA. Both 64-bit lanes of a 16-byte store must be translated.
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

    /// `movq [rsi], xmm0` writes 8 bytes: only the low lane reaches memory, so only the low lane may
    /// be rewritten -- healing the high lane would corrupt a value the guest never stores.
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

    /// The control that has to hold with the fix ON and OFF alike: an SSE lane carrying something
    /// that is not a pointer the map knows about must come out byte-identical.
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

    /// The OFF arm's observable behaviour: with no translation on offer (`LINE_FORKVERIFY_XMM_
    /// OFF=1` short-circuits to exactly this) the store keeps the stale pointer.
    #[test]
    fn a_policy_that_translates_nothing_leaves_the_stale_pointer_alone() {
        let instruction = decode(&[0x0f, 0x11, 0x06]);
        let mut context = context_with_xmm0(PARENT, PARENT);

        assert!(!heal_xmm_store_lanes(&instruction, &mut context, |_| None));
        assert_eq!(xmm0(&context), [PARENT, PARENT]);
    }

    /// A translation that does not move the value is not a heal, and must not claim one.
    #[test]
    fn an_identity_translation_is_not_counted_as_a_heal() {
        let instruction = decode(&[0x0f, 0x11, 0x06]);
        let mut context = context_with_xmm0(PARENT, PARENT);

        assert!(!heal_xmm_store_lanes(&instruction, &mut context, Some));
        assert_eq!(xmm0(&context), [PARENT, PARENT]);
    }

    /// `mov [rsi], rax` is a GPR store and cannot carry stale SIMD state; the healer must not touch
    /// `xmm0` just because it happens to hold a source-range value.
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

    /// A trap context that never captured floating-point state has no XMM value to correct; reading
    /// the union anyway would invent guest SIMD state out of nothing.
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
