# Line project rules

## The one goal

Run the unmodified `linuxserver/webtop` OCI image (XFCE desktop) on Windows x86-64, as a minimal
reverse-wine: ordinary userspace, no Docker daemon, Podman, runc, root, TUN device, driver or
hypervisor. The image's own raw layers, ENTRYPOINT/CMD/ENV and `/init` run as pid 1 under
intercepted syscalls, in memory only. Nothing that does not serve that goal stays in the tree.

`docker.io` is a registry hostname only. Line pulls manifests and blobs itself.
Anything that mutates, flattens, prunes, rewrites or wraps image content before pid 1 starts is
forbidden.

## Scope of the tree

Twelve workspace members, in `Cargo.toml`:

- `line`, `line_common_linux`, `line_shim_linux`, `line_syscall_rewriter`: the guest
  kernel surface and syscall interception.
- `line_packager`: raw OCI manifest, config and digest-keyed layer cache. No binary or
  rootfs mutators.
- `line_userspace_net`: the rootless TCP gateway for `--publish` and guest egress.
- `line_platform_windows_userland`: the Windows host platform.
- `line_presenter`, `line_presenter_protocol`: `line-presenter.exe`, the GUI window
  process the runner spawns for `--gui`.
- `line_runner_linux_on_windows_userland`: the runner binary.
- `line_util_log`, `line_util_log_macros`: logging.

Removed in this strip and recoverable from git history: the Linux, macOS, OP-TEE, LVBS and SNP
platforms and runners, the session daemon and terminal emulator, all dev tooling, benchmarks,
the historical docs archive, Linux release workflows and the Linux readiness tool.

## Architecture that serves the goal

- `line_packager::oci` pulls raw layers, caches them by digest and decompresses to mmap'd
  files. It has no ELF rewriter and no rootfs extractor.
- `line::fs::tar_ro::TarRo::from_layers` merges raw layers bottom-to-top, whiteouts included.
- Unpatched guest ELFs are accepted: mmap-time interception plus `ICEBP;HLT` and SIGSYS/SIGTRAP
  traps. A guest syscall reaching seccomp must trap to Line, never return a bare EINVAL in
  release builds.
- The image reference is digest-pinned in `dist_tools/webtop-image.ref`. A moving tag in a
  release or smoke step is a defect.
- A release is the thin runner plus that pin. No rootfs tarball, packager invocation, rewritten
  tar or generated entrypoint.
- Readiness is a real HTTP/Selkies 200 plus the first real encoded frame. A fixed sleep is never
  readiness.

## Working rules (binding)

- Work on the designated branch in this checkout. No clones or worktrees. Commit as `lanmower`,
  with no trailers and no tool or model attribution. Never stage a file the owner left
  uncommitted. Never push to `origin` without the owner's per-instance instruction.
- Two phases. Phase A: all changes and docs in one pass, no builds; commit each change locally
  and list it in `docs/PENDING_VALIDATION.md` with its witness and red check. Phase B: one window
  on the final tree runs every listed witness, fixes failures, then pushes once.
- Decide every reversible choice yourself and give the reason afterwards.
- No comments in code. Say it in names and structure.
- Simplest code that does the job: delete, deduplicate, share modules, drive behaviour from data.
- Scratch goes in `/config/workspace/tmp/line`; remove it and stop every process you started,
  by PID.
- Guest-reachable refusals are errnos or signals, never panics: the host process is the whole
  session. `TypedFd` indices are valid only against the `Descriptors` that inserted them.
- A process's in-memory writes are invisible to siblings until it is reaped. Shared registries
  key on `(dev, path)`, never `(dev, ino)`.
- Logs: `LINE_LOG`, not `RUST_LOG`. Timestamps are per-process uptime; never subtract across a
  parent and a fork child.
- Layer tars, frame dumps and debug logs never go in git.

## Commands

```sh
export PATH=/root/.cargo/bin:$PATH
cargo fmt --all -- --check
cargo check -p line_runner_linux_on_windows_userland --target x86_64-pc-windows-gnu
cargo build --locked --release -p line_runner_linux_on_windows_userland --target x86_64-pc-windows-gnu
```

## Facts the code does not show

Verified against the code during the comment sweep. Each one is a trap that cannot be read from a single line.

- VEH naked trampoline declines every exception code except access violation, single-step, illegal instruction, privileged instruction and breakpoint; it returns EXCEPTION_CONTINUE_SEARCH without a stack swap. Nested entry past VEH_DEPTH_CAP (1) also returns EXCEPTION_CONTINUE_SEARCH.
- The VEH trampoline has an empty .seh prologue, so the Windows unwinder treats it as frameless.
- Mutex::data must stay the last field, because T may be unsized.
- aarch64 signal return: ensure_sigreturn_trampoline falls back to the guest's restorer when the trampoline page is unusable.
- SHARED_PUBLISH_PATHS holds only /tmp/addr.
- Cross-process flock and record-lock waits poll in 25 ms chunks (SHARED_FLOCK_WAIT_CHUNK, SHARED_RECORD_LOCK_WAIT_CHUNK).
- do_flock consults SharedFlockTable first; the per-process FlockFile registry is only the fallback.
- Dead-process shared lock claims are reclaimed through reclaim_dead and release_process.
- Carrier object names are /.line-carried-{host_pid}-{counter}, retried up to CARRIER_NAME_ATTEMPTS (64) on EEXIST.
- The Apple ex_table section is declared no_dead_strip.
- PollSet::wait must not scan before wait_until; a notification in that window is lost.
- Only the guest pid in NATIVE_FORK_CHILD_PID ends the host process. Other in-process children (CLONE_VFORK helpers) never do.
- A pid-namespace slot is reclaimed only when no row naming it has a live internal pid. Rows drop on reap and when the namespace init exits; create sweeps every 64 calls.
- wait4 re-polls on WAIT4_REPOLL_INTERVAL rather than blocking without a deadline, because a cross-process exit wake can be lost.
- line and line_shim_linux are no_std and cannot read the environment. The runner forwards LINE_* toggles through setter calls.
- The boot lock is skipped only for children spawned with EXEC_COLLISION_CHILD_ENV_VAR.
- An unprivileged capset may only perform the all-zero request, so a sandbox's capability drop still works.
- A cross-process fork is refused, and thread-based fork is used, when any fd subsystem cannot cross the process boundary.
- Exit closes fds and detaches SysV shm before notify_detached, so a parent's wait4 cannot return while a child's pipe fd is open.
- The /proc/self snapshot is removed on task exit, because it holds cmdline, environ, auxv and an Arc to the page manager.
- Lazy fork commit is off unless LINE_LAZY_FORK_COMMIT is set.
- Spill lock acquire always waits; only a dead owner is recovered, checked every 65536 spins.
- Shared AF_UNIX poke_peer always bumps the cross-process wake word. Shared AF_UNIX connect is always bounded by SHARED_UNIX_CROSS_CONNECT_TIMEOUT.
- Datagram fork carry is always permitted.
- fs identity is a static, so each native-forked guest process checks permissions with its own credentials.
- Root bypass is per thread: 64 ROOT_TIDS slots, with the process-wide ROOT_DEPTH fallback only when no thread-id function is registered or all slots are taken.
- fs::now() returns the epoch until the platform calls set_now_fn.
- ID_MAP_LINUX_SEMANTICS starts disabled; the shim turns it on.
- Resolver::read_link_at consumes outcome.last. Call it before open or file_status, which fail with ENOENT on a dangling final symlink.
- There is no Backend::rename_at. Resolver<Composer> mounts are read-only or device-backed; atomic rename goes through in_mem.
- Backend::chmod takes only an open FileHandle; there is no directory fchmod.
- pidfd_open answers ENOSYS for any pid this process did not fork.
- Inotify event delivery never blocks a file-system syscall.
- Guest IPv4 packets to 127/8 or the interface address go through the device loopback queue, not the platform.
- The lazy file map is opt-in via LINE_LAZY_FILE_MAP.
- PhysMutPtr and PhysConstPtr reject zero-sized types at compile time. PhysPageMapPermissions allows only READ and WRITE.
- line-presenter on a non-Windows or non-x86-64 target prints a message and exits 1.
- Observer nums can over-report stale observers; it is only a fast-path hint.
- setns refusal returns EPERM, not EINVAL. Sandboxing libraries treat EINVAL as fatal.
- membarrier QUERY (cmd 0) falls through to ENOSYS; returning 0 would advertise a bitmask.
- futex PI operations 11, 12 and 13 return EOPNOTSUPP; glibc aborts on an unexpected errno.
- TCGETS2 must be answered as well as TCGETS, since glibc 2.42 isatty uses it.
- statx stx_ctime is set from mtime, because Line keeps no change time.
- DRM_CAP_CURSOR_WIDTH and DRM_CAP_CURSOR_HEIGHT must report 64; xf86-video-modesetting dereferences NULL on 0.
- The DRM PRIME cap reports both import and export; wlroots aborts if neither is reported.
- Pty pairs start locked; the slave open fails with EIO until TIOCSPTLCK(0).
- Shared views round to 64 KiB granularity; MapViewOfFile3 rejects page-aligned explicit bases.
- move_mappings moves shared mappings by inserting a fresh view, never by remap_pages, which would stop the sharing.
- Pipes holds no Line; every operation takes the caller's Line.
- A fatal default-disposition signal calls end_fork_child_verification before exit_group.
- Pipe I/O uses a fresh private OVERLAPPED per call; a shared one lets read and write interfere.
- ReadySet::pop_multiple polls with the entries lock released, to avoid a network-lock deadlock.
- ShimTransport::connect keeps the net_lock guard scoped to its block; holding it across the spin freezes the fork family.
- LINE_COW_MMAP is opt-in: COW_MMAP_ENABLED starts false.
- SysV shm segments are keyed by the named platform object line_sysvshm_<shmid>, not by a raw address.
- The first guest runs on the process main thread, so the MSVC /STACK link argument in build.rs sets its stack.
- MAPPING_GUARD_GAP (1 << 12) is subtracted in top-down placement, so an independently placed mapping never abuts the one above.
- Socket RX and TX buffers are slots in pools allocated once in SocketBuffers::new, called from Network::new, and never freed.
- The port refcount table is an inline [u16; PORT_COUNT] array, not a HashMap.
- reclaim_orphaned_listen_queues runs on every 512th tick and skips tick 0.
- FIFOs are exported as FileType::Fifo entries, not as empty regular files.
- The trampoline header is 32 bytes on 64-bit and 20 bytes on 32-bit, read from the file tail.
- sys_seccomp reads the filter program before check_can_install.
- LINE_PUBLISH is a comma-separated host:guest list, bound on 127.0.0.1.
- line_presenter on Windows takes the pipe name as argv[1]; a missing argument prints usage.
- A notify in event/polling.rs must be followed by ThreadHandle::wake_if_waiting.
