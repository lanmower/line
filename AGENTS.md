# LiteBox project rules

## The one goal

Run the unmodified `linuxserver/webtop` OCI image (XFCE desktop) on Windows x86-64, as a minimal
reverse-wine: ordinary userspace, no Docker daemon, Podman, runc, root, TUN device, driver or
hypervisor. The image's own raw layers, ENTRYPOINT/CMD/ENV and `/init` run as pid 1 under
intercepted syscalls, in memory only. Nothing that does not serve that goal stays in the tree.

`docker.io` is a registry hostname only. LiteBox pulls manifests and blobs itself.
Anything that mutates, flattens, prunes, rewrites or wraps image content before pid 1 starts is
forbidden.

## Scope of the tree

Twelve workspace members, in `Cargo.toml`:

- `litebox`, `litebox_common_linux`, `litebox_shim_linux`, `litebox_syscall_rewriter`: the guest
  kernel surface and syscall interception.
- `litebox_packager`: raw OCI manifest, config and digest-keyed layer cache. No binary or
  rootfs mutators.
- `litebox_userspace_net`: the rootless TCP gateway for `--publish` and guest egress.
- `litebox_platform_windows_userland`: the Windows host platform.
- `litebox_presenter`, `litebox_presenter_protocol`: `litebox-presenter.exe`, the GUI window
  process the runner spawns for `--gui`.
- `litebox_runner_linux_on_windows_userland`: the runner binary.
- `litebox_util_log`, `litebox_util_log_macros`: logging.

Removed in this strip and recoverable from git history: the Linux, macOS, OP-TEE, LVBS and SNP
platforms and runners, the session daemon and terminal emulator, all dev tooling, benchmarks,
the historical docs archive, Linux release workflows and the Linux readiness tool.

## Architecture that serves the goal

- `litebox_packager::oci` pulls raw layers, caches them by digest and decompresses to mmap'd
  files. It has no ELF rewriter and no rootfs extractor.
- `litebox::fs::tar_ro::TarRo::from_layers` merges raw layers bottom-to-top, whiteouts included.
- Unpatched guest ELFs are accepted: mmap-time interception plus `ICEBP;HLT` and SIGSYS/SIGTRAP
  traps. A guest syscall reaching seccomp must trap to LiteBox, never return a bare EINVAL in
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
- Scratch goes in `/config/workspace/tmp/litebox`; remove it and stop every process you started,
  by PID.
- Guest-reachable refusals are errnos or signals, never panics: the host process is the whole
  session. `TypedFd` indices are valid only against the `Descriptors` that inserted them.
- A process's in-memory writes are invisible to siblings until it is reaped. Shared registries
  key on `(dev, path)`, never `(dev, ino)`.
- Logs: `LITEBOX_LOG`, not `RUST_LOG`. Timestamps are per-process uptime; never subtract across a
  parent and a fork child.
- Layer tars, frame dumps and debug logs never go in git.

## Commands

```sh
export PATH=/root/.cargo/bin:$PATH
cargo fmt --all -- --check
cargo check -p litebox_runner_linux_on_windows_userland --target x86_64-pc-windows-gnu
cargo build --locked --release -p litebox_runner_linux_on_windows_userland --target x86_64-pc-windows-gnu
```
