# Pending validation

Phase A records each change with the witness that proves it and the red check that must fail if
the change is wrong. Phase B runs every witness once on the final tree, fixes failures, and
pushes once.

| # | Change | Witness | Red check |
| --- | --- | --- | --- |
| 1 | Workspace reduced to the 12 members that the Windows runner and `line_presenter` reach (`Cargo.toml`). | `cargo metadata --format-version 1` lists exactly those 12 workspace members. | Listing any removed crate, or dropping a crate the runner depends on, fails. |
| 2 | `Cargo.lock` pruned to the reduced graph (`cargo metadata`, online). 466 resolved packages. | `cargo metadata --locked --format-version 1` passes. | A stale lock fails `--locked` in `release-windows.yml`. |
| 3 | Shim test platform is Windows-only (`line_shim_linux` dev-deps and `syscalls/tests.rs`). | `cargo check -p line_shim_linux --tests --target x86_64-pc-windows-gnu`. | A Linux or macOS platform path left in the shim fails to resolve. |
| 4 | Runner entrypoint `main.rs` drops `--session-daemon`, `session` dispatch, wait4 and diagnostic-resume children, and the memcpy watch; keeps the fault watchdog. | `cargo build --release -p line_runner_linux_on_windows_userland --target x86_64-pc-windows-gnu`, then `--oci-image` smoke from `dist_tools/smoke-image.ref`. | A missing session/probe symbol or a boot regression fails the build or smoke. |
| 5 | Runner `lib.rs` drops the `diag_process_fork_*` probe family (`LINE_PROCESS_FORK` diagnostics, about 1,200 lines) and the `session_cli` module. | Same build as row 4; `grep -n diag_process_fork line_runner_linux_on_windows_userland/src/lib.rs` returns nothing. | Any remaining call into the probe family fails to compile. |
| 6 | Session daemon crate, terminal emulator crate and their dependency edge removed. | `cargo metadata` (row 1) plus the row 4 build. | A dangling `line_session_daemon` or `line_termemu` path fails resolution. |
| 7 | Workspace removes every non-Windows platform, runner and LVBS/OP-TEE/SNP crate, `dev_*`, `advisor/`, `docs/` archive, `scripts/`, `tools/`, Linux release/CI workflows, governance files and `.figures`/`.vscode`/`.config`. | `git ls-files` shows only the paths in `README.md`; `.github/workflows` has only `release-windows.yml`. | Any remaining Linux or OP-TEE path, or a workflow that builds a deleted crate, fails. |
| 8 | `release-windows.yml` remains the only workflow and still uses `--locked`, the pinned ref, and the `smoke-image.ref` smoke. | `python3 -c` YAML parse of `.github/workflows/release-windows.yml`; grep for `@sha256:` in both refs. | A moving tag or a deleted-crate build step fails. |

## Not yet done (next pass, needs Phase B compile to verify)

- `line_runner_linux_on_windows_userland/src/lib.rs`: writable-layer export and resume
  (`--export-writable-layer`, `--resume-from`, `ADOPTED_*`, `merge_pieces`, `import_writable_layer`,
  about 550 lines). It is entangled with the cross-process fork exporter, so it is cut together
  with that fork path, not alone.
- `--pty-mode` flag and its runner branch (session-daemon guest half).
- `line_platform_windows_userland`: about 16k lines in `lib.rs` plus `fork_verify.rs`,
  `ctxwatch.rs`, `lazy_fork_commit.rs`, `process_fork.rs` (about 5.8k lines), `presentation.rs`,
  `xproc_sync.rs`, `lazy_file_map.rs`, `idle_trim.rs`, `spill.rs`. About 1,000 `LINE_DIAG_*`,
  `*_OFF` and trace toggles across the platform, shim and runner. Removing them changes live code
  paths and needs compiler feedback per module.
- `line_shim_linux`: the `diag` module, strace summary, `drm`/`dri` trace hooks, and the
  `alarm_fallback` feature, if no path uses it.
- Stale comments that name deleted probes or the session daemon in `line_runner_linux_on_windows_userland/src/lib.rs`.
| 9 | One-click release (v0.1.0 is the first tagged release): `release-windows.yml` takes a `tag` input on `workflow_dispatch` (also `v*` tag pushes), validates it, builds with `--locked`, runs the raw OCI smoke and the digest check, packages `line-windows-webtop-<tag>.zip` with a `.sha256`, and publishes it with generated notes. | YAML parse (done, PASS); a `workflow_dispatch` run with tag `v0.1.0` produces a release with both assets. | A bad tag, a missing asset or a failed smoke fails the run before any release is created. |

## Phase B results (one window on the final tree)

| Witness | Result |
| --- | --- |
| `cargo fmt --all -- --check` | PASS |
| `RUSTFLAGS=-Dwarnings cargo check --locked --workspace --target x86_64-pc-windows-gnu` | PASS (was FAIL at 9e02ca: `TRAMPOLINE_MAGIC` was 5 bytes after the rename, fixed to `LINEHOOK` in `line_syscall_rewriter` and `line_common_linux`) |
| `cargo test --locked -p line_syscall_rewriter` (host) | PASS: 17 + 2 + 1 tests, 0 failed |
| YAML parse of `.github/workflows/*.yml` | PASS |
| Earlier release run 47685386178 failed on `take_fork_env` being unused under `-Dwarnings` (fixed in 29e24751) | Superseded by the rows above |

Not verified here: the Windows MSVC `cargo build --release` and the raw OCI smoke. Both need the `windows-latest` runner, so they are verified by the CI and release runs after the push.

## Second pass: diagnostics, switches and comments (this commit)

- Removed the diagnostic probe families, the LINE_DIAG_* and trace toggles, the *_OFF and *_LEGACY switches (default branch kept), the ctxwatch and lock_tracing modules, the shim diag module, and the on-disk rewriter CLI (`line_syscall_rewriter/src/main.rs`, its binary features and the `anyhow`/`clap` dependencies).
- Removed every comment in .rs and Cargo.toml files. Facts the code does not show are in AGENTS.md under "Facts the code does not show", each checked against the code by the sweep agents.
- Verified: `cargo fmt --all -- --check` exit 0; `RUSTFLAGS=-Dwarnings cargo check --locked --workspace --target x86_64-pc-windows-gnu` exit 0; `cargo test --locked -p line_syscall_rewriter` 17+2+1 passed.
- Not verified here: the Windows runtime. The CI smoke (raw OCI `/bin/echo`) is the runtime check for this commit.

## Open items after this pass

- The naked-asm text in `line_platform_windows_userland/src/lib.rs` and WGSL in `presentation.rs` had `//` comment lines removed. They assemble only on Windows, so run the VEH path once on a Windows host.
- Rationale comments deleted without being moved to AGENTS.md (for example the SEH unwind note in lib.rs) need re-deriving if still needed.
- Cargo.lock lost `arrayvec`, `anyhow` and `clap`.
