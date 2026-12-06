# Pending validation

Phase A records each change with the witness that proves it and the red check that must fail if
the change is wrong. Phase B runs every witness once on the final tree, fixes failures, and
pushes once.

| # | Change | Witness | Red check |
| --- | --- | --- | --- |
| 1 | Workspace reduced to the 12 members that the Windows runner and `litebox_presenter` reach (`Cargo.toml`). | `cargo metadata --format-version 1` lists exactly those 12 workspace members. | Listing any removed crate, or dropping a crate the runner depends on, fails. |
| 2 | `Cargo.lock` pruned to the reduced graph (`cargo metadata`, online). 466 resolved packages. | `cargo metadata --locked --format-version 1` passes. | A stale lock fails `--locked` in `release-windows.yml`. |
| 3 | Shim test platform is Windows-only (`litebox_shim_linux` dev-deps and `syscalls/tests.rs`). | `cargo check -p litebox_shim_linux --tests --target x86_64-pc-windows-gnu`. | A Linux or macOS platform path left in the shim fails to resolve. |
| 4 | Runner entrypoint `main.rs` drops `--session-daemon`, `session` dispatch, wait4 and diagnostic-resume children, and the memcpy watch; keeps the fault watchdog. | `cargo build --release -p litebox_runner_linux_on_windows_userland --target x86_64-pc-windows-gnu`, then `--oci-image` smoke from `dist_tools/smoke-image.ref`. | A missing session/probe symbol or a boot regression fails the build or smoke. |
| 5 | Runner `lib.rs` drops the `diag_process_fork_*` probe family (`LITEBOX_PROCESS_FORK` diagnostics, about 1,200 lines) and the `session_cli` module. | Same build as row 4; `grep -n diag_process_fork litebox_runner_linux_on_windows_userland/src/lib.rs` returns nothing. | Any remaining call into the probe family fails to compile. |
| 6 | Session daemon crate, terminal emulator crate and their dependency edge removed. | `cargo metadata` (row 1) plus the row 4 build. | A dangling `litebox_session_daemon` or `litebox_termemu` path fails resolution. |
| 7 | Workspace removes every non-Windows platform, runner and LVBS/OP-TEE/SNP crate, `dev_*`, `advisor/`, `docs/` archive, `scripts/`, `tools/`, Linux release/CI workflows, governance files and `.figures`/`.vscode`/`.config`. | `git ls-files` shows only the paths in `README.md`; `.github/workflows` has only `release-windows.yml`. | Any remaining Linux or OP-TEE path, or a workflow that builds a deleted crate, fails. |
| 8 | `release-windows.yml` remains the only workflow and still uses `--locked`, the pinned ref, and the `smoke-image.ref` smoke. | `python3 -c` YAML parse of `.github/workflows/release-windows.yml`; grep for `@sha256:` in both refs. | A moving tag or a deleted-crate build step fails. |

## Not yet done (next pass, needs Phase B compile to verify)

- `litebox_runner_linux_on_windows_userland/src/lib.rs`: writable-layer export and resume
  (`--export-writable-layer`, `--resume-from`, `ADOPTED_*`, `merge_pieces`, `import_writable_layer`,
  about 550 lines). It is entangled with the cross-process fork exporter, so it is cut together
  with that fork path, not alone.
- `--pty-mode` flag and its runner branch (session-daemon guest half).
- `litebox_platform_windows_userland`: about 16k lines in `lib.rs` plus `fork_verify.rs`,
  `ctxwatch.rs`, `lazy_fork_commit.rs`, `process_fork.rs` (about 5.8k lines), `presentation.rs`,
  `xproc_sync.rs`, `lazy_file_map.rs`, `idle_trim.rs`, `spill.rs`. About 1,000 `LITEBOX_DIAG_*`,
  `*_OFF` and trace toggles across the platform, shim and runner. Removing them changes live code
  paths and needs compiler feedback per module.
- `litebox_shim_linux`: the `diag` module, strace summary, `drm`/`dri` trace hooks, and the
  `alarm_fallback` feature, if no path uses it.
- Stale comments that name deleted probes or the session daemon in `litebox_runner_linux_on_windows_userland/src/lib.rs`.
| 9 | One-click release: `release-windows.yml` takes a `tag` input on `workflow_dispatch` (also `v*` tag pushes), validates it, builds with `--locked`, runs the raw OCI smoke and the digest check, packages `litebox-windows-webtop-<tag>.zip` with a `.sha256`, and publishes it with generated notes. | YAML parse (done, PASS); a `workflow_dispatch` run with tag `v0.0.0-test` produces a release with both assets. | A bad tag, a missing asset or a failed smoke fails the run before any release is created. |
