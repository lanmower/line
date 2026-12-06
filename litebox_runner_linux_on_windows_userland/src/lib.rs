// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Restrict this crate to only work on Windows. For now, we are restricting this to only x86-64
// Windows, but we _may_ allow for more in the future, if we find it useful to do so.
#![cfg(all(target_os = "windows", target_arch = "x86_64"))]

extern crate alloc;

pub mod control_server;

/// The standard Linux executable search path, prepended to a forwarded `PATH` in `main` below.
/// Without this, `--forward-env` handing the guest a purely Windows-flavored PATH means the
/// guest's own `/bin`, `/usr/bin`, etc. are never searched at all -- confirmed live: a top-level
/// program given as an absolute path (e.g. `/usr/bin/npm`) runs fine, but that same program's OWN
/// internal PATH-relative lookups (a shell script's `npx`, `npx`'s own `cowsay`) fail with `not
/// found` even though the binaries are genuinely present, because nothing in the guest's PATH
/// ever pointed at the directories they live in.
const LINUX_DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Stack size for the OS thread that runs the FIRST guest program's initial (`execve`-time)
/// thread. Must match `litebox_platform_windows_userland`'s own `GUEST_THREAD_STACK_SIZE` (the
/// size every LATER `clone()`-spawned guest thread already gets via
/// `std::thread::Builder::stack_size`, per that constant's doc comment: "Guest code... runs
/// directly on this real Windows thread's own stack -- there is no separate emulated guest-stack
/// region", so host-side call frames incurred while emulating the guest -- not just the guest's
/// own `rsp`-addressed memory, which is separately and correctly sized by
/// `litebox_shim_linux::loader::DEFAULT_STACK_SIZE` -- share this same real, native stack).
///
/// Without this, the very first guest program's initial thread ran inline on whatever OS thread
/// called [`run`] below -- for a normal (non-`--session-daemon`) invocation, that is this
/// process's own main thread, whose real stack is Rust's ~1 MiB Windows default, not 8 MiB.
/// Confirmed live: `weston --backend=drm-backend.so --use-pixman` crashes with a genuine host
/// `STATUS_STACK_OVERFLOW` (Rust's own "thread '`<unknown>`' has overflowed its stack" message)
/// immediately after selecting its Pixman renderer, on the main thread specifically -- zero
/// `clone()` syscalls occur before the crash, ruling out the already-correctly-sized spawned-
/// thread path entirely. This mirrors an identical, already-fixed bug in this exact crate for the
/// `--gui` presenter thread (see `PRESENTER_THREAD_STACK_SIZE` below) -- winit/wgpu's stack-hungry
/// call chains overflowed that thread's default 1 MiB budget the same way pixman's own stack-
/// hungry initialization overflows this one.
const INITIAL_GUEST_THREAD_STACK_SIZE: usize = 32 * 1024 * 1024;

use anyhow::{Context, Result, anyhow};
use clap::Parser;
use litebox_platform_windows_userland::WindowsUserland as Platform;
use memmap2::Mmap;
use std::path::{Path, PathBuf};

/// `--gui`'s value, per `docs/presenter-process-design.md` section 4.1.
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuiMode {
    /// `--gui` (no value, via `default_missing_value`) or `--gui=shown`: spawn the presenter and
    /// show its window immediately.
    Shown,
    /// `--gui=hidden`: spawn the presenter at startup but leave its window not visible.
    Hidden,
}

/// Run Linux programs with LiteBox on unmodified Windows.
///
/// The program binary and all its dependencies must be provided inside a tar
/// archive via `--initial-files`. The program path refers to a path inside the
/// tar archive.
#[derive(Parser, Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent CLI flag that clap maps to its own --option; a state machine would not describe them"
)]
pub struct CliArgs {
    /// The program and arguments passed to it (e.g., `/bin/ls --color`).
    ///
    /// The program path refers to a path inside the tar archive provided via
    /// `--initial-files`. All binaries must be pre-rewritten with the syscall
    /// rewriter.
    #[arg(trailing_var_arg = true, value_hint = clap::ValueHint::CommandWithArguments)]
    pub program_and_arguments: Vec<String>,
    /// Environment variables passed to the program (`K=V` pairs; can be invoked multiple times)
    #[arg(long = "env")]
    pub environment_variables: Vec<String>,
    /// Forward the existing environment variables
    #[arg(long = "forward-env")]
    pub forward_environment_variables: bool,
    /// Allow using unstable options
    #[arg(short = 'Z', long = "unstable")]
    pub unstable: bool,
    /// Tar archive containing the program and its shared libraries.
    ///
    /// All ELF binaries should be pre-rewritten with the syscall rewriter
    /// (e.g., via `litebox-packager`).
    #[arg(
        long = "initial-files",
        value_name = "PATH_TO_TAR",
        value_hint = clap::ValueHint::FilePath,
        required_unless_present = "oci_image",
        conflicts_with = "oci_image"
    )]
    pub initial_files: Option<PathBuf>,

    /// Pull an OCI container image reference directly at boot time and use it as the rootfs,
    /// instead of a pre-built `--initial-files` tar. NO real host directory is ever created for
    /// the image's rootfs: raw layers are pulled and cached by digest, kept byte-for-byte, and
    /// mounted straight into the guest's whiteout-aware layered tar filesystem -- see
    /// `litebox::fs::tar_ro::TarRo::from_layers` and `litebox_packager::oci::pull_raw_image`.
    /// The image's own ENTRYPOINT/CMD/ENV is used when no program is given. Only public
    /// (anonymous) registries are currently supported.
    #[arg(
        long = "oci-image",
        value_name = "IMAGE_REF",
        conflicts_with = "initial_files"
    )]
    pub oci_image: Option<String>,
    /// After the program exits, export the writable upper layer (every file the guest created or
    /// modified during this run) to a tar archive at this path, so a later run can resume from it
    /// via `--resume-from`.
    #[arg(long = "export-writable-layer", value_name = "PATH_TO_TAR", value_hint = clap::ValueHint::FilePath)]
    pub export_writable_layer: Option<PathBuf>,
    /// Seed the writable upper layer from a tar archive previously produced by
    /// `--export-writable-layer`, resuming a prior session's on-disk state instead of starting
    /// from an empty upper layer.
    #[arg(long = "resume-from", value_name = "PATH_TO_TAR", value_hint = clap::ValueHint::FilePath)]
    pub resume_from: Option<PathBuf>,
    /// Attach the launched program to a fresh pty as its controlling terminal (mirroring glibc's
    /// `login_tty()`: `setsid()` + `TIOCSCTTY` + `dup2` onto fds 0/1/2), and forward the pty
    /// master's byte stream to/from this process's own real stdout/stdin.
    ///
    /// This is the session-daemon feature's guest-side half (see
    /// `docs/session-daemon-design.md`): unlike plain stdio (which routes straight through to
    /// this process's real Windows stdio handles, and thus is not a real tty when the daemon
    /// spawns this process with piped, non-console stdio), a pty gives the guest program raw-mode
    /// terminal semantics (`TCSETS`/`ioctl` succeed, matching a real Linux pty) regardless of
    /// whether this process's own stdio is a console. The session daemon spawns this process with
    /// `--pty-mode` and reads its stdout / writes its stdin exactly as if they were a pty master's
    /// byte stream.
    #[arg(long = "pty-mode")]
    pub pty_mode: bool,

    /// Spawn `litebox-presenter.exe` (a separate process -- see
    /// `docs/presenter-process-design.md`) and open a real host window displaying the guest's
    /// `/dev/dri/card0` DRM output in it. Opt-in, since most invocations (scripted CLI usage, the
    /// common case this runner otherwise serves) have no GUI content to show and should never
    /// have a window pop up unexpectedly.
    ///
    /// Bare `--gui` shows the window immediately at startup (`GuiMode::Shown`, the
    /// `default_missing_value` below). `--gui=hidden` spawns the presenter process (so a LATER
    /// `show` control-channel call is fast, no cold-start wgpu/window-creation cost) but leaves
    /// its window not visible -- matching `docs/presenter-process-design.md` section 4.1 exactly.
    /// This exists because a guest's GUI must not depend on a window existing: a desktop session
    /// can boot, render, and be captured (`LITEBOX_DUMP_FRAMES`, or a `screenshot` control-channel
    /// call) headlessly, then be revealed later -- headless and headed become the same running
    /// system observed differently, rather than two modes chosen before the guest starts.
    ///
    /// No `--gui` at all is headless exactly as today: `litebox-presenter.exe` is never spawned,
    /// though the control channel still starts and answers `screenshot`/`ps`/`strace`/`frames`/
    /// `key`/`rel` with no window -- only an explicit `show` (from a caller, or this flag) ever
    /// spawns one.
    #[arg(
        long = "gui",
        value_enum,
        num_args = 0..=1,
        default_missing_value = "shown"
    )]
    pub gui: Option<GuiMode>,

    /// Deprecated spelling of `--gui=hidden`, kept so existing scripts using this flag keep
    /// working unchanged. Prefer `--gui=hidden`.
    #[arg(long = "gui-hidden", hide = true)]
    pub gui_hidden: bool,

    /// Publish a port from the guest to the host, `host_port:guest_port` (mirrors `docker run
    /// -p`). Can be given multiple times. Binds a real `127.0.0.1:<host_port>` listener on the
    /// host and forwards every accepted connection into the guest's virtual network at
    /// `<guest_port>` -- the inbound counterpart to this runner's existing transparent *outbound*
    /// NAT (guest-initiated `curl`/`apk`/etc already just work; a guest-run **server**, e.g. a web
    /// UI, needs this explicit opt-in instead, exactly like a NAT gateway with no configured
    /// port-forwarding rule cannot otherwise be reached from outside).
    ///
    /// A bare `port` is shorthand for `port:port`. Implemented via
    /// `litebox_platform_windows_userland`'s `net` module (see its module doc comment for the
    /// full inbound-forwarding design); threaded down via the `LITEBOX_PUBLISH` environment
    /// variable the gateway already reads (`host:guest` pairs, comma-separated), so this flag is
    /// just this runner's user-facing surface for that same mechanism.
    #[arg(long = "publish", short = 'p', value_name = "HOST_PORT:GUEST_PORT")]
    pub publish: Vec<String>,
}

struct MmappedFile {
    data: &'static [u8],
    abs_path: PathBuf,
}

/// Best-effort extraction of a human-readable message from a caught panic payload (a bare
/// `Box<dyn Any + Send>` as handed back by `std::panic::catch_unwind`), for logging -- used by
/// the `net_worker` loops' own panic recovery (see their doc comments for why a panic there must
/// be caught rather than allowed to kill the thread).
/// Reads a per-fork inheritance spec and removes it from this process's environment: the variable
/// describes only THIS child's carried fds, and a later `CreateProcessW` inherits the whole
/// environment, so a leftover spec would be replayed over the grandchild's real fds (a pty stdin
/// replaced by the parent's stale stdin pipe).
fn take_fork_env(name: &str) -> Option<std::ffi::OsString> {
    let value = std::env::var_os(name);
    if value.is_some() {
        // SAFETY: called during single-threaded child bootstrap, before guest threads exist.
        unsafe { std::env::remove_var(name) };
    }
    value
}

fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "<non-string panic payload>".to_string()
    }
}

/// Memory-maps `path` read-only instead of copying its bytes into a private heap
/// buffer, so the OS page cache transparently shares the physical pages across
/// every concurrent runner process reading the same rootfs archive -- mirrors
/// `litebox_runner_linux_userland`'s identical helper.
fn mmapped_file(path: impl AsRef<Path>) -> Result<MmappedFile> {
    let path = path.as_ref();
    let abs_path = std::path::absolute(path)
        .map_err(|e| anyhow!("Could not get absolute path for {}: {}", path.display(), e))?;
    let file = std::fs::File::open(&abs_path)?;
    let data = {
        // SAFETY: We assume that the file given to us is not going to change _externally_ while in
        // the middle of execution. Since we are mapping it as read-only and mapping it only once,
        // we are not planning to change it either. With both these in mind, this call is safe.
        //
        // We need to leak the `Mmap` object, so that it stays alive until the end of the program,
        // rather than being unmapped at function finish (i.e., to get the `'static` lifetime).
        Box::leak(Box::new(unsafe { Mmap::map(&file) }.map_err(|e| {
            anyhow!("Could not read tar file at {}: {}", path.display(), e)
        })?))
    };
    Ok(MmappedFile { data, abs_path })
}

/// Set up the root-owned identity and FHS scaffolding every fresh in-mem upper layer needs before
/// it can back a real guest process's filesystem -- shared by `run()`'s own bootstrap and the
/// `LITEBOX_PROCESS_FORK=1` cross-process child's `diag_process_fork_globalstate_probe`
/// filesystem reconstruction, so the two never drift apart (see `layered.rs:243`'s
/// `unimplemented!` and this function's own inline comments for why each step here matters).
fn initialize_root_in_mem_layer<Platform: litebox::sync::RawSyncPrimitivesProvider>(
    in_mem: &mut litebox::fs::in_mem::FileSystem<Platform>,
) {
    // The guest's persistent identity is root, matching `Platform::init_task`'s credentials (for
    // `run()`) or `task_params`'s credentials (for the process-fork child's adopted `Task`) and
    // matching how a real container's initial process runs (a fresh OCI rootfs's `/`, `/etc`,
    // `/lib`, etc. are root-owned at mode 0755, not world-writable). Without this, `getuid()`
    // would report root while the file system's own permission checks still enforced a
    // mismatched non-root identity, breaking any program (e.g. `apk`) that needs to write into
    // the rootfs's root-owned directories -- for the process-fork child specifically, this
    // mismatch is what previously hit `unimplemented!("{e} when setting up ancestor dirs")` at
    // `litebox/src/fs/layered.rs:243` (a `MkdirError::NoWritePerms` this in-mem layer's own
    // `mkdir` returns once `apk`'s file-migration-from-the-read-only-tar-layer path reaches a
    // root-owned ancestor directory).
    in_mem.set_default_user(0, 0);
    in_mem.with_root_privileges(|fs| {
        use litebox::fs::FileSystem as _;
        fs.mkdir(
            "/tmp",
            litebox::fs::Mode::RWXU | litebox::fs::Mode::RWXG | litebox::fs::Mode::RWXO,
        )
        .unwrap();
        fs.chown("/tmp", Some(1000), Some(1000)).unwrap();

        // `/dev/shm` on real Linux is its own tmpfs mount, not part of devtmpfs (the fixed,
        // read-only-shaped `{stdin,stdout,null,urandom,...}` set `litebox::fs::devices::Devices`
        // provides at `/dev` -- see that module's own doc comment): a plain writable directory
        // whose files are always real shared memory, which is exactly what a `/tmp`-shaped
        // in-mem directory already gives every OTHER file created under it except for the
        // `MAP_SHARED|PROT_WRITE` real-backing part (see `syscalls::file::MemfdMarker` and
        // `syscalls::mm::try_memfd_mmap`'s own doc comments for why an ordinary in-mem file can't
        // support that directly). Mode 1777 (world-writable + sticky bit) matches real Linux's
        // `/dev/shm` exactly -- multiple unrelated users/processes must be able to create files
        // here, but only the owner of a given file (or root) may unlink someone else's. Without
        // this directory existing at all, glibc's `shm_open("/name", ...)` (which opens
        // `/dev/shm/name` under the hood -- there is no real `shm_open` syscall) fails at the
        // very first `open()` with `ENOENT`, before ever reaching the `MAP_SHARED` gap: confirmed
        // via `advisor/probes/shm_probe.c`, which reproduced exactly this `ENOENT` against the
        // canonical XFCE layer (no `/dev/shm` tar entry, no synthesized directory here either) --
        // this is the blocker AGENTS.md documents as labwc's shm-keymap-allocation crash under
        // the stock `linuxserver/webtop:alpine-mate` image's real Wayland/DRM (labwc) path.
        //
        // `/dev` itself must exist as a real ancestor directory IN THIS SAME in-mem layer before
        // `/dev/shm` can be created under it -- the `/dev` a guest normally sees is synthesized
        // entirely by the separate `Devices` composer mount in `default_fs` below (this
        // function's own in-mem layer knows nothing about that), so without this the `mkdir`
        // below panics with `PathError::MissingComponent` (confirmed live: first attempt at this
        // fix, before adding this `mkdir("/dev", ...)`, crashed exactly this way). Mode 0755
        // root-owned matches real Linux's own `/dev`.
        fs.mkdir(
            "/dev",
            litebox::fs::Mode::RWXU
                | litebox::fs::Mode::RGRP
                | litebox::fs::Mode::XGRP
                | litebox::fs::Mode::ROTH
                | litebox::fs::Mode::XOTH,
        )
        .unwrap();
        fs.mkdir(
            "/dev/shm",
            litebox::fs::Mode::RWXU
                | litebox::fs::Mode::RWXG
                | litebox::fs::Mode::RWXO
                | litebox::fs::Mode::SVTX,
        )
        .unwrap();

        // Standard FHS directories that tools like `apk` expect to already exist
        // (e.g. `apk` opens a log file under `/var/log`) but which don't survive
        // as empty-directory entries when an OCI image's rootfs is scanned into a
        // file-based tar (an empty directory has no file contents, so it produces
        // no tar entry, and `TarRo`'s directory tree is inferred purely from file
        // paths -- see litebox/src/fs/tar_ro.rs).
        // `/var/lib` and `/var/lib/xkb` are added to this same list for the identical reason:
        // `/var/lib/xkb` exists in the read-only tar layer (it ships a `README.compiled`), but a
        // NEW file inside a directory that exists ONLY in the read-only layer has nowhere to
        // land -- `TarRo::open_file_at` (litebox/src/fs/tar_ro.rs) refuses a writable open of a
        // tar-layer directory, so `xkbcomp` (spawned by `Xorg` to compile the keyboard keymap)
        // fails to create `/var/lib/xkb/server-0.xkm`, which `Xorg` treats as fatal ("Failed to
        // activate virtual core keyboard"). Confirmed live: this was the concrete blocker after
        // the DRM_CAP_CURSOR_WIDTH/HEIGHT and legacy ADDFB fixes let `Xorg` boot against
        // `linuxserver/webtop:debian-xfce`. `/var/lib` must precede `/var/lib/xkb` in this list
        // (same ancestor-ordering requirement as `/dev` before `/dev/shm` above) or `mkdir`
        // panics with `PathError::MissingComponent`.
        for dir in [
            "/run",
            "/var",
            "/var/log",
            "/var/cache",
            "/var/tmp",
            "/var/lib",
            "/var/lib/xkb",
        ] {
            fs.mkdir(
                dir,
                litebox::fs::Mode::RWXU | litebox::fs::Mode::RWXG | litebox::fs::Mode::RWXO,
            )
            .unwrap();
        }

        // A container's `/etc/resolv.conf` normally comes from the *host* runtime at
        // container-start (e.g. Docker bind-mounts the host's own resolver config in), not
        // from the image itself -- a plain OCI rootfs like this one has no such file. Without
        // it, DNS-using tools (`apk`, `wget`, ...) have no configured nameserver at all and
        // fail immediately rather than reaching the network. Point at a public resolver
        // reachable through the platform's NAT gateway, mirroring what a real container
        // runtime would inject.
        //
        // `/etc` itself isn't created here (it comes from the tar layer composed in later),
        // so create it in this in-mem layer too, matching the `/tmp`, `/run`, etc. pattern
        // above.
        fs.mkdir(
            "/etc",
            litebox::fs::Mode::RWXU
                | litebox::fs::Mode::RGRP
                | litebox::fs::Mode::XGRP
                | litebox::fs::Mode::ROTH
                | litebox::fs::Mode::XOTH,
        )
        .unwrap();
        let resolv_conf = fs
            .open(
                "/etc/resolv.conf",
                litebox::fs::OFlags::WRONLY | litebox::fs::OFlags::CREAT,
                litebox::fs::Mode::RUSR
                    | litebox::fs::Mode::WUSR
                    | litebox::fs::Mode::RGRP
                    | litebox::fs::Mode::ROTH,
            )
            .unwrap();
        fs.write(
            &resolv_conf,
            b"nameserver 8.8.8.8\nnameserver 1.1.1.1\n",
            None,
        )
        .unwrap();
        fs.close(&resolv_conf).unwrap();

        // Likewise `/etc/hosts` comes from the container runtime, not the image. Without it
        // `getaddrinfo("localhost")` fails with EAI_AGAIN (nsswitch is `hosts: files dns` and no
        // resolver answers for `localhost`), which stops any server given `--addr=localhost`
        // (selkies 2.0) from binding at all.
        let hosts = fs
            .open(
                "/etc/hosts",
                litebox::fs::OFlags::WRONLY | litebox::fs::OFlags::CREAT,
                litebox::fs::Mode::RUSR
                    | litebox::fs::Mode::WUSR
                    | litebox::fs::Mode::RGRP
                    | litebox::fs::Mode::ROTH,
            )
            .unwrap();
        fs.write(
            &hosts,
            b"127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n",
            None,
        )
        .unwrap();
        fs.close(&hosts).unwrap();
    });
}

/// A `tracing_subscriber` writer that flushes `std::io::stderr()` after every write, and buffers
/// one whole formatted log EVENT (`tracing_subscriber::fmt`'s `Format::format_event` issues
/// several separate `Write` calls per event -- timestamp, level, target, fields, message, the
/// trailing newline -- all against the SAME `MakeWriter`-constructed instance) into memory so it
/// reaches the real OS handle as exactly one `write_all` call, itself performed while holding
/// `std::io::stderr()`'s own internal lock for its entire duration (see `Drop` impl below).
///
/// Without the flush-per-event half of this, `tracing_subscriber::fmt()`'s default writer goes
/// through ordinary `std::io::stderr()`, which Rust's standard library block-buffers whenever
/// stderr is NOT a live console (any redirected file, anonymous pipe, or `.NET`/other
/// process-launcher capture) -- flushed only on process exit, never per line. Confirmed live: a
/// `.NET` `Process`-redirected run received literally zero bytes of litebox's own log output over
/// a full 30 real seconds of active, high-volume (`LITEBOX_LOG=debug`) logging, with the entire
/// log only appearing once the process was killed. This is a SEPARATE code path from
/// `litebox_platform_windows_userland`'s own raw-`WriteFile`-based guest-process stdout (already
/// fixed for exactly this reason) -- that fix never covered litebox's OWN tracing output, which is
/// the vast majority of every diagnostic capture this project's own investigations rely on.
///
/// **The buffer-then-one-atomic-write half closes a real, structurally-demonstrated race**: every
/// guest OS thread runs as an ordinary Windows thread in this one shared host process (same
/// structural fact the guest-visible `STDOUT_WRITE_LOCK`/`STDERR_WRITE_LOCK` pair already exists
/// to handle, see `litebox_platform_windows_userland::write_to_std_handle`'s own doc comment), and
/// the PREVIOUS version of this type called `std::io::stderr().write(buf)` then, SEPARATELY,
/// `std::io::stderr().flush()` -- two independent lock acquire/release cycles per `Write` call, and
/// `fmt::Layer` issues several `Write` calls per single log event. That left a real window for two
/// different guest threads' concurrently-logged events to interleave their bytes in the shared
/// host stderr stream. Found while investigating a suspected corruption in a reassembled xfwm4 X11
/// wire-stream trace (70th pass, D-Bus-and-X11-decode investigation) -- **that specific suspicion
/// was independently RULED OUT** (the same parse anomaly reproduced byte-identical on a fresh boot
/// taken AFTER this fix landed, proving it's a real parser/protocol-understanding gap, not
/// log-level corruption), but the underlying two-lock-acquisition race this fix closes is real and
/// worth closing on its own merits regardless, matching the discipline the existing guest-visible
/// fix already applies to guest `write(1)`/`write(2)`. Buffering the whole event into `self.0` and
/// performing exactly one `write_all` + `flush` pair while holding ONE `std::io::stderr()` lock
/// guard for both (in `Drop`, since `MakeWriter` constructs a fresh instance per event and
/// `fmt::Layer` drops it right after) makes the interleaving structurally impossible.
#[derive(Default)]
struct FlushingStderr(Vec<u8>);

impl std::io::Write for FlushingStderr {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        // Real I/O happens once, atomically, in `Drop` -- see the type's own doc comment for why
        // buffering into memory here (rather than writing through immediately) is load-bearing.
        Ok(())
    }
}

impl Drop for FlushingStderr {
    fn drop(&mut self) {
        use std::io::Write as _;
        if self.0.is_empty() {
            return;
        }
        // One lock acquisition spanning BOTH the write and the flush -- unlike the two-call
        // version this replaces, no other thread's `std::io::stderr()` caller can interleave
        // bytes between them, because they all contend on this same global lock.
        let stderr = std::io::stderr();
        let mut lock = stderr.lock();
        let _ = lock.write_all(&self.0);
        let _ = lock.flush();
    }
}

/// Run Linux programs with LiteBox on unmodified Windows
///
/// # Panics
///
/// Can panic if any particulars of the environment are not set up as expected. Ideally, would not
/// panic. If it does actually panic, then ping the authors of LiteBox, and likely a better error
/// message could be thrown instead.
/// Held for a `litebox_runner_linux_on_windows_userland` process's entire lifetime to make
/// concurrent boots on this host structurally impossible. See `acquire_boot_lock`'s own doc
/// comment for why this exists, and why liveness is tied to a held OS file handle rather than to
/// this type's `Drop`.
struct BootLock {
    /// The exclusively-held lockfile handle. Windows closes it -- and so releases the lock --
    /// when this process exits by ANY route: a normal `std::process::exit` (which calls
    /// `ExitProcess` and runs no destructors at all), a panic, a hard kill by an external
    /// low-memory watchdog, or an outright crash. That is the entire point: this runner reaches
    /// none of its exits by unwinding, so a `Drop`-based release is unreachable by construction
    /// (see `acquire_boot_lock`).
    ///
    /// `None` only for the `LITEBOX_ALLOW_CONCURRENT_BOOT` escape hatch, which holds no lock.
    _file: Option<std::fs::File>,
}

/// Acquire the single, host-wide boot lock, refusing to proceed if another live boot already
/// holds it.
///
/// The lock IS the lockfile's own open handle, held with a share mode that admits readers but no
/// second writer, so a competing acquirer is refused by the OS with `ERROR_SHARING_VIOLATION`.
/// Liveness is therefore a property the kernel maintains, not one this code has to infer.
///
/// It is deliberately NOT a `Drop` guard plus an mtime heartbeat, which is what this function
/// used to be. That arrangement was broken in two independent ways, both confirmed live rather
/// than reasoned about:
///
/// 1. `run` terminates via `std::process::exit`, which on Windows calls `ExitProcess` directly
///    and runs no destructors (`main`'s own doc comment records this, having confirmed it against
///    this exact binary and toolchain). So `BootLock::drop` never ran on the ordinary success
///    path and every clean run leaked its lockfile -- the previous doc comment's claim that the
///    lock was "dropped, and the lockfile removed, on any exit path via the guard's Drop impl"
///    was simply false.
/// 2. Because the leaked file's heartbeat thread died with the process, the stale-by-age fallback
///    then blocked the NEXT boot for the full staleness window (five minutes) after every
///    successful run. Observed directly: a clean `busybox ls` run exited with status 0 and left
///    behind a lock that refused the very next boot.
///
/// A held handle fixes both at once, and needs no heartbeat thread, no staleness window, and no
/// PID-liveness check -- the previous implementation's doc comment rejected a PID check as
/// needing "a new dependency for a single Win32 API call", but with an OS-held handle that
/// question never has to be asked, so no dependency is needed either.
fn acquire_boot_lock() -> Result<BootLock> {
    use std::os::windows::fs::OpenOptionsExt as _;

    // Readers admitted, a second writer refused. Sharing READ is what lets the error path below
    // still read the current holder's PID out of the file while the holder keeps the lock.
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    // `ERROR_SHARING_VIOLATION` -- the OS refusing this open precisely because another live
    // process holds the file. This, not a timestamp, is the lock's contention signal.
    const ERROR_SHARING_VIOLATION: i32 = 32;

    // Explicit, narrow escape hatch for deliberate multi-runner testing (e.g. an Xorg server in
    // one runner and an X client connecting to it via --publish in another -- both need to be
    // their own pid 1, so a single-runner arrangement cannot express this). The caller is
    // responsible for the resulting memory footprint (a full OCI image load is several GB); this
    // does not relax anything else about the lock's own correctness, it just skips acquiring it.
    if std::env::var_os("LITEBOX_ALLOW_CONCURRENT_BOOT").is_some() {
        return Ok(BootLock { _file: None });
    }

    // Resolve against the executable's own directory, not the process's current working
    // directory: the old `Path::new(".litebox-cache")` was cwd-relative, so two runner
    // invocations launched from different directories (or even the same binary invoked via a
    // relative vs. absolute path) each got their own `.litebox-cache/boot.lock` and happily ran
    // concurrently -- confirmed live (2026-09-06): a peer session launched a second runner from a
    // different cwd and had two full boots live simultaneously with zero code change, which is
    // exactly the "concurrent boots produce symptoms indistinguishable from a real hang or crash"
    // scenario this lock exists to prevent. Anchoring to the exe's own directory makes the lock
    // host-wide for any normal invocation of this binary, matching what its own error message
    // already promises.
    let lock_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(std::path::Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".litebox-cache");
    std::fs::create_dir_all(&lock_dir)
        .with_context(|| format!("failed to create lock directory {}", lock_dir.display()))?;
    let lock_path = lock_dir.join("boot.lock");

    // `create(true)` + `truncate(true)`, deliberately not `create_new(true)`: a lockfile left on
    // disk by a previous run is not itself the lock (the handle is), so an unheld leftover file
    // must be reclaimed silently rather than mistaken for contention.
    match std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .share_mode(FILE_SHARE_READ)
        .open(&lock_path)
    {
        Ok(mut f) => {
            use std::io::Write as _;
            // Recorded purely so a human -- or the error message below, running in the other
            // process -- can see who holds the lock. Nothing about the lock's correctness
            // depends on this value.
            let _ = writeln!(f, "{}", std::process::id());
            let _ = f.flush();
            Ok(BootLock { _file: Some(f) })
        }
        Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => {
            let holder = std::fs::read_to_string(&lock_path).unwrap_or_default();
            let holder = holder.trim().to_owned();
            let holder = if holder.is_empty() {
                "unknown".to_owned()
            } else {
                holder
            };
            Err(anyhow!(
                "another litebox_runner_linux_on_windows_userland boot is already in progress \
                 on this host (lock held by pid {holder}, {}) -- concurrent boots silently \
                 starve each other (host memory/CPU contention) and produce symptoms \
                 indistinguishable from a real hang or crash; wait for it to finish. The lock \
                 is the lockfile's open handle, so it is released automatically the moment that \
                 process exits, however it exits -- if this persists, that process is genuinely \
                 still alive, and deleting the file will NOT release the lock",
                lock_path.display(),
            ))
        }
        Err(e) => Err(e)
            .with_context(|| format!("failed to acquire boot lock at {}", lock_path.display())),
    }
}

/// Install the `LITEBOX_LOG` tracing subscriber.
///
/// Idempotent (`try_init`), and public because a cross-process `fork()` child never reaches
/// [`run`] -- it takes `main`'s diagnostic-resume-child branch instead. Without calling this there
/// too, a child produces no log output at all, which is exactly backwards: the child is where the
/// interesting half of a cross-process fork happens, and "no lines from the child" reads as
/// "nothing happened" rather than "logging was never switched on".
/// What the log filter is when `LITEBOX_LOG` is unset.
///
/// `EnvFilter`'s own default (what `from_env_lossy()` gives with no directive supplied) is
/// `ERROR` and nothing else, which silently discarded EVERY `warn!` in the tree -- 111 call sites,
/// including ones deliberately written to report real, silent degradation: `claim_range` giving up
/// a possibly-still-live memory claim when `CLAIMED_RANGES` fills (a hang seconds later was the
/// only evidence it had happened), an `open` refusing an unsupported flag, `insert_mapping`
/// rejecting an out-of-bounds range. A warning nobody can see is not a warning, and this project
/// has repeatedly paid for that: `MAX_CLAIMS`'s own doc comment reconstructs eviction pressure
/// after the fact from hang symptoms, because the event itself was logged below the visible level.
///
/// `fork_verify` is held at `error` here, and only it. Its warnings are genuinely per-instruction
/// -- `on_single_step` runs for every single-stepped instruction during a fork heal and warns on
/// each stale-pointer detection -- so including it would reintroduce exactly the log-volume
/// regression that `MAX_CLAIMS`'s doc comment records breaking a live weston session's timing.
/// `LITEBOX_LOG=litebox_platform_windows_userland::fork_verify=warn` turns it back on when a fork
/// heal is what's being investigated.
const DEFAULT_LOG_FILTER: &str = "warn,litebox_platform_windows_userland::fork_verify=error";

pub fn init_logging() {
    use tracing_subscriber::{Layer as _, layer::SubscriberExt as _, util::SubscriberInitExt as _};
    let requested = std::env::var("LITEBOX_LOG")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_LOG_FILTER.to_owned());
    let targets = requested
        .parse::<tracing_subscriber::filter::Targets>()
        .or_else(|_| DEFAULT_LOG_FILTER.parse())
        .unwrap_or_default();
    let _ = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(FlushingStderr::default)
                .with_timer(tracing_subscriber::fmt::time::uptime())
                .with_level(true)
                .with_filter(targets),
        )
        .try_init();
}

/// Runs the guest described by `cli_args`.
///
/// # Panics
///
/// Panics if `cli_args` has neither an OCI image nor an initial files archive. Clap's
/// `required_unless_present` rejects that combination at parse time, so only a hand-built
/// `CliArgs` can reach it.
pub fn run(cli_args: CliArgs) -> Result<()> {
    enum RootfsSource {
        Tar {
            mmap: MmappedFile,
        },
        OciLayers {
            layers: Vec<std::borrow::Cow<'static, [u8]>>,
            resolved_layers_json: String,
        },
    }

    // One fixed, well-known tar path for this whole boot tree's shared filesystem continuity --
    // see `process_fork::CONTAINER_FS_SNAPSHOT_ENV_VAR`'s own doc comment for the full "approximates
    // a real container's one shared mount namespace" reasoning. Set ONLY if not already inherited:
    // the FIRST process in the tree establishes it (a real file, genuinely unique to this boot --
    // named from this process's own pid, which cannot collide with a concurrent, unrelated boot's
    // own first process), and `Command`'s default env inheritance carries the SAME value to every
    // fork/exec-collision descendant automatically, so every one of them resolves to the identical
    // path without it ever being re-derived or passed explicitly.
    if std::env::var_os(
        litebox_platform_windows_userland::process_fork::CONTAINER_FS_SNAPSHOT_ENV_VAR,
    )
    .is_none()
    {
        let path =
            std::env::temp_dir().join(format!("litebox-container-fs-{}.tar", std::process::id()));
        unsafe {
            std::env::set_var(
                litebox_platform_windows_userland::process_fork::CONTAINER_FS_SNAPSHOT_ENV_VAR,
                &path,
            );
        }
    }

    litebox_platform_windows_userland::prepare_spill_directory();

    // `litebox` is `#![no_std]` and cannot read an environment variable itself, so the runner
    // forwards this one on its behalf, here -- before any guest mapping is placed. It disables the
    // inter-mapping guard gap (see `litebox::mm::linux::MAPPING_GUARD_GAP`) so the gap can be A/B'd
    // on ONE binary, the same way `LITEBOX_NO_PLACEMENT_FLOOR` is handled on the platform side.
    // Comparing two separately-built binaries confounds the measurement with every unrelated
    // difference between them, which has already produced at least one wrong conclusion tonight.
    litebox::mm::linux::set_mapping_guard_gap_disabled(
        std::env::var_os("LITEBOX_NO_MAPPING_GUARD_GAP").is_some(),
    );
    // Same arrangement, for the copy-on-write file-mapping fast path: the shim is `no_std` and
    // cannot read the environment itself. Defaults OFF -- see `set_cow_mmap_enabled`'s own doc
    // comment for the measurement showing the path is both lossy (it silently zero-fills the
    // flanks of a destroyed CoW view, which for a shared library is real content -- it is what
    // makes `import pixelflux` fail to resolve a symbol that is present on disk) and, per
    // AGENTS.md's own closed investigation, of no practical benefit on real images.
    litebox_shim_linux::set_cow_mmap_enabled(std::env::var_os("LITEBOX_COW_MMAP").is_some());
    // Same arrangement again, for the two A/B switches of the stale-socket-handle fix: `litebox`
    // is `no_std` and cannot read the environment, and both switches exist so ONE binary can
    // measure the fix both ways (see `litebox::net::set_socket_type_fallible_off` /
    // `set_socket_generation_off`). Default OFF = the fix is ON.
    litebox::net::set_socket_type_fallible_off(
        std::env::var_os("LITEBOX_SOCKET_TYPE_FALLIBLE_OFF").is_some(),
    );
    litebox::net::set_socket_generation_off(std::env::var_os("LITEBOX_SOCKET_GEN_OFF").is_some());
    // Real boot lock, not a remembered rule: two concurrent litebox_runner processes
    // sharing this host silently starve each other (host memory/CPU contention),
    // producing a symptom -- truncated log, no crash, no exit -- that is
    // indistinguishable from a real hang or regression. Every prior session had this
    // as a documented discipline everyone was supposed to remember and check for
    // manually; that discipline was repeatedly violated under pressure across many
    // concurrent sessions/forks this project has run, each time producing a real,
    // costly misdiagnosis (an "intermittent" bug that was actually just contention).
    // A held file lock makes concurrent boots structurally impossible instead of a
    // rule to remember. Held for this process's entire lifetime: the lock is the
    // lockfile's own open OS handle, which Windows closes on every exit path this
    // process actually takes -- including `std::process::exit`/`ExitProcess` and a
    // hard kill, neither of which runs any destructor. See `acquire_boot_lock`.
    //
    // EXCEPT for one deliberate, narrow case: a child spawned by `ForkChildVerificationProvider::
    // spawn_exec_collision_child` (see `process_fork::EXEC_COLLISION_CHILD_ENV_VAR`'s own doc
    // comment) is one synchronous continuation of the SAME boot, not a second, independent one --
    // the parent thread is blocked waiting for it, contending for nothing. Taking the lock there
    // would make every such child hit the still-live parent's own lock and exit immediately with
    // this very lock's "another boot is already in progress" error, confirmed live.
    let _boot_lock = if std::env::var_os(
        litebox_platform_windows_userland::process_fork::EXEC_COLLISION_CHILD_ENV_VAR,
    )
    .is_some()
    {
        None
    } else {
        Some(acquire_boot_lock()?)
    };

    // The shim is `no_std` and cannot read the environment itself, so translate
    // `LITEBOX_DRM_TRACE=1` here. This logs every DRM ioctl at its single dispatch
    // point, which is what answers "is the guest still page-flipping?" -- the
    // question that separates a compositor that stopped presenting from a client
    // presenting an empty buffer.
    litebox_shim_linux::syscalls::set_drm_trace(std::env::var_os("LITEBOX_DRM_TRACE").is_some());

    litebox_shim_linux::syscalls::set_input_trace(
        std::env::var_os("LITEBOX_INPUT_TRACE").is_some(),
    );

    // Same `no_std` reason as `set_drm_trace` above: the shim cannot read the environment, so
    // translate `LITEBOX_NO_DIRTYFB=1` here. Note the sense -- the flag DISABLES DIRTYFB
    // presentation, so an unset environment leaves it ENABLED, which is the intended behaviour.
    // Gating it this way lets one binary be A/B'd with and without DIRTYFB, matching
    // `LITEBOX_NO_PLACEMENT_FLOOR` and `LITEBOX_NO_MAPPING_GUARD_GAP`.
    litebox_shim_linux::syscalls::set_dirty_fb_enabled(
        std::env::var_os("LITEBOX_NO_DIRTYFB").is_none(),
    );

    litebox_platform_windows_userland::install_memcpy_watch_from_env();

    init_logging();

    // Two mutually-exclusive rootfs sources (enforced by clap's `conflicts_with` on both args):
    // a pre-built `--initial-files` tar (host-mmapped, unchanged from before), or a live
    // `--oci-image` reference pulled and merged entirely in memory at this exact point, with NO
    // real host directory ever created for its rootfs -- see `litebox_packager::oci`'s
    // `pull_raw_image` and `TarRo::from_layers`. Both paths converge
    // on the same `Cow<'static, [u8]>` layer list before the shared `default_fs`-family call
    // below, so everything downstream of rootfs construction (in-mem upper layer, resume-from
    // import, guest boot) is identical regardless of which source was used.
    let mut oci_image_config = litebox_packager::oci::ImageConfig::default();
    let rootfs_source = if let Some(image_ref) = &cli_args.oci_image {
        eprintln!("Pulling OCI image (runtime, in-memory): {image_ref}");
        let image = litebox_packager::oci::pull_raw_image(image_ref, true)
            .map_err(|e| anyhow!("failed to pull OCI image {image_ref}: {e:#}"))?;
        oci_image_config = image.config;
        // Carry the REFERENCE across a cross-process `fork()`, the way the `--initial-files` path
        // carries its tar path. A child re-execs with no command line of its own, so without this
        // it arrives with no rootfs source at all and cannot `execve` anything. See
        // `FORK_CHILD_OCI_IMAGE_ENV_VAR` for why the reference is the right thing to hand over
        // rather than a materialised rootfs.
        //
        // Also carry the ALREADY-RESOLVED layer digest list, so every fork child can skip its
        // own manifest fetch entirely -- see `FORK_CHILD_OCI_LAYER_DIGESTS_ENV_VAR`'s doc comment
        // for the measured cost (2.2-3.1s per fork) this removes.
        let resolved_layers_json = image.resolved_layers_json.clone();
        unsafe {
            std::env::set_var(
                litebox_platform_windows_userland::process_fork::FORK_CHILD_OCI_IMAGE_ENV_VAR,
                image_ref,
            );
            std::env::set_var(
                litebox_platform_windows_userland::process_fork::FORK_CHILD_OCI_LAYER_DIGESTS_ENV_VAR,
                &resolved_layers_json,
            );
        }
        RootfsSource::OciLayers {
            layers: image.layers,
            resolved_layers_json,
        }
    } else {
        let tar_file = cli_args
            .initial_files
            .as_ref()
            .expect("clap required_unless_present=oci_image guarantees this is Some");
        if tar_file.extension().and_then(|x| x.to_str()) != Some("tar") {
            anyhow::bail!("Expected a .tar file, found {}", tar_file.display());
        }
        // Pass 136: carry this run's tar path across the CreateProcessW-spawned diagnostic-fork-
        // child boundary (inherited automatically via `lpEnvironment: null`) so a child built with
        // `LITEBOX_DIAG_PROCESS_FORK_GLOBALSTATE=1` can remount the SAME rootfs a real
        // GlobalState-reconstruction probe needs -- see
        // `process_fork::FORK_CHILD_TAR_PATH_ENV_VAR`'s doc comment. Set unconditionally (cheap,
        // a single env var) rather than gated behind the probe's own flag, matching this module's
        // existing precedent of computing cheap diagnostic inputs unconditionally while gating
        // only the logging/behavior that consumes them. Not meaningful for the `--oci-image`
        // path (no single on-disk tar file exists to remount), so left unset there.
        if let Ok(abs_tar) = std::path::absolute(tar_file) {
            unsafe {
                std::env::set_var(
                    litebox_platform_windows_userland::process_fork::FORK_CHILD_TAR_PATH_ENV_VAR,
                    &abs_tar,
                );
            }
        }
        if let Some(export_path) = &cli_args.export_writable_layer {
            // `tar_file` stays memory-mapped for this process's entire lifetime (see
            // `mmapped_file` below), and Windows generally refuses to open a file
            // for writing while a mapping of it is still active. Catch the
            // self-defeating case of exporting onto the same file being read from
            // with a clear error up front, rather than a confusing failure deep in
            // `export_writable_layer` after the whole guest session has already run.
            let initial_files_abs = std::path::absolute(tar_file).map_err(|e| {
                anyhow!(
                    "Could not get absolute path for {}: {}",
                    tar_file.display(),
                    e
                )
            })?;
            let export_path_abs = std::path::absolute(export_path).map_err(|e| {
                anyhow!(
                    "Could not get absolute path for {}: {}",
                    export_path.display(),
                    e
                )
            })?;
            if initial_files_abs == export_path_abs {
                anyhow::bail!(
                    "--export-writable-layer must not point at the same file as --initial-files \
                     ({}): the rootfs archive stays memory-mapped for the whole run, so exporting \
                     onto it would try to overwrite a file that's still open for reading",
                    initial_files_abs.display()
                );
            }
        }
        // Memory-mapped, not heap-copied: every concurrent runner process reading
        // the same rootfs archive shares its physical pages via the OS page cache
        // instead of each holding a private copy.
        RootfsSource::Tar {
            mmap: mmapped_file(tar_file)?,
        }
    };

    // `--publish` must be set BEFORE `Platform::new()` -- more precisely, before anything ever
    // touches `net_gateway` (the `OnceLock<NatGateway>` field) -- since the NAT gateway reads
    // `LITEBOX_PUBLISH` exactly once, at its own lazy-init time, to decide which host listeners to
    // spawn (see `litebox_platform_windows_userland::net`'s module doc comment). `Platform::new()`
    // itself never touches networking, but setting this first, unconditionally, keeps this code
    // from depending on that staying true.
    if !cli_args.publish.is_empty() {
        // SAFETY: single-threaded at this point in `run` (no guest thread, no worker thread, no
        // presenter thread has been spawned yet) -- no concurrent reader of the environment exists.
        unsafe {
            std::env::set_var("LITEBOX_PUBLISH", cli_args.publish.join(","));
        }
    }

    let platform = Platform::new();
    if let RootfsSource::Tar { mmap } = &rootfs_source {
        // Register the rootfs tar's host-mmapped bytes as CoW-eligible (see
        // `TarRo::get_static_backing_data`'s doc comment and
        // `WindowsUserland::try_allocate_cow_pages`): every regular file served out of this tar
        // (e.g. `/bin/busybox`, reached through however many symlinks) can now take the fast
        // CoW-mmap path on exec instead of `do_mmap_file_memcpy`'s page-by-page `sys_read` loop.
        // Mirrors `litebox_runner_linux_userland`'s identical `register_cow_region` call for its
        // own `tar_data`. Not applicable to the `--oci-image` path: those layer bytes are
        // heap-owned (`Cow::Owned`), which `get_static_backing_data` already correctly reports as
        // CoW-ineligible.
        platform.register_cow_region(mmap.data, mmap.abs_path.clone());
    }
    let shim_builder = litebox_shim_linux::LinuxShimBuilder::new(platform);
    let litebox = shim_builder.litebox();

    // The program path is a Unix-style path inside the merged rootfs. Owned (not a borrow of
    // `cli_args`) so it can cross into the spawned initial-guest-thread closures below (see
    // `INITIAL_GUEST_THREAD_STACK_SIZE`'s doc comment) with a `'static` bound.
    let guest_command: Vec<String> = if cli_args.program_and_arguments.is_empty() {
        oci_image_config.command()
    } else {
        cli_args.program_and_arguments.clone()
    };
    if guest_command.is_empty() {
        anyhow::bail!(
            "the OCI image declares neither ENTRYPOINT nor CMD; pass a program explicitly"
        );
    }
    let prog_path = guest_command[0].clone();

    let initial_file_system = {
        let mut in_mem = litebox::fs::in_mem::FileSystem::new(litebox);
        initialize_root_in_mem_layer(&mut in_mem);
        if let Some(resume_from) = &cli_args.resume_from {
            in_mem.with_root_privileges(|fs| {
                // Best-effort, not a hard requirement: `--resume-from` is no longer only a
                // human operator's own, presumed-good archive -- `spawn_exec_collision_child`/
                // the cross-process fork path now also pass it internally, pointing at the boot
                // tree's shared "latest" filesystem snapshot (see `CONTAINER_FS_SNAPSHOT_ENV_VAR`'s
                // own doc comment), which can legitimately not exist yet (the very first spawn in
                // a fresh boot) or be caught mid-`rename` by a concurrent sibling publishing its
                // own update. A missing or malformed archive there is exactly as recoverable as
                // never having had one -- the process already starts from a correct, empty upper
                // layer otherwise -- so this degrades to that rather than taking the whole process
                // down over a best-effort continuity mechanism's own race.
                // A path that simply doesn't exist yet is the expected "nothing published yet"
                // case this whole block's own comment already covers -- not a degraded view (there
                // is nothing this process could have missed), so only a path that DOES exist but
                // still fails to import (mid-rename race, real corruption) marks this process's own
                // future exports as untrustworthy for `publish_as_container_fs_snapshot`'s guard.
                let existed_before_import = resume_from.exists();
                if let Err(e) = import_writable_layer(fs, resume_from) {
                    eprintln!(
                        "warning: failed to import --resume-from archive {}: {e} -- starting from \
                         the base rootfs instead",
                        resume_from.display()
                    );
                    if existed_before_import {
                        litebox_platform_windows_userland::process_fork::mark_writable_layer_import_degraded();
                    }
                }
            });
        }

        match rootfs_source {
            RootfsSource::Tar { mmap } => shim_builder.default_fs(in_mem, mmap.data.into()),
            RootfsSource::OciLayers {
                layers,
                resolved_layers_json,
            } => {
                register_layer_sources(&layers);
                if let Some(entries) = read_merged_rootfs_index_cache(&resolved_layers_json) {
                    shim_builder.default_fs_multi_layer_with_cached_merge(in_mem, layers, entries)
                } else {
                    let (fs, freshly_built) = shim_builder.default_fs_multi_layer(in_mem, layers);
                    if let Some(entries) = &freshly_built {
                        write_merged_rootfs_index_cache(&resolved_layers_json, entries);
                    }
                    fs
                }
            }
        }
    };
    let initial_file_system = std::sync::Arc::new(initial_file_system);

    let shim = shim_builder.build();

    // `ControlServer`: named-pipe listener answering `docs/presenter-process-design.md` section 3's
    // command grammar (scanout/screenshot/show/hide/presenter?/key/rel/abs/ps/strace/frames).
    // Started UNCONDITIONALLY -- headless or `--gui`/`--gui=hidden` -- per section 4.3: a caller
    // can `screenshot`/`ps`/`strace`/`frames`/`key`/`rel` with no window regardless, and nothing
    // about starting this listener touches a window, wgpu, or COM (see `control_server.rs`'s own
    // module doc comment). This replaces the old `gui_presenter_thread` closure entirely: the
    // window/wgpu/winit code that used to run on a thread INSIDE this process now lives in a
    // separate `litebox-presenter.exe` process (section 1.2), connected to over this same pipe.
    let presenter_exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|dir| dir.join("litebox-presenter.exe")))
        .unwrap_or_else(|| PathBuf::from("litebox-presenter.exe"));
    let control = control_server::start(shim.clone(), presenter_exe)
        .expect("failed to start ControlServer (named-pipe listener)");

    // `--gui-hidden` is a deprecated alias for `--gui=hidden` (kept for existing scripts, see the
    // field's own doc comment); merge the two into the one `GuiMode` section 4.1 actually
    // specifies. `--gui-hidden` wins if somehow both are given, since it is the more conservative
    // (non-visible) choice.
    let gui_mode = if cli_args.gui_hidden {
        Some(GuiMode::Hidden)
    } else {
        cli_args.gui
    };
    if let Some(mode) = gui_mode
        && let Err(e) = control_server::spawn_and_maybe_show(&control, mode)
    {
        litebox_util_log::warn!(error:? = e; "failed to start GUI presenter");
    }

    // Spawn a background worker that drives real network I/O (via the in-process userspace NAT
    // gateway, see `litebox_platform_windows_userland::net`) so guest sockets can actually reach
    // the outside world. No Administrator privileges or driver are required: the gateway proxies
    // guest TCP/UDP flows to real, unprivileged Winsock sockets rather than creating a virtual
    // network adapter.
    let shutdown = std::sync::Arc::new(core::sync::atomic::AtomicBool::new(false));
    let shutdown_clone = shutdown.clone();
    let net_shim = shim.clone();
    let net_worker = std::thread::spawn(move || {
        const DEFAULT_TIMEOUT: core::time::Duration = core::time::Duration::from_micros(100);
        const MAX_TIMEOUT: core::time::Duration = core::time::Duration::from_millis(1);
        while !shutdown_clone.load(core::sync::atomic::Ordering::Relaxed) {
            let timeout = loop {
                // `perform_network_interaction` can panic deep inside smoltcp (confirmed live,
                // 2026-09-18: `"handle does not refer to a valid socket"`, `socket_set.rs:116`,
                // reached via a stale `SocketHandle` a dead-holder `reset_after_poisoning()` call
                // elsewhere didn't know this process was still holding). Left uncaught, that panic
                // unwinds this whole thread and kills it permanently -- this process's networking
                // never runs again, and since `Network` is shared across the whole fork family,
                // every OTHER process's own `net_worker` panics on the same stale handle in turn
                // the next time it ticks, until every worker has died and networking silently
                // stops platform-wide (live-confirmed: this exact panic was the LAST log line
                // before a genuine, permanent full-boot stall). Catch it, force the same recovery
                // `net_lock`'s own dead-holder path already performs (see
                // `LinuxShim::force_reset_network_after_panic`'s doc comment), and keep the loop
                // (and this process's networking) alive instead.
                let advice = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    litebox_platform_windows_userland::run_network_worker_round(|| {
                        net_shim.perform_network_interaction()
                    })
                }));
                match advice {
                    Ok(None) => return,
                    Ok(Some(litebox::net::PlatformInteractionReinvocationAdvice::CallAgainImmediately)) => {}
                    Ok(Some(litebox::net::PlatformInteractionReinvocationAdvice::WaitOnDeviceOrSocketInteraction { timeout })) => {
                        break timeout;
                    }
                    Err(payload) => {
                        let panic_msg = panic_payload_message(&payload);
                        litebox_util_log::error!(
                            panic_msg:% = panic_msg;
                            "net_worker: caught a panic inside perform_network_interaction -- \
                             forcing Network::reset_after_poisoning() recovery instead of letting \
                             it kill this thread's networking permanently"
                        );
                        net_shim.force_reset_network_after_panic();
                        break None;
                    }
                }
            };
            platform.wait_on_tun(Some(timeout.unwrap_or(DEFAULT_TIMEOUT).min(MAX_TIMEOUT)));
        }
        while litebox_platform_windows_userland::run_network_worker_round(|| {
            net_shim
                .perform_network_interaction()
                .call_again_immediately()
        }) == Some(true)
        {}
    });

    let argv = guest_command
        .iter()
        .map(|x| std::ffi::CString::new(x.bytes().collect::<Vec<u8>>()).unwrap())
        .collect();
    // The image's own `Env` is the BASE of the guest environment, the way it is for every real
    // container runtime: `docker run` starts the container with the ENV its image config declared,
    // and an explicit `-e` overrides it. litebox started the guest with NO environment at all
    // unless `-e` was passed, which is why in-guest `python3` reported an empty `sys.executable`
    // (its argv[0] PATH search had no `PATH` to search) and `HOME`/`TERM` were unset.
    let mut env_pairs: Vec<(String, String)> = Vec::new();
    #[allow(
        clippy::items_after_statements,
        reason = "kept next to its only caller"
    )]
    fn extend_env(
        env_pairs: &mut Vec<(String, String)>,
        entries: impl IntoIterator<Item = String>,
    ) {
        for entry in entries {
            let Some((name, value)) = entry.split_once('=') else {
                continue;
            };
            match env_pairs.iter_mut().find(|(known, _)| known == name) {
                Some(slot) => value.clone_into(&mut slot.1),
                None => env_pairs.push((name.to_owned(), value.to_owned())),
            }
        }
    }
    if cli_args.oci_image.is_some() {
        extend_env(&mut env_pairs, oci_image_config.environment());
    }
    extend_env(
        &mut env_pairs,
        cli_args.environment_variables.iter().cloned(),
    );
    if cli_args.forward_environment_variables {
        extend_env(
            &mut env_pairs,
            std::env::vars().map(|(k, v)| {
                // Windows' own env var names are case-insensitive but reported with whatever
                // original casing was set -- notably `Path` (mixed case), never `PATH`. Linux
                // env var lookups (including the guest's own PATH-based executable search) are
                // case-SENSITIVE, so forwarding `Path` verbatim reaches the guest as a completely
                // different, useless variable while the `PATH` Linux tools actually look up is
                // never set at all -- confirmed live: `sh: <cmd>: not found` for any locally-
                // installed binary (e.g. after `npm install`) despite the install itself
                // succeeding, because the guest's `execve`/shell PATH search had nothing to
                // search. Normalize this one, specific, known-mismatched name rather than
                // case-folding every forwarded variable, which could needlessly collide two
                // differently-cased Windows variables that mean different things on Linux.
                //
                // Also prepend the standard Linux search path (see `LINUX_DEFAULT_PATH` above):
                // the forwarded value is the HOST's Windows `Path`, whose `C:\...` entries are
                // meaningless to the guest -- without this prefix, forwarding PATH at all is
                // strictly worse than not forwarding it, since it shadows the guest's own
                // otherwise-implicit default search locations with a value that matches nothing.
                if k.eq_ignore_ascii_case("PATH") {
                    format!("PATH={LINUX_DEFAULT_PATH}:{v}")
                } else {
                    format!("{k}={v}")
                }
            }),
        );
    }
    let envp: Vec<_> = env_pairs
        .into_iter()
        .filter_map(|(k, v)| {
            std::ffi::CString::new(k.bytes().chain(*b"=").chain(v.bytes()).collect::<Vec<u8>>())
                .ok()
        })
        .collect();

    let fs_for_export = cli_args
        .export_writable_layer
        .is_some()
        .then(|| initial_file_system.clone());

    // Teach the platform how to hand a cross-process `fork()` child this process's writable layer.
    //
    // Registered unconditionally: it costs one boxed closure, and the platform only ever calls it
    // when a cross-process fork actually happens (`LITEBOX_PROCESS_FORK=1`). Uses the SAME tar
    // writer `--export-writable-layer` uses, whose reader is the `import_writable_layer` the child
    // calls -- see `FORK_CHILD_PARENT_LAYER_ENV_VAR` for why the child needs this at all.
    {
        let fs_for_fork = initial_file_system.clone();
        litebox_platform_windows_userland::process_fork::register_parent_writable_layer_exporter(
            Box::new(move |path| {
                export_writable_layer(&fs_for_fork, path, false).map_err(|e| format!("{e}"))
            }),
        );
    }

    let exit_code = if cli_args.pty_mode {
        let init_task = platform.init_task();

        // `LinuxShimEntrypoints` is deliberately `!Send` (see its own doc comment: "The task
        // should not be moved once it's bound to a platform thread so that we preserve the
        // ability to use TLS in the future") -- so `load_program_attach_pty` (which produces it)
        // must run on the SAME thread that goes on to call `run_thread` with it, not before a
        // thread hop. See `INITIAL_GUEST_THREAD_STACK_SIZE`'s doc comment for why that thread
        // must not be this function's caller: on a normal invocation that's this process's own
        // main thread, whose real stack is Rust's ~1 MiB Windows default, not the 8 MiB a guest
        // program is entitled to assume. `pty_id` is sent back out over a channel as soon as it's
        // known, so the two forwarding threads below can start without waiting for the guest to
        // finish running.
        let (pty_id_tx, pty_id_rx) = std::sync::mpsc::channel();
        let inner_shim = shim.clone();
        let guest_thread = std::thread::Builder::new()
            .stack_size(INITIAL_GUEST_THREAD_STACK_SIZE)
            .spawn(move || {
                // See the identical call (and its doc comment) in the non-pty-mode branch below
                // for why this is needed here, from inside the spawned closure, not before.
                litebox_platform_windows_userland::set_current_thread_guest_pid(init_task.pid);
                let (program, pty_id) = inner_shim
                    .load_program_attach_pty(initial_file_system, init_task, &prog_path, argv, envp)
                    .unwrap();
                pty_id_tx.send(pty_id).expect("receiver dropped");
                unsafe {
                    litebox_platform_windows_userland::run_thread(
                        program.entrypoints,
                        &mut litebox_common_linux::PtRegs::default(),
                    );
                }
                program.process.wait()
            })
            .expect("failed to spawn initial guest thread");
        let pty_id = pty_id_rx
            .recv()
            .expect("guest thread dropped pty_id sender");

        // Two forwarding threads, mirroring `net_worker`'s existing "background thread pumping
        // shim-internal I/O" pattern above: one drains the pty master's output to this process's
        // real stdout, one copies this process's real stdin to the pty master's input. Both use
        // `LinuxShim::pty_master_read`/`pty_master_write`, which need no `Task` in scope and are
        // safe to call from any thread concurrently with `run_thread` running the guest below (see
        // those methods' doc comments in `litebox_shim_linux`).
        let out_shim = shim.clone();
        // `LITEBOX_GUEST_STDOUT_FILE`, if set, routes the guest's own pty output to a dedicated
        // file instead of this process's real stdout -- opt-in, since the default (sharing stdout
        // with litebox's own `tracing_subscriber` output, see `FlushingStderrWriter` above) is
        // what every existing caller/script still expects. Exists because a caller that redirects
        // both this process's stdout AND stderr into the SAME file (`> out.log 2>&1`, the shape
        // every `--gui`-less debugging repro in this project's own history has used) previously
        // had no way to read a crashing guest program's own diagnostic output cleanly: this
        // forwarder and litebox's own log writer are two independent threads racing to append to
        // the same fd with no shared line-buffering, so their bytes interleave mid-line/mid-ANSI-
        // escape in the combined file -- confirmed live, chasing a labwc/wlroots abort where
        // wlroots' own `wlr_log` diagnostic lines (which would have named the exact failing
        // dimension/mode) were unrecoverable from the combined log for exactly this reason. With
        // this set, the guest's raw bytes land in their own file, so "what did the guest program
        // actually print" is a plain read of that file instead of manual byte-level
        // reconstruction.
        let guest_stdout_file = std::env::var_os("LITEBOX_GUEST_STDOUT_FILE").map(|path| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .expect("failed to open LITEBOX_GUEST_STDOUT_FILE")
        });
        let stdout_forwarder = std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            let mut stdout = std::io::stdout();
            let mut guest_file = guest_stdout_file;
            loop {
                match out_shim.pty_master_read(pty_id, &mut buf) {
                    // `Ok(0)`: guest exited and the pty hung up. `Err`: a real read failure. Both
                    // end this forwarding loop the same way.
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        use std::io::Write as _;
                        let ok = if let Some(file) = guest_file.as_mut() {
                            file.write_all(&buf[..n]).is_ok() && file.flush().is_ok()
                        } else {
                            stdout.write_all(&buf[..n]).is_ok() && stdout.flush().is_ok()
                        };
                        if !ok {
                            break;
                        }
                    }
                }
            }
        });
        let in_shim = shim.clone();
        let stdin_forwarder = std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            let mut stdin = std::io::stdin();
            loop {
                use std::io::Read as _;
                match stdin.read(&mut buf) {
                    // `Ok(0)`: real stdin hit EOF. `Err`: a real read failure. Both end this
                    // forwarding loop the same way.
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if in_shim.pty_master_write(pty_id, &buf[..n]).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let exit_code = guest_thread.join().expect("initial guest thread panicked");

        // The guest has exited: its slave-side fds are gone, so the pty's real Linux hangup
        // semantics (`PtyEnd::drop`/`GlobalState::hangup_slave`, already exercised by this
        // module's own test suite) shut down the master's read side, which unblocks
        // `stdout_forwarder`'s `pty_master_read` with `Ok(0)`/`Err`. `stdin_forwarder` reading
        // this process's own real stdin has no such natural unblock (a daemon-piped stdin with no
        // more bytes coming just blocks forever), so it's deliberately not joined -- it exits on
        // its own once the process itself exits (`std::process::exit` below tears down every
        // thread unconditionally), matching how a real terminal's write-side simply stops
        // mattering once the session it was feeding is gone.
        let _ = stdout_forwarder.join();
        drop(stdin_forwarder);

        exit_code
    } else {
        let init_task = platform.init_task();
        // See `INITIAL_GUEST_THREAD_STACK_SIZE`'s doc comment: `load_program` (which produces the
        // deliberately `!Send` `LinuxShimEntrypoints`) must run on the SAME thread that goes on to
        // call `run_thread` with it -- so both happen inside the spawned thread, not before it.
        std::thread::Builder::new()
            .stack_size(INITIAL_GUEST_THREAD_STACK_SIZE)
            .spawn(move || {
                // Give this ROOT/initial guest process's own OS thread its `CURRENT_GUEST_PID`
                // identity directly, from the thread itself -- see `set_current_thread_guest_pid`'s
                // doc comment for the full story and the confirmed-live bug this fixes.
                litebox_platform_windows_userland::set_current_thread_guest_pid(init_task.pid);
                // Deliberately NOT `.unwrap()`/`.expect()` here: on this codebase's Windows
                // target, panicking on this specific spawned thread has been observed to
                // overflow the stack during unwind (confirmed live, AGENTS.md's "Reproduction
                // commands" section -- a leading `/` on the program path makes this fail with a
                // real `ENOENT`, but the panic-unwind path masks it behind an opaque "thread
                // '<unknown>' has overflowed its stack" with zero indication of the real cause).
                // Print the real error and exit cleanly instead of unwinding through whatever
                // is fragile on this thread.
                let program =
                    match shim.load_program(initial_file_system, init_task, &prog_path, argv, envp)
                    {
                        Ok(program) => program,
                        Err(e) => {
                            eprintln!("failed to load program {prog_path:?}: {e:?}");
                            litebox_platform_windows_userland::exit_process_quiesced(1);
                        }
                    };
                unsafe {
                    litebox_platform_windows_userland::run_thread(
                        program.entrypoints,
                        &mut litebox_common_linux::PtRegs::default(),
                    );
                }
                program.process.wait()
            })
            .expect("failed to spawn initial guest thread")
            .join()
            .expect("initial guest thread panicked")
    };

    if let Some(export_path) = &cli_args.export_writable_layer {
        let fs = fs_for_export.expect("fs_for_export set whenever export_writable_layer is set");
        export_writable_layer(&fs, export_path, false)
            .unwrap_or_else(|e| panic!("failed to write --export-writable-layer archive: {e}"));
    }

    shutdown.store(true, core::sync::atomic::Ordering::Relaxed);
    // `wait_on_tun`'s timeout is always capped to `MAX_TIMEOUT` (1ms), so the worker re-checks
    // `shutdown` frequently even while otherwise idle; the join below returns promptly.
    let _ = net_worker.join();

    // `--gui`/`--gui=hidden`: keep the process (and the presenter's window, if shown) alive until
    // the user closes it, matching real desktop application behavior -- the guest program that
    // drew the window's content has already exited by this point (this line only runs after
    // `program.process.wait()` above), exactly like a real X11/Wayland client disconnecting from
    // the display server does not close the server or its windows. `litebox-presenter.exe` is now
    // a genuinely separate process, not a thread here, so there is no `JoinHandle` to wait on;
    // instead poll for its control-channel connection to end (it closes its own connection right
    // before exiting on `WindowEvent::CloseRequested`), which is the cross-process equivalent of
    // the old thread join.
    if gui_mode.is_some() {
        while control_server::is_presenter_connected(&control) {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }

    // Loud, not silent: disclose any `LITEBOX_DUMP_FRAMES` frames dropped due to background-
    // writer backpressure before the process tears everything down (`std::process::exit` below
    // does not run destructors, so this must happen here, not in a `Drop` impl).
    litebox_platform_windows_userland::presentation::dump_frame_diagnostic_report_drops();

    litebox_platform_windows_userland::exit_process_quiesced(exit_code)
}

const MERGED_ROOTFS_INDEX_CACHE_VERSION: u32 = 3;

/// Numbers each borrowed (host-mmapped) layer by its position so demand-paged file mappings can be
/// re-described to a fork child, which maps the same layers at different addresses.
fn register_layer_sources(layers: &[std::borrow::Cow<'static, [u8]>]) {
    for (index, layer) in layers.iter().enumerate() {
        if let std::borrow::Cow::Borrowed(data) = layer {
            litebox_platform_windows_userland::register_lazy_file_source(index, data);
        }
    }
}

/// Build a compact, filesystem-safe cache-file identifier from `resolved_layers_json` (the same
/// already-resolved-digest-list JSON string both `run()`'s own boot and every cross-process fork
/// child already carry -- see `FORK_CHILD_OCI_LAYER_DIGESTS_ENV_VAR`). Not itself a correctness
/// boundary: `read_merged_rootfs_index_cache` embeds and re-checks the FULL JSON string inside
/// the cache file before trusting its contents, so a hash collision here can only ever cause an
/// extra cache miss, never a wrong-data cache hit.
fn merged_rootfs_index_cache_key(resolved_layers_json: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    resolved_layers_json.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

fn merged_rootfs_index_cache_path(cache_key: &str) -> std::path::PathBuf {
    std::path::Path::new(".litebox-cache").join(format!(
        "mergedidx_{cache_key}_v{MERGED_ROOTFS_INDEX_CACHE_VERSION}.bin"
    ))
}

/// Look up a previously cached, whiteout-resolved rootfs merge for `cache_key`
/// ([`merged_rootfs_index_cache_key`]'s output). `None` on ANY doubt -- missing file, I/O error,
/// malformed contents, or (belt-and-suspenders against a hash collision in the cache_key itself)
/// an embedded key that doesn't byte-for-byte match `resolved_layers_json` -- exactly the same
/// "any doubt is a cache miss" discipline `litebox_packager::oci::cache::read_cached_layer`
/// already applies one stage earlier in this pipeline. A miss just means the caller pays the real
/// `TarRo::from_layers` cost this pass, same as if this cache didn't exist.
fn read_merged_rootfs_index_cache(
    resolved_layers_json: &str,
) -> Option<std::borrow::Cow<'static, [u8]>> {
    let diag = std::env::var_os("LITEBOX_DIAG_FORK_TIMING").is_some();
    let cache_key = merged_rootfs_index_cache_key(resolved_layers_json);
    let path = merged_rootfs_index_cache_path(&cache_key);
    let bytes: &'static [u8] = match mmapped_file(&path) {
        Ok(mapped) => mapped.data,
        Err(e) => {
            if diag {
                eprintln!("[diag-mergedidx] MISS reading {}: {e}", path.display());
            }
            return None;
        }
    };
    let Some(key_len) = bytes
        .get(0..4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .map(|n| n as usize)
    else {
        if diag {
            eprintln!(
                "[diag-mergedidx] MISS {}: truncated key_len",
                path.display()
            );
        }
        return None;
    };
    let Some(stored_key) = bytes
        .get(4..4usize.checked_add(key_len)?)
        .and_then(|s| core::str::from_utf8(s).ok())
    else {
        if diag {
            eprintln!(
                "[diag-mergedidx] MISS {}: truncated/invalid stored key",
                path.display()
            );
        }
        return None;
    };
    if stored_key != resolved_layers_json {
        if diag {
            eprintln!(
                "[diag-mergedidx] MISS {}: key mismatch (stored {} bytes, expected {} bytes)",
                path.display(),
                stored_key.len(),
                resolved_layers_json.len()
            );
        }
        return None;
    }
    let flat = bytes.get(4 + key_len..)?;
    let result = litebox::fs::tar_ro::is_flat_index(flat).then_some(flat);
    if diag {
        match &result {
            Some(flat) => eprintln!(
                "[diag-mergedidx] HIT {} ({} bytes)",
                path.display(),
                flat.len()
            ),
            None => eprintln!("[diag-mergedidx] MISS {}: not a flat index", path.display()),
        }
    }
    result.map(std::borrow::Cow::Borrowed)
}

/// Persist `flat_index` (a [`litebox::fs::tar_ro::TarRo::flat_index`] image) as the
/// cache entry for `resolved_layers_json`, for [`read_merged_rootfs_index_cache`] to find on a
/// later, equivalent fork or boot. Best-effort and non-fatal, matching every other cache in this
/// pipeline: a write failure (read-only filesystem, disk full, a losing race against a sibling
/// fork writing the SAME entry concurrently) just means this pass, and every pass until someone
/// succeeds, keeps paying the real build cost -- never worse than not having this cache.
///
/// Write-temp-then-rename, not a direct write: several sibling fork children can race to
/// populate the SAME cache entry (they all compute the identical bytes, by construction), and a
/// reader must never observe a torn/partial file mid-write -- same atomicity discipline
/// `litebox_packager::oci::cache::write_cached_layer_inner` already uses one stage earlier.
fn write_merged_rootfs_index_cache(resolved_layers_json: &str, flat_index: &[u8]) {
    let cache_key = merged_rootfs_index_cache_key(resolved_layers_json);
    let final_path = merged_rootfs_index_cache_path(&cache_key);
    let Some(dir) = final_path.parent() else {
        return;
    };
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    // Best-effort like the rest of this cache: an entry whose key cannot fit the 32-bit length
    // prefix is skipped, not written with a wrong prefix.
    let Ok(json_len) = u32::try_from(resolved_layers_json.len()) else {
        return;
    };
    let mut bytes = Vec::with_capacity(4 + resolved_layers_json.len());
    bytes.extend_from_slice(&json_len.to_le_bytes());
    bytes.extend_from_slice(resolved_layers_json.as_bytes());
    bytes.extend_from_slice(flat_index);

    let tmp_path = dir.join(format!(
        ".tmp-mergedidx-{}-{}",
        std::process::id(),
        cache_key
    ));
    let diag = std::env::var_os("LITEBOX_DIAG_FORK_TIMING").is_some();
    if std::fs::write(&tmp_path, &bytes).is_ok() {
        let renamed = std::fs::rename(&tmp_path, &final_path);
        if diag {
            eprintln!(
                "[diag-mergedidx] WROTE {} ({} bytes) ok={}",
                final_path.display(),
                bytes.len(),
                renamed.is_ok()
            );
        }
    } else {
        let _ = std::fs::remove_file(&tmp_path);
        if diag {
            eprintln!("[diag-mergedidx] write FAILED for {}", final_path.display());
        }
    }
}

static ADOPTED_PATHS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// What an adopted path looked like at the instant this process seeded it from a parent's
/// writable-layer tar.
///
/// A cross-process fork child re-exports its ENTIRE writable layer as it exits -- adopted paths
/// included -- and the parent applies every regular file in that archive as a whole-file replace.
/// So a child that never touched a file still hands back the copy it adopted, and when it happens
/// to be reaped after a sibling that DID write that file, the parent's import silently reverts the
/// sibling's finished work. Recording the adopted state lets the export tell "I changed this" from
/// "I merely carried it".
#[derive(Clone, PartialEq, Eq)]
struct AdoptedState {
    file_type: litebox::fs::FileType,
    mode: litebox::fs::Mode,
    user: u16,
    group: u16,
    /// Hash of the entry's payload: a regular file's contents, or a symlink's target.
    hash: u64,
    /// Length of the adopted payload.
    len: u64,
    /// Per-block hashes of an adopted REGULAR file's contents, `None` for every other kind and for
    /// a file too large to track. Comparing these at export names the byte ranges this process
    /// actually changed, so the export can send those instead of a whole file that would overwrite
    /// a sibling's writes to regions it never touched.
    blocks: Option<Vec<u64>>,
}

static ADOPTED_STATE: std::sync::Mutex<Vec<(String, AdoptedState)>> =
    std::sync::Mutex::new(Vec::new());

/// Granularity at which an adopted file's bytes are hashed, or `None` for a file too large to be
/// worth it. Fine for small files, so a patch does not spill into a region a sibling wrote; coarse
/// for big ones, so the hashes stay far smaller than the bytes they describe.
fn merge_block_size(len: u64) -> Option<usize> {
    const SMALL_LIMIT: u64 = 1024 * 1024;
    const LARGE_LIMIT: u64 = 64 * 1024 * 1024;
    if len <= SMALL_LIMIT {
        Some(128)
    } else if len <= LARGE_LIMIT {
        Some(4096)
    } else {
        None
    }
}

fn payload_blocks(payload: &[u8]) -> Option<Vec<u64>> {
    let block = merge_block_size(payload.len() as u64)?;
    Some(payload.chunks(block).map(payload_hash).collect())
}

/// Marks a tar entry whose payload is a byte-range patch rather than the whole file. Carried in
/// `gname`, which nothing else in this pipeline reads. Followed by ` a <base>` (append the payload
/// at `max(reader_len, base)`) or ` r <offset> <final_len>` (write at `offset`, zero-extend to
/// `final_len`). An absent marker means the payload is the whole file.
const MERGE_MAGIC: &str = "lbxmerge";

/// The bytes an exported entry would restore: a regular file's contents, or a symlink's target --
/// the only two kinds that carry data.
fn export_payload(entry: &litebox::fs::export::ExportedEntry) -> &[u8] {
    match &entry.symlink_target {
        Some(target) => target.as_bytes(),
        None => &entry.contents,
    }
}

fn payload_hash(payload: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    payload.hash(&mut hasher);
    hasher.finish()
}

/// Whether `entry` is byte-for-byte what this process adopted it as, so exporting it would only
/// restate a copy the reader already has. An entry with no recorded state is never skipped: that
/// means this process never adopted a layer, and withholding an unattributed file would lose it.
fn unchanged_since_adoption(
    entry: &litebox::fs::export::ExportedEntry,
    adopted: Option<&AdoptedState>,
) -> bool {
    let Some(adopted) = adopted else {
        return false;
    };
    // Compare only the permission bits: the export writes `mode & 0o7777` into the archive, so
    // comparing the untruncated modes would call every adopted file changed for no reason.
    adopted.file_type == entry.file_type
        && adopted.mode.bits() & 0o7777 == entry.mode.bits() & 0o7777
        && adopted.user == entry.owner.user
        && adopted.group == entry.owner.group
        && adopted.hash == payload_hash(export_payload(entry))
}

/// How a reader must apply one exported regular file's payload.
enum MergeKind {
    /// The payload IS the file: replace it.
    Whole,
    /// The payload is the tail this process appended past `base`, the length it adopted the file
    /// at. A reader whose copy has grown since must land it at the END of its own copy, not at
    /// `base`, or two concurrent appenders each starting from the same length still overwrite one
    /// another.
    Append { base: usize },
    /// The payload is `range` bytes of the file at `offset`; the reader zero-extends to
    /// `final_len` so a growing file keeps its length.
    Range { offset: usize, final_len: usize },
}

impl MergeKind {
    /// `gname` text telling a reader how to apply the payload, `None` when the payload is the whole
    /// file (every archive that is not one of these exports).
    fn groupname(&self) -> Option<String> {
        match self {
            MergeKind::Whole => None,
            MergeKind::Append { base } => Some(format!("{MERGE_MAGIC} a {base}")),
            MergeKind::Range { offset, final_len } => {
                Some(format!("{MERGE_MAGIC} r {offset} {final_len}"))
            }
        }
    }
}

/// A diff producing more pieces than this, or rewriting most of the file, is sent whole instead.
const MAX_MERGE_PIECES: usize = 64;

/// Split a regular file's contents into the pieces worth sending: everything for an untracked file,
/// just the appended tail for a file grown past what was adopted, and only the changed block ranges
/// otherwise. Returns ranges into `contents`.
fn merge_pieces(
    contents: &[u8],
    adopted: Option<&AdoptedState>,
) -> Vec<(MergeKind, std::ops::Range<usize>)> {
    let whole = || vec![(MergeKind::Whole, 0..contents.len())];
    let Some(adopted) = adopted else {
        return whole();
    };
    let (Some(blocks), Some(block)) = (&adopted.blocks, merge_block_size(adopted.len)) else {
        return whole();
    };
    let Ok(adopted_len) = usize::try_from(adopted.len) else {
        return whole();
    };

    // Re-hash the child's first `adopted_len` bytes on the ADOPTED file's own grid: that is the
    // only way to tell "grew past what I adopted" from "rewrote what I adopted" without keeping
    // the adopted bytes themselves.
    if contents.len() >= adopted_len
        && contents[..adopted_len]
            .chunks(block)
            .map(payload_hash)
            .eq(blocks.iter().copied())
    {
        return if contents.len() == adopted_len {
            Vec::new()
        } else {
            vec![(
                MergeKind::Append { base: adopted_len },
                adopted_len..contents.len(),
            )]
        };
    }

    let mut pieces: Vec<(MergeKind, std::ops::Range<usize>)> = Vec::new();
    let mut run_start: Option<usize> = None;
    let mut run_end = 0usize;
    for (i, chunk) in contents.chunks(block).enumerate() {
        if blocks.get(i) == Some(&payload_hash(chunk)) {
            if let Some(start) = run_start.take() {
                pieces.push((
                    MergeKind::Range {
                        offset: start,
                        final_len: contents.len(),
                    },
                    start..run_end,
                ));
            }
        } else {
            if run_start.is_none() {
                run_start = Some(i * block);
            }
            run_end = i * block + chunk.len();
        }
    }
    if let Some(start) = run_start.take() {
        pieces.push((
            MergeKind::Range {
                offset: start,
                final_len: contents.len(),
            },
            start..run_end,
        ));
    }

    let patched = pieces.iter().map(|(_, range)| range.len()).sum::<usize>();
    if pieces.is_empty() || pieces.len() > MAX_MERGE_PIECES || patched * 2 > contents.len() {
        return whole();
    }
    pieces
}

fn whiteout_tar_path(path: &str) -> Option<String> {
    let (directory, name) = path
        .trim_start_matches('/')
        .rsplit_once('/')
        .unwrap_or(("", path.trim_start_matches('/')));
    (!name.is_empty()).then(|| {
        if directory.is_empty() {
            format!(".wh.{name}")
        } else {
            format!("{directory}/.wh.{name}")
        }
    })
}

/// Export the writable upper layer of a layered file system (every file the guest created or
/// modified this run) to a tar archive at `export_path`, for a later run's `--resume-from`.
///
/// Only the upper layer is walked -- the read-only lower layer (the packaged base rootfs) is
/// never re-exported, so the archive is a delta, not a full rootfs snapshot.
/// `only_changed` withholds every entry this process merely carried: one it adopted from a parent
/// and never touched (see [`AdoptedState`]). Use it for the archive a cross-process fork child
/// leaves for its PARENT, whose own layer already holds everything the child adopted -- passing the
/// whole layer there lets a sibling that merely overlapped a finished write revert it on reap.
/// Paths the child adopted and then deleted are still emitted, as whiteouts.
fn export_writable_layer<Upper, Lower>(
    fs: &litebox::fs::layered::FileSystem<Platform, Upper, Lower>,
    export_path: &std::path::Path,
    only_changed: bool,
) -> Result<()>
where
    Upper: litebox::fs::FileSystem,
    Lower: litebox::fs::FileSystem,
{
    let all_entries =
        litebox::fs::with_root_identity(|| litebox::fs::export::export_all(fs.upper()))
            .map_err(|e| anyhow!("failed to walk writable layer: {e:?}"))?;

    let states_guard = ADOPTED_STATE.lock().ok();
    let adopted_state: std::collections::HashMap<&str, &AdoptedState> = match &states_guard {
        Some(states) => states
            .iter()
            .map(|(path, state)| (path.as_str(), state))
            .collect(),
        None => std::collections::HashMap::new(),
    };
    let entries: Vec<&litebox::fs::export::ExportedEntry> = if only_changed {
        all_entries
            .iter()
            .filter(|entry| {
                !unchanged_since_adoption(entry, adopted_state.get(entry.path.as_str()).copied())
            })
            .collect()
    } else {
        all_entries.iter().collect()
    };

    if std::env::var_os("LITEBOX_DIAG_FORK_SNAPSHOT").is_some() {
        let tmp_entries: Vec<&str> = entries
            .iter()
            .filter(|e| e.path.starts_with("/tmp/"))
            .map(|e| e.path.as_str())
            .collect();
        eprintln!(
            "[diag-fork-snapshot] export_writable_layer pid={} total_entries={} tmp_entries={:?}",
            std::process::id(),
            entries.len(),
            tmp_entries
        );
    }

    let file = std::fs::File::create(export_path)
        .map_err(|e| anyhow!("failed to create {}: {e}", export_path.display()))?;
    let mut builder = tar::Builder::new(file);
    for entry in &entries {
        let tar_path = entry.path.trim_start_matches('/');
        if tar_path.is_empty() {
            continue;
        }
        let mut header = tar::Header::new_ustar();
        header.set_mode(entry.mode.bits() & 0o7777);
        header.set_uid(u64::from(entry.owner.user));
        header.set_gid(u64::from(entry.owner.group));
        match entry.file_type {
            litebox::fs::FileType::Directory => {
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                header.set_cksum();
                builder
                    .append_data(&mut header, tar_path, std::io::empty())
                    .map_err(|e| anyhow!("failed to add {tar_path} to export tar: {e}"))?;
            }
            litebox::fs::FileType::RegularFile => {
                let pieces = if only_changed {
                    merge_pieces(
                        &entry.contents,
                        adopted_state.get(entry.path.as_str()).copied(),
                    )
                } else {
                    vec![(MergeKind::Whole, 0..entry.contents.len())]
                };
                for (kind, range) in pieces {
                    let payload = &entry.contents[range];
                    header.set_entry_type(tar::EntryType::Regular);
                    header.set_size(payload.len() as u64);
                    if let Some(groupname) = kind.groupname() {
                        header
                            .set_groupname(&groupname)
                            .map_err(|e| anyhow!("merge metadata for {tar_path}: {e}"))?;
                    }
                    header.set_cksum();
                    builder
                        .append_data(&mut header, tar_path, payload)
                        .map_err(|e| anyhow!("failed to add {tar_path} to export tar: {e}"))?;
                }
            }
            // A FIFO is metadata only, like a directory -- but it must still be archived, or a
            // cross-process fork child would receive it as a plain empty file.
            litebox::fs::FileType::Fifo => {
                header.set_entry_type(tar::EntryType::Fifo);
                header.set_size(0);
                header.set_cksum();
                builder
                    .append_data(&mut header, tar_path, std::io::empty())
                    .map_err(|e| anyhow!("failed to add {tar_path} to export tar: {e}"))?;
            }
            litebox::fs::FileType::Symlink => {
                let Some(target) = &entry.symlink_target else {
                    continue;
                };
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                header
                    .set_link_name(target)
                    .map_err(|e| anyhow!("symlink target {target} invalid for {tar_path}: {e}"))?;
                header.set_cksum();
                builder
                    .append_data(&mut header, tar_path, std::io::empty())
                    .map_err(|e| anyhow!("failed to add {tar_path} to export tar: {e}"))?;
            }
            // Character devices and any future FileType variant: not archived (recreated
            // structurally by whatever consumes the import, e.g. /dev in a fresh guest boot).
            _ => {}
        }
    }
    // `present` is built from the UNFILTERED walk: an entry withheld by `only_changed` is
    // unchanged, not deleted, and emitting a whiteout for it would delete it from the reader.
    let present: std::collections::HashSet<&str> = all_entries
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    let adopted = ADOPTED_PATHS
        .lock()
        .map(|paths| paths.clone())
        .unwrap_or_default();
    for path in adopted
        .iter()
        .filter(|path| !present.contains(path.as_str()))
    {
        let Some(whiteout) = whiteout_tar_path(path) else {
            continue;
        };
        let mut header = tar::Header::new_ustar();
        header.set_mode(0o600);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(0);
        header.set_cksum();
        builder
            .append_data(&mut header, &whiteout, std::io::empty())
            .map_err(|e| anyhow!("failed to add {whiteout} to export tar: {e}"))?;
    }
    builder
        .finish()
        .map_err(|e| anyhow!("failed to finalize {}: {e}", export_path.display()))?;
    Ok(())
}

/// Seed `fs`'s writable layer from a tar archive previously produced by
/// [`export_writable_layer`], resuming a prior session's on-disk state.
fn import_writable_layer(
    fs: &mut litebox::fs::in_mem::FileSystem<Platform>,
    resume_from: &std::path::Path,
) -> Result<()> {
    use litebox::fs::FileSystem as _;

    let file = std::fs::File::open(resume_from)
        .map_err(|e| anyhow!("failed to open {}: {e}", resume_from.display()))?;
    let mut archive = tar::Archive::new(file);
    let entries = archive
        .entries()
        .map_err(|e| anyhow!("failed to read {}: {e}", resume_from.display()))?;

    let diag = std::env::var_os("LITEBOX_DIAG_FORK_SNAPSHOT").is_some();
    let mut diag_tmp_paths: Vec<String> = Vec::new();
    let mut diag_total: usize = 0;

    for entry_result in entries {
        let mut entry = entry_result.map_err(|e| anyhow!("failed to read tar entry: {e}"))?;
        let header_path = entry
            .path()
            .map_err(|e| anyhow!("invalid entry path in {}: {e}", resume_from.display()))?
            .to_string_lossy()
            .into_owned();
        if header_path
            .rsplit('/')
            .next()
            .is_some_and(|name| name.starts_with(".wh."))
        {
            continue;
        }
        let path = alloc::format!("/{header_path}");
        if let Ok(mut adopted) = ADOPTED_PATHS.lock() {
            adopted.push(path.clone());
        }
        let mode_bits = entry.header().mode().unwrap_or(0o644);
        let mode = litebox::fs::Mode::from_bits_truncate(mode_bits & 0o7777);
        let owner_user = u16::try_from(entry.header().uid().unwrap_or(0)).unwrap_or(0);
        let owner_group = u16::try_from(entry.header().gid().unwrap_or(0)).unwrap_or(0);

        if diag {
            diag_total += 1;
            if path.starts_with("/tmp/") {
                diag_tmp_paths.push(path.clone());
            }
        }

        let mut seeded_type = litebox::fs::FileType::RegularFile;
        let mut seeded_payload: Vec<u8> = Vec::new();

        match entry.header().entry_type() {
            tar::EntryType::Directory => {
                seeded_type = litebox::fs::FileType::Directory;
                // Ignore AlreadyExists: the guest's default fs layout may have already created
                // this directory (e.g. `/tmp`, `/etc`).
                let _ = fs.mkdir(&*path, mode);
            }
            // A FIFO must come back as a FIFO. Restoring it as an ordinary file -- which the
            // catch-all arm below would do -- means the process reading this layer opens a plain
            // file where the guest expects a pipe, so a read returns instant EOF instead of
            // blocking for a writer. `AlreadyExists` is fine: these archives are round-tripped
            // between a parent and its cross-process `fork()` children, so a child's export
            // restates everything it adopted.
            tar::EntryType::Fifo => {
                seeded_type = litebox::fs::FileType::Fifo;
                match fs.make_fifo(&*path, mode) {
                    Ok(()) | Err(litebox::fs::errors::MkdirError::AlreadyExists) => {}
                    Err(e) => return Err(anyhow!("failed to recreate fifo {path}: {e:?}")),
                }
            }
            tar::EntryType::Symlink => {
                let target = entry
                    .link_name()
                    .map_err(|e| anyhow!("invalid symlink target for {path}: {e}"))?
                    .ok_or_else(|| anyhow!("symlink entry {path} has no target"))?
                    .to_string_lossy()
                    .into_owned();
                seeded_type = litebox::fs::FileType::Symlink;
                seeded_payload = target.as_bytes().to_vec();
                match fs.symlink(&*target, &*path) {
                    Ok(()) => {}
                    // Replace an existing link, for the same round-tripping reason as above --
                    // and matching `litebox::fs::import`, whose own abort-on-repeat cost a
                    // child's entire writable layer before it was fixed.
                    Err(litebox::fs::errors::SymlinkError::AlreadyExists) => {
                        let _ = fs.unlink(&*path);
                        fs.symlink(&*target, &*path)
                            .map_err(|e| anyhow!("failed to recreate symlink {path}: {e:?}"))?;
                    }
                    Err(e) => return Err(anyhow!("failed to recreate symlink {path}: {e:?}")),
                }
            }
            _ => {
                let mut contents = Vec::new();
                std::io::Read::read_to_end(&mut entry, &mut contents)
                    .map_err(|e| anyhow!("failed to read {path} from archive: {e}"))?;
                seeded_payload.clone_from(&contents);
                // Some archives (e.g. ones built by appending individual files with
                // `tarfile.open(path, 'a')` or GNU `tar -r` rather than a full
                // directory-recursive `tar -c`) omit the intermediate `Directory`
                // entries for a file's parent path. `fs.open` below requires every
                // parent component to already exist, so create them here rather than
                // assuming the archive lists directories before the files inside them
                // -- a real, reproducible panic (`PathError(MissingComponent)`) hit on
                // `advisor/probes/run_xfce_staged.sh` in a genuine archive from this
                // session without this. Ignore AlreadyExists for the same reason as the
                // `Directory` arm above.
                if let Some(parent) = std::path::Path::new(&path).parent() {
                    let mut built = String::new();
                    for component in parent.components() {
                        use std::path::Component;
                        match component {
                            Component::RootDir => built.push('/'),
                            Component::Normal(part) => {
                                if !built.ends_with('/') {
                                    built.push('/');
                                }
                                built.push_str(&part.to_string_lossy());
                                let _ =
                                    fs.mkdir(&*built, litebox::fs::Mode::from_bits_truncate(0o755));
                            }
                            _ => {}
                        }
                    }
                }
                let fd = fs
                    .open(
                        &*path,
                        litebox::fs::OFlags::WRONLY
                            | litebox::fs::OFlags::CREAT
                            | litebox::fs::OFlags::TRUNC,
                        mode,
                    )
                    .map_err(|e| anyhow!("failed to create {path} while resuming: {e:?}"))?;
                fs.write(&fd, &contents, None)
                    .map_err(|e| anyhow!("failed to write {path} while resuming: {e:?}"))?;
                fs.close(&fd)
                    .map_err(|e| anyhow!("failed to close {path} while resuming: {e:?}"))?;
            }
        }
        let _ = fs.chmod(&*path, mode);
        let _ = fs.chown(&*path, Some(owner_user), Some(owner_group));
        // Remember how this path arrived, so this process's own exit export can leave it out
        // unless it really changed -- see [`AdoptedState`].
        if let Ok(mut states) = ADOPTED_STATE.lock() {
            let blocks = match seeded_type {
                litebox::fs::FileType::RegularFile => payload_blocks(&seeded_payload),
                _ => None,
            };
            states.push((
                path.clone(),
                AdoptedState {
                    file_type: seeded_type,
                    mode,
                    user: owner_user,
                    group: owner_group,
                    hash: payload_hash(&seeded_payload),
                    len: seeded_payload.len() as u64,
                    blocks,
                },
            ));
        }
    }
    if diag {
        eprintln!(
            "[diag-fork-snapshot] import_writable_layer pid={} from={} total_entries={} tmp_entries={:?}",
            std::process::id(),
            resume_from.display(),
            diag_total,
            diag_tmp_paths
        );
    }
    Ok(())
}
