#![cfg(all(target_os = "windows", target_arch = "x86_64"))]

extern crate alloc;

pub mod control_server;

const LINUX_DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

const INITIAL_GUEST_THREAD_STACK_SIZE: usize = 32 * 1024 * 1024;

use anyhow::{Context, Result, anyhow};
use clap::Parser;
use line_platform_windows_userland::WindowsUserland as Platform;
use memmap2::Mmap;
use std::path::{Path, PathBuf};

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuiMode {
    Shown,
    Hidden,
}

#[derive(Parser, Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent CLI flag that clap maps to its own --option; a state machine would not describe them"
)]
pub struct CliArgs {
    #[arg(trailing_var_arg = true, value_hint = clap::ValueHint::CommandWithArguments)]
    pub program_and_arguments: Vec<String>,
    #[arg(long = "env")]
    pub environment_variables: Vec<String>,
    #[arg(long = "forward-env")]
    pub forward_environment_variables: bool,
    #[arg(short = 'Z', long = "unstable")]
    pub unstable: bool,
    #[arg(
        long = "initial-files",
        value_name = "PATH_TO_TAR",
        value_hint = clap::ValueHint::FilePath,
        required_unless_present = "oci_image",
        conflicts_with = "oci_image"
    )]
    pub initial_files: Option<PathBuf>,

    #[arg(
        long = "oci-image",
        value_name = "IMAGE_REF",
        conflicts_with = "initial_files"
    )]
    pub oci_image: Option<String>,
    #[arg(long = "export-writable-layer", value_name = "PATH_TO_TAR", value_hint = clap::ValueHint::FilePath)]
    pub export_writable_layer: Option<PathBuf>,
    #[arg(long = "resume-from", value_name = "PATH_TO_TAR", value_hint = clap::ValueHint::FilePath)]
    pub resume_from: Option<PathBuf>,
    #[arg(long = "pty-mode")]
    pub pty_mode: bool,

    #[arg(
        long = "gui",
        value_enum,
        num_args = 0..=1,
        default_missing_value = "shown"
    )]
    pub gui: Option<GuiMode>,

    #[arg(long = "gui-hidden", hide = true)]
    pub gui_hidden: bool,

    #[arg(long = "publish", short = 'p', value_name = "HOST_PORT:GUEST_PORT")]
    pub publish: Vec<String>,
}

struct MmappedFile {
    data: &'static [u8],
    abs_path: PathBuf,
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

fn mmapped_file(path: impl AsRef<Path>) -> Result<MmappedFile> {
    let path = path.as_ref();
    let abs_path = std::path::absolute(path)
        .map_err(|e| anyhow!("Could not get absolute path for {}: {}", path.display(), e))?;
    let file = std::fs::File::open(&abs_path)?;
    let data = {
        Box::leak(Box::new(unsafe { Mmap::map(&file) }.map_err(|e| {
            anyhow!("Could not read tar file at {}: {}", path.display(), e)
        })?))
    };
    Ok(MmappedFile { data, abs_path })
}

fn initialize_root_in_mem_layer<Platform: line::sync::RawSyncPrimitivesProvider>(
    in_mem: &mut line::fs::in_mem::FileSystem<Platform>,
) {
    in_mem.set_default_user(0, 0);
    in_mem.with_root_privileges(|fs| {
        use line::fs::FileSystem as _;
        fs.mkdir(
            "/tmp",
            line::fs::Mode::RWXU | line::fs::Mode::RWXG | line::fs::Mode::RWXO,
        )
        .unwrap();
        fs.chown("/tmp", Some(1000), Some(1000)).unwrap();

        fs.mkdir(
            "/dev",
            line::fs::Mode::RWXU
                | line::fs::Mode::RGRP
                | line::fs::Mode::XGRP
                | line::fs::Mode::ROTH
                | line::fs::Mode::XOTH,
        )
        .unwrap();
        fs.mkdir(
            "/dev/shm",
            line::fs::Mode::RWXU
                | line::fs::Mode::RWXG
                | line::fs::Mode::RWXO
                | line::fs::Mode::SVTX,
        )
        .unwrap();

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
                line::fs::Mode::RWXU | line::fs::Mode::RWXG | line::fs::Mode::RWXO,
            )
            .unwrap();
        }

        fs.mkdir(
            "/etc",
            line::fs::Mode::RWXU
                | line::fs::Mode::RGRP
                | line::fs::Mode::XGRP
                | line::fs::Mode::ROTH
                | line::fs::Mode::XOTH,
        )
        .unwrap();
        let resolv_conf = fs
            .open(
                "/etc/resolv.conf",
                line::fs::OFlags::WRONLY | line::fs::OFlags::CREAT,
                line::fs::Mode::RUSR
                    | line::fs::Mode::WUSR
                    | line::fs::Mode::RGRP
                    | line::fs::Mode::ROTH,
            )
            .unwrap();
        fs.write(
            &resolv_conf,
            b"nameserver 8.8.8.8\nnameserver 1.1.1.1\n",
            None,
        )
        .unwrap();
        fs.close(&resolv_conf).unwrap();

        let hosts = fs
            .open(
                "/etc/hosts",
                line::fs::OFlags::WRONLY | line::fs::OFlags::CREAT,
                line::fs::Mode::RUSR
                    | line::fs::Mode::WUSR
                    | line::fs::Mode::RGRP
                    | line::fs::Mode::ROTH,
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

#[derive(Default)]
struct FlushingStderr(Vec<u8>);

impl std::io::Write for FlushingStderr {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for FlushingStderr {
    fn drop(&mut self) {
        use std::io::Write as _;
        if self.0.is_empty() {
            return;
        }
        let stderr = std::io::stderr();
        let mut lock = stderr.lock();
        let _ = lock.write_all(&self.0);
        let _ = lock.flush();
    }
}

struct BootLock {
    _file: Option<std::fs::File>,
}

fn acquire_boot_lock() -> Result<BootLock> {
    use std::os::windows::fs::OpenOptionsExt as _;

    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const ERROR_SHARING_VIOLATION: i32 = 32;

    if std::env::var_os("LINE_ALLOW_CONCURRENT_BOOT").is_some() {
        return Ok(BootLock { _file: None });
    }

    let lock_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(std::path::Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".line-cache");
    std::fs::create_dir_all(&lock_dir)
        .with_context(|| format!("failed to create lock directory {}", lock_dir.display()))?;
    let lock_path = lock_dir.join("boot.lock");

    match std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .share_mode(FILE_SHARE_READ)
        .open(&lock_path)
    {
        Ok(mut f) => {
            use std::io::Write as _;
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
                "another line_runner_linux_on_windows_userland boot is already in progress \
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

const DEFAULT_LOG_FILTER: &str = "warn,line_platform_windows_userland::fork_verify=error";

pub fn init_logging() {
    use tracing_subscriber::{Layer as _, layer::SubscriberExt as _, util::SubscriberInitExt as _};
    let requested = std::env::var("LINE_LOG")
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

    if std::env::var_os(line_platform_windows_userland::process_fork::CONTAINER_FS_SNAPSHOT_ENV_VAR)
        .is_none()
    {
        let path =
            std::env::temp_dir().join(format!("line-container-fs-{}.tar", std::process::id()));
        unsafe {
            std::env::set_var(
                line_platform_windows_userland::process_fork::CONTAINER_FS_SNAPSHOT_ENV_VAR,
                &path,
            );
        }
    }

    line_platform_windows_userland::prepare_spill_directory();

    line_shim_linux::set_cow_mmap_enabled(std::env::var_os("LINE_COW_MMAP").is_some());
    let _boot_lock = if std::env::var_os(
        line_platform_windows_userland::process_fork::EXEC_COLLISION_CHILD_ENV_VAR,
    )
    .is_some()
    {
        None
    } else {
        Some(acquire_boot_lock()?)
    };

    init_logging();

    let mut oci_image_config = line_packager::oci::ImageConfig::default();
    let rootfs_source = if let Some(image_ref) = &cli_args.oci_image {
        eprintln!("Pulling OCI image (runtime, in-memory): {image_ref}");
        let image = line_packager::oci::pull_raw_image(image_ref, true)
            .map_err(|e| anyhow!("failed to pull OCI image {image_ref}: {e:#}"))?;
        oci_image_config = image.config;
        let resolved_layers_json = image.resolved_layers_json.clone();
        unsafe {
            std::env::set_var(
                line_platform_windows_userland::process_fork::FORK_CHILD_OCI_IMAGE_ENV_VAR,
                image_ref,
            );
            std::env::set_var(
                line_platform_windows_userland::process_fork::FORK_CHILD_OCI_LAYER_DIGESTS_ENV_VAR,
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
        if let Ok(abs_tar) = std::path::absolute(tar_file) {
            unsafe {
                std::env::set_var(
                    line_platform_windows_userland::process_fork::FORK_CHILD_TAR_PATH_ENV_VAR,
                    &abs_tar,
                );
            }
        }
        if let Some(export_path) = &cli_args.export_writable_layer {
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
        RootfsSource::Tar {
            mmap: mmapped_file(tar_file)?,
        }
    };

    if !cli_args.publish.is_empty() {
        unsafe {
            std::env::set_var("LINE_PUBLISH", cli_args.publish.join(","));
        }
    }

    let platform = Platform::new();
    if let RootfsSource::Tar { mmap } = &rootfs_source {
        platform.register_cow_region(mmap.data, mmap.abs_path.clone());
    }
    let shim_builder = line_shim_linux::LinuxShimBuilder::new(platform);
    let line = shim_builder.line();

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
        let mut in_mem = line::fs::in_mem::FileSystem::new(line);
        initialize_root_in_mem_layer(&mut in_mem);
        if let Some(resume_from) = &cli_args.resume_from {
            in_mem.with_root_privileges(|fs| {
                let existed_before_import = resume_from.exists();
                if let Err(e) = import_writable_layer(fs, resume_from) {
                    eprintln!(
                        "warning: failed to import --resume-from archive {}: {e} -- starting from \
                         the base rootfs instead",
                        resume_from.display()
                    );
                    if existed_before_import {
                        line_platform_windows_userland::process_fork::mark_writable_layer_import_degraded();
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

    let presenter_exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|dir| dir.join("line-presenter.exe")))
        .unwrap_or_else(|| PathBuf::from("line-presenter.exe"));
    let control = control_server::start(shim.clone(), presenter_exe)
        .expect("failed to start ControlServer (named-pipe listener)");

    let gui_mode = if cli_args.gui_hidden {
        Some(GuiMode::Hidden)
    } else {
        cli_args.gui
    };
    if let Some(mode) = gui_mode
        && let Err(e) = control_server::spawn_and_maybe_show(&control, mode)
    {
        line_util_log::warn!(error:? = e; "failed to start GUI presenter");
    }

    let shutdown = std::sync::Arc::new(core::sync::atomic::AtomicBool::new(false));
    let shutdown_clone = shutdown.clone();
    let net_shim = shim.clone();
    let net_worker = std::thread::spawn(move || {
        const DEFAULT_TIMEOUT: core::time::Duration = core::time::Duration::from_micros(100);
        const MAX_TIMEOUT: core::time::Duration = core::time::Duration::from_millis(1);
        while !shutdown_clone.load(core::sync::atomic::Ordering::Relaxed) {
            let timeout = loop {
                let advice = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    line_platform_windows_userland::run_network_worker_round(|| {
                        net_shim.perform_network_interaction()
                    })
                }));
                match advice {
                    Ok(None) => return,
                    Ok(Some(line::net::PlatformInteractionReinvocationAdvice::CallAgainImmediately)) => {}
                    Ok(Some(line::net::PlatformInteractionReinvocationAdvice::WaitOnDeviceOrSocketInteraction { timeout })) => {
                        break timeout;
                    }
                    Err(payload) => {
                        let panic_msg = panic_payload_message(&payload);
                        line_util_log::error!(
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
        while line_platform_windows_userland::run_network_worker_round(|| {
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

    {
        let fs_for_fork = initial_file_system.clone();
        line_platform_windows_userland::process_fork::register_parent_writable_layer_exporter(
            Box::new(move |path| {
                export_writable_layer(&fs_for_fork, path, false).map_err(|e| format!("{e}"))
            }),
        );
    }

    let exit_code = if cli_args.pty_mode {
        let init_task = platform.init_task();

        let (pty_id_tx, pty_id_rx) = std::sync::mpsc::channel();
        let inner_shim = shim.clone();
        let guest_thread = std::thread::Builder::new()
            .stack_size(INITIAL_GUEST_THREAD_STACK_SIZE)
            .spawn(move || {
                line_platform_windows_userland::set_current_thread_guest_pid(init_task.pid);
                let (program, pty_id) = inner_shim
                    .load_program_attach_pty(initial_file_system, init_task, &prog_path, argv, envp)
                    .unwrap();
                pty_id_tx.send(pty_id).expect("receiver dropped");
                unsafe {
                    line_platform_windows_userland::run_thread(
                        program.entrypoints,
                        &mut line_common_linux::PtRegs::default(),
                    );
                }
                program.process.wait()
            })
            .expect("failed to spawn initial guest thread");
        let pty_id = pty_id_rx
            .recv()
            .expect("guest thread dropped pty_id sender");

        let out_shim = shim.clone();
        let guest_stdout_file = std::env::var_os("LINE_GUEST_STDOUT_FILE").map(|path| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .expect("failed to open LINE_GUEST_STDOUT_FILE")
        });
        let stdout_forwarder = std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            let mut stdout = std::io::stdout();
            let mut guest_file = guest_stdout_file;
            loop {
                match out_shim.pty_master_read(pty_id, &mut buf) {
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

        let _ = stdout_forwarder.join();
        drop(stdin_forwarder);

        exit_code
    } else {
        let init_task = platform.init_task();
        std::thread::Builder::new()
            .stack_size(INITIAL_GUEST_THREAD_STACK_SIZE)
            .spawn(move || {
                line_platform_windows_userland::set_current_thread_guest_pid(init_task.pid);
                let program =
                    match shim.load_program(initial_file_system, init_task, &prog_path, argv, envp)
                    {
                        Ok(program) => program,
                        Err(e) => {
                            eprintln!("failed to load program {prog_path:?}: {e:?}");
                            line_platform_windows_userland::exit_process_quiesced(1);
                        }
                    };
                unsafe {
                    line_platform_windows_userland::run_thread(
                        program.entrypoints,
                        &mut line_common_linux::PtRegs::default(),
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
    let _ = net_worker.join();

    if gui_mode.is_some() {
        while control_server::is_presenter_connected(&control) {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }

    line_platform_windows_userland::exit_process_quiesced(exit_code)
}

const MERGED_ROOTFS_INDEX_CACHE_VERSION: u32 = 3;

fn register_layer_sources(layers: &[std::borrow::Cow<'static, [u8]>]) {
    for (index, layer) in layers.iter().enumerate() {
        if let std::borrow::Cow::Borrowed(data) = layer {
            line_platform_windows_userland::register_lazy_file_source(index, data);
        }
    }
}

fn merged_rootfs_index_cache_key(resolved_layers_json: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    resolved_layers_json.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

fn merged_rootfs_index_cache_path(cache_key: &str) -> std::path::PathBuf {
    std::path::Path::new(".line-cache").join(format!(
        "mergedidx_{cache_key}_v{MERGED_ROOTFS_INDEX_CACHE_VERSION}.bin"
    ))
}

fn read_merged_rootfs_index_cache(
    resolved_layers_json: &str,
) -> Option<std::borrow::Cow<'static, [u8]>> {
    let cache_key = merged_rootfs_index_cache_key(resolved_layers_json);
    let path = merged_rootfs_index_cache_path(&cache_key);
    let bytes: &'static [u8] = match mmapped_file(&path) {
        Ok(mapped) => mapped.data,
        Err(_) => {
            return None;
        }
    };
    let Some(key_len) = bytes
        .get(0..4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .map(|n| n as usize)
    else {
        return None;
    };
    let Some(stored_key) = bytes
        .get(4..4usize.checked_add(key_len)?)
        .and_then(|s| core::str::from_utf8(s).ok())
    else {
        return None;
    };
    if stored_key != resolved_layers_json {
        return None;
    }
    let flat = bytes.get(4 + key_len..)?;
    let result = line::fs::tar_ro::is_flat_index(flat).then_some(flat);
    result.map(std::borrow::Cow::Borrowed)
}

fn write_merged_rootfs_index_cache(resolved_layers_json: &str, flat_index: &[u8]) {
    let cache_key = merged_rootfs_index_cache_key(resolved_layers_json);
    let final_path = merged_rootfs_index_cache_path(&cache_key);
    let Some(dir) = final_path.parent() else {
        return;
    };
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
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
    if std::fs::write(&tmp_path, &bytes).is_ok() {
        let _ = std::fs::rename(&tmp_path, &final_path);
    } else {
        let _ = std::fs::remove_file(&tmp_path);
    }
}

static ADOPTED_PATHS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[derive(Clone, PartialEq, Eq)]
struct AdoptedState {
    file_type: line::fs::FileType,
    mode: line::fs::Mode,
    user: u16,
    group: u16,
    hash: u64,
    len: u64,
    blocks: Option<Vec<u64>>,
}

static ADOPTED_STATE: std::sync::Mutex<Vec<(String, AdoptedState)>> =
    std::sync::Mutex::new(Vec::new());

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

const MERGE_MAGIC: &str = "lbxmerge";

fn export_payload(entry: &line::fs::export::ExportedEntry) -> &[u8] {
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

fn unchanged_since_adoption(
    entry: &line::fs::export::ExportedEntry,
    adopted: Option<&AdoptedState>,
) -> bool {
    let Some(adopted) = adopted else {
        return false;
    };
    adopted.file_type == entry.file_type
        && adopted.mode.bits() & 0o7777 == entry.mode.bits() & 0o7777
        && adopted.user == entry.owner.user
        && adopted.group == entry.owner.group
        && adopted.hash == payload_hash(export_payload(entry))
}

enum MergeKind {
    Whole,
    Append { base: usize },
    Range { offset: usize, final_len: usize },
}

impl MergeKind {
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

const MAX_MERGE_PIECES: usize = 64;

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

fn export_writable_layer<Upper, Lower>(
    fs: &line::fs::layered::FileSystem<Platform, Upper, Lower>,
    export_path: &std::path::Path,
    only_changed: bool,
) -> Result<()>
where
    Upper: line::fs::FileSystem,
    Lower: line::fs::FileSystem,
{
    let all_entries = line::fs::with_root_identity(|| line::fs::export::export_all(fs.upper()))
        .map_err(|e| anyhow!("failed to walk writable layer: {e:?}"))?;

    let states_guard = ADOPTED_STATE.lock().ok();
    let adopted_state: std::collections::HashMap<&str, &AdoptedState> = match &states_guard {
        Some(states) => states
            .iter()
            .map(|(path, state)| (path.as_str(), state))
            .collect(),
        None => std::collections::HashMap::new(),
    };
    let entries: Vec<&line::fs::export::ExportedEntry> = if only_changed {
        all_entries
            .iter()
            .filter(|entry| {
                !unchanged_since_adoption(entry, adopted_state.get(entry.path.as_str()).copied())
            })
            .collect()
    } else {
        all_entries.iter().collect()
    };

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
            line::fs::FileType::Directory => {
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                header.set_cksum();
                builder
                    .append_data(&mut header, tar_path, std::io::empty())
                    .map_err(|e| anyhow!("failed to add {tar_path} to export tar: {e}"))?;
            }
            line::fs::FileType::RegularFile => {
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
            line::fs::FileType::Fifo => {
                header.set_entry_type(tar::EntryType::Fifo);
                header.set_size(0);
                header.set_cksum();
                builder
                    .append_data(&mut header, tar_path, std::io::empty())
                    .map_err(|e| anyhow!("failed to add {tar_path} to export tar: {e}"))?;
            }
            line::fs::FileType::Symlink => {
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
            _ => {}
        }
    }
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

fn import_writable_layer(
    fs: &mut line::fs::in_mem::FileSystem<Platform>,
    resume_from: &std::path::Path,
) -> Result<()> {
    use line::fs::FileSystem as _;

    let file = std::fs::File::open(resume_from)
        .map_err(|e| anyhow!("failed to open {}: {e}", resume_from.display()))?;
    let mut archive = tar::Archive::new(file);
    let entries = archive
        .entries()
        .map_err(|e| anyhow!("failed to read {}: {e}", resume_from.display()))?;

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
        let mode = line::fs::Mode::from_bits_truncate(mode_bits & 0o7777);
        let owner_user = u16::try_from(entry.header().uid().unwrap_or(0)).unwrap_or(0);
        let owner_group = u16::try_from(entry.header().gid().unwrap_or(0)).unwrap_or(0);

        let mut seeded_type = line::fs::FileType::RegularFile;
        let mut seeded_payload: Vec<u8> = Vec::new();

        match entry.header().entry_type() {
            tar::EntryType::Directory => {
                seeded_type = line::fs::FileType::Directory;
                let _ = fs.mkdir(&*path, mode);
            }
            tar::EntryType::Fifo => {
                seeded_type = line::fs::FileType::Fifo;
                match fs.make_fifo(&*path, mode) {
                    Ok(()) | Err(line::fs::errors::MkdirError::AlreadyExists) => {}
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
                seeded_type = line::fs::FileType::Symlink;
                seeded_payload = target.as_bytes().to_vec();
                match fs.symlink(&*target, &*path) {
                    Ok(()) => {}
                    Err(line::fs::errors::SymlinkError::AlreadyExists) => {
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
                                    fs.mkdir(&*built, line::fs::Mode::from_bits_truncate(0o755));
                            }
                            _ => {}
                        }
                    }
                }
                let fd = fs
                    .open(
                        &*path,
                        line::fs::OFlags::WRONLY
                            | line::fs::OFlags::CREAT
                            | line::fs::OFlags::TRUNC,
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
        if let Ok(mut states) = ADOPTED_STATE.lock() {
            let blocks = match seeded_type {
                line::fs::FileType::RegularFile => payload_blocks(&seeded_payload),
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
    Ok(())
}
