use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use line_platform_windows_userland::WindowsUserland as Platform;
use line_presenter_protocol::pipe::{self, LineReader, PipeHandle};
use line_presenter_protocol::reply::{ErrorCode, Reply, ScanoutReply};
use line_presenter_protocol::request::Request;
use line_shim_linux::{LinuxShim, ShimFS};

use windows_sys::Win32::Foundation::{
    CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, GetLastError, HANDLE,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_READ, FILE_MAP_WRITE, MapViewOfFile, PAGE_READWRITE,
    UnmapViewOfFile,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcess, PROCESS_DUP_HANDLE};

#[repr(C)]
struct HeaderLayout {
    frame_seq: u64,
    width: u32,
    height: u32,
    pitch: u32,
    format: u32,
    offset_lo: u32,
    offset_hi: u32,
}

const HEADER_SECTION_SIZE: u32 = 4096;

struct HeaderSection {
    handle: HANDLE,
    ptr: *mut c_void,
}
unsafe impl Send for HeaderSection {}
unsafe impl Sync for HeaderSection {}

impl HeaderSection {
    fn create() -> std::io::Result<Self> {
        let handle = unsafe {
            CreateFileMappingW(
                windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE,
                core::ptr::null(),
                PAGE_READWRITE,
                0,
                HEADER_SECTION_SIZE,
                core::ptr::null(),
            )
        };
        if handle.is_null() {
            return Err(std::io::Error::from_raw_os_error(unsafe {
                GetLastError().cast_signed()
            }));
        }
        let ptr = unsafe {
            MapViewOfFile(
                handle,
                FILE_MAP_WRITE | FILE_MAP_READ,
                0,
                0,
                HEADER_SECTION_SIZE as usize,
            )
        };
        if ptr.Value.is_null() {
            let err = unsafe { GetLastError() };
            unsafe {
                CloseHandle(handle);
            }
            return Err(std::io::Error::from_raw_os_error(err.cast_signed()));
        }
        Ok(Self {
            handle,
            ptr: ptr.Value,
        })
    }

    fn seq_ptr(&self) -> *const AtomicU64 {
        self.ptr
            .cast::<HeaderLayout>()
            .cast_const()
            .cast::<AtomicU64>()
    }

    fn publish(&self, width: u32, height: u32, pitch: u32, format: u32, offset: u64, seq: u64) {
        let base = self.ptr.cast::<HeaderLayout>();
        #[allow(
            clippy::cast_possible_truncation,
            reason = "splitting a u64 into its low 32-bit word is the intended truncation"
        )]
        let offset_lo = offset as u32;
        unsafe {
            (&raw mut (*base).width).write_volatile(width);
            (&raw mut (*base).height).write_volatile(height);
            (&raw mut (*base).pitch).write_volatile(pitch);
            (&raw mut (*base).format).write_volatile(format);
            (&raw mut (*base).offset_lo).write_volatile(offset_lo);
            (&raw mut (*base).offset_hi).write_volatile((offset >> 32) as u32);
        }
        unsafe { &*self.seq_ptr() }.store(seq, Ordering::Release);
    }
}

impl Drop for HeaderSection {
    fn drop(&mut self) {
        unsafe {
            UnmapViewOfFile(
                windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS { Value: self.ptr },
            );
            CloseHandle(self.handle);
        }
    }
}

struct PresenterConn(PipeHandle);

pub struct Shared<FS: ShimFS> {
    shim: LinuxShim<Platform, FS>,
    header: HeaderSection,
    presenter: Mutex<Option<PresenterConn>>,
    presenter_ready: AtomicBool,
    presenter_visible: AtomicBool,
    presenter_exe: PathBuf,
    pipe_name: String,
}

fn duplicate_into_current_process(handle: HANDLE) -> std::io::Result<HANDLE> {
    let mut dup: HANDLE = core::ptr::null_mut();
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            handle,
            GetCurrentProcess(),
            &raw mut dup,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::from_raw_os_error(unsafe {
            GetLastError().cast_signed()
        }));
    }
    Ok(dup)
}

fn duplicate_into_process(handle: HANDLE, target_pid: u32) -> std::io::Result<u64> {
    let target = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, target_pid) };
    if target.is_null() {
        return Err(std::io::Error::from_raw_os_error(unsafe {
            GetLastError().cast_signed()
        }));
    }
    let mut dup: HANDLE = core::ptr::null_mut();
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            handle,
            target,
            &raw mut dup,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    unsafe {
        CloseHandle(target);
    }
    if ok == 0 {
        return Err(std::io::Error::from_raw_os_error(unsafe {
            GetLastError().cast_signed()
        }));
    }
    Ok(dup as u64)
}

fn spawn_header_publisher<FS: ShimFS>(shared: Arc<Shared<FS>>) {
    std::thread::Builder::new()
        .name("line-control-header".to_owned())
        .spawn(move || {
            let mut last_seq = u64::MAX;
            loop {
                if let Some(snap) = shared.shim.drm_scanout_snapshot()
                    && snap.seq != last_seq
                {
                    shared.header.publish(
                        snap.width,
                        snap.height,
                        snap.pitch,
                        snap.pixel_format,
                        snap.offset,
                        snap.seq,
                    );
                    last_seq = snap.seq;
                }
                std::thread::sleep(Duration::from_millis(8));
            }
        })
        .expect("failed to spawn line-control-header thread");
}

fn spawn_presenter_process(shared: &Shared<impl ShimFS>) -> std::io::Result<()> {
    std::process::Command::new(&shared.presenter_exe)
        .arg(&shared.pipe_name)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    Ok(())
}

fn wait_for_presenter_ready(shared: &Shared<impl ShimFS>, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if shared.presenter_ready.load(Ordering::Acquire) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn push_to_presenter(shared: &Shared<impl ShimFS>, line: &str) -> Result<(), Reply> {
    let guard = shared.presenter.lock().expect("presenter mutex poisoned");
    match &*guard {
        Some(PresenterConn(handle)) => pipe::write_line(handle, line)
            .map_err(|e| Reply::err(ErrorCode::IoError, format!("presenter write failed: {e}"))),
        None => Err(Reply::err(ErrorCode::NotFound, "no presenter connected")),
    }
}

fn handle_show<FS: ShimFS>(shared: &Arc<Shared<FS>>) -> Reply {
    if shared
        .presenter
        .lock()
        .expect("presenter mutex poisoned")
        .is_none()
    {
        if let Err(e) = spawn_presenter_process(shared) {
            return Reply::err(
                ErrorCode::IoError,
                format!("failed to spawn line-presenter.exe: {e}"),
            );
        }
        if !wait_for_presenter_ready(shared, Duration::from_secs(5)) {
            return Reply::err(ErrorCode::IoError, "presenter did not start");
        }
    } else if !wait_for_presenter_ready(shared, Duration::from_secs(5)) {
        return Reply::err(ErrorCode::IoError, "presenter did not start");
    }
    match push_to_presenter(shared, "show") {
        Ok(()) => {
            shared.presenter_visible.store(true, Ordering::Release);
            Reply::Ok
        }
        Err(e) => e,
    }
}

fn handle_hide<FS: ShimFS>(shared: &Arc<Shared<FS>>) -> Reply {
    match push_to_presenter(shared, "hide") {
        Ok(()) => {
            shared.presenter_visible.store(false, Ordering::Release);
            Reply::Ok
        }
        Err(e) => e,
    }
}

fn handle_scanout<FS: ShimFS>(shared: &Arc<Shared<FS>>, client_pid: u32) -> Reply {
    let Some(snap) = shared.shim.drm_scanout_snapshot() else {
        return Reply::err(ErrorCode::BadState, "no framebuffer attached yet");
    };
    let pixel_handle = snap.handle as HANDLE;
    let pixel_dup = match duplicate_into_process(pixel_handle, client_pid) {
        Ok(v) => v,
        Err(e) => {
            return Reply::err(
                ErrorCode::IoError,
                format!("DuplicateHandle(pixel section) failed: {e}"),
            );
        }
    };
    let header_dup = match duplicate_into_process(shared.header.handle, client_pid) {
        Ok(v) => v,
        Err(e) => {
            return Reply::err(
                ErrorCode::IoError,
                format!("DuplicateHandle(header section) failed: {e}"),
            );
        }
    };
    Reply::ok_tokens(
        ScanoutReply {
            pixel_section_handle: pixel_dup,
            header_section_handle: header_dup,
            width: snap.width,
            height: snap.height,
            pitch: snap.pitch,
            format: snap.pixel_format,
            offset: snap.offset,
            seq: snap.seq,
        }
        .to_tokens(),
    )
}

fn handle_screenshot<FS: ShimFS>(shared: &Arc<Shared<FS>>, path: &str) -> Reply {
    let Some(snap) = shared.shim.drm_scanout_snapshot() else {
        return Reply::err(ErrorCode::BadState, "no framebuffer attached yet");
    };
    #[allow(
        clippy::cast_possible_truncation,
        reason = "the low 32-bit word of a u64 offset is the intended truncation for MapViewOfFile"
    )]
    let offset_lo = snap.offset as u32;
    let view = unsafe {
        MapViewOfFile(
            snap.handle as HANDLE,
            FILE_MAP_READ,
            (snap.offset >> 32) as u32,
            offset_lo,
            snap.size,
        )
    };
    if view.Value.is_null() {
        let err = unsafe { GetLastError() };
        return Reply::err(
            ErrorCode::IoError,
            format!("failed to map scanout section for screenshot: win32 error {err}"),
        );
    }
    let bytes = unsafe { core::slice::from_raw_parts(view.Value.cast::<u8>(), snap.size) };
    let (non_black_pixels, distinct_colors) =
        line_platform_windows_userland::presentation::count_pixel_stats(
            snap.width as usize,
            snap.height as usize,
            snap.pitch as usize,
            bytes,
        );
    let encoded = line_platform_windows_userland::presentation::encode_bmp(
        snap.width as usize,
        snap.height as usize,
        snap.pitch as usize,
        bytes,
    );
    unsafe {
        UnmapViewOfFile(view);
    }
    let write_result = std::fs::write(path, &encoded);
    match write_result {
        Ok(()) => Reply::ok_tokens(vec![
            path.to_owned(),
            non_black_pixels.to_string(),
            distinct_colors.to_string(),
        ]),
        Err(e) => Reply::err(ErrorCode::IoError, format!("{path}: {e}")),
    }
}

fn dispatch<FS: ShimFS>(
    shared: &Arc<Shared<FS>>,
    client_pid: u32,
    became_presenter: &mut bool,
    req: Request,
) -> Reply {
    match req {
        Request::Scanout => handle_scanout(shared, client_pid),
        Request::Screenshot { path } => handle_screenshot(shared, &path),
        Request::Show => handle_show(shared),
        Request::Hide => handle_hide(shared),
        Request::PresenterQuery => {
            let connected = shared
                .presenter
                .lock()
                .expect("presenter mutex poisoned")
                .is_some();
            let state = if !connected {
                "none"
            } else if shared.presenter_visible.load(Ordering::Acquire) {
                "visible"
            } else {
                "hidden"
            };
            Reply::ok_tokens(vec![state.to_owned()])
        }
        Request::Key { code, value } => {
            shared.shim.push_input_key(code, i32::from(value));
            Reply::Ok
        }
        Request::Rel { code, value } => {
            shared.shim.push_input_rel(code, value);
            Reply::Ok
        }
        Request::RelMotion { dx, dy } => {
            shared.shim.push_input_rel_motion(dx, dy);
            Reply::Ok
        }
        Request::Abs { .. } => Reply::err(
            ErrorCode::Unsupported,
            "abs is reserved, not yet implemented",
        ),
        Request::Ready => {
            *became_presenter = true;
            shared.presenter_ready.store(true, Ordering::Release);
            Reply::Ok
        }
    }
}

fn handle_connection<FS: ShimFS>(shared: Arc<Shared<FS>>, pipe: PipeHandle) {
    let Ok(client_pid) = pipe::client_process_id(&pipe) else {
        return;
    };
    let mut reader = LineReader::new();
    let mut became_presenter = false;
    while let Ok(Some(line)) = reader.read_line(&pipe) {
        let reply = match Request::parse(&line) {
            Ok(req) => dispatch(&shared, client_pid, &mut became_presenter, req),
            Err(e) => Reply::err(ErrorCode::IoError, e.0),
        };
        let presenter_free = became_presenter
            && shared
                .presenter
                .lock()
                .expect("presenter mutex poisoned")
                .is_none();
        if presenter_free && let Ok(dup) = duplicate_into_current_process(pipe.raw()) {
            *shared.presenter.lock().expect("presenter mutex poisoned") =
                Some(PresenterConn(unsafe { PipeHandle::from_raw(dup) }));
        }
        for l in reply.to_lines() {
            if pipe::write_line(&pipe, &l).is_err() {
                became_presenter = false;
                break;
            }
        }
    }
    if became_presenter {
        *shared.presenter.lock().expect("presenter mutex poisoned") = None;
        shared.presenter_ready.store(false, Ordering::Release);
        shared.presenter_visible.store(false, Ordering::Release);
    }
}

pub fn spawn_and_maybe_show<FS: ShimFS>(
    shared: &Arc<Shared<FS>>,
    mode: crate::GuiMode,
) -> std::io::Result<()> {
    spawn_presenter_process(shared)?;
    match mode {
        crate::GuiMode::Hidden => Ok(()),
        crate::GuiMode::Shown => {
            if !wait_for_presenter_ready(shared, Duration::from_secs(5)) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "line-presenter.exe did not become ready within 5s",
                ));
            }
            match push_to_presenter(shared, "show") {
                Ok(()) => {
                    shared.presenter_visible.store(true, Ordering::Release);
                    Ok(())
                }
                Err(Reply::Err { detail, .. }) => Err(std::io::Error::other(detail)),
                Err(_) => Err(std::io::Error::other("show failed")),
            }
        }
    }
}

#[must_use]
pub fn is_presenter_connected<FS: ShimFS>(shared: &Shared<FS>) -> bool {
    shared
        .presenter
        .lock()
        .expect("presenter mutex poisoned")
        .is_some()
}

pub fn start<FS: ShimFS>(
    shim: LinuxShim<Platform, FS>,
    presenter_exe: PathBuf,
) -> std::io::Result<Arc<Shared<FS>>> {
    let runner_pid = std::process::id();
    let pipe_name = pipe::pipe_name(runner_pid);
    let header = HeaderSection::create()?;
    let shared = Arc::new(Shared {
        shim,
        header,
        presenter: Mutex::new(None),
        presenter_ready: AtomicBool::new(false),
        presenter_visible: AtomicBool::new(false),
        presenter_exe,
        pipe_name: pipe_name.clone(),
    });
    spawn_header_publisher(shared.clone());
    let accept_shared = shared.clone();
    std::thread::Builder::new()
        .name("line-control-server".to_owned())
        .spawn(move || {
            loop {
                match pipe::create_and_accept_one_instance(&pipe_name) {
                    Ok(handle) => {
                        let shared = accept_shared.clone();
                        std::thread::spawn(move || handle_connection(shared, handle));
                    }
                    Err(e) => {
                        eprintln!("[line-control-server] accept failed: {e}, retrying");
                    }
                }
            }
        })
        .expect("failed to spawn line-control-server thread");
    Ok(shared)
}
