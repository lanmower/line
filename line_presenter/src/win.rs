use std::ffi::c_void;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use line_platform_windows_userland::presentation::{Frame, InputSignal, Presenter};
use line_presenter_protocol::pipe::{self, LineReader, PipeHandle};
use line_presenter_protocol::reply::{Reply, ReplyHeader, ScanoutReply};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Memory::{FILE_MAP_READ, MapViewOfFile};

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

struct MappedSection {
    ptr: *mut c_void,
}
unsafe impl Send for MappedSection {}
unsafe impl Sync for MappedSection {}

fn map_readonly(handle: HANDLE, offset: u64, size: usize) -> MappedSection {
    let view = unsafe {
        MapViewOfFile(
            handle,
            FILE_MAP_READ,
            (offset >> 32) as u32,
            offset as u32,
            size,
        )
    };
    assert!(!view.Value.is_null(), "MapViewOfFile(read-only) failed");
    MappedSection { ptr: view.Value }
}

fn scanout_with_retry(
    pipe: &PipeHandle,
    write_lock: &Mutex<()>,
    reader: &mut LineReader,
    retry_budget: Duration,
) -> ScanoutReply {
    let deadline = std::time::Instant::now() + retry_budget;
    loop {
        {
            let _guard = write_lock.lock().expect("pipe write lock poisoned");
            pipe::write_line(pipe, "scanout").expect("failed to write scanout request");
        }
        let line = reader
            .read_line(pipe)
            .expect("pipe I/O error reading scanout reply")
            .expect("runner closed the connection before replying to scanout");
        match Reply::parse_header(&line).expect("malformed scanout reply line") {
            ReplyHeader::Ok { tokens } => {
                return ScanoutReply::parse(&tokens).expect("malformed scanout reply tokens");
            }
            ReplyHeader::Err {
                code: line_presenter_protocol::reply::ErrorCode::BadState,
                ..
            } => {
                if std::time::Instant::now() >= deadline {
                    panic!(
                        "no framebuffer attached after {retry_budget:?} of retrying scanout -- \
                         giving up"
                    );
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            ReplyHeader::Err { code, detail } => {
                panic!("scanout request failed: {code} {detail}");
            }
        }
    }
}

fn poll_scanout_and_feed(
    header: MappedSection,
    pixel: MappedSection,
    sender: line_platform_windows_userland::presentation::FrameSender,
) {
    let seq_ptr = header.ptr.cast::<HeaderLayout>().cast::<u64>();
    let seq_atomic = unsafe { &*AtomicU64::from_ptr(seq_ptr) };
    let mut last_seq = u64::MAX;
    loop {
        let seq = seq_atomic.load(Ordering::Acquire);
        if seq != last_seq {
            let base = header.ptr.cast::<HeaderLayout>();
            let (width, height, pitch) = unsafe {
                (
                    (&raw const (*base).width).read_volatile(),
                    (&raw const (*base).height).read_volatile(),
                    (&raw const (*base).pitch).read_volatile(),
                )
            };
            let len = (pitch as usize) * (height as usize);
            let bytes = unsafe { core::slice::from_raw_parts(pixel.ptr.cast::<u8>(), len) };
            let mut owned = sender.take_free_buffer();
            owned.clear();
            owned.extend_from_slice(bytes);
            sender.send(Frame {
                width,
                height,
                pitch,
                bytes: owned,
            });
            last_seq = seq;
        }
        std::thread::sleep(Duration::from_millis(8));
    }
}

const PRESENTER_THREAD_STACK_SIZE: usize = 256 * 1024 * 1024;

pub(super) fn main() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        std::process::exit(1);
    }));

    let handle = std::thread::Builder::new()
        .name("line-presenter-main".to_owned())
        .stack_size(PRESENTER_THREAD_STACK_SIZE)
        .spawn(run)
        .expect("failed to spawn line-presenter-main thread");
    match handle.join() {
        Ok(()) => {}
        Err(e) => std::panic::resume_unwind(e),
    }
}

fn run() {
    let pipe_name = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: line-presenter.exe <pipe-name>");
        std::process::exit(2);
    });

    let pipe = std::sync::Arc::new(
        pipe::connect_client(&pipe_name, Duration::from_secs(10))
            .expect("failed to connect to runner control pipe"),
    );

    let mut presenter = Presenter::new().expect("failed to create presenter window/event loop");
    presenter = presenter.hidden_at_startup();

    let write_lock = std::sync::Arc::new(Mutex::new(()));
    let input_pipe = pipe.clone();
    let input_write_lock = write_lock.clone();
    presenter.set_input_consumer(move |signal| {
        let line = match signal {
            InputSignal::Key(code, value) => format!("key {code} {value}"),
            InputSignal::Rel(code, value) => format!("rel {code} {value}"),
            InputSignal::RelMotion(dx, dy) => {
                format!("relmotion {dx} {dy}")
            }
        };
        let _guard = input_write_lock.lock().expect("pipe write lock poisoned");
        let _ = pipe::write_line(&input_pipe, &line);
    });

    let sender = presenter.sender();

    let watch_pipe = pipe.clone();
    let watch_sender = sender.clone();
    let watch_write_lock = write_lock.clone();
    std::thread::Builder::new()
        .name("line-presenter-pipe-reader".to_owned())
        .spawn(move || {
            let mut reader = LineReader::new();

            let scanout = scanout_with_retry(
                &watch_pipe,
                &watch_write_lock,
                &mut reader,
                Duration::from_secs(60),
            );
            let header = map_readonly(scanout.header_section_handle as HANDLE, 0, 4096);
            let pixel = map_readonly(
                scanout.pixel_section_handle as HANDLE,
                scanout.offset,
                (scanout.pitch as usize) * (scanout.height as usize),
            );
            let feed_sender = watch_sender.clone();
            std::thread::Builder::new()
                .name("line-presenter-scanout-poll".to_owned())
                .spawn(move || poll_scanout_and_feed(header, pixel, feed_sender))
                .expect("failed to spawn line-presenter-scanout-poll thread");

            {
                let _guard = watch_write_lock.lock().expect("pipe write lock poisoned");
                pipe::write_line(&watch_pipe, "ready").expect("failed to send ready to runner");
            }

            loop {
                match reader.read_line(&watch_pipe) {
                    Ok(Some(line)) => match line.trim() {
                        "show" => watch_sender.set_visible(true),
                        "hide" => watch_sender.set_visible(false),
                        _ => {}
                    },
                    Ok(None) | Err(_) => {
                        std::process::exit(0);
                    }
                }
            }
        })
        .expect("failed to spawn line-presenter-pipe-reader thread");

    if let Err(e) = presenter.run() {
        eprintln!("[line-presenter] event loop exited with an error: {e}");
    }
}
