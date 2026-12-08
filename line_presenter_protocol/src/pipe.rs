use std::io;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, GetLastError,
    HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::CreateEventW;

fn overlapped_call(handle: HANDLE, issue: impl FnOnce(*mut OVERLAPPED) -> i32) -> io::Result<u32> {
    let event = unsafe { CreateEventW(core::ptr::null(), 1, 0, core::ptr::null()) };
    if event.is_null() {
        return Err(io::Error::from_raw_os_error(unsafe {
            GetLastError().cast_signed()
        }));
    }
    let mut overlapped: OVERLAPPED = unsafe { core::mem::zeroed() };
    overlapped.hEvent = event;
    let immediate = issue(&raw mut overlapped);
    let result = (|| -> io::Result<u32> {
        if immediate == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(err.cast_signed()));
            }
        }
        let mut transferred = 0u32;
        let ok =
            unsafe { GetOverlappedResult(handle, &raw const overlapped, &raw mut transferred, 1) };
        if ok == 0 {
            return Err(io::Error::from_raw_os_error(unsafe {
                GetLastError().cast_signed()
            }));
        }
        Ok(transferred)
    })();
    unsafe {
        CloseHandle(event);
    }
    result
}

#[must_use]
pub fn pipe_name(runner_pid: u32) -> String {
    format!(r"\\.\pipe\line-{runner_pid}")
}

fn utf16_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub struct PipeHandle(HANDLE);

impl Drop for PipeHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
unsafe impl Send for PipeHandle {}
unsafe impl Sync for PipeHandle {}

impl PipeHandle {
    #[must_use]
    pub fn raw(&self) -> HANDLE {
        self.0
    }

    #[must_use]
    pub unsafe fn from_raw(handle: HANDLE) -> Self {
        Self(handle)
    }
}

pub fn create_and_accept_one_instance(name: &str) -> io::Result<PipeHandle> {
    let wide = utf16_nul(name);
    let handle = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            4096,
            4096,
            0,
            core::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::from_raw_os_error(unsafe {
            GetLastError().cast_signed()
        }));
    }
    if let Err(e) = overlapped_call(handle, |ov| unsafe { ConnectNamedPipe(handle, ov) })
        && e.raw_os_error() != Some(ERROR_PIPE_CONNECTED.cast_signed())
    {
        unsafe {
            CloseHandle(handle);
        }
        return Err(e);
    }
    Ok(PipeHandle(handle))
}

pub fn client_process_id(handle: &PipeHandle) -> io::Result<u32> {
    let mut pid: u32 = 0;
    let ok = unsafe { GetNamedPipeClientProcessId(handle.raw(), &raw mut pid) };
    if ok == 0 {
        return Err(io::Error::from_raw_os_error(unsafe {
            GetLastError().cast_signed()
        }));
    }
    Ok(pid)
}

pub fn connect_client(name: &str, timeout: Duration) -> io::Result<PipeHandle> {
    let wide = utf16_nul(name);
    let deadline = Instant::now() + timeout;
    loop {
        let handle = unsafe {
            windows_sys::Win32::Storage::FileSystem::CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_NONE,
                core::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                core::ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            return Ok(PipeHandle(handle));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::from_raw_os_error(unsafe {
                GetLastError().cast_signed()
            }));
        }
        unsafe {
            WaitNamedPipeW(wide.as_ptr(), 250);
        }
    }
}

pub struct LineReader {
    buf: Vec<u8>,
    start: usize,
}

impl LineReader {
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(4096),
            start: 0,
        }
    }

    pub fn read_line(&mut self, handle: &PipeHandle) -> io::Result<Option<String>> {
        loop {
            if let Some(pos) = self.buf[self.start..].iter().position(|&b| b == b'\n') {
                let line_end = self.start + pos;
                let mut line = self.buf[self.start..line_end].to_vec();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                self.start = line_end + 1;
                if self.start == self.buf.len() {
                    self.buf.clear();
                    self.start = 0;
                }
                return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
            }
            if self.start > 0 {
                self.buf.drain(0..self.start);
                self.start = 0;
            }
            let mut chunk = [0u8; 4096];
            let read_result = overlapped_call(handle.raw(), |ov| unsafe {
                ReadFile(
                    handle.raw(),
                    chunk.as_mut_ptr(),
                    u32::try_from(chunk.len()).unwrap_or(u32::MAX),
                    core::ptr::null_mut(),
                    ov,
                )
            });
            let n_read = match read_result {
                Ok(n) => n,
                Err(e) => {
                    if self.buf.is_empty()
                        && e.raw_os_error()
                            == Some(windows_sys::Win32::Foundation::ERROR_BROKEN_PIPE.cast_signed())
                    {
                        return Ok(None);
                    }
                    return Err(e);
                }
            };
            if n_read == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed pipe mid-line",
                ));
            }
            self.buf.extend_from_slice(&chunk[..n_read as usize]);
        }
    }
}

impl Default for LineReader {
    fn default() -> Self {
        Self::new()
    }
}

pub fn write_line(handle: &PipeHandle, line: &str) -> io::Result<()> {
    let mut buf = Vec::with_capacity(line.len() + 1);
    buf.extend_from_slice(line.as_bytes());
    buf.push(b'\n');
    let mut remaining: &[u8] = &buf;
    while !remaining.is_empty() {
        let n_written = overlapped_call(handle.raw(), |ov| unsafe {
            WriteFile(
                handle.raw(),
                remaining.as_ptr(),
                u32::try_from(remaining.len()).unwrap_or(u32::MAX),
                core::ptr::null_mut(),
                ov,
            )
        })?;
        remaining = &remaining[n_written as usize..];
    }
    Ok(())
}
