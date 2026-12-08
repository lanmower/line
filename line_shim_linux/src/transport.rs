use alloc::boxed::Box;
use alloc::sync::Arc;

use line::fs::nine_p::transport;
use line::net::socket_channel::{ChannelWriteError, NetworkProxy};
use line::net::{ReceiveFlags, SendFlags};
use line_common_linux::{SockFlags, SockType, errno::Errno};

use crate::syscalls::net::SocketFd;
use crate::{GlobalStateHandle, ShimFS, ShimPlatform};

trait DropGuard: Send + Sync {
    fn close(&mut self);
}

struct SocketDropGuard<Platform: ShimPlatform, FS: ShimFS> {
    global: GlobalStateHandle<Platform, FS>,
    sockfd: SocketFd<Platform>,
}

impl<Platform: ShimPlatform, FS: ShimFS> DropGuard for SocketDropGuard<Platform, FS> {
    fn close(&mut self) {
        let _ = self
            .global
            .net_lock()
            .close(&self.sockfd, line::net::CloseBehavior::Immediate);
    }
}

pub struct ShimTransport<Platform: ShimPlatform> {
    drop_guard: Box<dyn DropGuard>,
    proxy: Arc<NetworkProxy<Platform>>,
}

impl<Platform: ShimPlatform> ShimTransport<Platform> {
    pub(crate) fn connect<FS: ShimFS>(
        global: GlobalStateHandle<Platform, FS>,
        addr: core::net::SocketAddr,
    ) -> Result<Self, Errno> {
        let sockfd = global
            .net_lock()
            .socket(line::net::Protocol::Tcp)
            .map_err(Errno::from)?;

        let proxy = global.initialize_socket(&sockfd, SockType::Stream, SockFlags::empty());

        let mut check_progress = false;
        loop {
            let result = {
                let mut net = global.net_lock();
                net.connect(&sockfd, &addr, check_progress)
            };
            match result {
                Ok(()) => break,
                Err(line::net::errors::ConnectError::InProgress) => {
                    core::hint::spin_loop();
                    check_progress = true;
                }
                Err(e) => return Err(Errno::from(e)),
            }
        }

        let drop_guard = Box::new(SocketDropGuard { global, sockfd });

        Ok(Self { drop_guard, proxy })
    }
}

impl<Platform: ShimPlatform> Drop for ShimTransport<Platform> {
    fn drop(&mut self) {
        self.drop_guard.close();
    }
}

impl<Platform: ShimPlatform> transport::Read for ShimTransport<Platform> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, transport::ReadError> {
        loop {
            match self.proxy.try_read(buf, ReceiveFlags::empty(), None) {
                Ok(0) => {
                    core::hint::spin_loop();
                }
                Ok(n) => return Ok(n),
                Err(_) => return Err(transport::ReadError),
            }
        }
    }
}

impl<Platform: ShimPlatform> transport::Write for ShimTransport<Platform> {
    fn write(&mut self, buf: &[u8]) -> Result<usize, transport::WriteError> {
        loop {
            match self.proxy.try_write(buf, SendFlags::empty(), None) {
                Ok(n) => return Ok(n),
                Err(ChannelWriteError::BufferFull) => {
                    core::hint::spin_loop();
                }
                Err(_) => return Err(transport::WriteError),
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[cfg(test)]
mod tests {
    extern crate std;

    use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::net::TcpListener;
    use std::path::Path;

    use line::fs::nine_p;
    use line::fs::{FileSystem as _, Mode, OFlags};

    use crate::syscalls::tests::{host_program_available, init_tun_platform};

    use super::*;

    const TUN_DEVICE_NAME: &str = "tun99";

    fn find_free_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("failed to bind to port 0");
        listener.local_addr().unwrap().port()
    }

    struct DiodServer {
        child: std::process::Child,
        port: u16,
        _export_dir: tempfile::TempDir,
        export_path: std::path::PathBuf,
    }

    impl DiodServer {
        const MAX_START_ATTEMPTS: usize = 5;

        fn start() -> Self {
            let export_dir = tempfile::tempdir().expect("failed to create temp dir");
            let export_path = export_dir.path().to_path_buf();

            for attempt in 0..Self::MAX_START_ATTEMPTS {
                let port = find_free_port();

                let mut child = std::process::Command::new("diod")
                    .args([
                        "--foreground",
                        "--no-auth",
                        "--export",
                        export_dir.path().to_str().unwrap(),
                        "--listen",
                        &std::format!("0.0.0.0:{port}"),
                        "--nwthreads",
                        "1",
                    ])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .expect("failed to start diod – is it installed? (`apt install diod`)");

                if Self::wait_until_ready(&mut child, port) {
                    return Self {
                        child,
                        port,
                        _export_dir: export_dir,
                        export_path,
                    };
                }

                let _ = child.kill();
                let _ = child.wait();
                if attempt + 1 < Self::MAX_START_ATTEMPTS {
                    std::eprintln!(
                        "diod failed to bind to port {port}, retrying ({}/{})…",
                        attempt + 1,
                        Self::MAX_START_ATTEMPTS,
                    );
                }
            }

            panic!(
                "failed to start diod after {} attempts",
                Self::MAX_START_ATTEMPTS,
            );
        }

        fn wait_until_ready(child: &mut std::process::Child, port: u16) -> bool {
            use std::net::TcpStream;
            let addr = std::format!("127.0.0.1:{port}");
            for _ in 0..50 {
                if let Some(_status) = child.try_wait().ok().flatten() {
                    return false;
                }
                if TcpStream::connect(&addr).is_ok() {
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            false
        }

        fn export_path(&self) -> &Path {
            &self.export_path
        }
    }

    impl Drop for DiodServer {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn socket_addr(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
            port,
        ))
    }

    fn connect_9p(
        task: &crate::Task<
            crate::syscalls::tests::TestPlatform,
            crate::DefaultFS<crate::syscalls::tests::TestPlatform>,
        >,
        server: &DiodServer,
    ) -> nine_p::FileSystem<
        crate::syscalls::tests::TestPlatform,
        ShimTransport<crate::syscalls::tests::TestPlatform>,
    > {
        let addr = socket_addr([10, 0, 0, 1], server.port);
        let transport = ShimTransport::connect(task.global.clone(), addr)
            .expect("failed to connect to 9P server via shim network");

        let aname = server.export_path().to_str().unwrap();
        let username = std::env::var("USER")
            .or_else(|_| std::env::var("LOGNAME"))
            .unwrap_or_else(|_| std::string::String::from("nobody"));

        nine_p::FileSystem::new(&task.global.line, transport, 65536, &username, aname)
            .expect("failed to create 9P filesystem")
    }

    #[test]
    fn test_tun_nine_p_create_and_read_file() {
        let Some(task) = init_tun_platform(TUN_DEVICE_NAME) else {
            return;
        };
        if !host_program_available("diod") {
            std::eprintln!("SKIPPED: `diod` is not installed on this host");
            return;
        }

        let server = DiodServer::start();
        let fs = connect_9p(&task, &server);

        let fd = fs
            .open("/hello.txt", OFlags::CREAT | OFlags::WRONLY, Mode::RWXU)
            .expect("failed to create file via 9P");

        let data = b"Hello from line shim 9P!";
        let written = fs.write(&fd, data, None).expect("failed to write via 9P");
        assert_eq!(written, data.len());
        fs.close(&fd).expect("failed to close file");

        let host_path = server.export_path().join("hello.txt");
        assert!(host_path.exists(), "file should exist on host");
        let host_content = std::fs::read_to_string(&host_path).unwrap();
        assert_eq!(host_content, "Hello from line shim 9P!");

        let fd = fs
            .open("/hello.txt", OFlags::RDONLY, Mode::empty())
            .expect("failed to open file for reading");

        let mut buf = alloc::vec![0u8; 256];
        let n = fs.read(&fd, &mut buf, None).expect("failed to read via 9P");
        assert_eq!(&buf[..n], data);
        fs.close(&fd).expect("failed to close file");
    }

    #[test]
    fn test_tun_nine_p_host_files_visible() {
        let Some(task) = init_tun_platform(TUN_DEVICE_NAME) else {
            return;
        };
        if !host_program_available("diod") {
            std::eprintln!("SKIPPED: `diod` is not installed on this host");
            return;
        }

        let server = DiodServer::start();

        std::fs::write(server.export_path().join("host_file.txt"), "from host").unwrap();
        std::fs::create_dir(server.export_path().join("host_dir")).unwrap();
        std::fs::write(
            server.export_path().join("host_dir/inner.txt"),
            "inner content",
        )
        .unwrap();

        let fs = connect_9p(&task, &server);

        let fd = fs
            .open("/host_file.txt", OFlags::RDONLY, Mode::empty())
            .expect("failed to open host file via 9P");
        let mut buf = alloc::vec![0u8; 256];
        let n = fs.read(&fd, &mut buf, None).unwrap();
        assert_eq!(&buf[..n], b"from host");
        fs.close(&fd).unwrap();

        let fd = fs
            .open(
                "/host_dir",
                OFlags::RDONLY | OFlags::DIRECTORY,
                Mode::empty(),
            )
            .expect("failed to open host dir via 9P");
        let entries = fs.read_dir(&fd).unwrap();
        fs.close(&fd).unwrap();

        let names: alloc::vec::Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(
            names.contains(&"inner.txt"),
            "host_dir should contain 'inner.txt', got: {names:?}"
        );
    }
}
