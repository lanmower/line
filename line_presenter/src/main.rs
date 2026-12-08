#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
mod win;

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
fn main() {
    win::main()
}

#[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
fn main() {
    eprintln!(
        "line-presenter: this binary is Windows/x86_64-only (Win32 window + wgpu/winit + \
         Windows named pipes); nothing to present on this target"
    );
    std::process::exit(1);
}
