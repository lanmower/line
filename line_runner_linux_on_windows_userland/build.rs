fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        const GUEST_THREAD_STACK_SIZE: u64 = 8 * 1024 * 1024;
        println!(
            "cargo:rustc-link-arg-bin=line_runner_linux_on_windows_userland=/STACK:{GUEST_THREAD_STACK_SIZE}"
        );
    }
}
