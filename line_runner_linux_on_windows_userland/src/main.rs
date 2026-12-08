// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
fn main() -> anyhow::Result<()> {
    use clap::Parser as _;
    use line_runner_linux_on_windows_userland::CliArgs;

    if line_platform_windows_userland::process_fork::is_fault_watchdog_child() {
        line_platform_windows_userland::process_fork::run_external_fault_watchdog_child();
    }
    line_platform_windows_userland::process_fork::spawn_external_fault_watchdog();

    line_runner_linux_on_windows_userland::run(CliArgs::parse())
}

#[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
fn main() {
    eprintln!("This program is only supported on Windows x86_64");
    std::process::exit(1);
}
