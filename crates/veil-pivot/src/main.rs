//! Veil Pivot host entry point.

mod cli;
#[cfg(target_os = "linux")]
mod publish;
#[cfg(target_os = "linux")]
mod supervise;
#[cfg(target_os = "linux")]
mod verify;

fn main() -> std::process::ExitCode {
    cli::run()
}
