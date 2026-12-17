//! Isolated Linux worker entry point.

#[cfg(any(test, target_os = "linux"))]
mod collector;
#[cfg(target_os = "linux")]
mod guard;
#[cfg(any(test, target_os = "linux"))]
mod policy;
#[cfg(target_os = "linux")]
mod runtime;
#[cfg(target_os = "linux")]
mod sandbox;
#[cfg(target_os = "linux")]
mod store;

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    {
        match runtime::run() {
            Ok(()) => return std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("pivot-worker: {error}");
                let signal = sandbox::stop_signal();
                if signal != 0 {
                    return std::process::ExitCode::from((128 + signal) as u8);
                }
            }
        }
    }
    std::process::ExitCode::from(3)
}
