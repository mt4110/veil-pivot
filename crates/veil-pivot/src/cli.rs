//! Current CLI surface. Enable each experiment command only after its acceptance tests.

use std::process::ExitCode;

fn help() {
    println!("veil-pivot plan [--format md|json]");
    println!("veil-pivot doctor | run --out ID | verify --out ID");
    println!("veil-pivot --help | --version");
}

pub(crate) fn run() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    match first.as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("--version" | "-V") if args.next().is_none() => {
            println!(
                "veil-pivot {} (wire v{})",
                env!("CARGO_PKG_VERSION"),
                pivot_evidence::wire::VERSION
            );
            ExitCode::SUCCESS
        }
        Some("--help" | "-h") if args.next().is_none() => {
            help();
            ExitCode::SUCCESS
        }
        Some("plan") => {
            let mut format = false;
            match (args.next(), args.next(), args.next()) {
                (None, None, None) => {}
                (Some(flag), Some(value), None) if flag == "--format" && value == "md" => {}
                (Some(flag), Some(value), None) if flag == "--format" && value == "json" => {
                    format = true
                }
                _ => {
                    eprintln!("Usage: veil-pivot plan [--format md|json]");
                    return ExitCode::from(2);
                }
            }
            if pivot_evidence::plan::write_plan(std::io::stdout().lock(), format).is_ok() {
                ExitCode::SUCCESS
            } else {
                eprintln!("veil-pivot: write_failed");
                ExitCode::from(5)
            }
        }
        Some("doctor") if args.next().is_none() => lab(None),
        Some(command @ ("run" | "verify")) => match (args.next(), args.next(), args.next()) {
            (Some(flag), Some(id), None) if flag == "--out" => match id.to_str() {
                Some(id) if valid_id(id) => {
                    if command == "verify" {
                        verify(id)
                    } else {
                        lab(Some(id))
                    }
                }
                _ => usage(),
            },
            _ => usage(),
        },
        _ => usage(),
    }
}

pub(crate) fn valid_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id.as_bytes()[0].is_ascii_lowercase()
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn usage() -> ExitCode {
    eprintln!("veil-pivot: invalid arguments. See --help.");
    ExitCode::from(2)
}

#[cfg(not(target_os = "linux"))]
fn lab(_id: Option<&str>) -> ExitCode {
    eprintln!("veil-pivot: unsupported_os");
    ExitCode::from(3)
}

#[cfg(target_os = "linux")]
fn lab(id: Option<&str>) -> ExitCode {
    match crate::supervise::lab(id) {
        Ok(()) => {
            if let Some(id) = id {
                println!("out/{id}");
            } else {
                println!("ready");
            }
            ExitCode::SUCCESS
        }
        Err(f) => {
            eprintln!("veil-pivot: {}", f.reason);
            ExitCode::from(f.code)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn verify(_id: &str) -> ExitCode {
    eprintln!("veil-pivot: unsupported_os");
    ExitCode::from(3)
}

#[cfg(target_os = "linux")]
fn verify(id: &str) -> ExitCode {
    verify_result(crate::verify::verify(id))
}

#[cfg(target_os = "linux")]
pub(crate) fn report_audit(error: &std::io::Error) {
    if let Some(diagnostic) = pivot_evidence::reconcile::audit_diagnostic(error) {
        eprintln!("{diagnostic}");
    }
}

#[cfg(target_os = "linux")]
fn verify_result(result: std::io::Result<crate::verify::Verdict>) -> ExitCode {
    use crate::verify::Verdict;
    match result {
        Ok(Verdict::Consistent) => {
            println!("consistent");
            ExitCode::SUCCESS
        }
        Ok(Verdict::Incomplete) => {
            eprintln!("incomplete");
            ExitCode::from(6)
        }
        Ok(Verdict::Unregistered) => {
            eprintln!("veil-pivot: unregistered_build");
            ExitCode::from(3)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("incomplete");
            ExitCode::from(6)
        }
        Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
            report_audit(&error);
            eprintln!("inconsistent");
            ExitCode::from(6)
        }
        Err(_) => {
            eprintln!("veil-pivot: read_failed");
            ExitCode::from(5)
        }
    }
}

#[cfg(all(target_os = "linux", test))]
#[test]
fn verify_distinguishes_evidence_mismatch_from_read_failure() {
    use std::io::{Error, ErrorKind};
    for (kind, code) in [
        (ErrorKind::InvalidData, 6),
        (ErrorKind::PermissionDenied, 5),
        (ErrorKind::Other, 5),
    ] {
        assert_eq!(verify_result(Err(Error::from(kind))), ExitCode::from(code));
    }
}
