//! A worker without its isolation checks cannot announce readiness.

#[test]
fn never_announces_ready() -> std::io::Result<()> {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_pivot-worker")).output()?;
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    Ok(())
}
