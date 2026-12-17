//! Keep the CLI honest while the experiment commands are under development.

use std::process::Command;

#[test]
fn cli_exit_codes() -> std::io::Result<()> {
    for (args, code) in [
        (&["--version"][..], 0),
        (&["--help"], 0),
        (&["--unknown"], 2),
        (&["plan", "--format", "json"], 0),
        (&["plan", "--format", "text"], 2),
        (&["plan", "--format", "json", "--format", "md"], 2),
        (&["doctor"], 3),
        (&["run", "--out", "study-01"], 3),
        (&["verify", "--out", "../../study-01"], 2),
        (&["run", "--out", "../outside"], 2),
        (&["doctor", "--out", "study-01"], 2),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_veil-pivot"))
            .args(args)
            .output()?;
        assert_eq!(output.status.code(), Some(code), "{args:?}");
        assert_eq!(output.stdout.is_empty(), code != 0, "{args:?}");
    }
    Ok(())
}

#[test]
fn plan_formats_match_recorded_output() -> std::io::Result<()> {
    let checks = [
        (
            "json",
            "e3a5f8c459f22017c8545b6262efeb03bc90669d7f2c6cdf185e1b791e137837",
        ),
        (
            "md",
            "a7bba73cf4b5e9c3529592360917bb1e89e16cf836054bc06f008f9a70330a29",
        ),
    ];
    for (format, expected) in checks {
        let output = Command::new(env!("CARGO_BIN_EXE_veil-pivot"))
            .args(["plan", "--format", format])
            .output()?;
        assert!(output.status.success());
        assert_eq!(
            pivot_evidence::wire::hex(&pivot_evidence::reconcile::sha256(&output.stdout)),
            expected
        );
    }
    Ok(())
}
