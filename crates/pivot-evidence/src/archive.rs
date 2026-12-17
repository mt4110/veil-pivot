//! Offline archive verification against a caller-supplied trusted build.

use crate::{
    reconcile::{read_trials, sha256},
    report,
    wire::{TRIALS_PER_RUN, hex, is_hex},
};
use serde::{Deserialize, Serialize};
use std::io::{self, Cursor};

/// The exact permitted archive names and their byte limits.
pub const FILES: [(&str, usize); 5] = [
    ("trials.jsonl", TRIALS_PER_RUN * 4096),
    ("report.json", 8 * 1024 * 1024),
    ("report.md", 2 * 1024 * 1024),
    ("manifest.json", 8192),
    ("COMPLETE", 65),
];

/// Build identifiers derived from trusted local inputs, not from the result directory.
#[allow(missing_docs)]
pub struct TrustedBuild<'a> {
    pub arch: &'a str,
    pub cli_sha256: &'a str,
    pub image_id: &'a str,
    pub compose_sha256: &'a str,
}

/// Allowlisted local build record.
#[allow(missing_docs)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Image {
    pub arch: String,
    pub image_id: String,
    pub tar_sha256: String,
}

/// Embedded image allowlist.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageLock {
    version: u8,
    images: Vec<Image>,
}
impl ImageLock {
    /// Read the entire allowlist and reject ambiguity or malformed entries.
    pub fn load(bytes: &[u8]) -> io::Result<Self> {
        let lock: Self = serde_json::from_slice(bytes)?;
        if lock.version != 1
            || lock.images.len() > 2
            || lock.images.iter().enumerate().any(|(i, e)| {
                !matches!(e.arch.as_str(), "amd64" | "arm64")
                    || !is_hex(&e.image_id, 64)
                    || !is_hex(&e.tar_sha256, 64)
                    || lock.images[..i].iter().any(|other| other.arch == e.arch)
            })
        {
            return Err(invalid("invalid_image_lock"));
        }
        Ok(lock)
    }

    /// Select an image by its architecture.
    pub fn image(&self, arch: &str) -> Option<&Image> {
        self.images.iter().find(|i| i.arch == arch)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    v: u8,
    run: String,
    contract: String,
    arch: String,
    cli_sha256: String,
    image_id: String,
    compose_sha256: String,
    guards: Guards,
    rows: usize,
    files: [Digest; 3],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Guards {
    host: bool,
    config: bool,
    created: bool,
    inside: bool,
    running: bool,
    #[serde(rename = "final")]
    final_check: bool,
    cleanup: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Digest {
    name: String,
    bytes: usize,
    sha256: String,
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// The seven checks the supervisor must record before preparing final output.
#[allow(missing_docs)]
pub struct CompletedChecks {
    pub host: bool,
    pub config: bool,
    pub created: bool,
    pub inside: bool,
    pub running: bool,
    pub final_check: bool,
    pub cleanup: bool,
}

/// Prepare the exact five files for a successfully supervised run.
/// The caller must obtain every check from the corresponding real guard.
pub fn prepare(
    build: &TrustedBuild<'_>,
    run: &str,
    checks: CompletedChecks,
    rows: &[crate::wire::Trial],
) -> io::Result<[Vec<u8>; 5]> {
    if ![
        checks.host,
        checks.config,
        checks.created,
        checks.inside,
        checks.running,
        checks.final_check,
        checks.cleanup,
    ]
    .into_iter()
    .all(|v| v)
    {
        return Err(invalid("incomplete_guards"));
    }
    let (json, md) = report::render(run, rows)?;
    let mut trials = Vec::new();
    for row in rows {
        crate::wire::write_frame(&mut trials, row)?;
    }
    let mut output = [trials, json, md.into_bytes(), Vec::new(), Vec::new()];
    let files = std::array::from_fn(|i| Digest {
        name: FILES[i].0.into(),
        bytes: output[i].len(),
        sha256: hex(&sha256(&output[i])),
    });
    let manifest = Manifest {
        v: 1,
        run: run.into(),
        contract: "pivot-v1".into(),
        arch: build.arch.into(),
        cli_sha256: build.cli_sha256.into(),
        image_id: build.image_id.into(),
        compose_sha256: build.compose_sha256.into(),
        guards: Guards {
            host: checks.host,
            config: checks.config,
            created: checks.created,
            inside: checks.inside,
            running: checks.running,
            final_check: checks.final_check,
            cleanup: checks.cleanup,
        },
        rows: rows.len(),
        files,
    };
    output[3] = serde_json::to_vec(&manifest)?;
    output[3].push(b'\n');
    output[4] = format!("{}\n", hex(&sha256(&output[3]))).into_bytes();
    verify_bytes(build, output.each_ref().map(Vec::as_slice))?;
    Ok(output)
}

/// Compare recorded hashes, trusted build, fixed trial semantics and regenerated reports.
/// Reading directory entries and checking file descriptors is the caller's responsibility.
pub fn verify_bytes(build: &TrustedBuild<'_>, files: [&[u8]; 5]) -> io::Result<()> {
    let [trials, json, markdown, manifest, complete] = files;
    if FILES
        .iter()
        .zip(files)
        .any(|((_, max), value)| value.len() > *max)
    {
        return Err(invalid("archive_size"));
    }
    if complete.len() != 65
        || !complete.ends_with(b"\n")
        || hex(&sha256(manifest)).as_bytes() != &complete[..64]
    {
        return Err(invalid("manifest_digest"));
    }
    let m: Manifest = serde_json::from_slice(manifest).map_err(|_| invalid("invalid_manifest"))?;
    let mut canonical = serde_json::to_vec(&m)?;
    canonical.push(b'\n');
    if manifest != canonical
        || m.v != 1
        || m.contract != "pivot-v1"
        || m.arch != build.arch
        || !matches!(m.arch.as_str(), "amd64" | "arm64")
        || m.rows != TRIALS_PER_RUN
        || m.cli_sha256 != build.cli_sha256
        || m.image_id != build.image_id
        || m.compose_sha256 != build.compose_sha256
        || ![&m.cli_sha256, &m.image_id, &m.compose_sha256]
            .into_iter()
            .all(|s| is_hex(s, 64))
        || ![
            m.guards.host,
            m.guards.config,
            m.guards.created,
            m.guards.inside,
            m.guards.running,
            m.guards.final_check,
            m.guards.cleanup,
        ]
        .into_iter()
        .all(|g| g)
    {
        return Err(invalid("manifest_or_build_mismatch"));
    }
    for (idx, digest) in m.files.iter().enumerate() {
        if digest.name != FILES[idx].0
            || digest.bytes != files[idx].len()
            || digest.sha256 != hex(&sha256(files[idx]))
        {
            return Err(invalid("file_digest"));
        }
    }
    let rows = read_trials(&mut Cursor::new(trials), &m.run)?;
    // The committed trial representation is canonical even when decoded from a permissive buffer.
    let mut cursor = Cursor::new(trials);
    for row in &rows {
        let mut expected = Vec::new();
        crate::wire::write_frame(&mut expected, row)?;
        if !cursor
            .get_ref()
            .get(cursor.position() as usize..)
            .is_some_and(|suffix| suffix.starts_with(&expected))
        {
            return Err(invalid("noncanonical_trial"));
        }
        cursor.set_position(cursor.position() + expected.len() as u64);
    }
    let (expected_json, expected_md) = report::render(&m.run, &rows)?;
    if json != expected_json || markdown != expected_md.as_bytes() {
        return Err(invalid("regenerated_report_mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reconcile::tests::{ID, fake_stream};

    #[test]
    fn malformed_manifest_with_matching_marker_is_invalid_data() -> io::Result<()> {
        let build = TrustedBuild {
            arch: "amd64",
            cli_sha256: "",
            image_id: "",
            compose_sha256: "",
        };
        for manifest in [b"{".as_slice(), b"[]", b"{\0}"] {
            let marker = format!("{}\n", hex(&sha256(manifest)));
            let error = verify_bytes(&build, [b"", b"", b"", manifest, marker.as_bytes()])
                .err()
                .ok_or_else(|| io::Error::other("accepted malformed manifest"))?;
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(error.to_string(), "invalid_manifest");
        }
        Ok(())
    }

    #[test]
    fn verifies_bytes_and_rejects_rehashed_report() -> Result<(), Box<dyn std::error::Error>> {
        let digest = "0".repeat(64);
        let build = TrustedBuild {
            arch: "arm64",
            cli_sha256: &digest,
            image_id: &digest,
            compose_sha256: &digest,
        };
        let rows = fake_stream();
        let checks = |cleanup| CompletedChecks {
            host: true,
            config: true,
            created: true,
            inside: true,
            running: true,
            final_check: true,
            cleanup,
        };
        assert!(prepare(&build, ID, checks(false), &rows).is_err());
        let prepared = prepare(&build, ID, checks(true), &rows)?;
        verify_bytes(&build, prepared.each_ref().map(Vec::as_slice))?;
        let (json, md) = report::render(ID, &rows)?;
        let mut trials = Vec::new();
        for row in &rows {
            crate::wire::write_frame(&mut trials, row)?;
        }
        let build_manifest = |trials: &[u8], markdown: &[u8]| -> io::Result<(Vec<u8>, String)> {
            let files = std::array::from_fn(|i| {
                let b = [trials, json.as_slice(), markdown][i];
                Digest {
                    name: FILES[i].0.into(),
                    bytes: b.len(),
                    sha256: hex(&sha256(b)),
                }
            });
            let mut m = serde_json::to_vec(&Manifest {
                v: 1,
                run: ID.into(),
                contract: "pivot-v1".into(),
                arch: "arm64".into(),
                cli_sha256: digest.clone(),
                image_id: digest.clone(),
                compose_sha256: digest.clone(),
                guards: Guards {
                    host: true,
                    config: true,
                    created: true,
                    inside: true,
                    running: true,
                    final_check: true,
                    cleanup: true,
                },
                rows: TRIALS_PER_RUN,
                files,
            })?;
            m.push(b'\n');
            let marker = format!("{}\n", hex(&sha256(&m)));
            Ok((m, marker))
        };
        let (manifest, marker) = build_manifest(&trials, md.as_bytes())?;
        assert!(
            verify_bytes(
                &build,
                [&trials, &json, md.as_bytes(), &manifest, marker.as_bytes()]
            )
            .is_ok()
        );
        let bad = b"# replaced with a false claim\n";
        let (manifest, marker) = build_manifest(&trials, bad)?;
        assert!(verify_bytes(&build, [&trials, &json, bad, &manifest, marker.as_bytes()]).is_err());

        let mut tampered = rows[0].clone();
        tampered.receipt = !tampered.receipt;
        let mut modified = Vec::new();
        crate::wire::write_frame(&mut modified, &tampered)?;
        for row in &rows[1..] {
            crate::wire::write_frame(&mut modified, row)?;
        }
        let (manifest, marker) = build_manifest(&modified, md.as_bytes())?;
        let error = verify_bytes(
            &build,
            [
                &modified,
                &json,
                md.as_bytes(),
                &manifest,
                marker.as_bytes(),
            ],
        )
        .err()
        .ok_or("accepted rehashed trial with impossible receipt")?;
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "decision_mismatch");
        Ok(())
    }
}
