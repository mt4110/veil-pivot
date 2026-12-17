//! Check declarations for every target, including dependencies inactive on this host.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use serde::Deserialize;

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
const LINUX: &str = r#"cfg(target_os = "linux")"#;
const MEMBERS: &[(&str, &[&str])] = &[
    ("pivot-core", &[]),
    (
        "pivot-evidence",
        &["pivot-core", "serde", "serde_json", "sha2"],
    ),
    (
        "pivot-worker",
        &["pivot-core", "pivot-evidence", "sha2", "rustix", "libc"],
    ),
    (
        "veil-pivot",
        &["pivot-evidence", "rustix", "libc", "serde_json"],
    ),
    ("xtask", &["serde", "serde_json"]),
];

#[derive(Clone, Deserialize)]
struct Metadata {
    workspace_root: PathBuf,
    workspace_members: Vec<String>,
    packages: Vec<Package>,
}

#[derive(Clone, Deserialize)]
struct Package {
    id: String,
    name: String,
    manifest_path: PathBuf,
    source: Option<String>,
    publish: Option<Vec<String>>,
    targets: Vec<Target>,
    features: BTreeMap<String, Vec<String>>,
    dependencies: Vec<Dependency>,
}

#[derive(Clone, Deserialize)]
struct Target {
    kind: Vec<String>,
}

#[derive(Clone, Deserialize)]
struct Dependency {
    name: String,
    source: Option<String>,
    registry: Option<String>,
    path: Option<PathBuf>,
    rename: Option<String>,
    kind: Option<String>,
    target: Option<String>,
    optional: bool,
    uses_default_features: bool,
    features: BTreeSet<String>,
}

fn metadata() -> Result<Metadata, String> {
    let output = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
        .args(["metadata", "--format-version=1", "--locked", "--offline"])
        .output()
        .map_err(|err| format!("cannot start cargo metadata: {err}"))?;
    if !output.status.success() {
        return Err(format!("cargo metadata failed ({})", output.status));
    }
    serde_json::from_slice(&output.stdout).map_err(|err| format!("invalid Cargo metadata: {err}"))
}

fn member_dir(root: &Path, name: &str) -> PathBuf {
    root.join(if name == "xtask" { "tools" } else { "crates" })
        .join(name)
}

fn valid_dependency(root: &Path, from: &str, dep: &Dependency) -> bool {
    let to = dep.name.as_str();
    let source_ok = match to {
        "pivot-core" | "pivot-evidence" => {
            dep.source.is_none() && dep.path.as_ref() == Some(&member_dir(root, to))
        }
        _ => dep.source.as_deref() == Some(CRATES_IO) && dep.path.is_none(),
    };
    let features: &[&str] = match (from, to) {
        ("veil-pivot", "pivot-evidence") => &["host"],
        (_, "serde") => &["std", "derive"],
        (_, "serde_json") => &["std"],
        ("pivot-worker", "rustix") => &["std", "event", "fs", "process", "time", "pipe"],
        ("veil-pivot", "rustix") => &["std", "event", "fs", "process", "time", "rand"],
        _ => &[],
    };
    source_ok
        && dep.registry.is_none()
        && dep.rename.is_none()
        && dep.kind.is_none()
        && dep.target.as_deref()
            == (matches!(to, "rustix" | "libc") || (from == "veil-pivot" && to == "serde_json"))
                .then_some(LINUX)
        && dep.optional == (from == "pivot-evidence" && to == "sha2")
        && dep.uses_default_features == (to == "pivot-core")
        && dep.features.len() == features.len()
        && features.iter().all(|name| dep.features.contains(*name))
}

fn check(metadata: &Metadata) -> Result<(), String> {
    let root = &metadata.workspace_root;
    let mut members: BTreeSet<_> = metadata.workspace_members.iter().collect();
    if metadata.workspace_members.len() != MEMBERS.len() {
        return Err("unexpected workspace membership".into());
    }
    // A registry declaration alone does not rule out a local or Git patch.
    for package in &metadata.packages {
        if !members.contains(&package.id) && package.source.as_deref() != Some(CRATES_IO) {
            return Err(format!("{}: resolved outside crates.io", package.name));
        }
    }
    for &(name, dependencies) in MEMBERS {
        let package = metadata
            .packages
            .iter()
            .find(|p| p.name == name && members.contains(&p.id))
            .ok_or_else(|| format!("missing workspace member {name}"))?;
        if !members.remove(&package.id)
            || package.source.is_some()
            || package.manifest_path != member_dir(root, name).join("Cargo.toml")
        {
            return Err(format!(
                "{name}: unexpected workspace member or manifest path"
            ));
        }
        if !matches!(&package.publish, Some(registries) if registries.is_empty()) {
            return Err(format!("{name}: publish must be false"));
        }
        for kind in package.targets.iter().flat_map(|target| &target.kind) {
            if matches!(kind.as_str(), "custom-build" | "proc-macro") {
                return Err(format!("{name}: forbidden {kind} target"));
            }
        }
        let expected_features = if name == "pivot-evidence" {
            BTreeMap::from([
                ("default".into(), vec![]),
                ("host".into(), vec!["dep:sha2".into()]),
            ])
        } else {
            BTreeMap::new()
        };
        if package.features != expected_features {
            return Err(format!("{name}: unexpected feature definitions"));
        }
        let mut required: BTreeSet<_> = dependencies.iter().copied().collect();
        for dep in &package.dependencies {
            if !required.remove(dep.name.as_str()) || !valid_dependency(root, name, dep) {
                return Err(format!(
                    "{name} -> {}: unexpected dependency or settings",
                    dep.name
                ));
            }
        }
        if let Some(missing) = required.first() {
            return Err(format!("{name}: missing dependency {missing}"));
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    if !env::args_os().skip(1).eq(["check-architecture"]) {
        eprintln!("usage: cargo xtask check-architecture");
        return ExitCode::from(2);
    }
    match metadata().and_then(|data| check(&data)) {
        Ok(()) => {
            println!("Workspace architecture check passed.");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Architecture check failed: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;
