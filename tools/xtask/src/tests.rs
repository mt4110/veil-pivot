use std::sync::LazyLock;

use super::*;

// Mutate copies of Cargo's real declarations, never the files on disk.
fn baseline() -> Result<Metadata, String> {
    static BASELINE: LazyLock<Result<Metadata, String>> = LazyLock::new(|| {
        let data = metadata()?;
        check(&data)?;
        Ok(data)
    });
    BASELINE.clone()
}

fn rejects(name: &str, edit: impl FnOnce(&mut Package)) -> Result<(), String> {
    let mut data = baseline()?;
    let member = data
        .packages
        .iter_mut()
        .find(|p| p.name == name)
        .ok_or(name)?;
    edit(member);
    assert!(check(&data).is_err(), "accepted modified {name}");
    Ok(())
}

fn rejects_edge(from: &str, to: &str, edit: impl FnOnce(&mut Dependency)) -> Result<(), String> {
    rejects(from, |package| {
        if let Some(dep) = package.dependencies.iter_mut().find(|dep| dep.name == to) {
            edit(dep);
        }
    })
}

#[test]
fn fixed_local_members_only() -> Result<(), String> {
    let mut data = baseline()?;
    data.workspace_members.push("new-member".into());
    data.packages.push(data.packages[0].clone());
    assert!(check(&data).is_err());
    rejects("pivot-core", |p| p.id.push_str("-other"))?;
    rejects("xtask", |p| {
        p.manifest_path = "crates/xtask/Cargo.toml".into()
    })?;
    rejects("pivot-worker", |p| p.publish = None)?;
    for kind in ["custom-build", "proc-macro"] {
        rejects("xtask", |p| {
            p.targets.push(Target {
                kind: vec![kind.into()],
            })
        })?;
    }
    Ok(())
}

#[test]
fn exact_edges_even_for_inactive_targets() -> Result<(), String> {
    let dep = baseline()?
        .packages
        .into_iter()
        .find(|p| p.name == "xtask")
        .and_then(|p| p.dependencies.into_iter().find(|d| d.name == "serde"))
        .ok_or("missing serde")?;
    rejects("pivot-core", |p| p.dependencies.push(dep.clone()))?;
    rejects("xtask", |p| p.dependencies.push(dep))?;
    rejects("veil-pivot", |p| p.dependencies.clear())?;
    rejects_edge("pivot-worker", "rustix", |d| d.target = None)?;
    rejects_edge("veil-pivot", "rustix", |d| {
        d.features.insert("pipe".into());
    })?;
    rejects_edge("xtask", "serde", |d| d.rename = Some("other".into()))?;
    for kind in ["dev", "build"] {
        rejects_edge("xtask", "serde", |d| d.kind = Some(kind.into()))?;
    }
    Ok(())
}

#[test]
fn only_declared_sources() -> Result<(), String> {
    rejects("serde", |p| p.source = None)?;
    rejects("serde_core", |p| p.source = Some("git+other".into()))?;
    rejects_edge("pivot-worker", "pivot-core", |d| {
        d.path = Some("elsewhere".into())
    })?;
    rejects_edge("xtask", "serde", |d| d.source = Some("git+other".into()))?;
    rejects_edge("xtask", "serde", |d| {
        d.source = None;
        d.path = Some("elsewhere".into());
    })
}

#[test]
fn host_features_stay_on_the_cli_edge() -> Result<(), String> {
    rejects_edge("pivot-worker", "pivot-evidence", |d| {
        d.features.insert("host".into());
    })?;
    rejects_edge("pivot-worker", "pivot-evidence", |d| {
        d.uses_default_features = true
    })?;
    rejects_edge("veil-pivot", "pivot-evidence", |d| d.features.clear())?;
    rejects_edge("pivot-evidence", "sha2", |d| d.optional = false)?;
    rejects("pivot-evidence", |p| {
        p.features.insert("default".into(), vec!["host".into()]);
    })
}
