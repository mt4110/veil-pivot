//! Exclusive archive writes. This module only accepts an already completed run.

use crate::supervise::{Failure, Result, err};
use pivot_evidence::{
    archive::{self, CompletedChecks, FILES, TrustedBuild},
    wire::Trial,
};
use rustix::{
    fd::OwnedFd,
    fs::{self, Mode, OFlags, ResolveFlags},
};
use std::{
    fs::File,
    io::{self, Write},
};

fn create_file(parent: &OwnedFd, name: &str, bytes: &[u8]) -> io::Result<()> {
    let flags = ResolveFlags::BENEATH
        | ResolveFlags::NO_SYMLINKS
        | ResolveFlags::NO_MAGICLINKS
        | ResolveFlags::NO_XDEV;
    let fd = fs::openat2(
        parent,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
        flags,
    )?;
    let file = File::from(fd);
    fs::fchmod(&file, Mode::RUSR | Mode::WUSR)?;
    (&file).write_all(bytes)?;
    file.sync_all()
}

pub(crate) struct Reserved {
    root: OwnedFd,
    dir: OwnedFd,
}

pub(crate) fn reserve(id: &str) -> io::Result<Reserved> {
    if !crate::cli::valid_id(id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid_output_id",
        ));
    }
    let parent = fs::open(
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mode = Mode::RUSR | Mode::WUSR | Mode::XUSR;
    match fs::mkdirat(&parent, "out", mode) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(error) => return Err(error.into()),
    }
    let root = crate::verify::dir(&parent, "out")?;
    fs::mkdirat(&root, id, mode)?;
    let dir = crate::verify::dir(&root, id)?;
    Ok(Reserved { root, dir })
}

pub(crate) fn finish(
    reserved: Reserved,
    build: &TrustedBuild<'_>,
    checks: CompletedChecks,
    run: &str,
    rows: &[Trial],
    deadline: impl Fn() -> Result<()>,
) -> Result<()> {
    let files = archive::prepare(build, run, checks, rows).map_err(publish_failure)?;
    let Reserved { root, dir } = reserved;
    for i in 0..4 {
        deadline()?;
        create_file(&dir, FILES[i].0, &files[i]).map_err(publish_failure)?;
    }
    fs::fsync(&dir)
        .map_err(io::Error::from)
        .map_err(publish_failure)?;
    let mut stored: [Vec<u8>; 4] = Default::default();
    for (bytes, (name, max)) in stored.iter_mut().zip(FILES) {
        deadline()?;
        *bytes = crate::verify::read_entry(&dir, name, max).map_err(publish_failure)?;
    }
    archive::verify_bytes(
        build,
        [&stored[0], &stored[1], &stored[2], &stored[3], &files[4]],
    )
    .map_err(publish_failure)?;
    commit(deadline, || {
        create_file(&dir, FILES[4].0, &files[4])?;
        fs::fsync(&dir)?;
        fs::fsync(&root)?;
        Ok(())
    })
}

fn publish_failure(error: io::Error) -> Failure {
    crate::cli::report_audit(&error);
    if error.kind() == io::ErrorKind::InvalidData {
        err(6, "report_verification_failed")
    } else {
        err(5, "report_publish_failed")
    }
}

fn commit(check: impl Fn() -> Result<()>, sync: impl FnOnce() -> io::Result<()>) -> Result<()> {
    check()?;
    // Once COMPLETE may be visible, finish both directory syncs even if
    // interrupted. A failed sync leaves the marker's durability unknown.
    sync().map_err(|_| err(5, "durability_unknown"))?;
    check()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn commit_checks_before_and_after_sync_and_preserves_failures() {
        for code in [4, 130, 143] {
            let stopped = || Err(err(code, "stopped"));
            let synced = Cell::new(false);
            let sync = || {
                synced.set(true);
                Ok(())
            };
            assert_eq!(commit(stopped, sync).err().map(|f| f.code), Some(code));
            assert!(!synced.get());
            let after = || if synced.get() { stopped() } else { Ok(()) };
            assert_eq!(commit(after, sync).err().map(|f| f.code), Some(code));
            assert!(synced.get());
        }
        assert!(matches!(
            commit(|| Ok(()), || Err(io::Error::other("sync"))),
            Err(Failure {
                code: 5,
                reason: "durability_unknown"
            })
        ));
    }
}
