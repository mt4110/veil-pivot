//! Linux archive reader. Resolve only fixed names relative to verified directory descriptors.

use pivot_evidence::{
    archive::{FILES, ImageLock, TrustedBuild, verify_bytes},
    reconcile::sha256,
    wire::hex,
};
use rustix::{
    fd::OwnedFd,
    fs::{self, Mode, OFlags, ResolveFlags},
    process::geteuid,
};
use std::{
    fs::File,
    io::{self, Read},
};

const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

pub(crate) fn dir(parent: &OwnedFd, name: &str) -> io::Result<OwnedFd> {
    let fd = fs::openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE,
    )?;
    let st = fs::fstat(&fd)?;
    if st.st_uid != geteuid().as_raw() || st.st_mode & 0o7777 != 0o700 {
        return Err(invalid("invalid_directory_permissions"));
    }
    Ok(fd)
}

pub(crate) fn read_entry(dir: &OwnedFd, name: &str, limit: usize) -> io::Result<Vec<u8>> {
    let fd = fs::openat2(
        dir,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE,
    )?;
    let st = fs::fstat(&fd)?;
    if fs::FileType::from_raw_mode(st.st_mode) != fs::FileType::RegularFile
        || st.st_uid != geteuid().as_raw()
        || st.st_mode & 0o7777 != 0o600
        || st.st_nlink != 1
        || st.st_size < 0
        || st.st_size as u64 > limit as u64
    {
        return Err(invalid("invalid_archive_file"));
    }
    let mut bytes = Vec::with_capacity(st.st_size as usize);
    let file = File::from(fd);
    (&file).take(limit as u64 + 1).read_to_end(&mut bytes)?;
    let end = fs::fstat(&file)?;
    if bytes.len() != st.st_size as usize
        || end.st_size != st.st_size
        || end.st_mode != st.st_mode
        || end.st_uid != st.st_uid
        || end.st_nlink != st.st_nlink
        || (
            end.st_mtime,
            end.st_mtime_nsec,
            end.st_ctime,
            end.st_ctime_nsec,
        ) != (st.st_mtime, st.st_mtime_nsec, st.st_ctime, st.st_ctime_nsec)
    {
        return Err(invalid("archive_changed"));
    }
    Ok(bytes)
}

fn names(fd: &OwnedFd) -> io::Result<[bool; 5]> {
    let mut present = [false; 5];
    let reopened = dir(fd, ".")?;
    let mut buffer = [std::mem::MaybeUninit::uninit(); 4096];
    let mut entries = fs::RawDir::new(reopened, &mut buffer);
    while let Some(entry) = entries.next() {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        let index = FILES
            .iter()
            .position(|(expected, _)| expected.as_bytes() == name)
            .ok_or_else(|| invalid("unexpected_archive_entry"))?;
        if std::mem::replace(&mut present[index], true) {
            return Err(invalid("duplicate_archive_entry"));
        }
    }
    Ok(present)
}

pub(crate) enum Verdict {
    Consistent,
    Incomplete,
    Unregistered,
}

pub(crate) fn verify(id: &str) -> io::Result<Verdict> {
    let here = fs::open(
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let root = dir(&here, "out")?;
    let fd = dir(&root, id)?;
    let existing = names(&fd)?;
    if !existing[4] {
        return Ok(Verdict::Incomplete);
    }
    if !existing.into_iter().all(|p| p) {
        return Err(invalid("missing_archive_entry"));
    }
    let lock = ImageLock::load(include_bytes!("../../../lab/images.lock"))?;
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => return Ok(Verdict::Unregistered),
    };
    let Some(build) = lock.image(arch) else {
        return Ok(Verdict::Unregistered);
    };
    let cli = hex(&sha256(&std::fs::read("/proc/self/exe")?));
    let compose = hex(&sha256(include_bytes!("../../../lab/compose.yaml")));
    let trusted = TrustedBuild {
        arch,
        cli_sha256: &cli,
        image_id: &build.image_id,
        compose_sha256: &compose,
    };
    let mut data: [Vec<u8>; 5] = Default::default();
    for (target, (name, limit)) in data.iter_mut().zip(FILES) {
        *target = read_entry(&fd, name, limit)?;
    }
    if names(&fd)? != existing {
        return Err(invalid("archive_changed"));
    }
    verify_bytes(&trusted, data.each_ref().map(Vec::as_slice))?;
    Ok(Verdict::Consistent)
}
