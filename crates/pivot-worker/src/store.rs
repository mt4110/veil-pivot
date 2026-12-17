//! Immutable synthetic storage. Each slot supplies three dedicated directory descriptors.

use pivot_core::types::{Head, Version};
use pivot_evidence::wire::{Backup, Object, hex};
use rustix::{
    fd::OwnedFd,
    fs::{self, FileType, Mode, OFlags, ResolveFlags},
};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Write},
};

const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_XDEV)
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);
const KEYS: [&str; 3] = ["o0", "o1", "o2"];
const ORIGINALS: [&[u8]; 3] = [
    b"veil-pivot/v1/o0/original\n",
    b"veil-pivot/v1/o1/original\n",
    b"veil-pivot/v1/o2/original\n",
];
const ALTERNATES: [Option<&[u8]>; 3] = [
    None,
    Some(b"veil-pivot/v1/o1/alternate\n"),
    Some(b"veil-pivot/v1/o2/alternate\n"),
];
const DIGESTS: [[&str; 3]; 2] = [
    [
        "df7e918b09bedb1ca07a37f94cfc7abc01583b54f14c2588735124ae79bb0caa",
        "fd0dd8da1f530fe21151d1ac4bd2e53263619a82dc41c29b16a6bc8907450e61",
        "69a34ea6c5d1a4ea98d8e7fe1b04354e18da39826c7f49ab3bdf97177d4879c2",
    ],
    [
        "",
        "79ebb6c38a4000388efaa678e924879882d0600ea9bcff3ffffaf9781503b193",
        "3d72acb473f4fdaf700ee97250065ecd541dbd2a912ebe0f894b77ca8d93a1c7",
    ],
];

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

struct Identity {
    inode: u64,
    device: u64,
    owner: u32,
}
struct Readback {
    bytes: [u8; 64],
    len: usize,
    view: Object,
}

pub(crate) fn doctor(vault: OwnedFd, data: OwnedFd, restore: OwnedFd) -> io::Result<()> {
    for fd in [&vault, &data, &restore] {
        check_entries(fd, [false; 3])?;
    }
    let id = create(&vault, 0, ORIGINALS[0])?;
    read_object(&vault, 0, &id, "v0", false)?;
    check_entries(&vault, [true, false, false])
}

fn create(dir: &OwnedFd, key: usize, content: &[u8]) -> io::Result<Identity> {
    let file = fs::openat2(
        dir,
        KEYS[key],
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::RUSR,
        RESOLVE,
    )?;
    let mut file = File::from(file);
    let st = fs::fstat(&file)?;
    let d = fs::fstat(dir)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_mode & 0o7777 != 0o400
        || st.st_nlink != 1
        || st.st_uid != d.st_uid
        || st.st_dev != d.st_dev
        || st.st_size != 0
        || content.len() > 64
    {
        return Err(invalid("invalid_new_object"));
    }
    file.write_all(content)?;
    Ok(Identity {
        inode: st.st_ino,
        device: st.st_dev,
        owner: st.st_uid,
    })
}

fn read_object(
    dir: &OwnedFd,
    key: usize,
    id: &Identity,
    version: &str,
    alternate: bool,
) -> io::Result<Readback> {
    let file = fs::openat2(
        dir,
        KEYS[key],
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE,
    )?;
    let mut file = File::from(file);
    let st = fs::fstat(&file)?;
    let expected = if alternate {
        ALTERNATES[key].ok_or_else(|| invalid("invalid_key"))?
    } else {
        ORIGINALS[key]
    };
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_mode & 0o7777 != 0o400
        || st.st_nlink != 1
        || st.st_uid != id.owner
        || st.st_dev != id.device
        || st.st_ino != id.inode
        || st.st_size != expected.len() as i64
    {
        return Err(invalid("invalid_object_metadata"));
    }
    let mut bytes = [0u8; 64];
    file.read_exact(&mut bytes[..expected.len()])?;
    if file.read(&mut [0u8; 1])? != 0 || &bytes[..expected.len()] != expected {
        return Err(invalid("unexpected_object_contents"));
    }
    let sha256 = hex(&Sha256::digest(&bytes[..expected.len()]));
    if sha256 != DIGESTS[usize::from(alternate)][key] {
        return Err(invalid("object_digest"));
    }
    Ok(Readback {
        bytes,
        len: expected.len(),
        view: Object {
            key: KEYS[key].into(),
            version: version.into(),
            len: expected.len() as u8,
            sha256,
        },
    })
}

fn check_entries(dir: &OwnedFd, expected: [bool; 3]) -> io::Result<()> {
    let mut seen = [false; 3];
    let reopened = fs::openat2(
        dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE,
    )?;
    let mut buffer = [std::mem::MaybeUninit::uninit(); 4096];
    let mut entries = fs::RawDir::new(reopened, &mut buffer);
    while let Some(entry) = entries.next() {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        let i = KEYS
            .iter()
            .position(|k| k.as_bytes() == name)
            .ok_or_else(|| invalid("unexpected_storage_entry"))?;
        if std::mem::replace(&mut seen[i], true) {
            return Err(invalid("duplicate_storage_entry"));
        }
    }
    if seen != expected {
        return Err(invalid("storage_entry_mismatch"));
    }
    Ok(())
}

/// Object state for one isolated slot. Retiring an object changes only logical visibility.
pub(crate) struct Store {
    vault: OwnedFd,
    data: OwnedFd,
    restore: OwnedFd,
    originals: [Identity; 3],
    alternates: [Option<Identity>; 3],
    before: Vec<Object>,
}

impl Store {
    /// Requires prevalidated, distinct and empty directory descriptors from the lab guard.
    pub(crate) fn initialize(vault: OwnedFd, data: OwnedFd, restore: OwnedFd) -> io::Result<Self> {
        for fd in [&vault, &data, &restore] {
            check_entries(fd, [false; 3])?;
        }
        let [a, b, c] = ORIGINALS;
        let originals = [
            create(&vault, 0, a)?,
            create(&vault, 1, b)?,
            create(&vault, 2, c)?,
        ];
        let before = originals
            .iter()
            .enumerate()
            .map(|(key, id)| read_object(&vault, key, id, "v0", false).map(|r| r.view))
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self {
            vault,
            data,
            restore,
            originals,
            alternates: [None, None, None],
            before,
        })
    }

    /// Stage an allowed new synthetic version. There is no overwrite or unlink operation.
    pub(crate) fn register_alternate(&mut self, key: usize) -> io::Result<()> {
        let content = ALTERNATES
            .get(key)
            .copied()
            .flatten()
            .ok_or_else(|| invalid("invalid_alternate_key"))?;
        self.alternates[key] = Some(create(&self.data, key, content)?);
        Ok(())
    }

    /// Re-read the views, then create a recovery copy only when all originals are selectable.
    pub(crate) fn measure(self, versions: &[Version; 3]) -> io::Result<Backup> {
        check_entries(&self.vault, [true; 3])?;
        check_entries(&self.data, self.alternates.each_ref().map(Option::is_some))?;
        check_entries(&self.restore, [false; 3])?;
        let all_available = versions.iter().all(|v| v.original_available);
        let mut evidence = Backup {
            before: self.before,
            ..Backup::default()
        };
        for (key, version) in versions.iter().enumerate() {
            match version.head {
                Head::Absent => {}
                Head::Original => evidence
                    .head
                    .push(read_object(&self.vault, key, &self.originals[key], "v0", false)?.view),
                Head::Alternate => {
                    let id = self.alternates[key]
                        .as_ref()
                        .ok_or_else(|| invalid("missing_alternate"))?;
                    evidence
                        .head
                        .push(read_object(&self.data, key, id, "v1", true)?.view);
                }
            }
            if version.original_available {
                let original = read_object(&self.vault, key, &self.originals[key], "v0", false)?;
                if all_available {
                    let copy = create(&self.restore, key, &original.bytes[..original.len])?;
                    evidence
                        .restored
                        .push(read_object(&self.restore, key, &copy, "copy", false)?.view);
                }
                evidence.available.push(original.view);
            }
        }
        check_entries(&self.restore, [all_available; 3])?;
        Ok(evidence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_fixture_hashes_and_lengths() {
        for (idx, bytes) in ORIGINALS.into_iter().enumerate() {
            assert_eq!(bytes.len(), 26);
            assert_eq!(hex(&Sha256::digest(bytes)), DIGESTS[0][idx]);
        }
        for (idx, bytes) in ALTERNATES
            .into_iter()
            .enumerate()
            .filter_map(|(i, b)| b.map(|v| (i, v)))
        {
            assert_eq!(bytes.len(), 27);
            assert_eq!(hex(&Sha256::digest(bytes)), DIGESTS[1][idx]);
        }
    }

    #[test]
    fn readback_rejects_symbolic_and_multiple_links() -> io::Result<()> {
        use std::os::unix::fs::{DirBuilderExt, symlink};
        let scratch = std::env::temp_dir().join(format!(
            "veil-pivot-links-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_nanos()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&scratch)?;
        let dir = fs::open(
            &scratch,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        // Keep the target inside the same directory, so the symlink rule is
        // tested independently of the path traversal and mount constraints.
        let id = create(&dir, 1, ORIGINALS[1])?;
        read_object(&dir, 1, &id, "v0", false)?;
        symlink("o1", scratch.join("o0"))?;
        assert_eq!(
            read_object(&dir, 0, &id, "v0", false)
                .err()
                .and_then(|error| error.raw_os_error()),
            Some(libc::ELOOP)
        );
        std::fs::hard_link(scratch.join("o1"), scratch.join("o2"))?;
        let error = read_object(&dir, 1, &id, "v0", false)
            .err()
            .ok_or_else(|| invalid("accepted_multiple_links"))?;
        assert_eq!(error.to_string(), "invalid_object_metadata");
        assert_eq!(std::fs::read(scratch.join("o1"))?, ORIGINALS[1]);
        Ok(())
    }

    #[test]
    fn protected_originals_and_unavailable_originals() -> io::Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let scratch = std::env::temp_dir().join(format!(
            "veil-pivot-store-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_nanos()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&scratch)?;
        for retained in [true, false] {
            let case = scratch.join(if retained { "protected" } else { "unavailable" });
            std::fs::DirBuilder::new().mode(0o700).create(&case)?;
            let dir = |name: &str| -> io::Result<OwnedFd> {
                let path = case.join(name);
                std::fs::DirBuilder::new().mode(0o700).create(&path)?;
                Ok(fs::open(
                    &path,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )?)
            };
            let mut store = Store::initialize(dir("vault")?, dir("data")?, dir("restore")?)?;
            assert!(store.register_alternate(0).is_err());
            store.register_alternate(1)?;
            store.register_alternate(2)?;
            assert!(store.register_alternate(2).is_err());
            let alternate = Version {
                head: Head::Alternate,
                original_available: retained,
            };
            let first = if retained {
                Version::INITIAL
            } else {
                Version {
                    head: Head::Absent,
                    original_available: false,
                }
            };
            let result = store.measure(&[first, alternate, alternate])?;
            assert_eq!(result.head.len(), if retained { 3 } else { 2 });
            assert_eq!(result.available.len(), if retained { 3 } else { 0 });
            assert_eq!(result.restored.len(), if retained { 3 } else { 0 });
            assert_eq!(std::fs::read(case.join("vault/o1"))?, ORIGINALS[1]);
        }
        Ok(())
    }
}
