//! Read-only checks that precede installation of the worker's isolation filters.

use rustix::{
    fd::OwnedFd,
    fs::{self as rfs, Mode, OFlags, StatVfsMountFlags},
    process,
};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{self, Read},
};

fn condition(passed: bool, reason: &'static str) -> io::Result<()> {
    if passed {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::PermissionDenied, reason))
    }
}

fn read(path: &str) -> io::Result<String> {
    let mut data = String::new();
    File::open(path)?.take(65537).read_to_string(&mut data)?;
    condition(data.len() <= 65536, "oversized_kernel_state")?;
    Ok(data)
}

pub(crate) fn status_ok(status: &str) -> bool {
    let check = |label: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(label))
            .map(str::trim)
    };
    ["Uid:", "Gid:"]
        .into_iter()
        .all(|p| check(p).is_some_and(|v| v.split_ascii_whitespace().eq(["65532"; 4])))
        && check("Groups:").is_some_and(|v| v.split_ascii_whitespace().all(|g| g == "65532"))
        && ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"]
            .into_iter()
            .all(|p| check(p).is_some_and(|v| !v.is_empty() && v.bytes().all(|ch| ch == b'0')))
        && check("NoNewPrivs:") == Some("1")
        && check("Seccomp:") == Some("2")
}

// The fixed none-network profile has no IPv4 main-table routes. Check
// every FIB leaf too, including local addresses and other routing tables.
fn ipv4_ok(routes: &str, tree: &str) -> bool {
    let mut lines = routes.lines();
    if !lines.next().is_some_and(|l| {
        l.split_ascii_whitespace().eq([
            "Iface",
            "Destination",
            "Gateway",
            "Flags",
            "RefCnt",
            "Use",
            "Metric",
            "Mask",
            "MTU",
            "Window",
            "IRTT",
        ])
    }) || lines.next().is_some()
    {
        return false;
    }
    let mut local = false;
    let mut leaf = None;
    let mut found = false;
    for line in tree.lines().map(str::trim) {
        if line == "Main:" || line == "Local:" || line.starts_with("+-- ") {
            local |= line == "Local:";
            leaf = None;
        } else if let Some(ip) = line.strip_prefix("|-- ") {
            if !matches!(ip, "127.0.0.0" | "127.0.0.1" | "127.255.255.255") {
                return false;
            }
            leaf = Some(ip);
        } else {
            match (leaf, line) {
                (Some("127.0.0.1"), "/32 host LOCAL") => found |= local,
                (Some("127.0.0.0"), "/8 host LOCAL")
                | (Some("127.255.255.255"), "/32 link BROADCAST") => {}
                _ => return false,
            }
        }
    }
    found
}

fn ipv6_ok(routes: &str, addresses: &str) -> bool {
    const ZERO: &str = "00000000000000000000000000000000";
    const ONE: &str = "00000000000000000000000000000001";
    addresses.lines().all(|l| {
        matches!(
            l.split_ascii_whitespace().collect::<Vec<_>>().as_slice(),
            [ONE, _, "80", _, _, "lo"]
        )
    }) && routes.lines().all(|l| {
        matches!(
            l.split_ascii_whitespace().collect::<Vec<_>>().as_slice(),
            [ONE, "80", ZERO, "00", ZERO, _, _, _, "80200001", "lo"]
            // Kernel unreachable sentinel, not a forwarding default.
            | [ZERO, "00", ZERO, "00", ZERO, "ffffffff", _, _, "00200200", "lo"]
        )
    })
}

fn loopback_only() -> io::Result<bool> {
    let interfaces = read("/proc/self/net/dev")?;
    let routes = read("/proc/self/net/route")?;
    let tree = read("/proc/self/net/fib_trie")?;
    let v6 = read("/proc/self/net/ipv6_route")?;
    let addresses = read("/proc/self/net/if_inet6")?;
    if addresses.is_empty() && read("/proc/sys/net/ipv6/conf/lo/disable_ipv6")?.trim() != "1" {
        return Ok(false);
    }
    Ok(interfaces
        .lines()
        .skip(2)
        .map(|l| l.split_once(':').map(|(n, _)| n.trim()))
        .eq([Some("lo")])
        && ipv4_ok(&routes, &tree)
        && ipv6_ok(&v6, &addresses))
}

fn mount_id(dir: &OwnedFd) -> io::Result<u64> {
    let mask = rfs::StatxFlags::MNT_ID;
    let stat = rfs::statx(dir, "", rfs::AtFlags::EMPTY_PATH, mask)?;
    condition(stat.stx_mask & mask.bits() != 0, "missing_mount_id")?;
    Ok(stat.stx_mnt_id)
}

fn mounts_ok(mounts: &str, root: u64, lab: u64) -> bool {
    let mut paths = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for line in mounts.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            return false;
        };
        let fields: Vec<_> = before.split_ascii_whitespace().collect();
        let [id, parent, _, source, path, flags, ..] = fields.as_slice() else {
            return false;
        };
        let Ok(id) = id.parse::<u64>() else {
            return false;
        };
        let [kind, _, _] = &after.split_ascii_whitespace().collect::<Vec<_>>()[..] else {
            return false;
        };
        if id == 0 || !paths.insert(*path) || !ids.insert(id) {
            return false;
        }
        let allowed = match (*path, *kind) {
            ("/", "tmpfs" | "ext4" | "xfs" | "overlay") => {
                id == root && flags.split(',').any(|f| f == "ro")
            }
            ("/lab", "tmpfs") => {
                id == lab
                    && *source == "/"
                    && parent.parse::<u64>() == Ok(root)
                    && flags.split(',').any(|f| f == "rw")
            }
            (
                "/proc"
                | "/proc/bus"
                | "/proc/fs"
                | "/proc/irq"
                | "/proc/sys"
                | "/proc/sysrq-trigger",
                "proc",
            )
            | ("/dev", "tmpfs")
            | ("/dev/pts", "devpts")
            | ("/dev/mqueue", "mqueue")
            | ("/sys", "sysfs")
            | ("/sys/fs/cgroup", "cgroup2")
            | ("/etc/resolv.conf" | "/etc/hostname" | "/etc/hosts", "tmpfs" | "ext4" | "xfs")
            | (
                "/proc/acpi"
                | "/proc/interrupts"
                | "/proc/kcore"
                | "/proc/keys"
                | "/proc/latency_stats"
                | "/proc/scsi"
                | "/proc/timer_list"
                | "/sys/firmware",
                "tmpfs",
            ) => true,
            _ => false,
        };
        if !allowed {
            return false;
        }
    }
    ["/", "/lab", "/proc", "/dev", "/sys", "/sys/fs/cgroup"]
        .iter()
        .all(|p| paths.contains(p))
}

// No worker accepts input based on these checks alone. Per-process restrictions
// and the host/worker start handshake still have to succeed before READY.
pub(crate) fn inspect() -> io::Result<OwnedFd> {
    condition(process::getpid().as_raw_pid() == 1, "not_namespace_init")?;
    crate::sandbox::inherited_fds()?;
    condition(
        status_ok(&read("/proc/self/status")?),
        "unexpected_credentials_or_filter",
    )?;
    condition(loopback_only()?, "unexpected_network")?;
    condition(read("/proc/swaps")?.lines().count() == 1, "active_swap")?;
    for (path, expected, reason) in [
        (
            "/sys/fs/cgroup/memory.max",
            "536870912",
            "wrong_memory_limit",
        ),
        ("/sys/fs/cgroup/memory.swap.max", "0", "wrong_swap_limit"),
        ("/sys/fs/cgroup/cpu.max", "100000 100000", "wrong_cpu_limit"),
        ("/sys/fs/cgroup/pids.max", "32", "wrong_process_limit"),
    ] {
        condition(read(path)?.trim() == expected, reason)?;
    }

    let root = rfs::open(
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    condition(
        rfs::fstatvfs(&root)?
            .f_flag
            .contains(StatVfsMountFlags::RDONLY),
        "writable_root",
    )?;
    let lab = rfs::openat(
        &root,
        "lab",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let st = rfs::fstat(&lab)?;
    condition(
        st.st_uid == 65532 && st.st_gid == 65532 && st.st_mode & 0o7777 == 0o700,
        "bad_lab_permissions",
    )?;
    const TMPFS_MAGIC: i64 = 0x0102_1994;
    condition(rfs::fstatfs(&lab)?.f_type == TMPFS_MAGIC, "lab_not_tmpfs")?;
    let stats = rfs::fstatvfs(&lab)?;
    condition(
        stats.f_frsize == 4096
            && stats.f_blocks == 32768
            && stats.f_files == 32768
            && stats.f_flag.contains(
                StatVfsMountFlags::NOSUID | StatVfsMountFlags::NODEV | StatVfsMountFlags::NOEXEC,
            )
            && !stats.f_flag.contains(StatVfsMountFlags::RDONLY),
        "bad_lab_mount_flags_or_quota",
    )?;
    condition(fs::read_dir("/lab")?.next().is_none(), "lab_not_empty")?;
    let mounts = read("/proc/self/mountinfo")?;
    condition(
        mounts_ok(&mounts, mount_id(&root)?, mount_id(&lab)?),
        "unexpected_mount_table",
    )?;
    Ok(lab)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_device_does_not_authorize_other_addresses_or_routes() {
        let header = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n";
        let fib = "Main:\nLocal:\n +-- 127.0.0.0/8 2 0 2\n |-- 127.0.0.1\n /32 host LOCAL\n";
        assert!(ipv4_ok(header, fib));
        assert!(!ipv4_ok(header, ""));
        assert!(!ipv4_ok(
            header,
            &format!("{fib} |-- 192.0.2.1\n /32 host LOCAL\n")
        ));
        assert!(!ipv4_ok(
            header,
            &format!("{fib} |-- 127.0.0.1\n /0 universe UNICAST\n")
        ));
        assert!(!ipv4_ok(
            &format!("{header}lo 00000000 00000000 0001 0 0 0 00000000 0 0 0\n"),
            fib
        ));
        let zero = "00000000000000000000000000000000";
        let reject = format!("{zero} 00 {zero} 00 {zero} ffffffff 00000001 00000000 00200200 lo");
        assert!(ipv6_ok(&reject, ""));
        assert!(!ipv6_ok(&reject.replace("00200200", "00000001"), ""));
        assert!(!ipv6_ok(
            &reject,
            "20010db8000000000000000000000001 01 80 10 80 lo"
        ));
    }

    #[test]
    fn mount_table_must_match_both_open_descriptors() {
        let mounts = "1 0 0:1 / / ro - tmpfs tmpfs rw\n2 1 0:2 / /lab rw - tmpfs tmpfs rw\n3 1 0:3 / /proc rw - proc proc rw\n4 1 0:4 / /dev rw - tmpfs tmpfs rw\n5 1 0:5 / /sys ro - sysfs sysfs ro\n6 5 0:6 / /sys/fs/cgroup ro - cgroup2 cgroup ro\n";
        assert!(mounts_ok(mounts, 1, 2));
        assert!(!mounts_ok(mounts, 1, 99));
        assert!(!mounts_ok(mounts, 2, 1));
        assert!(!mounts_ok(&mounts.replace("2 1 ", "2 3 "), 1, 2));
        assert!(!mounts_ok(&mounts.replace("- proc ", "- tmpfs "), 1, 2));
        for path in ["/etc/test", "/lab", "/lab/nested", "/proc/new", "/sys/new"] {
            assert!(!mounts_ok(
                &format!("{mounts}7 1 0:7 / {path} rw - tmpfs tmpfs rw\n"),
                1,
                2
            ));
        }
    }
    #[test]
    fn status_rejects_extra_privilege() {
        let status = "Uid:\t65532 65532 65532 65532\nGid:\t65532 65532 65532 65532\nGroups:\nCapInh: 0\nCapPrm: 0\nCapEff: 0\nCapBnd: 0\nCapAmb: 0\nNoNewPrivs: 1\nSeccomp: 2\n";
        assert!(status_ok(status));
        for (field, value) in [
            ("CapBnd: 0", "CapBnd: 1"),
            ("Groups:", "Groups: 0"),
            ("Seccomp: 2", "Seccomp: 0"),
        ] {
            assert!(!status_ok(&status.replace(field, value)));
        }
    }
}
