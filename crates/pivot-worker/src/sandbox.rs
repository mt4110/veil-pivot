//! Linux restrictions installed before any control frame is accepted.
#![allow(
    unsafe_code,
    reason = "Linux seccomp, Landlock, signal and fork APIs have no safe binding here"
)]

use libc as c;
use std::{
    io, mem,
    os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
    sync::atomic::{AtomicI32, Ordering},
};

static STOP: AtomicI32 = AtomicI32::new(0);
extern "C" fn stop(sig: c::c_int) {
    STOP.store(sig, Ordering::Relaxed);
}

pub(crate) fn stop_signal() -> i32 {
    STOP.load(Ordering::Relaxed)
}

pub(crate) fn traps() -> io::Result<()> {
    // SAFETY: sigaction is initialized before installation. The handler uses a lock-free atomic.
    unsafe {
        let mut action: c::sigaction = mem::zeroed();
        action.sa_sigaction = stop as *const () as usize;
        c::sigemptyset(&mut action.sa_mask);
        for sig in [c::SIGINT, c::SIGTERM] {
            if c::sigaction(sig, &action, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Supervisor,
    Policy,
    Store,
    Collector,
}

fn bpf(code: u16, jt: u8, jf: u8, k: u32) -> c::sock_filter {
    c::sock_filter { code, jt, jf, k }
}

pub(crate) fn restrict(role: Role, writable: &[BorrowedFd<'_>]) -> io::Result<()> {
    const RETURN: u16 = 0x06;
    const LOAD: u16 = 0x20;
    const EQ: u16 = 0x15;
    const GE: u16 = 0x35;
    const ALLOW: u32 = 0x7fff_0000;
    const KILL: u32 = 0x8000_0000;
    const EPERM: u32 = 0x0005_0000 | c::EPERM as u32;
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc000_00b7;

    landlock(writable)?;
    let mut code = vec![
        bpf(LOAD, 0, 0, 4),
        bpf(EQ, 1, 0, ARCH),
        bpf(RETURN, 0, 0, KILL),
        bpf(LOAD, 0, 0, 0),
        bpf(GE, 0, 1, 0x4000_0000),
        bpf(RETURN, 0, 0, KILL),
    ];
    let mut allowed = vec![
        c::SYS_read,
        c::SYS_write,
        c::SYS_close,
        c::SYS_brk,
        c::SYS_munmap,
        c::SYS_madvise,
        c::SYS_futex,
        c::SYS_rt_sigreturn,
        c::SYS_rt_sigprocmask,
        c::SYS_exit,
        c::SYS_exit_group,
        c::SYS_clock_gettime,
        c::SYS_ppoll,
        c::SYS_sched_yield,
        c::SYS_getpid,
        c::SYS_gettid,
        c::SYS_sigaltstack,
        c::SYS_fstat,
    ];
    if role == Role::Store {
        allowed.extend([
            c::SYS_openat2,
            c::SYS_getdents64,
            c::SYS_statx,
            c::SYS_newfstatat,
        ]);
    }
    if role == Role::Supervisor {
        allowed.extend([c::SYS_wait4, c::SYS_kill]);
    }
    #[cfg(target_arch = "x86_64")]
    allowed.push(c::SYS_poll);
    for number in allowed {
        code.extend([bpf(EQ, 0, 1, number as u32), bpf(RETURN, 0, 0, ALLOW)]);
    }
    // Anonymous non-executable mappings only. File-backed mappings never enter this path.
    code.extend([
        bpf(EQ, 0, 6, c::SYS_mmap as u32),
        bpf(LOAD, 0, 0, 32), // args[2], protection
        bpf(0x45, 3, 0, c::PROT_EXEC as u32),
        bpf(LOAD, 0, 0, 40), // args[3], flags
        bpf(0x45, 0, 1, c::MAP_ANONYMOUS as u32),
        bpf(RETURN, 0, 0, ALLOW),
        bpf(RETURN, 0, 0, EPERM),
        bpf(RETURN, 0, 0, EPERM),
    ]);
    let program = c::sock_fprog {
        len: code.len() as u16,
        filter: code.as_mut_ptr(),
    };
    // SAFETY: program points to a live initialized BPF instruction array through the call.
    let rc = unsafe { c::syscall(c::SYS_seccomp, 1u32, 0u32, &program) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    for family in [c::AF_INET, c::AF_INET6, c::AF_UNIX] {
        // SAFETY: socket uses scalar parameters. Close any unexpected descriptor without using it.
        let fd = unsafe { c::socket(family, c::SOCK_STREAM | c::SOCK_CLOEXEC, 0) };
        if fd >= 0 {
            // SAFETY: fd is owned by this call.
            unsafe { c::close(fd) };
            return Err(io::Error::other("socket_creation_not_blocked"));
        }
        if io::Error::last_os_error().raw_os_error() != Some(c::EPERM) {
            return Err(io::Error::other("socket_probe_not_eperm"));
        }
    }
    // Probe a fixed read-only open. No path outside the permitted roots is read.
    // SAFETY: the name is a static NUL-terminated string. Any unexpected result is closed.
    let outside = unsafe {
        c::openat(
            c::AT_FDCWD,
            c"/".as_ptr(),
            c::O_RDONLY | c::O_DIRECTORY | c::O_CLOEXEC,
        )
    };
    if outside >= 0 {
        // SAFETY: outside was produced by openat above.
        unsafe { c::close(outside) };
        return Err(io::Error::other("openat_not_blocked"));
    }
    if io::Error::last_os_error().raw_os_error() != Some(c::EPERM) {
        return Err(io::Error::other("openat_probe_not_eperm"));
    }
    if role == Role::Store {
        let result = rustix::fs::openat2(
            rustix::fs::CWD,
            c"/",
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
            rustix::fs::ResolveFlags::empty(),
        );
        if !matches!(result, Err(rustix::io::Errno::ACCESS)) {
            return Err(io::Error::other("landlock_outside_read_not_blocked"));
        }
    }
    Ok(())
}

pub(crate) fn inherited_fds() -> io::Result<()> {
    // SAFETY: getrlimit writes to initialized struct storage. F_GETFD has no
    // variadic arguments and neither opens nor changes a descriptor.
    unsafe {
        let mut limits: c::rlimit = mem::zeroed();
        if c::getrlimit(c::RLIMIT_NOFILE, &mut limits) != 0
            || limits.rlim_cur != 128
            || limits.rlim_max != 128
            || c::getrlimit(c::RLIMIT_CORE, &mut limits) != 0
            || limits.rlim_cur != 0
            || limits.rlim_max != 0
        {
            return Err(io::Error::other("unexpected_resource_limits"));
        }
        for fd in 0..128 {
            let rc = c::fcntl(fd, c::F_GETFD);
            if fd <= 2 {
                if rc < 0 {
                    return Err(io::Error::other("missing_standard_fd"));
                }
            } else if rc >= 0 || io::Error::last_os_error().raw_os_error() != Some(c::EBADF) {
                return Err(io::Error::other("unexpected_inherited_fd"));
            }
        }
    }
    Ok(())
}

fn landlock(roots: &[BorrowedFd<'_>]) -> io::Result<()> {
    #[repr(C, packed)]
    struct PathRule {
        access: u64,
        parent: i32,
    }
    const HANDLED: u64 = (1 << 15) - 1;
    const FILES: u64 = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 8);
    // SAFETY: the version query reads no data. The ruleset and rule layouts match Linux UAPI;
    // their storage and borrowed FDs remain live for each syscall.
    unsafe {
        if c::syscall(
            c::SYS_landlock_create_ruleset,
            std::ptr::null::<u64>(),
            0usize,
            1u32,
        ) < 3
        {
            return Err(io::Error::other("landlock_abi"));
        }
        let raw = c::syscall(
            c::SYS_landlock_create_ruleset,
            &HANDLED,
            mem::size_of::<u64>(),
            0u32,
        );
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let ruleset = OwnedFd::from_raw_fd(raw as i32);
        for root in roots {
            let rule = PathRule {
                access: FILES,
                parent: root.as_raw_fd(),
            };
            if c::syscall(
                c::SYS_landlock_add_rule,
                ruleset.as_raw_fd(),
                1u32,
                &rule,
                0u32,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        if c::syscall(c::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub(crate) fn fork() -> io::Result<i32> {
    // SAFETY: only called by the single-threaded worker before accepting inputs. No
    // other threads or application mutex guards survive fork. The child exits with _exit.
    let pid = unsafe { c::fork() };
    if pid < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(pid)
    }
}

pub(crate) fn child_exit(code: i32) -> ! {
    // SAFETY: _exit terminates only the calling child without inherited Rust destructors.
    unsafe { c::_exit(code) }
}

pub(crate) fn close_stdio() {
    // SAFETY: this runs in a child that uses only its owned anonymous pipe descriptors.
    unsafe {
        for fd in 0..=2 {
            c::close(fd);
        }
    }
}

pub(crate) fn kill_child(pid: i32) {
    if pid > 0 {
        // SAFETY: caller retains this unreaped child PID, so it cannot refer to a reused PID.
        unsafe { c::kill(pid, c::SIGKILL) };
    }
}

pub(crate) fn try_wait_child(pid: i32) -> io::Result<Option<bool>> {
    let mut status = 0;
    // SAFETY: status is valid writable storage, and pid identifies an owned child.
    let r = unsafe { c::waitpid(pid, &mut status, c::WNOHANG) };
    if r == pid {
        Ok(Some(c::WIFEXITED(status) && c::WEXITSTATUS(status) == 0))
    } else if r == 0 {
        Ok(None)
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(crate) fn poll(fd: i32, events: i16, millis: i32) -> io::Result<i16> {
    let mut poll = c::pollfd {
        fd,
        events,
        revents: 0,
    };
    // SAFETY: the one-element pollfd buffer is initialized and owned for the duration.
    let result = unsafe { c::poll(&mut poll, 1, millis) };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(poll.revents)
    }
}
