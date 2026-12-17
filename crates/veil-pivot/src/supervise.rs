//! Start only a verified local container, and retain its immutable ID through cleanup.
#![allow(
    unsafe_code,
    reason = "Install minimal signal handlers and query local kernel route state"
)]

mod routes;
use pivot_evidence::{
    archive::{CompletedChecks, ImageLock, TrustedBuild},
    protocol,
    reconcile::sha256,
    wire::{Action, Trial, hex, is_hex},
};
use rustix::{
    rand::{GetRandomFlags, getrandom},
    time::{ClockId, clock_gettime},
};
use serde_json::Value;
use std::{
    fs::File,
    io::{self, BufReader, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{FileTypeExt, MetadataExt},
    },
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicI32, Ordering},
    thread,
    time::Duration,
};

const COMPOSE: &[u8] = include_bytes!("../../../lab/compose.yaml");
const TAG: &str = "veil-pivot-worker:local-v1";
const DOCKER: &str = "/usr/bin/docker";
const SOCKET: &str = "/run/docker.sock";
const CONFIG: &str = "/etc/veil-pivot/docker";
const TMPFS: &str =
    "rw,nosuid,nodev,noexec,mode=0700,uid=65532,gid=65532,size=134217728,nr_inodes=32768";
const CAPTURE: usize = 512 * 1024;
const AUDIT_DIAGNOSTIC_BYTES: usize = 128;
const AUDIT_DIAGNOSTIC_NS: u64 = 100_000_000;
static SIGNAL: AtomicI32 = AtomicI32::new(0);

struct RouteWatch(OwnedFd);
impl RouteWatch {
    fn new() -> Result<Self> {
        Self::socket(
            (libc::RTMGRP_LINK
                | libc::RTMGRP_IPV4_IFADDR
                | libc::RTMGRP_IPV6_IFADDR
                | libc::RTMGRP_IPV4_ROUTE
                | libc::RTMGRP_IPV6_ROUTE) as u32,
        )
        .map(Self)
    }
    fn socket(groups: u32) -> Result<OwnedFd> {
        // SAFETY: this opens a local kernel multicast socket, binds an initialized
        // sockaddr_nl and transfers ownership of the result to OwnedFd.
        unsafe {
            let raw = libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            );
            if raw < 0 {
                return Err(err(3, "route_watch_unavailable"));
            }
            let fd = OwnedFd::from_raw_fd(raw);
            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            addr.nl_family = libc::AF_NETLINK as _;
            addr.nl_groups = groups;
            if libc::bind(
                raw,
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of_val(&addr) as _,
            ) != 0
            {
                return Err(err(3, "route_watch_unavailable"));
            }
            Ok(fd)
        }
    }
    fn ensure(&self) -> Result<()> {
        if !matches!(host_isolation(), Ok(true)) {
            return Err(err(4, "host_isolation_lost"));
        }
        self.quiet()
    }
    fn quiet(&self) -> Result<()> {
        let mut message = [0u8; 1];
        // SAFETY: the local socket is owned and the output buffer covers the requested byte.
        let rc = unsafe {
            libc::recv(
                self.0.as_raw_fd(),
                message.as_mut_ptr().cast(),
                message.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if rc >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::WouldBlock {
            return Err(err(4, "route_change_or_watch_error"));
        }
        Ok(())
    }
}

extern "C" fn signal_received(signal: libc::c_int) {
    SIGNAL.store(signal, Ordering::Relaxed);
}
fn trap() -> io::Result<()> {
    // SAFETY: the handler accesses a lock-free static atomic. sigaction arguments are initialized.
    unsafe {
        let mut handler: libc::sigaction = std::mem::zeroed();
        handler.sa_sigaction = signal_received as *const () as usize;
        libc::sigemptyset(&mut handler.sa_mask);
        for signal in [libc::SIGTERM, libc::SIGINT] {
            if libc::sigaction(signal, &handler, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) struct Failure {
    pub code: u8,
    pub reason: &'static str,
}
pub(crate) type Result<T> = std::result::Result<T, Failure>;
pub(crate) fn err(code: u8, reason: &'static str) -> Failure {
    Failure { code, reason }
}
fn clock() -> u64 {
    let t = clock_gettime(ClockId::Boottime);
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}
fn deadline(limit: u64, cleaning: bool) -> Result<()> {
    let signal = SIGNAL.load(Ordering::Relaxed);
    if signal != 0 && !cleaning {
        return Err(err((128 + signal) as u8, "interrupted"));
    }
    if clock() >= limit {
        return Err(err(4, "deadline_exceeded"));
    }
    Ok(())
}

fn read_small(path: &str) -> io::Result<String> {
    let mut out = String::new();
    File::open(path)?.take(65537).read_to_string(&mut out)?;
    if out.len() > 65536 {
        return Err(io::Error::other("oversized_kernel_state"));
    }
    Ok(out)
}
fn host_isolation() -> io::Result<bool> {
    let links = read_small("/proc/net/dev")?;
    let index = read_small("/sys/class/net/lo/ifindex")?
        .trim()
        .parse::<u32>();
    let swaps = read_small("/proc/swaps")?;
    Ok(links
        .lines()
        .skip(2)
        .map(|line| line.split_once(':').map(|(name, _)| name.trim()))
        .eq([Some("lo")])
        && swaps.lines().count() == 1
        && index.is_ok_and(|i| i != 0 && routes::isolated(i)))
}

fn trusted_path(path: &str, directory: bool) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| {
        m.uid() == 0 && m.mode() & 0o022 == 0 && (if directory { m.is_dir() } else { m.is_file() })
    })
}
fn host_preflight() -> Result<()> {
    if !matches!(host_isolation(), Ok(true)) {
        return Err(err(3, "host_isolation_unverified"));
    }
    if !trusted_path(DOCKER, false)
        || !trusted_path(CONFIG, true)
        || !std::fs::read_dir(CONFIG).is_ok_and(|mut entries| entries.next().is_none())
        || !std::fs::symlink_metadata(SOCKET)
            .is_ok_and(|m| m.file_type().is_socket() && m.uid() == 0)
    {
        return Err(err(3, "untrusted_docker_endpoint_or_configuration"));
    }
    Ok(())
}

fn docker() -> Command {
    let mut cmd = Command::new(DOCKER);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("COMPOSE_DISABLE_ENV_FILE", "1")
        .env("COMPOSE_PROGRESS", "plain")
        .env("NO_COLOR", "1")
        .args(["--host", "unix:///run/docker.sock", "--config", CONFIG])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    cmd
}
fn nonblocking(fd: &impl AsFd) -> Result<()> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    fcntl_getfl(fd)
        .and_then(|flags| fcntl_setfl(fd, flags | OFlags::NONBLOCK))
        .map_err(|_| err(4, "docker_pipe_flags"))
}

// Never block on a Docker descendant holding a pipe open or a stuck process.
// try_wait reaps a terminated child; an unreapable one cannot delay cleanup.
fn terminate(child: &mut Child, limit: u64) {
    let _ = child.kill();
    let until = limit.min(clock() + 100_000_000);
    while matches!(child.try_wait(), Ok(None)) && clock() < until {
        thread::sleep(Duration::from_millis(1));
    }
}

fn capture(
    mut cmd: Command,
    input: Option<&[u8]>,
    limit: u64,
    cleaning: bool,
) -> Result<(bool, Vec<u8>)> {
    deadline(limit, cleaning)?;
    if input.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().map_err(|_| err(3, "docker_spawn"))?;
    let result = collect(&mut child, input.unwrap_or_default(), limit, cleaning);
    if result.is_err() {
        terminate(&mut child, limit);
    }
    result
}

fn collect(
    child: &mut Child,
    mut input: &[u8],
    limit: u64,
    cleaning: bool,
) -> Result<(bool, Vec<u8>)> {
    let mut output = child.stdout.take().ok_or_else(|| err(4, "docker_stdout"))?;
    nonblocking(&output)?;
    let mut pipe = child.stdin.take();
    if let Some(fd) = &pipe {
        nonblocking(fd)?;
    }
    let mut data = Vec::new();
    let mut buffer = [0; 8192];
    let mut eof = false;
    loop {
        deadline(limit, cleaning)?;
        if input.is_empty() {
            pipe = None;
        } else {
            match pipe
                .as_mut()
                .ok_or_else(|| err(4, "docker_input"))?
                .write(input)
            {
                Ok(0) => return Err(err(4, "docker_input")),
                Ok(n) => input = &input[n..],
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return Err(err(4, "docker_input")),
            }
        }
        if !eof {
            match output.read(&mut buffer) {
                Ok(0) => eof = true,
                Ok(n) => {
                    if data.len() + n > CAPTURE {
                        return Err(err(4, "docker_output_limit"));
                    }
                    data.extend_from_slice(&buffer[..n]);
                    continue;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return Err(err(4, "docker_read")),
            }
        }
        if eof
            && input.is_empty()
            && let Some(code) = child.try_wait().map_err(|_| err(4, "docker_wait"))?
        {
            deadline(limit, cleaning)?;
            return Ok((code.success(), data));
        }
        thread::sleep(Duration::from_millis(2));
    }
}
fn command(args: &[&str], limit: u64, cleaning: bool) -> Result<(bool, Vec<u8>)> {
    let mut c = docker();
    c.args(args);
    capture(c, None, limit, cleaning)
}
fn compose(project: &str, tail: &[&str], limit: u64) -> Result<Vec<u8>> {
    let mut cmd = docker();
    cmd.args(["compose", "--project-name", project, "-f", "-"])
        .args(tail);
    let (ok, out) = capture(cmd, Some(COMPOSE), limit, false)?;
    if ok {
        Ok(out)
    } else {
        Err(err(3, "compose_rejected"))
    }
}
fn parse(data: &[u8]) -> Result<Value> {
    serde_json::from_slice(data).map_err(|_| err(3, "invalid_docker_json"))
}
fn inspect(id: &str, limit: u64, cleaning: bool) -> Result<Value> {
    let (ok, out) = command(
        &["container", "inspect", "--format", "{{json .}}", id],
        limit,
        cleaning,
    )?;
    if !ok {
        return Err(err(4, "inspect_failed"));
    }
    parse(&out)
}
fn absent(v: &Value) -> bool {
    v.is_null() || v == &serde_json::json!([]) || v == &serde_json::json!({})
}
fn blank(v: &Value) -> bool {
    v.is_null() || v == ""
}

fn config_matches(v: &Value) -> bool {
    let s = &v["services"]["worker"];
    let names = [
        "cap_drop",
        "cgroup",
        "command",
        "cpus",
        "entrypoint",
        "image",
        "init",
        "ipc",
        "logging",
        "mem_limit",
        "memswap_limit",
        "network_mode",
        "pids_limit",
        "privileged",
        "pull_policy",
        "read_only",
        "restart",
        "security_opt",
        "stdin_open",
        "tmpfs",
        "tty",
        "ulimits",
        "user",
    ];
    v["services"].as_object().is_some_and(|o| o.len() == 1)
        && v.as_object().is_some_and(|o| {
            o.keys()
                .all(|n| matches!(n.as_str(), "name" | "services" | "networks" | "volumes"))
        })
        && s.as_object()
            .is_some_and(|o| o.keys().all(|n| names.contains(&n.as_str())))
        && absent(&v["networks"])
        && absent(&v["volumes"])
        && s["image"] == TAG
        && s["network_mode"] == "none"
        && s["ipc"] == "none"
        && s["cgroup"] == "private"
        && s["read_only"] == true
        && s["stdin_open"] == true
        && s["init"] == false
        && (s["tty"].is_null() || s["tty"] == false)
        && (s["privileged"].is_null() || s["privileged"] == false)
        && s["user"] == "65532:65532"
        && s["pull_policy"] == "never"
        && s["restart"] == "no"
        && s["cpus"] == 1
        && s["pids_limit"] == 32
        && s["entrypoint"] == serde_json::json!(["/pivot-worker"])
        && s["command"].is_null()
        && s["mem_limit"] == "536870912"
        && s["memswap_limit"] == "536870912"
        && s["cap_drop"] == serde_json::json!(["ALL"])
        && s["security_opt"] == serde_json::json!(["no-new-privileges:true"])
        && s["logging"] == serde_json::json!({"driver":"none"})
        && s["tmpfs"] == serde_json::json!([format!("/lab:{TMPFS}")])
        && s["ulimits"]["nofile"] == serde_json::json!({"soft":128,"hard":128})
        && (s["ulimits"]["core"] == serde_json::json!({})
            || s["ulimits"]["core"] == serde_json::json!({"soft":0,"hard":0}))
}
fn owned(v: &Value, id: &str, project: &str, image: &str) -> bool {
    v["Id"] == id
        && v["Image"] == image
        && v["Config"]["Labels"]["com.docker.compose.project"] == project
        && v["Config"]["Labels"]["com.docker.compose.service"] == "worker"
}
fn effective(v: &Value) -> bool {
    let h = &v["HostConfig"];
    let c = &v["Config"];
    let net = &v["NetworkSettings"];
    let ulimits = h["Ulimits"].as_array().is_some_and(|u| {
        u.len() == 2
            && u.contains(&serde_json::json!({"Name":"core","Hard":0,"Soft":0}))
            && u.contains(&serde_json::json!({"Name":"nofile","Hard":128,"Soft":128}))
    });
    h["NetworkMode"] == "none"
        && h["IpcMode"] == "none"
        && h["CgroupnsMode"] == "private"
        && h["ReadonlyRootfs"] == true
        && h["Privileged"] == false
        && blank(&h["PidMode"])
        && blank(&h["UTSMode"])
        && h["Memory"] == 536_870_912
        && h["MemorySwap"] == 536_870_912
        && h["PidsLimit"] == 32
        && h["NanoCpus"] == 1_000_000_000u64
        && h["RestartPolicy"]["Name"] == "no"
        && h["SecurityOpt"] == serde_json::json!(["no-new-privileges:true"])
        && h["LogConfig"]["Type"] == "none"
        && h["CapDrop"] == serde_json::json!(["ALL"])
        && h["Tmpfs"] == serde_json::json!({"/lab":TMPFS})
        && ulimits
        && [
            "Binds",
            "DeviceRequests",
            "Devices",
            "DeviceCgroupRules",
            "GroupAdd",
            "CapAdd",
            "Mounts",
            "Links",
            "PortBindings",
            "VolumesFrom",
            "ExtraHosts",
            "Sysctls",
        ]
        .into_iter()
        .all(|name| absent(&h[name]))
        && absent(&v["Mounts"])
        && absent(&c["Volumes"])
        && absent(&c["Env"])
        && absent(&c["Cmd"])
        && absent(&c["Healthcheck"])
        && absent(&c["ExposedPorts"])
        && c["User"] == "65532:65532"
        && c["Entrypoint"] == serde_json::json!(["/pivot-worker"])
        && c["OpenStdin"] == true
        && c["Tty"] == false
        && h["PublishAllPorts"] == false
        && h["Init"] == false
        && absent(&net["Ports"])
        && net["Networks"]
            .as_object()
            .is_some_and(|nets| nets.len() == 1 && nets.contains_key("none"))
        && ["IPAddress", "Gateway", "GlobalIPv6Address", "IPv6Gateway"]
            .into_iter()
            .all(|key| blank(&net["Networks"]["none"][key]))
        && v["RestartCount"] == 0
        && v["State"]["OOMKilled"] == false
}
fn find_project(project: &str, limit: u64, cleaning: bool) -> Result<Vec<String>> {
    let filter = format!("label=com.docker.compose.project={project}");
    let (ok, bytes) = command(
        &[
            "container",
            "ls",
            "--all",
            "--no-trunc",
            "--quiet",
            "--filter",
            &filter,
        ],
        limit,
        cleaning,
    )?;
    if !ok {
        return Err(err(4, "project_lookup_failed"));
    }
    let value = String::from_utf8(bytes).map_err(|_| err(4, "project_lookup_invalid"))?;
    let ids: Vec<_> = value.lines().map(str::to_owned).collect();
    if ids.iter().all(|id| is_hex(id, 64)) {
        Ok(ids)
    } else {
        Err(err(4, "project_lookup_invalid"))
    }
}

fn cleanup(project: &str, id: &str, image: &str, limit: u64) -> Result<()> {
    let state = inspect(id, limit, true)?;
    if !owned(&state, id, project, image) {
        return Err(err(4, "cleanup_unconfirmed"));
    }
    if state["State"]["Running"] == true
        && !command(&["container", "stop", "--time", "3", id], limit, true)?.0
    {
        return Err(err(4, "stop_failed"));
    }
    let state = inspect(id, limit, true)?;
    if !owned(&state, id, project, image)
        || !matches!(
            state["State"]["Status"].as_str(),
            Some("created" | "exited")
        )
    {
        return Err(err(4, "cleanup_unconfirmed"));
    }
    if !command(&["container", "rm", id], limit, true)?.0
        || !find_project(project, limit, true)?.is_empty()
    {
        return Err(err(4, "cleanup_unconfirmed"));
    }
    let filter = format!("label=com.docker.compose.project={project}");
    for kind in ["network", "volume"] {
        let (ok, remaining) = command(&[kind, "ls", "--quiet", "--filter", &filter], limit, true)?;
        if !ok || !remaining.is_empty() {
            return Err(err(4, "cleanup_unconfirmed"));
        }
    }
    Ok(())
}

struct WorkerOutput<'a> {
    pipe: std::process::ChildStdout,
    watch: &'a RouteWatch,
    limit: u64,
    next_snapshot: u64,
    failure: Option<Failure>,
}
impl WorkerOutput<'_> {
    fn check(&mut self) -> Result<()> {
        deadline(self.limit, false)?;
        if clock() >= self.next_snapshot {
            self.watch.ensure()?;
            self.next_snapshot = clock() + 50_000_000;
        } else {
            self.watch.quiet()?;
        }
        Ok(())
    }
    fn classify(&mut self, error: io::Error) -> Failure {
        if let Some(f) = self.failure.take() {
            return f;
        }
        crate::cli::report_audit(&error);
        if error.kind() == io::ErrorKind::InvalidData {
            err(6, "worker_protocol_failure")
        } else {
            err(5, "worker_read_failed")
        }
    }
}

impl Read for WorkerOutput<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        loop {
            if let Err(f) = self.check() {
                self.failure = Some(f);
                return Err(io::Error::other("worker_read_stopped"));
            }
            match self.pipe.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let mut fds = [
                        PollFd::new(&self.pipe, PollFlags::IN),
                        PollFd::new(&self.watch.0, PollFlags::IN),
                    ];
                    let timeout = Timespec {
                        tv_sec: 0,
                        tv_nsec: 10_000_000,
                    };
                    match poll(&mut fds, Some(&timeout)) {
                        Ok(_) | Err(rustix::io::Errno::INTR) => {}
                        Err(e) => return Err(e.into()),
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                result => return result,
            }
        }
    }
}

fn guarded_start(
    input: &mut impl Write,
    action: Action,
    run: &str,
    limit: u64,
    ensure: impl FnOnce() -> Result<()>,
) -> Result<()> {
    // Serialize before the last guard so start is a single non-blocking pipe write.
    let mut frame = Vec::new();
    protocol::start(&mut frame, action, run).map_err(|_| err(6, "invalid_start"))?;
    ensure()?;
    deadline(limit, false)?;
    if !matches!(input.write(&frame),Ok(n) if n==frame.len()) {
        return Err(err(5, "worker_start_failed"));
    }
    Ok(())
}

fn audit_counts(line: &[u8]) -> Option<[u16; 4]> {
    let counts = std::str::from_utf8(line)
        .ok()?
        .strip_prefix("pivot-worker: audit_count ")?
        .strip_suffix('\n')?;
    let mut words = counts.split(' ');
    let mut fields = [0; 4];
    for field in &mut fields {
        let word = words.next()?;
        *field = word.parse().ok()?;
        if word != field.to_string() {
            return None;
        }
    }
    let [slot, row, expected, observed] = fields;
    (words.next().is_none()
        && slot < 600
        && row < 28
        && (1..=2).contains(&expected)
        && observed <= 64
        && expected != observed)
        .then_some(fields)
}

// The caller sets the pipe nonblocking. Docker may deliver the worker's
// diagnostic in multiple reads, including after stdout has closed.
fn read_audit_counts(input: &mut impl Read, limit: u64) -> Option<[u16; 4]> {
    let mut bytes = [0; AUDIT_DIAGNOSTIC_BYTES];
    let mut used = 0;
    while used < bytes.len() && clock() < limit && SIGNAL.load(Ordering::Relaxed) == 0 {
        match input.read(&mut bytes[used..]) {
            Ok(0) => return None,
            Ok(n) => {
                used += n;
                if let Some(end) = bytes[..used].iter().position(|&b| b == b'\n') {
                    return audit_counts(&bytes[..=end]);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(_) => return None,
        }
    }
    None
}

fn attach(
    project: &str,
    id: &str,
    image: &str,
    run: &str,
    action: Action,
    limit: u64,
    watch: &RouteWatch,
) -> Result<Vec<Trial>> {
    let mut command = docker();
    command
        .args(["container", "start", "--attach", "--interactive", id])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped());
    let ready_limit = (clock() + 30_000_000_000).min(limit);
    deadline(ready_limit, false)?;
    watch.ensure()?;
    let mut child = command.spawn().map_err(|_| err(4, "attach_failed"))?;
    let result = attached(
        &mut child,
        project,
        id,
        image,
        run,
        action,
        limit,
        ready_limit,
        watch,
    );
    if result.is_err() {
        // Never print Docker stderr. Only reconstruct the worker's fixed numeric diagnostic.
        let diagnostic_limit = limit.min(clock() + AUDIT_DIAGNOSTIC_NS);
        if let Some(mut pipe) = child.stderr.take()
            && nonblocking(&pipe).is_ok()
            && let Some([slot, row, expected, observed]) =
                read_audit_counts(&mut pipe, diagnostic_limit)
        {
            eprintln!(
                r#"{{"error":"audit_count","slot":{slot},"row":{row},"expected":{expected},"observed":{observed},"latency_ns":null}}"#
            );
        }
        terminate(&mut child, limit);
    }
    result
}
#[allow(
    clippy::too_many_arguments,
    reason = "Explicit lifecycle identifiers and the active guard"
)]
fn attached(
    child: &mut Child,
    project: &str,
    id: &str,
    image: &str,
    run: &str,
    action: Action,
    limit: u64,
    ready_limit: u64,
    watch: &RouteWatch,
) -> Result<Vec<Trial>> {
    let mut input = child.stdin.take().ok_or_else(|| err(4, "attach_input"))?;
    let output = child.stdout.take().ok_or_else(|| err(4, "attach_output"))?;
    nonblocking(&input)?;
    nonblocking(&output)?;
    let mut stream = BufReader::new(WorkerOutput {
        pipe: output,
        watch,
        limit: ready_limit,
        next_snapshot: 0,
        failure: None,
    });
    protocol::wait_ready(&mut stream).map_err(|e| stream.get_mut().classify(e))?;
    deadline(ready_limit, false)?;
    let start_limit = (clock() + 10_000_000_000).min(limit);
    let current = inspect(id, start_limit, false)?;
    if !owned(&current, id, project, image)
        || !effective(&current)
        || current["State"]["Status"] != "running"
    {
        return Err(err(4, "running_guard_failed"));
    }
    guarded_start(&mut input, action, run, start_limit, || watch.ensure())?;
    stream.get_mut().limit = limit;
    watch.ensure()?;
    let rows =
        protocol::receive(&mut stream, action, run).map_err(|e| stream.get_mut().classify(e))?;
    let status = loop {
        deadline(limit, false)?;
        watch.ensure()?;
        if let Some(status) = child.try_wait().map_err(|_| err(4, "attach_wait"))? {
            break status;
        }
        thread::sleep(Duration::from_millis(10));
    };
    let final_state = inspect(id, limit, false)?;
    if !status.success()
        || final_state["State"]["Status"] != "exited"
        || final_state["State"]["ExitCode"] != 0
        || !owned(&final_state, id, project, image)
        || !effective(&final_state)
        || !matches!(host_isolation(), Ok(true))
    {
        return Err(err(4, "final_guard_failed"));
    }
    Ok(rows)
}

fn run_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    let mut pos = 0;
    while pos < bytes.len() {
        let count = getrandom(&mut bytes[pos..], GetRandomFlags::NONBLOCK)
            .map_err(|_| err(3, "random_unavailable"))?;
        if count == 0 {
            return Err(err(3, "random_unavailable"));
        }
        pos += count;
    }
    Ok(hex(&bytes))
}

fn inspect_projects(mut list: impl FnMut(&[&str]) -> Result<(bool, Vec<u8>)>) -> Result<()> {
    for kind in ["container", "network", "volume"] {
        let mut args = vec![kind, "ls"];
        if kind == "container" {
            args.push("--all");
        }
        args.extend([
            "--filter",
            "label=com.docker.compose.project",
            "--format",
            r#"{{.Label "com.docker.compose.project"}}"#,
        ]);
        let (ok, out) = list(&args)?;
        let output = std::str::from_utf8(&out).map_err(|_| err(3, "existing_project_lookup"))?;
        if !ok
            || output
                .lines()
                .any(|line| line.strip_prefix("vp-").is_some_and(|id| is_hex(id, 32)))
        {
            return Err(err(3, "previous_lab_requires_recovery"));
        }
    }
    Ok(())
}

// Signals may arrive during cleanup or a filesystem operation. Preserve both
// the exit status and any uncertainty about cleanup or the commit marker.
fn outcome(result: Result<()>, signal: i32, expired: bool) -> Result<()> {
    let reason = result.as_ref().err().map(|f| f.reason);
    if signal != 0 {
        return Err(err(
            (128 + signal) as u8,
            match reason {
                Some("cleanup_unconfirmed") => "interrupted_cleanup_unconfirmed",
                Some("durability_unknown") => "interrupted_durability_unknown",
                _ => "interrupted",
            },
        ));
    }
    if expired && !matches!(reason, Some("cleanup_unconfirmed" | "durability_unknown")) {
        return Err(err(4, "deadline_exceeded"));
    }
    result
}

fn cleanup_until(now: u64, limit: u64) -> u64 {
    now.min(limit) + 10_000_000_000
}

pub(crate) fn lab(output: Option<&str>) -> Result<()> {
    trap().map_err(|_| err(3, "signal_setup"))?;
    let action = if output.is_some() {
        Action::Run
    } else {
        Action::Doctor
    };
    let limit = clock()
        + if action == Action::Doctor {
            60_000_000_000
        } else {
            600_000_000_000
        };
    let result = execute(output, action, limit);
    outcome(result, SIGNAL.load(Ordering::Relaxed), clock() >= limit)
}

fn execute(output: Option<&str>, action: Action, limit: u64) -> Result<()> {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => return Err(err(3, "unsupported_arch")),
    };
    let lock = ImageLock::load(include_bytes!("../../../lab/images.lock"))
        .map_err(|_| err(3, "invalid_image_lock"))?;
    let entry = lock
        .image(arch)
        .ok_or_else(|| err(3, "unregistered_image"))?;
    host_preflight()?;
    let watch = RouteWatch::new()?;
    watch.ensure()?;
    inspect_projects(|args| command(args, limit, false))?;
    let mut archive = Vec::new();
    File::open("lab/dist/pivot-image.tar")
        .and_then(|f| f.take(32 * 1024 * 1024 + 1).read_to_end(&mut archive))
        .map_err(|_| err(3, "image_archive_missing"))?;
    if archive.len() > 32 * 1024 * 1024 || hex(&sha256(&archive)) != entry.tar_sha256 {
        return Err(err(3, "image_archive_mismatch"));
    }
    drop(archive);
    let image = format!("sha256:{}", entry.image_id);
    let (ok, metadata) = command(
        &["image", "inspect", "--format", "{{json .}}", TAG],
        limit,
        false,
    )?;
    if !ok {
        return Err(err(3, "image_not_loaded"));
    }
    let m = parse(&metadata)?;
    if m["Id"] != image || m["Architecture"] != arch || m["Os"] != "linux" {
        return Err(err(3, "image_mismatch"));
    }
    let run = run_id()?;
    let project = format!("vp-{run}");
    let config = compose(&project, &["config", "--format", "json"], limit)?;
    if !config_matches(&parse(&config)?) || !find_project(&project, limit, false)?.is_empty() {
        return Err(err(3, "unsafe_compose_configuration"));
    }
    let reserved = output
        .map(crate::publish::reserve)
        .transpose()
        .map_err(|_| err(5, "output_unavailable"))?;
    watch.ensure()?;
    deadline(limit, false)?;
    let created = compose(
        &project,
        &[
            "create",
            "--no-build",
            "--pull",
            "never",
            "--no-recreate",
            "worker",
        ],
        limit,
    );
    // ID discovery is part of recovery after a failed or interrupted create.
    // Do not restart the grace period after discovery in that case.
    let lookup_limit = cleanup_until(clock(), limit);
    let ids =
        find_project(&project, lookup_limit, true).map_err(|_| err(4, "cleanup_unconfirmed"))?;
    let [id] = ids.as_slice() else {
        return Err(err(4, "cleanup_unconfirmed"));
    };
    let creation = created.and_then(|_| deadline(limit, false));
    let recovering = creation.is_err();
    let result = (|| {
        creation?;
        watch.ensure()?;
        let state = inspect(id, limit, false)?;
        if !owned(&state, id, &project, &image)
            || !effective(&state)
            || state["State"]["Status"] != "created"
        {
            return Err(err(3, "container_guard_failed"));
        }
        attach(&project, id, &image, &run, action, limit, &watch)
    })();
    let cleanup_limit = if recovering {
        lookup_limit
    } else {
        cleanup_until(clock(), limit)
    };
    cleanup(&project, id, &image, cleanup_limit).map_err(|_| err(4, "cleanup_unconfirmed"))?;
    deadline(limit, false)?;
    let rows = result?;
    let check = || {
        watch.ensure()?;
        deadline(limit, false)
    };
    check()?;
    if let Some(reserved) = reserved {
        let cli = hex(&sha256(
            &std::fs::read("/proc/self/exe").map_err(|_| err(5, "cli_digest"))?,
        ));
        let compose = hex(&sha256(COMPOSE));
        let trusted = TrustedBuild {
            arch,
            cli_sha256: &cli,
            image_id: &entry.image_id,
            compose_sha256: &compose,
        };
        let checks = CompletedChecks {
            host: true,
            config: true,
            created: true,
            inside: true,
            running: true,
            final_check: true,
            cleanup: true,
        };
        crate::publish::finish(reserved, &trusted, checks, &run, &rows, check)?;
    }
    deadline(limit, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn effective_fixture() -> Value {
        json!({
            "HostConfig":{
                "NetworkMode":"none","IpcMode":"none","CgroupnsMode":"private","ReadonlyRootfs":true,
                "Privileged":false,"PidMode":"","UTSMode":"","Memory":536870912,"MemorySwap":536870912,
                "PidsLimit":32,"NanoCpus":1000000000,"RestartPolicy":{"Name":"no"},
                "SecurityOpt":["no-new-privileges:true"],"LogConfig":{"Type":"none"},"CapDrop":["ALL"],
                "Tmpfs":{"/lab":TMPFS},"Ulimits":[{"Name":"core","Hard":0,"Soft":0},
                {"Name":"nofile","Hard":128,"Soft":128}],"PublishAllPorts":false,"Init":false
            },
            "Config":{"User":"65532:65532","Entrypoint":["/pivot-worker"],"OpenStdin":true,"Tty":false},
            "NetworkSettings":{"Networks":{"none":{"IPAddress":"","IPv6Gateway":""}}},
            "RestartCount":0,"State":{"OOMKilled":false}
        })
    }

    #[test]
    fn rejects_effective_settings_that_break_isolation() {
        let baseline = effective_fixture();
        assert!(effective(&baseline));
        for (keys, value) in [
            (["HostConfig", "NetworkMode"], json!("bridge")),
            (["HostConfig", "Privileged"], json!(true)),
            (["HostConfig", "ReadonlyRootfs"], json!(false)),
            (["HostConfig", "Binds"], json!(["/external:/lab"])),
            (["HostConfig", "MemorySwap"], json!(-1)),
            (["HostConfig", "CapDrop"], json!([])),
            (["Config", "Env"], json!(["PROXY=external"])),
            (["Config", "User"], json!("0:0")),
            (
                ["NetworkSettings", "Networks"],
                json!({"none":{},"another":{}}),
            ),
            (
                ["NetworkSettings", "Networks"],
                json!({"none":{"GlobalIPv6Address":"::2"}}),
            ),
        ] {
            let mut altered = baseline.clone();
            altered[keys[0]][keys[1]] = value;
            assert!(!effective(&altered), "{keys:?}");
        }
    }

    #[test]
    fn expired_deadline_and_mismatched_ownership_fail() {
        assert!(matches!(
            deadline(clock(), false),
            Err(Failure { code: 4, .. })
        ));
        let mut v = effective_fixture();
        v["Id"] = json!("container");
        v["Image"] = json!("expected");
        v["Config"]["Labels"] = json!({"com.docker.compose.project":"our-project","com.docker.compose.service":"worker"});
        assert!(owned(&v, "container", "our-project", "expected"));
        assert!(!owned(&v, "container", "other-project", "expected"));
        assert!(!owned(&v, "container", "our-project", "different"));
    }

    #[test]
    fn no_start_frame_if_watch_is_lost_or_window_elapsed() {
        let run = "0123456789abcdef0123456789abcdef";
        for action in [Action::Run, Action::Doctor] {
            let mut sent = Vec::new();
            assert!(matches!(
                guarded_start(&mut sent, action, run, u64::MAX, || Err(err(
                    4,
                    "route_change_or_watch_error"
                ))),
                Err(Failure { code: 4, .. })
            ));
            assert!(sent.is_empty());
            assert!(matches!(
                guarded_start(&mut sent, action, run, clock(), || Ok(())),
                Err(Failure { code: 4, .. })
            ));
            assert!(sent.is_empty());
            assert!(guarded_start(&mut sent, action, run, u64::MAX, || Ok(())).is_ok());
            assert_eq!(sent.iter().filter(|&&b| b == b'\n').count(), 1);
        }
    }

    #[test]
    fn running_stream_stops_when_route_watch_is_lost() -> io::Result<()> {
        use std::os::unix::net::UnixStream;

        // Model watch loss with a local socket EOF. No route or interface changes.
        let (watch_socket, watch_peer) = UnixStream::pair()?;
        watch_socket.set_nonblocking(true)?;
        let watch = RouteWatch(watch_socket.into());
        let (reader, mut writer) = io::pipe()?;
        nonblocking(&reader).map_err(|failure| io::Error::other(failure.reason))?;
        let mut stream = WorkerOutput {
            pipe: std::process::ChildStdout::from(OwnedFd::from(reader)),
            watch: &watch,
            limit: clock() + 1_000_000_000,
            next_snapshot: u64::MAX,
            failure: None,
        };
        writer.write_all(b"first")?;
        let mut bytes = [0; 5];
        stream.read_exact(&mut bytes)?;
        assert_eq!(&bytes, b"first");

        drop(watch_peer);
        writer.write_all(b"later")?;
        let error = stream
            .read(&mut bytes)
            .err()
            .ok_or_else(|| io::Error::other("read data after watch loss"))?;
        assert!(matches!(
            stream.classify(error),
            Failure {
                code: 4,
                reason: "route_change_or_watch_error",
            }
        ));
        assert_eq!(&bytes, b"first");
        Ok(())
    }

    #[test]
    fn inherited_pipe_ends_cannot_extend_capture_deadline() -> io::Result<()> {
        use std::process::{ChildStdin, ChildStdout};
        // Hold a duplicate end in this test so even an exited child cannot
        // produce EOF or EPIPE. No Docker, orphan process or external data.
        for stalled_input in [false, true] {
            let mut child = Command::new("/bin/true").stdout(Stdio::piped()).spawn()?;
            let (reader, writer) = io::pipe()?;
            let data = vec![0u8; 1024 * 1024];
            let input = if stalled_input {
                child.stdin = Some(ChildStdin::from(OwnedFd::from(writer.try_clone()?)));
                data.as_slice()
            } else {
                child.stdout = Some(ChildStdout::from(OwnedFd::from(reader.try_clone()?)));
                &[]
            };
            let started = clock();
            let result = collect(&mut child, input, started + 40_000_000, false);
            terminate(&mut child, started + 1_000_000_000);
            assert!(matches!(
                result,
                Err(Failure {
                    code: 4,
                    reason: "deadline_exceeded"
                })
            ));
            assert!(clock() - started < 1_000_000_000);
        }
        Ok(())
    }

    #[test]
    fn successful_capture_and_output_bound() {
        for size in [CAPTURE, CAPTURE + 1] {
            let mut cat = Command::new("/bin/cat");
            cat.stdout(Stdio::piped());
            let data = vec![11u8; size];
            let result = capture(cat, Some(&data), clock() + 4_000_000_000, false);
            if size == CAPTURE {
                assert!(matches!(result,Ok((true,out)) if out==data));
            } else {
                assert!(matches!(
                    result,
                    Err(Failure {
                        reason: "docker_output_limit",
                        ..
                    })
                ));
            }
        }
    }

    #[test]
    fn stale_container_network_or_volume_each_block_start() {
        for stale in ["container", "network", "volume", "none"] {
            let result = inspect_projects(|args| {
                assert_eq!(args.contains(&"--all"), args[0] == "container");
                let bytes = if args[0] == stale {
                    b"vp-0123456789abcdef0123456789abcdef\n".to_vec()
                } else {
                    b"other-project\n".to_vec()
                };
                Ok((true, bytes))
            });
            assert_eq!(result.is_ok(), stale == "none");
        }
    }

    #[test]
    fn late_interrupt_and_expiry_never_become_success() {
        for (signal, code) in [(libc::SIGINT, 130), (libc::SIGTERM, 143)] {
            assert_eq!(
                outcome(Ok(()), signal, false).err().map(|f| f.code),
                Some(code)
            );
            let cleanup = outcome(Err(err(4, "cleanup_unconfirmed")), signal, true);
            assert!(
                matches!(cleanup,Err(Failure{code:c,reason:"interrupted_cleanup_unconfirmed"}) if c==code)
            );
        }
        assert!(matches!(
            outcome(Ok(()), 0, true),
            Err(Failure { code: 4, .. })
        ));
        assert!(matches!(
            outcome(Err(err(5, "durability_unknown")), 0, true),
            Err(Failure { code: 5, .. })
        ));
        assert_eq!(cleanup_until(30, 20), 10_000_000_020);
        assert_eq!(cleanup_until(10, 20), 10_000_000_010);
    }

    #[test]
    fn stderr_diagnostics_only_accept_bounded_numeric_mismatches() {
        assert_eq!(
            audit_counts(b"pivot-worker: audit_count 599 27 2 0\n"),
            Some([599, 27, 2, 0])
        );
        for invalid in [
            "600 0 1 0",
            "0 28 1 0",
            "0 1 0 2",
            "0 1 2 2",
            "0 1 2 65",
            "0 1 2 0\nextra",
            "0 1 2 +1",
        ] {
            assert!(
                audit_counts(format!("pivot-worker: audit_count {invalid}\n").as_bytes()).is_none()
            );
        }
    }

    #[test]
    fn stderr_diagnostics_reassemble_delayed_fragments_and_stop_at_limits() -> io::Result<()> {
        let (mut reader, mut writer) = io::pipe()?;
        nonblocking(&reader).map_err(|failure| io::Error::other(failure.reason))?;
        writer.write_all(b"pivot-worker: audit_")?;
        let diagnostic = thread::scope(|scope| {
            let send = scope.spawn(move || {
                thread::sleep(Duration::from_millis(20));
                writer.write_all(b"count 0 0 1 0\n")
            });
            let received = read_audit_counts(&mut reader, clock() + 1_000_000_000);
            send.join()
                .map_err(|_| io::Error::other("writer panicked"))??;
            Ok::<_, io::Error>(received)
        })?;
        assert_eq!(diagnostic, Some([0, 0, 1, 0]));

        let (mut reader, mut writer) = io::pipe()?;
        nonblocking(&reader).map_err(|failure| io::Error::other(failure.reason))?;
        writer.write_all(b"pivot-worker: audit_count 0 0 1 0")?;
        let start = clock();
        let until = start + 20_000_000;
        assert_eq!(read_audit_counts(&mut reader, until), None);
        assert!(clock() >= until && clock() - start < 1_000_000_000);
        drop(writer);

        let mut oversized = [b'x'; AUDIT_DIAGNOSTIC_BYTES + 1].as_slice();
        assert_eq!(
            read_audit_counts(&mut oversized, clock() + 1_000_000_000),
            None
        );
        assert_eq!(oversized, b"x");
        Ok(())
    }
}
