//! Guarded worker process tree and bounded anonymous-pipe protocol.

use crate::{
    collector, guard, policy,
    sandbox::{self, Role},
    store::Store,
};
use pivot_core::{
    fixtures::{Request, case, mask_for},
    transition::{Decision, State},
    types::{Head, Lane, Operation, Outcome, Row, SLOTS, Slot, Version, control::W},
};
use pivot_evidence::wire::{self, Action, ChildFrame as Frame, End, Kind, Ready, Start, Trial};
use rustix::{
    fs::{self, Mode, OFlags, ResolveFlags},
    time::{self, ClockId},
};
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    os::fd::{AsFd, AsRawFd, OwnedFd},
    time::Duration,
};

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}
fn clock(id: ClockId) -> u64 {
    let now = time::clock_gettime(id);
    (now.tv_sec as u64) * 1_000_000_000 + (now.tv_nsec as u64)
}

struct Timed<T> {
    inner: T,
    limit: u64,
    control: Option<i32>,
}

fn active(limit: u64, control: Option<i32>) -> io::Result<()> {
    // write_all and read_exact retry Interrupted. Cancellation must be terminal.
    if sandbox::stop_signal() != 0 {
        return Err(io::Error::other("stop_requested"));
    }
    if clock(ClockId::Boottime) >= limit {
        return Err(io::ErrorKind::TimedOut.into());
    }
    if let Some(fd) = control
        && sandbox::poll(fd, libc::POLLIN, 0)? != 0
    {
        return Err(invalid("unexpected_control_or_disconnect"));
    }
    Ok(())
}

impl<T: AsRawFd> Timed<T> {
    fn wait(&self, event: i16) -> io::Result<()> {
        loop {
            active(self.limit, self.control)?;
            let left = self.limit.saturating_sub(clock(ClockId::Boottime));
            match sandbox::poll(
                self.inner.as_raw_fd(),
                event,
                Duration::from_nanos(left).as_millis().min(50) as i32 + 1,
            ) {
                Ok(0) => {}
                Ok(_) => return active(self.limit, self.control),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
}
impl<T: Read + AsRawFd> Read for Timed<T> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        loop {
            self.wait(libc::POLLIN)?;
            match self.inner.read(b) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) => {}
                result => return result,
            }
        }
    }
}
impl<T: Write + AsRawFd> Write for Timed<T> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        loop {
            self.wait(libc::POLLOUT)?;
            match self.inner.write(b) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) => {}
                result => return result,
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        active(self.limit, self.control)?;
        self.inner.flush()
    }
}

fn frame<R: BufRead>(r: &mut R) -> io::Result<Frame> {
    wire::read_frame(r)?.ok_or_else(|| invalid("peer_closed"))
}

struct Peer {
    pid: i32,
    input: BufReader<Timed<File>>,
    output: Timed<File>,
}
impl Peer {
    fn ask(&mut self, msg: &Frame) -> io::Result<Frame> {
        wire::write_frame(&mut self.output, msg)?;
        frame(&mut self.input)
    }
}

fn reap(pid: &mut i32, limit: u64, control: Option<i32>) -> io::Result<bool> {
    while *pid > 0 {
        // Cleanup after a stop must still reap children, within its own deadline.
        if control.is_some() {
            active(limit, control)?;
        } else if clock(ClockId::Boottime) >= limit {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match sandbox::try_wait_child(*pid) {
            Ok(Some(success)) => {
                *pid = 0;
                return Ok(success);
            }
            Ok(None) => match sandbox::poll(-1, 0, 1) {
                Err(e) if e.kind() != io::ErrorKind::Interrupted => return Err(e),
                _ => {}
            },
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Err(invalid("missing_child"))
}

const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_XDEV)
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);
fn open_dir(fd: &OwnedFd, name: &str) -> io::Result<OwnedFd> {
    let dir = fs::openat2(
        fd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE,
    )?;
    let info = fs::fstat(&dir)?;
    if info.st_uid != 65532 || info.st_gid != 65532 || info.st_mode & 0o7777 != 0o700 {
        return Err(invalid("bad_store_directory"));
    }
    Ok(dir)
}
fn build_dir(fd: &OwnedFd, name: &str) -> io::Result<OwnedFd> {
    fs::mkdirat(fd, name, Mode::RUSR | Mode::WUSR | Mode::XUSR)?;
    open_dir(fd, name)
}
struct Layout([OwnedFd; 3]);
impl Layout {
    fn prepare(lab: OwnedFd) -> io::Result<Self> {
        rustix::process::umask(Mode::from_raw_mode(0o077));
        let dirs = [
            build_dir(&lab, "vault")?,
            build_dir(&lab, "data")?,
            build_dir(&lab, "restore")?,
        ];
        for dir in &dirs {
            for slot in 0..SLOTS {
                let dir = build_dir(dir, &format!("{slot:03}"))?;
                build_dir(&dir, "c")?;
                build_dir(&dir, "l")?;
            }
        }
        Ok(Self(dirs))
    }
    fn get(&self, slot: Slot, lane: Lane) -> io::Result<[OwnedFd; 3]> {
        if lane == Lane::Normal {
            return Err(invalid("invalid_store_lane"));
        }
        let mut dirs = self.0.iter().map(|root| {
            let parent = open_dir(root, &format!("{:03}", slot.get()))?;
            open_dir(&parent, lane.label())
        });
        let mut take = || dirs.next().ok_or_else(|| invalid("missing_store_root"))?;
        Ok([take()?, take()?, take()?])
    }
}
struct ActiveStore {
    slot: Slot,
    lane: Lane,
    files: Store,
    versions: [Version; 3],
    row: u8,
}

fn store_decision(
    layout: &Layout,
    working: &mut Option<ActiveStore>,
    slot: Slot,
    row: Row,
    now: impl FnMut() -> u64,
) -> io::Result<Frame> {
    let spec = case(row);
    if matches!(row.get(), 12 | 21) {
        if working.is_some() {
            return Err(invalid("store_busy"));
        }
        let [vault, data, restore] = layout.get(slot, spec.lane)?;
        *working = Some(ActiveStore {
            slot,
            lane: spec.lane,
            files: Store::initialize(vault, data, restore)?,
            versions: [Version::INITIAL; 3],
            row: row.get(),
        });
    }
    let store = working
        .as_mut()
        .ok_or_else(|| invalid("store_uninitialized"))?;
    if (store.slot, store.lane, store.row) != (slot, spec.lane, row.get()) {
        return Err(invalid("invalid_store_order"));
    }
    let mask = mask_for(slot);
    let (d, emitted) = policy::audited(slot, row, &store.versions, now);
    let backup = match spec.request {
        Request::Change(k) => {
            store.row += 1;
            if d.out == Outcome::Allowed {
                store.versions[k] = if k == 0 {
                    Version {
                        head: Head::Absent,
                        original_available: false,
                    }
                } else {
                    store.files.register_alternate(k)?;
                    Version {
                        head: Head::Alternate,
                        original_available: mask & W != 0,
                    }
                };
            }
            None
        }
        Request::Restore => {
            let store = working
                .take()
                .ok_or_else(|| invalid("store_uninitialized"))?;
            Some(store.files.measure(&store.versions)?)
        }
        _ => return Err(invalid("store_operation")),
    };
    Ok(decision_frame(slot, row, d, false, backup, emitted))
}

fn decision_frame(
    slot: Slot,
    row: Row,
    d: Decision,
    receipt: bool,
    backup: Option<wire::Backup>,
    emitted: Vec<wire::Emitted>,
) -> Frame {
    Frame::Decision {
        slot: slot.get(),
        row: row.get(),
        out: d.out.label().into(),
        reason: d.reason.map(|r| r.label().into()),
        receipt,
        backup,
        emitted,
    }
}

fn child(
    role: Role,
    lab: OwnedFd,
    inbound: OwnedFd,
    outbound: OwnedFd,
    limit: u64,
    origin: u64,
) -> io::Result<()> {
    let layout = if role == Role::Store {
        Some(Layout::prepare(lab)?)
    } else {
        drop(lab);
        None
    };
    let roots = layout.as_ref().map(|v| v.0.each_ref().map(AsFd::as_fd));
    sandbox::restrict(role, roots.as_ref().map_or(&[], |v| v.as_slice()))?;
    let mut input = BufReader::new(Timed {
        inner: File::from(inbound),
        limit,
        control: None,
    });
    let mut output = Timed {
        inner: File::from(outbound),
        limit,
        control: None,
    };
    wire::write_frame(&mut output, &Frame::Ready { v: 1, guards: true })?;
    let Frame::Start { v: 1, action, run } = frame(&mut input)? else {
        return Err(invalid("child_start"));
    };
    if !wire::is_hex(&run, 32) {
        return Err(invalid("child_run_id"));
    }
    if action == Action::Doctor
        && let Some(layout) = &layout
    {
        let slot = Slot::new(0).ok_or_else(|| invalid("slot"))?;
        let [vault, data, restore] = layout.get(slot, Lane::Chain)?;
        crate::store::doctor(vault, data, restore)?;
    }
    let mut store = None;
    let mut sink = policy::Sink::default();
    let now = || clock(ClockId::Monotonic).saturating_sub(origin);
    loop {
        let response = match frame(&mut input)? {
            Frame::Finish {} if store.is_none() => {
                wire::write_frame(&mut output, &Frame::Done { ok: true })?;
                return Ok(());
            }
            Frame::Step { slot, row } if action == Action::Run => {
                let slot = Slot::new(slot).ok_or_else(|| invalid("slot"))?;
                let row = Row::new(row).ok_or_else(|| invalid("row"))?;
                match role {
                    Role::Policy => {
                        let (d, receipt, emitted) = policy::decide(&mut sink, slot, row, now)
                            .ok_or_else(|| invalid("policy_operation"))?;
                        decision_frame(slot, row, d, receipt, None, emitted)
                    }
                    Role::Store => store_decision(
                        layout.as_ref().ok_or_else(|| invalid("store_layout"))?,
                        &mut store,
                        slot,
                        row,
                        now,
                    )?,
                    _ => return Err(invalid("child_role")),
                }
            }
            Frame::Batch { slot, row, emitted }
                if role == Role::Collector && action == Action::Run =>
            {
                Slot::new(slot).ok_or_else(|| invalid("slot"))?;
                Row::new(row).ok_or_else(|| invalid("row"))?;
                Frame::Observed {
                    slot,
                    row,
                    audit: collector::collect(emitted, now)
                        .ok_or_else(|| invalid("collector_audit"))?,
                }
            }
            _ => return Err(invalid("unexpected_child_frame")),
        };
        wire::write_frame(&mut output, &response)?;
    }
}

fn start_peers(lab: OwnedFd, peers: &mut Vec<Peer>, limit: u64, origin: u64) -> io::Result<()> {
    for role in [Role::Policy, Role::Store, Role::Collector] {
        let (child_in, parent_out) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::NONBLOCK)?;
        let (parent_in, child_out) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::NONBLOCK)?;
        let pid = sandbox::fork()?;
        if pid == 0 {
            drop(parent_in);
            drop(parent_out);
            peers.clear();
            sandbox::close_stdio();
            sandbox::child_exit(
                if child(role, lab, child_in, child_out, limit, origin).is_ok() {
                    0
                } else {
                    3
                },
            );
        }
        drop(child_in);
        drop(child_out);
        peers.push(Peer {
            pid,
            input: BufReader::new(Timed {
                inner: File::from(parent_in),
                limit,
                control: None,
            }),
            output: Timed {
                inner: File::from(parent_out),
                limit,
                control: None,
            },
        });
    }
    Ok(())
}

fn audit_count(slot: u16, row: u8, expected: usize, observed: usize) -> io::Result<()> {
    if expected != observed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("audit_count {slot} {row} {expected} {observed}"),
        ));
    }
    Ok(())
}

fn relay(
    collector: &mut Peer,
    slot: u16,
    row: u8,
    decision: Decision,
    emitted: Vec<wire::Emitted>,
    start_ns: u64,
    now: impl Fn() -> u64,
) -> io::Result<Vec<wire::Audit>> {
    let visits = decision.visits.iter().flatten();
    audit_count(slot, row, visits.clone().count(), emitted.len())?;
    let sent = now();
    let mut prev = start_ns;
    for (e, visit) in emitted.iter().zip(visits) {
        if e.layer != visit.layer.label()
            || e.reason.as_deref() != visit.reason.map(|r| r.label())
            || e.result
                != if visit.reason.is_some() {
                    "deny"
                } else {
                    "allow"
                }
            || !(prev..=sent).contains(&e.emit_ns)
        {
            return Err(invalid("emitted_mismatch"));
        }
        prev = e.emit_ns;
    }
    let batch = Frame::Batch { slot, row, emitted };
    let Frame::Observed {
        slot: s,
        row: r,
        audit,
    } = collector.ask(&batch)?
    else {
        return Err(invalid("collector_frame"));
    };
    let received = now();
    if (s, r) != (slot, row) {
        return Err(invalid("collector_trial"));
    }
    let Frame::Batch { emitted, .. } = batch else {
        return Err(invalid("audit_batch"));
    };
    audit_count(slot, row, emitted.len(), audit.len())?;
    let mut prev = sent;
    for (a, e) in audit.iter().zip(emitted) {
        if a.layer != e.layer
            || a.reason != e.reason
            || a.result != e.result
            || a.emit_ns != e.emit_ns
            || !(prev..=received).contains(&a.seen_ns)
        {
            return Err(invalid("collector_mismatch"));
        }
        prev = a.seen_ns;
    }
    Ok(audit)
}

fn rows(
    peers: &mut [Peer],
    output: &mut impl Write,
    run: &str,
    origin: u64,
    control_fd: i32,
) -> io::Result<usize> {
    let mut count = 0;
    for slot in (0..SLOTS as u16).filter_map(Slot::new) {
        let mask = mask_for(slot);
        let mut state = State::default();
        for row in (0..28).filter_map(Row::new) {
            if sandbox::poll(control_fd, libc::POLLIN, 0)? != 0 {
                return Err(invalid("unexpected_control_or_disconnect"));
            }
            let spec = case(row);
            let d = state.step(mask, row);
            let (start_ns, receipt, audit, backup) = if d.out == Outcome::Skipped {
                (None, false, Vec::new(), None)
            } else {
                let time = clock(ClockId::Monotonic).saturating_sub(origin);
                let storage = matches!(spec.request, Request::Change(_) | Request::Restore);
                let Frame::Decision {
                    slot: s,
                    row: r,
                    out,
                    reason,
                    receipt,
                    backup,
                    emitted,
                } = peers[usize::from(storage)].ask(&Frame::Step {
                    slot: slot.get(),
                    row: row.get(),
                })?
                else {
                    return Err(invalid("decision_frame"));
                };
                if (s, r) != (slot.get(), row.get())
                    || out != d.out.label()
                    || reason.as_deref() != d.reason.map(|r| r.label())
                    || receipt
                        != (spec.operation == Operation::Deliver && d.out == Outcome::Allowed)
                {
                    return Err(invalid("worker_decision_mismatch"));
                }
                let audit = relay(&mut peers[2], s, r, d, emitted, time, || {
                    clock(ClockId::Monotonic).saturating_sub(origin)
                })?;
                (Some(time), receipt, audit, backup)
            };
            let t = Trial {
                kind: Kind::Trial,
                v: 1,
                run: run.into(),
                slot: slot.get(),
                mask,
                row: row.get(),
                lane: spec.lane.label().into(),
                scenario: spec.scenario.label().into(),
                resource: spec.resource.label().into(),
                op: spec.operation.label().into(),
                parent: d.parent,
                out: d.out.label().into(),
                reason: d.reason.map(|r| r.label().into()),
                stop: d.stop.map(|l| l.label().into()),
                receipt,
                start_ns,
                audit,
                backup,
            };
            wire::write_frame(output, &t)?;
            output.flush()?;
            count += 1;
        }
    }
    Ok(count)
}

pub(crate) fn run() -> io::Result<()> {
    let early = clock(ClockId::Boottime);
    let origin = clock(ClockId::Monotonic);
    let lab = guard::inspect()?;
    sandbox::traps()?;
    let timeout = early + 600_000_000_000;
    let mut peers = Vec::with_capacity(3);
    let result = (|| {
        start_peers(lab, &mut peers, timeout, origin)?;
        // Use unbuffered descriptors under Timed, including for stdout. A
        // blocking stdio flush could otherwise outlive the supervisor.
        let stdin = rustix::io::dup(io::stdin())?;
        let stdout = rustix::io::dup(io::stdout())?;
        for fd in [&stdin, &stdout] {
            fs::fcntl_setfl(fd, fs::fcntl_getfl(fd)? | OFlags::NONBLOCK)?;
        }
        sandbox::restrict(Role::Supervisor, &[])?;
        for peer in &mut peers {
            peer.input.get_mut().limit = early + 30_000_000_000;
            if !matches!(frame(&mut peer.input)?, Frame::Ready { v: 1, guards: true }) {
                return Err(invalid("child_not_ready"));
            }
            peer.input.get_mut().limit = timeout;
        }
        let mut output = Timed {
            inner: File::from(stdout),
            limit: early + 30_000_000_000,
            control: None,
        };
        let fd = stdin.as_raw_fd();
        let mut input = BufReader::new(Timed {
            inner: File::from(stdin),
            limit: (clock(ClockId::Boottime) + 10_000_000_000).min(timeout),
            control: None,
        });
        wire::write_frame(
            &mut output,
            &Ready {
                kind: Kind::Ready,
                v: 1,
                guards: true,
            },
        )?;
        output.flush()?;
        output.limit = timeout;
        let start =
            wire::read_frame::<Start>(&mut input)?.ok_or_else(|| invalid("start_missing"))?;
        if start.kind != Kind::Start
            || start.v != 1
            || !wire::is_hex(&start.run, 32)
            || !input.buffer().is_empty()
        {
            return Err(invalid("invalid_start"));
        }
        let msg = Frame::Start {
            v: 1,
            action: start.action,
            run: start.run.clone(),
        };
        output.control = Some(fd);
        for peer in &mut peers {
            peer.output.control = Some(fd);
            peer.input.get_mut().control = Some(fd);
            wire::write_frame(&mut peer.output, &msg)?;
        }
        let count = if start.action == Action::Run {
            rows(&mut peers, &mut output, &start.run, origin, fd)?
        } else {
            0
        };
        for peer in &mut peers {
            if !matches!(peer.ask(&Frame::Finish {})?, Frame::Done { ok: true }) {
                return Err(invalid("child_finish"));
            }
            if !reap(&mut peer.pid, timeout, Some(fd))? {
                return Err(invalid("child_exit"));
            }
            if !peer.input.fill_buf()?.is_empty() {
                return Err(invalid("extra_child_frame"));
            }
        }
        wire::write_frame(
            &mut output,
            &End {
                kind: Kind::End,
                v: 1,
                run: start.run,
                rows: count,
                children_ok: true,
            },
        )?;
        output.flush()
    })();
    let cleanup = clock(ClockId::Boottime) + 10_000_000_000;
    let mut pending = Vec::new();
    for peer in peers {
        if peer.pid > 0 {
            sandbox::kill_child(peer.pid);
            pending.push(peer.pid);
        }
    }
    for pid in &mut pending {
        let _ = reap(pid, cleanup, None);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    // The test harness owns stdout. A separate invocation of this exact
    // test uses its stdin/stderr pipes for one fixed sequence of replies.
    // No fork of a multithreaded test runner, and no hooks in the worker.
    fn test_collector() -> io::Result<()> {
        let mut input = io::stdin().lock();
        let mut output = File::from(rustix::io::dup(io::stderr())?);
        for fault in [
            "valid",
            "missing",
            "duplicate",
            "timestamp",
            "result",
            "seen",
        ] {
            let Frame::Batch { slot, row, emitted } = frame(&mut input)? else {
                return Err(invalid("expected_batch"));
            };
            let mut audit =
                collector::collect(emitted, || 140).ok_or_else(|| invalid("collect"))?;
            match fault {
                "missing" => audit.clear(),
                "duplicate" => audit.push(audit[0].clone()),
                "timestamp" => audit[0].emit_ns += 1,
                "result" => audit[0].result = "allow".into(),
                "seen" => audit[0].seen_ns = 125,
                _ => {}
            }
            wire::write_frame(&mut output, &Frame::Observed { slot, row, audit })?;
        }

        // Exercise cancellation in this independent process so parallel
        // tests in the parent retain their own signal dispositions.
        sandbox::traps()?;
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM)?;
        let limit = clock(ClockId::Boottime) + 1_000_000_000;
        while sandbox::stop_signal() == 0 && clock(ClockId::Boottime) < limit {
            std::thread::yield_now();
        }
        let mut writer = Timed {
            inner: output,
            limit,
            control: None,
        };
        assert_eq!(
            writer.write_all(b"x").err().map(|e| e.kind()),
            Some(io::ErrorKind::Other)
        );
        Ok(())
    }

    #[test]
    fn ipc_faults_and_reap_deadline() -> io::Result<()> {
        const MARKER: &str = "PIVOT_UNIT_TEST_COLLECTOR";
        if std::env::var_os(MARKER).is_some() {
            return test_collector();
        }
        let mut child = Command::new(std::env::current_exe()?)
            .args(["--exact", "runtime::tests::ipc_faults_and_reap_deadline"])
            .env(MARKER, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let limit = clock(ClockId::Boottime) + 5_000_000_000;
        let pipe = |fd: OwnedFd| Timed {
            inner: File::from(fd),
            limit,
            control: None,
        };
        let mut peer = Peer {
            pid: child.id() as i32,
            input: BufReader::new(pipe(
                child.stderr.take().ok_or_else(|| invalid("reader"))?.into(),
            )),
            output: pipe(child.stdin.take().ok_or_else(|| invalid("writer"))?.into()),
        };
        let (control, _host) = rustix::pipe::pipe()?;
        let fd = Some(control.as_raw_fd());
        let short = clock(ClockId::Boottime) + 2_000_000;
        assert_eq!(
            reap(&mut peer.pid, short, fd).err().map(|e| e.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        assert_eq!(peer.pid, child.id() as i32);

        let slot = Slot::new(1).ok_or_else(|| invalid("slot"))?;
        let row = Row::new(9).ok_or_else(|| invalid("row"))?;
        let (d, _, emitted) = policy::decide(&mut policy::Sink::default(), slot, row, || 115)
            .ok_or_else(|| invalid("decision"))?;
        let mut send = |records| {
            let times = std::cell::Cell::new(130);
            relay(&mut peer, 1, 9, d, records, 100, || times.replace(150))
        };
        // Rejected before relay. The first real batch must still be valid.
        let mut future = emitted.clone();
        future[0].emit_ns = 131;
        assert!(send(future).is_err());
        assert!(send(Vec::new()).is_err());
        assert!(send([emitted.clone(), emitted.clone()].concat()).is_err());
        assert_eq!(send(emitted.clone())?[0].emit_ns, 115);
        for reason in [
            "audit_count 1 9 1 0",
            "audit_count 1 9 1 2",
            "collector_mismatch",
            "collector_mismatch",
            "collector_mismatch",
        ] {
            assert_eq!(
                send(emitted.clone())
                    .err()
                    .map(|e| e.to_string())
                    .as_deref(),
                Some(reason)
            );
        }
        assert!(reap(&mut peer.pid, limit, fd)?);
        assert_eq!(peer.pid, 0);
        assert!(peer.input.fill_buf()?.is_empty());
        Ok(())
    }

    #[test]
    fn closed_control_aborts_even_with_a_writable_peer() -> io::Result<()> {
        let (control, host) = rustix::pipe::pipe()?;
        let (_reader, writer) = rustix::pipe::pipe()?;
        let mut timed = Timed {
            inner: File::from(writer),
            limit: clock(ClockId::Boottime) + 1_000_000_000,
            control: Some(control.as_raw_fd()),
        };
        drop(host);
        assert_eq!(
            timed.write_all(b"x").err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData)
        );
        Ok(())
    }
}
