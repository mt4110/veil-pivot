//! Host-side worker protocol. The caller supplies a deadline-bounded transport.

use crate::{
    reconcile::Reconciler,
    wire::{self, Action, End, Kind, Ready, Start, Trial},
};
use std::io::{self, BufRead, Write};

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// Require the first worker frame to report an installed guard.
pub fn wait_ready(reader: &mut impl BufRead) -> io::Result<()> {
    let ready = wire::read_frame::<Ready>(reader)?.ok_or_else(|| invalid("ready_missing"))?;
    if ready.kind != Kind::Ready || ready.v != wire::VERSION || !ready.guards {
        return Err(invalid("invalid_ready"));
    }
    Ok(())
}

/// Send the fixed control frame. Call only after checking the running container.
pub fn start(writer: &mut impl Write, action: Action, run: &str) -> io::Result<()> {
    if !wire::is_hex(run, 32) {
        return Err(invalid("invalid_run_id"));
    }
    wire::write_frame(
        writer,
        &Start {
            kind: Kind::Start,
            v: wire::VERSION,
            action,
            run: run.into(),
        },
    )?;
    writer.flush()
}

/// Parse the expected number of rows and the terminal frame, then require clean EOF.
/// This certifies the stream only. Process exit and resource cleanup require separate checks.
pub fn receive(reader: &mut impl BufRead, action: Action, run: &str) -> io::Result<Vec<Trial>> {
    let mut verifier = Reconciler::new(run)?;
    let count = if action == Action::Run {
        wire::TRIALS_PER_RUN
    } else {
        0
    };
    let mut rows = Vec::with_capacity(count);
    for _ in 0..count {
        let row = wire::read_frame::<Trial>(reader)?.ok_or_else(|| invalid("trial_missing"))?;
        verifier.check(&row, &rows)?;
        rows.push(row);
    }
    if action == Action::Run {
        verifier.finish()?;
    }
    let end = wire::read_frame::<End>(reader)?.ok_or_else(|| invalid("end_missing"))?;
    if end.kind != Kind::End
        || end.v != wire::VERSION
        || end.run != run
        || end.rows != count
        || !end.children_ok
    {
        return Err(invalid("invalid_end"));
    }
    if !reader.fill_buf()?.is_empty() {
        return Err(invalid("data_after_end"));
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reconcile::tests::{ID, fake_stream};

    #[test]
    fn handshake_rejects_wrong_kind_and_trailing_or_partial_events() -> io::Result<()> {
        let mut channel = Vec::new();
        wire::write_frame(
            &mut channel,
            &Ready {
                kind: Kind::Ready,
                v: 1,
                guards: true,
            },
        )?;
        wait_ready(&mut channel.as_slice())?;
        assert!(
            wait_ready(&mut b"{\"type\":\"end\",\"v\":1,\"guards\":true}\n".as_slice()).is_err()
        );
        let mut out = Vec::new();
        start(&mut out, Action::Doctor, ID)?;
        assert_eq!(
            wire::read_frame::<Start>(&mut out.as_slice())?.map(|s| s.action),
            Some(Action::Doctor)
        );
        let mut end = Vec::new();
        wire::write_frame(
            &mut end,
            &End {
                kind: Kind::End,
                v: 1,
                run: ID.into(),
                rows: 0,
                children_ok: true,
            },
        )?;
        assert!(receive(&mut end.as_slice(), Action::Doctor, ID)?.is_empty());
        assert!(receive(&mut end.as_slice(), Action::Run, ID).is_err());
        assert!(receive(&mut &end[..end.len() - 1], Action::Doctor, ID).is_err());
        end.extend_from_slice(b"\n");
        assert!(receive(&mut end.as_slice(), Action::Doctor, ID).is_err());
        Ok(())
    }

    #[test]
    fn accepts_complete_fixture_stream() -> io::Result<()> {
        let rows = fake_stream();
        let mut bytes = Vec::new();
        for trial in &rows {
            wire::write_frame(&mut bytes, trial)?;
        }
        wire::write_frame(
            &mut bytes,
            &End {
                kind: Kind::End,
                v: 1,
                run: ID.into(),
                rows: rows.len(),
                children_ok: true,
            },
        )?;
        assert_eq!(receive(&mut bytes.as_slice(), Action::Run, ID)?, rows);
        Ok(())
    }
}
