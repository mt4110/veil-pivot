//! Reconstruct expected semantics from fixed model, never from report aggregates.

use crate::wire::{self, Backup, Kind, Object, Trial};
use pivot_core::{
    fixtures::{LAB_MASKS, case, mask_for},
    lattice::Model,
    transition::{Decision, State},
    types::{Head, Operation, Outcome, Row, Slot, Version},
};
use std::io::{self, BufRead};

/// Compute a SHA-256 digest including any final LF.
pub fn sha256(bytes: &[u8]) -> [u8; wire::DIGEST_BYTES] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// Error in the submitted evidence. A complete result requires every step.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Invalid {
    reason: &'static str,
    audit: Option<Decision>,
}

fn invalid(reason: &'static str) -> Invalid {
    Invalid {
        reason,
        audit: None,
    }
}

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason)
    }
}
impl std::error::Error for Invalid {}
impl From<Invalid> for io::Error {
    fn from(error: Invalid) -> Self {
        Self::new(io::ErrorKind::InvalidData, error)
    }
}

pub(crate) const LAYERS: [&str; 4] = ["network", "proxy", "app", "storage"];

pub(crate) fn expected_visits(d: &Decision, layer: &str, result: &str) -> usize {
    d.visits
        .iter()
        .flatten()
        .filter(|v| {
            v.layer.label() == layer && result == if v.reason.is_some() { "deny" } else { "allow" }
        })
        .count()
}

#[derive(Debug)]
struct AuditError {
    reason: Invalid,
    diagnostic: String,
}
impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.reason.fmt(f)
    }
}
impl std::error::Error for AuditError {}

/// Fixed JSON for a rejected audit. Never forward strings supplied by the worker.
pub fn audit_diagnostic(error: &io::Error) -> Option<&str> {
    error
        .get_ref()?
        .downcast_ref::<AuditError>()
        .map(|e| e.diagnostic.as_str())
}

// Scope the counts to this mask and row through the first failing trial. Every
// block of ten slots schedules each mask once. Do not count unexecuted slots as lost.
fn audit_error(reason: Invalid, t: &Trial, d: &Decision, prior: &[Trial]) -> io::Error {
    let repetitions = usize::from(t.slot) / LAB_MASKS.len() + 1;
    let mut by_layer = Vec::new();
    for layer in LAYERS {
        for result in ["allow", "deny"] {
            let expected = repetitions * expected_visits(d, layer, result);
            let observed = prior
                .iter()
                .chain([t])
                .filter(|r| r.mask == t.mask && r.row == t.row)
                .flat_map(|r| &r.audit)
                .filter(|a| a.layer == layer && a.result == result)
                .count();
            if expected != 0 || observed != 0 {
                by_layer.push(serde_json::json!({ "layer":layer, "result":result, "expected":expected, "observed":observed }));
            }
        }
    }
    let diagnostic = serde_json::json!({
        "error": reason.reason, "slot": t.slot, "mask": t.mask, "row": t.row,
        "expected": d.visits.iter().flatten().count(), "observed": t.audit.len(),
        "latency_ns": null, "through_slot": by_layer
    })
    .to_string();
    io::Error::new(
        io::ErrorKind::InvalidData,
        AuditError { reason, diagnostic },
    )
}

fn fixtures(versions: &[Version; 3]) -> Backup {
    let mut backup = Backup::default();
    for (index, state) in versions.iter().enumerate() {
        let key = format!("o{index}");
        let object = |version: &str, generator: &str| {
            let bytes = format!("veil-pivot/v1/{key}/{generator}\n");
            Object {
                key: key.clone(),
                version: version.into(),
                len: bytes.len() as u8,
                sha256: wire::hex(&sha256(bytes.as_bytes())),
            }
        };
        let original = object("v0", "original");
        backup.before.push(original.clone());
        match state.head {
            Head::Original => backup.head.push(original.clone()),
            Head::Alternate => backup.head.push(object("v1", "alternate")),
            Head::Absent => {}
        }
        if state.original_available {
            backup.available.push(original);
        }
    }
    if backup.available.len() == 3 {
        backup.restored = backup
            .available
            .iter()
            .cloned()
            .map(|mut obj| {
                obj.version = "copy".into();
                obj
            })
            .collect();
    }
    backup
}

/// Sequential, bounded reconciler for exactly one run.
pub struct Reconciler {
    id: String,
    position: usize,
    time: u64,
    model: Model,
    state: State,
}
impl Reconciler {
    /// Require a valid run identifier from the verified build metadata.
    pub fn new(run: &str) -> Result<Self, Invalid> {
        if !wire::is_hex(run, 32) {
            return Err(invalid("invalid_run_id"));
        }
        Ok(Self {
            id: run.to_owned(),
            position: 0,
            time: 0,
            model: Model::default(),
            state: State::default(),
        })
    }

    pub(crate) fn check(&mut self, t: &Trial, prior: &[Trial]) -> io::Result<()> {
        self.push(t).map_err(|reason| match reason.audit {
            Some(d) => audit_error(reason, t, &d, prior),
            None => reason.into(),
        })
    }

    /// Compare one trial with the fixed schedule, both evaluators and its measured views.
    /// Discard this reconciler if a trial fails.
    pub fn push(&mut self, t: &Trial) -> Result<(), Invalid> {
        let slot =
            Slot::new((self.position / 28) as u16).ok_or(invalid("unexpected_extra_trial"))?;
        let row = Row::new((self.position % 28) as u8).ok_or(invalid("invalid_row"))?;
        let spec = case(row);
        let mask = mask_for(slot);
        if row.get() == 0 {
            self.state = State::default();
        }
        if t.kind != Kind::Trial
            || t.v != wire::VERSION
            || t.run != self.id
            || (t.slot, t.mask, t.row) != (slot.get(), mask, row.get())
            || t.lane != spec.lane.label()
            || t.scenario != spec.scenario.label()
            || t.resource != spec.resource.label()
            || t.op != spec.operation.label()
        {
            return Err(invalid("unexpected_trial_identity"));
        }
        let d = self.state.step(mask, row);
        if d.out != self.model.outcome(mask, row)
            || t.out != d.out.label()
            || t.parent != d.parent
            || t.reason.as_deref() != d.reason.map(|r| r.label())
            || t.stop.as_deref() != d.stop.map(|l| l.label())
            || t.receipt != (spec.operation == Operation::Deliver && d.out == Outcome::Allowed)
        {
            return Err(invalid("decision_mismatch"));
        }
        if d.out == Outcome::Skipped {
            if t.start_ns.is_some() || !t.audit.is_empty() {
                return Err(Invalid {
                    reason: "unexpected_audit",
                    audit: Some(d),
                });
            }
        } else {
            let start = t.start_ns.ok_or(invalid("missing_start_time"))?;
            if start < self.time {
                return Err(invalid("clock_regression"));
            }
            let expected_count = d.visits.iter().flatten().count();
            if t.audit.len() != expected_count {
                return Err(Invalid {
                    reason: "audit_count_mismatch",
                    audit: Some(d),
                });
            }
            let mut previous_emit = start;
            let mut previous_seen = start;
            for (observed, expected) in t.audit.iter().zip(d.visits.into_iter().flatten()) {
                if observed.layer != expected.layer.label()
                    || observed.reason.as_deref() != expected.reason.map(|r| r.label())
                    || observed.result
                        != if expected.reason.is_some() {
                            "deny"
                        } else {
                            "allow"
                        }
                {
                    return Err(Invalid {
                        reason: "audit_mismatch",
                        audit: Some(d),
                    });
                }
                if observed.emit_ns < previous_emit
                    || observed.seen_ns < observed.emit_ns
                    || observed.seen_ns < previous_seen
                {
                    return Err(invalid("clock_regression"));
                }
                previous_emit = observed.emit_ns;
                previous_seen = observed.seen_ns;
            }
            if t.audit
                .first()
                .is_some_and(|first| first.seen_ns < previous_emit)
            {
                return Err(invalid("collect_before_last_emission"));
            }
            self.time = previous_seen;
        }
        if spec.operation == Operation::Restore && d.out != Outcome::Skipped {
            let expected = self.state.backup(spec.lane).map(fixtures);
            if t.backup != expected {
                return Err(invalid("backup_mismatch"));
            }
        } else if t.backup.is_some() {
            return Err(invalid("unexpected_backup"));
        }
        self.position += 1;
        Ok(())
    }

    /// Reject an otherwise valid but incomplete stream.
    pub fn finish(self) -> Result<(), Invalid> {
        if self.position == wire::TRIALS_PER_RUN {
            Ok(())
        } else {
            Err(invalid("incomplete_trials"))
        }
    }
}

/// Read, reconcile and return a complete run without using any saved aggregates.
pub fn read_trials(reader: &mut impl BufRead, id: &str) -> io::Result<Vec<Trial>> {
    let mut verifier = Reconciler::new(id)?;
    let mut trials = Vec::with_capacity(wire::TRIALS_PER_RUN);
    while let Some(trial) = wire::read_frame(reader)? {
        verifier.check(&trial, &trials)?;
        trials.push(trial);
    }
    verifier.finish()?;
    Ok(trials)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::wire::Audit;

    pub(crate) const ID: &str = "0123456789abcdef0123456789abcdef";

    // The synthetic stream is only available inside the crate's test binary.
    pub(crate) fn fake_stream() -> Vec<Trial> {
        let mut trials = Vec::new();
        for slot in (0..600).filter_map(Slot::new) {
            let mask = mask_for(slot);
            let mut state = State::default();
            for row in (0..28).filter_map(Row::new) {
                let spec = case(row);
                let d = state.step(mask, row);
                let start = trials.len() as u64 * 100;
                trials.push(Trial {
                    kind: Kind::Trial,
                    v: 1,
                    run: ID.into(),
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
                    receipt: spec.operation == Operation::Deliver && d.out == Outcome::Allowed,
                    start_ns: (d.out != Outcome::Skipped).then_some(start),
                    audit: d
                        .visits
                        .into_iter()
                        .flatten()
                        .map(|v| Audit {
                            layer: v.layer.label().into(),
                            result: if v.reason.is_some() { "deny" } else { "allow" }.into(),
                            reason: v.reason.map(|r| r.label().into()),
                            emit_ns: start + 10,
                            seen_ns: start + 15,
                        })
                        .collect(),
                    backup: if spec.operation == Operation::Restore && d.out != Outcome::Skipped {
                        state.backup(spec.lane).map(fixtures)
                    } else {
                        None
                    },
                });
            }
        }
        trials
    }

    #[test]
    fn rejects_semantic_tampering_and_incomplete_runs() -> Result<(), Box<dyn std::error::Error>> {
        let good = fake_stream();
        let mut bytes = Vec::new();
        for row in &good {
            wire::write_frame(&mut bytes, row)?;
        }
        assert_eq!(read_trials(&mut bytes.as_slice(), ID)?, good);
        for tamper in [
            |r: &mut Trial| r.run = "11111111111111111111111111111111".into(),
            |r: &mut Trial| r.row = 13,
            |r: &mut Trial| r.audit.clear(),
            |r: &mut Trial| r.audit.push(r.audit[0].clone()),
            |r: &mut Trial| r.audit[0].emit_ns = u64::MAX,
            |r: &mut Trial| r.reason = Some("segmented".into()),
        ] {
            let mut first = good[0].clone();
            tamper(&mut first);
            assert!(Reconciler::new(ID)?.push(&first).is_err());
        }
        let mut state = Reconciler::new(ID)?;
        for row in &good[..15] {
            state.push(row)?;
        }
        let mut restore = good[15].clone();
        if let Some(backup) = &mut restore.backup {
            backup.before[0].sha256 = "0".repeat(64);
        }
        assert!(state.push(&restore).is_err());
        assert!(Reconciler::new(ID)?.finish().is_err());
        Ok(())
    }

    #[test]
    fn audit_diagnostics_cover_only_the_checked_prefix() -> Result<(), Box<dyn std::error::Error>> {
        let mut rows = fake_stream();
        let index = 10 * 28 + 25; // Second occurrence of mask 255, proxy then app.
        let mut bytes = Vec::new();
        rows[index].audit.pop();
        for row in &rows[..=index] {
            wire::write_frame(&mut bytes, row)?;
        }
        let offline = read_trials(&mut bytes.as_slice(), ID)
            .err()
            .ok_or("missing offline error")?;
        let live = crate::protocol::receive(&mut bytes.as_slice(), wire::Action::Run, ID)
            .err()
            .ok_or("missing live error")?;
        for error in [offline, live] {
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            let diagnostic = audit_diagnostic(&error).ok_or("missing diagnostic")?;
            let data: serde_json::Value = serde_json::from_str(diagnostic)?;
            assert_eq!(
                data,
                serde_json::json!({
                    "error":"audit_count_mismatch", "slot":10, "mask":255, "row":25,
                    "expected":2,"observed":1,"latency_ns":null,
                    "through_slot":[
                        {"layer":"proxy","result":"allow","expected":2,"observed":2},
                        {"layer":"app","result":"allow","expected":2,"observed":1}
                    ]
                })
            );
        }
        rows[index].audit[0].layer = "untrusted".into();
        let error = crate::report::render(ID, &rows)
            .err()
            .ok_or("missing render error")?;
        assert!(
            !audit_diagnostic(&error)
                .ok_or("missing diagnostic")?
                .contains("untrusted")
        );
        let short = read_trials(&mut &b""[..], ID)
            .err()
            .ok_or("incomplete run accepted")?;
        assert_eq!(short.kind(), io::ErrorKind::InvalidData);
        assert!(audit_diagnostic(&short).is_none());
        Ok(())
    }

    #[test]
    fn nullable_fields_are_required_on_decode() -> io::Result<()> {
        let good = fake_stream();
        let mut raw = serde_json::to_value(&good[0])?;
        if let Some(object) = raw.as_object_mut() {
            object.remove("parent");
        }
        let mut bytes = Vec::new();
        wire::write_frame(&mut bytes, &raw)?;
        assert!(wire::read_frame::<Trial>(&mut bytes.as_slice()).is_err());
        Ok(())
    }
}
