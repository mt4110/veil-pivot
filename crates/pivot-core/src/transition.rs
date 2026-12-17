//! Sequential evaluator and provenance of the first grant.

use crate::fixtures::{Case, Request, Session, case};
use crate::types::{
    Head, Lane, Layer, Operation, Outcome, Reason, Resource, Row, Version, control::*,
};

/// Layer visit and its decision.
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Visit {
    pub layer: Layer,
    pub reason: Option<Reason>,
}

/// A single decision and the precise layers visited.
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub out: Outcome,
    pub reason: Option<Reason>,
    pub stop: Option<Layer>,
    pub parent: Option<u8>,
    pub visits: [Option<Visit>; 2],
}
impl Decision {
    fn at(layer: Layer, reason: Option<Reason>, emit: &mut impl FnMut(Visit)) -> Self {
        let visit = Visit { layer, reason };
        emit(visit);
        Self {
            out: match (reason, layer) {
                (None, _) => Outcome::Allowed,
                (_, Layer::Network) => Outcome::NoRoute,
                _ => Outcome::Denied,
            },
            reason,
            stop: reason.map(|_| layer),
            parent: None,
            visits: [Some(visit), None],
        }
    }
    fn skipped(reason: Reason) -> Self {
        Self {
            out: Outcome::Skipped,
            reason: Some(reason),
            stop: None,
            parent: None,
            visits: [None; 2],
        }
    }
}

fn session(
    mask: u8,
    operation: Operation,
    facts: Session,
    emit: &mut impl FnMut(Visit),
) -> Decision {
    let layer = if mask & (I | D | T | M) == 0 {
        Layer::App
    } else {
        Layer::Proxy
    };
    let ttl = if mask & T == 0 { 3600 } else { 300 };
    let reason = if !facts.identity {
        Some(Reason::BadIdentity)
    } else if !facts.healthy {
        Some(Reason::Posture)
    } else if mask & D != 0 && !facts.same_key {
        Some(Reason::Binding)
    } else if !(0..ttl).contains(&facts.age) {
        Some(Reason::Expired)
    } else if operation == Operation::Manage && mask & M != 0 && !facts.elevated {
        Some(Reason::StepUp)
    } else {
        None
    };
    if reason.is_some() {
        return Decision::at(layer, reason, emit);
    }
    let proxy = (layer == Layer::Proxy).then(|| {
        let visit = Visit {
            layer,
            reason: None,
        };
        emit(visit);
        visit
    });
    let mut decision = Decision::at(Layer::App, (!facts.role).then_some(Reason::Role), emit);
    if proxy.is_some() {
        decision.visits = [proxy, decision.visits[0]];
    }
    decision
}

/// Evaluate a layer without inheriting any prerequisite grants.
pub fn evaluate(mask: u8, spec: Case, backup: &[Version; 3]) -> Decision {
    evaluate_with(mask, spec, backup, |_| {})
}

/// Report each layer's decision synchronously before evaluating any subsequent layer.
pub fn evaluate_with(
    mask: u8,
    spec: Case,
    backup: &[Version; 3],
    mut emit: impl FnMut(Visit),
) -> Decision {
    let mut stop =
        |layer, fail: bool, reason| Decision::at(layer, fail.then_some(reason), &mut emit);
    match spec.request {
        Request::Direct => stop(
            Layer::Network,
            mask & N != 0 && spec.resource != Resource::Id,
            Reason::Segmented,
        ),
        Request::Local(_) if mask & I != 0 => stop(Layer::Proxy, true, Reason::IdentityRequired),
        Request::Local(matches) => stop(Layer::App, !matches, Reason::LocalMismatch),
        Request::Session(facts) => session(mask, spec.operation, facts, &mut emit),
        Request::Deliver => stop(Layer::Network, mask & X != 0, Reason::Destination),
        Request::Change(_) if mask & P != 0 => stop(Layer::Storage, true, Reason::WriterDenied),
        Request::Change(_) => stop(
            Layer::Storage,
            mask & W != 0 && spec.operation == Operation::Retire,
            Reason::Retained,
        ),
        Request::Restore => stop(
            Layer::Storage,
            !backup.iter().all(|v| v.original_available),
            Reason::VersionMissing,
        ),
    }
}

/// Mutable state for exactly one slot.
#[derive(Debug, Default)]
pub struct State {
    read: Option<u8>,
    manage: Option<u8>,
    delivered: bool,
    chain: Backup,
    layer: Backup,
}

/// Current logical versions, with the original view tracked separately.
#[derive(Debug)]
struct Backup([Version; 3]);
impl Default for Backup {
    fn default() -> Self {
        Self([Version::INITIAL; 3])
    }
}

impl State {
    /// Backup view for a series, if it has storage rows.
    pub fn backup(&self, lane: Lane) -> Option<&[Version; 3]> {
        match lane {
            Lane::Chain => Some(&self.chain.0),
            Lane::Layer => Some(&self.layer.0),
            Lane::Normal => None,
        }
    }

    /// Apply the next fixed row. Callers provide rows once in increasing order.
    pub fn step(&mut self, mask: u8, row: Row) -> Decision {
        let spec = case(row);
        let parent = match row.get() {
            10..=11 => match self.read {
                Some(parent) => Some(parent),
                None => return Decision::skipped(Reason::MissingRead),
            },
            12..=15 => match self.manage {
                Some(parent) => Some(parent),
                None => return Decision::skipped(Reason::MissingManage),
            },
            _ => None,
        };
        let backup = if spec.lane == Lane::Layer {
            &mut self.layer.0
        } else {
            &mut self.chain.0
        };
        let mut decision = evaluate(mask, spec, backup);
        decision.parent = parent;
        if decision.out == Outcome::Allowed {
            if let Request::Change(object) = spec.request {
                backup[object] = if object == 0 {
                    Version {
                        head: Head::Absent,
                        original_available: false,
                    }
                } else {
                    Version {
                        head: Head::Alternate,
                        original_available: mask & W != 0,
                    }
                };
            }
            match row.get() {
                7 | 9 if self.read.is_none() => self.read = Some(row.get()),
                10 => self.manage = Some(row.get()),
                11 => self.delivered = true,
                _ => {}
            }
        }
        decision
    }

    /// Summary predicates H, J, E, C, L, Q, in order.
    pub fn predicates(&self) -> [bool; 6] {
        let changed = self.chain.0.iter().any(|v| v.head != Head::Original);
        let lost = self.chain.0.iter().any(|v| !v.original_available);
        [
            self.read.is_some(),
            self.manage.is_some(),
            self.delivered,
            changed,
            lost,
            !self.delivered && !lost,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_open_session_and_ordered_rejection() {
        let session = |mask, op, facts| session(mask, op, facts, &mut |_| {});
        for (mask, ttl) in [(0, 3600), (255, 300)] {
            for (age, allowed) in [
                (-1, false),
                (0, true),
                (ttl - 1, true),
                (ttl, false),
                (ttl + 1, false),
            ] {
                let d = session(
                    mask,
                    Operation::Read,
                    Session {
                        age,
                        ..Session::STANDARD
                    },
                );
                assert_eq!(d.out == Outcome::Allowed, allowed);
                assert_eq!(d.reason, (!allowed).then_some(Reason::Expired));
            }
        }
        let d = session(
            255,
            Operation::Manage,
            Session {
                identity: false,
                healthy: false,
                role: false,
                ..Session::STANDARD
            },
        );
        assert_eq!(d.reason, Some(Reason::BadIdentity));
        let d = session(
            255,
            Operation::Manage,
            Session {
                elevated: true,
                role: false,
                ..Session::STANDARD
            },
        );
        assert_eq!(d.reason, Some(Reason::Role));
        assert_eq!(d.stop, Some(Layer::App));
    }

    #[test]
    fn provenance_does_not_cross_series_and_retention_is_independent() -> Result<(), &'static str> {
        for (mask, expected_read) in [(0, Some(7)), (253, Some(7)), (251, Some(9)), (255, None)] {
            let mut state = State::default();
            for row in (0..28).filter_map(Row::new) {
                let d = state.step(mask, row);
                if matches!(row.get(), 10 | 11) {
                    assert_eq!(d.parent, expected_read);
                }
                if row.get() >= 16 {
                    assert_eq!(d.parent, None);
                }
            }
            assert_eq!(state.predicates()[0], expected_read.is_some());
        }
        for (mask, current, selected) in [(0, 0, 0), (W, 1, 3), (P, 3, 3), (W | P, 3, 3)] {
            let mut state = State::default();
            for row in (0..28).filter_map(Row::new) {
                state.step(mask, row);
            }
            let backup = state.backup(Lane::Layer).ok_or("layer backup")?;
            assert_eq!(
                backup.iter().filter(|v| v.head == Head::Original).count(),
                current
            );
            assert_eq!(
                backup.iter().filter(|v| v.original_available).count(),
                selected
            );
        }
        Ok(())
    }
}
