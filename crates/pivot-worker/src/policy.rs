//! Fixed policy worker logic. Calls accept only a validated slot and row.

use pivot_core::{
    fixtures::{Request, case, mask_for},
    transition::{Decision, evaluate_with},
    types::{Outcome, Row, Slot, Version},
};
use pivot_evidence::wire::Emitted;

pub(crate) fn audited(
    slot: Slot,
    row: Row,
    versions: &[Version; 3],
    mut now: impl FnMut() -> u64,
) -> (Decision, Vec<Emitted>) {
    let mut emitted = Vec::with_capacity(2);
    let decision = evaluate_with(mask_for(slot), case(row), versions, |v| {
        let emit_ns = now();
        emitted.push(Emitted {
            layer: v.layer.label().into(),
            reason: v.reason.map(|r| r.label().into()),
            result: if v.reason.is_some() { "deny" } else { "allow" }.into(),
            emit_ns,
        });
    });
    (decision, emitted)
}

// One in-memory sink per policy process (one run). The only payload is the
// synthetic trial ID. The sink has no access to policy outcomes or I/O.
#[derive(Default)]
pub(crate) struct Sink {
    last: Option<(Slot, Row)>,
}

impl Sink {
    fn receive(&mut self, slot: Slot, row: Row) -> Option<()> {
        if !matches!(row.get(), 11 | 20)
            || self
                .last
                .is_some_and(|(s, r)| (s.get(), r.get()) >= (slot.get(), row.get()))
        {
            return None;
        }
        self.last = Some((slot, row));
        Some(())
    }

    fn receipt(&self, slot: Slot, row: Row, allowed_delivery: bool) -> Option<bool> {
        let observed = self.last == Some((slot, row));
        (observed == allowed_delivery).then_some(observed)
    }
}

pub(crate) fn decide(
    sink: &mut Sink,
    slot: Slot,
    row: Row,
    now: impl FnMut() -> u64,
) -> Option<(Decision, bool, Vec<Emitted>)> {
    let spec = case(row);
    if matches!(spec.request, Request::Change(_) | Request::Restore) {
        return None;
    }
    let (decision, emitted) = audited(slot, row, &[Version::INITIAL; 3], now);
    let deliver = matches!(spec.request, Request::Deliver) && decision.out == Outcome::Allowed;
    if deliver {
        sink.receive(slot, row)?;
    }
    let receipt = sink.receipt(slot, row, deliver)?;
    Some((decision, receipt, emitted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::collect;

    #[test]
    fn emitted_policy_decision_is_observed_without_synthesis() -> Result<(), &'static str> {
        let b = Slot::new(1).ok_or("slot")?;
        let row = Row::new(9).ok_or("row")?;
        let mut sink = Sink::default();
        let (d, received, emitted) = decide(&mut sink, b, row, || 115).ok_or("decision")?;
        assert!(!received);
        assert_eq!(d.reason.map(|r| r.label()), Some("binding"));
        let audit = collect(emitted, || 124).ok_or("collector")?;
        assert_eq!(audit.len(), 1);
        assert_eq!((audit[0].emit_ns, audit[0].seen_ns), (115, 124));
        assert!(collect(Vec::new(), || 124).is_none());

        let normal = Row::new(25).ok_or("row")?;
        let mut time = 0;
        let (_, _, emitted) = decide(&mut sink, b, normal, || {
            time += 1;
            time
        })
        .ok_or("normal")?;
        assert_eq!(emitted.len(), 2);
        assert_eq!(
            (emitted[0].layer.as_str(), emitted[0].emit_ns),
            ("proxy", 1)
        );
        assert_eq!((emitted[1].layer.as_str(), emitted[1].emit_ns), ("app", 2));
        Ok(())
    }

    #[test]
    fn sink_rejects_absent_duplicate_wrong_or_unexpected_receipts() -> Result<(), &'static str> {
        let a = Slot::new(0).ok_or("slot")?;
        let b = Slot::new(1).ok_or("slot")?;
        let chain = Row::new(11).ok_or("chain")?;
        let layer = Row::new(20).ok_or("layer")?;
        let mut sink = Sink::default();
        assert_eq!(sink.receipt(a, chain, true), None);
        assert!(sink.receive(a, Row::new(10).ok_or("row")?).is_none());
        assert!(decide(&mut sink, a, chain, || 1).ok_or("delivery")?.1);
        assert!(decide(&mut sink, a, chain, || 1).is_none());
        assert_eq!(sink.receipt(a, chain, false), None);
        assert_eq!(sink.receipt(a, layer, true), None);
        assert_eq!(sink.receipt(b, chain, true), None);
        assert!(decide(&mut sink, a, layer, || 2).ok_or("layer")?.1);
        assert!(!decide(&mut sink, b, layer, || 3).ok_or("deny")?.1);
        Ok(())
    }
}
