//! Timestamp observations received from the supervising pipe.

use pivot_evidence::wire::{Audit, Emitted};

pub(crate) fn collect(records: Vec<Emitted>, now: impl FnOnce() -> u64) -> Option<Vec<Audit>> {
    if !(1..=2).contains(&records.len())
        || records.iter().any(|r| {
            !matches!(r.layer.as_str(), "network" | "proxy" | "app" | "storage")
                || r.result != if r.reason.is_some() { "deny" } else { "allow" }
        })
        || records.windows(2).any(|p| {
            p[0].emit_ns > p[1].emit_ns
                || p[0].layer != "proxy"
                || p[1].layer != "app"
                || p[0].reason.is_some()
        })
    {
        return None;
    }
    let seen_ns = now();
    records
        .into_iter()
        .map(|r| {
            if r.emit_ns > seen_ns {
                return None;
            }
            Some(Audit {
                layer: r.layer,
                result: r.result,
                reason: r.reason,
                emit_ns: r.emit_ns,
                seen_ns,
            })
        })
        .collect()
}
