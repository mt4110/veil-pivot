//! Generate deterministic reports from independently reconciled evidence.

use crate::{
    reconcile::{LAYERS, Reconciler, expected_visits},
    stats::{Quantiles, quantiles},
    wire::{Backup, Trial},
};
use pivot_core::{
    fixtures::{LAB_MASKS, case},
    transition::State,
    types::{REPETITIONS, ROWS_PER_SLOT, Row as ModelRow},
};
use serde::Serialize;
use std::{collections::BTreeMap, fmt::Write as _, io};

#[derive(Serialize)]
struct Report<'a> {
    v: u8,
    mode: &'static str,
    run: &'a str,
    profiles: Vec<Profile<'a>>,
    pairs: Vec<Pair<'a>>,
}
#[derive(Serialize)]
struct Profile<'a> {
    mask: u8,
    rows: Vec<Row<'a>>,
    stops: Vec<Stop<'a>>,
    backup: Vec<View>,
    latency: Vec<Latency<'a>>,
}
#[derive(Serialize)]
struct Row<'a> {
    row: u8,
    lane: &'a str,
    scenario: &'a str,
    resource: &'a str,
    op: &'a str,
    repetitions: usize,
    attempted: usize,
    allowed: usize,
    denied: usize,
    no_route: usize,
    skipped: usize,
    receipt: usize,
    reasons: BTreeMap<&'a str, usize>,
}
#[derive(Serialize)]
struct Stop<'a> {
    lane: &'a str,
    scenario: &'a str,
    first_row: u8,
    last_row: u8,
    counts: BTreeMap<&'a str, usize>,
}
#[derive(Serialize)]
struct View {
    lane: &'static str,
    row: u8,
    intact: Agreement,
    retained: Agreement,
    restored: Agreement,
}
#[derive(Default, Serialize)]
struct Agreement {
    all: usize,
    partial_or_none: usize,
    unattempted: usize,
    matched: [usize; 4],
}
#[derive(Serialize)]
struct Latency<'a> {
    row: u8,
    layer: &'a str,
    result: &'a str,
    expected: usize,
    observed: usize,
    emission: Quantiles<u64>,
    collection: Quantiles<u64>,
    delivery: Quantiles<u64>,
}
#[derive(Serialize)]
struct Pair<'a> {
    candidate: u8,
    baseline: u8,
    rows: Vec<PairRow<'a>>,
}
#[derive(Serialize)]
struct PairRow<'a> {
    row: u8,
    outcome_changes: usize,
    layers: Vec<PairLayer<'a>>,
}
#[derive(Serialize)]
struct PairLayer<'a> {
    layer: &'a str,
    paired: usize,
    excluded: usize,
    difference: Quantiles<i64>,
}

const STOP_GROUPS: [(usize, usize); 11] = [
    (0, 5),
    (6, 8),
    (9, 9),
    (10, 10),
    (11, 11),
    (12, 14),
    (16, 18),
    (19, 19),
    (20, 20),
    (21, 23),
    (25, 27),
];
type Slots<'a> = BTreeMap<(u8, u16), &'a [Trial]>;

impl Agreement {
    fn add(&mut self, count: Option<usize>) {
        if let Some(n) = count {
            self.matched[n] += 1;
            if n == 3 {
                self.all += 1;
            } else {
                self.partial_or_none += 1;
            }
        } else {
            self.unattempted += 1;
        }
    }
}

fn counts(backup: &Backup) -> [usize; 3] {
    [&backup.head, &backup.available, &backup.restored].map(|view| {
        backup
            .before
            .iter()
            .filter(|original| {
                view.iter().any(|m| {
                    m.key == original.key && m.len == original.len && m.sha256 == original.sha256
                })
            })
            .count()
    })
}

fn profile<'a>(mask: u8, slots: &Slots<'a>) -> Profile<'a> {
    let rows_for =
        |row: usize| -> Vec<&Trial> { (0..60).map(|r| &slots[&(mask, r)][row]).collect() };
    let rows = (0..28)
        .map(|index| {
            let copies = rows_for(index);
            let t = copies[0];
            let count = |out| copies.iter().filter(|t| t.out == out).count();
            let mut reasons = BTreeMap::new();
            for reason in copies.iter().filter_map(|t| t.reason.as_deref()) {
                *reasons.entry(reason).or_default() += 1;
            }
            Row {
                row: t.row,
                lane: &t.lane,
                scenario: &t.scenario,
                resource: &t.resource,
                op: &t.op,
                repetitions: copies.len(),
                attempted: copies.len() - count("skipped"),
                allowed: count("allowed"),
                denied: count("denied"),
                no_route: count("no_route"),
                skipped: count("skipped"),
                receipt: copies.iter().filter(|t| t.receipt).count(),
                reasons,
            }
        })
        .collect();
    let stops = STOP_GROUPS
        .into_iter()
        .map(|(a, b)| {
            let sample = &slots[&(mask, 0)][a];
            let mut groups = BTreeMap::new();
            for r in 0..60 {
                let group = &slots[&(mask, r)][a..=b];
                let stop = group
                    .iter()
                    .find_map(|t| t.stop.as_deref())
                    .unwrap_or_else(|| {
                        if group.iter().all(|t| t.out == "skipped") {
                            "not_attempted"
                        } else {
                            "none"
                        }
                    });
                *groups.entry(stop).or_default() += 1;
            }
            Stop {
                lane: &sample.lane,
                scenario: &sample.scenario,
                first_row: a as u8,
                last_row: b as u8,
                counts: groups,
            }
        })
        .collect();
    let backup = [(15, "c"), (24, "l")]
        .into_iter()
        .map(|(row, lane)| {
            let mut view = View {
                lane,
                row: row as u8,
                intact: Agreement::default(),
                retained: Agreement::default(),
                restored: Agreement::default(),
            };
            for trial in rows_for(row) {
                let c = trial.backup.as_ref().map(counts);
                view.intact.add(c.map(|a| a[0]));
                view.retained.add(c.map(|a| a[1]));
                view.restored.add(c.map(|a| a[2]));
            }
            view
        })
        .collect();
    let mut latency = Vec::new();
    // Each mask appears once per repetition. Replay one independent slot in
    // order so that skipped rows and proxy stops never create phantom visits.
    let mut state = State::default();
    for row in (0..ROWS_PER_SLOT as u8).filter_map(ModelRow::new) {
        let decision = state.step(mask, row);
        let copies = rows_for(usize::from(row.get()));
        for layer in LAYERS {
            for result in ["allow", "deny"] {
                let expected = REPETITIONS * expected_visits(&decision, layer, result);
                let mut emission = Vec::new();
                let mut collection = Vec::new();
                let mut delivery = Vec::new();
                for trial in &copies {
                    if let Some(start) = trial.start_ns {
                        for event in trial
                            .audit
                            .iter()
                            .filter(|a| a.layer == layer && a.result == result)
                        {
                            emission.push(event.emit_ns - start);
                            collection.push(event.seen_ns - start);
                            delivery.push(event.seen_ns - event.emit_ns);
                        }
                    }
                }
                if expected != 0 || !emission.is_empty() {
                    latency.push(Latency {
                        row: row.get(),
                        layer,
                        result,
                        observed: emission.len(),
                        expected,
                        emission: quantiles(emission),
                        collection: quantiles(collection),
                        delivery: quantiles(delivery),
                    });
                }
            }
        }
    }
    Profile {
        mask,
        rows,
        stops,
        backup,
        latency,
    }
}

fn pair<'a>(candidate: u8, slots: &Slots<'a>) -> io::Result<Pair<'a>> {
    let mut rows = Vec::new();
    for trial in slots[&(candidate, 0)] {
        let row = usize::from(trial.row);
        let mut layers = Vec::new();
        for layer in LAYERS {
            let mut difference = Vec::new();
            for r in 0..60 {
                let a = &slots[&(candidate, r)][row];
                let b = &slots[&(255, r)][row];
                let samples = |t: &Trial| {
                    t.audit
                        .iter()
                        .find(|a| a.layer == layer)
                        .zip(t.start_ns)
                        .map(|(a, start)| (a.result == "allow", a.seen_ns - start))
                };
                if let (Some((ak, av)), Some((bk, bv))) = (samples(a), samples(b))
                    && ak == bk
                {
                    let delta =
                        i64::try_from(i128::from(av) - i128::from(bv)).map_err(io::Error::other)?;
                    difference.push(delta);
                }
            }
            layers.push(PairLayer {
                layer,
                paired: difference.len(),
                excluded: 60 - difference.len(),
                difference: quantiles(difference),
            });
        }
        let outcome_changes = (0..60)
            .filter(|r| slots[&(candidate, *r)][row].out != slots[&(255, *r)][row].out)
            .count();
        rows.push(PairRow {
            row: trial.row,
            outcome_changes,
            layers,
        });
    }
    Ok(Pair {
        candidate,
        baseline: 255,
        rows,
    })
}

fn markdown(report: &Report<'_>) -> String {
    let lane = |row| ModelRow::new(row).map_or("—", |r| case(r).lane.label());
    let mut md =
        String::from("# Veil Pivot 閉域ラボ\n\n固定の合成モデル。10構成×60反復。時間は ns。\n");
    for profile in &report.profiles {
        let _ = writeln!(
            md,
            "\n## 構成 {}\n\n| 系列 | シナリオ | 資源 | 行 | 操作 | 許可 | 拒否 | 経路なし | 未試行 | 受領 |\n|---|---|---|---:|---|---:|---:|---:|---:|---:|",
            profile.mask
        );
        for r in &profile.rows {
            let _ = writeln!(
                md,
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                r.lane,
                r.scenario,
                r.resource,
                r.row,
                r.op,
                r.allowed,
                r.denied,
                r.no_route,
                r.skipped,
                r.receipt
            );
        }
        md.push_str("\n| 系列 | シナリオ | 行 | 最初の停止 | 回数 |\n|---|---|---|---|---:|\n");
        for s in &profile.stops {
            for (reason, count) in &s.counts {
                let _ = writeln!(
                    md,
                    "| {} | {} | {}–{} | {} | {} |",
                    s.lane, s.scenario, s.first_row, s.last_row, reason, count
                );
            }
        }
        md.push_str("\n3件中の一致件数ごとに反復数を示す。未試行は別に数える。\n\n| 系列 | 行 | 判定項目 | 0/3 | 1/3 | 2/3 | 3/3 | 未試行 |\n|---|---:|---|---:|---:|---:|---:|---:|\n");
        for b in &profile.backup {
            for (name, a) in [
                ("最新", &b.intact),
                ("原版", &b.retained),
                ("復元", &b.restored),
            ] {
                let [zero, one, two, three] = a.matched;
                let _ = writeln!(
                    md,
                    "| {} | {} | {name} | {zero} | {one} | {two} | {three} | {} |",
                    b.lane, b.row, a.unattempted
                );
            }
        }
        md.push_str(
            "\n| 系列 | 行 | 層 | 判定 | 観測 / 期待 | 収集遅延 p50 / p95 |\n|---|---:|---|---|---:|---:|\n",
        );
        for a in &profile.latency {
            let _ = writeln!(
                md,
                "| {} | {} | {} | {} | {} / {} | {} |",
                lane(a.row),
                a.row,
                a.layer,
                a.result,
                a.observed,
                a.expected,
                a.collection.display()
            );
        }
    }
    md.push_str("\n## 構成B（255）との対比較\n\n### 許否の差\n\n未試行と経路なしも区別し、各候補で結果が変わった行だけを示す。\n\n| 候補 | 系列 | 行 | 結果が異なる反復数 |\n|---:|---|---:|---:|\n");
    for pair in &report.pairs {
        for row in &pair.rows {
            if row.outcome_changes > 0 {
                let _ = writeln!(
                    md,
                    "| {} | {} | {} | {} / {REPETITIONS} |",
                    pair.candidate,
                    lane(row.row),
                    row.row,
                    row.outcome_changes
                );
            }
        }
    }
    md.push_str("\n### 収集遅延の差\n\n両方で同じ層の許否が一致する対がある場合のみ表示する。\n\n| 候補 | 系列 | 行 | 層 | 比較数 | 除外 | 候補−B p50 / p95 |\n|---:|---|---:|---|---:|---:|---:|\n");
    for pair in &report.pairs {
        for row in &pair.rows {
            for layer in &row.layers {
                if layer.paired > 0 {
                    let _ = writeln!(
                        md,
                        "| {} | {} | {} | {} | {} | {} | {} |",
                        pair.candidate,
                        lane(row.row),
                        row.row,
                        layer.layer,
                        layer.paired,
                        layer.excluded,
                        layer.difference.display()
                    );
                }
            }
        }
    }
    md.push_str("\n## 限界\n\n合成データの結果。実製品の脆弱性、検知率、復旧時間は測定対象外。\n");
    md
}

/// Revalidate the entire set and then regenerate both report formats.
pub fn render(run: &str, trials: &[Trial]) -> io::Result<(Vec<u8>, String)> {
    let mut verifier = Reconciler::new(run)?;
    for (index, trial) in trials.iter().enumerate() {
        verifier.check(trial, &trials[..index])?;
    }
    verifier.finish()?;
    let slots: Slots<'_> = trials
        .as_chunks::<28>()
        .0
        .iter()
        .map(|slot| ((slot[0].mask, slot[0].slot / 10), slot.as_slice()))
        .collect();
    let profiles = LAB_MASKS
        .into_iter()
        .map(|mask| profile(mask, &slots))
        .collect();
    let pairs = LAB_MASKS
        .into_iter()
        .filter(|&mask| mask != 255)
        .map(|mask| pair(mask, &slots))
        .collect::<io::Result<Vec<_>>>()?;
    let report = Report {
        v: 1,
        mode: "lab",
        run,
        profiles,
        pairs,
    };
    let mut json = serde_json::to_vec(&report)?;
    json.push(b'\n');
    Ok((json, markdown(&report)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reconcile::tests::{ID, fake_stream};

    #[test]
    fn reports_are_stable_and_distinguish_unattempted_restores() -> io::Result<()> {
        let trials = fake_stream();
        let (json, markdown) = render(ID, &trials)?;
        assert_eq!(render(ID, &trials)?, (json.clone(), markdown.clone()));
        let j: serde_json::Value = serde_json::from_slice(&json)?;
        assert_eq!(j["profiles"][1]["backup"][0]["restored"]["unattempted"], 60);
        assert_eq!(j["profiles"][8]["backup"][1]["restored"]["all"], 60);
        assert_eq!(j["profiles"][8]["backup"][1]["intact"]["matched"][1], 60);
        let profile_191 = markdown
            .split("## 構成 191\n")
            .nth(1)
            .and_then(|s| s.split("## 構成 127\n").next())
            .unwrap_or_default();
        assert!(profile_191.contains("| 0/3 | 1/3 | 2/3 | 3/3 | 未試行 |"));
        assert!(profile_191.contains("| l | 24 | 最新 | 0 | 60 | 0 | 0 | 0 |"));
        assert!(profile_191.contains("| l | 24 | 原版 | 0 | 0 | 0 | 60 | 0 |"));
        assert!(profile_191.contains("| l | 24 | 復元 | 0 | 0 | 0 | 60 | 0 |"));
        assert!(profile_191.contains("| c | 15 | 復元 | 0 | 0 | 0 | 0 | 60 |"));
        assert!(markdown.contains("| l | 24 | 復元 | 60 | 0 | 0 | 0 | 0 |"));
        let comparison = markdown.split("### 許否の差").nth(1).unwrap_or_default();
        let (changes, timings) = comparison
            .split_once("### 収集遅延の差")
            .unwrap_or_default();
        assert_eq!(changes.matches("| 191 | l | 22 | 60 / 60 |").count(), 1);
        assert!(!changes.contains("| 191 | l | 24 |"));
        assert!(!timings.contains("| 191 | l | 22 |"));
        assert!(timings.contains("| 191 | l | 24 | storage | 60 | 0 |"));
        Ok(())
    }

    #[test]
    fn expected_counts_survive_missing_all_or_some_observations()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut trials = fake_stream();
        for t in &mut trials {
            if t.mask == 255 && t.row == 25 {
                t.audit.retain(|a| a.layer == "proxy" && t.slot != 1);
            }
        }
        assert!(render(ID, &trials).is_err());
        let slots: Slots<'_> = trials
            .as_chunks::<28>()
            .0
            .iter()
            .map(|s| ((s[0].mask, s[0].slot / 10), s.as_slice()))
            .collect();
        let p = profile(255, &slots);
        let at = |layer: &str| {
            p.latency
                .iter()
                .find(|a| a.row == 25 && a.layer == layer && a.result == "allow")
        };
        let proxy = at("proxy").ok_or("missing proxy group")?;
        let app = at("app").ok_or("missing app group")?;
        assert_eq!((proxy.expected, proxy.observed), (60, 59));
        assert_eq!((app.expected, app.observed), (60, 0));
        assert_eq!(
            serde_json::to_value(&app.collection)?,
            serde_json::json!({"min":null,"p50":null,"p95":null,"max":null})
        );
        assert!(!p.latency.iter().any(|a| a.row == 15));
        let expected: usize = LAB_MASKS
            .into_iter()
            .map(|mask| {
                profile(mask, &slots)
                    .latency
                    .iter()
                    .map(|a| a.expected)
                    .sum::<usize>()
            })
            .sum();
        assert_eq!(expected, 16_200);
        Ok(())
    }
}
