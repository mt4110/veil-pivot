//! Render the independent set model through the portable CLI.

use pivot_core::{
    lattice::Model,
    types::{Outcome, Row},
};
use serde::Serialize;
use std::fmt::Write as _;

#[derive(Serialize)]
struct Plan {
    v: u8,
    mode: &'static str,
    profiles: Vec<Profile>,
    edges: Vec<Edge>,
    minimal: Vec<Minimal>,
}

#[derive(Serialize)]
#[allow(non_snake_case)]
struct Profile {
    mask: u8,
    direct: usize,
    H: bool,
    J: bool,
    E: bool,
    C: bool,
    L: bool,
    Q: bool,
    rows: Vec<&'static str>,
}

#[derive(Serialize)]
struct Edge {
    bit: u8,
    metrics: Vec<Metric>,
}
#[derive(Serialize)]
struct Metric {
    name: String,
    changed: usize,
    first: Option<[u8; 2]>,
}
#[derive(Serialize)]
struct Minimal {
    mask: u8,
    witnesses: Vec<Witness>,
}
#[derive(Serialize)]
struct Witness {
    bit: u8,
    mask: u8,
    row: u8,
}

const CONTROL_NAMES: [&str; 8] = ["N", "I", "D", "T", "M", "X", "P", "W"];
const PROPERTY_NAMES: [&str; 6] = ["H", "J", "E", "C", "L", "Q"];
const OUTCOME_LABELS: [&str; 4] = ["allowed", "no_route", "denied", "skipped"];

impl Profile {
    fn predicates(&self) -> [bool; 6] {
        [self.H, self.J, self.E, self.C, self.L, self.Q]
    }

    fn metrics(&self) -> Vec<usize> {
        self.predicates()
            .into_iter()
            .map(usize::from)
            .chain([self.direct])
            .chain(self.rows[16..].iter().map(|status| {
                OUTCOME_LABELS
                    .iter()
                    .position(|v| v == status)
                    .unwrap_or(OUTCOME_LABELS.len())
            }))
            .collect()
    }
}

fn build() -> Plan {
    let model = Model::default();
    let sets = model.predicates();
    let profiles: Vec<_> = (0..=255)
        .map(|mask| {
            let [h, j, e, c, l, q] = sets.map(|s| s.contains(mask));
            let rows: Vec<_> = (0..28)
                .filter_map(Row::new)
                .map(|row| model.outcome(mask, row).label())
                .collect();
            let direct = rows[..6]
                .iter()
                .filter(|&&o| o == Outcome::Allowed.label())
                .count();
            Profile {
                mask,
                direct,
                H: h,
                J: j,
                E: e,
                C: c,
                L: l,
                Q: q,
                rows,
            }
        })
        .collect();
    let values: Vec<_> = profiles.iter().map(Profile::metrics).collect();
    let edges = (0..8)
        .map(|bit| {
            let mut metrics: Vec<_> = PROPERTY_NAMES
                .into_iter()
                .chain(["direct"])
                .map(String::from)
                .chain((16..28).map(|row| format!("row_{row}")))
                .map(|name| Metric {
                    name,
                    changed: 0,
                    first: None,
                })
                .collect();
            for off in (0..=255u8).filter(|m| m & (1 << bit) == 0) {
                let on = off | (1 << bit);
                for ((metric, left), right) in metrics
                    .iter_mut()
                    .zip(&values[usize::from(off)])
                    .zip(&values[usize::from(on)])
                {
                    if left != right {
                        metric.changed += 1;
                        metric.first.get_or_insert([off, on]);
                    }
                }
            }
            Edge { bit, metrics }
        })
        .collect();
    let minimal = model
        .minimal()
        .map(|mask| {
            let witnesses = (0..8)
                .filter(|bit| mask & (1 << bit) != 0)
                .filter_map(|bit| {
                    let m = model.witness(mask ^ (1 << bit))?;
                    Some(Witness {
                        bit,
                        mask: m,
                        row: if sets[2].contains(m) { 11 } else { 15 },
                    })
                })
                .collect();
            Minimal { mask, witnesses }
        })
        .collect();
    Plan {
        v: 1,
        mode: "model",
        profiles,
        edges,
        minimal,
    }
}

/// Write the complete deterministic JSON or Markdown model to a stream.
pub fn write_plan(mut out: impl std::io::Write, json: bool) -> std::io::Result<()> {
    let plan = build();
    if json {
        serde_json::to_writer(&mut out, &plan)?;
        return out.write_all(b"\n");
    }
    let mut md = String::from(
        "# Veil Pivot ポリシー計算\n\n固定の合成モデルによる予測。Linuxラボの測定値は含まない。\n\n",
    );
    for (index, name) in PROPERTY_NAMES.iter().enumerate() {
        let count = plan
            .profiles
            .iter()
            .filter(|profile| profile.predicates()[index])
            .count();
        let _ = writeln!(md, "- {name} {count}/256");
    }
    md.push_str(
        "\n## 極小の十分条件と反例\n\n| 構成 | 外した条件 | 反例 | 行 |\n|---:|---|---:|---:|\n",
    );
    for m in &plan.minimal {
        for w in &m.witnesses {
            let _ = writeln!(
                md,
                "| {} | {} | {} | {} |",
                m.mask,
                CONTROL_NAMES[usize::from(w.bit)],
                w.mask,
                w.row
            );
        }
    }
    md.push_str(
        "\n## 1条件を切り替えた差\n\n| 条件 | 指標 | 変化した対 | 最初の例 |\n|---|---|---:|---|\n",
    );
    for edge in &plan.edges {
        for m in &edge.metrics {
            let pair = m
                .first
                .map_or_else(|| "—".into(), |[a, b]| format!("{a} → {b}"));
            let _ = writeln!(
                md,
                "| {} | {} | {}/128 | {} |",
                CONTROL_NAMES[usize::from(edge.bit)],
                m.name,
                m.changed,
                pair
            );
        }
    }
    md.push_str("\n## 全構成\n\n| 構成 | 直接到達 | H | J | E | C | L | Q |\n|---:|---:|---:|---:|---:|---:|---:|---:|\n");
    for p in &plan.profiles {
        let [h, j, e, c, l, q] = p.predicates().map(u8::from);
        let _ = writeln!(
            md,
            "| {} | {} | {h} | {j} | {e} | {c} | {l} | {q} |",
            p.mask, p.direct
        );
    }
    out.write_all(md.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edge_counts_and_minimal_witnesses_match_independent_tables() {
        let plan = build();
        let expected = [
            [0, 0, 0, 0, 0, 0],
            [64, 32, 32, 16, 8, 36],
            [64, 32, 32, 16, 8, 36],
            [0, 0, 0, 0, 0, 0],
            [0, 96, 0, 48, 24, 12],
            [0, 0, 96, 0, 0, 84],
            [0, 0, 0, 48, 24, 12],
            [0, 0, 0, 0, 24, 12],
        ];
        for (edge, counts) in plan.edges.iter().zip(expected) {
            for (metric, want) in edge.metrics.iter().zip(counts) {
                assert_eq!(metric.changed, want);
                assert_eq!(metric.first.is_some(), want > 0);
            }
        }
        assert_eq!(plan.edges[0].metrics[6].changed, 128);
        assert_eq!(plan.edges[3].metrics[8].changed, 128);
        let found: Vec<_> = plan
            .minimal
            .iter()
            .flat_map(|m| m.witnesses.iter().map(|w| (m.mask, w.bit, w.mask, w.row)))
            .collect();
        assert_eq!(
            found,
            [
                (6, 1, 4, 11),
                (6, 2, 2, 11),
                (48, 4, 32, 15),
                (48, 5, 16, 11),
                (96, 5, 64, 11),
                (96, 6, 32, 15),
                (160, 5, 128, 11),
                (160, 7, 32, 15)
            ]
        );
    }
}
