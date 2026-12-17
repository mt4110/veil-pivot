//! Integer quantiles for bounded samples.

use serde::Serialize;

/// Nearest-rank summary with no fabricated measurements for an empty sample.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Quantiles<T> {
    min: Option<T>,
    p50: Option<T>,
    p95: Option<T>,
    max: Option<T>,
}

impl<T: std::fmt::Display> Quantiles<T> {
    pub(crate) fn display(&self) -> String {
        match (&self.p50, &self.p95) {
            (Some(p50), Some(p95)) => format!("{p50} / {p95}"),
            _ => "—".into(),
        }
    }
}

pub(crate) fn quantiles<T: Copy + Ord>(mut values: Vec<T>) -> Quantiles<T> {
    values.sort_unstable();
    let sample = |percent: usize| {
        (values.len() * percent)
            .div_ceil(100)
            .checked_sub(1)
            .and_then(|index| values.get(index))
            .copied()
    };
    Quantiles {
        min: values.first().copied(),
        p50: sample(50),
        p95: sample(95),
        max: values.last().copied(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_and_null() {
        let empty = quantiles::<u64>(vec![]);
        assert_eq!(empty.p50, None);
        let full = quantiles((1..=60).collect());
        assert_eq!(
            (full.min, full.p50, full.p95, full.max),
            (Some(1), Some(30), Some(57), Some(60))
        );
        assert_eq!(quantiles(vec![-1]).p95, Some(-1));
    }
}
