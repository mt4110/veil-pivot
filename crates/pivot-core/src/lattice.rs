//! Independent set evaluation of the 256 configurations.

use crate::types::{Outcome, Row};

/// A set of configurations with four 64-bit words.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Set([u64; 4]);
impl Set {
    const ALL: Self = Self([u64::MAX; 4]);
    const EMPTY: Self = Self([0; 4]);

    fn control(bit: u8) -> Self {
        let mut set = Self::EMPTY;
        for mask in 0..=u8::MAX {
            if mask & bit != 0 {
                let m = usize::from(mask);
                set.0[m / 64] |= 1 << (m % 64);
            }
        }
        set
    }

    fn union(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| self.0[i] | rhs.0[i]))
    }
    fn minus(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| self.0[i] & !rhs.0[i]))
    }

    /// Test set membership.
    pub fn contains(self, mask: u8) -> bool {
        let m = usize::from(mask);
        self.0[m / 64] & (1 << (m % 64)) != 0
    }
    /// Number of elements.
    pub fn count(self) -> u32 {
        self.0.into_iter().map(u64::count_ones).sum()
    }
}

/// Sets derived without inspecting sequential decisions.
pub struct Model {
    controls: [Set; 8],
    predicates: [Set; 6],
}
impl Default for Model {
    fn default() -> Self {
        let controls = core::array::from_fn(|bit| Set::control(1 << bit));
        let [_, i, d, _, m, x, p, w] = controls;
        let h = Set::ALL.minus(i).union(Set::ALL.minus(d));
        let j = h.minus(m);
        let e = h.minus(x);
        let c = j.minus(p);
        let l = c.minus(w);
        Self {
            controls,
            predicates: [h, j, e, c, l, Set::ALL.minus(e.union(l))],
        }
    }
}
impl Model {
    /// H, J, E, C, L, Q.
    pub fn predicates(&self) -> [Set; 6] {
        self.predicates
    }

    /// Derive an outcome from the fixed precondition and permit sets.
    pub fn outcome(&self, mask: u8, row: Row) -> Outcome {
        let [n, i, d, t, m, x, p, w] = self.controls;
        let [h, j, e, c, l, _] = self.predicates;
        let u = Set::ALL;
        let (pre, permitted) = match row.get() {
            0 | 1 | 2 | 4 | 5 => (u, u.minus(n)),
            6 | 8 => (u, Set::EMPTY),
            7 => (u, u.minus(i)),
            9 => (u, u.minus(d)),
            10 => (h, j),
            11 => (h, e),
            12 => (j, l),
            13 | 14 => (j, c),
            15 => (j, j.minus(l)),
            17 | 18 => (u, u.minus(t)),
            19 => (u, u.minus(m)),
            20 => (u, u.minus(x)),
            21 => (u, u.minus(p.union(w))),
            22 | 23 => (u, u.minus(p)),
            24 => (u, p.union(w)),
            _ => (u, u),
        };
        if !pre.contains(mask) {
            Outcome::Skipped
        } else if permitted.contains(mask) {
            Outcome::Allowed
        } else if matches!(row.get(), 0..=5 | 11 | 20) {
            Outcome::NoRoute
        } else {
            Outcome::Denied
        }
    }

    /// Counterexample of lowest numerical mask that includes all requested controls.
    pub fn witness(&self, controls: u8) -> Option<u8> {
        (0..=u8::MAX)
            .find(|&mask| mask & controls == controls && !self.predicates[5].contains(mask))
    }

    /// Subset-minimal sufficient control masks in increasing numerical order.
    pub fn minimal(&self) -> impl Iterator<Item = u8> + '_ {
        (0..=u8::MAX).filter(|&mask| {
            self.witness(mask).is_none()
                && (0..8)
                    .all(|bit| mask & (1 << bit) == 0 || self.witness(mask ^ (1 << bit)).is_some())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        fixtures::mask_for,
        transition::State,
        types::{ROWS_PER_SLOT, Slot},
    };

    #[test]
    fn independent_evaluators_agree_exhaustively() {
        let model = Model::default();
        assert_eq!(
            model.predicates().map(Set::count),
            [192, 96, 96, 48, 24, 148]
        );
        let mut minimal = model.minimal();
        for want in [6, 48, 96, 160] {
            assert_eq!(minimal.next(), Some(want));
        }
        assert_eq!(minimal.next(), None);
        let mut restored = 0;
        let mut skipped = 0;
        for mask in 0..=255 {
            let mut state = State::default();
            for row in (0..ROWS_PER_SLOT as u8).filter_map(Row::new) {
                let decision = state.step(mask, row);
                assert_eq!(
                    decision.out,
                    model.outcome(mask, row),
                    "mask={mask} row={}",
                    row.get()
                );
                if row.get() == 15 && model.predicates()[5].contains(mask) {
                    restored += u32::from(decision.out == Outcome::Allowed);
                    skipped += u32::from(decision.out == Outcome::Skipped);
                }
            }
            assert_eq!(
                state.predicates(),
                model.predicates().map(|set| set.contains(mask))
            );
        }
        assert_eq!((restored, skipped), (36, 112));
    }

    #[test]
    fn schedule_totals() {
        let mut rows = 0;
        let mut skipped = 0;
        let mut audits = 0;
        for slot in (0..600).filter_map(Slot::new) {
            let mut state = State::default();
            for row in (0..28).filter_map(Row::new) {
                let d = state.step(mask_for(slot), row);
                rows += 1;
                skipped += usize::from(d.out == Outcome::Skipped);
                audits += d.visits.into_iter().flatten().count();
            }
        }
        assert_eq!((rows, skipped, audits), (16800, 3000, 16200));
    }
}
