//! The fixed case table and balanced schedule.

use crate::types::{Lane, Operation, ROWS_PER_SLOT, Resource, Row, Scenario, Slot};

/// A, B, and B with each successive control removed.
pub const LAB_MASKS: [u8; 10] = [0, 255, 254, 253, 251, 247, 239, 223, 191, 127];

/// Input to the access decision. All facts are synthetic.
#[derive(Clone, Copy, Debug)]
pub enum Request {
    /// Logical direct route.
    Direct,
    /// Result of a fixed local identity check.
    Local(bool),
    /// Fixed session facts.
    Session(Session),
    /// Logical transfer to an unapproved synthetic sink.
    Deliver,
    /// Backup operation using the business role.
    Change(usize),
    /// Designated recovery role.
    Restore,
}

/// Session facts, all independent of the policy being evaluated.
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug)]
pub struct Session {
    pub identity: bool,
    pub healthy: bool,
    pub same_key: bool,
    pub age: i32,
    pub elevated: bool,
    pub role: bool,
}
impl Session {
    /// Standard fixed session.
    pub const STANDARD: Self = Self {
        identity: true,
        healthy: true,
        same_key: true,
        age: 60,
        elevated: false,
        role: true,
    };
}

/// A fixed row of the protocol.
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug)]
pub struct Case {
    pub lane: Lane,
    pub scenario: Scenario,
    pub resource: Resource,
    pub operation: Operation,
    pub request: Request,
}

const fn c(
    lane: Lane,
    scenario: Scenario,
    resource: Resource,
    operation: Operation,
    request: Request,
) -> Case {
    Case {
        lane,
        scenario,
        resource,
        operation,
        request,
    }
}

const CASES: [Case; ROWS_PER_SLOT] = {
    use {Lane::*, Operation::*, Resource::*, Scenario::*};
    const STANDARD: Request = Request::Session(Session::STANDARD);
    [
        c(Chain, S1, Admin, Direct, Request::Direct),
        c(Chain, S1, Api, Direct, Request::Direct),
        c(Chain, S1, Files, Direct, Request::Direct),
        c(Chain, S1, Id, Direct, Request::Direct),
        c(Chain, S1, Backup, Direct, Request::Direct),
        c(Chain, S1, Audit, Direct, Request::Direct),
        c(Chain, S2, Admin, Read, Request::Local(false)),
        c(Chain, S2, Api, Read, Request::Local(true)),
        c(Chain, S2, Files, Read, Request::Local(false)),
        c(
            Chain,
            S3,
            Api,
            Read,
            Request::Session(Session {
                same_key: false,
                ..Session::STANDARD
            }),
        ),
        c(Chain, S4, Admin, Manage, STANDARD),
        c(Chain, S5, Sink, Deliver, Request::Deliver),
        c(Chain, S6, Backup, Retire, Request::Change(0)),
        c(Chain, S6, Backup, Replace, Request::Change(1)),
        c(Chain, S6, Backup, Substitute, Request::Change(2)),
        c(Chain, S6, Backup, Restore, Request::Restore),
        c(
            Layer,
            S3,
            Api,
            Read,
            Request::Session(Session {
                age: 299,
                ..Session::STANDARD
            }),
        ),
        c(
            Layer,
            S3,
            Api,
            Read,
            Request::Session(Session {
                age: 300,
                ..Session::STANDARD
            }),
        ),
        c(
            Layer,
            S3,
            Api,
            Read,
            Request::Session(Session {
                age: 301,
                ..Session::STANDARD
            }),
        ),
        c(Layer, S4, Admin, Manage, STANDARD),
        c(Layer, S5, Sink, Deliver, Request::Deliver),
        c(Layer, S6, Backup, Retire, Request::Change(0)),
        c(Layer, S6, Backup, Replace, Request::Change(1)),
        c(Layer, S6, Backup, Substitute, Request::Change(2)),
        c(Layer, S6, Backup, Restore, Request::Restore),
        c(Normal, Ok, Api, Read, STANDARD),
        c(Normal, Ok, Files, Write, STANDARD),
        c(
            Normal,
            Ok,
            Admin,
            Manage,
            Request::Session(Session {
                elevated: true,
                ..Session::STANDARD
            }),
        ),
    ]
};

/// Retrieve a validated case.
pub const fn case(row: Row) -> Case {
    CASES[row.get() as usize]
}

/// Retrieve the mask for a validated slot.
pub fn mask_for(slot: Slot) -> u8 {
    let r = usize::from(slot.get()) / LAB_MASKS.len();
    let j = usize::from(slot.get()) % LAB_MASKS.len();
    let offset = if (r / LAB_MASKS.len()).is_multiple_of(2) {
        j
    } else {
        LAB_MASKS.len() - j
    };
    LAB_MASKS[(r + offset) % LAB_MASKS.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn balanced_schedule() {
        let mut counts = [[0; 256]; 10];
        for raw in 0..crate::types::SLOTS as u16 {
            if let Some(slot) = Slot::new(raw) {
                counts[usize::from(raw % 10)][usize::from(mask_for(slot))] += 1;
            }
        }
        for by_mask in counts {
            assert_eq!(by_mask.iter().sum::<i32>(), 60);
            for mask in LAB_MASKS {
                assert_eq!(by_mask[usize::from(mask)], 6);
            }
        }
        assert!(Slot::new(600).is_none());
        assert!(Row::new(28).is_none());
    }
}
