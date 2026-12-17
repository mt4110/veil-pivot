//! Model vocabulary shared by the sequential and set evaluators.

/// Number of control assignments.
pub const CONFIGURATIONS: usize = 256;
/// Number of rows in each slot.
pub const ROWS_PER_SLOT: usize = 28;
/// Number of balanced repetitions.
pub const REPETITIONS: usize = 60;
/// Number of slots in a lab run.
pub const SLOTS: usize = 600;

/// The eight independent controls, in mask bit order.
pub mod control {
    /// Direct network segmentation.
    pub const N: u8 = 1;
    /// Require identity.
    pub const I: u8 = 2;
    /// Bind to the original device.
    pub const D: u8 = 4;
    /// Short session lifetime.
    pub const T: u8 = 8;
    /// Step up management authentication.
    pub const M: u8 = 16;
    /// Restrict destination.
    pub const X: u8 = 32;
    /// Exclude the business role from writes.
    pub const P: u8 = 64;
    /// Keep original backup versions.
    pub const W: u8 = 128;
}

macro_rules! vocabulary {
    ($name:ident { $($variant:ident => $label:literal),+ $(,)? }) => {
        #[doc = concat!("Fixed model vocabulary for ", stringify!($name), ".")]
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum $name { $(#[doc = $label] $variant),+ }
        impl $name {
            /// Stable label used in the evidence contract.
            pub const fn label(self) -> &'static str {
                match self { $(Self::$variant => $label),+ }
            }
        }
    }
}

vocabulary!(Lane { Chain => "c", Layer => "l", Normal => "n" });
vocabulary!(Scenario { S1 => "S1", S2 => "S2", S3 => "S3", S4 => "S4", S5 => "S5", S6 => "S6", Ok => "OK" });
vocabulary!(Resource { Admin => "admin", Api => "api", Files => "files", Id => "id", Backup => "backup", Audit => "audit", Sink => "sink" });
vocabulary!(Operation { Direct => "direct", Read => "read", Manage => "manage", Write => "write", Deliver => "deliver", Retire => "retire", Replace => "replace", Substitute => "substitute", Restore => "restore" });
vocabulary!(Layer { Network => "network", Proxy => "proxy", App => "app", Storage => "storage" });
vocabulary!(Outcome { Allowed => "allowed", NoRoute => "no_route", Denied => "denied", Skipped => "skipped" });
vocabulary!(Reason {
    Segmented => "segmented", IdentityRequired => "identity_required", LocalMismatch => "local_mismatch",
    BadIdentity => "bad_identity", Posture => "posture", Binding => "binding", Expired => "expired",
    StepUp => "step_up", Role => "role", Destination => "destination", WriterDenied => "writer_denied",
    Retained => "retained", RestoreRole => "restore_role", VersionMissing => "version_missing",
    MissingRead => "missing_read", MissingManage => "missing_manage"
});

/// A validated slot in the fixed schedule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Slot(u16);
impl Slot {
    /// Reject values outside the schedule.
    pub const fn new(value: u16) -> Option<Self> {
        if (value as usize) < SLOTS {
            Some(Self(value))
        } else {
            None
        }
    }
    /// Return the checked index.
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// A validated row in the fixed case table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Row(u8);
impl Row {
    /// Reject values outside a slot.
    pub const fn new(value: u8) -> Option<Self> {
        if (value as usize) < ROWS_PER_SLOT {
            Some(Self(value))
        } else {
            None
        }
    }
    /// Return the checked index.
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Whether the current backup head is the original, an alternate or absent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Head {
    /// No head is available.
    Absent,
    /// Original version.
    Original,
    /// Newly registered alternate.
    Alternate,
}

/// Logical backup state. Physical retention is measured separately.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Version {
    /// Current version.
    pub head: Head,
    /// The recovery role can select the original.
    pub original_available: bool,
}
impl Version {
    /// Initial state for every object.
    pub const INITIAL: Self = Self {
        head: Head::Original,
        original_available: true,
    };
}
