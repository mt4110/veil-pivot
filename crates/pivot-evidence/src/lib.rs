//! Typed evidence exchange. The default worker surface excludes host verification.
#![forbid(unsafe_code)]

pub mod wire;

#[cfg(feature = "host")]
pub mod archive;
#[cfg(feature = "host")]
pub mod plan;
#[cfg(feature = "host")]
pub mod protocol;
#[cfg(feature = "host")]
pub mod reconcile;
#[cfg(feature = "host")]
pub mod report;
#[cfg(feature = "host")]
pub mod stats;
