//! Deterministic policy model. No allocator, system clock, filesystem or transports.
#![no_std]
#![forbid(unsafe_code)]

pub mod fixtures;
pub mod lattice;
pub mod transition;
pub mod types;
