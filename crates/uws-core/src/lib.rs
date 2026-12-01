#![forbid(unsafe_code)]

//! UWS core primitives (RFC-0001).
//!
//! Pure, synchronous, zero-`unsafe` building blocks shared by every other
//! UWS crate:
//!
//! * [`coords`] — 2D `int64` coordinate space and `2^19` block decomposition.
//! * [`claim`] — the fixed 256-byte Ed25519-signed Claim Record.
//! * [`dag`] — the append-only 2-parent Hash DAG of permanent block claims.
//! * [`ema`] — deterministic integer EMA state for nudged weights.

pub mod claim;
pub mod coords;
pub mod dag;
pub mod ema;
pub mod error;
