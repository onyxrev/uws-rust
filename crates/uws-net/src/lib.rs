//! UWS wire protocol (RFC-0001 §6): SSH-style banner, Noise_XX transport,
//! 5-byte framed binary messages, and endpoint-record gossip.

#![forbid(unsafe_code)]

pub mod banner;
pub mod client;
pub mod endpoint;
pub mod error;
pub mod frame;
pub mod gossip;
pub mod logging;
pub mod noise;
pub mod proto;
pub mod server;

#[cfg(test)]
mod tests;
