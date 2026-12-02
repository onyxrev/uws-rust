//! Runtime logging for the node's sessions (RFC-0001 §6.7-adjacent).
//!
//! Logging has no protocol effect: it is operator-facing observation.
//! The default level is [`LogLevel::Error`] — silent except for genuine
//! failures — and [`LogLevel::Info`] adds one line per session event:
//! a handshaked connection, every received and sent frame (opcode name
//! plus payload length), and the session close. Lines never leak frame
//! contents; only opcodes, sizes, and peer endpoints.

use std::fmt;

use crate::frame;

/// Runtime log level. `Error` (the default) only reports failures;
/// `Info` additionally emits session and frame lines.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    /// Genuine failures only (handshake failures, broken peers).
    #[default]
    Error,
    /// Connections and every received/sent opcode, one line per frame.
    Info,
}

impl LogLevel {
    /// Parse the CLI value: `"error"` (default) or `"info"`.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "error" => Some(Self::Error),
            "info" => Some(Self::Info),
            _ => None,
        }
    }

    /// Whether session-level INFO lines are emitted.
    pub fn info(self) -> bool {
        self >= Self::Info
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Error => write!(f, "error"),
            Self::Info => write!(f, "info"),
        }
    }
}

/// The name of an opcode, for log lines (§6.2).
pub fn op_name(op: u8) -> String {
    match op {
        frame::opcode::DESCRIBE => "DESCRIBE".into(),
        frame::opcode::READ_BATCH => "READ_BATCH".into(),
        frame::opcode::READ_RESP => "READ_RESP".into(),
        frame::opcode::NUDGE_BATCH => "NUDGE_BATCH".into(),
        frame::opcode::NUDGE_RESP => "NUDGE_RESP".into(),
        frame::opcode::GET_CHAIN => "GET_CHAIN".into(),
        frame::opcode::RESOLVE_BLOCK => "RESOLVE_BLOCK".into(),
        frame::opcode::READ_RECT => "READ_RECT".into(),
        frame::opcode::READ_RECT_CHUNK => "READ_RECT_CHUNK".into(),
        frame::opcode::CHAIN_RESP => "CHAIN_RESP".into(),
        frame::opcode::RESOLVE_RESP => "RESOLVE_RESP".into(),
        frame::opcode::DESCRIBE_RESP => "DESCRIBE_RESP".into(),
        frame::opcode::GET_HASHES => "GET_HASHES".into(),
        frame::opcode::HASHES => "HASHES".into(),
        frame::opcode::GET_CLAIMS => "GET_CLAIMS".into(),
        frame::opcode::CLAIMS_RESP => "CLAIMS_RESP".into(),
        frame::opcode::ANNOUNCE_ENDPOINT => "ANNOUNCE_ENDPOINT".into(),
        frame::opcode::ANNOUNCE_RECORDS => "ANNOUNCE_RECORDS".into(),
        frame::opcode::ERROR => "ERROR".into(),
        other => format!("UNKNOWN({other:#04x})"),
    }
}

/// One INFO line for a handshaked connection.
pub fn connected_line(peer: &str) -> String {
    format!("uws conn: {peer} handshaked")
}

/// One INFO line for a received or sent frame.
pub fn frame_line(peer: &str, direction: Direction, op: u8, payload: usize) -> String {
    format!("uws frame: {peer} {direction} {} {payload}B", op_name(op))
}

/// Frame direction as rendered in log lines: the node *receives*
/// requests and pushes, and *sends* responses and announces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::In => write!(f, "<-"),
            Self::Out => write!(f, "->"),
        }
    }
}

/// One INFO line for a session close, with the frame count and reason.
pub fn closed_line(peer: &str, frames: usize, reason: &str) -> String {
    format!("uws conn: {peer} closed ({reason}, {frames} frames)")
}

/// One ERROR-level line: a connection that failed its banner/Noise
/// handshake. Emitted at every level — including when INFO is off.
pub fn handshake_failed_line(peer: &str) -> String {
    format!("uws conn: {peer} handshake failed")
}

/// Emit an INFO line if the level permits. Log lines are built lazily
/// so an off-by-default logger spends nothing on the hot path.
pub fn emit<F: FnOnce() -> String>(level: LogLevel, message: F) {
    if level.info() {
        eprintln!("{}", message());
    }
}

/// Emit an ERROR-level line: always on, at every log level.
pub fn emit_error(message: String) {
    eprintln!("{message}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_level_parses_and_defaults() {
        assert_eq!(LogLevel::parse("info"), Some(LogLevel::Info));
        assert_eq!(LogLevel::parse("error"), Some(LogLevel::Error));
        assert_eq!(LogLevel::parse("trace"), None);
        assert_eq!(LogLevel::parse(""), None);
        assert_eq!(LogLevel::default(), LogLevel::Error);
        assert!(!LogLevel::Error.info());
        assert!(LogLevel::Info.info());
        assert_eq!(LogLevel::Error.to_string(), "error");
        assert_eq!(LogLevel::Info.to_string(), "info");
    }

    #[test]
    fn op_name_covers_every_opcode() {
        // Every defined opcode must map to a non-UNKNOWN name.
        for op in [
            frame::opcode::DESCRIBE,
            frame::opcode::READ_BATCH,
            frame::opcode::READ_RESP,
            frame::opcode::NUDGE_BATCH,
            frame::opcode::NUDGE_RESP,
            frame::opcode::GET_CHAIN,
            frame::opcode::RESOLVE_BLOCK,
            frame::opcode::READ_RECT,
            frame::opcode::READ_RECT_CHUNK,
            frame::opcode::CHAIN_RESP,
            frame::opcode::RESOLVE_RESP,
            frame::opcode::DESCRIBE_RESP,
            frame::opcode::GET_HASHES,
            frame::opcode::HASHES,
            frame::opcode::GET_CLAIMS,
            frame::opcode::CLAIMS_RESP,
            frame::opcode::ANNOUNCE_ENDPOINT,
            frame::opcode::ANNOUNCE_RECORDS,
            frame::opcode::ERROR,
        ] {
            let name = op_name(op);
            assert!(!name.starts_with("UNKNOWN"), "{name} for {op:#04x}");
        }
        // And unknown opcodes say so.
        assert_eq!(op_name(0x77), "UNKNOWN(0x77)");
    }

    #[test]
    fn log_line_formats_are_stable() {
        assert_eq!(
            connected_line("203.0.113.9:44142"),
            "uws conn: 203.0.113.9:44142 handshaked"
        );
        assert_eq!(
            frame_line(
                "203.0.113.9:44142",
                Direction::In,
                frame::opcode::NUDGE_BATCH,
                1454
            ),
            "uws frame: 203.0.113.9:44142 <- NUDGE_BATCH 1454B"
        );
        assert_eq!(
            frame_line(
                "203.0.113.9:44142",
                Direction::Out,
                frame::opcode::NUDGE_RESP,
                673
            ),
            "uws frame: 203.0.113.9:44142 -> NUDGE_RESP 673B"
        );
        assert_eq!(
            closed_line("203.0.113.9:44142", 6, "peer closed"),
            "uws conn: 203.0.113.9:44142 closed (peer closed, 6 frames)"
        );
        assert_eq!(
            handshake_failed_line("203.0.113.9:44142"),
            "uws conn: 203.0.113.9:44142 handshake failed"
        );
    }

    #[test]
    fn emit_gates_on_level() {
        // The gating predicate is the contract: Error never shows INFO
        // lines, Info always does (the sink is stderr, not asserted).
        assert!(!LogLevel::Error.info());
        assert!(LogLevel::Info.info());
    }
}
