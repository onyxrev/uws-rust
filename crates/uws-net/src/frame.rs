//! Frame header, opcodes, and protocol limits (RFC-0001 §6.2, §6.4).

use crate::error::NetError;

/// Frame header size: `[op_code: u8][payload_len: u32]`.
pub const HEADER_SIZE: usize = 5;

/// Maximum payload length (§6.2): the 65,535-byte Noise message limit minus
/// the 16-byte AEAD tag and the 5-byte frame header.
pub const MAX_PAYLOAD: usize = 65_514;

/// Maximum Noise message on the wire (header + payload + tag).
pub const MAX_NOISE_MESSAGE: usize = HEADER_SIZE + MAX_PAYLOAD + 16;

/// Opcodes (§6.2).
pub mod opcode {
    pub const DESCRIBE: u8 = 0x00;
    pub const READ_BATCH: u8 = 0x01;
    pub const READ_RESP: u8 = 0x02;
    pub const NUDGE_BATCH: u8 = 0x03;
    pub const NUDGE_RESP: u8 = 0x04;
    pub const GET_CHAIN: u8 = 0x05;
    pub const RESOLVE_BLOCK: u8 = 0x06;
    pub const READ_RECT: u8 = 0x07;
    pub const READ_RECT_CHUNK: u8 = 0x08;
    pub const CHAIN_RESP: u8 = 0x09;
    pub const RESOLVE_RESP: u8 = 0x0A;
    pub const DESCRIBE_RESP: u8 = 0x0B;
    pub const GET_HASHES: u8 = 0x0C;
    pub const HASHES: u8 = 0x0D;
    pub const GET_CLAIMS: u8 = 0x0E;
    pub const CLAIMS_RESP: u8 = 0x0F;
    pub const ANNOUNCE_ENDPOINT: u8 = 0x10;
    pub const ANNOUNCE_RECORDS: u8 = 0x11;
    pub const ERROR: u8 = 0xFF;
}

/// `NUDGE_RESP` item status values (§6.4).
pub mod status {
    pub const ACCEPTED: u8 = 0x00;
    pub const REJECTED: u8 = 0x01;
}

/// `ERROR` payload codes (§6.4).
pub mod error_code {
    pub const MALFORMED: u8 = 0x01;
    pub const RATE_LIMITED: u8 = 0x02;
    pub const INTERNAL: u8 = 0x03;
}

/// `RESOLVE_RESP` status values.
pub mod resolve_status {
    pub const FOUND: u8 = 0x00;
    pub const NOT_FOUND: u8 = 0x01;
}

/// `READ_RECT_CHUNK` flag bit 0: set on the final chunk (§6.3).
pub const IS_FINAL: u8 = 0x01;

/// Derived item caps: the largest counts that keep one frame within
/// `MAX_PAYLOAD` on both the request and the response side.
pub const MAX_READ_ITEMS: usize = (MAX_PAYLOAD - 4) / 8; // 8,188
pub const MAX_READ_RESP_ITEMS: usize = (MAX_PAYLOAD - 4) / 4; // 16,377
pub const MAX_NUDGE_ITEMS: usize = (MAX_PAYLOAD - 4) / 37; // 1,770
pub const MAX_CHUNK_WEIGHTS: usize = (MAX_PAYLOAD - 9) / 4; // 16,376
pub const MAX_CHAIN_DEPTH: usize = (MAX_PAYLOAD - 4) / 68; // 963
pub const MAX_HASH_BATCH: usize = (MAX_PAYLOAD - 4) / 32; // 2,047
pub const MAX_CLAIM_BATCH: usize = (MAX_PAYLOAD - 4) / 256; // 255
/// Maximum `addr_len` in an Endpoint Record (§5.1): bounds the record
/// so one always fits in a single frame.
pub const MAX_ADDR_LEN: usize = 255;

/// Maximum size of one wire-encoded Endpoint Record (§5.1): the 26
/// signed-prefix bytes plus `MAX_ADDR_LEN` addr bytes plus the 64-byte
/// signature.
pub const MAX_ENDPOINT_RECORD: usize = 26 + MAX_ADDR_LEN + 64; // 345

/// Serialize one frame: 5-byte header plus payload.
pub fn encode_frame(op: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_SIZE + payload.len());
    out.push(op);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Parse a decrypted plaintext into `(op_code, payload)`, enforcing the
/// frame cap and exact `payload_len` consistency.
pub fn parse_frame(plaintext: &[u8]) -> Result<(u8, &[u8]), NetError> {
    if plaintext.len() < HEADER_SIZE {
        return Err(NetError::Malformed(
            "frame shorter than the 5-byte header".into(),
        ));
    }
    let op = plaintext[0];
    let len = u32::from_le_bytes(plaintext[1..HEADER_SIZE].try_into().expect("4 bytes")) as usize;
    if len > MAX_PAYLOAD {
        return Err(NetError::Malformed(format!(
            "payload_len {len} exceeds the {MAX_PAYLOAD} frame cap"
        )));
    }
    if HEADER_SIZE + len != plaintext.len() {
        return Err(NetError::Malformed(
            "payload_len does not match the actual payload".into(),
        ));
    }
    Ok((op, &plaintext[HEADER_SIZE..]))
}

// Compile-time proof that every derived item cap keeps its frame inside a
// single 65,535-byte Noise transport message.
const _: () = {
    assert!(HEADER_SIZE + 4 + 8 * MAX_READ_ITEMS + 16 <= MAX_NOISE_MESSAGE);
    assert!(HEADER_SIZE + 4 + 4 * MAX_READ_RESP_ITEMS + 16 <= MAX_NOISE_MESSAGE);
    assert!(HEADER_SIZE + 4 + 37 * MAX_NUDGE_ITEMS + 16 <= MAX_NOISE_MESSAGE);
    assert!(HEADER_SIZE + 9 + 4 * MAX_CHUNK_WEIGHTS + 16 <= MAX_NOISE_MESSAGE);
    assert!(HEADER_SIZE + 4 + 68 * MAX_CHAIN_DEPTH + 16 <= MAX_NOISE_MESSAGE);
    assert!(HEADER_SIZE + 4 + 32 * MAX_HASH_BATCH + 16 <= MAX_NOISE_MESSAGE);
    assert!(HEADER_SIZE + 4 + 256 * MAX_CLAIM_BATCH + 16 <= MAX_NOISE_MESSAGE);
    assert!(HEADER_SIZE + MAX_ENDPOINT_RECORD + 16 <= MAX_NOISE_MESSAGE);
    assert!(MAX_NOISE_MESSAGE == 65_535);
    assert!(MAX_READ_ITEMS == 8_188);
    assert!(MAX_CHUNK_WEIGHTS == 16_376);
    assert!(MAX_NUDGE_ITEMS == 1_770);
    assert!(MAX_HASH_BATCH == 2_047);
    assert!(MAX_CLAIM_BATCH == 255);
    assert!(MAX_ENDPOINT_RECORD == 345);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_round_trip() {
        let frame = encode_frame(opcode::READ_RECT, &[0xAB, 0xCD]);
        assert_eq!(&frame[..5], &[opcode::READ_RECT, 0x02, 0, 0, 0]);
        let (op, payload) = parse_frame(&frame).unwrap();
        assert_eq!(op, opcode::READ_RECT);
        assert_eq!(payload, &[0xAB, 0xCD]);
    }

    #[test]
    fn maximum_size_frame_parses() {
        let payload = vec![0x55u8; MAX_PAYLOAD];
        let frame = encode_frame(opcode::READ_RESP, &payload);
        let (op, got) = parse_frame(&frame).unwrap();
        assert_eq!(op, opcode::READ_RESP);
        assert_eq!(got.len(), MAX_PAYLOAD);
    }

    #[test]
    fn short_and_inconsistent_frames_are_malformed() {
        assert!(matches!(
            parse_frame(&[1, 2, 3]),
            Err(NetError::Malformed(_))
        ));
        let mut frame = encode_frame(opcode::DESCRIBE, &[9]);
        // Claim a payload longer than what follows.
        frame[1] = 7;
        assert!(matches!(parse_frame(&frame), Err(NetError::Malformed(_))));
    }

    #[test]
    fn over_cap_payload_is_malformed() {
        let frame = encode_frame(opcode::READ_RESP, &vec![0; MAX_PAYLOAD + 1]);
        assert!(matches!(parse_frame(&frame), Err(NetError::Malformed(_))));
    }
}
