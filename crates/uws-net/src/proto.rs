//! Payload codecs for every opcode (RFC-0001 §6.2): manual little-endian
//! packing only, no serde.

use crate::endpoint::SignedEndpointRecord;
use crate::error::NetError;
use crate::frame;
use uws_core::claim::ClaimRecord;
use uws_core::coords::BlockId;
use uws_storage::WalEntry;

/// A little-endian payload builder.
#[derive(Default)]
pub struct PayloadWriter {
    buf: Vec<u8>,
}

impl PayloadWriter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn u8(mut self, v: u8) -> Self {
        self.buf.push(v);
        self
    }

    pub fn u32(mut self, v: u32) -> Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn i32(mut self, v: i32) -> Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn i64(mut self, v: i64) -> Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn bytes(mut self, v: &[u8]) -> Self {
        self.buf.extend_from_slice(v);
        self
    }

    pub fn into_payload(self) -> Vec<u8> {
        self.buf
    }
}

/// A bounds-checked little-endian payload reader.
pub struct PayloadReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> PayloadReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], NetError> {
        if self.pos + n > self.buf.len() {
            return Err(NetError::Malformed("payload truncated".into()));
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8, NetError> {
        Ok(self.take(1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32, NetError> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }

    pub fn i32(&mut self) -> Result<i32, NetError> {
        Ok(i32::from_le_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }

    pub fn i64(&mut self) -> Result<i64, NetError> {
        Ok(i64::from_le_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }

    pub fn rest(&mut self) -> &[u8] {
        let out = &self.buf[self.pos..];
        self.pos = self.buf.len();
        out
    }
}

// ---------------------------------------------------------------- DESCRIBE

/// The `DESCRIBE_RESP` JSON document (§6.5), built by hand: fixed schema,
/// no escaping needed. `default_ema_alpha` is rendered as an exact
/// decimal in `[0, 1]` (§7.1) from parts-per-million — never a float.
pub fn describe_payload(
    block: BlockId,
    alpha_ppm: u64,
    min_claim_pow: u32,
    block_hash: &[u8; 32],
) -> Vec<u8> {
    format!(
        "{{\"spec\":\"UWS/1.0 RFC-0001\",\"block\":[{},{}],\"block_hash\":\"{}\",\
         \"default_ema_alpha\":{},\"min_claim_pow\":{},\
         \"opcodes\":[\"READ_BATCH\",\"NUDGE_BATCH\",\"READ_RECT\",\"GET_CHAIN\",\"RESOLVE_BLOCK\"]}}",
        block.x,
        block.y,
        to_hex(block_hash),
        alpha_decimal(alpha_ppm),
        min_claim_pow
    )
    .into_bytes()
}

/// Render `alpha_ppm` as an exact decimal string in `[0, 1]` (§7.1):
/// trailing zeros trimmed, `1_000_000` as `1`, `0` as `0`.
pub fn alpha_decimal(alpha_ppm: u64) -> String {
    let whole = alpha_ppm / 1_000_000;
    let frac = alpha_ppm % 1_000_000;
    if frac == 0 {
        return whole.to_string();
    }
    let mut digits = format!("{frac:06}");
    while digits.ends_with('0') {
        digits.pop();
    }
    format!("{whole}.{digits}")
}

/// Lowercase hex encoding.
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// --------------------------------------------------------------- READ_BATCH

pub fn encode_read_batch(coords: &[(u32, u32)]) -> Vec<u8> {
    let mut w = PayloadWriter::new().u32(coords.len() as u32);
    for &(x, y) in coords {
        w = w.u32(x).u32(y);
    }
    w.into_payload()
}

pub fn decode_read_batch(payload: &[u8]) -> Result<Vec<(u32, u32)>, NetError> {
    let mut r = PayloadReader::new(payload);
    let count = r.u32()? as usize;
    if count > frame::MAX_READ_ITEMS {
        return Err(NetError::Malformed(format!(
            "read batch of {count} exceeds {}",
            frame::MAX_READ_ITEMS
        )));
    }
    if 4 + count * 8 != payload.len() {
        return Err(NetError::Malformed(
            "count does not match payload length".into(),
        ));
    }
    let mut coords = Vec::with_capacity(count);
    for _ in 0..count {
        coords.push((r.u32()?, r.u32()?));
    }
    Ok(coords)
}

pub fn encode_read_resp(heads: &[i32]) -> Vec<u8> {
    let mut w = PayloadWriter::new().u32(heads.len() as u32);
    for &h in heads {
        w = w.i32(h);
    }
    w.into_payload()
}

pub fn decode_read_resp(payload: &[u8]) -> Result<Vec<i32>, NetError> {
    let mut r = PayloadReader::new(payload);
    let count = r.u32()? as usize;
    if count > frame::MAX_READ_RESP_ITEMS {
        return Err(NetError::Malformed("read response too large".into()));
    }
    if 4 + count * 4 != payload.len() {
        return Err(NetError::Malformed(
            "count does not match payload length".into(),
        ));
    }
    let mut heads = Vec::with_capacity(count);
    for _ in 0..count {
        heads.push(r.i32()?);
    }
    Ok(heads)
}

// -------------------------------------------------------------- NUDGE_BATCH

pub fn encode_nudge_batch(items: &[(u32, u32, i32)]) -> Vec<u8> {
    let mut w = PayloadWriter::new().u32(items.len() as u32);
    for &(x, y, v) in items {
        w = w.u32(x).u32(y).i32(v);
    }
    w.into_payload()
}

pub fn decode_nudge_batch(payload: &[u8]) -> Result<Vec<(u32, u32, i32)>, NetError> {
    let mut r = PayloadReader::new(payload);
    let count = r.u32()? as usize;
    if count > frame::MAX_NUDGE_ITEMS {
        return Err(NetError::Malformed(format!(
            "nudge batch of {count} exceeds {}",
            frame::MAX_NUDGE_ITEMS
        )));
    }
    if 4 + count * 12 != payload.len() {
        return Err(NetError::Malformed(
            "count does not match payload length".into(),
        ));
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let x = r.u32()?;
        let y = r.u32()?;
        items.push((x, y, r.i32()?));
    }
    Ok(items)
}

/// One `NUDGE_RESP` item (§6.2): status, head, chain hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NudgeItem {
    pub status: u8,
    pub new_head: i32,
    pub head_hash: [u8; 32],
}

pub fn encode_nudge_resp(items: &[NudgeItem]) -> Vec<u8> {
    let mut w = PayloadWriter::new().u32(items.len() as u32);
    for item in items {
        w = w.u8(item.status).i32(item.new_head).bytes(&item.head_hash);
    }
    w.into_payload()
}

pub fn decode_nudge_resp(payload: &[u8]) -> Result<Vec<NudgeItem>, NetError> {
    let mut r = PayloadReader::new(payload);
    let count = r.u32()? as usize;
    if count > frame::MAX_NUDGE_ITEMS {
        return Err(NetError::Malformed("nudge response too large".into()));
    }
    if 4 + count * 37 != payload.len() {
        return Err(NetError::Malformed(
            "count does not match payload length".into(),
        ));
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let status = r.u8()?;
        let new_head = r.i32()?;
        let head_hash: [u8; 32] = r.take(32)?.try_into().expect("32 bytes");
        items.push(NudgeItem {
            status,
            new_head,
            head_hash,
        });
    }
    Ok(items)
}

// --------------------------------------------------------------- GET_CHAIN

pub fn encode_get_chain(local_x: u32, local_y: u32, max_depth: u32) -> Vec<u8> {
    PayloadWriter::new()
        .u32(local_x)
        .u32(local_y)
        .u32(max_depth)
        .into_payload()
}

pub fn decode_get_chain(payload: &[u8]) -> Result<(u32, u32, u32), NetError> {
    if payload.len() != 12 {
        return Err(NetError::Malformed(
            "GET_CHAIN payload must be 12 bytes".into(),
        ));
    }
    let mut r = PayloadReader::new(payload);
    let x = r.u32()?;
    let y = r.u32()?;
    let depth = r.u32()?;
    if depth as usize > frame::MAX_CHAIN_DEPTH {
        return Err(NetError::Malformed(format!(
            "max_depth exceeds {}",
            frame::MAX_CHAIN_DEPTH
        )));
    }
    Ok((x, y, depth))
}

pub fn encode_chain_resp(entries: &[WalEntry]) -> Vec<u8> {
    let mut w = PayloadWriter::new().u32(entries.len() as u32);
    for entry in entries {
        w = w.bytes(&entry.pack());
    }
    w.into_payload()
}

pub fn decode_chain_resp(payload: &[u8]) -> Result<Vec<WalEntry>, NetError> {
    let mut r = PayloadReader::new(payload);
    let count = r.u32()? as usize;
    if count > frame::MAX_CHAIN_DEPTH {
        return Err(NetError::Malformed("chain response too large".into()));
    }
    if 4 + count * 68 != payload.len() {
        return Err(NetError::Malformed(
            "count does not match payload length".into(),
        ));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let packed: [u8; 68] = r.take(68)?.try_into().expect("68 bytes");
        entries.push(WalEntry::unpack(&packed));
    }
    Ok(entries)
}

// ----------------------------------------------------------- RESOLVE_BLOCK

pub fn encode_resolve_block(block: BlockId) -> Vec<u8> {
    PayloadWriter::new()
        .i64(block.x)
        .i64(block.y)
        .into_payload()
}

pub fn decode_resolve_block(payload: &[u8]) -> Result<BlockId, NetError> {
    if payload.len() != 16 {
        return Err(NetError::Malformed(
            "RESOLVE_BLOCK payload must be 16 bytes".into(),
        ));
    }
    let mut r = PayloadReader::new(payload);
    Ok(BlockId {
        x: r.i64()?,
        y: r.i64()?,
    })
}

pub fn encode_resolve_resp(record: Option<&SignedEndpointRecord>) -> Vec<u8> {
    match record {
        None => PayloadWriter::new()
            .u8(frame::resolve_status::NOT_FOUND)
            .into_payload(),
        Some(record) => PayloadWriter::new()
            .u8(frame::resolve_status::FOUND)
            .bytes(&record.encode())
            .into_payload(),
    }
}

pub fn decode_resolve_resp(payload: &[u8]) -> Result<Option<SignedEndpointRecord>, NetError> {
    let mut r = PayloadReader::new(payload);
    let status = r.u8()?;
    match status {
        frame::resolve_status::FOUND => Ok(Some(SignedEndpointRecord::decode(r.rest())?)),
        frame::resolve_status::NOT_FOUND => Ok(None),
        other => Err(NetError::Malformed(format!(
            "unknown resolve status 0x{other:02X}"
        ))),
    }
}

// --------------------------------------------------------------- READ_RECT

pub fn encode_read_rect(
    stream_id: u32,
    local_x: u32,
    local_y: u32,
    width: u32,
    height: u32,
) -> Vec<u8> {
    PayloadWriter::new()
        .u32(stream_id)
        .u32(local_x)
        .u32(local_y)
        .u32(width)
        .u32(height)
        .into_payload()
}

pub fn decode_read_rect(payload: &[u8]) -> Result<(u32, u32, u32, u32, u32), NetError> {
    if payload.len() != 20 {
        return Err(NetError::Malformed(
            "READ_RECT payload must be 20 bytes".into(),
        ));
    }
    let mut r = PayloadReader::new(payload);
    Ok((r.u32()?, r.u32()?, r.u32()?, r.u32()?, r.u32()?))
}

pub fn encode_read_rect_chunk(
    stream_id: u32,
    flags: u8,
    weights: &[i32],
) -> Result<Vec<u8>, NetError> {
    if weights.len() > frame::MAX_CHUNK_WEIGHTS {
        return Err(NetError::Malformed("chunk exceeds the weight cap".into()));
    }
    let mut w = PayloadWriter::new()
        .u32(stream_id)
        .u8(flags)
        .u32(weights.len() as u32);
    for &v in weights {
        w = w.i32(v);
    }
    Ok(w.into_payload())
}

pub fn decode_read_rect_chunk(payload: &[u8]) -> Result<(u32, u8, Vec<i32>), NetError> {
    let mut r = PayloadReader::new(payload);
    let stream_id = r.u32()?;
    let flags = r.u8()?;
    let count = r.u32()? as usize;
    if count > frame::MAX_CHUNK_WEIGHTS {
        return Err(NetError::Malformed("chunk exceeds the weight cap".into()));
    }
    if 9 + count * 4 != payload.len() {
        return Err(NetError::Malformed(
            "count does not match payload length".into(),
        ));
    }
    let mut weights = Vec::with_capacity(count);
    for _ in 0..count {
        weights.push(r.i32()?);
    }
    Ok((stream_id, flags, weights))
}

// ---------------------------------------------------------------- DAG SYNC

/// `GET_HASHES` payload: the pagination cursor (§6.6). `0x00..00` begins a
/// new iteration; otherwise the last hash of the previous page.
pub fn encode_get_hashes(cursor: &[u8; 32]) -> Vec<u8> {
    PayloadWriter::new().bytes(cursor).into_payload()
}

pub fn decode_get_hashes(payload: &[u8]) -> Result<[u8; 32], NetError> {
    if payload.len() != 32 {
        return Err(NetError::Malformed(
            "GET_HASHES payload must be exactly 32 bytes".into(),
        ));
    }
    Ok(payload[..32].try_into().expect("32 bytes"))
}

/// `HASHES` / `GET_CLAIMS` payload: a list of 32-byte hashes (§6.6).
fn encode_hash_list(op: &str, hashes: &[[u8; 32]], cap: usize) -> Result<Vec<u8>, NetError> {
    if hashes.len() > cap {
        return Err(NetError::Malformed(format!(
            "{op} of {} exceeds the {cap} cap",
            hashes.len()
        )));
    }
    let mut w = PayloadWriter::new().u32(hashes.len() as u32);
    for hash in hashes {
        w = w.bytes(hash);
    }
    Ok(w.into_payload())
}

fn decode_hash_list(
    op: &str,
    payload: &[u8],
    hash_len: usize,
    cap: usize,
) -> Result<Vec<[u8; 32]>, NetError> {
    let mut r = PayloadReader::new(payload);
    let count = r.u32()? as usize;
    if count > cap {
        return Err(NetError::Malformed(format!(
            "{op} of {count} exceeds the {cap} cap"
        )));
    }
    if 4 + count * hash_len != payload.len() {
        return Err(NetError::Malformed(
            "count does not match payload length".into(),
        ));
    }
    let mut hashes = Vec::with_capacity(count);
    for _ in 0..count {
        hashes.push(r.take(32)?.try_into().expect("32 bytes"));
    }
    Ok(hashes)
}

pub fn encode_hashes_resp(hashes: &[[u8; 32]]) -> Result<Vec<u8>, NetError> {
    encode_hash_list("HASHES", hashes, frame::MAX_HASH_BATCH)
}

pub fn decode_hashes_resp(payload: &[u8]) -> Result<Vec<[u8; 32]>, NetError> {
    decode_hash_list("HASHES", payload, 32, frame::MAX_HASH_BATCH)
}

pub fn encode_get_claims(hashes: &[[u8; 32]]) -> Result<Vec<u8>, NetError> {
    encode_hash_list("GET_CLAIMS", hashes, frame::MAX_CLAIM_BATCH)
}

pub fn decode_get_claims(payload: &[u8]) -> Result<Vec<[u8; 32]>, NetError> {
    decode_hash_list("GET_CLAIMS", payload, 32, frame::MAX_CLAIM_BATCH)
}

pub fn encode_claims_resp(records: &[ClaimRecord]) -> Result<Vec<u8>, NetError> {
    if records.len() > frame::MAX_CLAIM_BATCH {
        return Err(NetError::Malformed(format!(
            "CLAIMS_RESP of {} exceeds the {} cap",
            records.len(),
            frame::MAX_CLAIM_BATCH
        )));
    }
    let mut w = PayloadWriter::new().u32(records.len() as u32);
    for record in records {
        w = w.bytes(&record.pack());
    }
    Ok(w.into_payload())
}

pub fn decode_claims_resp(payload: &[u8]) -> Result<Vec<ClaimRecord>, NetError> {
    let mut r = PayloadReader::new(payload);
    let count = r.u32()? as usize;
    if count > frame::MAX_CLAIM_BATCH {
        return Err(NetError::Malformed(format!(
            "CLAIMS_RESP of {count} exceeds the {} cap",
            frame::MAX_CLAIM_BATCH
        )));
    }
    if 4 + count * 256 != payload.len() {
        return Err(NetError::Malformed(
            "count does not match payload length".into(),
        ));
    }
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        let packed: [u8; 256] = r.take(256)?.try_into().expect("256 bytes");
        records.push(ClaimRecord::unpack(&packed)?);
    }
    Ok(records)
}

// --------------------------------------------------------- ANNOUNCE_ENDPOINT

/// `ANNOUNCE_ENDPOINT` payload: exactly one Endpoint Record in its §5.1
/// encoding — an unsolicited push; there is no response frame (§5.2
/// rule 4).
pub fn encode_announce_endpoint(record: &SignedEndpointRecord) -> Result<Vec<u8>, NetError> {
    let payload = record.encode();
    if payload.len() > frame::MAX_ENDPOINT_RECORD {
        return Err(NetError::Malformed(format!(
            "endpoint record of {} bytes exceeds the {} byte cap",
            payload.len(),
            frame::MAX_ENDPOINT_RECORD
        )));
    }
    Ok(payload)
}

/// Decode an `ANNOUNCE_ENDPOINT` payload. Structural violations
/// (lengths, UTF-8, the §5.1 `addr_len` cap) are recoverable `MALFORMED`
/// errors; whether the record is trusted is decided by the §5.2 rules,
/// not by this codec.
pub fn decode_announce_endpoint(payload: &[u8]) -> Result<SignedEndpointRecord, NetError> {
    SignedEndpointRecord::decode(payload)
}

// ------------------------------------------------------------------- ERROR

pub fn encode_error(code: u8, detail: &str) -> Vec<u8> {
    PayloadWriter::new()
        .u8(code)
        .bytes(detail.as_bytes())
        .into_payload()
}

pub fn decode_error(payload: &[u8]) -> Result<(u8, String), NetError> {
    let mut r = PayloadReader::new(payload);
    let code = r.u8()?;
    let detail = String::from_utf8(r.rest().to_vec())
        .map_err(|_| NetError::Malformed("error detail is not UTF-8".into()))?;
    Ok((code, detail))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_batch_round_trip() {
        let coords = vec![(0, 0), (524_287, 9), (31, 32)];
        let payload = encode_read_batch(&coords);
        assert_eq!(decode_read_batch(&payload).unwrap(), coords);
    }

    #[test]
    fn read_resp_round_trip() {
        let heads = vec![i32::MIN, -1, 0, 1, i32::MAX];
        let payload = encode_read_resp(&heads);
        assert_eq!(decode_read_resp(&payload).unwrap(), heads);
    }

    #[test]
    fn nudge_batch_round_trip() {
        let items = vec![(1, 2, 3), (31, 31, i32::MIN), (524_287, 524_287, i32::MAX)];
        let payload = encode_nudge_batch(&items);
        assert_eq!(decode_nudge_batch(&payload).unwrap(), items);
        let resp = vec![
            NudgeItem {
                status: frame::status::ACCEPTED,
                new_head: 7,
                head_hash: [0xAB; 32],
            },
            NudgeItem {
                status: frame::status::REJECTED,
                new_head: 0,
                head_hash: [0; 32],
            },
        ];
        let payload = encode_nudge_resp(&resp);
        assert_eq!(decode_nudge_resp(&payload).unwrap(), resp);
    }

    #[test]
    fn count_mismatches_are_malformed() {
        let mut payload = encode_read_batch(&[(1, 2)]);
        payload[0] = 9; // corrupt the count
        assert!(decode_read_batch(&payload).is_err());
        assert!(decode_read_batch(&[9, 0, 0, 0]).is_err());
        assert!(decode_read_resp(&[9, 0, 0, 0]).is_err());
        assert!(decode_nudge_batch(&[9, 0, 0, 0]).is_err());
        assert!(decode_nudge_resp(&[9, 0, 0, 0]).is_err());
        assert!(decode_chain_resp(&[9, 0, 0, 0]).is_err());
        assert!(decode_read_rect_chunk(&[9, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn oversized_counts_are_malformed() {
        let big = (frame::MAX_READ_ITEMS + 1) as u32;
        let payload = PayloadWriter::new().u32(big).into_payload();
        assert!(decode_read_batch(&payload).is_err());

        let big = (frame::MAX_NUDGE_ITEMS + 1) as u32;
        let payload = PayloadWriter::new().u32(big).into_payload();
        assert!(decode_nudge_batch(&payload).is_err());

        let payload = encode_get_chain(0, 0, (frame::MAX_CHAIN_DEPTH + 1) as u32);
        assert!(decode_get_chain(&payload).is_err());
    }

    #[test]
    fn get_chain_and_chain_resp_round_trip() {
        let payload = encode_get_chain(7, 8, 963);
        assert_eq!(decode_get_chain(&payload).unwrap(), (7, 8, 963));

        let entry = WalEntry {
            prev_hash: [1; 32],
            local_x: 7,
            local_y: 8,
            numerator: -9,
            denominator: 4,
            head: -2,
            timestamp: 123,
        };
        let payload = encode_chain_resp(std::slice::from_ref(&entry));
        assert_eq!(decode_chain_resp(&payload).unwrap(), vec![entry]);
    }

    #[test]
    fn resolve_payloads_round_trip() {
        let block = BlockId { x: 12, y: -4 };
        let payload = encode_resolve_block(block);
        assert_eq!(decode_resolve_block(&payload).unwrap(), block);

        assert!(decode_resolve_resp(&encode_resolve_resp(None))
            .unwrap()
            .is_none());

        let record = crate::endpoint::EndpointRecord {
            block,
            timestamp: 5,
            addr: "127.0.0.1:9".into(),
        }
        .sign(&test_key());
        let payload = encode_resolve_resp(Some(&record));
        let parsed = decode_resolve_resp(&payload).unwrap().unwrap();
        assert_eq!(parsed.block(), block);
        assert_eq!(parsed.addr(), "127.0.0.1:9");

        assert!(decode_resolve_resp(&[0x07]).is_err()); // unknown status
    }

    fn test_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[3; 32])
    }

    #[test]
    fn read_rect_payloads_round_trip() {
        let payload = encode_read_rect(99, 1, 2, 3, 4);
        assert_eq!(decode_read_rect(&payload).unwrap(), (99, 1, 2, 3, 4));

        let weights: Vec<i32> = (0..64).map(|i| i - 32).collect();
        let payload = encode_read_rect_chunk(7, frame::IS_FINAL, &weights).unwrap();
        let (stream_id, flags, got) = decode_read_rect_chunk(&payload).unwrap();
        assert_eq!((stream_id, flags), (7, frame::IS_FINAL));
        assert_eq!(got, weights);

        // Over-cap chunks are rejected.
        let big = vec![0i32; frame::MAX_CHUNK_WEIGHTS + 1];
        assert!(encode_read_rect_chunk(0, 0, &big).is_err());
    }

    #[test]
    fn fixed_size_payloads_reject_wrong_lengths() {
        assert!(decode_get_chain(&[]).is_err());
        assert!(decode_get_chain(&[0; 11]).is_err());
        assert!(decode_get_chain(&[0; 13]).is_err());
        assert!(decode_resolve_block(&[0; 15]).is_err());
        assert!(decode_resolve_block(&[0; 17]).is_err());
        assert!(decode_read_rect(&[0; 19]).is_err());
        assert!(decode_read_rect(&[0; 21]).is_err());
    }

    #[test]
    fn response_decoders_reject_oversized_counts() {
        let over = |cap: usize| PayloadWriter::new().u32(cap as u32 + 1).into_payload();
        assert!(decode_read_resp(&over(frame::MAX_READ_RESP_ITEMS)).is_err());
        assert!(decode_nudge_resp(&over(frame::MAX_NUDGE_ITEMS)).is_err());
        assert!(decode_chain_resp(&over(frame::MAX_CHAIN_DEPTH)).is_err());
        // The chunk weight cap fires before the length check.
        let p = PayloadWriter::new()
            .u32(1)
            .u8(0)
            .u32(frame::MAX_CHUNK_WEIGHTS as u32 + 1)
            .into_payload();
        assert!(decode_read_rect_chunk(&p).is_err());
        // Chunk counts must match the payload length exactly.
        let p = PayloadWriter::new()
            .u32(1)
            .u8(0)
            .u32(2)
            .i32(1)
            .into_payload();
        assert!(decode_read_rect_chunk(&p).is_err());
    }

    #[test]
    fn get_tips_payload_round_trip() {
        let cursor = [0x42u8; 32];
        let payload = encode_get_hashes(&cursor);
        assert_eq!(payload.len(), 32);
        assert_eq!(decode_get_hashes(&payload).unwrap(), cursor);
        assert_eq!(decode_get_hashes(&[0; 32]).unwrap(), [0; 32]);
        // Wrong lengths are malformed.
        assert!(decode_get_hashes(&[]).is_err());
        assert!(decode_get_hashes(&[0; 31]).is_err());
        assert!(decode_get_hashes(&[0; 33]).is_err());
    }

    #[test]
    fn error_decoder_rejects_non_utf8_detail() {
        assert!(decode_error(&[0x01, 0xFF, 0xFE]).is_err());
    }

    #[test]
    fn announce_endpoint_payload_round_trip() {
        let record = crate::endpoint::EndpointRecord {
            block: BlockId { x: 12, y: -4 },
            timestamp: 77,
            addr: "203.0.113.5:9000".into(),
        }
        .sign(&test_key());
        let payload = encode_announce_endpoint(&record).unwrap();
        let parsed = decode_announce_endpoint(&payload).unwrap();
        assert_eq!(parsed.block(), BlockId { x: 12, y: -4 });
        assert_eq!(parsed.timestamp(), 77);
        assert_eq!(parsed.addr(), "203.0.113.5:9000");
        assert!(parsed.verify(&test_key().verifying_key()));

        // Structural violations are malformed...
        assert!(decode_announce_endpoint(&[0xEE; 10]).is_err());
        // ...including an addr over the §5.1 cap (decode enforces it).
        let big = crate::endpoint::EndpointRecord {
            block: BlockId { x: 0, y: 0 },
            timestamp: 1,
            addr: "x".repeat(256),
        }
        .sign(&test_key());
        assert!(decode_announce_endpoint(&big.encode()).is_err());
        // And the encoder refuses to produce one in the first place.
        assert!(encode_announce_endpoint(&big).is_err());
    }

    #[test]
    fn error_payload_round_trip() {
        let payload = encode_error(frame::error_code::MALFORMED, "rect out of bounds");
        let (code, detail) = decode_error(&payload).unwrap();
        assert_eq!(code, frame::error_code::MALFORMED);
        assert_eq!(detail, "rect out of bounds");
    }

    #[test]
    fn describe_payload_is_the_reference_document() {
        let block_hash = [0x0A; 32];
        let payload = describe_payload(BlockId { x: 12, y: -4 }, 500_000, 0, &block_hash);
        let expected = format!(
            "{{\"spec\":\"UWS/1.0 RFC-0001\",\"block\":[12,-4],\"block_hash\":\"{}\",\
             \"default_ema_alpha\":0.5,\"min_claim_pow\":0,\
             \"opcodes\":[\"READ_BATCH\",\"NUDGE_BATCH\",\"READ_RECT\",\"GET_CHAIN\",\"RESOLVE_BLOCK\"]}}",
            to_hex(&block_hash)
        );
        assert_eq!(String::from_utf8(payload).unwrap(), expected);

        // alpha_decimal: exact rendering, trailing zeros trimmed.
        assert_eq!(alpha_decimal(1_000_000), "1");
        assert_eq!(alpha_decimal(500_000), "0.5");
        assert_eq!(alpha_decimal(62_500), "0.0625");
        assert_eq!(alpha_decimal(0), "0");
        assert_eq!(alpha_decimal(1), "0.000001");
        assert_eq!(alpha_decimal(900_000), "0.9");

        // A public node advertises its enforced claim difficulty (§6.5).
        let payload = describe_payload(BlockId { x: 12, y: -4 }, 500_000, 24, &[0; 32]);
        assert!(String::from_utf8(payload)
            .unwrap()
            .contains("\"min_claim_pow\":24"));
    }
}
