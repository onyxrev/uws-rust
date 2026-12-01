//! The UWS client: banner check, pinned Noise_XX handshake, and typed
//! request helpers for every opcode.

use crate::banner;
use crate::error::NetError;
use crate::frame::{self, opcode};
use crate::noise::NoiseSession;
use crate::proto;
use ed25519_dalek::{SigningKey, VerifyingKey};
use tokio::net::TcpStream;
use uws_core::coords::BlockId;
use uws_storage::WalEntry;

/// An established, authenticated session with a block server.
pub struct Client {
    stream: TcpStream,
    session: NoiseSession,
    next_stream_id: u32,
}

impl Client {
    /// Connect to a block server and pin its Noise static key to the
    /// inventory `public_key` for the target block (§6.1). Any mismatch is
    /// a forged route: the connection is torn down with `KeyMismatch`.
    pub async fn connect(
        addr: std::net::SocketAddr,
        expected_server_key: &VerifyingKey,
        own_key: &SigningKey,
    ) -> Result<Self, NetError> {
        let expected_static = crate::noise::static_public(expected_server_key);
        let mut stream = TcpStream::connect(addr).await?;
        banner::read_banner(&mut stream).await?;
        let session =
            NoiseSession::handshake_initiator(&mut stream, own_key, Some(expected_static)).await?;
        Ok(Self {
            stream,
            session,
            next_stream_id: 0,
        })
    }

    /// Connect without pinning the server's static key. Reserved for
    /// resolver gossip: the cryptographic trust there comes from the
    /// endpoint record's Ed25519 signature against the local inventory
    /// (§5.2), not from the transport.
    pub async fn connect_unverified(
        addr: std::net::SocketAddr,
        own_key: &SigningKey,
    ) -> Result<Self, NetError> {
        let mut stream = TcpStream::connect(addr).await?;
        banner::read_banner(&mut stream).await?;
        let session = NoiseSession::handshake_initiator(&mut stream, own_key, None).await?;
        Ok(Self {
            stream,
            session,
            next_stream_id: 0,
        })
    }

    /// Send one raw frame without waiting for a reply (streamed requests).
    pub async fn send(&mut self, op: u8, payload: &[u8]) -> Result<(), NetError> {
        self.session.send_frame(&mut self.stream, op, payload).await
    }

    /// Read the next raw frame without sending anything.
    pub async fn recv(&mut self) -> Result<(u8, Vec<u8>), NetError> {
        self.session.recv_frame(&mut self.stream).await
    }

    /// Send one raw frame and read the next frame back.
    pub async fn request(&mut self, op: u8, payload: &[u8]) -> Result<(u8, Vec<u8>), NetError> {
        self.send(op, payload).await?;
        self.recv().await
    }

    /// Read the next frame, expecting a specific opcode; an `ERROR` reply
    /// is surfaced as `NetError::Server`. Unsolicited announce pushes
    /// (`ANNOUNCE_RECORDS` §6.6, `ANNOUNCE_ENDPOINT` §5.2 rule 4) may
    /// interleave with any request — they are never responses and are
    /// skipped, so a mid-pagination push cannot be mistaken for a short
    /// page and silently truncate an iteration.
    async fn expect(&mut self, expected: u8) -> Result<Vec<u8>, NetError> {
        loop {
            let (op, payload) = self.session.recv_frame(&mut self.stream).await?;
            if op == opcode::ANNOUNCE_RECORDS || op == opcode::ANNOUNCE_ENDPOINT {
                continue;
            }
            if op == opcode::ERROR {
                let (code, detail) = proto::decode_error(&payload)?;
                return Err(NetError::Server { code, detail });
            }
            if op != expected {
                return Err(NetError::Malformed(format!(
                    "expected opcode 0x{expected:02X}, got 0x{op:02X}"
                )));
            }
            return Ok(payload);
        }
    }

    /// `DESCRIBE`: the JSON node descriptor as a string (§6.5).
    pub async fn describe(&mut self) -> Result<String, NetError> {
        self.session
            .send_frame(&mut self.stream, opcode::DESCRIBE, &[])
            .await?;
        let payload = self.expect(opcode::DESCRIBE_RESP).await?;
        String::from_utf8(payload)
            .map_err(|_| NetError::Malformed("descriptor is not UTF-8".into()))
    }

    /// `READ_BATCH`: point reads, returned in request order.
    pub async fn read_batch(&mut self, coords: &[(u32, u32)]) -> Result<Vec<i32>, NetError> {
        if coords.len() > frame::MAX_READ_ITEMS {
            return Err(NetError::Malformed("read batch too large".into()));
        }
        let payload = proto::encode_read_batch(coords);
        self.session
            .send_frame(&mut self.stream, opcode::READ_BATCH, &payload)
            .await?;
        let payload = self.expect(opcode::READ_RESP).await?;
        proto::decode_read_resp(&payload)
    }

    /// `NUDGE_BATCH`: one wire-ordered EMA update per item, with receipts.
    /// The server stamps each accepted nudge with its own local clock
    /// (§7.2); client clocks are not trusted.
    pub async fn nudge_batch(
        &mut self,
        items: &[(u32, u32, i32)],
    ) -> Result<Vec<proto::NudgeItem>, NetError> {
        if items.len() > frame::MAX_NUDGE_ITEMS {
            return Err(NetError::Malformed("nudge batch too large".into()));
        }
        let payload = proto::encode_nudge_batch(items);
        self.session
            .send_frame(&mut self.stream, opcode::NUDGE_BATCH, &payload)
            .await?;
        let payload = self.expect(opcode::NUDGE_RESP).await?;
        proto::decode_nudge_resp(&payload)
    }

    /// `GET_CHAIN`: recent WAL entries, newest first.
    pub async fn get_chain(
        &mut self,
        local_x: u32,
        local_y: u32,
        max_depth: u32,
    ) -> Result<Vec<WalEntry>, NetError> {
        let payload = proto::encode_get_chain(local_x, local_y, max_depth);
        self.session
            .send_frame(&mut self.stream, opcode::GET_CHAIN, &payload)
            .await?;
        let payload = self.expect(opcode::CHAIN_RESP).await?;
        proto::decode_chain_resp(&payload)
    }

    /// `RESOLVE_BLOCK`: the block's cached Endpoint Record, if any (§5).
    pub async fn resolve_block(
        &mut self,
        block: BlockId,
    ) -> Result<Option<crate::endpoint::SignedEndpointRecord>, NetError> {
        let payload = proto::encode_resolve_block(block);
        self.session
            .send_frame(&mut self.stream, opcode::RESOLVE_BLOCK, &payload)
            .await?;
        let payload = self.expect(opcode::RESOLVE_RESP).await?;
        proto::decode_resolve_resp(&payload)
    }

    /// `READ_RECT`: stream a 2D slice into a row-major vector (§6.3).
    pub async fn read_rect(
        &mut self,
        local_x: u32,
        local_y: u32,
        width: u32,
        height: u32,
    ) -> Result<Vec<i32>, NetError> {
        self.next_stream_id = self.next_stream_id.wrapping_add(1);
        let stream_id = self.next_stream_id;
        let payload = proto::encode_read_rect(stream_id, local_x, local_y, width, height);
        self.session
            .send_frame(&mut self.stream, opcode::READ_RECT, &payload)
            .await?;
        let mut out = Vec::with_capacity((width as usize) * (height as usize));
        loop {
            let payload = self.expect(opcode::READ_RECT_CHUNK).await?;
            let (chunk_stream, flags, weights) = proto::decode_read_rect_chunk(&payload)?;
            if chunk_stream != stream_id {
                return Err(NetError::Malformed(format!(
                    "chunk for stream {chunk_stream}, expected {stream_id}"
                )));
            }
            if flags & !frame::IS_FINAL != 0 {
                return Err(NetError::Malformed("unknown chunk flag bits".into()));
            }
            out.extend(weights);
            if flags & frame::IS_FINAL != 0 {
                return Ok(out);
            }
        }
    }
}
