//! The Noise_XX session: Ed25519-derived static keys, handshake, and
//! encrypted frame transport (RFC-0001 §6.1).

use crate::error::NetError;
use crate::frame::{self, MAX_NOISE_MESSAGE};
use ed25519_dalek::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha512};
use snow::params::NoiseParams;
use snow::{Builder, HandshakeState, TransportState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The one and only Noise suite (§6.1).
pub const PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

/// The X25519 static secret derived from an Ed25519 seed (§6.1): the first
/// 32 bytes of `SHA-512(seed)`, X25519-clamped (the
/// `crypto_sign_ed25519_sk_to_curve25519` construction).
pub fn static_private(signing_key: &SigningKey) -> [u8; 32] {
    let digest = Sha512::digest(signing_key.as_bytes());
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest[..32]);
    key[0] &= 248;
    key[31] &= 127;
    key[31] |= 64;
    key
}

/// The X25519 static public key: the Montgomery form of the Ed25519
/// public key (`to_montgomery()`).
pub fn static_public(verifying_key: &VerifyingKey) -> [u8; 32] {
    *verifying_key.to_montgomery().as_bytes()
}

/// An established Noise session in transport mode.
pub struct NoiseSession {
    transport: TransportState,
}

impl NoiseSession {
    /// Run the Noise_XX handshake as the initiator, optionally pinning the
    /// server's static key to the Montgomery form of an inventory
    /// `public_key` (§6.1). On mismatch the handshake is torn down.
    pub async fn handshake_initiator(
        stream: &mut (impl AsyncReadExt + AsyncWriteExt + Unpin),
        signing_key: &SigningKey,
        expected_remote_static: Option<[u8; 32]>,
    ) -> Result<Self, NetError> {
        let mut handshake = build(PATTERN, signing_key, true)?;
        // XX: -> e
        write_noise_message(stream, &mut handshake, &[]).await?;
        // <- e, ee, s, es
        read_noise_message(stream, &mut handshake).await?;
        // -> s, se
        write_noise_message(stream, &mut handshake, &[]).await?;

        if let Some(expected) = expected_remote_static {
            let actual = handshake
                .get_remote_static()
                .ok_or_else(|| NetError::Handshake("no remote static key".into()))?;
            if actual != expected {
                return Err(NetError::KeyMismatch);
            }
        }
        Ok(Self {
            transport: handshake
                .into_transport_mode()
                .map_err(|e| NetError::Handshake(e.to_string()))?,
        })
    }

    /// Run the Noise_XX handshake as the responder. The client's static key
    /// is received but not verified: only the server must prove its
    /// identity (§6.1).
    pub async fn handshake_responder(
        stream: &mut (impl AsyncReadExt + AsyncWriteExt + Unpin),
        signing_key: &SigningKey,
    ) -> Result<Self, NetError> {
        let mut handshake = build(PATTERN, signing_key, false)?;
        read_noise_message(stream, &mut handshake).await?;
        write_noise_message(stream, &mut handshake, &[]).await?;
        read_noise_message(stream, &mut handshake).await?;
        Ok(Self {
            transport: handshake
                .into_transport_mode()
                .map_err(|e| NetError::Handshake(e.to_string()))?,
        })
    }

    /// Send one frame as a single encrypted Noise transport message.
    pub async fn send_frame(
        &mut self,
        stream: &mut (impl AsyncWriteExt + Unpin),
        op: u8,
        payload: &[u8],
    ) -> Result<(), NetError> {
        if payload.len() > frame::MAX_PAYLOAD {
            return Err(NetError::Malformed("payload exceeds the frame cap".into()));
        }
        let frame = frame::encode_frame(op, payload);
        let mut message = vec![0u8; frame.len() + 16];
        let n = self
            .transport
            .write_message(&frame, &mut message)
            .map_err(|e| NetError::Handshake(e.to_string()))?;
        stream.write_all(&(n as u32).to_le_bytes()).await?;
        stream.write_all(&message[..n]).await?;
        Ok(())
    }

    /// Receive and decrypt one frame.
    pub async fn recv_frame(
        &mut self,
        stream: &mut (impl AsyncReadExt + Unpin),
    ) -> Result<(u8, Vec<u8>), NetError> {
        let message = read_noise_transport_message(stream).await?;
        let mut plaintext = vec![0u8; message.len()];
        let n = self
            .transport
            .read_message(&message, &mut plaintext)
            .map_err(|_| NetError::Handshake("transport message failed to decrypt".into()))?;
        let (op, payload) = frame::parse_frame(&plaintext[..n])?;
        Ok((op, payload.to_vec()))
    }
}

fn build(
    pattern: &str,
    signing_key: &SigningKey,
    initiator: bool,
) -> Result<HandshakeState, NetError> {
    let params: NoiseParams = pattern
        .parse()
        .map_err(|e| NetError::Handshake(format!("bad noise pattern: {e}")))?;
    let private = static_private(signing_key);
    let builder = Builder::new(params)
        .local_private_key(&private)
        .map_err(|e| NetError::Handshake(e.to_string()))?;
    if initiator {
        builder
            .build_initiator()
            .map_err(|e| NetError::Handshake(e.to_string()))
    } else {
        builder
            .build_responder()
            .map_err(|e| NetError::Handshake(e.to_string()))
    }
}

async fn write_noise_message(
    stream: &mut (impl AsyncWriteExt + Unpin),
    handshake: &mut HandshakeState,
    payload: &[u8],
) -> Result<(), NetError> {
    let mut message = vec![0u8; MAX_NOISE_MESSAGE];
    let n = handshake
        .write_message(payload, &mut message)
        .map_err(|e| NetError::Handshake(e.to_string()))?;
    stream.write_all(&(n as u32).to_le_bytes()).await?;
    stream.write_all(&message[..n]).await?;
    Ok(())
}

async fn read_noise_message(
    stream: &mut (impl AsyncReadExt + Unpin),
    handshake: &mut HandshakeState,
) -> Result<usize, NetError> {
    let message = read_noise_transport_message(stream).await?;
    let mut payload = vec![0u8; message.len()];
    handshake
        .read_message(&message, &mut payload)
        .map_err(|e| NetError::Handshake(e.to_string()))
}

/// Read one length-prefixed Noise message (handshake or transport).
async fn read_noise_transport_message(
    stream: &mut (impl AsyncReadExt + Unpin),
) -> Result<Vec<u8>, NetError> {
    let mut len_bytes = [0u8; 4];
    stream.read_exact(&mut len_bytes).await?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len == 0 || len > MAX_NOISE_MESSAGE {
        return Err(NetError::Malformed(format!(
            "noise message length {len} out of bounds"
        )));
    }
    let mut message = vec![0u8; len];
    stream.read_exact(&mut message).await?;
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn static_key_derivation_shape() {
        let sk = key(1);
        // Public side: Montgomery form of the verifying key.
        let expected = *sk.verifying_key().to_montgomery().as_bytes();
        assert_eq!(static_public(&sk.verifying_key()), expected);
        // Private side: clamped SHA-512 prefix.
        let private = static_private(&sk);
        assert_eq!(private[0] & 248, private[0]);
        assert_eq!(private[31] & 127, private[31]);
        assert_eq!(private[31] | 64, private[31]);
        // Different seeds derive different keys.
        assert_ne!(private, static_private(&key(2)));
    }

    #[tokio::test]
    async fn handshake_round_trip_with_derived_keys() {
        // Two Noise_XX parties keyed by Ed25519 identity: the initiator
        // must see exactly the responder's Montgomery public key.
        let server_key = key(7);
        let client_key = key(8);
        let (mut server_side, mut client_side) = tokio::io::duplex(64 * 1024);

        let expected = static_public(&server_key.verifying_key());
        let (server_res, client_res) = tokio::join!(
            NoiseSession::handshake_responder(&mut server_side, &server_key),
            NoiseSession::handshake_initiator(&mut client_side, &client_key, Some(expected)),
        );
        let mut server = server_res.unwrap();
        let mut client = client_res.unwrap();

        // Frames flow both ways.
        client
            .send_frame(&mut client_side, 0x00, b"ping")
            .await
            .unwrap();
        let (op, payload) = server.recv_frame(&mut server_side).await.unwrap();
        assert_eq!((op, payload.as_slice()), (0x00, b"ping".as_slice()));
        server
            .send_frame(&mut server_side, 0x02, b"pong")
            .await
            .unwrap();
        let (op, payload) = client.recv_frame(&mut client_side).await.unwrap();
        assert_eq!((op, payload.as_slice()), (0x02, b"pong".as_slice()));
    }

    #[tokio::test]
    async fn initiator_rejects_mismatched_static() {
        let server_key = key(7);
        let client_key = key(8);
        let wrong_expectation = static_public(&key(9).verifying_key());
        let (mut server_side, mut client_side) = tokio::io::duplex(64 * 1024);
        let (server_res, client_res) = tokio::join!(
            NoiseSession::handshake_responder(&mut server_side, &server_key),
            NoiseSession::handshake_initiator(
                &mut client_side,
                &client_key,
                Some(wrong_expectation)
            ),
        );
        server_res.unwrap();
        assert!(matches!(client_res, Err(NetError::KeyMismatch)));
    }

    #[tokio::test]
    async fn maximum_size_frame_round_trips() {
        let a_key = key(1);
        let b_key = key(2);
        let (mut server_side, mut client_side) = tokio::io::duplex(256 * 1024);
        let (server_res, client_res) = tokio::join!(
            NoiseSession::handshake_responder(&mut server_side, &a_key),
            NoiseSession::handshake_initiator(
                &mut client_side,
                &b_key,
                Some(static_public(&a_key.verifying_key()))
            ),
        );
        let mut server = server_res.unwrap();
        let mut client = client_res.unwrap();

        let payload = vec![0x42u8; frame::MAX_PAYLOAD];
        client
            .send_frame(&mut client_side, 0x08, &payload)
            .await
            .unwrap();
        let (op, got) = server.recv_frame(&mut server_side).await.unwrap();
        assert_eq!(op, 0x08);
        assert_eq!(got, payload);
    }

    #[test]
    fn build_rejects_invalid_patterns() {
        // `build` is parameterized by pattern; a garbage name fails parsing
        // in both roles before any key material is touched.
        assert!(matches!(
            build("definitely-not-a-pattern", &key(1), true),
            Err(NetError::Handshake(_))
        ));
        assert!(matches!(
            build("definitely-not-a-pattern", &key(1), false),
            Err(NetError::Handshake(_))
        ));
    }

    #[tokio::test]
    async fn send_frame_rejects_over_cap_payloads() {
        let server_key = key(1);
        let client_key = key(2);
        let (mut a, mut b) = tokio::io::duplex(256 * 1024);
        let (server_res, client_res) = tokio::join!(
            NoiseSession::handshake_responder(&mut a, &server_key),
            NoiseSession::handshake_initiator(
                &mut b,
                &client_key,
                Some(static_public(&server_key.verifying_key()))
            )
        );
        let mut client = client_res.unwrap();
        server_res.unwrap();
        let over = vec![0u8; frame::MAX_PAYLOAD + 1];
        assert!(matches!(
            client.send_frame(&mut b, 0x08, &over).await,
            Err(NetError::Malformed(_))
        ));
    }

    #[tokio::test]
    async fn zero_length_and_undecryptable_messages_are_rejected() {
        let server_key = key(1);
        let client_key = key(2);
        let (mut a, mut b) = tokio::io::duplex(256 * 1024);
        let (server_res, client_res) = tokio::join!(
            NoiseSession::handshake_responder(&mut a, &server_key),
            NoiseSession::handshake_initiator(
                &mut b,
                &client_key,
                Some(static_public(&server_key.verifying_key()))
            )
        );
        let mut client = client_res.unwrap();
        server_res.unwrap();

        // The garbage arrives FROM the server: write on the server's end
        // (a) so the client's recv_frame on b actually sees it.
        use tokio::io::AsyncWriteExt;
        // Zero-length Noise message.
        a.write_all(&0u32.to_le_bytes()).await.unwrap();
        assert!(matches!(
            client.recv_frame(&mut b).await,
            Err(NetError::Malformed(_))
        ));

        // Well-formed length, garbage ciphertext: the AEAD tag must fail.
        a.write_all(&32u32.to_le_bytes()).await.unwrap();
        a.write_all(&[0xEE; 32]).await.unwrap();
        assert!(matches!(
            client.recv_frame(&mut b).await,
            Err(NetError::Handshake(_))
        ));
    }
}
