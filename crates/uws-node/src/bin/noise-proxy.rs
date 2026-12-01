#![forbid(unsafe_code)]

//! `noise-proxy`: the tiny Rust test helper for `tests/client_test.py`.
//!
//! It provides ONLY the Noise tunnel (banner + pinned Noise_XX handshake
//! from the node's Ed25519 identity) and shuttles protocol frames between
//! the subprocess's stdin/stdout and the encrypted session. All protocol
//! logic — framing, payload packing, and validation — stays in Python, so
//! the test is an independent implementation of the wire protocol.
//!
//! Protocol:
//!   args:    <addr> <server_ed25519_public_key_hex> <own_seed_hex>
//!   stdout:  "ready" once the handshake completes
//!   stdin:   "send <op_hex> <payload_hex>"  -> sends one frame ("ok")
//!            "expect"                        -> reads one frame
//!                                               ("recv <op_hex> <payload_hex>")
//!            "quit"                          -> exits
//!   Any transport failure prints "closed <error>" and ends the session.

use ed25519_dalek::{SigningKey, VerifyingKey};
use std::io::{BufRead, Write};
use std::process::ExitCode;
use uws_net::client::Client;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len().is_multiple_of(2) {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
            .collect()
    } else {
        None
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(addr), Some(pk_hex), Some(seed_hex)) = (args.next(), args.next(), args.next()) else {
        eprintln!("usage: noise-proxy <addr> <server_ed25519_public_key_hex> <own_seed_hex>");
        return ExitCode::FAILURE;
    };
    let Ok(addr) = addr.parse() else {
        eprintln!("noise-proxy: bad address {addr}");
        return ExitCode::FAILURE;
    };
    let Some(pk_bytes) = unhex(&pk_hex) else {
        eprintln!("noise-proxy: bad public key hex");
        return ExitCode::FAILURE;
    };
    let Ok(server_key) = VerifyingKey::from_bytes(&pk_bytes.try_into().expect("32 bytes")) else {
        eprintln!("noise-proxy: public key is not a valid curve point");
        return ExitCode::FAILURE;
    };
    let Some(seed_bytes) = unhex(&seed_hex) else {
        eprintln!("noise-proxy: bad seed hex");
        return ExitCode::FAILURE;
    };
    let Ok(own_seed) = seed_bytes.try_into() else {
        eprintln!("noise-proxy: seed must be 32 bytes");
        return ExitCode::FAILURE;
    };
    let own_key = SigningKey::from_bytes(&own_seed);

    let Ok(mut client) = Client::connect(addr, &server_key, &own_key).await else {
        eprintln!("noise-proxy: connect/handshake failed");
        return ExitCode::FAILURE;
    };
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "ready");
    let _ = out.flush();

    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let line = line.trim();
        let mut done = false;
        if line == "expect" {
            match client.recv().await {
                Ok((op, payload)) => {
                    let _ = writeln!(out, "recv {op:02x} {}", hex(&payload));
                }
                Err(e) => {
                    let _ = writeln!(out, "closed {e}");
                    done = true;
                }
            }
        } else if let Some(rest) = line.strip_prefix("send ") {
            let mut parts = rest.split_whitespace();
            let (Some(op_hex), payload_hex) = (parts.next(), parts.next().unwrap_or("")) else {
                let _ = writeln!(out, "error usage: send <op_hex> <payload_hex>");
                continue;
            };
            let Ok(op) = u8::from_str_radix(op_hex, 16) else {
                let _ = writeln!(out, "error bad opcode hex");
                continue;
            };
            let Some(payload) = unhex(payload_hex) else {
                let _ = writeln!(out, "error bad payload hex");
                continue;
            };
            match client.send(op, &payload).await {
                Ok(()) => {
                    let _ = writeln!(out, "ok");
                }
                Err(e) => {
                    let _ = writeln!(out, "closed {e}");
                    done = true;
                }
            }
        } else if line == "quit" {
            let _ = writeln!(out, "bye");
            done = true;
        } else {
            let _ = writeln!(out, "error unknown command: {line}");
        }
        let _ = out.flush();
        if done {
            break;
        }
    }
    ExitCode::SUCCESS
}
