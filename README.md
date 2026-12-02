# UWS — Unbounded 2D Weight Substrate

**Reference implementation of [RFC-0001](https://github.com/onyxrev/uws/blob/main/RFC-0001.md)** — a decentralized,
zero-consensus, zero-economy storage fabric for unbounded `int32` scalar
weights addressed over a 2D `int64 × int64` coordinate space.

> **Status: experimental.** This is a protocol testbed and reference node,
> not production storage software. [RFC-0001](https://github.com/onyxrev/uws/blob/main/RFC-0001.md) is the
> authority; where this README and the specification disagree, the
> specification wins. The specification is maintained at its canonical
> location and is not duplicated in this repository.

## The protocol in brief

* **2^90 permanent 1 TiB blocks.** Each block is a `2^19 × 2^19`
  square of `int32` weights. A block is claimed once and the claim never
  expires (RFC §3–4).
* **Self-certifying Block IDs.** A block is never chosen: its ID is derived
  from the node's Ed25519 public key (`BLAKE3(pk)`), so claims are
  cryptographically unstealable and there is no namespace to squat (§3.3).
* **An append-only claim set replaces consensus.** Records are validated
  in isolation — no structural linkage between them — and an owner's
  highest `seq` is authoritative, so metadata updates are legitimate
  `seq + 1` re-issues instead of hash-grinding contests (§4.2).
  Synchronized peer-to-peer.
* **Sovereign claim proof of work.** Every claim carries a nonce ground
  against its own hash, and every node enforces its own minimum difficulty
  as local policy — no global difficulty to adjust, game, or attack (§4.5).
* **Per-block sovereignty.** Each node owns its EMA decay parameters, rate
  limits, read-only mode, and sovereign resets of any weight at any time
  (§7).
* **Deterministic integer EMA.** Floating point is forbidden in state
  transitions: a scalar weight `alpha ∈ [0, 1]` (six fractional digits,
  fixed-point) blends each nudge toward its value with half-away rounding —
  `alpha = 1` makes every update a total replacement, `0` is read-only (§7.1).
* **Authenticated transport.** Noise_XX_25519_ChaChaPoly_BLAKE2s, with the
  server's static key pinned to the claim registered in the inventory (§6.1).

## Repository layout

| Crate | Contents |
| --- | --- |
| [`crates/uws-core`](crates/uws-core) | Pure types: coordinate math, the fixed 256-byte Claim Record, the claim record set with sequence supersession (§4.2), EMA math, and the PoW primitives (`mine_pow`, `pow_difficulty`) |
| [`crates/uws-storage`](crates/uws-storage) | The 1 TiB sparse block file in 32×32 micro-tiles, 68-byte WAL entries, 60-second rollups, crash recovery, sovereign resets, and the rolling block hash |
| [`crates/uws-net`](crates/uws-net) | Identification banner, Noise_XX transport, 5-byte framing and every opcode, signed Endpoint Records, record-set sync, and endpoint gossip. Also ships the Rust `Client` used by the integration tests |
| [`crates/uws-node`](crates/uws-node) | The `uws-node` CLI binary and the `noise-proxy` test helper |

Engineering guardrails, enforced across the workspace: `unsafe` appears only
in `uws-storage/src/mmap.rs`; no `f32`/`f64` in any state transition; all
wire and on-disk integers are little-endian; protocol frames and Claim
Records are packed by hand (`to_le_bytes`/`from_le_bytes`), never through a
serialization framework.

## Building

A recent stable Rust toolchain (1.87 or newer) is the only prerequisite:

```sh
cargo build --release
```

## Running a node

```sh
./target/release/uws-node --data-dir ./node-data
```

The node derives its block from its identity and announces itself:

```text
identity 9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60
block -7989315089080 -6158193257080
listening 127.0.0.1:9000
```

`Ctrl-C` shuts down gracefully (gossip and rollup tasks stop, then the
listener). Re-running the same data directory reuses the identity, the
block, and the minted claim — nothing is re-minted.

### Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `--data-dir <path>` | required | Node data directory, created if missing |
| `--listen <addr>` | `127.0.0.1:9000` | Bind address; port 0 picks a free port |
| `--announce-addr <host:port>` | bound address | Route published in the node's Endpoint Record (§5.1). Unset, a wildcard bind announces `0.0.0.0:port` — useless as a route — so set this (a hostname is fine) when binding any-interface addresses |
| `--ema-alpha <x>` | `0.5` | Uniform EMA weight `alpha ∈ [0, 1]` (§7.1), a decimal with at most six fractional digits: `1` = every update replaces the weight entirely; `0` = read-only |
| `--min-claim-pow <bits>` | `0` | Minimum claim difficulty (§4.5): fresh claims are minted at this difficulty, and lower-difficulty records are rejected from gossip/sync. `0..=64` |
| `--log-level <level>` | `error` | Runtime log verbosity: `info` emits one line per connection and per received/sent opcode frame (§6.7); `error` reports failures only |
| `--mirror-id <hex>` | none | 32-byte mirror-group hint, recorded into the claim at first mint; changing it re-issues the claim at `seq + 1` (§4.2 supersession) |
| `--durability durable\|relaxed` | `durable` | `durable` fsyncs the WAL before acknowledging each nudge batch; `relaxed` defers syncs to rollups and receipts may be lost on power failure (§7.2) |
| `--peer <addr>` | none | Peer for record-set sync and endpoint gossip; repeatable. The first cycle runs at startup, then every 60 seconds |

### The data directory

| File | Purpose |
| --- | --- |
| `identity.key` | The 32-byte Ed25519 seed — the node's identity and the root of its Block ID. Created owner-only (0600) and fsynced with its directory; a pre-existing loose file is tightened on load |
| `claims.bin` | Append-only local copy of the record set, one raw 256-byte record each |
| `block.bin` | The 1 TiB sparse block, laid out in 4 KiB `32 × 32` micro-tiles; untouched weights consume no disk |
| `wal-<generation>.bin` | Write-ahead log, one file per 60-second rollup generation; the previous generation is deleted once its snapshot is durable |
| `ema-snapshot.bin` | Sparse EMA index (numerator/denominator per nudged weight) plus the block hash as of the covered generation |
| `endpoint.ts` | Last-issued endpoint-record timestamp, persisted so a same-second restart never regresses it (§5.1) |

## Claim proof of work

A claim's `pow_nonce` (8 bytes at record offset 112) is ground until
`BLAKE3(record[0..192])` — the unsigned body, which is exactly the Ed25519
signed prefix — carries the target number of leading zero bits. The nonce
sits inside the signature, so a minted record cannot be re-ground by anyone
else; minting grinds hashes and signs once, verification is a single BLAKE3
pass. Any difficulty — including zero — is protocol-valid; the threshold is
node-local policy, advertised via `DESCRIBE` as `min_claim_pow`.

Measured single-threaded grind rates (release build, one performance core of
an Apple M3 Ultra; debug builds are roughly 20× slower):

| Difficulty | Expected cost |
| --- | --- |
| 20 bits | ~0.2 s |
| 24 bits | ~3 s |
| 28 bits | ~50 s (single-digit seconds across a few cores) |

Two operational cautions, both consequences of the protocol's permanence:

* **Back up `identity.key`.** A block is bound to one key forever; losing
  the key orphans the block permanently.
* **Mint at the highest difficulty you will ever need.** Difficulty is
  per-record (§4.5): a low-difficulty claim is repairable — under the seq
  model (§4.2) a re-issue ground to the stricter policy supersedes it
  everywhere (strict peers simply never held the old record) — but every
  record pays its own grind. The reference node is deliberately
  conservative here: when `--min-claim-pow` is raised above the persisted
  claim's difficulty, it refuses to start rather than silently
  re-issuing; lower the threshold back, or start a fresh data directory
  (a new identity claims a different block).

## Wire protocol quick reference

The server greets every TCP connection with one unauthenticated cleartext
banner line, then the Noise_XX handshake; every frame afterwards is
encrypted, and one frame is always exactly one Noise transport message
(payload cap 65,514 bytes):

```text
UWS/1.0 Noise_XX_25519_ChaChaPoly_BLAKE2s https://github.com/onyxrev/uws/blob/main/RFC-0001.md
```

| Code | Opcode | Direction | Purpose |
| --- | --- | --- | --- |
| `0x00` | `DESCRIBE` | C → S | JSON node descriptor → `DESCRIBE_RESP (0x0B)` |
| `0x01` | `READ_BATCH` | C → S | Up to 8,188 point reads → `READ_RESP (0x02)` |
| `0x03` | `NUDGE_BATCH` | C → S | Up to 1,770 EMA updates, wire order → `NUDGE_RESP (0x04)` |
| `0x05` | `GET_CHAIN` | C → S | Up to 963 recent WAL entries for a weight → `CHAIN_RESP (0x09)` |
| `0x06` | `RESOLVE_BLOCK` | C → S | Cached Endpoint Record for a block → `RESOLVE_RESP (0x0A)` |
| `0x07` | `READ_RECT` | C → S | Streamed 2D slice → one or more `READ_RECT_CHUNK (0x08)` frames, ≤16,376 weights each |
| `0x0C` | `GET_HASHES` / `HASHES` | P ↔ P | Paginated record-set hash listing, ≤2,047 per frame |
| `0x0E` | `GET_CLAIMS` / `CLAIMS_RESP` | P ↔ P | Fetch Claim Records by hash, ≤255 per frame |
| `0x10` | `ANNOUNCE_ENDPOINT` | P ↔ P | Unsolicited push of a new or updated Endpoint Record |
| `0x11` | `ANNOUNCE_RECORDS` | P ↔ P | Unsolicited push of newly minted record hashes (§6.6) |
| `0xFF` | `ERROR` | S → C | `MALFORMED` / `RATE_LIMITED` / `INTERNAL` |

Structural violations answer `ERROR MALFORMED` and keep the session open;
framing violations close the connection at once (§6.4). Mirror groups
(`mirror_id`) are untrusted discovery hints — they never imply a shared
operator or a replica relationship, and replication itself is out of band
(§4.3).

## Testing

```sh
cargo test --workspace                  # unit + loopback integration suites
cargo test --release -p uws-core --lib -- --ignored --nocapture   # PoW benchmark
```

An end-to-end suite drives the real binaries over the wire, independently of
the Rust crates — it re-derives the block ID from the node identity,
re-verifies the claim's proof of work, and re-implements the framing and
EMA semantics in Python. The Noise tunnel runs through `noise-proxy`, since
Python has no maintained Noise_XX binding:

```sh
python3 -m venv tests/.venv
tests/.venv/bin/pip install numpy blake3
cargo build
tests/.venv/bin/python tests/client_test.py
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
SPDX-License-Identifier: Apache-2.0
