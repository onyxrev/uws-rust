#!/usr/bin/env python3
"""UWS end-to-end integration test.

Drives a real `uws-node` binary over the RFC-0001 wire protocol and asserts
exact values. All protocol logic — frame headers, payload packing, opcode
semantics, numpy assembly of READ_RECT slices — is implemented here,
independently of the Rust crates. Only the Noise tunnel uses a helper
(`noise-proxy`), because Python has no maintained Noise_XX binding.

Usage: tests/.venv/bin/python tests/client_test.py
"""

import blake3
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("UWS_TARGET_DIR", ROOT / "target" / "debug"))
UWS_NODE = TARGET / "uws-node"
NOISE_PROXY = TARGET / "noise-proxy"


def derive_block(pk_hex):
    """RFC-0001 §3.3: BLAKE3(pk), two LE 48-bit words, 45-bit masked,
    sign-extended. Independent reimplementation of the Rust derivation."""
    digest = blake3.blake3(bytes.fromhex(pk_hex)).digest()

    def component(b):
        v = int.from_bytes(b, "little") & 0x1FFF_FFFF_FFFF
        return v - (1 << 45) if v & (1 << 44) else v

    return component(digest[0:6]), component(digest[6:12])


BANNER = (
    "UWS/1.0 Noise_XX_25519_ChaChaPoly_BLAKE2s "
    "https://github.com/onyxrev/uws/blob/main/RFC-0001.md\n"
)

OP_DESCRIBE = 0x00
OP_READ_BATCH = 0x01
OP_READ_RESP = 0x02
OP_NUDGE_BATCH = 0x03
OP_NUDGE_RESP = 0x04
OP_GET_CHAIN = 0x05
OP_RESOLVE_BLOCK = 0x06
OP_READ_RECT = 0x07
OP_READ_RECT_CHUNK = 0x08
OP_CHAIN_RESP = 0x09
OP_RESOLVE_RESP = 0x0A
OP_DESCRIBE_RESP = 0x0B
OP_GET_HASHES = 0x0C
OP_HASHES = 0x0D
OP_GET_CLAIMS = 0x0E
OP_CLAIMS_RESP = 0x0F
OP_ERROR = 0xFF

STATUS_ACCEPTED = 0x00
STATUS_REJECTED = 0x01
IS_FINAL = 0x01


# The server never sends a frame larger than this (RFC-0001 §6.2: the
# 65,535-byte Noise message limit minus the 16-byte AEAD tag and the
# 5-byte header).
MAX_PAYLOAD = 65_514
MAX_CHUNK_WEIGHTS = (MAX_PAYLOAD - 9) // 4  # 16,376


class Frame:
    """Wire payload builders, mirroring RFC-0001 §6.2 exactly."""

    @staticmethod
    def read_batch(coords):
        return struct.pack("<I", len(coords)) + b"".join(
            struct.pack("<II", x, y) for x, y in coords
        )

    @staticmethod
    def nudge_batch(items):
        return struct.pack("<I", len(items)) + b"".join(
            struct.pack("<IIi", x, y, v) for x, y, v in items
        )

    @staticmethod
    def read_rect(stream_id, x, y, w, h):
        return struct.pack("<IIIII", stream_id, x, y, w, h)

    @staticmethod
    def get_chain(x, y, depth):
        return struct.pack("<III", x, y, depth)

    @staticmethod
    def resolve_block(bx, by):
        return struct.pack("<qq", bx, by)

    @staticmethod
    def get_hashes(cursor):
        return bytes(cursor)  # 32-byte pagination cursor (§6.6)

    @staticmethod
    def get_claims(hashes):
        return struct.pack("<I", len(hashes)) + b"".join(hashes)


class Proxy:
    """The Noise tunnel: send/expect protocol frames via noise-proxy."""

    def __init__(self, addr, server_pk_hex, seed_hex):
        self.p = subprocess.Popen(
            [str(NOISE_PROXY), str(addr), server_pk_hex, seed_hex],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        assert self.p.stdout.readline().strip() == "ready", "proxy handshake failed"

    def send(self, op, payload=b""):
        self.p.stdin.write(f"send {op:02x} {payload.hex()}\n")
        self.p.stdin.flush()
        reply = self.p.stdout.readline().strip()
        assert reply == "ok", f"proxy send failed: {reply}"

    def expect(self):
        self.p.stdin.write("expect\n")
        self.p.stdin.flush()
        line = self.p.stdout.readline().strip()
        assert line.startswith("recv "), f"unexpected proxy reply: {line}"
        _, op_hex, payload_hex = line.split(" ", 2)
        return int(op_hex, 16), bytes.fromhex(payload_hex)

    def quit(self):
        try:
            self.p.stdin.write("quit\n")
            self.p.stdin.flush()
            self.p.wait(timeout=5)
        except Exception:
            self.p.kill()


class Node:
    """A running uws-node process."""

    def __init__(self, ema_alpha="0.5", peers=(), min_claim_pow=0):
        self.data_dir = tempfile.mkdtemp(prefix="uws-pytest-")
        cmd = [
            str(UWS_NODE),
            "--data-dir", self.data_dir,
            "--listen", "127.0.0.1:0",
            "--ema-alpha", str(ema_alpha),
            "--min-claim-pow", str(min_claim_pow),
        ]
        for peer in peers:
            cmd += ["--peer", peer]
        self.p = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self.identity = None
        self.addr = None
        bx = by = None
        for _ in range(3):
            line = self.p.stdout.readline()
            assert line, "node exited before announcing itself"
            kind, _, value = line.strip().partition(" ")
            if kind == "identity":
                self.identity = value
            elif kind == "block":
                bx, by = (int(v) for v in value.split())
            elif kind == "listening":
                self.addr = value
        assert self.identity and self.addr, "missing startup lines"
        # The block is self-certifying: independently rederive it (§3.3)
        # and require the node to agree.
        self.block = derive_block(self.identity)
        assert (bx, by) == self.block, (
            f"node block {(bx, by)} != derived {self.block}"
        )

    def stop(self):
        try:
            self.p.send_signal(signal.SIGINT)  # graceful shutdown
            self.p.wait(timeout=15)
        except Exception:
            self.p.kill()
            self.p.wait()
        shutil.rmtree(self.data_dir, ignore_errors=True)


def parse_nudge_resp(payload):
    assert len(payload) >= 4
    (count,) = struct.unpack_from("<I", payload)
    items = []
    for k in range(count):
        base = 4 + 37 * k
        status, head = struct.unpack_from("<Bi", payload, base)
        head_hash = payload[base + 5 : base + 37]
        items.append((status, head, head_hash))
    return items


def read_rect_stream(proxy, stream_id, x, y, w, h):
    """Issue one READ_RECT and reassemble the row-major slice as int32."""
    proxy.send(OP_READ_RECT, Frame.read_rect(stream_id, x, y, w, h))
    chunks = []
    while True:
        op, payload = proxy.expect()
        assert op == OP_READ_RECT_CHUNK, f"expected a chunk, got op {op:#04x}"
        stream, flags, count = struct.unpack_from("<IBI", payload)
        assert stream == stream_id, f"chunk for stream {stream}, expected {stream_id}"
        weights = np.frombuffer(payload[9 : 9 + 4 * count], dtype="<i4")
        chunks.append((flags, weights))
        if flags & IS_FINAL:
            break
    return chunks


def test_banner(addr):
    s = socket.create_connection(addr_tuple(addr), timeout=10)
    buf = b""
    while not buf.endswith(b"\n"):
        buf += s.recv(1)
    s.close()
    assert buf.decode() == BANNER, f"unexpected banner: {buf!r}"
    print("  banner: exact reference line ✓")


def test_describe(proxy, node):
    proxy.send(OP_DESCRIBE)
    op, payload = proxy.expect()
    assert op == OP_DESCRIBE_RESP, f"expected DESCRIBE_RESP, got {op:#04x}"
    doc = json.loads(payload)
    assert doc == {
        "spec": "UWS/1.0 RFC-0001",
        "block": list(node.block),
        "block_hash": "0" * 64,
        "default_ema_alpha": 0.5,
        "min_claim_pow": 0,
        "opcodes": ["READ_BATCH", "NUDGE_BATCH", "READ_RECT", "GET_CHAIN", "RESOLVE_BLOCK"],
    }, f"unexpected descriptor: {doc}"
    print("  DESCRIBE: reference JSON, derived block, zero block hash ✓")


def test_nudge_and_reads(proxy, node):
    items = [(5, 5, 10), (5, 5, 7), (6, 6, -3), (100, 200, 42)]
    proxy.send(OP_NUDGE_BATCH, Frame.nudge_batch(items))
    op, payload = proxy.expect()
    assert op == OP_NUDGE_RESP, f"expected NUDGE_RESP, got {op:#04x}"
    receipts = parse_nudge_resp(payload)
    assert [r[1] for r in receipts] == [10, 8, -3, 42], receipts
    assert all(r[0] == STATUS_ACCEPTED for r in receipts)
    assert all(r[2] != b"\x00" * 32 for r in receipts)
    print("  NUDGE_BATCH: wire-order EMA heads ✓")

    # Point reads return the current HEADs.
    proxy.send(OP_READ_BATCH, Frame.read_batch([(5, 5), (6, 6), (100, 200), (0, 0)]))
    op, payload = proxy.expect()
    assert op == OP_READ_RESP
    (count,) = struct.unpack_from("<I", payload)
    heads = np.frombuffer(payload[4 : 4 + 4 * count], dtype="<i4")
    assert heads.tolist() == [8, -3, 42, 0], heads.tolist()
    print("  READ_BATCH: heads ✓")

    # A 256x256 slice spans multiple chunks and reassembles row-major.
    chunks = read_rect_stream(proxy, 1, 0, 0, 256, 256)
    full = [c for c in chunks if len(c[1]) == MAX_CHUNK_WEIGHTS]
    assert len(full) == len(chunks) - 1, [len(c[1]) for c in chunks]
    assert chunks[0][0] == 0, "first chunk must not carry IS_FINAL"
    assert chunks[-1][0] & IS_FINAL, "last chunk must carry IS_FINAL"
    assert sum(len(c[1]) for c in chunks) == 256 * 256
    rect = np.concatenate([c[1] for c in chunks])
    expected = np.zeros((256, 256), dtype="<i4")
    expected[5, 5] = 8
    expected[6, 6] = -3
    expected[200, 100] = 42  # (x=100, y=200): row-major is [y, x]
    assert rect.dtype == np.dtype("<i4")
    assert np.array_equal(rect, expected.flatten()), "rect content mismatch"
    print(f"  READ_RECT: {len(chunks)} chunks, numpy reassembly ✓")

    # GET_CHAIN: the last two updates for (5, 5), newest first, chained.
    proxy.send(OP_GET_CHAIN, Frame.get_chain(5, 5, 2))
    op, payload = proxy.expect()
    assert op == OP_CHAIN_RESP, f"expected CHAIN_RESP, got {op:#04x}"
    (count,) = struct.unpack_from("<I", payload)
    assert count == 2, count
    entries = []
    for k in range(count):
        e = payload[4 + 68 * k : 4 + 68 * (k + 1)]
        prev_hash = e[:32]
        lx, ly, num, den, head, ts = struct.unpack_from("<IIqQiq", e, 32)
        entries.append((prev_hash, (lx, ly, num, den, head, ts)))
    assert entries[0][1][:2] == (5, 5) and entries[1][1][:2] == (5, 5)
    assert entries[0][1][4] == 8 and entries[1][1][4] == 10
    assert entries[0][0] == receipts[0][2], "chain break: prev_hash != previous receipt hash"
    print("  GET_CHAIN: newest-first, chained onto the nudge receipts ✓")

    # RESOLVE_BLOCK: the node's own signed endpoint record.
    proxy.send(OP_RESOLVE_BLOCK, Frame.resolve_block(*node.block))
    op, payload = proxy.expect()
    assert op == OP_RESOLVE_RESP, f"expected RESOLVE_RESP, got {op:#04x} {payload[:64].hex()}"
    (status,) = struct.unpack_from("<B", payload)
    assert status == 0, "own block must resolve"
    record = payload[1:]
    # RFC-0001 §5.1: block_x(8) block_y(8) timestamp(8) addr_len(2) addr...
    (bx, by, ts, addr_len) = struct.unpack_from("<qqqH", record, 0)
    addr = record[26 : 26 + addr_len].decode()
    assert (bx, by) == node.block
    assert addr == node_addr, f"endpoint {addr} != {node_addr}"
    # Unknown blocks do not resolve.
    proxy.send(OP_RESOLVE_BLOCK, Frame.resolve_block(999, 999))
    op, payload = proxy.expect()
    assert struct.unpack_from("<B", payload)[0] == 1, "unknown block must not resolve"
    print("  RESOLVE_BLOCK: signed endpoint record ✓")

    # The block hash changed after the accepted writes (§7.4).
    proxy.send(OP_DESCRIBE)
    op, payload = proxy.expect()
    doc = json.loads(payload)
    assert doc["block_hash"] != "0" * 64, "block hash must move after nudges"
    print("  block_hash: moves after writes ✓")


def test_dag_sync_between_nodes(node_a):
    """B (with --peer A) must converge on A's claim and endpoint record."""
    node_b = Node(peers=(node_a.addr,))
    try:
        proxy = Proxy(node_b.addr, node_b.identity, "ef" * 32)
        try:
            deadline = time.time() + 15
            while True:
                proxy.send(OP_RESOLVE_BLOCK, Frame.resolve_block(*node_a.block))
                op, payload = proxy.expect()
                assert op == OP_RESOLVE_RESP, f"expected RESOLVE_RESP, got {op:#04x}"
                (status,) = struct.unpack_from("<B", payload)
                if status == 0:
                    break
                assert time.time() < deadline, "gossip did not converge: A's block never resolves on B"
                time.sleep(0.1)
            record = payload[1:]
            (bx, by, ts, addr_len) = struct.unpack_from("<qqqH", record, 0)
            addr = record[26 : 26 + addr_len].decode()
            assert (bx, by) == node_a.block
            assert addr == node_a.addr, f"endpoint {addr} != {node_a.addr}"
            print("  Record sync: B resolved A's block via gossiped claim + record ✓")
        finally:
            proxy.quit()
    finally:
        node_b.stop()


def test_read_only_node():
    ro = Node(ema_alpha="0")
    try:
        proxy = Proxy(ro.addr, ro.identity, "cd" * 32)
        try:
            proxy.send(OP_NUDGE_BATCH, Frame.nudge_batch([(1, 1, 5), (2, 2, -5)]))
            op, payload = proxy.expect()
            assert op == OP_NUDGE_RESP
            receipts = parse_nudge_resp(payload)
            assert all(
                r[0] == STATUS_REJECTED and r[1] == 0 and r[2] == b"\x00" * 32
                for r in receipts
            ), receipts
            # Reads still work on a read-only node.
            proxy.send(OP_READ_BATCH, Frame.read_batch([(1, 1), (2, 2)]))
            op, payload = proxy.expect()
            (count,) = struct.unpack_from("<I", payload)
            heads = np.frombuffer(payload[4 : 4 + 4 * count], dtype="<i4")
            assert heads.tolist() == [0, 0]
            print("  read-only node (--ema-alpha 0): nudges REJECTED, reads served ✓")
        finally:
            proxy.quit()
    finally:
        ro.stop()


def addr_tuple(addr):
    host, _, port = addr.rpartition(":")
    return (host.strip("[]"), int(port))


def leading_zero_bits(digest):
    """Leading zero bits of a byte string, byte-major (§4.5)."""
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
        else:
            bits += 8 - byte.bit_length()
            break
    return bits


def test_claim_pow():
    """RFC-0001 §4.5 end to end: the node mints its claim at the
    configured difficulty, advertises the threshold, and the claim's
    PoW verifies independently of the implementation."""
    node = Node(min_claim_pow=8)
    try:
        proxy = Proxy(node.addr, node.identity, "ab" * 32)
        try:
            # DESCRIBE advertises the enforced threshold (§6.5).
            proxy.send(OP_DESCRIBE)
            op, payload = proxy.expect()
            assert op == OP_DESCRIBE_RESP
            doc = json.loads(payload)
            assert doc["min_claim_pow"] == 8, doc

            # Pull the node's own claim over the wire (§6.6)...
            proxy.send(OP_GET_HASHES, Frame.get_hashes(bytes(32)))
            op, payload = proxy.expect()
            assert op == OP_HASHES, f"expected HASHES, got {op:#04x}"
            (count,) = struct.unpack_from("<I", payload)
            assert count == 1, count
            tip = payload[4:36]
            proxy.send(OP_GET_CLAIMS, Frame.get_claims([tip]))
            op, payload = proxy.expect()
            assert op == OP_CLAIMS_RESP, f"expected CLAIMS_RESP, got {op:#04x}"
            (count,) = struct.unpack_from("<I", payload)
            assert count == 1, count
            record = payload[4:4 + 256]

            # ...and independently re-verify the proof of work: the PoW
            # hash is BLAKE3 over the 192-byte unsigned body, which is
            # exactly the Ed25519 signed prefix (§4.2 rule 1, §4.5).
            pow_hash = blake3.blake3(record[:192]).digest()
            bits = leading_zero_bits(pow_hash)
            assert bits >= 8, f"claim PoW is {bits} bits, below the announced 8"
            print(f"  claim PoW: {bits} leading zero bits >= 8 ✓")
        finally:
            proxy.quit()
    finally:
        node.stop()


node_addr = None


def main():
    global node_addr
    for path in (UWS_NODE, NOISE_PROXY):
        assert path.exists(), f"missing binary {path}; run cargo build first"
    node = Node()
    try:
        node_addr = node.addr
        print(f"node: block {node.block} at {node.addr} (self-certifying)")

        test_banner(node.addr)

        proxy = Proxy(node.addr, node.identity, "ab" * 32)
        try:
            test_describe(proxy, node)
            test_nudge_and_reads(proxy, node)
        finally:
            proxy.quit()
        test_dag_sync_between_nodes(node)
        test_read_only_node()
        test_claim_pow()
    finally:
        node.stop()
    print("ALL TESTS PASSED")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as e:
        import traceback

        traceback.print_exc()
        print(f"FAILED: {e}")
        sys.exit(1)
