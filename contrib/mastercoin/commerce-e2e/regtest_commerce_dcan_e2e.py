#!/usr/bin/env python3
"""Cross-language Commerce -> DCAN v1 Settlement E2E Harness.

Connects:
  1. Existing 4-stage local Commerce E2E (merchant-bridge, discovery-indexer,
     3pl-hub-kit, and Node.js 22 classifieds_engine.mjs).
  2. Pre-sale DCAN v1 provenance + anti-stranger-release legal-hold gate.
  3. Real compiled Rust `mastercoin-tx build-send` ECDSA-signed Class C
     Type 0 SimpleSend payment transaction (buyer -> seller, deterministic
     regtest keys only — never mainnet).
  4. Zero-PII POS DCAN v1 ownership/warranty transfer bundle + real compiled
     Rust `mastercoin-tx build-ductor-anchor` & `verify-ductor-anchor`
     (exact byte-for-byte 75-byte Class C OP_RETURN parity + RFC 9162
     `sj-chain-hash-v1` inclusion proof verification).
  5. Broadcast & confirmation over loopback JSON-RPC (`--mode simulated`
     uses an in-process wire-parsing Omni regtest RPC server; `--mode regtest`
     launches a real `omnicored -regtest` daemon; `--mode auto` uses
     `omnicored` if present and falls back to `simulated`).
  6. Adversarial negative checks (legal hold blocks checkout, stranger /
     cross-vault / pre-dated hold releases refused, voided order refused,
     zero PII in bundle/OP_RETURN/raw tx, tampered chain_hash and bit-flipped
     OP_RETURN rejected by `mastercoin-tx verify-ductor-anchor`).

Zero external Python dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

# Ensure sibling run_commerce_e2e module is importable when executed directly or via unittest.
_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import run_commerce_e2e  # noqa: E402

# Deterministic regtest/testnet secp256k1 test keys (k=1 and k=2, compressed).
# Matches contrib/mastercoin/tools/regtest_rust_e2e.py — NEVER used on mainnet.
ISSUER_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA"
ISSUER_ADDR = "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r"
ISSUER_PUBKEY = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

USER_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87K7XCyj5v"
USER_ADDR = "mg8Jz5776UdyiYcBb9Z873NTozEiADRW5H"
USER_PUBKEY = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"

RPC_USER = "e2erpc"
RPC_PASS = "e2epass_regtest_only"

DCAN_MAGIC = b"DCAN"
DCAN_VERSION = 1
DCAN_ANCHOR_BYTES = 65
DCAN_CLASS_C_OP_RETURN_BYTES = 75
DCAN_MERKLE_LEAF_PREFIX = b"\x00sj-chain-hash-v1\n"
RECORD_CONTRACT_DCAN_PROFILE = "mastercoin-record-contract/v1"
TITLE_DCAN_PROFILE = "mastercoin-title/v1"
OMNI_MAGIC = b"omni"
ANYDATA_HEADER = b"\x00\x00\x00\xc8"  # version 0, message type 200
MAX_DUCTOR_WITNESS_WINDOW = 50_000
MAX_WARRANTY_DAYS = 36_500

FORBIDDEN_PII_KEYS = frozenset({
    "merchantName",
    "merchant_name",
    "merchantAddress",
    "merchant_address",
    "memo",
    "paymentUri",
    "payment_uri",
    "email",
    "phone",
    "street",
    "customer_name",
})


# ---- DCAN v1, Legal-Hold & Zero-PII Transfer Helpers ----

def _is_lower_hex(s: object, byte_len: int) -> bool:
    if not isinstance(s, str) or len(s) != byte_len * 2:
        return False
    return all(ch in "0123456789abcdef" for ch in s)


def _is_printable(s: object, max_len: int) -> bool:
    return (
        isinstance(s, str)
        and 0 < len(s) <= max_len
        and all(0x20 <= ord(ch) <= 0x7E for ch in s)
    )


def ductor_profile_digest(profile: str) -> bytes:
    if not _is_printable(profile, 256):
        raise ValueError("DCAN profile must be a non-empty printable ASCII string (<= 256 chars)")
    return hashlib.sha256(profile.encode("utf-8")).digest()[:16]


def ductor_leaf_hash(chain_hash_hex: str) -> bytes:
    if not _is_lower_hex(chain_hash_hex, 32):
        raise ValueError("chain_hash_hex must be 64 lowercase hex characters")
    return hashlib.sha256(DCAN_MERKLE_LEAF_PREFIX + chain_hash_hex.encode("ascii")).digest()


def encode_dcan_v1(
    epoch_seq: int,
    entry_count: int,
    merkle_root_hex: str,
    profile: str = RECORD_CONTRACT_DCAN_PROFILE,
) -> bytes:
    if not isinstance(epoch_seq, int) or isinstance(epoch_seq, bool) or not (1 <= epoch_seq <= 0xFFFF_FFFF_FFFF_FFFF):
        raise ValueError("epoch_seq must be an int in 1..=u64::MAX")
    if not isinstance(entry_count, int) or isinstance(entry_count, bool) or not (1 <= entry_count <= MAX_DUCTOR_WITNESS_WINDOW):
        raise ValueError(f"entry_count must be an int in 1..={MAX_DUCTOR_WITNESS_WINDOW}")
    if not _is_lower_hex(merkle_root_hex, 32):
        raise ValueError("merkle_root_hex must be 64 lowercase hex characters")
    root_bytes = bytes.fromhex(merkle_root_hex)
    if root_bytes == b"\x00" * 32:
        raise ValueError("merkle_root_hex must not be all zeros")
    digest16 = ductor_profile_digest(profile)
    out = DCAN_MAGIC + bytes([DCAN_VERSION]) + struct.pack(">QI", epoch_seq, entry_count) + root_bytes + digest16
    assert len(out) == DCAN_ANCHOR_BYTES
    return out


def wrap_dcan_class_c_op_return(dcan_bytes: bytes) -> bytes:
    if not isinstance(dcan_bytes, (bytes, bytearray)) or len(dcan_bytes) != DCAN_ANCHOR_BYTES:
        raise ValueError(f"dcan_bytes must be exactly {DCAN_ANCHOR_BYTES} bytes")
    if dcan_bytes[:4] != DCAN_MAGIC or dcan_bytes[4] != DCAN_VERSION:
        raise ValueError("invalid DCAN v1 magic or version")
    payload = OMNI_MAGIC + ANYDATA_HEADER + bytes(dcan_bytes)
    assert len(payload) == 73
    script = bytes([0x6A, len(payload)]) + payload
    assert len(script) == DCAN_CLASS_C_OP_RETURN_BYTES
    return script


def verify_record_legal_holds(record_bundle: dict, expected_seller_pubkey: str | None = None) -> dict:
    """Verify Active vault, owner match, DCAN v1 anchor, and anti-stranger-release holds."""
    active_holds: list[dict] = []
    rejected_releases: list[dict] = []
    try:
        if not isinstance(record_bundle, dict):
            return {"ok": False, "checkout_allowed": False, "code": "deny/malformed_record",
                    "error": "record_bundle must be a dict", "active_holds": active_holds,
                    "rejected_releases": rejected_releases}
        vault_id = record_bundle.get("vault_id")
        if not _is_printable(vault_id, 128):
            return {"ok": False, "checkout_allowed": False, "code": "deny/invalid_vault_id",
                    "error": "invalid vault_id", "active_holds": active_holds,
                    "rejected_releases": rejected_releases}
        if record_bundle.get("vault_status") != "Active":
            return {"ok": False, "checkout_allowed": False, "code": "deny/vault_not_active",
                    "error": f"vault_status '{record_bundle.get('vault_status')}' is not Active",
                    "active_holds": active_holds, "rejected_releases": rejected_releases}
        if expected_seller_pubkey is not None:
            owner = record_bundle.get("owner_pubkey")
            if not isinstance(owner, str) or not hmac.compare_digest(owner, expected_seller_pubkey):
                return {"ok": False, "checkout_allowed": False, "code": "deny/owner_mismatch",
                        "error": "owner_pubkey mismatch", "active_holds": active_holds,
                        "rejected_releases": rejected_releases}

        dcan_hex = record_bundle.get("dcan_hex")
        if not _is_lower_hex(dcan_hex, DCAN_ANCHOR_BYTES):
            return {"ok": False, "checkout_allowed": False, "code": "deny/invalid_dcan_anchor",
                    "error": "dcan_hex must be 130 lowercase hex chars", "active_holds": active_holds,
                    "rejected_releases": rejected_releases}
        raw = bytes.fromhex(dcan_hex)
        if raw[:4] != DCAN_MAGIC or raw[4] != DCAN_VERSION:
            return {"ok": False, "checkout_allowed": False, "code": "deny/invalid_dcan_anchor",
                    "error": "invalid DCAN magic/version", "active_holds": active_holds,
                    "rejected_releases": rejected_releases}
        epoch_seq, entry_count = struct.unpack(">QI", raw[5:17])
        if epoch_seq < 1 or entry_count != 1:
            return {"ok": False, "checkout_allowed": False, "code": "deny/invalid_dcan_anchor",
                    "error": "epoch_seq must be >= 1 and entry_count == 1", "active_holds": active_holds,
                    "rejected_releases": rejected_releases}
        chain_hash = record_bundle.get("chain_hash")
        if not _is_lower_hex(chain_hash, 32):
            return {"ok": False, "checkout_allowed": False, "code": "deny/invalid_chain_hash",
                    "error": "invalid chain_hash", "active_holds": active_holds,
                    "rejected_releases": rejected_releases}
        expected_root = ductor_leaf_hash(chain_hash)
        if not hmac.compare_digest(raw[17:49], expected_root):
            return {"ok": False, "checkout_allowed": False, "code": "deny/merkle_mismatch",
                    "error": "DCAN merkle_root mismatch", "active_holds": active_holds,
                    "rejected_releases": rejected_releases}
        profile = record_bundle.get("profile", RECORD_CONTRACT_DCAN_PROFILE)
        if not hmac.compare_digest(raw[49:65], ductor_profile_digest(profile)):
            return {"ok": False, "checkout_allowed": False, "code": "deny/profile_mismatch",
                    "error": "DCAN profile_digest mismatch", "active_holds": active_holds,
                    "rejected_releases": rejected_releases}

        holds = record_bundle.get("legal_holds") or []
        releases = record_bundle.get("hold_releases") or []
        for hold in holds:
            if not isinstance(hold, dict):
                return {"ok": False, "checkout_allowed": False, "code": "deny/malformed_hold",
                        "error": "malformed legal hold", "active_holds": active_holds,
                        "rejected_releases": rejected_releases}
            if hold.get("vault_id") != vault_id:
                return {"ok": False, "checkout_allowed": False, "code": "deny/cross_vault_hold",
                        "error": "legal hold targets mismatched vault_id",
                        "active_holds": active_holds, "rejected_releases": rejected_releases}
            hold_id = hold.get("hold_id")
            placed_by = hold.get("placed_by")
            placed_unix = hold.get("placed_unix")
            if not _is_printable(hold_id, 128) or not _is_printable(placed_by, 128):
                return {"ok": False, "checkout_allowed": False, "code": "deny/malformed_hold",
                        "error": "invalid hold_id or placed_by", "active_holds": active_holds,
                        "rejected_releases": rejected_releases}
            if not isinstance(placed_unix, int) or isinstance(placed_unix, bool) or placed_unix < 1:
                return {"ok": False, "checkout_allowed": False, "code": "deny/malformed_hold",
                        "error": "invalid placed_unix", "active_holds": active_holds,
                        "rejected_releases": rejected_releases}

            cleared = False
            for rel in releases:
                if not isinstance(rel, dict) or rel.get("hold_id") != hold_id:
                    continue
                if rel.get("vault_id") != hold["vault_id"]:
                    rejected_releases.append({"hold_id": hold_id, "reason": "cross_vault_release"})
                    continue
                rel_by = rel.get("released_by")
                if not isinstance(rel_by, str) or not hmac.compare_digest(rel_by, placed_by):
                    rejected_releases.append({"hold_id": hold_id, "reason": "stranger_release_denied"})
                    continue
                rel_unix = rel.get("released_unix")
                if not isinstance(rel_unix, int) or isinstance(rel_unix, bool) or rel_unix < 1:
                    rejected_releases.append({"hold_id": hold_id, "reason": "invalid_release_timestamp"})
                    continue
                if rel_unix < placed_unix:
                    rejected_releases.append({"hold_id": hold_id, "reason": "release_before_hold"})
                    continue
                cleared = True
                break
            if not cleared:
                active_holds.append({"hold_id": hold_id, "vault_id": vault_id, "placed_by": placed_by})

        if active_holds:
            return {
                "ok": False,
                "checkout_allowed": False,
                "code": "deny/legal_hold_active",
                "error": f"deny/legal_hold_active: {len(active_holds)} active hold(s)",
                "active_holds": active_holds,
                "rejected_releases": rejected_releases,
            }
        return {
            "ok": True,
            "checkout_allowed": True,
            "code": None,
            "error": None,
            "epoch_seq": epoch_seq,
            "entry_count": entry_count,
            "profile": profile,
            "merkle_root": expected_root.hex(),
            "active_holds": [],
            "rejected_releases": rejected_releases,
        }
    except Exception as exc:  # fail closed
        return {"ok": False, "checkout_allowed": False, "code": "deny/dcan_anchor",
                "error": str(exc), "active_holds": active_holds,
                "rejected_releases": rejected_releases}


def build_zero_pii_pos_transfer_bundle(
    *,
    status: str = "paid",
    invoice_id: str,
    vault_id: str,
    payment_txid: str,
    receipt_commitment_sha256: str,
    asset: str,
    total_atomic: int,
    warranty_days: int,
    seller_pubkey: str,
    buyer_pubkey: str,
    issued_at_unix: int,
    epoch_seq: int = 1,
    profile: str = RECORD_CONTRACT_DCAN_PROFILE,
    item_serial_hash: str | None = None,
) -> dict:
    """Build a strictly zero-PII DCAN v1 ownership/warranty transfer bundle."""
    if status != "paid":
        raise ValueError("transfer bundle can only be issued for paid orders (voided/unpaid refused)")
    if not _is_printable(invoice_id, 64) or not _is_printable(vault_id, 128):
        raise ValueError("invalid invoice_id or vault_id")
    if not _is_lower_hex(payment_txid, 32):
        raise ValueError("payment_txid must be 64 lowercase hex chars")
    if not _is_lower_hex(receipt_commitment_sha256, 32):
        raise ValueError("receipt_commitment_sha256 must be 64 lowercase hex chars")
    if item_serial_hash is not None and not _is_lower_hex(item_serial_hash, 32):
        raise ValueError("item_serial_hash must be 64 lowercase hex chars or None")
    if not isinstance(total_atomic, int) or isinstance(total_atomic, bool) or total_atomic < 1:
        raise ValueError("total_atomic must be a positive int")
    if not isinstance(warranty_days, int) or isinstance(warranty_days, bool) or not (0 <= warranty_days <= MAX_WARRANTY_DAYS):
        raise ValueError(f"warranty_days must be in 0..={MAX_WARRANTY_DAYS}")
    if not _is_lower_hex(seller_pubkey, 33) or not _is_lower_hex(buyer_pubkey, 33):
        raise ValueError("seller_pubkey and buyer_pubkey must be 33-byte compressed pubkey hex")
    if hmac.compare_digest(seller_pubkey, buyer_pubkey):
        raise ValueError("buyer_pubkey must differ from seller_pubkey")
    if not isinstance(issued_at_unix, int) or isinstance(issued_at_unix, bool) or issued_at_unix < 1:
        raise ValueError("issued_at_unix must be a positive int")

    event = {
        "schema": "mastercoin-pos-record-transfer-event-v1",
        "invoice_id": invoice_id,
        "vault_id": vault_id,
        "payment_txid": payment_txid,
        "receipt_commitment_sha256": receipt_commitment_sha256,
        "asset": asset,
        "total_atomic": str(total_atomic),
        "warranty_days": warranty_days,
        "item_serial_hash": item_serial_hash,
        "seller_pubkey": seller_pubkey,
        "buyer_pubkey": buyer_pubkey,
        "profile": profile,
        "issued_at_unix": str(issued_at_unix),
    }
    assert FORBIDDEN_PII_KEYS.isdisjoint(event.keys())
    canonical_event = json.dumps(event, sort_keys=True, separators=(",", ":"))
    chain_hash = hashlib.sha256(canonical_event.encode("utf-8")).hexdigest()
    merkle_root = ductor_leaf_hash(chain_hash).hex()
    profile_digest_hex = ductor_profile_digest(profile).hex()
    dcan_bytes = encode_dcan_v1(epoch_seq, 1, merkle_root, profile)
    op_return_bytes = wrap_dcan_class_c_op_return(dcan_bytes)
    return {
        "schema": "mastercoin-pos-record-transfer/v1",
        "invoice_id": invoice_id,
        "vault_id": vault_id,
        "profile": profile,
        "epoch_seq": epoch_seq,
        "entry_count": 1,
        "warranty_days": warranty_days,
        "event": event,
        "canonical_event_json": canonical_event,
        "chain_hash": chain_hash,
        "merkle_root": merkle_root,
        "profile_digest": profile_digest_hex,
        "dcan_hex": dcan_bytes.hex(),
        "op_return_hex": op_return_bytes.hex(),
    }


# ---- Pure-Python Bitcoin Wire Parser (for Simulated Regtest RPC Server) ----

def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    first = buf[pos]
    pos += 1
    if first < 0xFD:
        return first, pos
    if first == 0xFD:
        return struct.unpack_from("<H", buf, pos)[0], pos + 2
    if first == 0xFE:
        return struct.unpack_from("<I", buf, pos)[0], pos + 4
    return struct.unpack_from("<Q", buf, pos)[0], pos + 8


def _parse_op_return_push(script: bytes) -> bytes | None:
    if not script or script[0] != 0x6A:
        return None
    if len(script) < 2:
        return None
    op = script[1]
    if op <= 0x4B:
        end = 2 + op
        return script[2:end] if end <= len(script) else None
    if op == 0x4C and len(script) >= 3:
        ln = script[2]
        end = 3 + ln
        return script[3:end] if end <= len(script) else None
    if op == 0x4D and len(script) >= 4:
        ln = struct.unpack_from("<H", script, 2)[0]
        end = 4 + ln
        return script[4:end] if end <= len(script) else None
    return None


def parse_raw_tx_wire(raw_tx_hex: str) -> dict:
    """Decode a Bitcoin raw tx hex and extract txid, outputs, and Omni Class C payload."""
    if not isinstance(raw_tx_hex, str) or len(raw_tx_hex) == 0 or len(raw_tx_hex) % 2 != 0:
        raise ValueError("invalid raw_tx_hex")
    raw = bytes.fromhex(raw_tx_hex)
    pos = 0
    version_bytes = raw[pos : pos + 4]
    pos += 4
    segwit = False
    if pos + 2 <= len(raw) and raw[pos] == 0x00 and raw[pos + 1] == 0x01:
        segwit = True
        pos += 2
    vin_start = pos
    vin_count, pos = _read_varint(raw, pos)
    for _ in range(vin_count):
        pos += 36  # prevout txid (32) + vout (4)
        slen, pos = _read_varint(raw, pos)
        pos += slen + 4  # scriptSig + sequence
    vout_count, pos = _read_varint(raw, pos)
    outputs = []
    op_returns = []
    for idx in range(vout_count):
        value_sats = struct.unpack_from("<Q", raw, pos)[0]
        pos += 8
        slen, pos = _read_varint(raw, pos)
        spk = raw[pos : pos + slen]
        pos += slen
        outputs.append({"n": idx, "value_sats": value_sats, "script_hex": spk.hex()})
        if spk and spk[0] == 0x6A:
            pushed = _parse_op_return_push(spk)
            if pushed is not None:
                op_returns.append(pushed)
    body_end = pos
    if segwit:
        for _ in range(vin_count):
            wcount, pos = _read_varint(raw, pos)
            for _ in range(wcount):
                wlen, pos = _read_varint(raw, pos)
                pos += wlen
    locktime_bytes = raw[pos : pos + 4]
    pos += 4
    if pos != len(raw):
        raise ValueError(f"trailing bytes in raw tx ({len(raw) - pos})")
    base_tx = version_bytes + raw[vin_start:body_end] + locktime_bytes
    txid = hashlib.sha256(hashlib.sha256(base_tx).digest()).digest()[::-1].hex()

    omni = None
    for pushed in op_returns:
        if pushed.startswith(OMNI_MAGIC) and len(pushed) >= 8:
            msg_version, msg_type = struct.unpack(">HH", pushed[4:8])
            if msg_type == 0 and len(pushed) >= 20:
                prop_id, amount = struct.unpack(">IQ", pushed[8:20])
                omni = {
                    "version": msg_version,
                    "type_int": 0,
                    "propertyid": prop_id,
                    "amount": str(amount),
                    "data_hex": pushed[8:].hex(),
                }
            elif msg_type == 200:
                omni = {
                    "version": msg_version,
                    "type_int": 200,
                    "propertyid": None,
                    "amount": None,
                    "data_hex": pushed[8:].hex(),
                }
    return {"txid": txid, "segwit": segwit, "outputs": outputs, "omni": omni}


# ---- Loopback Simulated Regtest Omni JSON-RPC Server ----

class SimulatedOmniRegtestServer:
    """Thread-safe loopback JSON-RPC server simulating omnicored -regtest."""

    def __init__(self, rpc_user: str = RPC_USER, rpc_pass: str = RPC_PASS) -> None:
        self._expected_auth = "Basic " + base64.b64encode(f"{rpc_user}:{rpc_pass}".encode()).decode()
        self._lock = threading.Lock()
        self.height = 101
        self.mempool: dict[str, dict] = {}
        self.confirmed: dict[str, dict] = {}
        self.blocks: list[str] = []

        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: object) -> None:
                return

            def do_POST(self) -> None:
                auth = self.headers.get("Authorization", "")
                if not hmac.compare_digest(auth, owner._expected_auth):
                    self._send(401, {"error": "unauthorized"})
                    return
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 2_000_000:
                    self._send(400, {"error": "invalid content length"})
                    return
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                req_id = body.get("id")
                method = body.get("method")
                params = body.get("params") or []
                try:
                    result = owner._dispatch(method, params)
                    self._send(200, {"jsonrpc": "2.0", "id": req_id, "result": result, "error": None})
                except Exception as exc:
                    self._send(200, {"jsonrpc": "2.0", "id": req_id, "result": None, "error": {"code": -1, "message": str(exc)}})

            def _send(self, code: int, obj: dict) -> None:
                data = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._httpd.daemon_threads = True
        self.port = self._httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def _dispatch(self, method: str, params: list) -> object:
        with self._lock:
            if method == "getblockchaininfo":
                return {"chain": "regtest", "blocks": self.height, "headers": self.height}
            if method == "sendrawtransaction":
                raw_hex = params[0]
                parsed = parse_raw_tx_wire(raw_hex)
                if parsed["omni"] is None:
                    raise ValueError("missing Omni Class C OP_RETURN payload")
                spendable = [o for o in parsed["outputs"] if not o["script_hex"].startswith("6a")]
                if not spendable or any(o["value_sats"] <= 0 for o in spendable):
                    raise ValueError("missing valid non-zero spendable output")
                self.mempool[parsed["txid"]] = {
                    **parsed,
                    "raw_tx_hex": raw_hex,
                    "block_height": None,
                }
                return parsed["txid"]
            if method == "generatetoaddress":
                count = int(params[0])
                if count < 1 or count > 200:
                    raise ValueError("block count out of range")
                new_hashes = []
                for _ in range(count):
                    self.height += 1
                    bhash = hashlib.sha256(f"sim-regtest-block-{self.height}".encode()).hexdigest()
                    self.blocks.append(bhash)
                    new_hashes.append(bhash)
                    for txid, entry in list(self.mempool.items()):
                        entry["block_height"] = self.height
                        self.confirmed[txid] = entry
                        del self.mempool[txid]
                return new_hashes
            if method == "syncwithvalidationinterfacequeue":
                return None
            if method == "omni_gettransaction":
                txid = params[0]
                entry = self.confirmed.get(txid) or self.mempool.get(txid)
                if entry is None:
                    raise ValueError(f"unknown omni transaction {txid}")
                omni = entry["omni"]
                confs = (self.height - entry["block_height"] + 1) if entry["block_height"] is not None else 0
                return {
                    "txid": txid,
                    "valid": True,
                    "confirmations": confs,
                    "block": entry["block_height"] or 0,
                    "type_int": omni["type_int"],
                    "propertyid": omni["propertyid"],
                    "amount": omni["amount"],
                    "data_hex": omni["data_hex"],
                }
            raise ValueError(f"unsupported simulated RPC method: {method}")

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5.0)


# ---- Subprocess & RPC Utilities ----

def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _rpc_call(url: str, headers: dict[str, str], method: str, params: list | None = None) -> dict:
    payload = json.dumps({"jsonrpc": "2.0", "id": "dcan-e2e", "method": method, "params": params or []}).encode()
    req_headers = {"Content-Type": "application/json", **headers}
    req = urllib.request.Request(url, data=payload, method="POST", headers=req_headers)
    with urllib.request.urlopen(req, timeout=15.0) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if data.get("error"):
        raise RuntimeError(f"RPC {method} failed: {data['error']}")
    return data["result"]


def _run_cli(cmd: list[str], *, expect_ok: bool = True, timeout: float = 30.0) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if expect_ok and proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(cmd)}\nstdout={proc.stdout}\nstderr={proc.stderr}")
    if not expect_ok and proc.returncode == 0:
        raise RuntimeError(f"command unexpectedly succeeded: {' '.join(cmd)}\nstdout={proc.stdout}")
    return proc


def _wait_for_rpc(url: str, headers: dict[str, str], deadline_s: float = 30.0) -> None:
    end = time.time() + deadline_s
    last_err: Exception | None = None
    while time.time() < end:
        try:
            _rpc_call(url, headers, "getblockchaininfo", [])
            return
        except Exception as exc:
            last_err = exc
            time.sleep(0.25)
    raise RuntimeError(f"RPC {url} did not become ready: {last_err}")


def _find_utxo_for_addr(url: str, headers: dict[str, str], addr: str) -> tuple[str, int, int]:
    txs = _rpc_call(url, headers, "scantxoutset", ["start", [f"addr({addr})"]])
    for u in txs.get("unspents", []):
        sats = int(round(float(u["amount"]) * 100_000_000))
        if sats >= 20_000:
            return u["txid"], int(u["vout"]), sats
    raise RuntimeError(f"no spendable UTXO found for {addr}")


def run_commerce_dcan_e2e(
    *,
    mode: str = "auto",
    omnicored_path: str | None = None,
    mastercoin_tx_path: str | None = None,
    zip3: str = "902",
) -> dict:
    """Execute the full 6-stage Commerce -> DCAN v1 E2E harness."""
    repo_root = Path(__file__).resolve().parents[3]
    tx_bin = Path(mastercoin_tx_path) if mastercoin_tx_path else repo_root / "rust" / "target" / "release" / "mastercoin-tx"
    if not tx_bin.is_file():
        raise FileNotFoundError(f"mastercoin-tx binary not found at {tx_bin}; build with cargo build --release --manifest-path rust/Cargo.toml --bin mastercoin-tx")

    omnicored_bin = Path(omnicored_path) if omnicored_path else repo_root / "src" / "omnicored"
    if mode == "auto":
        effective_mode = "regtest" if omnicored_bin.is_file() else "simulated"
    elif mode in ("simulated", "regtest"):
        effective_mode = mode
        if effective_mode == "regtest" and not omnicored_bin.is_file():
            raise FileNotFoundError(f"omnicored binary not found at {omnicored_bin}")
    else:
        raise ValueError(f"invalid mode: {mode!r}")

    # Stage 1: Existing 4-stage local Commerce E2E (Merchant Bridge + Indexer + 3PL + Classifieds Node.js)
    base_e2e = run_commerce_e2e.run_e2e(zip3=zip3, verbose=False)
    assert base_e2e["ok"] is True

    # Stage 2: Pre-sale DCAN v1 provenance + anti-stranger-release legal-hold gate
    listing_chain_hash = hashlib.sha256(b"commerce-dcan-listing-lock-ti-01").hexdigest()
    listing_root_hex = ductor_leaf_hash(listing_chain_hash).hex()
    listing_dcan_hex = encode_dcan_v1(1, 1, listing_root_hex, RECORD_CONTRACT_DCAN_PROFILE).hex()
    listing_record = {
        "vault_id": "vault-lock-ti-01",
        "vault_status": "Active",
        "owner_pubkey": ISSUER_PUBKEY,
        "dcan_hex": listing_dcan_hex,
        "chain_hash": listing_chain_hash,
        "profile": RECORD_CONTRACT_DCAN_PROFILE,
        "legal_holds": [],
        "hold_releases": [],
    }
    pre_sale_ok = verify_record_legal_holds(listing_record, ISSUER_PUBKEY)
    assert pre_sale_ok["checkout_allowed"] is True

    # Adversarial hold checks: active hold blocks checkout; stranger/cross-vault/pre-dated releases fail closed
    held_record = {
        **listing_record,
        "legal_holds": [{"hold_id": "hold-court-1", "vault_id": "vault-lock-ti-01", "placed_by": "court-alpha", "placed_unix": 1_800_000_100}],
        "hold_releases": [
            {"hold_id": "hold-court-1", "vault_id": "vault-lock-ti-01", "released_by": "stranger", "released_unix": 1_800_000_200},
            {"hold_id": "hold-court-1", "vault_id": "other-vault", "released_by": "court-alpha", "released_unix": 1_800_000_200},
            {"hold_id": "hold-court-1", "vault_id": "vault-lock-ti-01", "released_by": "court-alpha", "released_unix": 1_800_000_099},
        ],
    }
    held_res = verify_record_legal_holds(held_record, ISSUER_PUBKEY)
    assert held_res["checkout_allowed"] is False and held_res["code"] == "deny/legal_hold_active"
    assert [r["reason"] for r in held_res["rejected_releases"]] == [
        "stranger_release_denied",
        "cross_vault_release",
        "release_before_hold",
    ]
    cleared_res = verify_record_legal_holds(
        {
            **held_record,
            "hold_releases": [
                *held_record["hold_releases"],
                {"hold_id": "hold-court-1", "vault_id": "vault-lock-ti-01", "released_by": "court-alpha", "released_unix": 1_800_000_100},
            ],
        },
        ISSUER_PUBKEY,
    )
    assert cleared_res["checkout_allowed"] is True

    # Setup loopback RPC (simulated or real omnicored -regtest)
    auth_header = {"Authorization": "Basic " + base64.b64encode(f"{RPC_USER}:{RPC_PASS}".encode()).decode()}
    sim_server: SimulatedOmniRegtestServer | None = None
    node_proc: subprocess.Popen | None = None
    tmpdir: Path | None = None
    log_fh = None

    try:
        if effective_mode == "simulated":
            sim_server = SimulatedOmniRegtestServer()
            sim_server.start()
            rpc_url = sim_server.url
            buyer_utxo = (hashlib.sha256(b"sim-buyer-utxo").hexdigest(), 0, 500_000)
            anchor_utxo = (hashlib.sha256(b"sim-anchor-utxo").hexdigest(), 0, 500_000)
        else:
            tmpdir = Path(tempfile.mkdtemp(prefix="mastercoin-commerce-dcan-"))
            rpc_port = _pick_free_port()
            p2p_port = _pick_free_port()
            log_fh = open(tmpdir / "omnicored.log", "wb")
            node_proc = subprocess.Popen(
                [
                    str(omnicored_bin),
                    "-regtest",
                    f"-datadir={tmpdir}",
                    "-server=1",
                    f"-rpcport={rpc_port}",
                    f"-port={p2p_port}",
                    "-rpcbind=127.0.0.1",
                    "-rpcallowip=127.0.0.1/32",
                    f"-rpcuser={RPC_USER}",
                    f"-rpcpassword={RPC_PASS}",
                    "-fallbackfee=0.0002",
                    "-txindex=1",
                    "-printtoconsole=0",
                ],
                stdout=log_fh,
                stderr=log_fh,
            )
            rpc_url = f"http://127.0.0.1:{rpc_port}/"
            _wait_for_rpc(rpc_url, auth_header)
            _rpc_call(rpc_url, auth_header, "generatetoaddress", [101, USER_ADDR])
            _rpc_call(rpc_url, auth_header, "generatetoaddress", [101, ISSUER_ADDR])
            _rpc_call(rpc_url, auth_header, "syncwithvalidationinterfacequeue", [])
            buyer_utxo = _find_utxo_for_addr(rpc_url, auth_header, USER_ADDR)
            anchor_utxo = _find_utxo_for_addr(rpc_url, auth_header, ISSUER_ADDR)

        # Stage 3: Build & ECDSA-sign real Class C Type 0 SimpleSend payment via mastercoin-tx
        send_proc = _run_cli([
            str(tx_bin),
            "build-send",
            "--property", "1",
            "--amount", "250000000",
            "--to", ISSUER_ADDR,
            "--utxo", f"{buyer_utxo[0]}:{buyer_utxo[1]}:{buyer_utxo[2]}:p2pkh:{USER_WIF}",
            "--change", USER_ADDR,
            "--rate", "2",
        ])
        send_tx = json.loads(send_proc.stdout.strip())
        assert send_tx["signed"] is True
        assert _is_lower_hex(send_tx["txid"], 32)
        send_decoded = parse_raw_tx_wire(send_tx["raw_tx_hex"])
        assert send_decoded["txid"] == send_tx["txid"]
        assert send_decoded["omni"]["type_int"] == 0
        # Also confirm mastercoin-tx decode-tx succeeds on the signed tx
        _run_cli([str(tx_bin), "decode-tx", send_tx["raw_tx_hex"]])

        # Stage 4: Build zero-PII POS DCAN v1 transfer bundle & anchor via mastercoin-tx
        pii_sentinels = [
            "Sapphire Secret Roasters",
            "buyer@private.example",
            "555-0199",
            "742 Evergreen Terrace",
        ]
        receipt_commitment = hashlib.sha256(b"pos-receipt-POS-7001").hexdigest()
        bundle = build_zero_pii_pos_transfer_bundle(
            status="paid",
            invoice_id="POS-7001",
            vault_id="vault-lock-ti-01",
            payment_txid=send_tx["txid"],
            receipt_commitment_sha256=receipt_commitment,
            asset="MSC",
            total_atomic=250_000_000,
            warranty_days=365,
            seller_pubkey=ISSUER_PUBKEY,
            buyer_pubkey=USER_PUBKEY,
            issued_at_unix=1_800_000_500,
            epoch_seq=1,
            profile=RECORD_CONTRACT_DCAN_PROFILE,
        )

        anchor_proc = _run_cli([
            str(tx_bin),
            "build-ductor-anchor",
            "--epoch-seq", "1",
            "--entry-count", "1",
            "--merkle-root", bundle["merkle_root"],
            "--profile", RECORD_CONTRACT_DCAN_PROFILE,
            "--utxo", f"{anchor_utxo[0]}:{anchor_utxo[1]}:{anchor_utxo[2]}:p2pkh:{ISSUER_WIF}",
            "--change", ISSUER_ADDR,
            "--rate", "2",
        ])
        anchor_tx = json.loads(anchor_proc.stdout.strip())
        assert anchor_tx["signed"] is True
        assert anchor_tx["script_bytes"] == DCAN_CLASS_C_OP_RETURN_BYTES
        assert anchor_tx["op_return_script_hex"] == bundle["op_return_hex"], (
            f"Python/Rust OP_RETURN mismatch: {bundle['op_return_hex']} != {anchor_tx['op_return_script_hex']}"
        )

        # Verify with real Rust mastercoin-tx verify-ductor-anchor on BOTH --tx and --op-return
        vt_proc = _run_cli([
            str(tx_bin),
            "verify-ductor-anchor",
            "--tx", anchor_tx["raw_tx_hex"],
            "--expected-epoch", "1",
            "--expected-count", "1",
            "--expected-profile", RECORD_CONTRACT_DCAN_PROFILE,
            "--index", "0",
            "--chain-hash", bundle["chain_hash"],
        ])
        vt_res = json.loads(vt_proc.stdout.strip())
        assert vt_res["verified"] is True and vt_res["inclusion_verified"] is True

        vo_proc = _run_cli([
            str(tx_bin),
            "verify-ductor-anchor",
            "--op-return", bundle["op_return_hex"],
            "--expected-epoch", "1",
            "--expected-count", "1",
            "--expected-profile", RECORD_CONTRACT_DCAN_PROFILE,
            "--index", "0",
            "--chain-hash", bundle["chain_hash"],
        ])
        vo_res = json.loads(vo_proc.stdout.strip())
        assert vo_res["verified"] is True and vo_res["inclusion_verified"] is True

        # Stage 5: Broadcast & confirm both transactions over loopback JSON-RPC
        bcast_send = _rpc_call(rpc_url, auth_header, "sendrawtransaction", [send_tx["raw_tx_hex"]])
        bcast_anchor = _rpc_call(rpc_url, auth_header, "sendrawtransaction", [anchor_tx["raw_tx_hex"]])
        assert bcast_send == send_tx["txid"]
        assert bcast_anchor == anchor_tx["txid"]

        _rpc_call(rpc_url, auth_header, "generatetoaddress", [1, ISSUER_ADDR])
        _rpc_call(rpc_url, auth_header, "syncwithvalidationinterfacequeue", [])

        omni_send = _rpc_call(rpc_url, auth_header, "omni_gettransaction", [send_tx["txid"]])
        omni_anchor = _rpc_call(rpc_url, auth_header, "omni_gettransaction", [anchor_tx["txid"]])
        assert omni_send["confirmations"] >= 1 and omni_send["type_int"] == 0
        assert omni_anchor["confirmations"] >= 1 and omni_anchor["type_int"] == 200
        assert omni_anchor["data_hex"].startswith("4443414e01")

        # Stage 6: Adversarial negative checks
        # 6a. Voided order refused
        voided_refused = False
        try:
            build_zero_pii_pos_transfer_bundle(
                status="voided",
                invoice_id="POS-7001",
                vault_id="vault-lock-ti-01",
                payment_txid=send_tx["txid"],
                receipt_commitment_sha256=receipt_commitment,
                asset="MSC",
                total_atomic=250_000_000,
                warranty_days=365,
                seller_pubkey=ISSUER_PUBKEY,
                buyer_pubkey=USER_PUBKEY,
                issued_at_unix=1_800_000_500,
            )
        except ValueError:
            voided_refused = True
        assert voided_refused

        # 6b. Zero PII across transfer event JSON, OP_RETURN hex, and raw tx hex
        bundle_dump = json.dumps(bundle)
        for sentinel in pii_sentinels:
            assert sentinel not in bundle_dump
            assert sentinel.encode().hex() not in anchor_tx["raw_tx_hex"]

        # 6c. Tampered chain_hash & bit-flipped OP_RETURN rejected by real mastercoin-tx
        _run_cli([
            str(tx_bin),
            "verify-ductor-anchor",
            "--op-return", bundle["op_return_hex"],
            "--expected-epoch", "1",
            "--expected-count", "1",
            "--expected-profile", RECORD_CONTRACT_DCAN_PROFILE,
            "--index", "0",
            "--chain-hash", "ff" * 32,
        ], expect_ok=False)
        flipped_tail = "1" if bundle["op_return_hex"].endswith("0") else "0"
        bad_op_return = bundle["op_return_hex"][:-1] + flipped_tail
        _run_cli([
            str(tx_bin),
            "verify-ductor-anchor",
            "--op-return", bad_op_return,
            "--expected-epoch", "1",
            "--expected-count", "1",
            "--expected-profile", RECORD_CONTRACT_DCAN_PROFILE,
        ], expect_ok=False)

        return {
            "ok": True,
            "mode": effective_mode,
            "stage1_commerce_e2e_ok": base_e2e["ok"],
            "stage2_legal_hold_gate": {
                "pre_sale_allowed": pre_sale_ok["checkout_allowed"],
                "held_blocked_code": held_res["code"],
                "rejected_release_reasons": [r["reason"] for r in held_res["rejected_releases"]],
                "legitimate_release_cleared": cleared_res["checkout_allowed"],
            },
            "stage3_payment_tx": {
                "txid": send_tx["txid"],
                "signed": send_tx["signed"],
                "type_int": send_decoded["omni"]["type_int"],
                "propertyid": send_decoded["omni"]["propertyid"],
                "amount": send_decoded["omni"]["amount"],
            },
            "stage4_dcan_anchor": {
                "txid": anchor_tx["txid"],
                "script_bytes": anchor_tx["script_bytes"],
                "op_return_parity": anchor_tx["op_return_script_hex"] == bundle["op_return_hex"],
                "op_return_hex": bundle["op_return_hex"],
                "chain_hash": bundle["chain_hash"],
                "merkle_root": bundle["merkle_root"],
                "rust_tx_verified": vt_res["verified"],
                "rust_inclusion_verified": vt_res["inclusion_verified"],
                "rust_op_return_verified": vo_res["verified"],
            },
            "stage5_confirmations": {
                "payment_confirmations": omni_send["confirmations"],
                "anchor_confirmations": omni_anchor["confirmations"],
                "anchor_data_prefix": omni_anchor["data_hex"][:10],
            },
            "stage6_adversarial": {
                "voided_order_refused": voided_refused,
                "zero_pii_verified": True,
                "tampered_chain_hash_rejected": True,
                "bit_flipped_op_return_rejected": True,
            },
        }
    finally:
        if sim_server is not None:
            sim_server.stop()
        if node_proc is not None:
            node_proc.terminate()
            try:
                node_proc.wait(timeout=10.0)
            except subprocess.TimeoutExpired:
                node_proc.kill()
                node_proc.wait(timeout=5.0)
        if log_fh is not None:
            log_fh.close()
        if tmpdir is not None:
            shutil.rmtree(tmpdir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Cross-language Commerce -> DCAN v1 Settlement E2E Harness"
    )
    parser.add_argument(
        "--mode",
        choices=("auto", "simulated", "regtest"),
        default="auto",
        help="Use simulated loopback RPC, live omnicored -regtest, or auto-detect",
    )
    parser.add_argument("--omnicored", default=None, help="Path to omnicored binary")
    parser.add_argument("--mastercoin-tx", default=None, help="Path to mastercoin-tx binary")
    parser.add_argument("--zip3", default="902", help="3-digit ZIP prefix for stage 1 demo")
    parser.add_argument("--json", action="store_true", help="Print full JSON summary")
    args = parser.parse_args(argv)

    summary = run_commerce_dcan_e2e(
        mode=args.mode,
        omnicored_path=args.omnicored,
        mastercoin_tx_path=args.mastercoin_tx,
        zip3=args.zip3,
    )
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"[PASS] mode={summary['mode']} (stage1_commerce_e2e={summary['stage1_commerce_e2e_ok']})")
        print(f"[PASS] Stage 2 legal-hold gate: blocked={summary['stage2_legal_hold_gate']['held_blocked_code']} rejected={summary['stage2_legal_hold_gate']['rejected_release_reasons']}")
        print(f"[PASS] Stage 3 payment tx: txid={summary['stage3_payment_tx']['txid'][:16]}... confs={summary['stage5_confirmations']['payment_confirmations']}")
        print(f"[PASS] Stage 4 DCAN anchor: txid={summary['stage4_dcan_anchor']['txid'][:16]}... script_bytes={summary['stage4_dcan_anchor']['script_bytes']} parity={summary['stage4_dcan_anchor']['op_return_parity']} inclusion_verified={summary['stage4_dcan_anchor']['rust_inclusion_verified']} confs={summary['stage5_confirmations']['anchor_confirmations']}")
        print(f"[PASS] Stage 6 adversarial: voided_refused={summary['stage6_adversarial']['voided_order_refused']} zero_pii={summary['stage6_adversarial']['zero_pii_verified']} tampered_chain_hash_rejected={summary['stage6_adversarial']['tampered_chain_hash_rejected']} bit_flip_rejected={summary['stage6_adversarial']['bit_flipped_op_return_rejected']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
