#!/usr/bin/env python3
"""Offline Mastercoin / Omni Class C Transaction & Payload Decoder CLI.

Zero-dependency stdlib Python 3.9+ tool that decodes:
  1. Raw Mastercoin/Omni payloads (`ver || type || ...`), with or without `"omni"` prefix.
  2. Bitcoin Class C `OP_RETURN` `scriptPubKey`s (`6a <minimal push> "omni" ...`),
     enforcing Bitcoin Core <= 83-byte standardness and minimal push rules.
  3. Full serialized Bitcoin transactions (legacy or SegWit BIP-144), extracting
     the Class C `OP_RETURN` payload AND computing `omnicored`'s exact Class C
     recipient reference output (`highest-vout` spendable non-OP_RETURN output,
     explicitly skipping `ExodusAddress` mainnet/testnet P2PKH scripts) so
     wallet builders immediately spot misrouted change outputs.
  4. #751 Taproot MCPT shielded carriers in input 0's witness (offline decode
     only, no proof/signature verification; proof and memo bytes never emitted).

Supported Mastercoin/Omni message types:
  - Type 0  (SimpleSend; v0 standard + v1 reversible)
  - Type 3  (SendToOwners; v0 & v1)
  - Type 4  (SendAll)
  - Type 7  (SendToMany — with Class C <= 7 receiver / 80-byte check)
  - Type 20 (DEx Sell Offer), Type 22 (DEx Accept)
  - Type 25 (MetaDEx Trade), Type 26/27/28 (MetaDEx Cancel)
  - Type 55 (Grant Tokens), Type 56 (Revoke Tokens)
  - Type 200 (AnyData — auto-identifies MCPP1, MCPR1, DCAN, MCQR, MCVT)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

MAX_CLASS_C_SCRIPT_BYTES = 83
MAX_CLASS_C_DATA_BYTES = 80

# MCPT shielded carrier (#751), mirroring rust wire.rs / privatetransfer.cpp caps.
MCPT_MAGIC = b"MCPT"
MCPT_VERSION = 1
MAX_MCPT_MEMO_BYTES = 512
MAX_MCPT_PROOF_BYTES = 262_144
MAX_MCPT_WIRE_BYTES = 262_144 + 512 + 1024
MCPT_SLICE_BYTES = 520
MCPT_NETWORKS = {0: "mainnet", 1: "testnet", 2: "signet", 3: "regtest"}
MCPT_MODES = {0: "Private Transfer", 1: "Shield", 2: "Unshield"}


class ShieldedCarrierError(ValueError):
    """Malformed MCPT candidate carrier; fails closed even in auto mode."""

EXODUS_MAINNET_SPK = bytes.fromhex("76a914946cb2e08075bcbaf157e47bcb67eb2b2339d24288ac")
EXODUS_TESTNET_SPK = bytes.fromhex("76a914643ce12b1590633077b8620316f43a9362ef18e588ac")
EXODUS_SPKS = {EXODUS_MAINNET_SPK, EXODUS_TESTNET_SPK}


def _parse_hex(raw: str) -> bytes:
    s = raw.strip()
    if s.lower().startswith("0x"):
        s = s[2:]
    if not s or len(s) % 2 != 0:
        raise ValueError("expected non-empty even-length hex string")
    try:
        return bytes.fromhex(s)
    except ValueError as exc:
        raise ValueError(f"invalid hex: {exc}") from exc


def unwrap_class_c_script(script: bytes) -> Tuple[bytes, bool]:
    """Unwrap a Bitcoin OP_RETURN Class C scriptPubKey -> (payload_after_omni, is_standard)."""
    if len(script) < 2 or script[0] != 0x6A:
        raise ValueError("scriptPubKey does not start with OP_RETURN (0x6a)")
    is_standard = len(script) <= MAX_CLASS_C_SCRIPT_BYTES
    push = script[1]
    if 1 <= push <= 75:
        data_start = 2
        push_len = push
    elif push == 0x4C:
        if len(script) < 3:
            raise ValueError("truncated OP_PUSHDATA1")
        push_len = script[2]
        if push_len < 76:
            raise ValueError("non-minimal OP_PUSHDATA1 in Class C scriptPubKey")
        data_start = 3
    elif push == 0x4D:
        if len(script) < 4:
            raise ValueError("truncated OP_PUSHDATA2")
        push_len = struct.unpack_from("<H", script, 2)[0]
        if push_len < 256:
            raise ValueError("non-minimal OP_PUSHDATA2 in Class C scriptPubKey")
        data_start = 4
    else:
        raise ValueError(f"unsupported OP_RETURN push opcode: 0x{push:02x}")

    if data_start + push_len != len(script):
        raise ValueError("trailing or truncated bytes in OP_RETURN push")

    data = script[data_start:]
    if not data.startswith(b"omni"):
        raise ValueError("OP_RETURN data does not begin with 'omni' magic")
    return data[4:], is_standard


def _classify_anydata(body: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {"anydata_bytes": len(body), "anydata_hex": body.hex()}
    if body.startswith(b"MCPP1") and len(body) == 76:
        ver = body[5]
        epoch, = struct.unpack_from(">Q", body, 6)
        state_root = body[14:46].hex()
        mark_price, vault_res, ins_fund, acct_cnt, fee_bps = struct.unpack_from(">QQQIH", body, 46)
        out["subprotocol"] = "MCPP1"
        out["decoded"] = {
            "version": ver,
            "epoch": epoch,
            "state_root_hex": state_root,
            "mark_price_e8": mark_price,
            "vault_reserves_atomic": vault_res,
            "insurance_fund_atomic": ins_fund,
            "account_count": acct_cnt,
            "protocol_fee_bps": fee_bps,
        }
    elif body.startswith(b"MCPR1") and len(body) == 72:
        ver = body[5]
        prop_id, epoch, l1_circ, offchain = struct.unpack_from(">IQQQ", body, 6)
        expiry = int.from_bytes(body[34:40], "big")
        digest = body[40:72].hex()
        out["subprotocol"] = "MCPR1"
        out["decoded"] = {
            "version": ver,
            "property_id": prop_id,
            "epoch": epoch,
            "l1_circulating_atomic": l1_circ,
            "offchain_reserves_atomic": offchain,
            "expiry_unix": expiry,
            "attestation_digest_hex": digest,
        }
    elif body.startswith(b"DCAN") and len(body) == 65:
        ver = body[4]
        epoch_seq, entry_cnt = struct.unpack_from(">QI", body, 5)
        out["subprotocol"] = "DCAN"
        out["decoded"] = {
            "version": ver,
            "epoch_seq": epoch_seq,
            "entry_count": entry_cnt,
            "merkle_root_hex": body[17:49].hex(),
            "profile_digest_hex": body[49:65].hex(),
        }
    elif body.startswith(b"MCQR") and len(body) == 38:
        out["subprotocol"] = "MCQR"
        out["decoded"] = {
            "version": body[4],
            "scheme": body[5],
            "pq_root_hex": body[6:38].hex(),
        }
    elif body.startswith(b"MCVT") and len(body) >= 6:
        out["subprotocol"] = "MCVT"
        out["decoded"] = {
            "version": body[4],
            "opcode": body[5],
        }
    return out


def decode_omni_payload(payload: bytes) -> Dict[str, Any]:
    """Decode a raw Mastercoin/Omni payload (without leading 'omni' prefix)."""
    if len(payload) < 4:
        raise ValueError(f"payload too short ({len(payload)} bytes; need >= 4)")
    ver, tx_type = struct.unpack_from(">HH", payload, 0)
    body = payload[4:]
    res: Dict[str, Any] = {
        "version": ver,
        "type_id": tx_type,
        "payload_bytes": len(payload),
        "fits_class_c_80b": (len(payload) + 4) <= MAX_CLASS_C_DATA_BYTES,
    }

    if tx_type == 0:
        if ver == 0:
            if len(body) != 12:
                raise ValueError(f"SimpleSend v0 expects 12 body bytes, got {len(body)}")
            prop_id, amount = struct.unpack(">IQ", body)
            res.update({"type_name": "SimpleSend", "property_id": prop_id, "amount": amount})
        elif ver == 1:
            if len(body) != 16:
                raise ValueError(f"SimpleSendReversible v1 expects 16 body bytes, got {len(body)}")
            prop_id, amount, window = struct.unpack(">IQI", body)
            res.update(
                {
                    "type_name": "SimpleSendReversible",
                    "property_id": prop_id,
                    "amount": amount,
                    "window_blocks": window,
                }
            )
        else:
            raise ValueError(f"unsupported SimpleSend version {ver}")
    elif tx_type == 3:
        if ver == 0 and len(body) == 12:
            prop_id, amount = struct.unpack(">IQ", body)
            res.update({"type_name": "SendToOwners", "property_id": prop_id, "amount": amount})
        elif ver == 1 and len(body) == 16:
            prop_id, amount, dist_prop = struct.unpack(">IQI", body)
            res.update(
                {
                    "type_name": "SendToOwners",
                    "property_id": prop_id,
                    "amount": amount,
                    "distribution_property": dist_prop,
                }
            )
        else:
            raise ValueError(f"invalid SendToOwners (ver={ver}, body={len(body)} B)")
    elif tx_type == 4:
        if ver != 0 or len(body) != 1:
            raise ValueError("SendAll expects ver=0 and 1-byte ecosystem")
        res.update({"type_name": "SendAll", "ecosystem": body[0]})
    elif tx_type == 7:
        if ver != 0 or len(body) < 5:
            raise ValueError("SendToMany expects ver=0 and >= 5 body bytes")
        prop_id, count = struct.unpack_from(">IB", body, 0)
        expected_len = 5 + count * 9
        if len(body) != expected_len:
            raise ValueError(f"SendToMany count={count} expects {expected_len} body bytes, got {len(body)}")
        outputs = []
        off = 5
        for _ in range(count):
            vout, amt = struct.unpack_from(">BQ", body, off)
            outputs.append({"vout": vout, "amount": amt})
            off += 9
        res.update(
            {
                "type_name": "SendToMany",
                "property_id": prop_id,
                "receiver_count": count,
                "outputs": outputs,
                "exceeds_class_c_7_receiver_limit": count > 7,
            }
        )
    elif tx_type == 20:
        if ver == 1 and len(body) == 30:
            prop, amt_sale, amt_des, time_lim, min_fee, sub = struct.unpack(">IQQBQB", body)
            res.update(
                {
                    "type_name": "DexSell",
                    "property_id": prop,
                    "amount_for_sale": amt_sale,
                    "amount_desired": amt_des,
                    "time_limit": time_lim,
                    "min_fee": min_fee,
                    "sub_action": sub,
                }
            )
        elif ver == 0 and len(body) == 29:
            prop, amt_sale, amt_des, time_lim, min_fee = struct.unpack(">IQQBQ", body)
            res.update(
                {
                    "type_name": "DexSell",
                    "property_id": prop,
                    "amount_for_sale": amt_sale,
                    "amount_desired": amt_des,
                    "time_limit": time_lim,
                    "min_fee": min_fee,
                }
            )
        else:
            raise ValueError(f"invalid DexSell (ver={ver}, body={len(body)} B)")
    elif tx_type == 22:
        if ver != 0 or len(body) != 12:
            raise ValueError("DexAccept expects ver=0 and 12 body bytes")
        prop, amt = struct.unpack(">IQ", body)
        res.update({"type_name": "DexAccept", "property_id": prop, "amount": amt})
    elif tx_type in (25, 26):
        if ver != 0 or len(body) != 24:
            raise ValueError(f"MetaDEx type {tx_type} expects ver=0 and 24 body bytes")
        p_sale, a_sale, p_des, a_des = struct.unpack(">IQIQ", body)
        res.update(
            {
                "type_name": "MetaDexTrade" if tx_type == 25 else "MetaDexCancelPrice",
                "property_for_sale": p_sale,
                "amount_for_sale": a_sale,
                "property_desired": p_des,
                "amount_desired": a_des,
            }
        )
    elif tx_type == 27:
        if ver != 0 or len(body) != 8:
            raise ValueError("MetaDexCancelPair expects ver=0 and 8 body bytes")
        p_sale, p_des = struct.unpack(">II", body)
        res.update(
            {
                "type_name": "MetaDexCancelPair",
                "property_for_sale": p_sale,
                "property_desired": p_des,
            }
        )
    elif tx_type == 28:
        if ver != 0 or len(body) != 1:
            raise ValueError("MetaDexCancelEcosystem expects ver=0 and 1 body byte")
        res.update({"type_name": "MetaDexCancelEcosystem", "ecosystem": body[0]})
    elif tx_type in (55, 56):
        if ver != 0 or len(body) < 12:
            raise ValueError(f"type {tx_type} expects ver=0 and >= 12 body bytes")
        prop, amt = struct.unpack_from(">IQ", body, 0)
        memo = body[12:].split(b"\x00", 1)[0].decode("utf-8", errors="replace") if len(body) > 12 else ""
        res.update(
            {
                "type_name": "GrantTokens" if tx_type == 55 else "RevokeTokens",
                "property_id": prop,
                "amount": amt,
                "memo": memo,
            }
        )
    elif tx_type == 200:
        if ver != 0:
            raise ValueError(f"AnyData expects ver=0, got {ver}")
        res["type_name"] = "AnyData"
        res.update(_classify_anydata(body))
    else:
        res["type_name"] = f"Unknown(type={tx_type})"
        res["body_hex"] = body.hex()

    return res


def _read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    if pos >= len(buf):
        raise ValueError("unexpected EOF reading varint")
    first = buf[pos]
    pos += 1
    if first < 0xFD:
        return first, pos
    if first == 0xFD:
        if pos + 2 > len(buf):
            raise ValueError("truncated varint16")
        return struct.unpack_from("<H", buf, pos)[0], pos + 2
    if first == 0xFE:
        if pos + 4 > len(buf):
            raise ValueError("truncated varint32")
        return struct.unpack_from("<I", buf, pos)[0], pos + 4
    if pos + 8 > len(buf):
        raise ValueError("truncated varint64")
    return struct.unpack_from("<Q", buf, pos)[0], pos + 8


def _parse_mcpt_push(leaf: bytes, pos: int) -> Tuple[int, int]:
    """Canonical minimal push at pos -> (data_len, header_len), mirroring ParsePush."""
    if pos >= len(leaf):
        raise ShieldedCarrierError("MCPT: truncated push opcode")
    b = leaf[pos]
    if 1 <= b <= 75:
        return b, 1
    if b == 0x4C:  # OP_PUSHDATA1
        if pos + 1 >= len(leaf):
            raise ShieldedCarrierError("MCPT: truncated OP_PUSHDATA1")
        length = leaf[pos + 1]
        if length < 76:
            raise ShieldedCarrierError("MCPT: non-minimal OP_PUSHDATA1")
        return length, 2
    if b == 0x4D:  # OP_PUSHDATA2
        if pos + 2 >= len(leaf):
            raise ShieldedCarrierError("MCPT: truncated OP_PUSHDATA2")
        length = leaf[pos + 1] | (leaf[pos + 2] << 8)
        if length < 256:
            raise ShieldedCarrierError("MCPT: non-minimal OP_PUSHDATA2")
        return length, 3
    raise ShieldedCarrierError(f"MCPT: non-push opcode 0x{b:02x} in envelope")


def _leaf_starts_with_mcpt(leaf: bytes) -> bool:
    if len(leaf) < 2 or leaf[0] != 0x00 or leaf[1] != 0x63:  # OP_0 OP_IF
        return False
    try:
        length, hdr = _parse_mcpt_push(leaf, 2)
    except ShieldedCarrierError:
        return False
    start = 2 + hdr
    return length >= 4 and start + 4 <= len(leaf) and leaf[start : start + 4] == MCPT_MAGIC


def extract_mcpt_wire(leaf: bytes) -> Tuple[bytes, bytes]:
    """ExtractPrivateTransferWire mirror -> (wire, xonly_key)."""
    if len(leaf) < 2 + 1 + 1 + 1 + 32 + 1 or leaf[0] != 0x00 or leaf[1] != 0x63:
        raise ShieldedCarrierError("MCPT: leaf does not start with OP_0 OP_IF envelope")
    pos = 2
    slices: List[Tuple[int, int]] = []
    while True:
        if pos >= len(leaf):
            raise ShieldedCarrierError("MCPT: unterminated envelope (missing OP_ENDIF)")
        if leaf[pos] == 0x68:  # OP_ENDIF
            pos += 1
            break
        length, hdr = _parse_mcpt_push(leaf, pos)
        if length == 0 or length > MCPT_SLICE_BYTES:
            raise ShieldedCarrierError(f"MCPT: push length {length} exceeds 520 bytes")
        start = pos + hdr
        if start > len(leaf) or length > len(leaf) - start:
            raise ShieldedCarrierError("MCPT: truncated push data")
        slices.append((start, length))
        pos = start + length
    if not slices:
        raise ShieldedCarrierError("MCPT: envelope has no pushes")
    for start, length in slices[:-1]:
        if length != MCPT_SLICE_BYTES:
            raise ShieldedCarrierError("MCPT: non-final push slice is not exactly 520 bytes")
    if pos + 34 != len(leaf) or leaf[pos] != 0x20 or leaf[pos + 33] != 0xAC:
        raise ShieldedCarrierError("MCPT: leaf must end with <32-byte key> OP_CHECKSIG")
    xonly = leaf[pos + 1 : pos + 33]
    # Bound total size while reassembling, before joining.
    total = 0
    for _, length in slices:
        total += length
        if total > MAX_MCPT_WIRE_BYTES:
            raise ShieldedCarrierError("MCPT: wire exceeds maximum carrier size")
    wire = b"".join(leaf[start : start + length] for start, length in slices)
    return wire, xonly


class _WireReader:
    def __init__(self, buf: bytes) -> None:
        self.buf = buf
        self.pos = 0

    def take(self, n: int) -> bytes:
        # Check the bound against remaining bytes before slicing.
        if n < 0 or n > len(self.buf) - self.pos:
            raise ShieldedCarrierError("MCPT: truncated wire")
        out = self.buf[self.pos : self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]


def decode_mcpt_wire(wire: bytes) -> Dict[str, Any]:
    """Decode an MCPT wire (wire.rs layout, big-endian). Never returns proof/memo bytes."""
    if len(wire) > MAX_MCPT_WIRE_BYTES:
        raise ShieldedCarrierError("MCPT: wire exceeds maximum carrier size")
    r = _WireReader(wire)
    if r.take(4) != MCPT_MAGIC:
        raise ShieldedCarrierError("MCPT: bad magic")
    version = r.u8()
    if version != MCPT_VERSION:
        raise ShieldedCarrierError(f"MCPT: unsupported version {version}")
    network = r.u8()
    if network not in MCPT_NETWORKS:
        raise ShieldedCarrierError(f"MCPT: unknown network tag {network}")
    asset = r.u32()
    mode = r.u8()
    if mode not in MCPT_MODES:
        raise ShieldedCarrierError(f"MCPT: unknown mode {mode}")
    delta = r.u64()
    bound_flag = r.u8()
    if bound_flag not in (0, 1):
        raise ShieldedCarrierError(f"MCPT: bad bound_flag {bound_flag}")
    bound_account = r.take(33).hex() if bound_flag else None
    merkle_root = r.take(32).hex()
    nullifiers = [r.take(32).hex(), r.take(32).hex()]
    new_commitments = [r.take(32).hex(), r.take(32).hex()]
    shield_flag = r.u8()
    if shield_flag not in (0, 1):
        raise ShieldedCarrierError(f"MCPT: bad shield_flag {shield_flag}")
    shield_auth: Optional[Dict[str, Any]] = None
    if shield_flag:
        from_account = r.take(33).hex()
        nonce = r.u64()
        r.take(64)  # signature: consumed for framing, never emitted
        shield_auth = {"from": from_account, "nonce": nonce}
    memo_len = r.u16()
    if memo_len > MAX_MCPT_MEMO_BYTES:
        raise ShieldedCarrierError(f"MCPT: memo_len {memo_len} exceeds {MAX_MCPT_MEMO_BYTES}")
    if memo_len > len(wire) - r.pos:
        raise ShieldedCarrierError("MCPT: memo_len beyond remaining bytes")
    r.take(memo_len)  # encrypted memo: length only, never emitted
    proof_len = r.u32()
    if proof_len > MAX_MCPT_PROOF_BYTES:
        raise ShieldedCarrierError(f"MCPT: proof_len {proof_len} exceeds {MAX_MCPT_PROOF_BYTES}")
    if proof_len > len(wire) - r.pos:
        raise ShieldedCarrierError("MCPT: proof_len beyond remaining bytes")
    r.take(proof_len)  # proof: length only, never emitted
    if r.pos != len(wire):
        raise ShieldedCarrierError("MCPT: trailing bytes after proof")
    return {
        "magic": "MCPT",
        "version": version,
        "network": network,
        "network_name": MCPT_NETWORKS[network],
        "property": asset,
        "mode": mode,
        "mode_name": MCPT_MODES[mode],
        "delta_raw": delta,
        "delta": f"{delta // 100_000_000}.{delta % 100_000_000:08d}",
        "bound_account": bound_account,
        "merkle_root": merkle_root,
        "nullifiers": nullifiers,
        "new_commitments": new_commitments,
        "shield_auth": shield_auth,
        "memo_len": memo_len,
        "proof_len": proof_len,
        "wire_bytes": len(wire),
        "consensus_verdict": "not checked: offline decode only",
    }


# Backwards-friendly alias matching the output object name.
decode_shielded_mcpt_wire = decode_mcpt_wire


def _decode_shielded_carrier(witnesses: List[List[bytes]]) -> Optional[Dict[str, Any]]:
    """Inspect input 0's witness for an MCPT carrier; None when not a candidate."""
    if not witnesses or not witnesses[0]:
        return None
    stack = witnesses[0]
    if len(stack) < 2:
        return None
    annex = bool(stack[-1]) and stack[-1][0] == 0x50
    leaf_index = len(stack) - 3 if annex else len(stack) - 2
    if leaf_index < 0:
        return None
    leaf = stack[leaf_index]
    if not _leaf_starts_with_mcpt(leaf):
        return None
    # Candidate found: mirror ProcessPrivateTransfer's exact-witness refusals.
    if annex:
        raise ShieldedCarrierError("MCPT: annexed carrier witness refused")
    if len(stack) != 3:
        raise ShieldedCarrierError("MCPT: witness must be exactly [signature, leaf, control block]")
    if len(stack[0]) != 64:
        raise ShieldedCarrierError("MCPT: signature must be 64 bytes")
    control = stack[2]
    if len(control) != 33 or (control[0] & 0xFE) != 0xC0:
        raise ShieldedCarrierError("MCPT: control block must be 33 bytes, tapscript 0xc0")
    wire, xonly = extract_mcpt_wire(leaf)
    if control[1:] != xonly:
        raise ShieldedCarrierError("MCPT: control block key does not match leaf key")
    return decode_mcpt_wire(wire)


def _hash160(data: bytes) -> Optional[bytes]:
    sha = hashlib.sha256(data).digest()
    try:
        h = hashlib.new("ripemd160")
        h.update(sha)
        return h.digest()
    except ValueError:
        return None


def _infer_vin0_sender_spk(script_sig: bytes, witness: List[bytes]) -> Optional[str]:
    """Infer vin[0]'s spent scriptPubKey from signed P2WPKH, P2SH-P2WPKH, or P2PKH input data."""
    if len(script_sig) == 0 and len(witness) == 2 and len(witness[1]) in (33, 65):
        h160 = _hash160(witness[1])
        if h160 is not None:
            return ("0014" + h160.hex())
    if len(script_sig) == 23 and script_sig[:3] == b"\x16\x00\x14" and len(witness) == 2:
        h160 = _hash160(script_sig[1:])
        if h160 is not None:
            return ("a914" + h160.hex() + "87")
    if len(witness) == 0 and len(script_sig) >= 35:
        if script_sig[-34] == 0x21 and script_sig[-33] in (0x02, 0x03):
            h160 = _hash160(script_sig[-33:])
            if h160 is not None:
                return ("76a914" + h160.hex() + "88ac")
        if len(script_sig) >= 67 and script_sig[-66] == 0x41 and script_sig[-65] == 0x04:
            h160 = _hash160(script_sig[-65:])
            if h160 is not None:
                return ("76a914" + h160.hex() + "88ac")
    return None


def decode_bitcoin_tx(raw_tx: bytes, sender_spk_hex: Optional[str] = None) -> Dict[str, Any]:
    """Parse a serialized Bitcoin tx (legacy or SegWit) and extract Mastercoin Class C data."""
    if len(raw_tx) < 10:
        raise ValueError("raw Bitcoin transaction too short")
    pos = 0
    tx_version = struct.unpack_from("<i", raw_tx, pos)[0]
    pos += 4

    is_segwit = False
    if pos + 2 <= len(raw_tx) and raw_tx[pos] == 0x00 and raw_tx[pos + 1] == 0x01:
        is_segwit = True
        pos += 2

    vin_count, pos = _read_varint(raw_tx, pos)
    if vin_count == 0 or vin_count > 10_000:
        raise ValueError(f"unreasonable vin_count={vin_count}")
    vin_scripts: List[bytes] = []
    for _ in range(vin_count):
        if pos + 36 > len(raw_tx):
            raise ValueError("truncated txin outpoint")
        pos += 36
        script_len, pos = _read_varint(raw_tx, pos)
        if pos + script_len + 4 > len(raw_tx):
            raise ValueError("truncated txin script/sequence")
        vin_scripts.append(raw_tx[pos : pos + script_len])
        pos += script_len + 4

    vout_count, pos = _read_varint(raw_tx, pos)
    if vout_count == 0 or vout_count > 10_000:
        raise ValueError(f"unreasonable vout_count={vout_count}")

    outputs: List[Dict[str, Any]] = []
    class_c_payloads: List[Dict[str, Any]] = []
    candidate_refs: List[Tuple[int, str]] = []
    exodus_skipped_vouts: List[int] = []

    for vout in range(vout_count):
        if pos + 8 > len(raw_tx):
            raise ValueError("truncated txout value")
        value_sats = struct.unpack_from("<Q", raw_tx, pos)[0]
        pos += 8
        spk_len, pos = _read_varint(raw_tx, pos)
        if pos + spk_len > len(raw_tx):
            raise ValueError("truncated txout scriptPubKey")
        spk = raw_tx[pos : pos + spk_len]
        pos += spk_len

        is_op_return = len(spk) > 0 and spk[0] == 0x6A
        is_exodus = spk in EXODUS_SPKS

        outputs.append(
            {
                "vout": vout,
                "value_sats": value_sats,
                "script_pubkey_hex": spk.hex(),
                "is_op_return": is_op_return,
                "is_exodus": is_exodus,
            }
        )

        if is_op_return:
            try:
                omni_body, is_std = unwrap_class_c_script(spk)
                decoded = decode_omni_payload(omni_body)
                decoded["vout"] = vout
                decoded["script_bytes"] = len(spk)
                decoded["standard_op_return_le_83b"] = is_std
                class_c_payloads.append(decoded)
            except ValueError:
                pass
        elif is_exodus:
            exodus_skipped_vouts.append(vout)
        else:
            candidate_refs.append((vout, spk.hex()))

    witnesses: List[List[bytes]] = []
    if is_segwit:
        for _ in range(vin_count):
            wit_items, pos = _read_varint(raw_tx, pos)
            stack: List[bytes] = []
            for _ in range(wit_items):
                item_len, pos = _read_varint(raw_tx, pos)
                if pos + item_len > len(raw_tx):
                    raise ValueError("truncated witness item")
                stack.append(raw_tx[pos : pos + item_len])
                pos += item_len
            witnesses.append(stack)

    shielded_mcpt_carrier = _decode_shielded_carrier(witnesses)

    if pos + 4 != len(raw_tx):
        raise ValueError(f"trailing or truncated bytes at locktime (pos={pos}, len={len(raw_tx)})")
    locktime = struct.unpack_from("<I", raw_tx, pos)[0]

    # Mirror src/omnicore/omnicore.cpp:1141-1171 Class C reference selection (including changeRemoved!).
    resolved_sender_spk = (
        sender_spk_hex.lower()
        if sender_spk_hex
        else _infer_vin0_sender_spk(vin_scripts[0], witnesses[0] if witnesses else [])
    )
    reference_vout: Optional[int] = None
    reference_spk_hex: Optional[str] = None
    if len(candidate_refs) == 1:
        reference_vout, reference_spk_hex = candidate_refs[0]
    elif len(candidate_refs) > 1:
        change_removed = False
        for cand_vout, cand_spk in candidate_refs:
            if resolved_sender_spk is not None and cand_spk == resolved_sender_spk and not change_removed:
                change_removed = True
                continue
            reference_vout = cand_vout
            reference_spk_hex = cand_spk

    return {
        "mode": "bitcoin_tx",
        "tx_version": tx_version,
        "segwit": is_segwit,
        "vin_count": vin_count,
        "vout_count": vout_count,
        "locktime": locktime,
        "inferred_sender_script_pubkey_hex": resolved_sender_spk,
        "class_c_reference_vout": reference_vout,
        "class_c_reference_script_pubkey_hex": reference_spk_hex,
        "exodus_skipped_vouts": exodus_skipped_vouts,
        "class_c_payloads": class_c_payloads,
        "shielded_mcpt_carrier": shielded_mcpt_carrier,
        "outputs": outputs,
    }


def inspect_hex(raw_hex: str, mode: str = "auto") -> Dict[str, Any]:
    raw = _parse_hex(raw_hex)
    if mode == "tx":
        return decode_bitcoin_tx(raw)
    if mode == "script":
        body, is_std = unwrap_class_c_script(raw)
        dec = decode_omni_payload(body)
        dec.update({"mode": "class_c_script", "script_bytes": len(raw), "standard_op_return_le_83b": is_std})
        return dec
    if mode == "payload":
        body = raw[4:] if raw.startswith(b"omni") else raw
        dec = decode_omni_payload(body)
        dec["mode"] = "raw_payload"
        return dec

    # Auto-detect: Class C scriptPubKey -> "omni"-prefixed payload -> full Bitcoin tx -> bare payload
    if len(raw) >= 2 and raw[0] == 0x6A:
        body, is_std = unwrap_class_c_script(raw)
        dec = decode_omni_payload(body)
        dec.update({"mode": "class_c_script", "script_bytes": len(raw), "standard_op_return_le_83b": is_std})
        return dec
    if raw.startswith(b"omni"):
        dec = decode_omni_payload(raw[4:])
        dec["mode"] = "omni_prefixed_payload"
        return dec
    try:
        return decode_bitcoin_tx(raw)
    except ShieldedCarrierError:
        raise  # malformed MCPT candidate fails closed, never a payload fallback
    except ValueError:
        dec = decode_omni_payload(raw)
        dec["mode"] = "raw_payload"
        return dec


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Decode Mastercoin Class C OP_RETURN scripts, raw payloads, or full Bitcoin transactions offline."
    )
    parser.add_argument("hex_input", help="Hex string to decode (or '-' to read from stdin).")
    parser.add_argument(
        "--mode",
        choices=("auto", "tx", "script", "payload"),
        default="auto",
        help="Input interpretation mode (default: auto).",
    )
    args = parser.parse_args(argv)
    raw_hex = sys.stdin.read() if args.hex_input == "-" else args.hex_input
    try:
        result = inspect_hex(raw_hex, mode=args.mode)
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 1
    print(json.dumps({"ok": True, "result": result}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
