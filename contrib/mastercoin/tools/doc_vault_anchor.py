#!/usr/bin/env python3
"""Mastercoin home-services demo: document vault anchor helper (stdlib only).

commit: hash a file, build the DCAN v1 anchor payload + Class C OP_RETURN.
verify: check a file + salt against a raw tx hex or OP_RETURN script hex.

Encoding (byte-for-byte with rust mastercoin-wire ductor_anchor):
  file_sha256 = SHA-256(file bytes)
  commitment  = SHA-256(ASCII "mastercoin-doc-vault/v1" || 0x00
                        || file_sha256[32] || salt[32])
  chain_hash  = lowercase hex(commitment)
  leaf        = SHA-256("\\x00sj-chain-hash-v1\\n" || chain_hash)
  merkle_root = leaf            (single entry, RFC 9162 root of one leaf)
  profile     = "mastercoin-doc-vault/v1"
  profile_digest = SHA-256(profile)[..16]
  DCAN v1 (65 B): "DCAN" || 0x01 || epoch_seq u64be || entry_count u32be(=1)
                  || merkle_root[32] || profile_digest[16]
  OP_RETURN (75 B): 0x6a 0x49 || "omni" || 0x0000 || 0x00c8 || DCAN
Outcomes: MATCH, MISMATCH, NOT AN ANCHOR, WRONG PROFILE, NOT CONFIRMED,
TX NOT FOUND, BAD INPUT. Never broadcasts; offline only.
"""
from __future__ import annotations
import argparse, hashlib, json, secrets, sys
from pathlib import Path

PROFILE = "mastercoin-doc-vault/v1"
DOMAIN = b"mastercoin-doc-vault/v1"
LEAF_PREFIX = b"\x00sj-chain-hash-v1\n"

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()

def profile_digest(profile: str = PROFILE) -> bytes:
    return sha256(profile.encode())[:16]

def document_commitment(file_sha256: bytes, salt: bytes) -> bytes:
    return sha256(DOMAIN + b"\x00" + file_sha256 + salt)

def merkle_root_single(chain_hash_hex: str) -> bytes:
    return sha256(LEAF_PREFIX + chain_hash_hex.encode())

def dcan_encode(epoch_seq: int, entry_count: int, root: bytes, pdigest: bytes) -> bytes:
    return (b"DCAN" + bytes([1]) + epoch_seq.to_bytes(8, "big")
            + entry_count.to_bytes(4, "big") + root + pdigest)

def op_return_script(dcan: bytes) -> bytes:
    pushed = b"omni" + b"\x00\x00\x00\xc8" + dcan
    assert len(pushed) == 73
    return b"\x6a\x49" + pushed

def commit_for(file_bytes: bytes, salt: bytes, epoch_seq: int = 1) -> dict:
    if isinstance(epoch_seq, bool) or not isinstance(epoch_seq, int) or epoch_seq < 1 or epoch_seq > 0xFFFFFFFFFFFFFFFF:
        raise ValueError("epoch_seq must be in 1..=2^64-1")
    fh = sha256(file_bytes)
    commitment = document_commitment(fh, salt)
    chain_hash = commitment.hex()
    root = merkle_root_single(chain_hash)
    pd = profile_digest()
    dcan = dcan_encode(epoch_seq, 1, root, pd)
    script = op_return_script(dcan)
    return {
        "file_sha256": fh.hex(), "salt_hex": salt.hex(),
        "commitment": chain_hash, "chain_hash": chain_hash,
        "merkle_root": root.hex(), "profile": PROFILE,
        "profile_digest": pd.hex(), "epoch_seq": epoch_seq, "entry_count": 1,
        "dcan_hex": dcan.hex(), "payload_hex": dcan.hex(),
        "op_return_hex": script.hex(),
        "build_ductor_anchor_args": (
            f"--epoch-seq {epoch_seq} --entry-count 1 "
            f"--merkle-root {root.hex()} --profile {PROFILE}"),
    }

# ---- raw tx parsing (legacy + segwit) ----
def _varint(buf: bytes, pos: int):
    if pos < 0 or pos >= len(buf): raise ValueError("truncated varint")
    b = buf[pos]
    if b < 0xfd: return b, pos + 1
    if b == 0xfd:
        if pos + 3 > len(buf): raise ValueError("truncated varint")
        return int.from_bytes(buf[pos+1:pos+3], "little"), pos + 3
    if b == 0xfe:
        if pos + 5 > len(buf): raise ValueError("truncated varint")
        return int.from_bytes(buf[pos+1:pos+5], "little"), pos + 5
    if pos + 9 > len(buf): raise ValueError("truncated varint")
    return int.from_bytes(buf[pos+1:pos+9], "little"), pos + 9

def tx_output_scripts(tx: bytes) -> list[bytes]:
    if len(tx) < 10: raise ValueError("tx too short")
    pos = 4
    segwit = tx[pos:pos+2] == b"\x00\x01"
    if segwit: pos += 2
    def need(n, p):
        if p + n > len(tx): raise ValueError("truncated tx")
    n_in, pos = _varint(tx, pos)
    for _ in range(n_in):
        need(36, pos); pos += 36
        sl, pos = _varint(tx, pos); need(sl + 4, pos); pos += sl + 4
    n_out, pos = _varint(tx, pos)
    scripts = []
    for _ in range(n_out):
        need(8, pos); pos += 8
        sl, pos = _varint(tx, pos); need(sl, pos)
        scripts.append(tx[pos:pos+sl]); pos += sl
    if segwit:
        for _ in range(n_in):
            nw, pos = _varint(tx, pos)
            for _ in range(nw):
                l, pos = _varint(tx, pos); need(l, pos); pos += l
    need(4, pos); pos += 4
    if pos != len(tx): raise ValueError("trailing tx bytes")
    return scripts

def _op_return_pushes(script: bytes):
    if len(script) < 2 or script[0] != 0x6a: return None
    pos, pushes = 1, []
    while pos < len(script):
        op = script[pos]; pos += 1
        if op <= 75:
            if pos + op > len(script): raise ValueError("truncated OP_RETURN")
            pushes.append(script[pos:pos+op]); pos += op
        elif op == 0x4c:
            if pos + 1 > len(script): raise ValueError("truncated OP_RETURN")
            l = script[pos]; pos += 1
            if pos + l > len(script): raise ValueError("truncated OP_RETURN")
            pushes.append(script[pos:pos+l]); pos += l
        elif op == 0x4d:
            if pos + 2 > len(script): raise ValueError("truncated OP_RETURN")
            l = int.from_bytes(script[pos:pos+2], "little"); pos += 2
            if pos + l > len(script): raise ValueError("truncated OP_RETURN")
            pushes.append(script[pos:pos+l]); pos += l
        elif op == 0x4e:
            if pos + 4 > len(script): raise ValueError("truncated OP_RETURN")
            l = int.from_bytes(script[pos:pos+4], "little"); pos += 4
            if pos + l > len(script): raise ValueError("truncated OP_RETURN")
            pushes.append(script[pos:pos+l]); pos += l
        elif op <= 0x60: continue
        else: return None
    return pushes

def decode_dcan_from_scripts(scripts: list[bytes]):
    """Return anchor dict or None. Raises ValueError on truncated anchor.
    Concatenates omni-tagged Class C outputs per script.rs."""
    parts, found, first_script = [], False, b""
    for script in scripts:
        if not script or script[0] != 0x6a:
            continue
        pushes = _op_return_pushes(script)
        if not pushes: continue
        first = pushes[0]
        if len(first) < 4 or not first.startswith(b"omni"): continue
        if not found: first_script = script
        found = True; parts.append(first[4:]); parts.extend(pushes[1:])
    if not found: return None
    omni = b"".join(parts)
    if len(omni) != 69 or omni[:2] != b"\x00\x00" or omni[2:4] != b"\x00\xc8":
        return None
    dcan = omni[4:]
    if dcan[:4] != b"DCAN" or dcan[4] != 1: return None
    epoch = int.from_bytes(dcan[5:13], "big")
    count = int.from_bytes(dcan[13:17], "big")
    if epoch < 1 or count != 1: return None
    root = dcan[17:49]
    if root == b"\x00" * 32: return None
    return {"epoch_seq": epoch, "entry_count": count,
            "merkle_root": root.hex(), "profile_digest": dcan[49:65].hex(),
            "dcan_hex": dcan.hex(), "op_return_hex": first_script.hex()}

def decode_dcan_from_op_return(script: bytes):
    return decode_dcan_from_scripts([script])

def verify_anchor(anchor, file_bytes: bytes, salt: bytes,
                  confirmations=None, expected_profile: str = PROFILE) -> str:
    if anchor is None:
        return "NOT AN ANCHOR"
    if anchor.get("entry_count") != 1:
        return "NOT AN ANCHOR"
    if anchor["profile_digest"] != profile_digest(expected_profile).hex():
        return "WRONG PROFILE"
    if confirmations is not None:
        import math
        if isinstance(confirmations, bool) or not isinstance(confirmations, (int, float)) or (isinstance(confirmations, float) and not math.isfinite(confirmations)) or confirmations < 1:
            return "NOT CONFIRMED"
    fh = sha256(file_bytes)
    root = merkle_root_single(document_commitment(fh, salt).hex())
    return "MATCH" if root.hex() == anchor["merkle_root"] else "MISMATCH"

def _read_file(p: str) -> bytes:
    return Path(p).read_bytes()

def _parse_salt(s: str) -> bytes:
    b = bytes.fromhex(s)
    if len(b) != 32: raise ValueError("salt must be 32 bytes (64 hex)")
    return b

def main() -> int:
    ap = argparse.ArgumentParser(description="Document vault anchor helper")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("commit")
    c.add_argument("--file", required=True); c.add_argument("--salt")
    c.add_argument("--epoch-seq", type=int, default=1)
    v = sub.add_parser("verify")
    v.add_argument("--tx-hex"); v.add_argument("--op-return")
    v.add_argument("--file", required=True); v.add_argument("--salt", required=True)
    v.add_argument("--confirmations", type=int)
    v.add_argument("--expected-profile", default=PROFILE)
    args = ap.parse_args()
    try:
        if args.cmd == "commit":
            salt = _parse_salt(args.salt) if args.salt else secrets.token_bytes(32)
            out = commit_for(_read_file(args.file), salt, args.epoch_seq)
            for k in ("file_sha256", "salt_hex", "commitment", "merkle_root",
                      "profile_digest", "dcan_hex", "op_return_hex"):
                print(f"{k}: {out[k]}")
            print(f"build-ductor-anchor args: {out['build_ductor_anchor_args']}")
            print(json.dumps(out))
            return 0
        # verify
        if bool(args.tx_hex) == bool(args.op_return):
            print("outcome: BAD INPUT"); return 1
        salt = _parse_salt(args.salt)
        file_bytes = _read_file(args.file)
        try:
            if args.tx_hex:
                anchor = decode_dcan_from_scripts(tx_output_scripts(bytes.fromhex(args.tx_hex)))
            else:
                anchor = decode_dcan_from_op_return(bytes.fromhex(args.op_return))
        except (ValueError, IndexError, OverflowError):
            print("outcome: NOT AN ANCHOR"); return 1
        outcome = verify_anchor(anchor, file_bytes, salt,
                                args.confirmations, args.expected_profile)
        print(f"outcome: {outcome}")
        if anchor: print(json.dumps(anchor))
        return 0 if outcome == "MATCH" else 1
    except (ValueError, FileNotFoundError, IndexError, OverflowError) as e:
        print(f"outcome: BAD INPUT ({e})"); return 1

if __name__ == "__main__":
    sys.exit(main())
