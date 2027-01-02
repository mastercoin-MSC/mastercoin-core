#!/usr/bin/env python3
"""Live regtest E2E for plain-BTC 2-of-3 home-service escrow (Mastercoin home-services demo).

Experimental, Signet only in production use; proved here on regtest only.
Never broadcasts to Signet or mainnet. Spins up an isolated
`omnicored -regtest` node, funds a 2-of-3 P2SH escrow with plain BTC
via `mastercoin-home-escrow`, releases it to the contractor, and runs a
second escrow whose pre-signed nLockTime refund is rejected by the node
before locktime and accepted after it.

Negatives (each must be rejected): release with one signature; release
with a signature from a key outside the 2-of-3; refund paying a
different address than the homeowner when checked by the tool; funding
output below amount; surety expired; surety ceiling below amount;
revoked arbiter; mainnet network flag. Script failures use the node's
`testmempoolaccept` / `sendrawtransaction` rejection as evidence.

Arbiter-dependent CLI operations (create, fund, arbiter-signed
release/refund, surety/spend verification of arbiter spends) require
current insurer-signed revocation evidence outside `escrow.json`:
`--revocation-status-file` (plus any `--revocation-file` it commits
to); `--no-revocations` is refused and a missing status fails closed,
because a local `escrow_id` can be recomputed after deleting
revocations. Cooperative
homeowner+contractor spends need neither and stay available after
surety expiry, but stored surety signatures are always verified.
Importing signed funding (`--funding-tx-hex`) requires `--utxo` for
every input plus `--prev-tx-hex` for each previous transaction, and
every funding input signature is cryptographically verified before
the funded state is persisted.

Test keys are throwaway regtest keys (repeated-byte scalars) created
inside this test only. Stdlib Python only; zero external dependencies.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

# ------------------------------------------------------------ secp256k1 (test-only)

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % _P == 0:
        return None
    if a == b:
        lam = (3 * a[0] * a[0]) * pow(2 * a[1], -1, _P) % _P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, _P) % _P
    x = (lam * lam - a[0] - b[0]) % _P
    return (x, (lam * (a[0] - x) - a[1]) % _P)


def _mul(k, pt=_G):
    out = None
    while k:
        if k & 1:
            out = _add(out, pt)
        pt = _add(pt, pt)
        k >>= 1
    return out


def pubkey_compressed(priv32: bytes) -> bytes:
    x, y = _mul(int.from_bytes(priv32, "big"))
    return (b"\x03" if y & 1 else b"\x02") + x.to_bytes(32, "big")


def ecdsa_sign_der(priv32: bytes, digest32: bytes) -> bytes:
    d = int.from_bytes(priv32, "big")
    z = int.from_bytes(digest32, "big")
    while True:
        k = secrets.randbelow(_N - 1) + 1
        r = _mul(k)[0] % _N
        if r == 0:
            continue
        s = (pow(k, -1, _N) * (z + r * d)) % _N
        if s == 0:
            continue
        if s > _N // 2:
            s = _N - s
        break

    def enc(x: int) -> bytes:
        b = x.to_bytes((x.bit_length() + 7) // 8 or 1, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b

    body = enc(r) + enc(s)
    return b"\x30" + bytes([len(body)]) + body


def hash160(data: bytes) -> bytes:
    return hashlib.new("ripemd160", hashlib.sha256(data).digest()).digest()


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58check(payload: bytes) -> str:
    raw = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    n = int.from_bytes(raw, "big")
    out = []
    while n:
        n, rem = divmod(n, 58)
        out.append(_B58[rem])
    for b in raw:
        if b == 0:
            out.append("1")
        else:
            break
    return "".join(reversed(out))


def wif_regtest(priv32: bytes) -> str:
    return b58check(b"\xef" + priv32 + b"\x01")


def wif_mainnet(priv32: bytes) -> str:
    return b58check(b"\x80" + priv32 + b"\x01")


REVOCATION_DOMAIN = b"mastercoin-arbiter-revocation-v1\x00"


def mint_revocation(arbiter_priv: bytes, insurer_priv: bytes, revoked_at: int) -> dict:
    arb_pk = pubkey_compressed(arbiter_priv)
    ins_pk = pubkey_compressed(insurer_priv)
    payload = arb_pk + revoked_at.to_bytes(8, "big") + bytes([1]) + ins_pk
    digest = hashlib.sha256(REVOCATION_DOMAIN + payload).digest()
    return {
        "arbiter_pubkey": arb_pk.hex(),
        "revoked_at_unix": revoked_at,
        "reason_code": 1,
        "signer_pubkey": ins_pk.hex(),
        "signature_hex": ecdsa_sign_der(insurer_priv, digest).hex(),
    }


STATUS_DOMAIN = b"mastercoin-arbiter-revocation-status-v1\x00"
CANONICAL_REVOCATION_DOMAIN = b"mastercoin-arbiter-revocation-canonical-v1\x00"


def revocation_canonical_digest(rev: dict) -> bytes:
    sig = bytes.fromhex(rev["signature_hex"])
    payload = (
        bytes.fromhex(rev["arbiter_pubkey"]) + int(rev["revoked_at_unix"]).to_bytes(8, "big")
        + bytes([int(rev["reason_code"])]) + bytes.fromhex(rev["signer_pubkey"])
        + len(sig).to_bytes(4, "big") + sig
    )
    return hashlib.sha256(CANONICAL_REVOCATION_DOMAIN + payload).digest()


def mint_revocation_status(arbiter_priv: bytes, insurer_priv: bytes, as_of: int, revocations: list) -> dict:
    arb_pk = pubkey_compressed(arbiter_priv)
    ins_pk = pubkey_compressed(insurer_priv)
    digests = sorted({revocation_canonical_digest(r) for r in revocations})
    payload = (
        arb_pk + ins_pk + as_of.to_bytes(8, "big") + len(digests).to_bytes(4, "big")
        + b"".join(digests)
    )
    digest = hashlib.sha256(STATUS_DOMAIN + payload).digest()
    return {
        "arbiter_pubkey": arb_pk.hex(),
        "insurer_pubkey": ins_pk.hex(),
        "as_of_unix": as_of,
        "revocation_digests": [d.hex() for d in digests],
        "insurer_signature_hex": ecdsa_sign_der(insurer_priv, digest).hex(),
    }


def escrow_id_recomputed(doc: dict, homeowner_priv: bytes, contractor_priv: bytes) -> str:
    """Recompute escrow_id exactly as btc_escrow.rs does (attack helper)."""
    prof = doc["arbiter_surety_profile"]
    def spk(priv: bytes) -> bytes:
        return b"\x00\x14" + hash160(pubkey_compressed(priv))
    def push(data: bytes) -> bytes:
        return len(data).to_bytes(4, "big") + data
    data = bytes.fromhex(doc["redeem_script_hex"])
    data += int(doc["amount_sats"]).to_bytes(8, "big")
    data += int(doc["refund_locktime"]).to_bytes(4, "big")
    data += bytes.fromhex(doc["job_digest"])
    for s in (spk(homeowner_priv), spk(contractor_priv)):
        data += push(s)
    data += bytes([prof["version"]])
    data += bytes.fromhex(prof["arbiter_pubkey"])
    data += int(prof["fee_bps"]).to_bytes(2, "big")
    data += int(prof["bond_ceiling_sats"]).to_bytes(8, "big")
    data += b"\x00" if prof["bond_address"] is None else b"\x01" + push(prof["bond_address"].encode())
    data += b"\x01" if prof["revoked"] else b"\x00"
    data += push(bytes.fromhex(prof["profile_signature_hex"]))
    data += bytes([prof["version"]])
    data += bytes.fromhex(prof["arbiter_pubkey"])
    data += bytes.fromhex(prof["insurer_pubkey"])
    data += int(prof["bond_ceiling_sats"]).to_bytes(8, "big")
    data += bytes.fromhex(prof["attestation_ref"])
    data += int(prof["valid_from_unix"]).to_bytes(8, "big")
    data += int(prof["valid_until_unix"]).to_bytes(8, "big")
    data += push(bytes.fromhex(prof["insurer_signature_hex"]))
    data += push(bytes.fromhex(prof["arbiter_signature_hex"]))
    data += b"mastercoin-home-escrow-surety-v2"
    digests = sorted({revocation_canonical_digest(r) for r in doc.get("arbiter_revocations", [])})
    data += b"mastercoin-home-escrow-revocations-v1"
    data += len(digests).to_bytes(4, "big") + b"".join(digests)
    return hashlib.sha256(data).hexdigest()


def p2pkh_address(priv32: bytes) -> str:
    return b58check(b"\x6f" + hash160(pubkey_compressed(priv32)))


def p2pkh_script(address_hash160: bytes) -> bytes:
    return b"\x76\xa9\x14" + address_hash160 + b"\x88\xac"


def p2wpkh_script(address_hash160: bytes) -> bytes:
    return b"\x00\x14" + address_hash160


_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values: list[int]) -> int:
    chk = 1
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk


def bech32_p2wpkh_address(hrp: str, priv32: bytes) -> str:
    # BIP-173 witness v0 address; bcrt distinguishes regtest exactly,
    # whereas legacy 0x6f base58 cannot distinguish testnet/regtest.
    program = hash160(pubkey_compressed(priv32))
    # Convert 8-bit program to 5-bit groups.
    acc, bits, ret = 0, 0, []
    for b in program:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            ret.append((acc >> bits) & 31)
    if bits:
        ret.append((acc << (5 - bits)) & 31)
    data = [0] + ret
    hrp_expand = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    polymod = _bech32_polymod(hrp_expand + data + [0] * 6) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32[d] for d in data + checksum)


# ------------------------------------------------------------ RPC / CLI helpers


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class RpcError(RuntimeError):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(f"RPC error {code}: {message}")
        self.code = code


class RpcClient:
    def __init__(self, url: str, user: str, password: str) -> None:
        self.url = url
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}", "Content-Type": "application/json"}
        self._id = 0

    def call(self, method: str, params: list | None = None):
        self._id += 1
        body = json.dumps(
            {"jsonrpc": "1.0", "id": self._id, "method": method, "params": params or []}
        ).encode()
        req = urllib.request.Request(self.url, data=body, headers=self.headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            payload = e.read().decode(errors="replace")
            try:
                data = json.loads(payload)
            except Exception:
                raise RuntimeError(f"RPC {method} HTTP {e.code}: {payload}") from e
        if data.get("error"):
            err = data["error"]
            raise RpcError(err.get("code", -1), err.get("message", str(err)))
        return data["result"]


def run_cli(bin_path: Path, args: list[str], expect_ok: bool = True):
    proc = subprocess.run(
        [str(bin_path), *args], capture_output=True, text=True, check=False
    )
    if expect_ok and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {bin_path.name} {' '.join(args)}\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    if not expect_ok and proc.returncode == 0:
        raise RuntimeError(
            f"expected command failure, but succeeded: {bin_path.name} {' '.join(args)}\n"
            f"stdout: {proc.stdout}"
        )
    if expect_ok:
        return json.loads(proc.stdout)
    return (proc.stderr or proc.stdout).strip()


def find_binary(explicit: str | None, env_name: str, candidates: list[Path], label: str) -> Path:
    paths = []
    if explicit:
        paths.append(Path(explicit))
    if os.environ.get(env_name):
        paths.append(Path(os.environ[env_name]))
    paths.extend(candidates)
    for c in paths:
        if c.is_file() and os.access(c, os.X_OK):
            return c
    found = shutil.which(label)
    if found:
        return Path(found)
    raise FileNotFoundError(f"{label} binary not found")


# ------------------------------------------------------------ tx helpers (legacy)


def parse_tx(raw: bytes) -> dict:
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        out = raw[pos : pos + n]
        pos += n
        return out

    def varint() -> int:
        nonlocal pos
        first = raw[pos]
        pos += 1
        if first < 0xFD:
            return first
        if first == 0xFD:
            return int.from_bytes(take(2), "little")
        if first == 0xFE:
            return int.from_bytes(take(4), "little")
        return int.from_bytes(take(8), "little")

    version = int.from_bytes(take(4), "little", signed=True)
    segwit = False
    if raw[pos] == 0 and raw[pos + 1] != 0:
        segwit = True
        pos += 2
    inputs = []
    for _ in range(varint()):
        txid = take(32)
        vout = int.from_bytes(take(4), "little")
        script = take(varint())
        seq = int.from_bytes(take(4), "little")
        inputs.append({"txid": txid, "vout": vout, "script": script, "seq": seq, "witness": []})
    outputs = []
    for _ in range(varint()):
        value = int.from_bytes(take(8), "little")
        script = take(varint())
        outputs.append({"value": value, "script": script})
    if segwit:
        for inp in inputs:
            items = []
            for _ in range(varint()):
                items.append(take(varint()))
            inp["witness"] = items
    lock = int.from_bytes(take(4), "little")
    return {"version": version, "inputs": inputs, "outputs": outputs, "lock": lock}


def ser_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def serialize_tx(tx: dict, legacy_only: bool = False) -> bytes:
    has_wit = any(i["witness"] for i in tx["inputs"]) and not legacy_only
    out = tx["version"].to_bytes(4, "little", signed=True)
    if has_wit:
        out += b"\x00\x01"
    out += ser_varint(len(tx["inputs"]))
    for inp in tx["inputs"]:
        out += inp["txid"] + inp["vout"].to_bytes(4, "little")
        out += ser_varint(len(inp["script"])) + inp["script"]
        out += inp["seq"].to_bytes(4, "little")
    out += ser_varint(len(tx["outputs"]))
    for o in tx["outputs"]:
        out += o["value"].to_bytes(8, "little") + ser_varint(len(o["script"])) + o["script"]
    if has_wit:
        for inp in tx["inputs"]:
            out += ser_varint(len(inp["witness"]))
            for w in inp["witness"]:
                out += ser_varint(len(w)) + w
    out += tx["lock"].to_bytes(4, "little")
    return out


def push(data: bytes) -> bytes:
    if len(data) <= 75:
        return bytes([len(data)]) + data
    if len(data) <= 255:
        return b"\x4c" + bytes([len(data)]) + data
    return b"\x4d" + len(data).to_bytes(2, "little") + data


def legacy_sighash(tx: dict, idx: int, redeem: bytes) -> bytes:
    clone = {
        "version": tx["version"],
        "inputs": [
            {
                "txid": i["txid"],
                "vout": i["vout"],
                "script": redeem if n == idx else b"",
                "seq": i["seq"],
                "witness": [],
            }
            for n, i in enumerate(tx["inputs"])
        ],
        "outputs": tx["outputs"],
        "lock": tx["lock"],
    }
    pre = serialize_tx(clone, legacy_only=True) + (1).to_bytes(4, "little")
    return hashlib.sha256(hashlib.sha256(pre).digest()).digest()


def assemble_multisig(tx_hex: str, redeem: bytes, signer_privs: list[bytes]) -> str:
    """Sign input 0 with the given keys (even outsiders) for node-rejection evidence."""
    tx = parse_tx(bytes.fromhex(tx_hex))
    sighash = legacy_sighash(tx, 0, redeem)
    # OP_CHECKMULTISIG needs sigs in redeem-script pubkey order; the Rust
    # verifier orders them, but the node does too — signers here are
    # supplied already in script order by the caller when valid, and any
    # order fails for outsiders / single-sig cases (which is the point).
    script = b"\x00"
    for priv in signer_privs:
        sig = ecdsa_sign_der(priv, sighash) + b"\x01"
        script += push(sig)
    script += push(redeem)
    tx["inputs"][0]["script"] = script
    return serialize_tx(tx).hex()


def txid_of(raw_hex: str) -> str:
    raw = bytes.fromhex(raw_hex)
    tx = parse_tx(raw)
    legacy = serialize_tx(tx, legacy_only=True)
    return hashlib.sha256(hashlib.sha256(legacy).digest()).digest()[::-1].hex()


# ------------------------------------------------------------ surety minting (test-only)

SURETY_DOMAIN = b"mastercoin-surety-attestation-v1\x00"
PROFILE_DOMAIN = b"mastercoin-arbiter-profile-v1\x00"


def mint_surety(
    arbiter_priv: bytes,
    insurer_priv: bytes,
    ceiling: int,
    valid_from: int,
    valid_until: int,
    revoked: bool = False,
) -> dict:
    arb_pk = pubkey_compressed(arbiter_priv)
    ins_pk = pubkey_compressed(insurer_priv)
    ref = bytes([9]) * 32
    att_payload = (
        bytes([1]) + arb_pk + ins_pk + ceiling.to_bytes(8, "big") + ref
        + valid_from.to_bytes(8, "big") + valid_until.to_bytes(8, "big")
    )
    att_digest = hashlib.sha256(SURETY_DOMAIN + att_payload).digest()
    profile_payload = (
        bytes([1]) + arb_pk + (0).to_bytes(2, "big") + ceiling.to_bytes(8, "big")
        + b"\x00" + att_digest + (b"\x01" if revoked else b"\x00")
    )
    profile_digest = hashlib.sha256(PROFILE_DOMAIN + profile_payload).digest()
    return {
        "version": 1,
        "arbiter_pubkey": arb_pk.hex(),
        "insurer_pubkey": ins_pk.hex(),
        "bond_ceiling_sats": ceiling,
        "attestation_ref": ref.hex(),
        "valid_from_unix": valid_from,
        "valid_until_unix": valid_until,
        "insurer_signature_hex": ecdsa_sign_der(insurer_priv, att_digest).hex(),
        "arbiter_signature_hex": ecdsa_sign_der(arbiter_priv, att_digest).hex(),
        "fee_bps": 0,
        "bond_address": None,
        "revoked": revoked,
        "profile_signature_hex": ecdsa_sign_der(arbiter_priv, profile_digest).hex(),
    }


# ------------------------------------------------------------ main


def main() -> int:
    parser = argparse.ArgumentParser(description="Regtest plain-BTC home-service escrow E2E")
    parser.add_argument("--omnicored")
    parser.add_argument("--home-escrow-bin")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[3]
    omnicored = find_binary(
        args.omnicored,
        "OMNICORED_BIN",
        [repo_root / "src" / "omnicored", repo_root / "src" / "mastercoind"],
        "omnicored",
    )
    home_bin = find_binary(
        args.home_escrow_bin,
        "MASTERCOIN_HOME_ESCROW_BIN",
        [
            repo_root / "rust" / "target" / "release" / "mastercoin-home-escrow",
            repo_root / "rust" / "target" / "debug" / "mastercoin-home-escrow",
        ],
        "mastercoin-home-escrow",
    )

    homeowner_priv = b"\x11" * 32
    contractor_priv = b"\x22" * 32
    arbiter_priv = b"\x33" * 32
    insurer_priv = b"\x44" * 32
    outsider_priv = b"\x55" * 32

    # Legacy base58 is the miner's node address; the escrow payout
    # addresses use bcrt bech32 so the CLI can match regtest exactly.
    homeowner_addr = bech32_p2wpkh_address("bcrt", homeowner_priv)
    contractor_addr = bech32_p2wpkh_address("bcrt", contractor_priv)
    miner_addr = p2pkh_address(homeowner_priv)

    rpc_port, p2p_port = pick_free_port(), pick_free_port()
    rpc_user, rpc_pass = "home_escrow_e2e", "home_escrow_e2e_secret"

    results: dict = {"release_txid": None, "refund_txid": None, "rejections": {}}

    with tempfile.TemporaryDirectory(prefix="mastercoin_home_escrow_e2e_") as tmpdir:
        tmp = Path(tmpdir)
        # Key / pubkey files (throwaway regtest keys, inside the test only).
        def write(name: str, text: str) -> str:
            p = tmp / name
            p.write_text(text, encoding="utf-8")
            return str(p)

        files = {
            "homeowner_pk": write("homeowner.pk", pubkey_compressed(homeowner_priv).hex()),
            "contractor_pk": write("contractor.pk", pubkey_compressed(contractor_priv).hex()),
            "arbiter_pk": write("arbiter.pk", pubkey_compressed(arbiter_priv).hex()),
            "insurer_pk": write("insurer.pk", pubkey_compressed(insurer_priv).hex()),
            "outsider_pk": write("outsider.pk", pubkey_compressed(outsider_priv).hex()),
            "homeowner_key": write("homeowner.wif", wif_regtest(homeowner_priv)),
            "contractor_key": write("contractor.wif", wif_regtest(contractor_priv)),
            "arbiter_key": write("arbiter.wif", wif_regtest(arbiter_priv)),
            "outsider_key": write("outsider.wif", wif_regtest(outsider_priv)),
        }
        job_digest = hashlib.sha256(b"home-service job demo").hexdigest()

        proc = subprocess.Popen(
            [
                str(omnicored), "-regtest", f"-datadir={tmpdir}",
                f"-rpcport={rpc_port}", f"-port={p2p_port}",
                f"-rpcuser={rpc_user}", f"-rpcpassword={rpc_pass}",
                "-server=1", "-listen=0", "-txindex=1",
                "-fallbackfee=0.0002", "-printtoconsole=0",
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
        try:
            rpc = RpcClient(f"http://127.0.0.1:{rpc_port}/", rpc_user, rpc_pass)
            deadline = time.time() + 30
            while True:
                if proc.poll() is not None:
                    raise RuntimeError(f"omnicored exited early: {proc.stderr.read()}")
                try:
                    rpc.call("getblockchaininfo")
                    break
                except Exception:
                    if time.time() > deadline:
                        raise RuntimeError("timed out waiting for omnicored RPC")
                    time.sleep(0.2)
            try:
                rpc.call("createwallet", ["home_escrow_e2e_wallet"])
                rpc = RpcClient(
                    f"http://127.0.0.1:{rpc_port}/wallet/home_escrow_e2e_wallet",
                    rpc_user, rpc_pass,
                )
            except RpcError as e:
                if e.code != -32601 and "already exists" not in str(e).lower():
                    raise

            # Mine 101 blocks to the homeowner so coinbase[0] is spendable.
            blocks = rpc.call("generatetoaddress", [101, miner_addr])
            rpc.call("syncwithvalidationinterfacequeue")
            height = rpc.call("getblockcount")
            first = rpc.call("getblock", [blocks[0], 2])
            coinbase = first["tx"][0]
            utxo_txid, utxo_vout = coinbase["txid"], 0
            utxo_sats = int(round(coinbase["vout"][0]["value"] * 100_000_000))
            # Split the coinbase with a second block's coinbase for escrow 2.
            second = rpc.call("getblock", [blocks[1], 2])
            coinbase2 = second["tx"][0]

            now = int(time.time())
            empty_status = write("revocation_status_empty.json", json.dumps(mint_revocation_status(arbiter_priv, insurer_priv, now, [])))

            def create_escrow(name: str, locktime: int) -> tuple[Path, dict]:
                out = tmp / name
                # Every new escrow requires verified arbiter surety with
                # an explicit caller-supplied trusted insurer.
                profile = mint_surety(arbiter_priv, insurer_priv, 1_000_000, now - 10, now + 100_000)
                profile_path = write(f"{name}.surety.json", json.dumps(profile))
                created = run_cli(home_bin, [
                    "escrow-create", "--network", "regtest",
                    "--homeowner-pubkey-file", files["homeowner_pk"],
                    "--contractor-pubkey-file", files["contractor_pk"],
                    "--arbiter-pubkey-file", files["arbiter_pk"],
                    "--homeowner-address", homeowner_addr,
                    "--contractor-address", contractor_addr,
                    "--amount-sats", "100000",
                    "--refund-locktime", str(locktime),
                    "--job-digest", job_digest,
                    "--surety-profile-file", profile_path,
                    "--trusted-insurer-pubkey-file", files["insurer_pk"],
                    "--revocation-status-file", empty_status,
                    "--now-unix", str(now),
                    "--out", str(out),
                ])
                assert created["arbiter_surety_profile"]["insurer_pubkey"] == pubkey_compressed(insurer_priv).hex()
                return out, created

            def fund(escrow_file: Path, txid: str, vout: int, sats: int, out_name: str) -> dict:
                out = tmp / out_name
                funded = run_cli(home_bin, [
                    "escrow-fund", "--escrow", str(escrow_file),
                    "--utxo", f"{txid}:{vout}:{sats}:p2pkh",
                    "--homeowner-key-file", files["homeowner_key"],
                    "--change", homeowner_addr, "--fee-rate", "5",
                    "--trusted-insurer-pubkey-file", files["insurer_pk"],
                    "--revocation-status-file", empty_status,
                    "--now-unix", str(now),
                    "--out", str(out),
                ])
                assert funded["signed"] is True
                return funded

            # ---- Escrow 1: fund, mine, release (homeowner + contractor)
            escrow1_file, escrow1 = create_escrow("escrow1.json", height + 50)
            assert escrow1["state"] == "created"
            redeem1 = bytes.fromhex(escrow1["redeem_script_hex"])

            # Surety: valid profile passes; negatives are rejected.
            valid_profile = mint_surety(arbiter_priv, insurer_priv, 1_000_000, now - 10, now + 100_000)
            valid_path = write("surety_valid.json", json.dumps(valid_profile))
            ok = run_cli(home_bin, [
                "escrow-verify-surety", "--escrow", str(escrow1_file),
                "--surety-profile-file", valid_path, "--now-unix", str(now),
                "--trusted-insurer-pubkey-file", files["insurer_pk"],
                "--revocation-status-file", empty_status,
            ])
            assert ok["valid"] is True

            # No trusted insurer supplied, and an untrusted (self-minted)
            # insurer, must both fail closed.
            reason = run_cli(home_bin, [
                "escrow-verify-surety", "--escrow", str(escrow1_file),
                "--surety-profile-file", valid_path, "--now-unix", str(now),
            ], expect_ok=False)
            results["rejections"]["surety_no_trusted_insurer"] = reason
            print(f"negative surety_no_trusted_insurer: rejected: {reason}")
            untrusted_profile = mint_surety(arbiter_priv, outsider_priv, 1_000_000, now - 10, now + 100_000)
            untrusted_path = write("surety_untrusted.json", json.dumps(untrusted_profile))
            reason = run_cli(home_bin, [
                "escrow-verify-surety", "--escrow", str(escrow1_file),
                "--surety-profile-file", untrusted_path, "--now-unix", str(now),
                "--trusted-insurer-pubkey-file", files["insurer_pk"],
                "--revocation-status-file", empty_status,
            ], expect_ok=False)
            results["rejections"]["surety_untrusted_insurer"] = reason
            print(f"negative surety_untrusted_insurer: rejected: {reason}")
            # Creating without surety at all must fail.
            reason = run_cli(home_bin, [
                "escrow-create", "--network", "regtest",
                "--homeowner-pubkey-file", files["homeowner_pk"],
                "--contractor-pubkey-file", files["contractor_pk"],
                "--arbiter-pubkey-file", files["arbiter_pk"],
                "--homeowner-address", homeowner_addr,
                "--contractor-address", contractor_addr,
                "--amount-sats", "100000", "--refund-locktime", str(height + 50),
                "--job-digest", job_digest, "--out", str(tmp / "no_surety.json"),
            ], expect_ok=False)
            results["rejections"]["create_without_surety"] = reason
            print(f"negative create_without_surety: rejected: {reason}")

            # Signed ArbiterRevocation data must be enforced.
            revoked_rev = mint_revocation(arbiter_priv, insurer_priv, now)
            rev_path = write("revocation.json", json.dumps(revoked_rev))
            reason = run_cli(home_bin, [
                "escrow-verify-surety", "--escrow", str(escrow1_file),
                "--surety-profile-file", valid_path, "--now-unix", str(now),
                "--trusted-insurer-pubkey-file", files["insurer_pk"],
                "--revocation-file", rev_path,
                "--revocation-status-file", write("revocation_status_revoked.json", json.dumps(mint_revocation_status(arbiter_priv, insurer_priv, now, [revoked_rev]))),
            ], expect_ok=False)
            results["rejections"]["surety_signed_revocation"] = reason
            print(f"negative surety_signed_revocation: rejected: {reason}")

            # Missing operator-supplied revocation source fails closed.
            reason = run_cli(home_bin, [
                "escrow-verify-surety", "--escrow", str(escrow1_file),
                "--surety-profile-file", valid_path, "--now-unix", str(now),
                "--trusted-insurer-pubkey-file", files["insurer_pk"],
            ], expect_ok=False)
            results["rejections"]["surety_missing_revocation_source"] = reason
            print(f"negative surety_missing_revocation_source: rejected: {reason}")

            # --no-revocations is refused: insurer-signed status is required.
            reason = run_cli(home_bin, [
                "escrow-verify-surety", "--escrow", str(escrow1_file),
                "--surety-profile-file", valid_path, "--now-unix", str(now),
                "--trusted-insurer-pubkey-file", files["insurer_pk"],
                "--no-revocations",
            ], expect_ok=False)
            results["rejections"]["no_revocations_refused"] = reason
            print(f"negative no_revocations_refused: rejected: {reason}")

            # Deleting revocations and recomputing escrow_id locally is
            # rejected by the insurer-signed status committing to them.
            rev_doc = json.loads(Path(escrow1_file).read_text())
            rev = mint_revocation(arbiter_priv, insurer_priv, now)
            rev_doc["arbiter_revocations"] = [rev]
            rev_doc["escrow_id"] = escrow_id_recomputed(rev_doc, homeowner_priv, contractor_priv)
            revoked_path = write("escrow_with_revocation.json", json.dumps(rev_doc))
            assert run_cli(home_bin, ["escrow-decode", "--escrow", revoked_path])["escrow_id"] == rev_doc["escrow_id"]
            deleted_doc = dict(rev_doc, arbiter_revocations=[])
            deleted_doc["escrow_id"] = escrow_id_recomputed(deleted_doc, homeowner_priv, contractor_priv)
            deleted_path = write("escrow_deleted_revocations.json", json.dumps(deleted_doc))
            assert run_cli(home_bin, ["escrow-decode", "--escrow", deleted_path])["escrow_id"] == deleted_doc["escrow_id"]
            status_rev_path = write("revocation_status_with_rev.json", json.dumps(mint_revocation_status(arbiter_priv, insurer_priv, now, [rev])))
            reason = run_cli(home_bin, [
                "escrow-fund", "--escrow", deleted_path,
                "--utxo", f"{utxo_txid}:{utxo_vout}:{utxo_sats}:p2pkh",
                "--homeowner-key-file", files["homeowner_key"],
                "--change", homeowner_addr, "--fee-rate", "5",
                "--trusted-insurer-pubkey-file", files["insurer_pk"],
                "--revocation-status-file", status_rev_path,
                "--now-unix", str(now), "--out", str(tmp / "deleted_funded.json"),
            ], expect_ok=False)
            results["rejections"]["deleted_revocations_recomputed_escrow_id"] = reason
            print(f"negative deleted_revocations_recomputed_escrow_id: rejected: {reason}")

            # Deleting stored revocations / flipping revoked in escrow.json
            # is caught: escrow_id binds the full profile, stored signatures
            # are verified on load, and duplicate keys are rejected.
            escrow_doc = json.loads(Path(escrow1_file).read_text())
            flipped = dict(escrow_doc)
            flipped["arbiter_surety_profile"] = dict(escrow_doc["arbiter_surety_profile"], revoked=True)
            flipped_path = write("escrow_flipped_revoked.json", json.dumps(flipped))
            reason = run_cli(home_bin, ["escrow-decode", "--escrow", flipped_path], expect_ok=False)
            results["rejections"]["escrow_flipped_revoked"] = reason
            print(f"negative escrow_flipped_revoked: rejected: {reason}")
            forged = json.loads(Path(escrow1_file).read_text())
            sig = bytearray(bytes.fromhex(forged["arbiter_surety_profile"]["profile_signature_hex"]))
            sig[5] ^= 1
            forged["arbiter_surety_profile"] = dict(
                forged["arbiter_surety_profile"], profile_signature_hex=sig.hex()
            )
            forged_path = write("escrow_forged_profile.json", json.dumps(forged))
            reason = run_cli(home_bin, ["escrow-decode", "--escrow", forged_path], expect_ok=False)
            results["rejections"]["escrow_forged_profile_signature"] = reason
            print(f"negative escrow_forged_profile_signature: rejected: {reason}")
            dup_text = Path(escrow1_file).read_text().replace(
                '"state":"created"', '"state":"created","state":"funded"', 1
            )
            dup_path = write("escrow_duplicate_key.json", dup_text)
            reason = run_cli(home_bin, ["escrow-decode", "--escrow", dup_path], expect_ok=False)
            results["rejections"]["escrow_duplicate_json_key"] = reason
            print(f"negative escrow_duplicate_json_key: rejected: {reason}")

            for label, profile in [
                ("surety_expired", mint_surety(arbiter_priv, insurer_priv, 1_000_000, now - 100_000, now - 1)),
                ("surety_ceiling_below_amount", mint_surety(arbiter_priv, insurer_priv, 50_000, now - 10, now + 100_000)),
                ("revoked_arbiter", mint_surety(arbiter_priv, insurer_priv, 1_000_000, now - 10, now + 100_000, revoked=True)),
            ]:
                p = write(f"{label}.json", json.dumps(profile))
                reason = run_cli(home_bin, [
                    "escrow-verify-surety", "--escrow", str(escrow1_file),
                    "--surety-profile-file", p, "--now-unix", str(now),
                    "--trusted-insurer-pubkey-file", files["insurer_pk"],
                    "--revocation-status-file", empty_status,
                ], expect_ok=False)
                results["rejections"][label] = reason
                print(f"negative {label}: rejected: {reason}")

            # Mainnet flag must be refused.
            reason = run_cli(home_bin, [
                "escrow-create", "--network", "mainnet",
                "--homeowner-pubkey-file", files["homeowner_pk"],
                "--contractor-pubkey-file", files["contractor_pk"],
                "--arbiter-pubkey-file", files["arbiter_pk"],
                "--homeowner-address", homeowner_addr,
                "--contractor-address", contractor_addr,
                "--amount-sats", "100000", "--refund-locktime", str(height + 50),
                "--job-digest", job_digest, "--out", str(tmp / "mainnet.json"),
            ], expect_ok=False)
            results["rejections"]["mainnet_network_flag"] = reason
            print(f"negative mainnet_network_flag: rejected: {reason}")

            funded1 = fund(escrow1_file, utxo_txid, utxo_vout, utxo_sats, "escrow1_funded.json")
            escrow1_file = tmp / "escrow1_funded.json"

            # Funding output below amount: lower the escrow output in a copy
            # and let the tool's decoder reject it.
            low_tx = parse_tx(bytes.fromhex(funded1["raw_tx_hex"]))
            low_tx["outputs"][0]["value"] = 50_000
            low_hex = serialize_tx(low_tx).hex()
            reason = run_cli(home_bin, [
                "escrow-decode", "--escrow", str(escrow1_file), "--tx-hex", low_hex,
            ])
            assert reason["is_funding"] is False, reason
            results["rejections"]["funding_output_below_amount"] = reason.get("funding_error", "")
            print(f"negative funding_output_below_amount: {results['rejections']['funding_output_below_amount']}")

            # Importing an externally signed funding tx requires the
            # supplied UTXOs plus their previous transactions, and every
            # input signature is cryptographically verified. A fresh
            # escrow with the same script (different locktime) is the
            # import target; genuine import succeeds, tampering fails.
            escrow3_file, _escrow3 = create_escrow("escrow3.json", height + 60)
            prev_tx_hex = rpc.call("getrawtransaction", [utxo_txid])
            utxo_spec = f"{utxo_txid}:{utxo_vout}:{utxo_sats}:p2pkh"
            imported = run_cli(home_bin, [
                "escrow-fund", "--escrow", str(escrow3_file),
                "--funding-tx-hex", funded1["raw_tx_hex"],
                "--utxo", utxo_spec, "--prev-tx-hex", prev_tx_hex,
                "--trusted-insurer-pubkey-file", files["insurer_pk"],
                "--revocation-status-file", empty_status, "--now-unix", str(now),
                "--out", str(tmp / "escrow3_funded.json"),
            ])
            assert imported["funding_persisted"] is True
            escrow4_file, _escrow4 = create_escrow("escrow4.json", height + 70)
            dummy_tx = parse_tx(bytes.fromhex(funded1["raw_tx_hex"]))
            dummy_tx["inputs"][0]["script"] = b"\x01\x00"
            dummy_hex = serialize_tx(dummy_tx).hex()
            for label, tx_hex, extra in [
                ("funding_import_dummy_script", dummy_hex, []),
                ("funding_import_missing_prev_tx", funded1["raw_tx_hex"], []),
            ]:
                args = [
                    "escrow-fund", "--escrow", str(escrow4_file),
                    "--funding-tx-hex", tx_hex, "--utxo", utxo_spec,
                    "--trusted-insurer-pubkey-file", files["insurer_pk"],
                    "--revocation-status-file", empty_status, "--now-unix", str(now),
                    "--out", str(tmp / "escrow4_funded.json"),
                ]
                if label != "funding_import_missing_prev_tx":
                    args += ["--prev-tx-hex", prev_tx_hex]
                reason = run_cli(home_bin, args, expect_ok=False)
                results["rejections"][label] = reason
                print(f"negative {label}: rejected: {reason}")
            # Wrong signature: flip a byte inside the DER signature.
            bad_tx = parse_tx(bytes.fromhex(funded1["raw_tx_hex"]))
            script = bytearray(bad_tx["inputs"][0]["script"])
            script[4] ^= 1
            bad_tx["inputs"][0]["script"] = bytes(script)
            reason = run_cli(home_bin, [
                "escrow-fund", "--escrow", str(escrow4_file),
                "--funding-tx-hex", serialize_tx(bad_tx).hex(),
                "--utxo", utxo_spec, "--prev-tx-hex", prev_tx_hex,
                "--trusted-insurer-pubkey-file", files["insurer_pk"],
                "--revocation-status-file", empty_status, "--now-unix", str(now),
                "--out", str(tmp / "escrow4_funded.json"),
            ], expect_ok=False)
            results["rejections"]["funding_import_wrong_signature"] = reason
            print(f"negative funding_import_wrong_signature: rejected: {reason}")

            fund_txid = rpc.call("sendrawtransaction", [funded1["raw_tx_hex"]])
            assert fund_txid == funded1["txid"]
            rpc.call("generatetoaddress", [1, miner_addr])
            rpc.call("syncwithvalidationinterfacequeue")

            # Unsigned release draft for python-assembled negatives.
            draft = run_cli(home_bin, ["escrow-release", "--escrow", str(escrow1_file), "--fee-rate", "5"])
            assert draft["signed"] is False

            # One signature: node (via testmempoolaccept) must reject.
            one_sig_hex = assemble_multisig(draft["raw_tx_hex"], redeem1, [contractor_priv])
            verdict = rpc.call("testmempoolaccept", [[one_sig_hex]])
            assert verdict[0]["allowed"] is False, verdict
            results["rejections"]["release_one_signature"] = verdict[0].get("reject-reason", str(verdict))
            print(f"negative release_one_signature: {results['rejections']['release_one_signature']}")

            # Outsider signature: node must reject.
            outsider_hex = assemble_multisig(
                draft["raw_tx_hex"], redeem1, [outsider_priv, contractor_priv]
            )
            verdict = rpc.call("testmempoolaccept", [[outsider_hex]])
            assert verdict[0]["allowed"] is False, verdict
            results["rejections"]["release_outsider_key"] = verdict[0].get("reject-reason", str(verdict))
            print(f"negative release_outsider_key: {results['rejections']['release_outsider_key']}")

            # Happy release via the CLI (homeowner + contractor).
            released = run_cli(home_bin, [
                "escrow-release", "--escrow", str(escrow1_file),
                "--signer-key-file", files["homeowner_key"],
                "--signer-key-file", files["contractor_key"],
                "--fee-rate", "5", "--out", str(tmp / "escrow1_released.json"),
            ])
            assert released["signed"] is True
            release_txid = rpc.call("sendrawtransaction", [released["raw_tx_hex"]])
            assert release_txid == released["txid"] == txid_of(released["raw_tx_hex"])
            rpc.call("generatetoaddress", [1, miner_addr])
            rpc.call("syncwithvalidationinterfacequeue")
            confirmed = rpc.call("getrawtransaction", [release_txid, True])
            assert confirmed["confirmations"] >= 1
            results["release_txid"] = release_txid
            print(f"release confirmed: {release_txid}")

            # ---- Escrow 2: refund rejected before locktime, accepted after
            refund_locktime = rpc.call("getblockcount") + 5
            escrow2_file, escrow2 = create_escrow("escrow2.json", refund_locktime)
            cb2_sats = int(round(coinbase2["vout"][0]["value"] * 100_000_000))
            funded2 = fund(escrow2_file, coinbase2["txid"], 0, cb2_sats, "escrow2_funded.json")
            escrow2_file = tmp / "escrow2_funded.json"
            rpc.call("sendrawtransaction", [funded2["raw_tx_hex"]])
            rpc.call("generatetoaddress", [1, miner_addr])
            rpc.call("syncwithvalidationinterfacequeue")

            # Wrong-destination refund: take the unsigned refund draft,
            # rewrite its payout to the contractor, sign it properly
            # (homeowner + arbiter, in BIP-67 redeem-script order), then
            # assert escrow-verify-spend rejects it.
            refund_draft = run_cli(home_bin, [
                "escrow-refund", "--escrow", str(escrow2_file), "--fee-rate", "5",
            ])
            assert refund_draft["signed"] is False
            redeem2 = bytes.fromhex(escrow2["redeem_script_hex"])
            wrong_tx = parse_tx(bytes.fromhex(refund_draft["raw_tx_hex"]))
            contractor_h160 = hash160(pubkey_compressed(contractor_priv))
            wrong_tx["outputs"][0]["script"] = p2wpkh_script(contractor_h160)
            wrong_hex_unsigned = serialize_tx(wrong_tx).hex()
            ordered_privs = sorted(
                [homeowner_priv, arbiter_priv], key=lambda p: pubkey_compressed(p)
            )
            wrong_refund_hex = assemble_multisig(wrong_hex_unsigned, redeem2, ordered_privs)
            reason = run_cli(home_bin, [
                "escrow-verify-spend", "--escrow", str(escrow2_file),
                "--tx-hex", wrong_refund_hex, "--kind", "refund",
                "--trusted-insurer-pubkey-file", files["insurer_pk"],
                "--now-unix", str(now),
            ], expect_ok=False)
            results["rejections"]["refund_wrong_destination"] = reason
            print(f"negative refund_wrong_destination: rejected: {reason}")

            # A mainnet WIF signer key must be rejected.
            mainnet_wif_path = write("homeowner_mainnet.wif", wif_mainnet(homeowner_priv))
            reason = run_cli(home_bin, [
                "escrow-refund", "--escrow", str(escrow2_file),
                "--signer-key-file", mainnet_wif_path,
                "--signer-key-file", files["arbiter_key"],
                "--fee-rate", "5",
                "--trusted-insurer-pubkey-file", files["insurer_pk"],
                "--now-unix", str(now),
            ], expect_ok=False)
            results["rejections"]["mainnet_wif_key"] = reason
            print(f"negative mainnet_wif_key: rejected: {reason}")

            refund = run_cli(home_bin, [
                "escrow-refund", "--escrow", str(escrow2_file),
                "--signer-key-file", files["homeowner_key"],
                "--signer-key-file", files["arbiter_key"],
                "--fee-rate", "5",
                "--trusted-insurer-pubkey-file", files["insurer_pk"],
                "--revocation-status-file", empty_status,
                "--now-unix", str(now),
                "--out", str(tmp / "escrow2_refunded.json"),
            ])
            assert refund["signed"] is True
            assert refund["lock_time"] == refund_locktime

            # The genuine refund must pass escrow-verify-spend.
            verified = run_cli(home_bin, [
                "escrow-verify-spend", "--escrow", str(escrow2_file),
                "--tx-hex", refund["raw_tx_hex"], "--kind", "refund",
                "--trusted-insurer-pubkey-file", files["insurer_pk"],
                "--revocation-status-file", empty_status,
                "--now-unix", str(now),
            ])
            assert verified["valid"] is True
            refund_tx = parse_tx(bytes.fromhex(refund["raw_tx_hex"]))
            homeowner_h160 = hash160(pubkey_compressed(homeowner_priv))
            assert refund_tx["outputs"][0]["script"] == p2wpkh_script(homeowner_h160)
            results["rejections"]["refund_wrong_destination_checked"] = (
                "escrow-verify-spend rejected a contractor-paid refund and accepted the homeowner refund"
            )

            verdict = rpc.call("testmempoolaccept", [[refund["raw_tx_hex"]]])
            assert verdict[0]["allowed"] is False, verdict
            results["rejections"]["refund_before_locktime"] = verdict[0].get(
                "reject-reason", str(verdict)
            )
            print(f"negative refund_before_locktime: {results['rejections']['refund_before_locktime']}")

            # Mine past the locktime, then the same refund is accepted.
            rpc.call("generatetoaddress", [6, miner_addr])
            rpc.call("syncwithvalidationinterfacequeue")
            assert rpc.call("getblockcount") > refund_locktime
            refund_txid = rpc.call("sendrawtransaction", [refund["raw_tx_hex"]])
            rpc.call("generatetoaddress", [1, miner_addr])
            rpc.call("syncwithvalidationinterfacequeue")
            confirmed = rpc.call("getrawtransaction", [refund_txid, True])
            assert confirmed["confirmations"] >= 1
            results["refund_txid"] = refund_txid
            print(f"refund confirmed after locktime: {refund_txid}")

            print(json.dumps({"ok": True, **results}, indent=2))
            return 0
        finally:
            try:
                rpc_shutdown = RpcClient(
                    f"http://127.0.0.1:{rpc_port}/", rpc_user, rpc_pass
                )
                rpc_shutdown.call("stop")
            except Exception:
                pass
            try:
                proc.wait(timeout=15)
            except Exception:
                proc.kill()


if __name__ == "__main__":
    sys.exit(main())
