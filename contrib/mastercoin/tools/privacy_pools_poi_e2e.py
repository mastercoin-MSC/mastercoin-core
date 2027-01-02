#!/usr/bin/env python3
"""End-to-end verification and latency benchmark for Mastercoin Privacy Pools / PoI.

Exercises the compiled `mastercoin-private-sender` CLI (and optionally
`mastercoin-issuer poi-check` when available) across six scenarios in an
isolated temporary directory using only Python 3 standard library modules:

  1. ASP Setup (0600 WIF keygen + overwrite refusal, clean & tainted shields,
     MCPT wire decoding, manifest creation & verification)
  2. Honest Direct Exit (clean exit against ASP manifest containing tainted
     sibling deposits, desk verification via binary file and hex wire)
  3. Bad-Apple Isolation & Replay Attack (tainted POI exit refused, L1
     permissionless exit succeeds, spoofed PoI replaying real STARK refused)
  4. Multi-Hop Unlinkable Renewal + Partial-Unshield Change (T1 transfer with
     PoI -> ASP epoch 2 admission -> replay admission refused -> Bob imports
     packet & exits with single STARK PoI -> partial unshield change admitted
     into epoch 3 & withdrawn)
  5. CLI Adversarial Tamper Matrix (expired/future clock, wrong ASP pubkey,
     mutated bound_account/delta_amount, tampered manifest, --shield + ASP,
     --network mainnet -> all fail closed)
  6. Optional `mastercoin-issuer poi-check` Cross-Binary Verification (runs
     when binary exists and advertises `poi-check`; otherwise skips cleanly)
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import errno
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Sequence, Tuple

# Wire constants matching `rust/crates/mastercoin-consensus-ffi/src/wire.rs`
# and `rust/crates/mastercoin-ledger-core/src/types.rs`.
WIRE_MAGIC = b"MCPT"
WIRE_VERSION = 1
WIRE_FIXED_MIN = 4 + 1 + 1 + 4 + 1 + 8 + 1 + 32 + 64 + 64 + 1  # 181 bytes
MAX_ENCRYPTED_MEMO_BYTES = 512
MAX_STARK_PROOF_BYTES = 262_144

NETWORK_TAGS: Dict[int, str] = {
    0x00: "mainnet",
    0x01: "testnet",
    0x02: "signet",
    0x03: "regtest",
}
NETWORK_TO_TAG: Dict[str, int] = {v: k for k, v in NETWORK_TAGS.items()}

MODE_TAGS: Dict[int, str] = {
    0x00: "transfer",
    0x01: "shield",
    0x02: "unshield",
}
MODE_TO_TAG: Dict[str, int] = {v: k for k, v in MODE_TAGS.items()}

# WAL record tag matching `rust/crates/mastercoin-ledger-core/src/wal.rs`.
TAG_PRIVATE_TRANSFER_APPLIED = 0x09

# Default Signet mUSD property ID.
DEFAULT_ASSET_MUSD = 2_147_483_651

# secp256k1 domain parameters for generating valid compressed test pubkeys.
_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP_G = (_SECP_GX, _SECP_GY)


def _ec_add(
    p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]
) -> Optional[Tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _SECP_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, -1, _SECP_P)) % _SECP_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, _SECP_P)) % _SECP_P
    x3 = (lam * lam - x1 - x2) % _SECP_P
    y3 = (lam * (x1 - x3) - y1) % _SECP_P
    return (x3, y3)


def generate_compressed_pubkey_hex() -> str:
    """Return a random curve-valid 33-byte compressed secp256k1 pubkey (hex)."""
    k = secrets.randbelow(_SECP_N - 1) + 1
    result: Optional[Tuple[int, int]] = None
    addend: Optional[Tuple[int, int]] = _SECP_G
    while k:
        if k & 1:
            result = _ec_add(result, addend)
        addend = _ec_add(addend, addend)
        k >>= 1
    if result is None:
        raise RuntimeError("secp256k1 scalar multiplication produced point at infinity")
    x, y = result
    prefix = 0x02 if (y % 2 == 0) else 0x03
    return (bytes([prefix]) + x.to_bytes(32, "big")).hex()


@dataclass(frozen=True)
class ShieldAuth:
    from_pubkey: bytes  # 33 bytes
    nonce: int
    signature: bytes  # 64 bytes


@dataclass(frozen=True)
class McptWire:
    network: str
    network_tag: int
    asset: int
    mode: str
    mode_tag: int
    delta_amount: int
    bound_account: Optional[bytes]  # 33 bytes if present
    merkle_root: bytes  # 32 bytes
    nullifiers: Tuple[bytes, bytes]  # 2 x 32 bytes
    new_commitments: Tuple[bytes, bytes]  # 2 x 32 bytes
    shield_auth: Optional[ShieldAuth]
    encrypted_memos: bytes
    stark_proof: bytes


class _Reader:
    def __init__(self, buf: bytes) -> None:
        self.buf = buf
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.buf):
            raise ValueError(f"truncated MCPT wire at offset {self.pos} (need {n} bytes)")
        chunk = self.buf[self.pos : self.pos + n]
        self.pos += n
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16_be(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32_be(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64_be(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]


def parse_mcpt_wire(raw: bytes) -> McptWire:
    """Strictly decode a binary `MCPT` v1 wire matching `wire.rs`."""
    if len(raw) < WIRE_FIXED_MIN + 2 + 4:
        raise ValueError(f"MCPT wire too short: {len(raw)} bytes")
    r = _Reader(raw)
    magic = r.take(4)
    if magic != WIRE_MAGIC:
        raise ValueError(f"bad MCPT magic: {magic!r}")
    version = r.u8()
    if version != WIRE_VERSION:
        raise ValueError(f"unsupported MCPT version: {version}")
    network_tag = r.u8()
    network = NETWORK_TAGS.get(network_tag)
    if network is None:
        raise ValueError(f"unknown network tag: {network_tag}")
    asset = r.u32_be()
    mode_tag = r.u8()
    mode = MODE_TAGS.get(mode_tag)
    if mode is None:
        raise ValueError(f"unknown mode tag: {mode_tag}")
    delta_amount = r.u64_be()
    bound_flag = r.u8()
    if bound_flag == 0:
        bound_account: Optional[bytes] = None
    elif bound_flag == 1:
        bound_account = r.take(33)
    else:
        raise ValueError(f"invalid bound_flag: {bound_flag}")
    merkle_root = r.take(32)
    nullifiers = (r.take(32), r.take(32))
    new_commitments = (r.take(32), r.take(32))
    shield_flag = r.u8()
    if shield_flag == 0:
        shield_auth: Optional[ShieldAuth] = None
    elif shield_flag == 1:
        from_pk = r.take(33)
        nonce = r.u64_be()
        sig = r.take(64)
        shield_auth = ShieldAuth(from_pubkey=from_pk, nonce=nonce, signature=sig)
    else:
        raise ValueError(f"invalid shield_flag: {shield_flag}")
    memo_len = r.u16_be()
    if memo_len > MAX_ENCRYPTED_MEMO_BYTES:
        raise ValueError(f"memo_len {memo_len} exceeds cap {MAX_ENCRYPTED_MEMO_BYTES}")
    encrypted_memos = r.take(memo_len)
    proof_len = r.u32_be()
    if proof_len > MAX_STARK_PROOF_BYTES:
        raise ValueError(f"proof_len {proof_len} exceeds cap {MAX_STARK_PROOF_BYTES}")
    stark_proof = r.take(proof_len)
    if r.pos != len(raw):
        raise ValueError(f"trailing bytes after MCPT wire: {len(raw) - r.pos}")
    return McptWire(
        network=network,
        network_tag=network_tag,
        asset=asset,
        mode=mode,
        mode_tag=mode_tag,
        delta_amount=delta_amount,
        bound_account=bound_account,
        merkle_root=merkle_root,
        nullifiers=nullifiers,
        new_commitments=new_commitments,
        shield_auth=shield_auth,
        encrypted_memos=encrypted_memos,
        stark_proof=stark_proof,
    )


def fnv1a32(data: bytes) -> int:
    h = 0x811C9DC5
    for b in data:
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def build_pool_wal(wires: Sequence[McptWire]) -> bytes:
    """Build a framed `WalRecord::PrivateTransferApplied` WAL from MCPT wires.

    Used strictly with `mastercoin-private-sender pq-shielded-sync` so wallets
    synchronize against a shared global L1 pool tree without mutating wallet
    files directly.
    """
    out = bytearray()
    rolling_root = b"\x00" * 32
    for w in wires:
        if w.bound_account is not None:
            if len(w.bound_account) != 33:
                raise ValueError("bound_account must be 33 bytes")
            bound_encoded = b"\x01" + w.bound_account
        else:
            bound_encoded = b"\x00" + (b"\x00" * 33)

        if w.shield_auth is not None:
            nonce_encoded = b"\x01" + struct.pack(">Q", w.shield_auth.nonce)
        else:
            nonce_encoded = b"\x00" + struct.pack(">Q", 0)

        new_root = hashlib.sha256(
            rolling_root + w.new_commitments[0] + w.new_commitments[1]
        ).digest()
        rolling_root = new_root
        proof_sha256 = hashlib.sha256(w.stark_proof).digest()

        payload = bytearray()
        payload.append(TAG_PRIVATE_TRANSFER_APPLIED)  # domain byte repeats tag
        payload.extend(struct.pack(">I", w.asset))
        payload.append(w.mode_tag)
        payload.extend(struct.pack(">Q", w.delta_amount))
        payload.extend(bound_encoded)
        payload.extend(w.merkle_root)
        payload.extend(w.nullifiers[0])
        payload.extend(w.nullifiers[1])
        payload.extend(w.new_commitments[0])
        payload.extend(w.new_commitments[1])
        payload.extend(nonce_encoded)
        payload.extend(new_root)
        payload.extend(proof_sha256)

        tag_payload = bytes([TAG_PRIVATE_TRANSFER_APPLIED]) + bytes(payload)
        checksum = fnv1a32(tag_payload)
        out.extend(struct.pack(">I", len(tag_payload)))
        out.extend(tag_payload)
        out.extend(struct.pack(">I", checksum))
    return bytes(out)


def parse_kv_output(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for token in text.replace("\n", " ").split():
        if "=" in token:
            k, v = token.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def first_line(text: str, limit: int = 160) -> str:
    line = (text or "").strip().splitlines()
    if not line:
        return "<no output>"
    msg = line[0].strip()
    return msg if len(msg) <= limit else msg[: limit - 3] + "..."


@dataclass
class StepMetric:
    scenario: str
    step: str
    status: str  # PASS | FAIL | SKIP
    elapsed_ms: float
    size_info: str = "-"
    note: str = ""


class Harness:
    def __init__(self, sender_bin: Path, issuer_bin: Optional[Path]) -> None:
        self.sender_bin = sender_bin
        self.issuer_bin = issuer_bin
        self.metrics: List[StepMetric] = []

    def record(
        self,
        scenario: str,
        step: str,
        status: str,
        elapsed_ms: float,
        size_info: str = "-",
        note: str = "",
    ) -> None:
        m = StepMetric(scenario, step, status, elapsed_ms, size_info, note)
        self.metrics.append(m)
        extra = f" | {size_info}" if size_info != "-" else ""
        tail = f" | {note}" if note else ""
        print(f"  [{status:4s}] {scenario}: {step} ({elapsed_ms:7.1f} ms{extra}{tail})")

    def run_cmd(
        self,
        binary: Path,
        args: Sequence[str],
        expect_ok: bool = True,
    ) -> Tuple[subprocess.CompletedProcess[str], float]:
        t0 = time.perf_counter()
        proc = subprocess.run(
            [str(binary), *args],
            capture_output=True,
            text=True,
            check=False,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if expect_ok and proc.returncode != 0:
            raise AssertionError(
                f"command failed (rc={proc.returncode}): {binary.name} {' '.join(args[:3])}\n"
                f"stdout: {proc.stdout.strip()}\n"
                f"stderr: {proc.stderr.strip()}"
            )
        if not expect_ok and proc.returncode == 0:
            raise AssertionError(
                f"command unexpectedly succeeded: {binary.name} {' '.join(args[:3])}\n"
                f"stdout: {proc.stdout.strip()}\n"
                f"stderr: {proc.stderr.strip()}"
            )
        return proc, elapsed_ms

    def run_sender(
        self, args: Sequence[str], expect_ok: bool = True
    ) -> Tuple[subprocess.CompletedProcess[str], float]:
        return self.run_cmd(self.sender_bin, args, expect_ok=expect_ok)

    def print_summary(self) -> None:
        passed = sum(1 for m in self.metrics if m.status == "PASS")
        failed = sum(1 for m in self.metrics if m.status == "FAIL")
        skipped = sum(1 for m in self.metrics if m.status == "SKIP")
        total_ms = sum(m.elapsed_ms for m in self.metrics)
        print("\n=== Summary ===")
        print(f"Total steps: {len(self.metrics)} | PASS={passed} | FAIL={failed} | SKIP={skipped} | Elapsed={total_ms:.1f} ms")


def sync_wallet(
    h: Harness,
    scenario: str,
    label: str,
    wallet_path: Path,
    wal_path: Path,
    expected_leaves: int,
) -> None:
    proc, ms = h.run_sender(
        ["pq-shielded-sync", "--wallet", str(wallet_path), "--wal", str(wal_path)]
    )
    kv = parse_kv_output(proc.stdout)
    got_leaves = int(kv.get("leaves", "-1"))
    assert got_leaves == expected_leaves, f"{label}: expected {expected_leaves} leaves, got {got_leaves}"
    h.record(
        scenario,
        f"sync {label}",
        "PASS",
        ms,
        f"wal={wal_path.stat().st_size}B",
        f"leaves={got_leaves} unspent={kv.get('unspent_notes', '?')}",
    )


def format_wire_sizes(wire_path: Path, wire: McptWire, poi_path: Optional[Path] = None) -> str:
    parts = [f"wire={wire_path.stat().st_size}B", f"onchain_stark={len(wire.stark_proof)}B"]
    if poi_path is not None and poi_path.exists():
        poi_obj = json.loads(poi_path.read_text(encoding="utf-8"))
        poi_proof_bytes = len(bytes.fromhex(poi_obj["poi_stark_proof"]))
        parts.append(f"poi_json={poi_path.stat().st_size}B")
        parts.append(f"poi_stark={poi_proof_bytes}B")
    return " ".join(parts)


def resolve_default_bin(repo_root: Path, name: str) -> Optional[Path]:
    candidate = repo_root / "rust" / "target" / "release" / name
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return candidate
    found = shutil.which(name)
    if found:
        return Path(found)
    return None


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="E2E verification and latency benchmark for Mastercoin Privacy Pools / PoI."
    )
    repo_root = Path(__file__).resolve().parents[3]
    parser.add_argument(
        "--sender-bin",
        type=Path,
        default=None,
        help="Path to mastercoin-private-sender binary (default: auto-detect rust/target/release/mastercoin-private-sender)",
    )
    parser.add_argument(
        "--issuer-bin",
        type=Path,
        default=None,
        help="Path to mastercoin-issuer binary (default: auto-detect rust/target/release/mastercoin-issuer)",
    )
    parser.add_argument(
        "--network",
        choices=("signet", "regtest", "testnet"),
        default="signet",
        help="Non-mainnet network to test (default: signet)",
    )
    parser.add_argument(
        "--asset",
        type=int,
        default=DEFAULT_ASSET_MUSD,
        help=f"Property ID to test (default: {DEFAULT_ASSET_MUSD} mUSD)",
    )
    args = parser.parse_args(argv)

    sender_bin = args.sender_bin or resolve_default_bin(repo_root, "mastercoin-private-sender")
    if sender_bin is None or not sender_bin.is_file() or not os.access(sender_bin, os.X_OK):
        print(
            "error: mastercoin-private-sender binary not found; build with "
            "`cargo build --release --manifest-path rust/Cargo.toml --bin mastercoin-private-sender` "
            "or pass --sender-bin",
            file=sys.stderr,
        )
        return 1

    issuer_bin = args.issuer_bin
    if issuer_bin is None:
        issuer_bin = resolve_default_bin(repo_root, "mastercoin-issuer")

    net = args.network
    asset = args.asset
    asset_s = str(asset)
    t0 = 1_767_300_000
    t_now = 1_767_300_100
    t_exp = 1_767_386_400
    t_exp2 = 1_767_390_000
    t_exp3 = 1_767_395_000
    desk_pk33 = generate_compressed_pubkey_hex()
    alt_desk_pk33 = generate_compressed_pubkey_hex()
    hacker_exit_pk33 = generate_compressed_pubkey_hex()

    print("Mastercoin Privacy Pools / PoI E2E & Latency Benchmark")
    print(f"  sender_bin: {sender_bin}")
    print(f"  issuer_bin: {issuer_bin if issuer_bin else '<not found>'}")
    print(f"  network:    {net} | asset: {asset_s}")

    h = Harness(sender_bin=sender_bin, issuer_bin=issuer_bin)
    try:
        with tempfile.TemporaryDirectory(prefix="mc-privacy-pools-e2e-") as td:
            d = Path(td)
            asp_wif = d / "asp.wif"
            wrong_asp_wif = d / "wrong_asp.wif"
            asp_v1 = d / "asp_v1.json"
            asp_v2 = d / "asp_v2.json"
            asp_v3 = d / "asp_v3.json"
            clean_cms_file = d / "clean_cms.txt"
            utxos_file = d / "utxos.txt"
            utxos_file.write_text(f"{1:064x}:0:600000\n", encoding="utf-8")

            alice_w = d / "alice.wallet"
            alice_direct_w = d / "alice_direct_exit.wallet"
            bob_w = d / "bob.wallet"
            hacker_w = d / "hacker.wallet"
            pool_wal = d / "pool.wal"

            # ================================================================
            # Scenario 1: ASP Setup
            # ================================================================
            print("\n--- Scenario 1: ASP Setup ---")
            proc, ms = h.run_sender(["pq-asp-keygen", "--network", net, "--out-wif", str(asp_wif)])
            assert asp_wif.is_file(), "asp.wif was not created"
            if os.name == "posix":
                mode = stat.S_IMODE(asp_wif.stat().st_mode)
                assert mode == 0o600, f"expected asp.wif mode 0o600, got {oct(mode)}"
            asp_pk_hex = parse_kv_output(proc.stdout)["asp_pubkey_xonly"]
            assert len(asp_pk_hex) == 64
            h.record(
                "S1",
                "pq-asp-keygen (0o600)",
                "PASS",
                ms,
                f"wif={asp_wif.stat().st_size}B",
                f"mode={oct(stat.S_IMODE(asp_wif.stat().st_mode)) if os.name == 'posix' else 'n/a'}",
            )

            proc, ms = h.run_sender(
                ["pq-asp-keygen", "--network", net, "--out-wif", str(asp_wif)],
                expect_ok=False,
            )
            h.record("S1", "pq-asp-keygen overwrite refusal", "PASS", ms, note=first_line(proc.stderr))

            proc, ms = h.run_sender(["pq-shielded-keygen", "--network", net, "--wallet", str(alice_w)])
            h.record("S1", "alice wallet keygen", "PASS", ms, f"wallet={alice_w.stat().st_size}B")

            proc, ms = h.run_sender(["pq-shielded-keygen", "--network", net, "--wallet", str(bob_w)])
            bob_priv = parse_kv_output(proc.stdout)["private_address"]
            h.record("S1", "bob wallet keygen", "PASS", ms, f"wallet={bob_w.stat().st_size}B")

            proc, ms = h.run_sender(["pq-shielded-keygen", "--network", net, "--wallet", str(hacker_w)])
            h.record("S1", "hacker wallet keygen", "PASS", ms, f"wallet={hacker_w.stat().st_size}B")

            # Alice shields clean 100,000 mUSD.
            alice_shield_wire_path = d / "alice_shield.mcpt"
            alice_shield_tx_path = d / "alice_shield.tx"
            proc, ms = h.run_sender(
                [
                    "pq-shielded-send",
                    "--wallet", str(alice_w),
                    "--network", net,
                    "--asset", asset_s,
                    "--amount", "100000",
                    "--shield",
                    "--utxos", str(utxos_file),
                    "--out-wire", str(alice_shield_wire_path),
                    "--out-tx", str(alice_shield_tx_path),
                ]
            )
            alice_shield_wire = parse_mcpt_wire(alice_shield_wire_path.read_bytes())
            assert alice_shield_wire.network == net
            assert alice_shield_wire.mode == "shield"
            assert alice_shield_wire.asset == asset
            assert alice_shield_wire.delta_amount == 100_000
            assert alice_shield_wire.shield_auth is not None
            cm_a = alice_shield_wire.new_commitments[0]
            h.record(
                "S1",
                "alice shield clean mUSD (100000)",
                "PASS",
                ms,
                format_wire_sizes(alice_shield_wire_path, alice_shield_wire),
                f"cm_A={cm_a.hex()[:16]}...",
            )

            # Sync Hacker with Alice's shield so Hacker shields into the live global pool.
            pool_wires: List[McptWire] = [alice_shield_wire]
            pool_wal.write_bytes(build_pool_wal(pool_wires))
            sync_wallet(h, "S1", "hacker (pre-shield)", hacker_w, pool_wal, expected_leaves=2)

            # Hacker shields tainted 100,000 mUSD.
            hacker_shield_wire_path = d / "hacker_shield.mcpt"
            hacker_shield_tx_path = d / "hacker_shield.tx"
            proc, ms = h.run_sender(
                [
                    "pq-shielded-send",
                    "--wallet", str(hacker_w),
                    "--network", net,
                    "--asset", asset_s,
                    "--amount", "100000",
                    "--shield",
                    "--utxos", str(utxos_file),
                    "--out-wire", str(hacker_shield_wire_path),
                    "--out-tx", str(hacker_shield_tx_path),
                ]
            )
            hacker_shield_wire = parse_mcpt_wire(hacker_shield_wire_path.read_bytes())
            assert hacker_shield_wire.network == net
            assert hacker_shield_wire.mode == "shield"
            assert hacker_shield_wire.asset == asset
            assert hacker_shield_wire.delta_amount == 100_000
            assert hacker_shield_wire.shield_auth is not None
            cm_h = hacker_shield_wire.new_commitments[0]
            assert cm_h != cm_a, "distinct shields produced identical commitment"
            h.record(
                "S1",
                "hacker shield tainted mUSD (100000)",
                "PASS",
                ms,
                format_wire_sizes(hacker_shield_wire_path, hacker_shield_wire),
                f"cm_H={cm_h.hex()[:16]}...",
            )

            # Sync all wallets against the global pool containing both shields (4 leaves).
            pool_wires.append(hacker_shield_wire)
            pool_wal.write_bytes(build_pool_wal(pool_wires))
            sync_wallet(h, "S1", "alice", alice_w, pool_wal, expected_leaves=4)
            sync_wallet(h, "S1", "hacker", hacker_w, pool_wal, expected_leaves=4)
            sync_wallet(h, "S1", "bob", bob_w, pool_wal, expected_leaves=4)
            shutil.copy2(alice_w, alice_direct_w)

            # Create ASP v1 containing ONLY cm_A (excluding cm_H).
            clean_cms_file.write_text(f"# clean deposits only\n{cm_a.hex()}\n", encoding="utf-8")
            proc, ms = h.run_sender(
                [
                    "pq-asp-create",
                    "--network", net,
                    "--asset", asset_s,
                    "--asp-id", "musd-asp-1",
                    "--epoch", "1",
                    "--issued-at", str(t0),
                    "--expiry", str(t_exp),
                    "--commitments-file", str(clean_cms_file),
                    "--asp-wif-file", str(asp_wif),
                    "--out", str(asp_v1),
                ]
            )
            kv = parse_kv_output(proc.stdout)
            assert kv.get("leaves") == "1"
            assert kv.get("asp_pubkey_xonly") == asp_pk_hex
            asp_v1_obj = json.loads(asp_v1.read_text(encoding="utf-8"))
            assert asp_v1_obj["clean_commitments"] == [cm_a.hex()]
            assert cm_h.hex() not in asp_v1_obj["clean_commitments"]
            h.record(
                "S1",
                "pq-asp-create (asp_v1, excludes cm_H)",
                "PASS",
                ms,
                f"manifest={asp_v1.stat().st_size}B",
                f"leaves=1 root={kv['asp_merkle_root'][:16]}...",
            )

            proc, ms = h.run_sender(
                [
                    "pq-asp-verify",
                    "--manifest", str(asp_v1),
                    "--asp-pubkey", asp_pk_hex,
                    "--network", net,
                    "--asset", asset_s,
                    "--now", str(t_now),
                ]
            )
            assert "valid" in proc.stdout
            h.record("S1", "pq-asp-verify (asp_v1)", "PASS", ms, note=first_line(proc.stdout))

            # ================================================================
            # Scenario 2: Honest Direct Exit
            # ================================================================
            print("\n--- Scenario 2: Honest Direct Exit ---")
            direct_exit_wire_path = d / "direct_exit.mcpt"
            direct_exit_poi_path = d / "direct_exit.poi.json"
            proc, ms = h.run_sender(
                [
                    "pq-shielded-send",
                    "--wallet", str(alice_direct_w),
                    "--network", net,
                    "--asset", asset_s,
                    "--amount", "100000",
                    "--unshield-to", desk_pk33,
                    "--utxos", str(utxos_file),
                    "--out-wire", str(direct_exit_wire_path),
                    "--asp-manifest", str(asp_v1),
                    "--asp-pubkey", asp_pk_hex,
                    "--poi-out", str(direct_exit_poi_path),
                    "--now", str(t_now),
                ]
            )
            direct_exit_wire = parse_mcpt_wire(direct_exit_wire_path.read_bytes())
            direct_exit_poi = json.loads(direct_exit_poi_path.read_text(encoding="utf-8"))
            assert direct_exit_wire.mode == "unshield"
            assert direct_exit_wire.delta_amount == 100_000
            assert direct_exit_wire.bound_account is not None
            assert direct_exit_wire.bound_account.hex() == desk_pk33
            assert direct_exit_poi["onchain_merkle_root"] == direct_exit_wire.merkle_root.hex()
            assert direct_exit_poi["asp_merkle_root"] == asp_v1_obj["asp_merkle_root"]
            assert direct_exit_poi["onchain_merkle_root"] != direct_exit_poi["asp_merkle_root"], (
                "on-chain global tree (incl. tainted deposit) should differ from ASP clean tree"
            )
            h.record(
                "S2",
                "honest direct unshield w/ PoI",
                "PASS",
                ms,
                format_wire_sizes(direct_exit_wire_path, direct_exit_wire, direct_exit_poi_path),
                "roots decoupled",
            )

            proc, ms = h.run_sender(
                [
                    "pq-poi-verify",
                    "--manifest", str(asp_v1),
                    "--poi", str(direct_exit_poi_path),
                    "--asp-pubkey", asp_pk_hex,
                    "--onchain-wire", str(direct_exit_wire_path),
                    "--network", net,
                    "--now", str(t_now),
                ]
            )
            assert "mode=unshield" in proc.stdout and "delta=100000" in proc.stdout
            h.record("S2", "pq-poi-verify (--onchain-wire)", "PASS", ms, note=first_line(proc.stdout))

            direct_exit_hex = direct_exit_wire_path.read_bytes().hex()
            direct_exit_hex_path = d / "direct_exit.mcpt.hex"
            direct_exit_hex_path.write_text(direct_exit_hex + "\n", encoding="utf-8")
            proc, ms = h.run_sender(
                [
                    "pq-poi-verify",
                    "--manifest", str(asp_v1),
                    "--poi", str(direct_exit_poi_path),
                    "--asp-pubkey", asp_pk_hex,
                    "--onchain-wire", str(direct_exit_hex_path),
                    "--network", net,
                    "--now", str(t_now),
                ]
            )
            assert "mode=unshield" in proc.stdout and "delta=100000" in proc.stdout
            h.record(
                "S2",
                "pq-poi-verify (--onchain-wire hex file)",
                "PASS",
                ms,
                f"hex_file={direct_exit_hex_path.stat().st_size}B",
                first_line(proc.stdout),
            )

            try:
                proc, ms = h.run_sender(
                    [
                        "pq-poi-verify",
                        "--manifest", str(asp_v1),
                        "--poi", str(direct_exit_poi_path),
                        "--asp-pubkey", asp_pk_hex,
                        "--onchain-wire-hex", direct_exit_hex,
                        "--network", net,
                        "--now", str(t_now),
                    ]
                )
            except OSError as exc:
                if exc.errno == errno.E2BIG:
                    h.record(
                        "S2",
                        "pq-poi-verify (--onchain-wire-hex argv)",
                        "SKIP",
                        0.0,
                        f"hex_len={len(direct_exit_hex)}",
                        "OS E2BIG (Linux MAX_ARG_STRLEN=128KiB < real STARK hex); hex file verified above",
                    )
                else:
                    raise
            else:
                assert "mode=unshield" in proc.stdout and "delta=100000" in proc.stdout
                h.record(
                    "S2",
                    "pq-poi-verify (--onchain-wire-hex argv)",
                    "PASS",
                    ms,
                    f"hex_len={len(direct_exit_hex)}",
                    first_line(proc.stdout),
                )

            # ================================================================
            # Scenario 3: Bad-Apple Isolation & Replay Attack
            # ================================================================
            print("\n--- Scenario 3: Bad-Apple Isolation & Replay Attack ---")
            hacker_bad_wire = d / "hacker_bad.mcpt"
            hacker_bad_poi = d / "hacker_bad.poi.json"
            proc, ms = h.run_sender(
                [
                    "pq-shielded-send",
                    "--wallet", str(hacker_w),
                    "--network", net,
                    "--asset", asset_s,
                    "--amount", "100000",
                    "--unshield-to", desk_pk33,
                    "--utxos", str(utxos_file),
                    "--out-wire", str(hacker_bad_wire),
                    "--asp-manifest", str(asp_v1),
                    "--asp-pubkey", asp_pk_hex,
                    "--poi-out", str(hacker_bad_poi),
                    "--now", str(t_now),
                ],
                expect_ok=False,
            )
            assert not hacker_bad_wire.exists() and not hacker_bad_poi.exists(), (
                "refused tainted PoI send must not emit output artifacts"
            )
            h.record(
                "S3",
                "hacker PoI unshield refused",
                "PASS",
                ms,
                note=first_line(proc.stderr),
            )

            # Permissionless L1 exit WITHOUT PoI succeeds.
            hacker_exit_wire_path = d / "hacker_exit.mcpt"
            proc, ms = h.run_sender(
                [
                    "pq-shielded-send",
                    "--wallet", str(hacker_w),
                    "--network", net,
                    "--asset", asset_s,
                    "--amount", "100000",
                    "--unshield-to", hacker_exit_pk33,
                    "--utxos", str(utxos_file),
                    "--out-wire", str(hacker_exit_wire_path),
                ]
            )
            hacker_exit_wire = parse_mcpt_wire(hacker_exit_wire_path.read_bytes())
            assert hacker_exit_wire.mode == "unshield"
            assert hacker_exit_wire.delta_amount == 100_000
            assert hacker_exit_wire.bound_account is not None
            assert hacker_exit_wire.bound_account.hex() == hacker_exit_pk33
            h.record(
                "S3",
                "hacker permissionless exit (no PoI)",
                "PASS",
                ms,
                format_wire_sizes(hacker_exit_wire_path, hacker_exit_wire),
                "L1 stays permissionless",
            )

            # Spoofed PoI replaying Hacker's real on-chain STARK proof MUST FAIL.
            spoofed_poi = {
                "schema": "mc_poi_v1",
                "network": net,
                "asp_id": asp_v1_obj["asp_id"],
                "asp_epoch": asp_v1_obj["epoch"],
                "asp_merkle_root": asp_v1_obj["asp_merkle_root"],
                "asp_pubkey_xonly": asp_v1_obj["asp_pubkey_xonly"],
                "onchain_merkle_root": hacker_exit_wire.merkle_root.hex(),
                "asset": hacker_exit_wire.asset,
                "mode": hacker_exit_wire.mode,
                "delta_amount": hacker_exit_wire.delta_amount,
                "bound_account": hacker_exit_wire.bound_account.hex(),
                "nullifiers": [
                    hacker_exit_wire.nullifiers[0].hex(),
                    hacker_exit_wire.nullifiers[1].hex(),
                ],
                "new_commitments": [
                    hacker_exit_wire.new_commitments[0].hex(),
                    hacker_exit_wire.new_commitments[1].hex(),
                ],
                "poi_stark_proof": hacker_exit_wire.stark_proof.hex(),
            }
            spoofed_poi_path = d / "spoofed_hacker.poi.json"
            spoofed_poi_path.write_text(json.dumps(spoofed_poi, indent=2) + "\n", encoding="utf-8")
            proc, ms = h.run_sender(
                [
                    "pq-poi-verify",
                    "--manifest", str(asp_v1),
                    "--poi", str(spoofed_poi_path),
                    "--asp-pubkey", asp_pk_hex,
                    "--onchain-wire", str(hacker_exit_wire_path),
                    "--network", net,
                    "--now", str(t_now),
                ],
                expect_ok=False,
            )
            h.record(
                "S3",
                "spoofed PoI replay (hacker STARK) refused",
                "PASS",
                ms,
                f"poi_json={spoofed_poi_path.stat().st_size}B",
                first_line(proc.stderr),
            )

            # Advance global pool WAL with Hacker's permissionless exit (6 leaves).
            pool_wires.append(hacker_exit_wire)
            pool_wal.write_bytes(build_pool_wal(pool_wires))
            sync_wallet(h, "S3", "alice (post-hacker-exit)", alice_w, pool_wal, expected_leaves=6)
            sync_wallet(h, "S3", "bob (post-hacker-exit)", bob_w, pool_wal, expected_leaves=6)

            # ================================================================
            # Scenario 4: Multi-Hop Unlinkable Renewal + Partial-Unshield Change
            # ================================================================
            print("\n--- Scenario 4: Multi-Hop Renewal + Partial-Unshield Change ---")
            t1_pkt = d / "t1.packet"
            t1_tx = d / "t1.tx"
            t1_wire_path = d / "t1.mcpt"
            t1_poi_path = d / "t1.poi.json"
            proc, ms = h.run_sender(
                [
                    "pq-shielded-send",
                    "--wallet", str(alice_w),
                    "--network", net,
                    "--asset", asset_s,
                    "--amount", "60000",
                    "--to", bob_priv,
                    "--utxos", str(utxos_file),
                    "--out", str(t1_pkt),
                    "--out-tx", str(t1_tx),
                    "--out-wire", str(t1_wire_path),
                    "--asp-manifest", str(asp_v1),
                    "--asp-pubkey", asp_pk_hex,
                    "--poi-out", str(t1_poi_path),
                    "--now", str(t_now),
                ]
            )
            t1_wire = parse_mcpt_wire(t1_wire_path.read_bytes())
            assert t1_wire.mode == "transfer" and t1_wire.delta_amount == 0
            h.record(
                "S4",
                "alice -> bob T1 (60000, 40000 chg) w/ PoI",
                "PASS",
                ms,
                f"{format_wire_sizes(t1_wire_path, t1_wire, t1_poi_path)} pkt={t1_pkt.stat().st_size}B",
            )

            proc, ms = h.run_sender(
                [
                    "pq-poi-verify",
                    "--manifest", str(asp_v1),
                    "--poi", str(t1_poi_path),
                    "--asp-pubkey", asp_pk_hex,
                    "--onchain-wire", str(t1_wire_path),
                    "--network", net,
                    "--now", str(t_now),
                ]
            )
            assert "mode=transfer" in proc.stdout
            h.record("S4", "pq-poi-verify (T1 transfer)", "PASS", ms, note=first_line(proc.stdout))

            # ASP admits T1 outputs into asp_v2 (epoch 2, 3 clean commitments).
            proc, ms = h.run_sender(
                [
                    "pq-asp-admit-spend",
                    "--network", net,
                    "--manifest", str(asp_v1),
                    "--poi", str(t1_poi_path),
                    "--onchain-wire", str(t1_wire_path),
                    "--asp-wif-file", str(asp_wif),
                    "--issued-at", str(t_now),
                    "--expiry", str(t_exp2),
                    "--now", str(t_now),
                    "--out", str(asp_v2),
                ]
            )
            kv = parse_kv_output(proc.stdout)
            assert kv.get("epoch") == "2" and kv.get("leaves") == "3"
            h.record(
                "S4",
                "pq-asp-admit-spend T1 -> asp_v2",
                "PASS",
                ms,
                f"manifest={asp_v2.stat().st_size}B",
                f"epoch={kv['epoch']} leaves={kv['leaves']}",
            )

            # Replaying T1 into pq-asp-admit-spend against asp_v2 MUST FAIL.
            asp_v2_replay = d / "asp_v2_replay.json"
            proc, ms = h.run_sender(
                [
                    "pq-asp-admit-spend",
                    "--network", net,
                    "--manifest", str(asp_v2),
                    "--poi", str(t1_poi_path),
                    "--onchain-wire", str(t1_wire_path),
                    "--asp-wif-file", str(asp_wif),
                    "--issued-at", str(t_now),
                    "--expiry", str(t_exp3),
                    "--now", str(t_now),
                    "--out", str(asp_v2_replay),
                ],
                expect_ok=False,
            )
            assert not asp_v2_replay.exists()
            h.record(
                "S4",
                "replay T1 admit against asp_v2 refused",
                "PASS",
                ms,
                note=first_line(proc.stderr),
            )

            # Bob imports T1 packet (twice to verify idempotency) and unshields against asp_v2.
            proc, ms = h.run_sender(
                ["pq-shielded-import-note", "--wallet", str(bob_w), "--packet", str(t1_pkt)]
            )
            assert "imported" in proc.stdout
            h.record("S4", "bob pq-shielded-import-note", "PASS", ms, note=first_line(proc.stdout))

            proc, ms = h.run_sender(
                ["pq-shielded-import-note", "--wallet", str(bob_w), "--packet", str(t1_pkt)]
            )
            assert "already imported" in proc.stdout
            h.record("S4", "bob import idempotent replay", "PASS", ms, note=first_line(proc.stdout))

            bob_exit_wire_path = d / "bob_exit.mcpt"
            bob_exit_poi_path = d / "bob_exit.poi.json"
            proc, ms = h.run_sender(
                [
                    "pq-shielded-send",
                    "--wallet", str(bob_w),
                    "--network", net,
                    "--asset", asset_s,
                    "--amount", "60000",
                    "--unshield-to", desk_pk33,
                    "--utxos", str(utxos_file),
                    "--out-wire", str(bob_exit_wire_path),
                    "--asp-manifest", str(asp_v2),
                    "--asp-pubkey", asp_pk_hex,
                    "--poi-out", str(bob_exit_poi_path),
                    "--now", str(t_now),
                ]
            )
            bob_exit_wire = parse_mcpt_wire(bob_exit_wire_path.read_bytes())
            assert bob_exit_wire.mode == "unshield" and bob_exit_wire.delta_amount == 60_000
            h.record(
                "S4",
                "bob unshield (60000) w/ single STARK PoI",
                "PASS",
                ms,
                format_wire_sizes(bob_exit_wire_path, bob_exit_wire, bob_exit_poi_path),
            )

            proc, ms = h.run_sender(
                [
                    "pq-poi-verify",
                    "--manifest", str(asp_v2),
                    "--poi", str(bob_exit_poi_path),
                    "--asp-pubkey", asp_pk_hex,
                    "--onchain-wire", str(bob_exit_wire_path),
                    "--network", net,
                    "--now", str(t_now),
                ]
            )
            assert "mode=unshield" in proc.stdout and "epoch=2" in proc.stdout
            h.record("S4", "desk pq-poi-verify (Bob exit)", "PASS", ms, note=first_line(proc.stdout))

            # Advance global pool WAL with T1 + Bob's exit (10 leaves) and sync Alice.
            pool_wires.extend([t1_wire, bob_exit_wire])
            pool_wal.write_bytes(build_pool_wal(pool_wires))
            sync_wallet(h, "S4", "alice (post-bob-exit)", alice_w, pool_wal, expected_leaves=10)

            # Partial-unshield change admission: Alice unshields 25,000 from her 40,000 change note.
            partial_wire_path = d / "alice_partial.mcpt"
            partial_poi_path = d / "alice_partial.poi.json"
            proc, ms = h.run_sender(
                [
                    "pq-shielded-send",
                    "--wallet", str(alice_w),
                    "--network", net,
                    "--asset", asset_s,
                    "--amount", "25000",
                    "--unshield-to", desk_pk33,
                    "--utxos", str(utxos_file),
                    "--out-wire", str(partial_wire_path),
                    "--asp-manifest", str(asp_v2),
                    "--asp-pubkey", asp_pk_hex,
                    "--poi-out", str(partial_poi_path),
                    "--now", str(t_now),
                ]
            )
            partial_wire = parse_mcpt_wire(partial_wire_path.read_bytes())
            assert partial_wire.mode == "unshield" and partial_wire.delta_amount == 25_000
            h.record(
                "S4",
                "alice partial unshield (25000, 15000 chg)",
                "PASS",
                ms,
                format_wire_sizes(partial_wire_path, partial_wire, partial_poi_path),
            )

            proc, ms = h.run_sender(
                [
                    "pq-poi-verify",
                    "--manifest", str(asp_v2),
                    "--poi", str(partial_poi_path),
                    "--asp-pubkey", asp_pk_hex,
                    "--onchain-wire", str(partial_wire_path),
                    "--network", net,
                    "--now", str(t_now),
                ]
            )
            assert "delta=25000" in proc.stdout
            h.record("S4", "desk pq-poi-verify (partial)", "PASS", ms, note=first_line(proc.stdout))

            # ASP admits partial-unshield change output into asp_v3 (epoch 3, 5 leaves).
            proc, ms = h.run_sender(
                [
                    "pq-asp-admit-spend",
                    "--network", net,
                    "--manifest", str(asp_v2),
                    "--poi", str(partial_poi_path),
                    "--onchain-wire", str(partial_wire_path),
                    "--asp-wif-file", str(asp_wif),
                    "--issued-at", str(t_now),
                    "--expiry", str(t_exp3),
                    "--now", str(t_now),
                    "--out", str(asp_v3),
                ]
            )
            kv = parse_kv_output(proc.stdout)
            assert kv.get("epoch") == "3" and kv.get("leaves") == "5"
            h.record(
                "S4",
                "pq-asp-admit-spend partial chg -> asp_v3",
                "PASS",
                ms,
                f"manifest={asp_v3.stat().st_size}B",
                f"epoch={kv['epoch']} leaves={kv['leaves']}",
            )

            # Alice exits remaining 15,000 change against asp_v3.
            final_wire_path = d / "alice_final.mcpt"
            final_poi_path = d / "alice_final.poi.json"
            proc, ms = h.run_sender(
                [
                    "pq-shielded-send",
                    "--wallet", str(alice_w),
                    "--network", net,
                    "--asset", asset_s,
                    "--amount", "15000",
                    "--unshield-to", desk_pk33,
                    "--utxos", str(utxos_file),
                    "--out-wire", str(final_wire_path),
                    "--asp-manifest", str(asp_v3),
                    "--asp-pubkey", asp_pk_hex,
                    "--poi-out", str(final_poi_path),
                    "--now", str(t_now),
                ]
            )
            final_wire = parse_mcpt_wire(final_wire_path.read_bytes())
            assert final_wire.mode == "unshield" and final_wire.delta_amount == 15_000
            h.record(
                "S4",
                "alice exit admitted change (15000)",
                "PASS",
                ms,
                format_wire_sizes(final_wire_path, final_wire, final_poi_path),
            )

            proc, ms = h.run_sender(
                [
                    "pq-poi-verify",
                    "--manifest", str(asp_v3),
                    "--poi", str(final_poi_path),
                    "--asp-pubkey", asp_pk_hex,
                    "--onchain-wire", str(final_wire_path),
                    "--network", net,
                    "--now", str(t_now),
                ]
            )
            assert "delta=15000" in proc.stdout and "epoch=3" in proc.stdout
            h.record("S4", "desk pq-poi-verify (change exit)", "PASS", ms, note=first_line(proc.stdout))

            # ================================================================
            # Scenario 5: CLI Adversarial Tamper Matrix
            # ================================================================
            print("\n--- Scenario 5: CLI Adversarial Tamper Matrix ---")
            proc, ms = h.run_sender(["pq-asp-keygen", "--network", net, "--out-wif", str(wrong_asp_wif)])
            wrong_asp_pk = parse_kv_output(proc.stdout)["asp_pubkey_xonly"]
            assert wrong_asp_pk != asp_pk_hex

            mut_bound = json.loads(direct_exit_poi_path.read_text(encoding="utf-8"))
            mut_bound["bound_account"] = alt_desk_pk33
            mut_bound_path = d / "poi_mut_bound.json"
            mut_bound_path.write_text(json.dumps(mut_bound, indent=2) + "\n", encoding="utf-8")

            mut_delta = json.loads(direct_exit_poi_path.read_text(encoding="utf-8"))
            mut_delta["delta_amount"] = int(mut_delta["delta_amount"]) + 1
            mut_delta_path = d / "poi_mut_delta.json"
            mut_delta_path.write_text(json.dumps(mut_delta, indent=2) + "\n", encoding="utf-8")

            tampered_asp = json.loads(asp_v1.read_text(encoding="utf-8"))
            tampered_asp["clean_commitments"] = [cm_h.hex()]
            tampered_asp_path = d / "asp_tampered.json"
            tampered_asp_path.write_text(json.dumps(tampered_asp, indent=2) + "\n", encoding="utf-8")

            tamper_cases: List[Tuple[str, List[str]]] = [
                (
                    "expired --now",
                    [
                        "pq-poi-verify",
                        "--manifest", str(asp_v1),
                        "--poi", str(direct_exit_poi_path),
                        "--asp-pubkey", asp_pk_hex,
                        "--onchain-wire", str(direct_exit_wire_path),
                        "--network", net,
                        "--now", str(t_exp + 1),
                    ],
                ),
                (
                    "not-yet-valid --now",
                    [
                        "pq-poi-verify",
                        "--manifest", str(asp_v1),
                        "--poi", str(direct_exit_poi_path),
                        "--asp-pubkey", asp_pk_hex,
                        "--onchain-wire", str(direct_exit_wire_path),
                        "--network", net,
                        "--now", str(t0 - 1),
                    ],
                ),
                (
                    "wrong --asp-pubkey",
                    [
                        "pq-poi-verify",
                        "--manifest", str(asp_v1),
                        "--poi", str(direct_exit_poi_path),
                        "--asp-pubkey", wrong_asp_pk,
                        "--onchain-wire", str(direct_exit_wire_path),
                        "--network", net,
                        "--now", str(t_now),
                    ],
                ),
                (
                    "mutated bound_account",
                    [
                        "pq-poi-verify",
                        "--manifest", str(asp_v1),
                        "--poi", str(mut_bound_path),
                        "--asp-pubkey", asp_pk_hex,
                        "--onchain-wire", str(direct_exit_wire_path),
                        "--network", net,
                        "--now", str(t_now),
                    ],
                ),
                (
                    "mutated delta_amount",
                    [
                        "pq-poi-verify",
                        "--manifest", str(asp_v1),
                        "--poi", str(mut_delta_path),
                        "--asp-pubkey", asp_pk_hex,
                        "--onchain-wire", str(direct_exit_wire_path),
                        "--network", net,
                        "--now", str(t_now),
                    ],
                ),
                (
                    "tampered clean_commitments",
                    [
                        "pq-asp-verify",
                        "--manifest", str(tampered_asp_path),
                        "--asp-pubkey", asp_pk_hex,
                        "--network", net,
                        "--asset", asset_s,
                        "--now", str(t_now),
                    ],
                ),
                (
                    "--shield + --asp-manifest",
                    [
                        "pq-shielded-send",
                        "--wallet", str(alice_w),
                        "--network", net,
                        "--asset", asset_s,
                        "--amount", "1000",
                        "--shield",
                        "--utxos", str(utxos_file),
                        "--asp-manifest", str(asp_v1),
                        "--asp-pubkey", asp_pk_hex,
                        "--poi-out", str(d / "shield_poi.json"),
                        "--now", str(t_now),
                    ],
                ),
                (
                    "--network mainnet (pq-asp-keygen)",
                    [
                        "pq-asp-keygen",
                        "--network", "mainnet",
                        "--out-wif", str(d / "mainnet_asp.wif"),
                    ],
                ),
                (
                    "--network mainnet (pq-poi-verify)",
                    [
                        "pq-poi-verify",
                        "--manifest", str(asp_v1),
                        "--poi", str(direct_exit_poi_path),
                        "--asp-pubkey", asp_pk_hex,
                        "--onchain-wire", str(direct_exit_wire_path),
                        "--network", "mainnet",
                        "--now", str(t_now),
                    ],
                ),
                (
                    "--onchain-wire + --onchain-wire-hex",
                    [
                        "pq-poi-verify",
                        "--manifest", str(asp_v1),
                        "--poi", str(direct_exit_poi_path),
                        "--asp-pubkey", asp_pk_hex,
                        "--onchain-wire", str(direct_exit_wire_path),
                        "--onchain-wire-hex", "deadbeef",
                        "--network", net,
                        "--now", str(t_now),
                    ],
                ),
            ]
            for label, cmd_args in tamper_cases:
                proc, ms = h.run_sender(cmd_args, expect_ok=False)
                h.record("S5", label, "PASS", ms, note=f"rc={proc.returncode}: {first_line(proc.stderr)}")

            # ================================================================
            # Scenario 6: Optional mastercoin-issuer poi-check Cross-Binary
            # ================================================================
            print("\n--- Scenario 6: Optional mastercoin-issuer poi-check ---")
            if issuer_bin is None or not issuer_bin.is_file() or not os.access(issuer_bin, os.X_OK):
                h.record(
                    "S6",
                    "mastercoin-issuer poi-check",
                    "SKIP",
                    0.0,
                    note="mastercoin-issuer binary not found",
                )
            else:
                t_help = time.perf_counter()
                help_proc = subprocess.run(
                    [str(issuer_bin), "--help"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                help_ms = (time.perf_counter() - t_help) * 1000.0
                help_text = (help_proc.stdout or "") + "\n" + (help_proc.stderr or "")
                if "poi-check" not in help_text:
                    h.record(
                        "S6",
                        "mastercoin-issuer poi-check",
                        "SKIP",
                        help_ms,
                        note=f"{issuer_bin.name} does not advertise 'poi-check' yet",
                    )
                else:
                    spent_nfs = d / "desk_spent_nullifiers.txt"
                    spent_nfs.write_text("", encoding="utf-8")
                    spent_nfs_xfer = d / "desk_spent_nullifiers_xfer.txt"
                    spent_nfs_xfer.write_text("", encoding="utf-8")

                    bob_check_args = [
                        "poi-check",
                        "--manifest", str(asp_v2),
                        "--poi", str(bob_exit_poi_path),
                        "--asp-pubkey", asp_pk_hex,
                        "--onchain-wire", str(bob_exit_wire_path),
                        "--network", net,
                        "--property", asset_s,
                        "--now", str(t_now),
                        "--desk-pubkey", desk_pk33,
                        "--spent-nullifiers", str(spent_nfs),
                        "--sender-bin", str(sender_bin),
                    ]
                    proc, ms = h.run_cmd(issuer_bin, bob_check_args, expect_ok=True)
                    check_json = json.loads(proc.stdout)
                    assert check_json.get("ok") is True, proc.stdout
                    assert check_json.get("stark_verified") is True, proc.stdout
                    assert check_json.get("spent_nullifiers_recorded") is True, proc.stdout
                    h.record(
                        "S6",
                        "poi-check accepts Bob valid exit",
                        "PASS",
                        ms,
                        f"spent_db={spent_nfs.stat().st_size}B",
                        first_line(proc.stdout),
                    )

                    proc, ms = h.run_cmd(issuer_bin, bob_check_args, expect_ok=False)
                    h.record(
                        "S6",
                        "poi-check blocks double-redemption replay",
                        "PASS",
                        ms,
                        note=f"rc={proc.returncode}: {first_line(proc.stderr)}",
                    )

                    xfer_check_args = [
                        "poi-check",
                        "--manifest", str(asp_v1),
                        "--poi", str(t1_poi_path),
                        "--asp-pubkey", asp_pk_hex,
                        "--onchain-wire", str(t1_wire_path),
                        "--network", net,
                        "--property", asset_s,
                        "--now", str(t_now),
                        "--desk-pubkey", desk_pk33,
                        "--spent-nullifiers", str(spent_nfs_xfer),
                        "--sender-bin", str(sender_bin),
                    ]
                    proc, ms = h.run_cmd(issuer_bin, xfer_check_args, expect_ok=False)
                    assert spent_nfs_xfer.stat().st_size == 0
                    h.record(
                        "S6",
                        "poi-check rejects transfer-mode POI",
                        "PASS",
                        ms,
                        note=f"rc={proc.returncode}: {first_line(proc.stderr)}",
                    )

    except (AssertionError, ValueError, KeyError, json.JSONDecodeError) as exc:
        h.record("ERR", "abort", "FAIL", 0.0, note=str(exc))
        h.print_summary()
        return 1

    h.print_summary()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
