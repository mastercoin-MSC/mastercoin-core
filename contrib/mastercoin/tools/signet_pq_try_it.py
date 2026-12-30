#!/usr/bin/env python3
"""2-Minute Signet Everyday PQ Shielded Transfer Try-It Harness (#751).

Stdlib Python 3.9+, zero external Python dependencies. Aligned with
`contrib/mastercoin/tools/skeptic_verify.py` (PR #838) so anyone hearing the
Mainnet #65 QSB announcement can immediately rehearse everyday Mastercoin-layer
post-quantum shielded transfers (instant, zero GPU grinding, ordinary tx cost)
without duplicating `regtest_shielded_e2e.py` or `omni_privatetransfer.py`.

What this script runs:
  1. `tmsc1_addresses`: generates two fresh Signet `tmsc1...` Hybrid-PQ
     shielded subaddresses (Alice & Bob) via `mastercoin-shielded-wallet`,
     verifies both for Signet, and confirms fail-closed mainnet rejection.
  2. `stark_shield_transfer_unshield`: runs an offline Signet Plonky3 STARK
     `Shield -> Private Transfer -> Import Note -> Unshield` loop between two
     fresh `smsc1...` wallets via `mastercoin-private-sender` (real STARK
     proofs, zero GPU grinding, never broadcasts).
  3. `consensus_pool_test` (unless `--no-cargo`): runs the in-process
     `mastercoin-private-sender` consensus pool unit test
     (`shield_transfer_unshield_accepted_by_consensus_pool`) verifying that
     the exact `mastercoin-consensus-ffi::Pool` linked into `omnicored`
     accepts all three steps and refuses a 1-bit-mutated proof.
  4. Optional live public Signet verification (`--online`): checks reachability
     of `https://faucet.mastercoin.org/` (read-only; never auto-claims),
     queries `https://signet-api.mastercoin.org/summary` (backing
     `https://signet.mastercoin.org/`), verifies the live confirmed #767
     public Signet Shield / Private Transfer / Unshield reveals (and any
     user-supplied `--verify-txid`), and cross-checks tip height on
     `https://mempool.space/signet/api/blocks/tip/height`.

Honest framing:
  - Native Mastercoin layer-level PQ (`MCQR` hash-only recovery + Plonky3
    STARK shielded pool / Hybrid-PQ shielded layer) is the instant, zero-grind
    everyday workhorse.
  - QSB / PQSB-SegWit (#65) is the narrower Bitcoin L1 cold-vault complement
    where GPU hash-grinding applies only at the L1 vault boundary.
  - Mainnet shielded activation (#751) remains OFF (`NEVER_ACTIVATED_BLOCK`)
    and gated on #306 (audit, canonical spent-registry repair, and guaranteed
    unilateral exit bar). Signet rehearsals do not pass #751.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[3]

FAUCET_URL = "https://faucet.mastercoin.org/"
VERIFIER_URL = "https://signet.mastercoin.org/"
VERIFIER_API_BASE = "https://signet-api.mastercoin.org"
MEMPOOL_SIGNET_API_BASE = "https://mempool.space/signet/api"

# Well-known secp256k1 point (2*G), used ONLY as a synthetic destination pubkey
# for the offline unbroadcast unshield rehearsal unless --unshield-pubkey is set.
REHEARSAL_UNSHIELD_PUBKEY_HEX = (
    "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
)

TXID_RE = re.compile(r"^[0-9a-fA-F]{64}$")
PUBKEY33_RE = re.compile(r"^(?:02|03)[0-9a-fA-F]{64}$")
FAUCET_DRIP_RE = re.compile(r"Drip:\s*([^<]+?)(?:</p>|$)", re.IGNORECASE)
WIRE_BYTES_RE = re.compile(r"wire_bytes=(\d+)")

HONEST_FRAMING: Dict[str, Any] = {
    "everyday_workhorse": (
        "Native Mastercoin layer-level PQ (MCQR hash-only L1 recovery + "
        "Plonky3 STARK shielded pool `smsc1...` / Hybrid-PQ `tmsc1...`) is "
        "fast (seconds on CPU, sub-second in release), zero-grinding, and ordinary tx cost."
    ),
    "l1_vault_complement": (
        "QSB / PQSB-SegWit (#65, `3...`/`2...` P2SH-P2WSH) is the narrower "
        "Bitcoin L1 cold-vault complement; GPU hash-grinding applies only at "
        "that L1 vault boundary."
    ),
    "mainnet_gate": (
        "Public Bitcoin Signet is live for testing today "
        "(faucet.mastercoin.org, signet.mastercoin.org). Mainnet shielded "
        "activation (#751) remains OFF (NEVER_ACTIVATED_BLOCK) and gated on "
        "#306 (audit, canonical spent-registry repair, and guaranteed exit bar). "
        "Signet rehearsals do not pass #751."
    ),
    "address_guide": {
        "tmsc1": "Pool-based Hybrid-PQ Signet/Testnet address (~2,050 chars, mastercoin-shielded-wallet)",
        "smsc1": "Unified pool-less on-chain Plonky3 STARK Signet address (64 chars v0 / 117 chars v1, mastercoin-private-sender / #767)",
        "tb1_or_2": "Public Bitcoin Signet L1 address (faucet claims, carrier funding, or #65 PQSB vaults)",
    },
    "companion_tools": [
        "contrib/mastercoin/tools/skeptic_verify.py (PR #838: zero-dep core audit, Guix manifest, #65 Signet tx)",
        "contrib/mastercoin/tools/regtest_shielded_e2e.py (full 3-operator tmsc1 pool + wallet daemon E2E)",
        "test/functional/omni_privatetransfer.py (full omnicored -regtest consensus replay E2E)",
        "doc/mastercoin/SIGNET-PQ-TRY-IT.md (2-minute try-it guide)",
    ],
}


@dataclass
class CheckResult:
    name: str
    ok: bool
    detail: str
    skipped: bool = False
    metrics: Dict[str, Any] = field(default_factory=dict)


HttpFetchFn = Callable[[str, float], Tuple[int, str]]
SubprocessRunFn = Callable[..., subprocess.CompletedProcess]


MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB cap against unbounded response OOM


def default_http_fetch(url: str, timeout_sec: float = 12.0) -> Tuple[int, str]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"refusing non-HTTPS URL: {url!r}")
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "mastercoin-signet-pq-try-it/1"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            raw = resp.read(MAX_HTTP_RESPONSE_BYTES + 1)
            if len(raw) > MAX_HTTP_RESPONSE_BYTES:
                raise ValueError(f"HTTP response exceeded {MAX_HTTP_RESPONSE_BYTES} byte limit")
            return int(resp.status), raw.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        raw = exc.read(MAX_HTTP_RESPONSE_BYTES + 1)[:MAX_HTTP_RESPONSE_BYTES]
        body = raw.decode("utf-8", errors="replace")
        return int(exc.code), body


def resolve_binary(
    name: str,
    *,
    bin_dir: Optional[Path] = None,
    repo_root: Path = REPO_ROOT,
) -> Optional[Path]:
    """Locate a Rust binary in an explicit dir, release/debug target dirs, or PATH."""
    candidates: List[Path] = []
    search_dirs: List[Path] = []
    if bin_dir is not None:
        search_dirs.append(bin_dir)
    search_dirs.extend(
        [
            repo_root / "rust/target/release",
            repo_root / "rust/target/debug",
        ]
    )
    exe_names = [f"{name}.exe", name] if os.name == "nt" else [name, f"{name}.exe"]
    for directory in search_dirs:
        for exe in exe_names:
            cand = directory / exe
            candidates.append(cand)
            if cand.is_file():
                return cand
    for exe in exe_names:
        found = shutil.which(exe)
        if found:
            return Path(found)
    return None


def resolve_cargo() -> str:
    """Resolve `cargo` via PATH so Windows `.cmd`/`.exe` shims work under subprocess.run."""
    return shutil.which("cargo") or "cargo"


def ensure_binaries(
    names: Tuple[str, ...],
    *,
    bin_dir: Optional[Path] = None,
    repo_root: Path = REPO_ROOT,
    allow_build: bool = True,
    release: bool = False,
    run_cmd: SubprocessRunFn = subprocess.run,
) -> Tuple[Dict[str, Path], Optional[str]]:
    """Resolve required binaries, optionally building missing ones with cargo."""
    found: Dict[str, Path] = {}
    missing: List[str] = []
    for name in names:
        path = resolve_binary(name, bin_dir=bin_dir, repo_root=repo_root)
        if path is not None:
            found[name] = path
        else:
            missing.append(name)

    if not missing:
        return found, None

    if not allow_build:
        return found, (
            f"missing binary(ies): {', '.join(missing)}. Build with: "
            "cargo build --manifest-path rust/Cargo.toml "
            "-p mastercoin-shielded --bin mastercoin-shielded-wallet "
            "-p mastercoin-private-sender --bin mastercoin-private-sender"
        )

    cmd = [resolve_cargo(), "build"]
    if release:
        cmd.append("--release")
    cmd.extend(["--manifest-path", str(repo_root / "rust/Cargo.toml")])
    if "mastercoin-shielded-wallet" in missing:
        cmd.extend(["-p", "mastercoin-shielded", "--bin", "mastercoin-shielded-wallet"])
    if "mastercoin-private-sender" in missing:
        cmd.extend(["-p", "mastercoin-private-sender", "--bin", "mastercoin-private-sender"])

    proc = run_cmd(cmd, cwd=str(repo_root), capture_output=True, text=True)
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-8:]
        return found, f"cargo build failed: {' | '.join(tail)[:280]}"

    for name in missing:
        path = resolve_binary(name, bin_dir=bin_dir, repo_root=repo_root)
        if path is None:
            return found, f"binary still missing after cargo build: {name}"
        found[name] = path
    return found, None


def check_tmsc1_addresses(
    wallet_bin: Path,
    *,
    run_cmd: SubprocessRunFn = subprocess.run,
) -> CheckResult:
    """Generate and verify two fresh Signet `tmsc1...` Hybrid-PQ addresses."""
    t0 = time.perf_counter()
    addresses: Dict[str, Dict[str, Any]] = {}

    for label, index in (("alice", "1"), ("bob", "2")):
        # Ephemeral CSPRNG seed solely for throwaway Signet demo; never logged or printed.
        ephemeral_seed = secrets.token_hex(32)
        proc = run_cmd(
            [
                str(wallet_bin),
                "subaddress",
                "--seed-hex",
                ephemeral_seed,
                "--account",
                "0",
                "--index",
                index,
                "--network",
                "signet",
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()[:200]
            return CheckResult("tmsc1_addresses", False, f"{label} subaddress failed: {err}")
        try:
            payload = json.loads(proc.stdout.strip())
        except json.JSONDecodeError as exc:
            return CheckResult("tmsc1_addresses", False, f"{label} invalid JSON: {exc}")

        addr = str(payload.get("address", ""))
        if not addr.startswith("tmsc1") or len(addr) < 1000:
            return CheckResult(
                "tmsc1_addresses",
                False,
                f"{label} unexpected address format (prefix={addr[:10]!r}, len={len(addr)})",
            )

        ver = run_cmd(
            [
                str(wallet_bin),
                "subaddress-verify",
                "--address",
                addr,
                "--network",
                "signet",
            ],
            capture_output=True,
            text=True,
        )
        if ver.returncode != 0:
            err = (ver.stderr or ver.stdout or "").strip()[:200]
            return CheckResult(
                "tmsc1_addresses",
                False,
                f"{label} subaddress-verify --network signet failed: {err}",
            )

        addresses[label] = {
            "address_preview": f"{addr[:24]}...{addr[-12:]}",
            "length": len(addr),
            "network": payload.get("network"),
            "version": payload.get("version"),
            "spend_pk": payload.get("spend_pk"),
            "address": addr,
        }

    if addresses["alice"]["address"] == addresses["bob"]["address"]:
        return CheckResult("tmsc1_addresses", False, "alice and bob tmsc1 addresses collided")

    # Cross-network safety check: Signet tmsc1 address MUST refuse under --network mainnet.
    cross = run_cmd(
        [
            str(wallet_bin),
            "subaddress-verify",
            "--address",
            addresses["alice"]["address"],
            "--network",
            "mainnet",
        ],
        capture_output=True,
        text=True,
    )
    if cross.returncode == 0:
        return CheckResult(
            "tmsc1_addresses",
            False,
            "cross-network check failed: signet tmsc1 address unexpectedly accepted on mainnet",
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    metrics = {
        "elapsed_ms": elapsed_ms,
        "alice_preview": addresses["alice"]["address_preview"],
        "alice_length": addresses["alice"]["length"],
        "bob_preview": addresses["bob"]["address_preview"],
        "bob_length": addresses["bob"]["length"],
        "mainnet_cross_network_rejected": True,
    }
    return CheckResult(
        "tmsc1_addresses",
        True,
        (
            f"generated & verified 2 distinct Signet tmsc1... addresses "
            f"(Alice {addresses['alice']['length']} chars, Bob {addresses['bob']['length']} chars; "
            f"mainnet cross-network rejected) in {elapsed_ms} ms"
        ),
        metrics=metrics,
    )


def _parse_kv_lines(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _extract_wire_bytes(stderr_text: str) -> Optional[int]:
    m = WIRE_BYTES_RE.search(stderr_text)
    return int(m.group(1)) if m else None


def check_stark_shield_transfer_unshield(
    sender_bin: Path,
    *,
    unshield_pubkey: str = REHEARSAL_UNSHIELD_PUBKEY_HEX,
    run_cmd: SubprocessRunFn = subprocess.run,
) -> CheckResult:
    """Run an offline Signet Plonky3 STARK Shield -> Transfer -> Unshield loop.

    Never broadcasts; uses synthetic local UTXOs strictly for offline carrier
    construction so users see real Plonky3 proving speed (sub-second, zero GPU
    grinding) and real Taproot carrier sizes without needing live coins first.
    """
    if not PUBKEY33_RE.match(unshield_pubkey):
        return CheckResult(
            "stark_shield_transfer_unshield",
            False,
            "invalid --unshield-pubkey (expected 33-byte compressed pubkey hex starting with 02/03)",
        )

    with tempfile.TemporaryDirectory(prefix="mc-signet-pq-try-it-") as td:
        tmp = Path(td)
        alice_wallet = tmp / "alice.wallet"
        bob_wallet = tmp / "bob.wallet"
        packet_path = tmp / "bob_note.pctx"

        # 1. Keygen two fresh Signet smsc1... wallets (Alice & Bob)
        wallets: Dict[str, Dict[str, str]] = {}
        for name, wpath in (("alice", alice_wallet), ("bob", bob_wallet)):
            proc = run_cmd(
                [
                    str(sender_bin),
                    "pq-shielded-keygen",
                    "--network",
                    "signet",
                    "--wallet",
                    str(wpath),
                ],
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout or "").strip()[:200]
                return CheckResult(
                    "stark_shield_transfer_unshield",
                    False,
                    f"{name} pq-shielded-keygen failed: {err}",
                )
            kv = _parse_kv_lines(proc.stdout)
            priv = kv.get("private_address", "")
            if not priv.startswith("smsc1") or len(priv) not in (64, 117):
                return CheckResult(
                    "stark_shield_transfer_unshield",
                    False,
                    f"{name} unexpected smsc1 address (len={len(priv)}): {priv!r}",
                )
            wallets[name] = kv

        # Synthetic local UTXOs for offline carrier construction (NOT live Signet txids).
        alice_utxos = tmp / "alice.utxos"
        alice_utxos.write_text(
            f"{'11' * 32}:0:500000\n{'22' * 32}:0:500000\n",
            encoding="utf-8",
        )
        bob_utxos = tmp / "bob.utxos"
        bob_utxos.write_text(
            f"{'33' * 32}:0:500000\n",
            encoding="utf-8",
        )

        # 2. Shield 1.00000000 MSC (property 1)
        t_shield = time.perf_counter()
        shield_proc = run_cmd(
            [
                str(sender_bin),
                "pq-shielded-send",
                "--wallet",
                str(alice_wallet),
                "--network",
                "signet",
                "--asset",
                "1",
                "--amount",
                "100000000",
                "--shield",
                "--utxos",
                str(alice_utxos),
                "--fee-rate",
                "1",
                "--out-tx",
                str(tmp / "shield.tx"),
            ],
            capture_output=True,
            text=True,
        )
        shield_ms = round((time.perf_counter() - t_shield) * 1000.0, 1)
        if shield_proc.returncode != 0:
            err = (shield_proc.stderr or shield_proc.stdout or "").strip()[:200]
            return CheckResult("stark_shield_transfer_unshield", False, f"shield failed: {err}")
        shield_kv = _parse_kv_lines(shield_proc.stdout)
        if not shield_kv.get("commit_tx") or not shield_kv.get("reveal_tx"):
            return CheckResult("stark_shield_transfer_unshield", False, "shield missing commit_tx/reveal_tx")

        # 3. Private Transfer 0.60000000 MSC from Alice -> Bob (smsc1...)
        alice_utxos.write_text(f"{'22' * 32}:0:500000\n", encoding="utf-8")
        t_xfer = time.perf_counter()
        xfer_proc = run_cmd(
            [
                str(sender_bin),
                "pq-shielded-send",
                "--wallet",
                str(alice_wallet),
                "--network",
                "signet",
                "--asset",
                "1",
                "--amount",
                "60000000",
                "--to",
                wallets["bob"]["private_address"],
                "--utxos",
                str(alice_utxos),
                "--fee-rate",
                "1",
                "--out",
                str(packet_path),
                "--out-tx",
                str(tmp / "transfer.tx"),
            ],
            capture_output=True,
            text=True,
        )
        xfer_ms = round((time.perf_counter() - t_xfer) * 1000.0, 1)
        if xfer_proc.returncode != 0:
            err = (xfer_proc.stderr or xfer_proc.stdout or "").strip()[:200]
            return CheckResult("stark_shield_transfer_unshield", False, f"transfer failed: {err}")
        xfer_kv = _parse_kv_lines(xfer_proc.stdout)
        if not xfer_kv.get("commit_tx") or not xfer_kv.get("reveal_tx"):
            return CheckResult("stark_shield_transfer_unshield", False, "transfer missing commit_tx/reveal_tx")

        # 4. Bob imports recipient note packet and verifies balance
        imp_proc = run_cmd(
            [
                str(sender_bin),
                "pq-shielded-import-note",
                "--wallet",
                str(bob_wallet),
                "--packet",
                str(packet_path),
            ],
            capture_output=True,
            text=True,
        )
        if imp_proc.returncode != 0:
            err = (imp_proc.stderr or imp_proc.stdout or "").strip()[:200]
            return CheckResult("stark_shield_transfer_unshield", False, f"import-note failed: {err}")

        notes_before = run_cmd(
            [str(sender_bin), "pq-shielded-notes", "--wallet", str(bob_wallet)],
            capture_output=True,
            text=True,
        )
        if notes_before.returncode != 0 or "asset=1 amount=60000000" not in notes_before.stdout or "spent=false" not in notes_before.stdout:
            return CheckResult(
                "stark_shield_transfer_unshield",
                False,
                f"bob did not hold expected unspent 60000000 note: {notes_before.stdout.strip()!r}",
            )

        # 5. Bob unshields 0.60000000 MSC back to a public account pubkey
        t_unshield = time.perf_counter()
        unshield_proc = run_cmd(
            [
                str(sender_bin),
                "pq-shielded-send",
                "--wallet",
                str(bob_wallet),
                "--network",
                "signet",
                "--asset",
                "1",
                "--amount",
                "60000000",
                "--unshield-to",
                unshield_pubkey,
                "--utxos",
                str(bob_utxos),
                "--fee-rate",
                "1",
                "--out-tx",
                str(tmp / "unshield.tx"),
            ],
            capture_output=True,
            text=True,
        )
        unshield_ms = round((time.perf_counter() - t_unshield) * 1000.0, 1)
        if unshield_proc.returncode != 0:
            err = (unshield_proc.stderr or unshield_proc.stdout or "").strip()[:200]
            return CheckResult("stark_shield_transfer_unshield", False, f"unshield failed: {err}")
        unshield_kv = _parse_kv_lines(unshield_proc.stdout)
        if not unshield_kv.get("commit_tx") or not unshield_kv.get("reveal_tx"):
            return CheckResult("stark_shield_transfer_unshield", False, "unshield missing commit_tx/reveal_tx")

        notes_after = run_cmd(
            [str(sender_bin), "pq-shielded-notes", "--wallet", str(bob_wallet)],
            capture_output=True,
            text=True,
        )
        if notes_after.returncode != 0 or "spent=true" not in notes_after.stdout:
            return CheckResult(
                "stark_shield_transfer_unshield",
                False,
                f"bob note not marked spent after unshield: {notes_after.stdout.strip()!r}",
            )

        total_ms = round(shield_ms + xfer_ms + unshield_ms, 1)
        metrics = {
            "mode": "local-offline-rehearsal",
            "broadcast": False,
            "network": "signet",
            "alice_smsc1": wallets["alice"]["private_address"],
            "bob_smsc1": wallets["bob"]["private_address"],
            "shield_ms": shield_ms,
            "transfer_ms": xfer_ms,
            "unshield_ms": unshield_ms,
            "total_prove_build_ms": total_ms,
            "shield_wire_bytes": _extract_wire_bytes(shield_proc.stderr),
            "transfer_wire_bytes": _extract_wire_bytes(xfer_proc.stderr),
            "unshield_wire_bytes": _extract_wire_bytes(unshield_proc.stderr),
            "shield_reveal_tx_bytes": len(shield_kv["reveal_tx"]) // 2,
            "transfer_reveal_tx_bytes": len(xfer_kv["reveal_tx"]) // 2,
            "unshield_reveal_tx_bytes": len(unshield_kv["reveal_tx"]) // 2,
        }
        return CheckResult(
            "stark_shield_transfer_unshield",
            True,
            (
                f"offline Signet Plonky3 STARK loop succeeded (NOT broadcast; zero grinding): "
                f"Shield 1.0 MSC ({shield_ms} ms) -> Transfer 0.6 MSC Alice->Bob ({xfer_ms} ms) -> "
                f"Bob import & Unshield 0.6 MSC ({unshield_ms} ms); total {total_ms} ms"
            ),
            metrics=metrics,
        )


def check_consensus_pool_test(
    *,
    repo_root: Path = REPO_ROOT,
    run_cmd: SubprocessRunFn = subprocess.run,
) -> CheckResult:
    """Run mastercoin-private-sender's in-process consensus pool acceptance test."""
    t0 = time.perf_counter()
    cmd = [
        resolve_cargo(),
        "test",
        "--manifest-path",
        str(repo_root / "rust/Cargo.toml"),
        "-p",
        "mastercoin-private-sender",
        "shield_transfer_unshield_accepted_by_consensus_pool",
    ]
    try:
        proc = run_cmd(cmd, cwd=str(repo_root), capture_output=True, text=True)
    except FileNotFoundError as exc:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return CheckResult(
            "consensus_pool_test",
            False,
            f"cargo executable not found: {exc}",
            metrics={"elapsed_ms": elapsed_ms},
        )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-8:]
        return CheckResult(
            "consensus_pool_test",
            False,
            f"cargo test failed: {' | '.join(tail)[:240]}",
            metrics={"elapsed_ms": elapsed_ms},
        )
    passed = sum(
        int(m.group(1))
        for m in re.finditer(r"test result: ok\. (\d+) passed; 0 failed;", proc.stdout)
    )
    if passed < 1:
        return CheckResult(
            "consensus_pool_test",
            False,
            "consensus pool test did not report any passed test",
            metrics={"elapsed_ms": elapsed_ms},
        )
    return CheckResult(
        "consensus_pool_test",
        True,
        (
            f"mastercoin-consensus-ffi::Pool accepted Shield->Transfer->Unshield and "
            f"rejected 1-bit-flipped proof ({passed} passed, 0 failed; {elapsed_ms} ms)"
        ),
        metrics={"passed": passed, "elapsed_ms": elapsed_ms},
    )


def check_faucet_online(
    *,
    faucet_url: str = FAUCET_URL,
    fetch: HttpFetchFn = default_http_fetch,
    timeout_sec: float = 12.0,
) -> CheckResult:
    """Read-only reachability check for https://faucet.mastercoin.org/ (never claims)."""
    try:
        status, body = fetch(faucet_url, timeout_sec)
    except Exception as exc:
        return CheckResult("signet_faucet_online", False, f"faucet fetch failed: {exc}")
    if status != 200:
        return CheckResult("signet_faucet_online", False, f"HTTP {status} from {faucet_url}")
    if "Mastercoin Public Signet Faucet" not in body:
        return CheckResult(
            "signet_faucet_online",
            False,
            f"unexpected faucet page body at {faucet_url}",
        )
    drip_match = FAUCET_DRIP_RE.search(body)
    drip_info = re.sub(r"\s+", " ", drip_match.group(1)).strip() if drip_match else "live"
    return CheckResult(
        "signet_faucet_online",
        True,
        f"reachable at {faucet_url} (read-only check; {drip_info})",
        metrics={"url": faucet_url, "http_status": status, "drip_info": drip_info},
    )


def check_signet_verifier_online(
    *,
    api_base: str = VERIFIER_API_BASE,
    mempool_api_base: str = MEMPOOL_SIGNET_API_BASE,
    verify_txid: Optional[str] = None,
    fetch: HttpFetchFn = default_http_fetch,
    timeout_sec: float = 12.0,
) -> CheckResult:
    """Verify live public Signet state via signet-api.mastercoin.org & mempool.space."""
    if verify_txid is not None and not TXID_RE.match(verify_txid):
        return CheckResult(
            "signet_verifier_online",
            False,
            f"invalid --verify-txid {verify_txid!r} (expected 64 hex chars)",
        )

    summary_url = f"{api_base.rstrip('/')}/summary"
    try:
        status, body = fetch(summary_url, timeout_sec)
        if status != 200:
            return CheckResult("signet_verifier_online", False, f"{summary_url} returned HTTP {status}")
        summary = json.loads(body)
    except Exception as exc:
        return CheckResult("signet_verifier_online", False, f"verifier summary failed: {exc}")

    tip_height = summary.get("tip_height")
    mc_core = summary.get("mastercoin_core") or {}
    pool = summary.get("shielded_pool") or {}
    featured_shielded = (summary.get("featured") or {}).get("shielded") or []

    if not isinstance(tip_height, int) or tip_height <= 0:
        return CheckResult("signet_verifier_online", False, f"invalid tip_height in summary: {tip_height!r}")

    # Cross-check independent public Signet tip height on mempool.space (best-effort informational).
    mempool_tip: Optional[int] = None
    try:
        m_status, m_body = fetch(f"{mempool_api_base.rstrip('/')}/blocks/tip/height", timeout_sec)
        if m_status == 200 and m_body.strip().isdigit():
            mempool_tip = int(m_body.strip())
    except Exception:
        mempool_tip = None

    # Verify each featured #767 Shield / Private Transfer / Unshield reveal tx live.
    verified_modes: Dict[str, Dict[str, Any]] = {}
    for entry in featured_shielded:
        txid = str(entry.get("txid", ""))
        label = str(entry.get("label", ""))
        if not TXID_RE.match(txid) or "Funding:" in label:
            continue
        tx_url = f"{api_base.rstrip('/')}/tx/{txid}"
        try:
            t_status, t_body = fetch(tx_url, timeout_sec)
            if t_status != 200:
                return CheckResult(
                    "signet_verifier_online",
                    False,
                    f"featured tx {txid[:16]}... returned HTTP {t_status}",
                )
            tx_data = json.loads(t_body)
        except Exception as exc:
            return CheckResult(
                "signet_verifier_online",
                False,
                f"failed fetching featured tx {txid[:16]}...: {exc}",
            )
        carrier = (tx_data.get("mastercoin") or {}).get("shielded_mcpt_carrier")
        if not isinstance(carrier, dict):
            return CheckResult(
                "signet_verifier_online",
                False,
                f"featured tx {txid[:16]}... missing shielded_mcpt_carrier",
            )
        verdict = str(carrier.get("consensus_verdict", ""))
        mode_name = str(carrier.get("mode_name", label))
        if not carrier.get("canonical") or "valid: applied" not in verdict.lower():
            return CheckResult(
                "signet_verifier_online",
                False,
                f"featured tx {txid[:16]}... ({mode_name}) not applied: {verdict!r}",
            )
        verified_modes[mode_name] = {
            "txid": txid,
            "block_height": tx_data.get("block_height"),
            "confirmations": tx_data.get("confirmations"),
            "wire_bytes": carrier.get("wire_bytes"),
            "verdict": verdict,
        }

    expected_modes = {"Shield", "Private Transfer", "Unshield"}
    missing_modes = sorted(expected_modes - set(verified_modes.keys()))
    if missing_modes:
        return CheckResult(
            "signet_verifier_online",
            False,
            f"verifier missing live applied mode(s): {', '.join(missing_modes)}",
        )

    custom_tx_report: Optional[Dict[str, Any]] = None
    if verify_txid is not None:
        custom_url = f"{api_base.rstrip('/')}/tx/{verify_txid}"
        try:
            c_status, c_body = fetch(custom_url, timeout_sec)
            if c_status != 200:
                return CheckResult(
                    "signet_verifier_online",
                    False,
                    f"--verify-txid {verify_txid} returned HTTP {c_status}",
                )
            c_data = json.loads(c_body)
        except Exception as exc:
            return CheckResult(
                "signet_verifier_online",
                False,
                f"--verify-txid {verify_txid} fetch failed: {exc}",
            )
        custom_tx_report = {
            "txid": verify_txid,
            "block_height": c_data.get("block_height"),
            "confirmations": c_data.get("confirmations"),
            "summary": (c_data.get("mastercoin") or {}).get("summary"),
        }

    mempool_note = f", mempool.space tip={mempool_tip}" if mempool_tip is not None else ""
    metrics: Dict[str, Any] = {
        "verifier_url": VERIFIER_URL,
        "api_base": api_base,
        "tip_height": tip_height,
        "mempool_tip_height": mempool_tip,
        "mastercoin_core": {
            "available": mc_core.get("available"),
            "synced": mc_core.get("synced"),
            "blocks": mc_core.get("blocks"),
            "build": mc_core.get("build"),
        },
        "applied_total": pool.get("applied_total"),
        "applied_by_mode": pool.get("applied_by_mode"),
        "verified_featured_loop": verified_modes,
    }
    if custom_tx_report is not None:
        metrics["verified_custom_tx"] = custom_tx_report

    return CheckResult(
        "signet_verifier_online",
        True,
        (
            f"public Signet tip={tip_height}{mempool_note}; "
            f"verified live #767 Shield/Private Transfer/Unshield reveals on {VERIFIER_URL} "
            f"(applied_total={pool.get('applied_total')})"
        ),
        metrics=metrics,
    )


def run_rehearsal(
    *,
    online: bool = False,
    run_cargo: bool = True,
    allow_build: bool = True,
    release: bool = False,
    bin_dir: Optional[Path] = None,
    verify_txid: Optional[str] = None,
    unshield_pubkey: str = REHEARSAL_UNSHIELD_PUBKEY_HEX,
    repo_root: Path = REPO_ROOT,
    run_cmd: SubprocessRunFn = subprocess.run,
    fetch: HttpFetchFn = default_http_fetch,
) -> List[CheckResult]:
    results: List[CheckResult] = []

    bins, build_err = ensure_binaries(
        ("mastercoin-shielded-wallet", "mastercoin-private-sender"),
        bin_dir=bin_dir,
        repo_root=repo_root,
        allow_build=allow_build and run_cargo,
        release=release,
        run_cmd=run_cmd,
    )
    if build_err is not None:
        results.append(CheckResult("rust_binaries", False, build_err))
    else:
        results.append(
            check_tmsc1_addresses(
                bins["mastercoin-shielded-wallet"],
                run_cmd=run_cmd,
            )
        )
        results.append(
            check_stark_shield_transfer_unshield(
                bins["mastercoin-private-sender"],
                unshield_pubkey=unshield_pubkey,
                run_cmd=run_cmd,
            )
        )

    if run_cargo:
        results.append(check_consensus_pool_test(repo_root=repo_root, run_cmd=run_cmd))
    else:
        results.append(
            CheckResult(
                "consensus_pool_test",
                True,
                "skipped (--no-cargo)",
                skipped=True,
            )
        )

    if online:
        results.append(check_faucet_online(fetch=fetch))
        results.append(check_signet_verifier_online(verify_txid=verify_txid, fetch=fetch))
    else:
        results.append(
            CheckResult(
                "signet_online_checks",
                True,
                f"offline mode (pass --online to probe {FAUCET_URL} and {VERIFIER_URL})",
                skipped=True,
            )
        )

    return results


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="2-Minute Signet Everyday PQ Shielded Transfer Rehearsal (#751)"
    )
    parser.add_argument(
        "--online",
        action="store_true",
        help="Probe live faucet.mastercoin.org (read-only) and verify #767 Signet loop on signet.mastercoin.org",
    )
    parser.add_argument(
        "--verify-txid",
        default=None,
        help="Optional 64-hex public Signet txid to verify on signet-api.mastercoin.org (implies --online)",
    )
    parser.add_argument(
        "--no-cargo",
        action="store_true",
        help="Skip cargo build / cargo test calls (requires pre-built binaries in --bin-dir or PATH)",
    )
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="Do not invoke cargo build if binaries are missing",
    )
    parser.add_argument(
        "--release",
        action="store_true",
        help="Build missing binaries with --release (slower due to LTO; dev profile already optimizes mastercoin-stark)",
    )
    parser.add_argument(
        "--bin-dir",
        type=Path,
        default=None,
        help="Directory containing mastercoin-shielded-wallet and mastercoin-private-sender",
    )
    parser.add_argument(
        "--unshield-pubkey",
        default=REHEARSAL_UNSHIELD_PUBKEY_HEX,
        help="33-byte compressed pubkey hex for the offline unshield rehearsal destination",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )
    args = parser.parse_args(argv)

    online = bool(args.online or args.verify_txid)
    results = run_rehearsal(
        online=online,
        run_cargo=not args.no_cargo,
        allow_build=not args.no_build,
        release=args.release,
        bin_dir=args.bin_dir,
        verify_txid=args.verify_txid,
        unshield_pubkey=args.unshield_pubkey,
    )
    all_ok = all(r.ok for r in results)

    if args.json:
        print(
            json.dumps(
                {
                    "ok": all_ok,
                    "checks": [asdict(r) for r in results],
                    "framing": HONEST_FRAMING,
                },
                indent=2,
            )
        )
    else:
        print("=== Mastercoin #751 — 2-Minute Signet Everyday PQ Shielded Try-It ===")
        for r in results:
            tag = "SKIP" if r.skipped else ("PASS" if r.ok else "FAIL")
            print(f"[{tag}] {r.name}: {r.detail}")
        print("\n--- Honest Framing ---")
        print(f"  * Everyday workhorse:  {HONEST_FRAMING['everyday_workhorse']}")
        print(f"  * L1 cold vault (#65): {HONEST_FRAMING['l1_vault_complement']}")
        print(f"  * Mainnet gate (#751): {HONEST_FRAMING['mainnet_gate']}")
        print("\n--- Public Signet Links ---")
        print(f"  * Faucet:   {FAUCET_URL}")
        print(f"  * Verifier: {VERIFIER_URL}")
        print(f"\nOverall: {'PASS' if all_ok else 'FAIL'}")

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
