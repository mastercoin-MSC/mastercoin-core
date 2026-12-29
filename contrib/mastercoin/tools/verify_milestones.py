#!/usr/bin/env python3
"""Unified 2-Minute Reproducible Verification Pack for Mastercoin Milestones #30, #65, and #751.

Stdlib Python 3.9+, zero external Python dependencies. Strictly read-only:
never broadcasts transactions, never claims faucet funds, and never handles
private keys or seeds.

Milestones covered:
  - #30 (BTC <-> XMR Atomic Swap):
      Verifies the documented Signet <-> Monero Stagenet swap proof and
      zero-dependency `mastercoin-swap` crate locally, verifies the confirmed
      public Bitcoin Signet P2TR lock (`4f804166...813e`, block 335,944) and
      BIP-340 Schnorr adaptor key-path claim (`386bda96...bcac`, block 335,945)
      live via mempool.space, and optionally runs the local Rust swap E2E test.
  - #65 (Mainnet & Signet BTC-only QSB Spend):
      Verifies `mastercoin-pqsb` + `pqsb_gate2_math.py` locally, and live-verifies
      BOTH:
        * Confirmed Bitcoin Mainnet `bits80` BTC-only spend
          `4164f23ff822136509cba0c4b0dd5d541c2c3d2040d6a549eb1d19ccff3db27a`
          (block 981,797; 101,600 sats from `3BsBWERe7x1LoiW7kDrBe13E3zPkYQv7tJ`
          to 91,600 sats at `1K74q3yPqAa7uanr9NLPGBCFQXXvuCt45K`, 10,000 sat fee,
          4,708 WU / 1,177 vB, 45 witness items / 2,526 B script, zero OP_RETURN)
        * Confirmed Public Bitcoin Signet `rehearsal56` BTC-only spend
          `bd21b7c1cb17739dc79219deefd34b71049f0cb3f6c7cfdf3fb247f6fee4d855`
          (block 336,864; 10,000 sats from `2NG7m6bH7EnDWxANes3Zhf15jFnmGRzmWWv`,
          2,000 sat fee, 4,847 WU / 1,212 vB, 45 witness items / 2,526 B script,
          zero OP_RETURN)
      via mempool.space.
  - #751 (Shielded Quantum-Safe Mastercoin Transfer):
      Wraps `contrib/mastercoin/tools/signet_pq_try_it.py` (merged via PR #867)
      against `https://signet.mastercoin.org/` and `https://faucet.mastercoin.org/`
      (and optionally runs its local offline Plonky3 STARK / `tmsc1` / consensus
      pool rehearsal with `--with-cargo`).

Honest Framing:
  - `bits80` (#65 Mainnet): ~80-bit classical in-flight forgery distance during
    the unconfirmed mempool window (~40-bit Grover query bound), and ~150 bits
    (153.29 bits) at rest before spend revelation. Config A QSB remains the
    higher-assurance treasury line.
  - Everyday workhorse vs L1 vault complement: Native Mastercoin layer-level PQ
    (`MCQR` hash-only L1 recovery + Plonky3 STARK shielded pool `smscp1...` /
    Hybrid-PQ `tmsc1...`) is the fast, zero-grinding everyday workhorse;
    QSB / PQSB-SegWit / PQB (#65) is the narrower Bitcoin L1 UTXO vault
    complement where hash-grinding applies only at the L1 vault boundary.
  - Mainnet #751 gate: Signet shielded transfers are live for testing today;
    Mainnet shielded activation remains OFF (`NEVER_ACTIVATED_BLOCK`) and gated
    on #306 (audit, canonical spent-registry repair, guaranteed unilateral exit).
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parents[2]

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import signet_pq_try_it  # noqa: E402

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python 3.9 / 3.10 fallback
    tomllib = None  # type: ignore[assignment]

MEMPOOL_MAINNET_API_BASE = "https://mempool.space/api"
MEMPOOL_SIGNET_API_BASE = "https://mempool.space/signet/api"
MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB safety cap

# macOS system Python (/usr/bin/python3, Python 3.9) links against LibreSSL
# 2.8.3, which cannot negotiate modern TLS 1.3-only hosts and fails with
# TLSv1_ALERT_PROTOCOL_VERSION. The fetch below falls back to system curl
# (Apple SecureTransport) in that case; this hint is surfaced if both fail.
MACOS_LIBRESSL_HINT = (
    "hint: macOS system Python (/usr/bin/python3, Python 3.9 + LibreSSL 2.8.3) "
    "has an old TLS stack that cannot negotiate TLS 1.3 and fails with "
    "TLSv1_ALERT_PROTOCOL_VERSION against faucet.mastercoin.org / "
    "signet.mastercoin.org and other modern hosts. This script already "
    "retries via system /usr/bin/curl (Apple SecureTransport). If that also "
    "fails, install a modern Python with OpenSSL, e.g. Homebrew Python: "
    "`brew install python`, then rerun with that `python3`."
)

VALID_MILESTONES = ("30", "65", "751")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
TXID_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# ---------------------------------------------------------------------------
# Milestone #30 — BTC <-> XMR Atomic Swap (Signet <-> Monero Stagenet proof)
# ---------------------------------------------------------------------------
SWAP_SIGNET_LOCK_TXID = "4f804166bffa4b7b5471fb5ce5733f43a91fd9579dfaecaaee3eba181302813e"
SWAP_SIGNET_LOCK_BLOCK = 335944
SWAP_SIGNET_LOCK_ADDR = "tb1p3uygclnky8qzu8rwvghts5525fg3y8areer5sc6h90l2e3zhjcnqpd86cu"
SWAP_SIGNET_LOCK_SATS = 20000
SWAP_SIGNET_LOCK_VOUT = 0

SWAP_SIGNET_CLAIM_TXID = "386bda9658123b6d64f6ebf3f993dbb0efb2eeeaf7fabf7a82126e74b7aabcac"
SWAP_SIGNET_CLAIM_BLOCK = 335945
SWAP_SIGNET_CLAIM_WITNESS_SIG_BYTES = 64

SWAP_STAGENET_REGTEST_LOCK_TXID = (
    "0e24d5e8ed2cb7e5f3954cd0be999431570504369de47dc3ea6b223c40e220d0"
)
SWAP_STAGENET_REGTEST_SWEEP_TXID = (
    "f874488cfd728b4469e31943b8fa0b4c6843144e84d8f7df968c1e54375eb8e0"
)
SWAP_LOCAL_TEST_ARGS = (
    "test",
    "--manifest-path",
    "rust/Cargo.toml",
    "-p",
    "mastercoin-swap",
    "--test",
    "live_btc_xmr_swap_e2e",
)
SWAP_STAGE_E_TEST_CMD = (
    "cargo test --manifest-path rust/Cargo.toml -p mastercoin-swap --test stage_e_live_and_recovery"
)

# ---------------------------------------------------------------------------
# Milestone #65 — Mainnet & Signet BTC-only QSB Spend (PQSB-SegWit)
# ---------------------------------------------------------------------------
QSB_WITNESS_ITEMS = 45  # 44 witness items before script + final 2,526-byte P2WSH script
QSB_WITNESS_SCRIPT_BYTES = 2526
QSB_P2SH_SCRIPTSIG_BYTES = 35

QSB_MAINNET_TXID = "4164f23ff822136509cba0c4b0dd5d541c2c3d2040d6a549eb1d19ccff3db27a"
QSB_MAINNET_BLOCK = 981797
QSB_MAINNET_BLOCK_HASH = "00000000000000000001fedb5793bd05cda55c1e2f0e6323c084bf9c9d757335"
QSB_MAINNET_FUNDING_TXID = "e61aac926e14a14372b41d0ce947a9106bb376540128d77f44c3a1670f904739"
QSB_MAINNET_FUNDING_VOUT = 1
QSB_MAINNET_LOCK_ADDR = "3BsBWERe7x1LoiW7kDrBe13E3zPkYQv7tJ"
QSB_MAINNET_INPUT_SATS = 101600
QSB_MAINNET_RECIPIENT_ADDR = "1K74q3yPqAa7uanr9NLPGBCFQXXvuCt45K"
QSB_MAINNET_OUTPUT_SATS = 91600
QSB_MAINNET_FEE_SATS = 10000
QSB_MAINNET_WEIGHT_WU = 4708
QSB_MAINNET_VSIZE_VB = 1177
QSB_MAINNET_LOCKTIME = 1798324762
QSB_MAINNET_SEQUENCE = 3551041063

QSB_SIGNET_TXID = "bd21b7c1cb17739dc79219deefd34b71049f0cb3f6c7cfdf3fb247f6fee4d855"
QSB_SIGNET_BLOCK = 336864
QSB_SIGNET_BLOCK_HASH = "0000000ffb323ff258a891212582e812778b4e5fe1dc1a3650eec5bcdb5dbc9d"
QSB_SIGNET_LOCK_ADDR = "2NG7m6bH7EnDWxANes3Zhf15jFnmGRzmWWv"
QSB_SIGNET_INPUT_SATS = 10000
QSB_SIGNET_FEE_SATS = 2000
QSB_SIGNET_WEIGHT_WU = 4847
QSB_SIGNET_VSIZE_VB = 1212

# ---------------------------------------------------------------------------
# Honest Framing (shown in human summary and JSON output)
# ---------------------------------------------------------------------------
HONEST_FRAMING: Dict[str, Any] = {
    "bits80_security_framing": (
        "Mainnet #65 uses the PQSB-SegWit `bits80` profile: ~80-bit classical "
        "in-flight forgery resistance during the unconfirmed mempool window "
        "(~40-bit Grover query bound) and ~150-bit (153.29 bits = 160 - log2(105)) "
        "at-rest preimage security prior to spending. Config A QSB remains the "
        "higher-assurance treasury line."
    ),
    "everyday_workhorse_vs_l1_vault": (
        "Native Mastercoin layer-level PQ (`MCQR` hash-only L1 emergency recovery + "
        "Plonky3 STARK shielded pool `smscp1...` / Hybrid-PQ `tmsc1...`) is the "
        "everyday workhorse (seconds on CPU, sub-second in release, zero GPU "
        "grinding, ordinary transaction cost). QSB / PQSB-SegWit / PQB (#65, "
        "`3...`/`2...` P2SH-P2WSH) is the narrower Bitcoin L1 UTXO cold-vault "
        "complement where hash-grinding applies only at that L1 vault boundary."
    ),
    "milestone_status": {
        "30": (
            "CLOSED / VERIFIED on public Bitcoin Signet <-> Monero Stagenet "
            "(Taproot Schnorr adaptor claim + BIP-68 CSV refund) and Regtest <-> Stagenet (PR #232)."
        ),
        "65": (
            "CLOSED / VERIFIED on Bitcoin Mainnet (block 981,797, bits80, pure BTC-only, "
            "zero OP_RETURN) and Public Bitcoin Signet (block 336,864, rehearsal56, zero OP_RETURN)."
        ),
        "751": (
            "SIGNET REHEARSAL LIVE (signet.mastercoin.org / faucet.mastercoin.org); "
            "Mainnet shielded activation remains OFF (NEVER_ACTIVATED_BLOCK) and gated on #306 "
            "(independent adversarial audit, canonical spent-registry repair, guaranteed exit bar). "
            "Signet rehearsals do not pass #751."
        ),
    },
}


@dataclass
class CheckResult:
    milestone: str
    name: str
    ok: bool
    detail: str
    skipped: bool = False
    metrics: Dict[str, Any] = field(default_factory=dict)


HttpFetchFn = Callable[[str, float], Tuple[int, str]]
SubprocessRunFn = Callable[..., subprocess.CompletedProcess]


def _reject_nonstandard_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant rejected: {token!r}")


def strict_json_loads(raw: str) -> Any:
    """Parse JSON strictly, rejecting NaN/Infinity/-Infinity."""
    return json.loads(raw, parse_constant=_reject_nonstandard_json_constant)


def is_libressl_legacy(openssl_version: Optional[str] = None) -> bool:
    """True when this Python's `ssl` is LibreSSL with major version < 3.

    macOS system Python 3.9 ships `LibreSSL 2.8.3`, which cannot negotiate
    TLS 1.3. Accepts an explicit version string for testing.
    """
    version = openssl_version if openssl_version is not None else ssl.OPENSSL_VERSION
    text = str(version).lower()
    if "libressl" not in text:
        return False
    match = re.search(r"libressl\s+(\d+)", text)
    if match is None:
        return False
    return int(match.group(1)) < 3


def is_ssl_tls_error(exc: BaseException) -> bool:
    """True when a fetch exception looks like an SSL/TLS handshake failure."""
    if isinstance(exc, (ssl.SSLCertVerificationError, ssl.SSLError)):
        return True
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if reason is not None and is_ssl_tls_error(reason):
            return True
    if isinstance(exc, (urllib.error.URLError, OSError)):
        text = str(exc).lower()
        markers = (
            "tlsv1_alert",
            "protocol_version",
            "protocol version",
            "ssl",
            "tls",
            "handshake",
            "certificate",
            "x509",
        )
        return any(marker in text for marker in markers)
    return False


def find_curl() -> Optional[str]:
    """Locate a curl binary, preferring macOS system `/usr/bin/curl`."""
    system_curl = Path("/usr/bin/curl")
    try:
        if system_curl.is_file():
            return str(system_curl)
    except OSError:
        pass
    return shutil.which("curl")


def _curl_timeout_arg(timeout_sec: float) -> int:
    """Convert a float timeout to an integer `--max-time` seconds value (>= 1)."""
    try:
        return max(1, int(timeout_sec))
    except (TypeError, ValueError):
        return 15


def curl_http_fetch(
    url: str,
    timeout_sec: float = 15.0,
    *,
    run_cmd: SubprocessRunFn = subprocess.run,
    curl_path: Optional[str] = None,
) -> Tuple[int, str]:
    """Read-only HTTPS GET via `curl -fsSL --max-time <timeout>` (2 MiB cap).

    Used as the LibreSSL fallback: macOS system curl uses Apple
    SecureTransport with modern TLS even when Python's LibreSSL cannot.
    """
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"refusing non-HTTPS URL: {url!r}")
    curl = curl_path if curl_path is not None else find_curl()
    if curl is None:
        raise FileNotFoundError("curl not found on this system for TLS fallback")
    max_time = _curl_timeout_arg(timeout_sec)
    cmd = [curl, "-fsSL", "--max-time", str(max_time), url]
    try:
        proc = run_cmd(
            cmd,
            capture_output=True,
            text=True,
            timeout=max_time + 10,
        )
    except subprocess.TimeoutExpired as exc:
        raise urllib.error.URLError(f"curl fallback timed out after {max_time}s: {exc}") from exc
    except (FileNotFoundError, OSError) as exc:
        raise urllib.error.URLError(f"curl fallback could not execute {curl!r}: {exc}") from exc
    if proc.returncode != 0:
        stderr_tail = (proc.stderr or "").strip().replace("\n", " ")[:240]
        raise urllib.error.URLError(
            f"curl fallback failed (exit {proc.returncode}) for {url}: {stderr_tail or 'no stderr output'}"
        )
    stdout = proc.stdout or ""
    if len(stdout.encode("utf-8", errors="replace")) > MAX_HTTP_RESPONSE_BYTES:
        raise ValueError(
            f"HTTP response exceeded {MAX_HTTP_RESPONSE_BYTES} byte safety cap"
        )
    return 200, stdout


def default_http_fetch(
    url: str,
    timeout_sec: float = 15.0,
    *,
    run_cmd: SubprocessRunFn = subprocess.run,
) -> Tuple[int, str]:
    """Read-only HTTPS GET with strict scheme check and 2 MiB body cap.

    Tries `urllib` first, but on macOS system Python (LibreSSL < 3.x) — or
    whenever `urllib` fails with an SSL/TLS error — automatically falls back
    to system `/usr/bin/curl` (Apple SecureTransport) so `--live` works
    without requiring Homebrew Python. If both fail, raises with an
    actionable LibreSSL / Homebrew hint.
    """
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"refusing non-HTTPS URL: {url!r}")

    def _urllib_fetch() -> Tuple[int, str]:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "mastercoin-verify-milestones/1"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                raw = resp.read(MAX_HTTP_RESPONSE_BYTES + 1)
                if len(raw) > MAX_HTTP_RESPONSE_BYTES:
                    raise ValueError(
                        f"HTTP response exceeded {MAX_HTTP_RESPONSE_BYTES} byte safety cap"
                    )
                return int(resp.status), raw.decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            raw = exc.read(MAX_HTTP_RESPONSE_BYTES + 1)[:MAX_HTTP_RESPONSE_BYTES]
            return int(exc.code), raw.decode("utf-8", errors="replace")

    curl_path = find_curl()

    # Legacy LibreSSL (macOS system Python 3.9 / LibreSSL 2.8.3): prefer curl
    # first because stdlib TLS will fail against TLS 1.3-only hosts.
    if is_libressl_legacy() and curl_path is not None:
        try:
            return curl_http_fetch(url, timeout_sec, run_cmd=run_cmd, curl_path=curl_path)
        except Exception as curl_exc:  # noqa: BLE001 — fall through to urllib below
            try:
                return _urllib_fetch()
            except Exception as urllib_exc:  # noqa: BLE001
                msg = (
                    f"HTTPS fetch failed via both curl ({curl_exc}) and urllib "
                    f"({urllib_exc}) under {ssl.OPENSSL_VERSION}; {MACOS_LIBRESSL_HINT}"
                )
                print(f"warning: {msg}", file=sys.stderr)
                raise urllib.error.URLError(msg) from urllib_exc

    try:
        return _urllib_fetch()
    except ValueError:
        # Request validation / 2 MiB cap — never a TLS issue, no fallback.
        raise
    except Exception as exc:  # noqa: BLE001
        if not is_ssl_tls_error(exc):
            raise
        if curl_path is None:
            msg = (
                f"HTTPS fetch failed with TLS error ({exc}) under {ssl.OPENSSL_VERSION} "
                f"and no curl fallback is available; {MACOS_LIBRESSL_HINT}"
            )
            print(f"warning: {msg}", file=sys.stderr)
            raise urllib.error.URLError(msg) from exc
        try:
            return curl_http_fetch(url, timeout_sec, run_cmd=run_cmd, curl_path=curl_path)
        except Exception as curl_exc:  # noqa: BLE001
            msg = (
                f"HTTPS fetch failed via both urllib ({exc}) and curl ({curl_exc}) "
                f"under {ssl.OPENSSL_VERSION}; {MACOS_LIBRESSL_HINT}"
            )
            print(f"warning: {msg}", file=sys.stderr)
            raise urllib.error.URLError(msg) from exc


def resolve_cargo() -> str:
    """Resolve cargo executable via PATH (handles Windows .cmd/.exe shims)."""
    return shutil.which("cargo") or "cargo"


def _check_zero_external_crate_deps(cargo_toml: Path) -> Tuple[bool, str]:
    """Verify a local Cargo.toml only uses local `path = "../..."` dependencies."""
    if not cargo_toml.is_file():
        return False, f"missing {cargo_toml}"
    text = cargo_toml.read_text(encoding="utf-8")
    if tomllib is not None:
        try:
            doc = tomllib.loads(text)
        except Exception as exc:
            return False, f"invalid TOML in {cargo_toml}: {exc}"
        for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
            deps = doc.get(sec)
            if not isinstance(deps, dict):
                continue
            for dep_name, spec in deps.items():
                if not (
                    isinstance(spec, dict)
                    and isinstance(spec.get("path"), str)
                    and "version" not in spec
                    and "git" not in spec
                    and "registry" not in spec
                    and "workspace" not in spec
                ):
                    return False, f"unexpected external dep {sec}.{dep_name} in {cargo_toml.name}"
        return True, "0 external crates.io dependencies"

    # Python 3.9/3.10 stdlib fallback (matches standard single-line workspace Cargo.toml)
    in_dep_sec = False
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip()
            in_dep_sec = sec in ("dependencies", "dev-dependencies", "build-dependencies")
            continue
        if in_dep_sec and "=" in line:
            key, rhs = [p.strip() for p in line.split("=", 1)]
            if "path" not in rhs or any(
                bad in rhs for bad in ("version", "git", "registry", "workspace")
            ):
                return False, f"unexpected external dep {key} in {cargo_toml.name}"
    return True, "0 external crates.io dependencies"


def _hex_byte_len(val: Any) -> Optional[int]:
    if not isinstance(val, str) or not val or (len(val) % 2) != 0 or not HEX_RE.match(val):
        return None
    return len(val) // 2


def _has_op_return(vout: Sequence[Dict[str, Any]]) -> bool:
    for out in vout:
        spk_type = str(out.get("scriptpubkey_type", "")).lower()
        spk_hex = str(out.get("scriptpubkey", "")).lower()
        if spk_type == "op_return" or spk_hex.startswith("6a"):
            return True
    return False


# ---------------------------------------------------------------------------
# Milestone #30 Checks
# ---------------------------------------------------------------------------
def check_milestone_30_offline(repo_root: Path = REPO_ROOT) -> CheckResult:
    """Verify #30 swap crate, zero-external-dep Cargo.toml, and recorded Signet/Stagenet proofs."""
    crate_dir = repo_root / "rust/crates/mastercoin-swap"
    required_files = (
        crate_dir / "Cargo.toml",
        crate_dir / "src/dleq.rs",
        crate_dir / "src/taproot_leg.rs",
        crate_dir / "src/monero_leg.rs",
        crate_dir / "src/live.rs",
        crate_dir / "tests/live_btc_xmr_swap_e2e.rs",
        crate_dir / "tests/stage_e_live_and_recovery.rs",
        repo_root / "doc/mastercoin/CLEARINGHOUSE-AND-PRIVATE-LINK.md",
    )
    missing = [str(p.relative_to(repo_root)) for p in required_files if not p.is_file()]
    if missing:
        return CheckResult(
            "30",
            "swap_30_offline_proof_and_crate",
            False,
            f"missing required #30 file(s): {', '.join(missing)}",
        )

    dep_ok, dep_msg = _check_zero_external_crate_deps(crate_dir / "Cargo.toml")
    if not dep_ok:
        return CheckResult("30", "swap_30_offline_proof_and_crate", False, dep_msg)

    doc_text = (repo_root / "doc/mastercoin/CLEARINGHOUSE-AND-PRIVATE-LINK.md").read_text(
        encoding="utf-8"
    )
    for needle in (
        SWAP_SIGNET_LOCK_TXID,
        SWAP_SIGNET_LOCK_ADDR,
        SWAP_STAGENET_REGTEST_LOCK_TXID,
        SWAP_STAGENET_REGTEST_SWEEP_TXID,
    ):
        if needle not in doc_text:
            return CheckResult(
                "30",
                "swap_30_offline_proof_and_crate",
                False,
                f"CLEARINGHOUSE-AND-PRIVATE-LINK.md missing recorded #30 proof value {needle[:16]}...",
            )

    local_cmd = "cargo " + " ".join(SWAP_LOCAL_TEST_ARGS)
    return CheckResult(
        "30",
        "swap_30_offline_proof_and_crate",
        True,
        (
            f"mastercoin-swap crate verified ({dep_msg}); recorded Signet lock "
            f"{SWAP_SIGNET_LOCK_TXID[:16]}... & Monero Stagenet proofs present; "
            f"local Rust command: `{local_cmd}`"
        ),
        metrics={
            "signet_lock_txid": SWAP_SIGNET_LOCK_TXID,
            "signet_claim_txid": SWAP_SIGNET_CLAIM_TXID,
            "stagenet_lock_txid": SWAP_STAGENET_REGTEST_LOCK_TXID,
            "stagenet_sweep_txid": SWAP_STAGENET_REGTEST_SWEEP_TXID,
            "local_test_command": local_cmd,
            "stage_e_test_command": SWAP_STAGE_E_TEST_CMD,
        },
    )


def check_milestone_30_signet_live(
    *,
    signet_api_base: str = MEMPOOL_SIGNET_API_BASE,
    fetch: HttpFetchFn = default_http_fetch,
    timeout_sec: float = 15.0,
) -> CheckResult:
    """Live verify the confirmed public Bitcoin Signet P2TR lock & Schnorr claim for #30."""
    base = signet_api_base.rstrip("/")
    lock_url = f"{base}/tx/{SWAP_SIGNET_LOCK_TXID}"
    outspends_url = f"{base}/tx/{SWAP_SIGNET_LOCK_TXID}/outspends"
    claim_url = f"{base}/tx/{SWAP_SIGNET_CLAIM_TXID}"

    try:
        l_status, l_body = fetch(lock_url, timeout_sec)
        if l_status != 200:
            return CheckResult("30", "swap_30_signet_live", False, f"lock tx HTTP {l_status}")
        lock_tx = strict_json_loads(l_body)
    except Exception as exc:
        return CheckResult("30", "swap_30_signet_live", False, f"lock tx fetch failed: {exc}")

    if lock_tx.get("txid") != SWAP_SIGNET_LOCK_TXID:
        return CheckResult("30", "swap_30_signet_live", False, "lock txid mismatch in API response")

    l_stat = lock_tx.get("status") or {}
    if l_stat.get("confirmed") is not True or l_stat.get("block_height") != SWAP_SIGNET_LOCK_BLOCK:
        return CheckResult(
            "30",
            "swap_30_signet_live",
            False,
            f"lock tx expected confirmed in block {SWAP_SIGNET_LOCK_BLOCK}, got {l_stat!r}",
        )

    vout = lock_tx.get("vout")
    if not isinstance(vout, list) or len(vout) <= SWAP_SIGNET_LOCK_VOUT:
        return CheckResult("30", "swap_30_signet_live", False, "lock tx missing vout[0]")
    lock_out = vout[SWAP_SIGNET_LOCK_VOUT]
    if (
        lock_out.get("scriptpubkey_type") != "v1_p2tr"
        or lock_out.get("scriptpubkey_address") != SWAP_SIGNET_LOCK_ADDR
        or lock_out.get("value") != SWAP_SIGNET_LOCK_SATS
    ):
        return CheckResult(
            "30",
            "swap_30_signet_live",
            False,
            (
                f"lock vout[0] mismatch: type={lock_out.get('scriptpubkey_type')!r}, "
                f"addr={lock_out.get('scriptpubkey_address')!r}, value={lock_out.get('value')!r}"
            ),
        )

    try:
        o_status, o_body = fetch(outspends_url, timeout_sec)
        if o_status != 200:
            return CheckResult("30", "swap_30_signet_live", False, f"outspends HTTP {o_status}")
        outspends = strict_json_loads(o_body)
    except Exception as exc:
        return CheckResult("30", "swap_30_signet_live", False, f"outspends fetch failed: {exc}")

    if not isinstance(outspends, list) or len(outspends) <= SWAP_SIGNET_LOCK_VOUT:
        return CheckResult("30", "swap_30_signet_live", False, "outspends missing index 0")
    os0 = outspends[SWAP_SIGNET_LOCK_VOUT]
    if os0.get("spent") is not True or os0.get("txid") != SWAP_SIGNET_CLAIM_TXID:
        return CheckResult(
            "30",
            "swap_30_signet_live",
            False,
            f"lock vout[0] not spent by expected claim tx {SWAP_SIGNET_CLAIM_TXID}: {os0!r}",
        )

    try:
        c_status, c_body = fetch(claim_url, timeout_sec)
        if c_status != 200:
            return CheckResult("30", "swap_30_signet_live", False, f"claim tx HTTP {c_status}")
        claim_tx = strict_json_loads(c_body)
    except Exception as exc:
        return CheckResult("30", "swap_30_signet_live", False, f"claim tx fetch failed: {exc}")

    if claim_tx.get("txid") != SWAP_SIGNET_CLAIM_TXID:
        return CheckResult("30", "swap_30_signet_live", False, "claim txid mismatch in API response")

    c_stat = claim_tx.get("status") or {}
    if c_stat.get("confirmed") is not True or c_stat.get("block_height") != SWAP_SIGNET_CLAIM_BLOCK:
        return CheckResult(
            "30",
            "swap_30_signet_live",
            False,
            f"claim tx expected confirmed in block {SWAP_SIGNET_CLAIM_BLOCK}, got {c_stat!r}",
        )

    c_vin = claim_tx.get("vin")
    if not isinstance(c_vin, list) or not c_vin:
        return CheckResult("30", "swap_30_signet_live", False, "claim tx missing vin[0]")
    witness = c_vin[0].get("witness")
    if (
        not isinstance(witness, list)
        or len(witness) != 1
        or _hex_byte_len(witness[0]) != SWAP_SIGNET_CLAIM_WITNESS_SIG_BYTES
    ):
        return CheckResult(
            "30",
            "swap_30_signet_live",
            False,
            f"claim tx vin[0] witness expected 1 x 64-byte Schnorr signature, got {witness!r}",
        )

    return CheckResult(
        "30",
        "swap_30_signet_live",
        True,
        (
            f"confirmed public Signet P2TR lock {SWAP_SIGNET_LOCK_TXID[:16]}... "
            f"(block {SWAP_SIGNET_LOCK_BLOCK}, {SWAP_SIGNET_LOCK_SATS} sats -> "
            f"{SWAP_SIGNET_LOCK_ADDR[:18]}...) spent by confirmed BIP-340 Schnorr claim "
            f"{SWAP_SIGNET_CLAIM_TXID[:16]}... (block {SWAP_SIGNET_CLAIM_BLOCK}, 64-byte adaptor witness)"
        ),
        metrics={
            "signet_lock_txid": SWAP_SIGNET_LOCK_TXID,
            "signet_lock_block": SWAP_SIGNET_LOCK_BLOCK,
            "signet_lock_address": SWAP_SIGNET_LOCK_ADDR,
            "signet_lock_sats": SWAP_SIGNET_LOCK_SATS,
            "signet_claim_txid": SWAP_SIGNET_CLAIM_TXID,
            "signet_claim_block": SWAP_SIGNET_CLAIM_BLOCK,
            "signet_claim_witness_bytes": SWAP_SIGNET_CLAIM_WITNESS_SIG_BYTES,
            "stagenet_lock_explorer": (
                f"https://stagenet.xmrchain.net/tx/{SWAP_STAGENET_REGTEST_LOCK_TXID}"
            ),
            "stagenet_sweep_explorer": (
                f"https://stagenet.xmrchain.net/tx/{SWAP_STAGENET_REGTEST_SWEEP_TXID}"
            ),
        },
    )


def check_milestone_30_rust_tests(
    *,
    repo_root: Path = REPO_ROOT,
    run_cmd: SubprocessRunFn = subprocess.run,
) -> CheckResult:
    """Run local Rust BTC <-> XMR atomic swap E2E test suite."""
    t0 = time.perf_counter()
    cmd = [resolve_cargo(), *SWAP_LOCAL_TEST_ARGS]
    try:
        proc = run_cmd(cmd, cwd=str(repo_root), capture_output=True, text=True)
    except (FileNotFoundError, OSError) as exc:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return CheckResult(
            "30",
            "swap_30_rust_tests",
            False,
            f"could not execute cargo: {exc}",
            metrics={"elapsed_ms": elapsed_ms},
        )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-8:]
        return CheckResult(
            "30",
            "swap_30_rust_tests",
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
            "30",
            "swap_30_rust_tests",
            False,
            "mastercoin-swap test output reported 0 passed tests",
            metrics={"elapsed_ms": elapsed_ms},
        )
    return CheckResult(
        "30",
        "swap_30_rust_tests",
        True,
        f"mastercoin-swap live_btc_xmr_swap_e2e passed ({passed} passed, 0 failed; {elapsed_ms} ms)",
        metrics={"passed": passed, "elapsed_ms": elapsed_ms},
    )


# ---------------------------------------------------------------------------
# Milestone #65 Checks (Mainnet & Signet BTC-only QSB Spend)
# ---------------------------------------------------------------------------
def check_milestone_65_offline(
    *,
    repo_root: Path = REPO_ROOT,
    run_cmd: SubprocessRunFn = subprocess.run,
) -> CheckResult:
    """Verify #65 PQSB crate (zero external deps) and run Gate 2 security-math derivation."""
    crate_dir = repo_root / "rust/crates/mastercoin-pqsb"
    gate2_script = repo_root / "contrib/mastercoin/tools/pqsb_gate2_math.py"
    required_files = (
        crate_dir / "Cargo.toml",
        crate_dir / "src/params.rs",
        crate_dir / "src/segwit_v0.rs",
        crate_dir / "src/bin/mastercoin-pqsb.rs",
        repo_root / "doc/mastercoin/PQSB-SIGNET-REHEARSAL-65.md",
        gate2_script,
    )
    missing = [str(p.relative_to(repo_root)) for p in required_files if not p.is_file()]
    if missing:
        return CheckResult(
            "65",
            "qsb_65_offline_artifacts_and_math",
            False,
            f"missing required #65 file(s): {', '.join(missing)}",
        )

    dep_ok, dep_msg = _check_zero_external_crate_deps(crate_dir / "Cargo.toml")
    if not dep_ok:
        return CheckResult("65", "qsb_65_offline_artifacts_and_math", False, dep_msg)

    t0 = time.perf_counter()
    proc = run_cmd([sys.executable, str(gate2_script)], cwd=str(repo_root), capture_output=True, text=True)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    if proc.returncode != 0 or "GATE 2 DERIVATION OK" not in proc.stdout:
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-6:]
        return CheckResult(
            "65",
            "qsb_65_offline_artifacts_and_math",
            False,
            f"pqsb_gate2_math.py failed: {' | '.join(tail)[:220]}",
            metrics={"elapsed_ms": elapsed_ms},
        )
    if "153.29 bits" not in proc.stdout or "target  80 bits" not in proc.stdout:
        return CheckResult(
            "65",
            "qsb_65_offline_artifacts_and_math",
            False,
            "pqsb_gate2_math.py output missing expected bits80 / 153.29-bit at-rest derivation",
            metrics={"elapsed_ms": elapsed_ms},
        )

    return CheckResult(
        "65",
        "qsb_65_offline_artifacts_and_math",
        True,
        (
            f"mastercoin-pqsb crate verified ({dep_msg}); pqsb_gate2_math.py passed "
            f"(bits80: ~80-bit in-flight, 153.29-bit / ~150-bit at rest; 2,526 B / 201 ops; "
            f"{elapsed_ms} ms)"
        ),
        metrics={
            "elapsed_ms": elapsed_ms,
            "at_rest_bits": 153.29,
            "in_flight_profile": "bits80",
            "mainnet_txid": QSB_MAINNET_TXID,
            "signet_txid": QSB_SIGNET_TXID,
        },
    )


def _verify_qsb_btc_only_tx(
    *,
    check_name: str,
    network_label: str,
    api_base: str,
    expected_txid: str,
    expected_block: int,
    expected_block_hash: str,
    expected_lock_addr: str,
    expected_input_sats: int,
    expected_fee_sats: int,
    expected_weight_wu: int,
    expected_funding_txid: Optional[str] = None,
    expected_funding_vout: Optional[int] = None,
    expected_single_recipient_addr: Optional[str] = None,
    expected_single_output_sats: Optional[int] = None,
    expected_locktime: Optional[int] = None,
    expected_sequence: Optional[int] = None,
    profile_label: str = "",
    fetch: HttpFetchFn = default_http_fetch,
    timeout_sec: float = 15.0,
) -> CheckResult:
    """Strictly verify a confirmed BTC-only PQSB-SegWit spend on mempool.space."""
    url = f"{api_base.rstrip('/')}/tx/{expected_txid}"
    try:
        status_code, body = fetch(url, timeout_sec)
        if status_code != 200:
            return CheckResult("65", check_name, False, f"{url} returned HTTP {status_code}")
        tx = strict_json_loads(body)
    except Exception as exc:
        return CheckResult("65", check_name, False, f"mempool.space fetch failed: {exc}")

    if not isinstance(tx, dict):
        return CheckResult("65", check_name, False, "mempool.space response is not a JSON object")

    if tx.get("txid") != expected_txid:
        return CheckResult(
            "65", check_name, False, f"txid mismatch: expected {expected_txid}, got {tx.get('txid')!r}"
        )

    status = tx.get("status")
    if not isinstance(status, dict) or status.get("confirmed") is not True:
        return CheckResult("65", check_name, False, f"tx {expected_txid} is not confirmed: {status!r}")
    if status.get("block_height") != expected_block:
        return CheckResult(
            "65",
            check_name,
            False,
            f"block_height mismatch: expected {expected_block}, got {status.get('block_height')!r}",
        )
    if status.get("block_hash") != expected_block_hash:
        return CheckResult(
            "65",
            check_name,
            False,
            f"block_hash mismatch: expected {expected_block_hash}, got {status.get('block_hash')!r}",
        )

    vin = tx.get("vin")
    vout = tx.get("vout")
    if not isinstance(vin, list) or len(vin) != 1:
        return CheckResult(
            "65",
            check_name,
            False,
            f"expected exactly 1 input (retiring PQSB lock), got {len(vin) if isinstance(vin, list) else type(vin).__name__}",
        )
    if not isinstance(vout, list) or not vout:
        return CheckResult("65", check_name, False, "missing vout list")

    vin0 = vin[0]
    if expected_funding_txid is not None and vin0.get("txid") != expected_funding_txid:
        return CheckResult(
            "65",
            check_name,
            False,
            f"funding txid mismatch: expected {expected_funding_txid}, got {vin0.get('txid')!r}",
        )
    if expected_funding_vout is not None and vin0.get("vout") != expected_funding_vout:
        return CheckResult(
            "65",
            check_name,
            False,
            f"funding vout mismatch: expected {expected_funding_vout}, got {vin0.get('vout')!r}",
        )
    if expected_locktime is not None and tx.get("locktime") != expected_locktime:
        return CheckResult(
            "65",
            check_name,
            False,
            f"locktime mismatch: expected {expected_locktime}, got {tx.get('locktime')!r}",
        )
    if expected_sequence is not None and vin0.get("sequence") != expected_sequence:
        return CheckResult(
            "65",
            check_name,
            False,
            f"sequence mismatch: expected {expected_sequence}, got {vin0.get('sequence')!r}",
        )

    prevout = vin0.get("prevout")
    if not isinstance(prevout, dict):
        return CheckResult("65", check_name, False, "missing vin[0].prevout")
    if (
        prevout.get("scriptpubkey_type") != "p2sh"
        or prevout.get("scriptpubkey_address") != expected_lock_addr
        or prevout.get("value") != expected_input_sats
    ):
        return CheckResult(
            "65",
            check_name,
            False,
            (
                f"prevout mismatch: expected p2sh {expected_lock_addr} ({expected_input_sats} sats), "
                f"got {prevout.get('scriptpubkey_type')!r} {prevout.get('scriptpubkey_address')!r} "
                f"({prevout.get('value')!r} sats)"
            ),
        )

    scriptsig_len = _hex_byte_len(vin0.get("scriptsig"))
    if scriptsig_len != QSB_P2SH_SCRIPTSIG_BYTES:
        return CheckResult(
            "65",
            check_name,
            False,
            f"P2SH-P2WSH scriptSig length mismatch: expected {QSB_P2SH_SCRIPTSIG_BYTES} B, got {scriptsig_len!r}",
        )

    witness = vin0.get("witness")
    if not isinstance(witness, list) or len(witness) != QSB_WITNESS_ITEMS:
        return CheckResult(
            "65",
            check_name,
            False,
            f"witness stack item count mismatch: expected {QSB_WITNESS_ITEMS}, got {len(witness) if isinstance(witness, list) else type(witness).__name__}",
        )
    witness_script_len = _hex_byte_len(witness[-1])
    if witness_script_len != QSB_WITNESS_SCRIPT_BYTES:
        return CheckResult(
            "65",
            check_name,
            False,
            f"witness script length mismatch: expected {QSB_WITNESS_SCRIPT_BYTES} B, got {witness_script_len!r}",
        )

    # Pure BTC-only invariant: zero OP_RETURN outputs.
    if _has_op_return(vout):
        return CheckResult(
            "65",
            check_name,
            False,
            "unexpected OP_RETURN output found in BTC-only QSB spend",
        )

    output_sum = 0
    for idx, out in enumerate(vout):
        val = out.get("value")
        if not isinstance(val, int) or val <= 0:
            return CheckResult("65", check_name, False, f"invalid vout[{idx}].value={val!r}")
        output_sum += val

    if expected_single_recipient_addr is not None:
        if len(vout) != 1:
            return CheckResult("65", check_name, False, f"expected 1 output, got {len(vout)}")
        if vout[0].get("scriptpubkey_address") != expected_single_recipient_addr:
            return CheckResult(
                "65",
                check_name,
                False,
                f"recipient mismatch: expected {expected_single_recipient_addr}, got {vout[0].get('scriptpubkey_address')!r}",
            )
    if expected_single_output_sats is not None:
        if len(vout) != 1 or vout[0].get("value") != expected_single_output_sats:
            return CheckResult(
                "65",
                check_name,
                False,
                f"output value mismatch: expected {expected_single_output_sats} sats, got {vout[0].get('value')!r}",
            )

    fee = tx.get("fee")
    if fee != expected_fee_sats or (expected_input_sats - output_sum) != expected_fee_sats:
        return CheckResult(
            "65",
            check_name,
            False,
            (
                f"fee mismatch: expected {expected_fee_sats} sats, got fee={fee!r} "
                f"(input {expected_input_sats} - outputs {output_sum} = {expected_input_sats - output_sum})"
            ),
        )

    weight = tx.get("weight")
    if weight != expected_weight_wu:
        return CheckResult(
            "65",
            check_name,
            False,
            f"weight mismatch: expected {expected_weight_wu} WU, got {weight!r}",
        )

    vsize = (weight + 3) // 4
    dest_summary = (
        f"{expected_single_output_sats:,} sats -> {expected_single_recipient_addr}"
        if expected_single_recipient_addr and expected_single_output_sats is not None
        else f"{output_sum:,} sats across {len(vout)} P2PKH outputs"
    )
    return CheckResult(
        "65",
        check_name,
        True,
        (
            f"confirmed {network_label} {profile_label} BTC-only QSB spend in block {expected_block:,}: "
            f"{expected_input_sats:,} sats from {expected_lock_addr} -> {dest_summary}, "
            f"{expected_fee_sats:,} sat fee, {expected_weight_wu:,} WU ({vsize:,} vB), "
            f"{QSB_WITNESS_ITEMS} witness items ({QSB_WITNESS_SCRIPT_BYTES:,} B script), 0 OP_RETURN"
        ),
        metrics={
            "network": network_label,
            "profile": profile_label,
            "txid": expected_txid,
            "block_height": expected_block,
            "block_hash": expected_block_hash,
            "lock_address": expected_lock_addr,
            "input_sats": expected_input_sats,
            "output_sats_total": output_sum,
            "output_count": len(vout),
            "recipient_address": expected_single_recipient_addr,
            "fee_sats": expected_fee_sats,
            "weight_wu": expected_weight_wu,
            "vsize_vb": vsize,
            "witness_items": QSB_WITNESS_ITEMS,
            "witness_script_bytes": QSB_WITNESS_SCRIPT_BYTES,
            "op_return_outputs": 0,
        },
    )


def check_milestone_65_mainnet_live(
    *,
    mainnet_api_base: str = MEMPOOL_MAINNET_API_BASE,
    fetch: HttpFetchFn = default_http_fetch,
    timeout_sec: float = 15.0,
) -> CheckResult:
    """Live verify confirmed Bitcoin Mainnet #65 BTC-only PQSB-SegWit spend."""
    return _verify_qsb_btc_only_tx(
        check_name="qsb_65_mainnet_live",
        network_label="Bitcoin Mainnet",
        api_base=mainnet_api_base,
        expected_txid=QSB_MAINNET_TXID,
        expected_block=QSB_MAINNET_BLOCK,
        expected_block_hash=QSB_MAINNET_BLOCK_HASH,
        expected_lock_addr=QSB_MAINNET_LOCK_ADDR,
        expected_input_sats=QSB_MAINNET_INPUT_SATS,
        expected_fee_sats=QSB_MAINNET_FEE_SATS,
        expected_weight_wu=QSB_MAINNET_WEIGHT_WU,
        expected_funding_txid=QSB_MAINNET_FUNDING_TXID,
        expected_funding_vout=QSB_MAINNET_FUNDING_VOUT,
        expected_single_recipient_addr=QSB_MAINNET_RECIPIENT_ADDR,
        expected_single_output_sats=QSB_MAINNET_OUTPUT_SATS,
        expected_locktime=QSB_MAINNET_LOCKTIME,
        expected_sequence=QSB_MAINNET_SEQUENCE,
        profile_label="bits80",
        fetch=fetch,
        timeout_sec=timeout_sec,
    )


def check_milestone_65_signet_live(
    *,
    signet_api_base: str = MEMPOOL_SIGNET_API_BASE,
    fetch: HttpFetchFn = default_http_fetch,
    timeout_sec: float = 15.0,
) -> CheckResult:
    """Live verify confirmed Public Bitcoin Signet #65 BTC-only PQSB-SegWit spend."""
    return _verify_qsb_btc_only_tx(
        check_name="qsb_65_signet_live",
        network_label="Public Bitcoin Signet",
        api_base=signet_api_base,
        expected_txid=QSB_SIGNET_TXID,
        expected_block=QSB_SIGNET_BLOCK,
        expected_block_hash=QSB_SIGNET_BLOCK_HASH,
        expected_lock_addr=QSB_SIGNET_LOCK_ADDR,
        expected_input_sats=QSB_SIGNET_INPUT_SATS,
        expected_fee_sats=QSB_SIGNET_FEE_SATS,
        expected_weight_wu=QSB_SIGNET_WEIGHT_WU,
        profile_label="rehearsal56",
        fetch=fetch,
        timeout_sec=timeout_sec,
    )


# ---------------------------------------------------------------------------
# Milestone #751 Checks (wraps contrib/mastercoin/tools/signet_pq_try_it.py)
# ---------------------------------------------------------------------------
def check_milestone_751_offline(repo_root: Path = REPO_ROOT) -> CheckResult:
    """Verify #751 signet_pq_try_it.py wrapper target & SIGNET-PQ-TRY-IT.md guide."""
    script_path = repo_root / "contrib/mastercoin/tools/signet_pq_try_it.py"
    guide_path = repo_root / "doc/mastercoin/SIGNET-PQ-TRY-IT.md"
    missing = [str(p.relative_to(repo_root)) for p in (script_path, guide_path) if not p.is_file()]
    if missing:
        return CheckResult(
            "751",
            "shielded_751_harness_present",
            False,
            f"missing required #751 file(s): {', '.join(missing)}",
        )

    guide_text = guide_path.read_text(encoding="utf-8")
    for needle in (
        signet_pq_try_it.FAUCET_URL,
        signet_pq_try_it.VERIFIER_URL,
        "NEVER_ACTIVATED_BLOCK",
        "#306",
    ):
        if needle not in guide_text:
            return CheckResult(
                "751",
                "shielded_751_harness_present",
                False,
                f"SIGNET-PQ-TRY-IT.md missing expected reference {needle!r}",
            )

    return CheckResult(
        "751",
        "shielded_751_harness_present",
        True,
        (
            f"wrapping contrib/mastercoin/tools/signet_pq_try_it.py (PR #867) targeting "
            f"{signet_pq_try_it.VERIFIER_URL} & {signet_pq_try_it.FAUCET_URL}; "
            f"local rehearsal command: `python3 contrib/mastercoin/tools/signet_pq_try_it.py --online`"
        ),
        metrics={
            "wrapped_script": "contrib/mastercoin/tools/signet_pq_try_it.py",
            "faucet_url": signet_pq_try_it.FAUCET_URL,
            "verifier_url": signet_pq_try_it.VERIFIER_URL,
            "verifier_api_base": signet_pq_try_it.VERIFIER_API_BASE,
        },
    )


def run_milestone_751_live(
    *,
    verify_txid: Optional[str] = None,
    fetch: HttpFetchFn = default_http_fetch,
    timeout_sec: float = 15.0,
) -> List[CheckResult]:
    """Run #751 live Signet checks via signet_pq_try_it.py."""
    faucet_res = signet_pq_try_it.check_faucet_online(fetch=fetch, timeout_sec=timeout_sec)
    verifier_res = signet_pq_try_it.check_signet_verifier_online(
        verify_txid=verify_txid,
        fetch=fetch,
        timeout_sec=timeout_sec,
    )
    return [
        CheckResult(
            "751",
            f"shielded_751_{faucet_res.name}",
            faucet_res.ok,
            faucet_res.detail,
            skipped=faucet_res.skipped,
            metrics=faucet_res.metrics,
        ),
        CheckResult(
            "751",
            f"shielded_751_{verifier_res.name}",
            verifier_res.ok,
            verifier_res.detail,
            skipped=verifier_res.skipped,
            metrics=verifier_res.metrics,
        ),
    ]


def run_milestone_751_local_rehearsal(
    *,
    repo_root: Path = REPO_ROOT,
    bin_dir: Optional[Path] = None,
    release: bool = False,
    run_cmd: SubprocessRunFn = subprocess.run,
) -> List[CheckResult]:
    """Run #751 local Rust rehearsal via signet_pq_try_it.run_rehearsal(online=False)."""
    sub_results = signet_pq_try_it.run_rehearsal(
        online=False,
        run_cargo=True,
        allow_build=True,
        release=release,
        bin_dir=bin_dir,
        repo_root=repo_root,
        run_cmd=run_cmd,
    )
    lifted: List[CheckResult] = []
    for r in sub_results:
        if r.name == "signet_online_checks":
            continue
        lifted.append(
            CheckResult(
                "751",
                f"shielded_751_{r.name}",
                r.ok,
                r.detail,
                skipped=r.skipped,
                metrics=r.metrics,
            )
        )
    return lifted


# ---------------------------------------------------------------------------
# Unified Orchestrator
# ---------------------------------------------------------------------------
def run_verification(
    *,
    live: bool = True,
    only: Optional[str] = None,
    with_cargo: bool = False,
    verify_txid: Optional[str] = None,
    bin_dir: Optional[Path] = None,
    release: bool = False,
    repo_root: Path = REPO_ROOT,
    mainnet_api_base: str = MEMPOOL_MAINNET_API_BASE,
    signet_api_base: str = MEMPOOL_SIGNET_API_BASE,
    timeout_sec: float = 15.0,
    fetch: HttpFetchFn = default_http_fetch,
    run_cmd: SubprocessRunFn = subprocess.run,
) -> List[CheckResult]:
    """Run verification checks for the selected milestone(s)."""
    if only is not None and only not in VALID_MILESTONES:
        raise ValueError(f"unsupported --only milestone {only!r}; expected one of {VALID_MILESTONES}")
    selected = (only,) if only is not None else VALID_MILESTONES

    results: List[CheckResult] = []

    if "30" in selected:
        results.append(check_milestone_30_offline(repo_root=repo_root))
        if live:
            results.append(
                check_milestone_30_signet_live(
                    signet_api_base=signet_api_base,
                    fetch=fetch,
                    timeout_sec=timeout_sec,
                )
            )
        else:
            results.append(
                CheckResult(
                    "30",
                    "swap_30_signet_live",
                    True,
                    "skipped (--offline; pass --live to verify Signet lock/claim on mempool.space)",
                    skipped=True,
                )
            )
        if with_cargo:
            results.append(check_milestone_30_rust_tests(repo_root=repo_root, run_cmd=run_cmd))
        else:
            results.append(
                CheckResult(
                    "30",
                    "swap_30_rust_tests",
                    True,
                    (
                        "skipped (pass --with-cargo to execute `cargo "
                        + " ".join(SWAP_LOCAL_TEST_ARGS)
                        + "`)"
                    ),
                    skipped=True,
                )
            )

    if "65" in selected:
        results.append(check_milestone_65_offline(repo_root=repo_root, run_cmd=run_cmd))
        if live:
            results.append(
                check_milestone_65_mainnet_live(
                    mainnet_api_base=mainnet_api_base,
                    fetch=fetch,
                    timeout_sec=timeout_sec,
                )
            )
            results.append(
                check_milestone_65_signet_live(
                    signet_api_base=signet_api_base,
                    fetch=fetch,
                    timeout_sec=timeout_sec,
                )
            )
        else:
            results.append(
                CheckResult(
                    "65",
                    "qsb_65_mainnet_live",
                    True,
                    "skipped (--offline; pass --live to verify Mainnet tx 4164f23f... on mempool.space)",
                    skipped=True,
                )
            )
            results.append(
                CheckResult(
                    "65",
                    "qsb_65_signet_live",
                    True,
                    "skipped (--offline; pass --live to verify Signet tx bd21b7c1... on mempool.space)",
                    skipped=True,
                )
            )

    if "751" in selected:
        results.append(check_milestone_751_offline(repo_root=repo_root))
        if live:
            results.extend(
                run_milestone_751_live(
                    verify_txid=verify_txid,
                    fetch=fetch,
                    timeout_sec=timeout_sec,
                )
            )
        else:
            results.append(
                CheckResult(
                    "751",
                    "shielded_751_live",
                    True,
                    (
                        f"skipped (--offline; pass --live to verify {signet_pq_try_it.VERIFIER_URL} "
                        f"and {signet_pq_try_it.FAUCET_URL})"
                    ),
                    skipped=True,
                )
            )
        if with_cargo:
            results.extend(
                run_milestone_751_local_rehearsal(
                    repo_root=repo_root,
                    bin_dir=bin_dir,
                    release=release,
                    run_cmd=run_cmd,
                )
            )
        else:
            results.append(
                CheckResult(
                    "751",
                    "shielded_751_local_rehearsal",
                    True,
                    (
                        "skipped (pass --with-cargo to run signet_pq_try_it.py local "
                        "tmsc1 / Plonky3 STARK / consensus pool rehearsal)"
                    ),
                    skipped=True,
                )
            )

    return results


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Unified 2-Minute Reproducible Verification Pack for Mastercoin Milestones "
            "#30 (BTC<->XMR), #65 (Mainnet & Signet QSB), and #751 (Shielded PQ)"
        )
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--live",
        action="store_true",
        help="Run live read-only HTTPS checks against mempool.space and signet.mastercoin.org (default)",
    )
    mode_group.add_argument(
        "--offline",
        action="store_true",
        help="Offline-only mode: skip all network requests and verify local artifacts/math only",
    )
    parser.add_argument(
        "--only",
        choices=VALID_MILESTONES,
        default=None,
        help="Verify only a single milestone: 30, 65, or 751 (default: all three)",
    )
    parser.add_argument(
        "--with-cargo",
        action="store_true",
        help="Also run local Rust cargo tests (#30 mastercoin-swap E2E and #751 signet_pq_try_it rehearsal)",
    )
    parser.add_argument(
        "--verify-txid",
        default=None,
        help="Optional 64-hex public Signet txid to inspect on signet-api.mastercoin.org for #751",
    )
    parser.add_argument(
        "--bin-dir",
        type=Path,
        default=None,
        help="Optional directory with pre-built Rust binaries for #751 --with-cargo rehearsal",
    )
    parser.add_argument(
        "--release",
        action="store_true",
        help="Use --release when building missing Rust binaries under --with-cargo",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="HTTPS request timeout in seconds (default: 15.0)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        parser.error("--timeout must be > 0")
    if args.verify_txid is not None and not TXID_RE.match(args.verify_txid):
        parser.error("--verify-txid must be a 64-character hex txid")

    live = not args.offline
    selected = (args.only,) if args.only is not None else VALID_MILESTONES
    results = run_verification(
        live=live,
        only=args.only,
        with_cargo=bool(args.with_cargo),
        verify_txid=args.verify_txid,
        bin_dir=args.bin_dir,
        release=bool(args.release),
        timeout_sec=float(args.timeout),
    )
    all_ok = all(r.ok for r in results)

    payload = {
        "ok": all_ok,
        "mode": "live" if live else "offline",
        "milestones": list(selected),
        "with_cargo": bool(args.with_cargo),
        "checks": [asdict(r) for r in results],
        "framing": HONEST_FRAMING,
    }

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        mode_tag = "LIVE" if live else "OFFLINE"
        ms_label = ", ".join(f"#{m}" for m in selected)
        print(f"=== Mastercoin Unified Milestone Verification ({ms_label} | {mode_tag}) ===")
        for r in results:
            tag = "SKIP" if r.skipped else ("PASS" if r.ok else "FAIL")
            print(f"[{tag}] #{r.milestone} {r.name}: {r.detail}")
        print("\n--- Honest Framing ---")
        print(f"  * #65 bits80 security: {HONEST_FRAMING['bits80_security_framing']}")
        print(f"  * MCQR vs QSB/PQB:     {HONEST_FRAMING['everyday_workhorse_vs_l1_vault']}")
        for m in selected:
            print(f"  * Milestone #{m:<3}:      {HONEST_FRAMING['milestone_status'][m]}")
        print(f"\nOverall: {'PASS' if all_ok else 'FAIL'}")

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
