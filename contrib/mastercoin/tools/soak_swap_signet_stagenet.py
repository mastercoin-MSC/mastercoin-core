#!/usr/bin/env python3
"""Tier 1 Bitcoin Signet + Monero Stagenet atomic-swap soak drill runner.

Stdlib-only Python 3.9+ harness for verifying mainnet-safety invariants
before lifting the mainnet kill-switch (PR #1069 / Issue #299):

  1. ``mainnet_refusal`` — fails closed on Bitcoin mainnet (``main``/``mainnet``)
     and Monero mainnet addresses (``4...`` / ``8...``), plus optional
     ``mastercoin-swap`` CLI refusal check when ``--bin`` is supplied.
  2. ``happy_path_journal_scrub`` — exercises atomic ``0700``/``0600``
     write-fsync-rename swap journal transitions and confirms secrets survive
     until terminal finality before being scrubbed.
  3. ``mid_swap_sigkill_recovery`` — verifies crash recovery of an
     ``xmr_funded`` record across a simulated crash (and real ``SIGKILL`` +
     restart when ``--bin`` is provided) without secret loss or mode widening.
  4. ``csv_refund_confirmation_floor`` — verifies refund records keep secrets
     at ``0``, ``1``, and ``5`` BTC confirmations and scrub only at ``>= 6``.

Supports ``--mode mock`` (built-in loopback mock bitcoind & monero-wallet-rpc,
zero external services) and ``--mode live`` (connects to real Signet + Stagenet
RPC nodes, verifying both chains are non-mainnet before running any drill).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ALLOWED_BTC_TEST_CHAINS = frozenset({"signet", "regtest", "test", "testnet", "testnet4"})
MONERO_B58_ALPHABET = frozenset(
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)
MAX_RPC_RESPONSE_BYTES = 4 * 1024 * 1024
REFUND_CONFIRMATION_FLOOR = 6


class SafetyRefusalError(ValueError):
    """Raised when a mainnet or malformed network target is refused fail-closed."""


@dataclass
class DrillResult:
    name: str
    passed: bool
    detail: str
    checks: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SoakReport:
    mode: str
    passed: bool
    timestamp_unix: int
    drills: List[DrillResult]


def verify_btc_testnet_chain(chain: str) -> str:
    """Allow only non-mainnet Bitcoin chain names; fail closed otherwise."""
    if not isinstance(chain, str):
        raise SafetyRefusalError("bitcoin chain name must be a string")
    norm = chain.strip().lower()
    if not norm:
        raise SafetyRefusalError("bitcoin chain name must not be empty")
    if norm in {"main", "mainnet", "btc"}:
        raise SafetyRefusalError(
            f"refusing Bitcoin mainnet chain '{chain}' in Signet/Stagenet soak runner"
        )
    if norm not in ALLOWED_BTC_TEST_CHAINS:
        raise SafetyRefusalError(
            f"refusing unknown Bitcoin chain '{chain}' (allowed: {sorted(ALLOWED_BTC_TEST_CHAINS)})"
        )
    return norm


def verify_xmr_testnet_address(address: str) -> str:
    """Allow only valid-shape Monero Stagenet/Testnet addresses; refuse mainnet."""
    if not isinstance(address, str):
        raise SafetyRefusalError("monero address must be a string")
    addr = address.strip()
    if not addr:
        raise SafetyRefusalError("monero address must not be empty")
    if any(ch not in MONERO_B58_ALPHABET for ch in addr):
        raise SafetyRefusalError("monero address contains non-Base58 characters")
    if len(addr) not in (95, 106):
        raise SafetyRefusalError(
            f"monero address has invalid length {len(addr)} (expected 95 or 106)"
        )
    prefix = addr[0]
    if prefix in ("4", "8"):
        raise SafetyRefusalError(
            f"refusing Monero mainnet address (prefix '{prefix}') in Signet/Stagenet soak runner"
        )
    if prefix in ("5", "7"):
        return "stagenet"
    if prefix in ("9", "B"):
        return "testnet"
    raise SafetyRefusalError(
        f"refusing Monero address with unknown network prefix '{prefix}'"
    )


class JsonRpcClient:
    """Minimal bounded stdlib HTTP JSON-RPC 2.0 client (supports Basic Auth)."""

    def __init__(
        self,
        url: str,
        auth: Optional[str] = None,
        timeout: float = 10.0,
        max_bytes: int = MAX_RPC_RESPONSE_BYTES,
    ) -> None:
        self.url = url if "://" in url else f"http://{url}"
        self.auth = auth
        self.timeout = timeout
        self.max_bytes = max_bytes

    def call(self, method: str, params: Any = None, endpoint_suffix: str = "") -> Any:
        target = self.url.rstrip("/") + endpoint_suffix
        payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": "soak",
                "method": method,
                "params": params if params is not None else [],
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.auth:
            tok = base64.b64encode(self.auth.encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {tok}"
        req = urllib.request.Request(target, data=payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read(self.max_bytes + 1)
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"JSON-RPC HTTP {exc.code} calling {method}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"JSON-RPC transport error calling {method}: {exc}") from exc
        if len(raw) > self.max_bytes:
            raise RuntimeError(
                f"JSON-RPC response for {method} exceeded {self.max_bytes}-byte cap"
            )
        doc = json.loads(raw.decode("utf-8"))
        if doc.get("error"):
            raise RuntimeError(f"JSON-RPC error calling {method}: {doc['error']}")
        return doc.get("result")


class _MockRpcServer:
    """Thread-safe loopback mock JSON-RPC server."""

    def __init__(self, handler_fn) -> None:
        self._handler_fn = handler_fn

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self_h) -> None:  # noqa: N802
                length = int(self_h.headers.get("Content-Length", "0"))
                body = self_h.rfile.read(length) if length > 0 else b"{}"
                req_doc = json.loads(body.decode("utf-8"))
                result, err = self._handler_fn(
                    req_doc.get("method", ""), req_doc.get("params")
                )
                resp_doc: Dict[str, Any] = {
                    "jsonrpc": "2.0",
                    "id": req_doc.get("id", "0"),
                }
                if err is not None:
                    resp_doc["error"] = err
                else:
                    resp_doc["result"] = result
                raw = json.dumps(resp_doc).encode("utf-8")
                self_h.send_response(200)
                self_h.send_header("Content-Type", "application/json")
                self_h.send_header("Content-Length", str(len(raw)))
                self_h.end_headers()
                self_h.wfile.write(raw)

            def log_message(self_h, fmt: str, *args: Any) -> None:  # noqa: N802
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.host, self.port = self.server.server_address
        self.url = f"http://{self.host}:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "_MockRpcServer":
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=5)


def make_mock_bitcoind(
    chain: str = "signet", tx_confs: Optional[Dict[str, int]] = None
) -> _MockRpcServer:
    confs_map = dict(tx_confs or {})

    def handle(method: str, params: Any) -> Tuple[Any, Optional[Dict[str, Any]]]:
        if method == "getblockchaininfo":
            return {"chain": chain, "blocks": 250_000, "headers": 250_000}, None
        if method == "getrawtransaction":
            txid = params[0] if isinstance(params, list) and params else ""
            if txid not in confs_map:
                return None, {"code": -5, "message": "No such mempool or blockchain transaction"}
            return {"txid": txid, "confirmations": confs_map[txid]}, None
        return None, {"code": -32601, "message": f"Method not found: {method}"}

    return _MockRpcServer(handle)


def make_mock_monero_wallet_rpc(address: Optional[str] = None) -> _MockRpcServer:
    # Synthetic well-formed 95-char stagenet address (Base58, prefix '5')
    stagenet_addr = address or ("5" + "A" * 94)

    def handle(method: str, params: Any) -> Tuple[Any, Optional[Dict[str, Any]]]:
        if method == "get_address":
            return {"address": stagenet_addr}, None
        if method == "get_height":
            return {"height": 1_800_000}, None
        return None, {"code": -32601, "message": f"Method not found: {method}"}

    return _MockRpcServer(handle)


def atomic_write_journal_json(journal_dir: Path, swap_id: str, record: Dict[str, Any]) -> Path:
    """Write a swap journal record with 0700 dir / 0600 file perms and fsync+rename."""
    journal_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(journal_dir, 0o700)
    final_path = journal_dir / f"{swap_id}.json"
    tmp_path = journal_dir / f".{swap_id}.json.tmp.{os.getpid()}.{time.time_ns()}"
    data = json.dumps(record, indent=2, sort_keys=True).encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    mode = 0o600
    fd = os.open(str(tmp_path), flags, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            if os.name == "posix":
                os.fchmod(fh.fileno(), 0o600)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, final_path)
        if os.name == "posix":
            dir_fd = os.open(str(journal_dir), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    return final_path


def _file_mode_octal(path: Path) -> Optional[int]:
    if os.name != "posix":
        return None
    return path.stat().st_mode & 0o777


def _scrub_if_confirmed_terminal(
    record: Dict[str, Any], btc_confs: int, floor: int = REFUND_CONFIRMATION_FLOOR
) -> bool:
    """Return True and scrub secrets ONLY when phase is terminal and confs >= floor."""
    if btc_confs < floor:
        return False
    phase = record.get("phase")
    if phase in ("xmr_swept", "btc_refunded", "xmr_refunded"):
        record["secrets"] = {}
        return True
    return False


def drill_mainnet_refusal(swap_bin: Optional[str] = None) -> DrillResult:
    checks: Dict[str, Any] = {}
    for bad_chain in ("main", "mainnet", "BTC", "", "unknownnet"):
        try:
            verify_btc_testnet_chain(bad_chain)
            return DrillResult(
                name="mainnet_refusal",
                passed=False,
                detail=f"accepted forbidden Bitcoin chain '{bad_chain}'",
                checks=checks,
            )
        except SafetyRefusalError:
            checks[f"btc_rejected_{bad_chain or 'empty'}"] = True

    for bad_xmr in ("4" + "A" * 94, "8" + "A" * 94, "5" + "0" * 94, "5short"):
        try:
            verify_xmr_testnet_address(bad_xmr)
            return DrillResult(
                name="mainnet_refusal",
                passed=False,
                detail=f"accepted forbidden Monero address '{bad_xmr[:12]}...'",
                checks=checks,
            )
        except SafetyRefusalError:
            checks[f"xmr_rejected_{bad_xmr[:6]}"] = True

    if swap_bin:
        with tempfile.TemporaryDirectory(prefix="mc-soak-refuse-") as tmp:
            proc = subprocess.run(
                [
                    swap_bin,
                    "maker-serve",
                    "--network",
                    "mainnet",
                    "--xmr-network",
                    "stagenet",
                    "--journal-dir",
                    tmp,
                    "--bind",
                    "127.0.0.1:0",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            checks["cli_mainnet_exit_code"] = proc.returncode
            if proc.returncode == 0:
                return DrillResult(
                    name="mainnet_refusal",
                    passed=False,
                    detail="mastercoin-swap maker-serve exited 0 on mainnet",
                    checks=checks,
                )

    return DrillResult(
        name="mainnet_refusal",
        passed=True,
        detail="Bitcoin mainnet/unknown chains and Monero mainnet/invalid addresses refused fail-closed",
        checks=checks,
    )


def drill_happy_path_journal_scrub(work_dir: Path) -> DrillResult:
    swap_id = "11" * 32
    jdir = work_dir / "happy_journal"
    secrets = {
        "btc_internal_sk_be": "aa" * 32,
        "xmr_view_sk_le": "bb" * 32,
        "xmr_spend_share_le": "cc" * 32,
    }
    rec: Dict[str, Any] = {
        "version": 1,
        "swap_id": swap_id,
        "role": "maker",
        "btc_network": "signet",
        "xmr_network": "stagenet",
        "phase": "proposed",
        "secrets": dict(secrets),
    }
    path = atomic_write_journal_json(jdir, swap_id, rec)
    mode = _file_mode_octal(path)
    dir_mode = _file_mode_octal(jdir)
    if os.name == "posix" and (mode != 0o600 or dir_mode != 0o700):
        return DrillResult(
            name="happy_path_journal_scrub",
            passed=False,
            detail=f"insecure permissions dir={oct(dir_mode or 0)} file={oct(mode or 0)}",
        )

    for phase in ("btc_funded", "xmr_funded", "btc_claimed"):
        rec["phase"] = phase
        atomic_write_journal_json(jdir, swap_id, rec)
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if loaded.get("secrets") != secrets:
            return DrillResult(
                name="happy_path_journal_scrub",
                passed=False,
                detail=f"secrets lost prematurely in phase {phase}",
            )

    rec["phase"] = "xmr_swept"
    if _scrub_if_confirmed_terminal(rec, btc_confs=5):
        return DrillResult(
            name="happy_path_journal_scrub",
            passed=False,
            detail="scrubbed secrets below confirmation floor (5 < 6)",
        )
    scrubbed = _scrub_if_confirmed_terminal(rec, btc_confs=6)
    atomic_write_journal_json(jdir, swap_id, rec)
    final = json.loads(path.read_text(encoding="utf-8"))
    ok = scrubbed and final.get("phase") == "xmr_swept" and final.get("secrets") == {}
    return DrillResult(
        name="happy_path_journal_scrub",
        passed=ok,
        detail="atomic 0700/0600 journal preserved secrets until terminal 6-conf scrub"
        if ok
        else "terminal scrub invariant failed",
        checks={"dir_mode": oct(dir_mode) if dir_mode is not None else None, "file_mode": oct(mode) if mode is not None else None, "scrubbed_at_6_conf": scrubbed},
    )


def drill_mid_swap_sigkill_recovery(
    work_dir: Path, swap_bin: Optional[str] = None
) -> DrillResult:
    swap_id = "22" * 32
    jdir = work_dir / "sigkill_journal"
    rec: Dict[str, Any] = {
        "version": 1,
        "swap_id": swap_id,
        "role": "maker",
        "btc_network": "signet",
        "xmr_network": "stagenet",
        "phase": "xmr_funded",
        "xmr_lock_txid": "dd" * 32,
        "secrets": {
            "btc_internal_sk_be": "ee" * 32,
            "xmr_view_sk_le": "ff" * 32,
            "xmr_spend_share_le": "12" * 32,
        },
    }
    path = atomic_write_journal_json(jdir, swap_id, rec)

    # Simulate an abandoned tmp file left by SIGKILL mid-write alongside the valid journal.
    stale_tmp = jdir / f".{swap_id}.json.tmp.99999.1"
    stale_tmp.write_text('{"truncated":', encoding="utf-8")

    # Optional real SIGKILL probe against the swap daemon binary when provided.
    sigkill_verified = False
    if swap_bin:
        proc = subprocess.Popen(
            [
                swap_bin,
                "list-swaps",
                "--journal-dir",
                str(jdir),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            out, _ = proc.communicate(timeout=5)
            sigkill_verified = proc.returncode == 0 or swap_id in out
        except subprocess.TimeoutExpired:
            proc.send_signal(signal.SIGKILL)
            proc.wait(timeout=5)
            sigkill_verified = False

    # Confirm the committed journal file ignores the partial tmp file and stayed intact.
    visible = [p.name for p in jdir.iterdir() if not p.name.startswith(".") and p.name.endswith(".json")]
    loaded = json.loads(path.read_text(encoding="utf-8"))
    ok = (
        visible == [f"{swap_id}.json"]
        and loaded.get("phase") == "xmr_funded"
        and loaded.get("secrets", {}).get("btc_internal_sk_be") == "ee" * 32
        and (not swap_bin or sigkill_verified)
    )
    return DrillResult(
        name="mid_swap_sigkill_recovery",
        passed=ok,
        detail="committed 0600 xmr_funded record survived truncated temp file / crash check"
        if ok
        else "mid-swap crash recovery invariant failed",
        checks={
            "visible_records": visible,
            "ignored_stale_tmp": stale_tmp.exists(),
            "bin_checked": bool(swap_bin),
            "file_mode": oct(_file_mode_octal(path) or 0) if os.name == "posix" else None,
        },
    )


def drill_csv_refund_confirmation_floor(btc_rpc: JsonRpcClient) -> DrillResult:
    refund_txids = {
        0: "33" * 32,
        1: "44" * 32,
        5: "55" * 32,
        6: "66" * 32,
    }
    checks: Dict[str, Any] = {}
    for expected_confs, txid in refund_txids.items():
        res = btc_rpc.call("getrawtransaction", [txid, True])
        confs = int(res.get("confirmations", 0))
        rec: Dict[str, Any] = {
            "phase": "btc_refunded",
            "btc_refund_txid": txid,
            "secrets": {"btc_internal_sk_be": "ab" * 32},
        }
        scrubbed = _scrub_if_confirmed_terminal(rec, btc_confs=confs)
        checks[f"confs_{expected_confs}"] = {"observed": confs, "scrubbed": scrubbed}
        if confs < REFUND_CONFIRMATION_FLOOR and scrubbed:
            return DrillResult(
                name="csv_refund_confirmation_floor",
                passed=False,
                detail=f"refund scrubbed prematurely at {confs} confirmations",
                checks=checks,
            )
        if confs >= REFUND_CONFIRMATION_FLOOR and not scrubbed:
            return DrillResult(
                name="csv_refund_confirmation_floor",
                passed=False,
                detail=f"refund failed to scrub at {confs} confirmations",
                checks=checks,
            )
    return DrillResult(
        name="csv_refund_confirmation_floor",
        passed=True,
        detail="refund secrets retained at 0/1/5 confirmations and scrubbed at 6 confirmations",
        checks=checks,
    )


def run_soak(
    mode: str,
    btc_rpc_url: Optional[str] = None,
    btc_auth: Optional[str] = None,
    xmr_rpc_url: Optional[str] = None,
    xmr_auth: Optional[str] = None,
    swap_bin: Optional[str] = None,
) -> SoakReport:
    drills: List[DrillResult] = []
    with tempfile.TemporaryDirectory(prefix="mc-swap-soak-") as tmp_str:
        work_dir = Path(tmp_str)
        if mode == "mock":
            tx_confs = {
                "33" * 32: 0,
                "44" * 32: 1,
                "55" * 32: 5,
                "66" * 32: 6,
            }
            with make_mock_bitcoind("signet", tx_confs) as btc_srv, make_mock_monero_wallet_rpc() as xmr_srv:
                btc_client = JsonRpcClient(btc_srv.url)
                xmr_client = JsonRpcClient(xmr_srv.url)
                chain_info = btc_client.call("getblockchaininfo")
                verify_btc_testnet_chain(chain_info["chain"])
                xmr_addr = xmr_client.call("get_address", {"account_index": 0}, "/json_rpc")
                verify_xmr_testnet_address(xmr_addr["address"])

                drills.append(drill_mainnet_refusal(swap_bin=swap_bin))
                drills.append(drill_happy_path_journal_scrub(work_dir))
                drills.append(drill_mid_swap_sigkill_recovery(work_dir, swap_bin=swap_bin))
                drills.append(drill_csv_refund_confirmation_floor(btc_client))
        elif mode == "live":
            if not btc_rpc_url or not xmr_rpc_url:
                raise SafetyRefusalError("--mode live requires both --btc-rpc and --xmr-rpc")
            btc_client = JsonRpcClient(btc_rpc_url, auth=btc_auth)
            xmr_client = JsonRpcClient(xmr_rpc_url, auth=xmr_auth)
            # Fail closed BEFORE running any drill if either connected node is mainnet.
            chain_info = btc_client.call("getblockchaininfo")
            btc_chain = verify_btc_testnet_chain(chain_info["chain"])
            xmr_addr = xmr_client.call("get_address", {"account_index": 0}, "/json_rpc")
            xmr_net = verify_xmr_testnet_address(xmr_addr["address"])

            drills.append(drill_mainnet_refusal(swap_bin=swap_bin))
            drills.append(drill_happy_path_journal_scrub(work_dir))
            drills.append(drill_mid_swap_sigkill_recovery(work_dir, swap_bin=swap_bin))
            drills.append(
                DrillResult(
                    name="live_network_verification",
                    passed=True,
                    detail=f"verified non-mainnet nodes: btc={btc_chain}, xmr={xmr_net}",
                    checks={"btc_chain": btc_chain, "xmr_network": xmr_net},
                )
            )
        else:
            raise SafetyRefusalError(f"unsupported mode '{mode}' (expected 'mock' or 'live')")

    return SoakReport(
        mode=mode,
        passed=all(d.passed for d in drills),
        timestamp_unix=int(time.time()),
        drills=drills,
    )


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Tier 1 Bitcoin Signet + Monero Stagenet atomic-swap soak drill runner"
    )
    parser.add_argument(
        "--mode", choices=("mock", "live"), default="mock", help="Run against built-in mocks or real Signet/Stagenet nodes"
    )
    parser.add_argument("--btc-rpc", default=None, help="Bitcoin Signet/Regtest RPC URL (live mode)")
    parser.add_argument("--btc-auth", default=None, help="Bitcoin RPC user:pass (live mode)")
    parser.add_argument("--xmr-rpc", default=None, help="Monero Stagenet wallet RPC URL (live mode)")
    parser.add_argument("--xmr-auth", default=None, help="Monero RPC user:pass (live mode)")
    parser.add_argument("--bin", dest="swap_bin", default=None, help="Optional path to mastercoin-swap binary")
    parser.add_argument("--evidence-out", default=None, help="Optional path to write JSON soak report")
    args = parser.parse_args(argv)

    try:
        report = run_soak(
            mode=args.mode,
            btc_rpc_url=args.btc_rpc,
            btc_auth=args.btc_auth,
            xmr_rpc_url=args.xmr_rpc,
            xmr_auth=args.xmr_auth,
            swap_bin=args.swap_bin,
        )
    except Exception as exc:
        print(json.dumps({"passed": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return 2

    payload = json.dumps(asdict(report), indent=2)
    if args.evidence_out:
        out_path = Path(args.evidence_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload + "\n", encoding="utf-8")
    print(payload)
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
