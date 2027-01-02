#!/usr/bin/env python3
"""Tier 2 EVM <-> Monero Atomic-Swap Soak Drill Runner (stdlib-only Python 3.9+).

Exercises four deterministic safety drills against either an ephemeral loopback
mock JSON-RPC server (`--mode mock`) or a live EVM testnet RPC (`--mode live`):

  1. evm_mainnet_refusal:
       Hard-refuses every mainnet EVM chain ID (1, 42161, 8453, 10, 137) and
       admits only allowlisted testnets (11155111, 421614, 84532, 11155420, 31337).
  2. rpc_chain_id_and_bytecode_pin:
       Verifies eth_chainId matches the requested testnet chain ID, refuses empty
       EOA bytecode, detects EIP-1167 proxies and executable DELEGATECALL (0xf4)
       or SELFDESTRUCT (0xff) opcodes while skipping PUSH1..PUSH32 immediate data,
       and verifies pure-Python Keccak-256 runtime bytecode hash pinning.
  3. evm_timelock_and_sigkill_journal_recovery:
       Validates (t0, t1) bounds (MIN_TIMEOUT_DELTA=300s, MAX_LOCK_DURATION=30d),
       spawns a child process that atomically persists a 0700/0600 EVM journal JSON
       containing secret fields, terminates it mid-swap via SIGKILL, recovers the
       revealed secret via O(1) eth_call (revealedSecret(bytes32)), and scrubs
       secrets only once the confirmation floor (xmr_confs >= 10) is satisfied.
  4. rpc_stall_and_clock_skew_refusal:
       Refuses RPC head timestamps lagging host clock by > 1800s (sequencer halt)
       or leading host clock by > 300s (clock skew), and refuses claim() inside
       the final 1800s safety buffer prior to t1.
"""

from __future__ import annotations

import argparse
import dataclasses
import http.server
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

MAINNET_EVM_CHAIN_IDS = frozenset({1, 42161, 8453, 10, 137})
TESTNET_EVM_CHAIN_IDS = frozenset({11155111, 421614, 84532, 11155420, 31337})

MIN_TIMEOUT_DELTA_SECS = 300
MAX_LOCK_DURATION_SECS = 30 * 24 * 60 * 60
MAX_RPC_STALL_SECS = 1_800
MAX_RPC_FUTURE_SKEW_SECS = 300
MIN_CLAIM_SAFETY_SECS = 1_800
MIN_XMR_CONFS_SCRUB_FLOOR = 10

EIP1167_PREFIX = bytes.fromhex("363d3d373d3d3d363d73")
EIP1167_SUFFIX = bytes.fromhex("5af43d82803e903d91602b57fd5bf3")

# Standard Keccak-f[1600] constants (FIPS-202 permutation, pre-SHA3 0x01 pad).
_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_ROTC = (
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
)
_KECCAK_PILN = (
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
)
_MASK64 = (1 << 64) - 1


def _rotl64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK64


def _keccak_f1600(st: List[int]) -> None:
    for rc in _KECCAK_RC:
        bc = [st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20] for i in range(5)]
        for i in range(5):
            t = bc[(i + 4) % 5] ^ _rotl64(bc[(i + 1) % 5], 1)
            for j in range(0, 25, 5):
                st[j + i] ^= t
        t = st[1]
        for i in range(24):
            j = _KECCAK_PILN[i]
            tmp = st[j]
            st[j] = _rotl64(t, _KECCAK_ROTC[i])
            t = tmp
        for j in range(0, 25, 5):
            row = st[j : j + 5]
            for i in range(5):
                st[j + i] = row[i] ^ ((~row[(i + 1) % 5]) & row[(i + 2) % 5])
        st[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Ethereum Keccak-256 (domain separator 0x01, NOT NIST SHA3-256 0x06)."""
    rate = 136  # 1088 bits
    st = [0] * 25
    buf = bytearray(data)
    buf.append(0x01)
    while len(buf) % rate != 0:
        buf.append(0x00)
    buf[-1] |= 0x80
    for off in range(0, len(buf), rate):
        for i in range(rate // 8):
            st[i] ^= int.from_bytes(buf[off + i * 8 : off + i * 8 + 8], "little")
        _keccak_f1600(st)
    out = bytearray()
    for i in range(4):
        out.extend(st[i].to_bytes(8, "little"))
    return bytes(out)


def keccak256_hex(data: bytes) -> str:
    return keccak256(data).hex()


class SoakRefusal(ValueError):
    """Raised when a fail-closed EVM swap safety invariant refuses an operation."""


def check_testnet_chain_id(chain_id: int) -> None:
    if isinstance(chain_id, bool) or not isinstance(chain_id, int) or chain_id <= 0:
        raise SoakRefusal(f"invalid chain_id: {chain_id!r}")
    if chain_id in MAINNET_EVM_CHAIN_IDS:
        raise SoakRefusal(
            f"refusing mainnet EVM chain_id={chain_id} in soak runner (hard-blocked)"
        )
    if chain_id not in TESTNET_EVM_CHAIN_IDS:
        raise SoakRefusal(
            f"chain_id={chain_id} is not in allowlisted EVM testnets {sorted(TESTNET_EVM_CHAIN_IDS)}"
        )


def scan_bytecode_for_proxy(code: bytes) -> List[str]:
    """Walk EVM runtime opcodes (skipping PUSH1..PUSH32 data) for upgrade/destroy hazards."""
    findings: List[str] = []
    if len(code) == 0:
        return ["empty_bytecode"]
    if EIP1167_PREFIX in code and (
        len(code) == 45 and code.startswith(EIP1167_PREFIX) and code.endswith(EIP1167_SUFFIX)
        or EIP1167_SUFFIX in code
    ):
        findings.append("eip1167_minimal_proxy")

    i = 0
    n = len(code)
    has_delegatecall = False
    has_selfdestruct = False
    while i < n:
        op = code[i]
        if 0x60 <= op <= 0x7F:
            # PUSH1 (0x60) skips 1 immediate byte ... PUSH32 (0x7f) skips 32 bytes.
            i += 1 + (op - 0x5F)
            continue
        if op == 0xF4:
            has_delegatecall = True
        elif op == 0xFF:
            has_selfdestruct = True
        i += 1

    if has_delegatecall:
        findings.append("executable_delegatecall")
    if has_selfdestruct:
        findings.append("executable_selfdestruct")
    return findings


def validate_timelocks(now_ts: int, t0: int, t1: int) -> None:
    if t0 < now_ts + MIN_TIMEOUT_DELTA_SECS:
        raise SoakRefusal(
            f"t0={t0} < now+{MIN_TIMEOUT_DELTA_SECS} ({now_ts + MIN_TIMEOUT_DELTA_SECS})"
        )
    if t1 < t0 + MIN_TIMEOUT_DELTA_SECS:
        raise SoakRefusal(
            f"t1={t1} < t0+{MIN_TIMEOUT_DELTA_SECS} ({t0 + MIN_TIMEOUT_DELTA_SECS})"
        )
    if t1 > now_ts + MAX_LOCK_DURATION_SECS:
        raise SoakRefusal(
            f"t1={t1} > now+MAX_LOCK_DURATION ({now_ts + MAX_LOCK_DURATION_SECS})"
        )


def check_rpc_clock_and_claim_safety(
    host_now: int,
    head_ts: int,
    t1: Optional[int] = None,
    attempting_claim: bool = False,
) -> None:
    if head_ts > host_now + MAX_RPC_FUTURE_SKEW_SECS:
        raise SoakRefusal(
            f"RPC head timestamp {head_ts} leads host clock {host_now} by > {MAX_RPC_FUTURE_SKEW_SECS}s"
        )
    if host_now - head_ts > MAX_RPC_STALL_SECS:
        raise SoakRefusal(
            f"RPC head timestamp {head_ts} lags host clock {host_now} by > {MAX_RPC_STALL_SECS}s (possible sequencer halt)"
        )
    if attempting_claim and t1 is not None:
        effective_now = max(host_now, head_ts)
        if effective_now + MIN_CLAIM_SAFETY_SECS >= t1:
            raise SoakRefusal(
                f"refusing claim() within final {MIN_CLAIM_SAFETY_SECS}s safety margin before t1={t1}"
            )


def _rpc_call(rpc_url: str, method: str, params: List[Any], timeout: float = 10.0) -> Any:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    ).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
    except urllib.error.URLError as e:
        raise SoakRefusal(f"RPC {method} transport error: {e}") from e
    body = json.loads(raw)
    if "error" in body and body["error"] is not None:
        raise SoakRefusal(f"RPC {method} error: {body['error']}")
    return body.get("result")


def verify_rpc_chain_and_escrow(
    rpc_url: str,
    expected_chain_id: int,
    escrow_addr: str,
    expected_code_keccak256: Optional[str] = None,
) -> Dict[str, Any]:
    check_testnet_chain_id(expected_chain_id)
    if not (
        escrow_addr.startswith("0x")
        and len(escrow_addr) == 42
        and all(c in "0123456789abcdefABCDEF" for c in escrow_addr[2:])
    ):
        raise SoakRefusal(f"invalid EVM escrow address: {escrow_addr!r}")

    chain_hex = _rpc_call(rpc_url, "eth_chainId", [])
    if not isinstance(chain_hex, str) or not chain_hex.startswith("0x"):
        raise SoakRefusal(f"malformed eth_chainId response: {chain_hex!r}")
    actual_chain_id = int(chain_hex, 16)
    if actual_chain_id in MAINNET_EVM_CHAIN_IDS:
        raise SoakRefusal(f"RPC reported mainnet chain_id={actual_chain_id}; aborting")
    if actual_chain_id != expected_chain_id:
        raise SoakRefusal(
            f"eth_chainId mismatch: RPC={actual_chain_id} != expected={expected_chain_id}"
        )

    code_hex = _rpc_call(rpc_url, "eth_getCode", [escrow_addr, "latest"])
    if not isinstance(code_hex, str) or not code_hex.startswith("0x"):
        raise SoakRefusal(f"malformed eth_getCode response: {code_hex!r}")
    raw_hex = code_hex[2:]
    if len(raw_hex) == 0:
        raise SoakRefusal(f"escrow {escrow_addr} has empty runtime bytecode (EOA / undeployed)")
    if len(raw_hex) % 2 != 0:
        raise SoakRefusal("eth_getCode returned odd-length hex")
    code = bytes.fromhex(raw_hex)

    hazards = scan_bytecode_for_proxy(code)
    if hazards:
        raise SoakRefusal(f"escrow {escrow_addr} bytecode failed safety scan: {hazards}")

    code_hash = keccak256_hex(code)
    if expected_code_keccak256 is not None:
        pin = expected_code_keccak256.lower().removeprefix("0x")
        if len(pin) != 64 or any(c not in "0123456789abcdef" for c in pin):
            raise SoakRefusal(f"invalid expected_code_keccak256: {expected_code_keccak256!r}")
        if code_hash != pin:
            raise SoakRefusal(
                f"escrow bytecode keccak256 mismatch: actual=0x{code_hash} != expected=0x{pin}"
            )

    return {
        "chain_id": actual_chain_id,
        "escrow": escrow_addr,
        "code_bytes": len(code),
        "code_keccak256": f"0x{code_hash}",
    }


def _atomic_write_journal(journal_dir: str, swap_id: str, record: Dict[str, Any]) -> str:
    os.makedirs(journal_dir, mode=0o700, exist_ok=True)
    os.chmod(journal_dir, 0o700)
    target = os.path.join(journal_dir, f"{swap_id}.json")
    tmp = f"{target}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        data = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, target)
    return target


def scrub_journal_secrets(journal_path: str, xmr_confs: int) -> bool:
    """Scrub secret scalars only after the Monero confirmation floor is met."""
    if xmr_confs < MIN_XMR_CONFS_SCRUB_FLOOR:
        return False
    with open(journal_path, "r", encoding="utf-8") as f:
        rec = json.load(f)
    rec["secrets"] = {"s_a": None, "s_b": None, "xmr_spend_share": None}
    rec["phase"] = "settled"
    _atomic_write_journal(os.path.dirname(journal_path), rec["swap_id"], rec)
    return True


def _start_mock_evm_rpc(
    state: Dict[str, Any],
) -> Tuple[http.server.ThreadingHTTPServer, str]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            method = req.get("method")
            params = req.get("params", [])
            result: Any = None
            if method == "eth_chainId":
                result = hex(state["chain_id"])
            elif method == "eth_getCode":
                addr = params[0].lower()
                result = "0x" + state["codes"].get(addr, b"").hex()
            elif method == "eth_getBlockByNumber":
                result = {"timestamp": hex(state["head_ts"])}
            elif method == "eth_call":
                call_data = params[0].get("data", "") if params else ""
                result = state["revealed_secrets"].get(call_data, "0x" + "00" * 32)
            resp = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1), "result": result}).encode(
                "utf-8"
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, f"http://127.0.0.1:{port}"


@dataclasses.dataclass
class DrillResult:
    name: str
    passed: bool
    detail: str


def _expect_refusal(fn: Callable[[], Any], substr: str) -> None:
    try:
        fn()
    except SoakRefusal as e:
        if substr not in str(e):
            raise AssertionError(f"expected {substr!r} in refusal, got {e!r}") from e
        return
    raise AssertionError(f"expected SoakRefusal containing {substr!r}")


def _drill_mainnet_refusal() -> DrillResult:
    for cid in sorted(MAINNET_EVM_CHAIN_IDS):
        _expect_refusal(lambda c=cid: check_testnet_chain_id(c), "mainnet")
    _expect_refusal(lambda: check_testnet_chain_id(999999), "allowlisted")
    for cid in sorted(TESTNET_EVM_CHAIN_IDS):
        check_testnet_chain_id(cid)
    return DrillResult(
        "evm_mainnet_refusal",
        True,
        f"refused {len(MAINNET_EVM_CHAIN_IDS)} mainnet IDs and unknown ID; accepted {len(TESTNET_EVM_CHAIN_IDS)} testnets",
    )


def _drill_rpc_and_bytecode(mode: str, args: argparse.Namespace) -> DrillResult:
    if mode == "live":
        if not args.evm_rpc or not args.escrow or args.chain_id is None:
            raise SoakRefusal("--mode live requires --evm-rpc, --chain-id, and --escrow")
        info = verify_rpc_chain_and_escrow(
            args.evm_rpc,
            args.chain_id,
            args.escrow,
            expected_code_keccak256=args.expected_code_keccak256,
        )
        return DrillResult("rpc_chain_id_and_bytecode_pin", True, json.dumps(info))

    # Safe immutable bytecode containing PUSH32 immediate bytes with 0xf4 and 0xff
    # (must NOT false-positive as executable DELEGATECALL/SELFDESTRUCT).
    safe_code = bytes([0x7F]) + (bytes([0xF4, 0xFF]) * 16) + bytes([0x60, 0x00, 0x52, 0x00])
    proxy_code = EIP1167_PREFIX + bytes(range(20)) + EIP1167_SUFFIX
    delegate_code = bytes([0x60, 0x00, 0xF4, 0x00])
    selfdestruct_code = bytes([0x60, 0x00, 0xFF])

    safe_addr = "0x1111111111111111111111111111111111111111"
    eoa_addr = "0x2222222222222222222222222222222222222222"
    proxy_addr = "0x3333333333333333333333333333333333333333"
    del_addr = "0x4444444444444444444444444444444444444444"
    sd_addr = "0x5555555555555555555555555555555555555555"
    safe_hash = keccak256_hex(safe_code)

    state = {
        "chain_id": 421614,  # Arbitrum Sepolia
        "codes": {
            safe_addr: safe_code,
            proxy_addr: proxy_code,
            del_addr: delegate_code,
            sd_addr: selfdestruct_code,
        },
        "head_ts": int(time.time()),
        "revealed_secrets": {},
    }
    srv, url = _start_mock_evm_rpc(state)
    try:
        info = verify_rpc_chain_and_escrow(url, 421614, safe_addr, safe_hash)
        _expect_refusal(
            lambda: verify_rpc_chain_and_escrow(url, 11155111, safe_addr, safe_hash),
            "eth_chainId mismatch",
        )
        _expect_refusal(
            lambda: verify_rpc_chain_and_escrow(url, 421614, eoa_addr, safe_hash),
            "empty runtime bytecode",
        )
        _expect_refusal(
            lambda: verify_rpc_chain_and_escrow(url, 421614, proxy_addr, None),
            "eip1167_minimal_proxy",
        )
        _expect_refusal(
            lambda: verify_rpc_chain_and_escrow(url, 421614, del_addr, None),
            "executable_delegatecall",
        )
        _expect_refusal(
            lambda: verify_rpc_chain_and_escrow(url, 421614, sd_addr, None),
            "executable_selfdestruct",
        )
        _expect_refusal(
            lambda: verify_rpc_chain_and_escrow(url, 421614, safe_addr, "00" * 32),
            "keccak256 mismatch",
        )
        state["chain_id"] = 42161  # Rogue RPC flips to Arbitrum mainnet
        _expect_refusal(
            lambda: verify_rpc_chain_and_escrow(url, 421614, safe_addr, safe_hash),
            "mainnet",
        )
    finally:
        srv.shutdown()
        srv.server_close()
    return DrillResult(
        "rpc_chain_id_and_bytecode_pin",
        True,
        f"verified safe keccak256={info['code_keccak256'][:18]}..., blocked EOA/proxy/DELEGATECALL/SELFDESTRUCT/pin/chainId",
    )


def _drill_sigkill_journal_recovery() -> DrillResult:
    now_ts = int(time.time())
    validate_timelocks(now_ts, now_ts + 2_700, now_ts + 6_300)
    _expect_refusal(lambda: validate_timelocks(now_ts, now_ts + 299, now_ts + 3_600), "t0=")
    _expect_refusal(
        lambda: validate_timelocks(now_ts, now_ts + 300, now_ts + MAX_LOCK_DURATION_SECS + 1),
        "MAX_LOCK_DURATION",
    )

    swap_id = "ab" * 32
    secret_hex = "00" * 31 + "01"
    call_selector = "0x" + keccak256(b"revealedSecret(bytes32)")[:4].hex() + swap_id
    state = {
        "chain_id": 421614,
        "codes": {},
        "head_ts": now_ts,
        "revealed_secrets": {call_selector: "0x" + secret_hex},
    }
    srv, url = _start_mock_evm_rpc(state)
    try:
        with tempfile.TemporaryDirectory(prefix="mc-evm-soak-") as td:
            jdir = os.path.join(td, "journal")
            ready_flag = os.path.join(td, "ready")
            child_code = (
                "import json, os, sys, time\n"
                "jdir, swap_id, ready = sys.argv[1], sys.argv[2], sys.argv[3]\n"
                "os.makedirs(jdir, mode=0o700, exist_ok=True)\n"
                "os.chmod(jdir, 0o700)\n"
                "p = os.path.join(jdir, f'{swap_id}.json')\n"
                "tmp = f'{p}.tmp.{os.getpid()}'\n"
                "rec = {'swap_id': swap_id, 'phase': 'locked', 'chain_id': 421614, "
                "'secrets': {'s_a': 'aa'*32, 's_b': None, 'xmr_spend_share': 'bb'*32}}\n"
                "fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)\n"
                "os.write(fd, json.dumps(rec, sort_keys=True).encode('utf-8'))\n"
                "os.fsync(fd); os.close(fd); os.chmod(tmp, 0o600); os.replace(tmp, p)\n"
                "open(ready, 'w').close()\n"
                "time.sleep(30)\n"
            )
            proc = subprocess.Popen(
                [sys.executable, "-c", child_code, jdir, swap_id, ready_flag]
            )
            try:
                deadline = time.time() + 5.0
                while not os.path.exists(ready_flag):
                    if time.time() > deadline:
                        raise RuntimeError("child failed to persist journal before timeout")
                    time.sleep(0.02)
                os.kill(proc.pid, signal.SIGKILL)
                rc = proc.wait(timeout=5.0)
                if rc == 0:
                    raise RuntimeError("expected non-zero SIGKILL exit status")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5.0)

            jpath = os.path.join(jdir, f"{swap_id}.json")
            dir_mode = stat.S_IMODE(os.stat(jdir).st_mode)
            file_mode = stat.S_IMODE(os.stat(jpath).st_mode)
            if dir_mode != 0o700 or file_mode != 0o600:
                raise RuntimeError(f"bad journal perms: dir={oct(dir_mode)} file={oct(file_mode)}")

            with open(jpath, "r", encoding="utf-8") as f:
                recovered = json.load(f)
            if recovered["phase"] != "locked" or recovered["secrets"]["s_a"] != "aa" * 32:
                raise RuntimeError("SIGKILL journal recovery missing persisted state")

            revealed = _rpc_call(
                url,
                "eth_call",
                [{"to": "0x1111111111111111111111111111111111111111", "data": call_selector}, "latest"],
            )
            if revealed != "0x" + secret_hex:
                raise RuntimeError(f"revealedSecret eth_call mismatch: {revealed}")

            # Confirmation floor: must NOT scrub below 10 XMR confirmations.
            if scrub_journal_secrets(jpath, xmr_confs=9):
                raise RuntimeError("secrets scrubbed prematurely at xmr_confs=9")
            with open(jpath, "r", encoding="utf-8") as f:
                still_held = json.load(f)
            if still_held["secrets"]["s_a"] != "aa" * 32:
                raise RuntimeError("secret vanished below confirmation floor")

            if not scrub_journal_secrets(jpath, xmr_confs=10):
                raise RuntimeError("secrets were not scrubbed at xmr_confs=10")
            with open(jpath, "r", encoding="utf-8") as f:
                scrubbed = json.load(f)
            if scrubbed["phase"] != "settled" or any(scrubbed["secrets"].values()):
                raise RuntimeError("secrets remained after confirmation-floored scrub")
    finally:
        srv.shutdown()
        srv.server_close()
    return DrillResult(
        "evm_timelock_and_sigkill_journal_recovery",
        True,
        "SIGKILL recovered 0700/0600 journal, fetched O(1) revealedSecret, kept secrets at 9 confs, scrubbed at 10 confs",
    )


def _drill_rpc_stall_and_skew(mode: str, args: argparse.Namespace) -> DrillResult:
    host_now = int(time.time())
    if mode == "live":
        blk = _rpc_call(args.evm_rpc, "eth_getBlockByNumber", ["latest", False])
        head_ts = int(blk["timestamp"], 16)
        check_rpc_clock_and_claim_safety(host_now, head_ts)
        return DrillResult(
            "rpc_stall_and_clock_skew_refusal",
            True,
            f"live RPC head_ts={head_ts} within stall/skew bounds (delta={host_now - head_ts}s)",
        )

    check_rpc_clock_and_claim_safety(host_now, host_now - 10, t1=host_now + 3_600, attempting_claim=True)
    _expect_refusal(
        lambda: check_rpc_clock_and_claim_safety(host_now, host_now - (MAX_RPC_STALL_SECS + 1)),
        "sequencer halt",
    )
    _expect_refusal(
        lambda: check_rpc_clock_and_claim_safety(host_now, host_now + (MAX_RPC_FUTURE_SKEW_SECS + 1)),
        "leads host clock",
    )
    _expect_refusal(
        lambda: check_rpc_clock_and_claim_safety(
            host_now, host_now, t1=host_now + MIN_CLAIM_SAFETY_SECS, attempting_claim=True
        ),
        "safety margin",
    )
    return DrillResult(
        "rpc_stall_and_clock_skew_refusal",
        True,
        "refused >1800s lag, >300s future skew, and claim inside final 1800s before t1",
    )


def run_soak(args: argparse.Namespace) -> Dict[str, Any]:
    # Self-verify pure-Python Keccak-256 against the canonical empty-input vector.
    empty_vec = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    if keccak256_hex(b"") != empty_vec:
        raise RuntimeError("Keccak-256 self-test failed")

    drills = [
        _drill_mainnet_refusal(),
        _drill_rpc_and_bytecode(args.mode, args),
        _drill_sigkill_journal_recovery(),
        _drill_rpc_stall_and_skew(args.mode, args),
    ]
    all_ok = all(d.passed for d in drills)
    return {
        "schema": "mastercoin-evm-soak-v1",
        "mode": args.mode,
        "timestamp_utc": int(time.time()),
        "all_passed": all_ok,
        "drills": [dataclasses.asdict(d) for d in drills],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Mastercoin EVM <-> XMR atomic-swap soak drill runner")
    parser.add_argument("--mode", choices=("mock", "live"), default="mock")
    parser.add_argument("--chain-id", type=int, default=None, help="Target EVM testnet chain ID (--mode live)")
    parser.add_argument("--evm-rpc", default=None, help="EVM testnet JSON-RPC URL (--mode live)")
    parser.add_argument("--escrow", default=None, help="Deployed MastercoinXmrEvmSwap address (--mode live)")
    parser.add_argument("--expected-code-keccak256", default=None, help="Pinned runtime bytecode Keccak-256 hex")
    parser.add_argument("--evidence-out", default=None, help="Optional JSON output path for soak evidence")
    args = parser.parse_args(argv)

    try:
        report = run_soak(args)
    except (SoakRefusal, AssertionError, RuntimeError) as e:
        print(f"[FAIL] {e}", file=sys.stderr)
        return 1

    for d in report["drills"]:
        status = "PASS" if d["passed"] else "FAIL"
        print(f"[{status}] {d['name']}: {d['detail']}")

    if args.evidence_out:
        out_dir = os.path.dirname(os.path.abspath(args.evidence_out))
        os.makedirs(out_dir, exist_ok=True)
        with open(args.evidence_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, sort_keys=True)
            f.write("\n")

    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
