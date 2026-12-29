#!/usr/bin/env python3
"""Always-on Public Signet <-> Monero Stagenet Atomic Swap Maker Bot Wrapper.

Hardened reverse-proxy, process supervisor, and automatic watchtower runner for
``mastercoin-swap maker-serve`` (Discussion #916).

Security & testnet-only guardrails (fail-closed):
  1. Hard-refuses Bitcoin mainnet/testnet/regtest RPCs — requires Bitcoin Core
     ``getblockchaininfo`` to report ``chain == "signet"`` and blocks port 8332.
  2. Hard-refuses Monero mainnet/testnet RPCs — requires ``monero-wallet-rpc``
     ``get_address`` to return a Stagenet address (prefix ``5`` or ``7``) and
     blocks mainnet ports 18081/18082/18083.
  3. Enforces per-swap BTC satoshi and XMR piconero maximum caps both at
     startup and on every proxied ``GET /swap/quote`` response.
  4. Enforces per-IP sliding-window rate limits (separate read and write
     budgets) with bounded memory and optional ``CF-Connecting-IP`` support.
  5. Runs an automatic ``mastercoin-swap watchtower --once`` loop for
     crash-safe claim sweeps and BIP-68 CSV timeout refunds.
  6. Serves a secret-redacted ``GET /status`` JSON health endpoint (plus
     ``/maker/status`` and ``/maker/swap/*`` prefix support for Cloudflare
     Tunnel path or subdomain routing).

Zero external dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import argparse
import base64
import collections
import http.client
import http.server
import ipaddress
import json
import os
import re
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Hard Testnet-Only Constants & Safety Ceilings
# ---------------------------------------------------------------------------

REQUIRED_BTC_CHAIN = "signet"
REQUIRED_XMR_NETWORK = "stagenet"

FORBIDDEN_BTC_PORTS = frozenset({8332})
FORBIDDEN_XMR_PORTS = frozenset({18081, 18082, 18083})

# Hard upper bounds so a typo in env/CLI cannot expose excessive funds.
HARD_CEILING_BTC_SATS = 5_000_000  # 0.05 Signet BTC
HARD_CEILING_XMR_PICONERO = 20_000_000_000_000  # 20.0 Stagenet XMR

DEFAULT_BTC_SATS = 100_000
DEFAULT_XMR_PICONERO = 500_000_000_000
DEFAULT_MAX_BTC_SATS = 500_000
DEFAULT_MAX_XMR_PICONERO = 2_000_000_000_000
DEFAULT_CSV_BLOCKS = 144
DEFAULT_MAX_BODY_BYTES = 128_000
DEFAULT_RATE_LIMIT_RPM = 30
DEFAULT_WRITE_RATE_LIMIT_RPM = 6
DEFAULT_POLL_RATE_LIMIT_RPM = 60
DEFAULT_RATE_WINDOW_SECS = 60
MAX_TRACKED_IPS = 4096

# Strict bucket: state-creating / funding endpoints. Poll bucket: idempotent
# claim polling and swap continuations an honest taker must repeat.
STRICT_WRITE_PATHS = frozenset({"/swap/propose", "/swap/prepare_btc_funding", "/swap/fund_btc"})
POLL_WRITE_PATHS = frozenset({"/swap/claim_presig", "/swap/refund_presig", "/swap/fund", "/swap/settle"})

# Allowed upstream Maker HTTP routes (fail-closed allowlist).
ALLOWED_GET_PATHS = frozenset({"/swap/quote"})
ALLOWED_POST_PATHS = frozenset(
    {
        "/swap/propose",
        "/swap/refund_presig",
        "/swap/prepare_btc_funding",
        "/swap/fund_btc",
        "/swap/claim_presig",
        "/swap/fund",
        "/swap/settle",
    }
)
SWAP_STATUS_RE = re.compile(r"^/swap/status/[0-9a-fA-F]{64}$")

# Base58 alphabet used by Monero addresses (no 0, O, I, l).
MONERO_B58_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]+$")


class GuardrailError(RuntimeError):
    """Raised when a testnet-only or safety-cap guardrail fails closed."""


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass
class MakerBotConfig:
    listen_host: str = "127.0.0.1"
    listen_port: int = 18800
    upstream_host: str = "127.0.0.1"
    upstream_port: int = 18801

    maker_bin: str = "/usr/local/bin/mastercoin-swap"
    journal_dir: str = "/var/lib/mastercoin-signet-maker/journal"

    btc_network: str = REQUIRED_BTC_CHAIN
    xmr_network: str = REQUIRED_XMR_NETWORK

    btc_rpc: str = "127.0.0.1:38332"
    btc_auth: Optional[str] = None
    xmr_rpc: str = "127.0.0.1:38083"
    xmr_auth: Optional[str] = None
    xmr_claim_dest: Optional[str] = None

    btc_sats: int = DEFAULT_BTC_SATS
    xmr_piconero: int = DEFAULT_XMR_PICONERO
    max_btc_sats: int = DEFAULT_MAX_BTC_SATS
    max_xmr_piconero: int = DEFAULT_MAX_XMR_PICONERO
    csv_blocks: int = DEFAULT_CSV_BLOCKS
    btc_min_confs: int = 1
    xmr_min_confs: int = 10
    btc_fee_sats: int = 500

    rate_limit_rpm: int = DEFAULT_RATE_LIMIT_RPM
    write_rate_limit_rpm: int = DEFAULT_WRITE_RATE_LIMIT_RPM
    poll_rate_limit_rpm: int = DEFAULT_POLL_RATE_LIMIT_RPM
    rate_window_secs: int = DEFAULT_RATE_WINDOW_SECS
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    trust_cf_headers: bool = False

    # External watchtower --once is OFF by default: it would clobber the
    # monero wallet and SwapJournal owned by the live maker-serve process.
    watchtower_enabled: bool = False
    watchtower_interval_secs: int = 30
    watchtower_warning_blocks: int = 12
    health_poll_interval_secs: int = 30
    rpc_timeout_secs: float = 8.0
    upstream_timeout_secs: float = 120.0
    socket_timeout_secs: float = 10.0
    max_concurrent_connections: int = 64
    dry_run: bool = False

    # If True, do not spawn mastercoin-swap maker-serve (connect to external upstream).
    external_upstream: bool = False


# ---------------------------------------------------------------------------
# Guardrail Validators
# ---------------------------------------------------------------------------


def redact_credentials(text: Any, cfg: Optional["MakerBotConfig"] = None) -> str:
    """Strip RPC credentials / URL userinfo from a string bound for public output."""
    out = "" if text is None else str(text)
    secrets: List[str] = []
    if cfg is not None:
        for auth in (cfg.btc_auth, cfg.xmr_auth):
            if auth:
                secrets.append(auth)
                secrets.extend(p for p in auth.split(":") if len(p) >= 3)
    for secret in sorted(set(secrets), key=len, reverse=True):
        out = out.replace(secret, "[redacted]")
    out = re.sub(r"(https?://)[^/@\s]+@", r"\1[redacted]@", out)
    out = re.sub(r"--(?:btc|xmr)-auth(?:=|\s+)\S+", "--auth [redacted]", out)
    out = re.sub(r"\b[^\s:/]+:[^\s@/]+@", "[redacted]@", out)
    return out


def _sanitize_public(obj: Any, cfg: Optional["MakerBotConfig"] = None) -> Any:
    if isinstance(obj, str):
        return redact_credentials(obj, cfg)
    if isinstance(obj, dict):
        return {k: _sanitize_public(v, cfg) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_public(v, cfg) for v in obj]
    return obj


def parse_host_port(endpoint: str, label: str) -> Tuple[str, int]:
    """Parse ``host:port`` or ``http://host:port`` into ``(host, port)``."""
    raw = endpoint.strip()
    for prefix in ("http://", "https://"):
        if raw.startswith(prefix):
            raw = raw[len(prefix) :]
    # Strip trailing path if any (e.g. /json_rpc)
    raw = raw.split("/", 1)[0]
    if "@" in raw:
        # Never echo the endpoint: it may carry user:pass@ credentials.
        raise GuardrailError(f"{label} must not contain URL userinfo credentials")
    if ":" not in raw:
        raise GuardrailError(f"{label} must include an explicit :port")
    host, port_s = raw.rsplit(":", 1)
    host = host.strip("[]")
    if not host:
        raise GuardrailError(f"{label} has empty host")
    try:
        port = int(port_s)
    except ValueError as exc:
        raise GuardrailError(f"{label} has invalid port") from exc
    if not (1 <= port <= 65535):
        raise GuardrailError(f"{label} port {port} out of range 1..65535")
    return host, port


def validate_monero_stagenet_address(addr: str, label: str = "monero address") -> str:
    """Strictly require a Monero Stagenet address (prefix '5' or '7').

    Hard-refuses Monero mainnet ('4', '8') and testnet ('9', 'A', 'B').
    """
    cleaned = (addr or "").strip()
    if not cleaned:
        raise GuardrailError(f"{label} is empty; Stagenet address required")
    first = cleaned[0]
    if first in ("4", "8"):
        raise GuardrailError(
            f"MAINNET REFUSED: {label} starts with '{first}' (Monero mainnet). "
            "Only Monero Stagenet ('5'/'7') is permitted."
        )
    if first in ("9", "A", "B"):
        raise GuardrailError(
            f"NON-STAGENET REFUSED: {label} starts with '{first}' (Monero testnet). "
            "Only Monero Stagenet ('5'/'7') is permitted."
        )
    if first not in ("5", "7"):
        raise GuardrailError(
            f"INVALID MONERO ADDRESS: {label} starts with '{first}'; expected Stagenet '5' or '7'."
        )
    if len(cleaned) not in (95, 106) or not MONERO_B58_RE.match(cleaned):
        raise GuardrailError(
            f"INVALID MONERO ADDRESS: {label} has invalid base58 format or length ({len(cleaned)})."
        )
    return cleaned


def validate_static_config(cfg: MakerBotConfig) -> None:
    """Validate all static testnet-only and safety-cap constraints before any I/O."""
    if cfg.btc_network.strip().lower() != REQUIRED_BTC_CHAIN:
        raise GuardrailError(
            f"MAINNET/NON-SIGNET REFUSED: btc_network='{cfg.btc_network}'. "
            f"Only '{REQUIRED_BTC_CHAIN}' is allowed."
        )
    if cfg.xmr_network.strip().lower() != REQUIRED_XMR_NETWORK:
        raise GuardrailError(
            f"MAINNET/NON-STAGENET REFUSED: xmr_network='{cfg.xmr_network}'. "
            f"Only '{REQUIRED_XMR_NETWORK}' is allowed."
        )

    _, btc_port = parse_host_port(cfg.btc_rpc, "btc_rpc")
    if btc_port in FORBIDDEN_BTC_PORTS:
        raise GuardrailError(
            f"MAINNET REFUSED: btc_rpc port {btc_port} is the Bitcoin mainnet RPC port (8332). "
            "Use Bitcoin Signet RPC (typically 38332)."
        )

    _, xmr_port = parse_host_port(cfg.xmr_rpc, "xmr_rpc")
    if xmr_port in FORBIDDEN_XMR_PORTS:
        raise GuardrailError(
            f"MAINNET REFUSED: xmr_rpc port {xmr_port} is a Monero mainnet RPC port "
            "(18081/18082/18083). Use Monero Stagenet wallet-rpc (typically 38083)."
        )

    if cfg.xmr_claim_dest is not None:
        validate_monero_stagenet_address(cfg.xmr_claim_dest, "xmr_claim_dest")
    # Missing claim dest is enforced at the end, after cap/rate checks.

    # Cap validation
    if cfg.max_btc_sats <= 0 or cfg.max_btc_sats > HARD_CEILING_BTC_SATS:
        raise GuardrailError(
            f"max_btc_sats={cfg.max_btc_sats} must be in 1..{HARD_CEILING_BTC_SATS}"
        )
    if cfg.max_xmr_piconero <= 0 or cfg.max_xmr_piconero > HARD_CEILING_XMR_PICONERO:
        raise GuardrailError(
            f"max_xmr_piconero={cfg.max_xmr_piconero} must be in 1..{HARD_CEILING_XMR_PICONERO}"
        )
    if cfg.btc_sats <= 0 or cfg.btc_sats > cfg.max_btc_sats:
        raise GuardrailError(
            f"CAP EXCEEDED: btc_sats={cfg.btc_sats} exceeds per-swap cap max_btc_sats={cfg.max_btc_sats}"
        )
    if cfg.xmr_piconero <= 0 or cfg.xmr_piconero > cfg.max_xmr_piconero:
        raise GuardrailError(
            f"CAP EXCEEDED: xmr_piconero={cfg.xmr_piconero} exceeds per-swap cap "
            f"max_xmr_piconero={cfg.max_xmr_piconero}"
        )
    if cfg.csv_blocks < 6:
        raise GuardrailError(f"csv_blocks={cfg.csv_blocks} is dangerously low (minimum 6)")
    if cfg.rate_limit_rpm <= 0 or cfg.write_rate_limit_rpm <= 0 or cfg.poll_rate_limit_rpm <= 0:
        raise GuardrailError("rate_limit_rpm, write_rate_limit_rpm and poll_rate_limit_rpm must be positive")
    if cfg.rate_window_secs <= 0:
        raise GuardrailError("rate_window_secs must be positive")
    if cfg.max_body_bytes <= 0 or cfg.max_body_bytes > 512_000:
        raise GuardrailError("max_body_bytes must be in 1..512000")
    if cfg.upstream_timeout_secs <= 0 or cfg.socket_timeout_secs <= 0:
        raise GuardrailError("upstream_timeout_secs and socket_timeout_secs must be positive")
    if cfg.max_concurrent_connections <= 0:
        raise GuardrailError("max_concurrent_connections must be positive")
    if cfg.xmr_claim_dest is None and not cfg.dry_run:
        raise GuardrailError(
            "xmr_claim_dest is required (SIGNET_MAKER_XMR_CLAIM_DEST): without it "
            "watchtower sweeps are silently skipped; set it or run in dry-run/check-only mode"
        )


# ---------------------------------------------------------------------------
# JSON-RPC Probes (Bitcoin Signet + Monero Stagenet)
# ---------------------------------------------------------------------------


def _json_rpc_post(
    endpoint: str,
    path: str,
    method: str,
    params: Any,
    auth: Optional[str],
    timeout: float,
) -> Dict[str, Any]:
    host, port = parse_host_port(endpoint, "rpc")
    url = f"http://{host}:{port}{path}"
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": "signet-maker", "method": method, "params": params}
    ).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if auth:
        token = base64.b64encode(auth.encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {token}"
    req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(262_144)
    except urllib.error.HTTPError as exc:
        raise GuardrailError(f"RPC {method} HTTP {exc.code} from {host}:{port}") from exc
    except (urllib.error.URLError, socket.timeout, OSError) as exc:
        raise GuardrailError(
            f"RPC {method} connection failed to {host}:{port}: {redact_credentials(exc)}"
        ) from exc

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GuardrailError(f"RPC {method} returned invalid JSON from {host}:{port}") from exc

    if not isinstance(parsed, dict):
        raise GuardrailError(f"RPC {method} returned non-object JSON")
    if parsed.get("error"):
        raise GuardrailError(f"RPC {method} returned error: {parsed['error']}")
    result = parsed.get("result")
    if not isinstance(result, dict):
        raise GuardrailError(f"RPC {method} missing object 'result'")
    return result


def verify_btc_signet_rpc(
    endpoint: str, auth: Optional[str] = None, timeout: float = 8.0
) -> Dict[str, Any]:
    """Probe Bitcoin Core ``getblockchaininfo`` and hard-refuse non-signet chains."""
    _, port = parse_host_port(endpoint, "btc_rpc")
    if port in FORBIDDEN_BTC_PORTS:
        raise GuardrailError(
            f"MAINNET REFUSED: Bitcoin RPC port {port} is reserved for mainnet."
        )
    info = _json_rpc_post(endpoint, "/", "getblockchaininfo", [], auth, timeout)
    chain = str(info.get("chain", "")).strip().lower()
    if chain == "main":
        raise GuardrailError(
            "MAINNET REFUSED: Bitcoin RPC getblockchaininfo reported chain='main'. "
            "This service refuses to run against Bitcoin mainnet."
        )
    if chain != REQUIRED_BTC_CHAIN:
        raise GuardrailError(
            f"NON-SIGNET REFUSED: Bitcoin RPC getblockchaininfo reported chain='{chain}'. "
            f"Expected chain='{REQUIRED_BTC_CHAIN}'."
        )
    blocks = info.get("blocks")
    if not isinstance(blocks, int) or blocks < 0:
        raise GuardrailError(f"Bitcoin RPC returned invalid block height: {blocks!r}")
    return {"chain": chain, "blocks": blocks}


def verify_xmr_stagenet_rpc(
    endpoint: str, auth: Optional[str] = None, timeout: float = 8.0
) -> Dict[str, Any]:
    """Probe ``monero-wallet-rpc`` ``get_address`` + ``get_height`` and hard-refuse non-stagenet."""
    _, port = parse_host_port(endpoint, "xmr_rpc")
    if port in FORBIDDEN_XMR_PORTS:
        raise GuardrailError(
            f"MAINNET REFUSED: Monero RPC port {port} is reserved for mainnet."
        )
    addr_res = _json_rpc_post(endpoint, "/json_rpc", "get_address", {"account_index": 0}, auth, timeout)
    address = str(addr_res.get("address", "")).strip()
    validate_monero_stagenet_address(address, "monero-wallet-rpc get_address")

    height_res = _json_rpc_post(endpoint, "/json_rpc", "get_height", {}, auth, timeout)
    height = height_res.get("height")
    if not isinstance(height, int) or height < 0:
        raise GuardrailError(f"Monero RPC returned invalid height: {height!r}")
    return {"network": REQUIRED_XMR_NETWORK, "height": height, "address_prefix": address[0]}


def validate_quote_payload(quote: Dict[str, Any], cfg: MakerBotConfig) -> None:
    """Defense-in-depth validation on every proxied ``GET /swap/quote`` JSON response."""
    if not isinstance(quote, dict):
        raise GuardrailError("upstream /swap/quote returned non-object JSON")
    btc_net = str(quote.get("btc_network", "")).strip().lower()
    xmr_net = str(quote.get("xmr_network", "")).strip().lower()
    if btc_net != REQUIRED_BTC_CHAIN:
        raise GuardrailError(f"upstream quote btc_network='{btc_net}' != '{REQUIRED_BTC_CHAIN}'")
    if xmr_net != REQUIRED_XMR_NETWORK:
        raise GuardrailError(f"upstream quote xmr_network='{xmr_net}' != '{REQUIRED_XMR_NETWORK}'")

    btc_amt = quote.get("btc_amount_sats")
    xmr_amt = quote.get("xmr_amount_piconero")
    if not isinstance(btc_amt, int) or btc_amt <= 0 or btc_amt > cfg.max_btc_sats:
        raise GuardrailError(
            f"upstream quote btc_amount_sats={btc_amt!r} violates cap 1..{cfg.max_btc_sats}"
        )
    if not isinstance(xmr_amt, int) or xmr_amt <= 0 or xmr_amt > cfg.max_xmr_piconero:
        raise GuardrailError(
            f"upstream quote xmr_amount_piconero={xmr_amt!r} violates cap 1..{cfg.max_xmr_piconero}"
        )


# ---------------------------------------------------------------------------
# Per-IP Rate Limiter (Sliding Window, Bounded Memory)
# ---------------------------------------------------------------------------


class SlidingWindowRateLimiter:
    """Thread-safe per-IP sliding-window rate limiter with bounded IP table."""

    def __init__(
        self,
        read_limit: int,
        write_limit: int,
        window_secs: int = 60,
        max_tracked_ips: int = MAX_TRACKED_IPS,
        clock: Callable[[], float] = time.monotonic,
        poll_write_limit: Optional[int] = None,
    ) -> None:
        self.read_limit = read_limit
        self.write_limit = write_limit
        self.poll_limit = poll_write_limit if poll_write_limit is not None else write_limit
        self.window_secs = float(window_secs)
        self.max_tracked_ips = max_tracked_ips
        self._clock = clock
        self._lock = threading.Lock()
        self._read_hits: Dict[str, Deque[float]] = {}
        self._write_hits: Dict[str, Deque[float]] = {}
        self._poll_hits: Dict[str, Deque[float]] = {}

    def _evict_if_full(self, table: Dict[str, Deque[float]], now: float) -> None:
        cutoff = now - self.window_secs
        expired = [ip for ip, dq in table.items() if not dq or dq[-1] <= cutoff]
        for ip in expired:
            del table[ip]
        if len(table) >= self.max_tracked_ips:
            # Drop the oldest-activity entry to keep memory strictly bounded.
            oldest_ip = min(table.items(), key=lambda kv: kv[1][-1])[0]
            del table[oldest_ip]

    def allow(self, ip: str, is_write: bool = False, bucket: Optional[str] = None) -> Tuple[bool, int]:
        """Return ``(allowed, retry_after_secs)`` for read/write/poll bucket."""
        now = self._clock()
        cutoff = now - self.window_secs
        kind = bucket or ("write" if is_write else "read")
        if kind == "poll":
            limit, table0 = self.poll_limit, self._poll_hits
        elif kind == "write":
            limit, table0 = self.write_limit, self._write_hits
        else:
            limit, table0 = self.read_limit, self._read_hits
        with self._lock:
            table = table0
            dq = table.get(ip)
            if dq is None:
                if len(table) >= self.max_tracked_ips:
                    self._evict_if_full(table, now)
                dq = collections.deque()
                table[ip] = dq
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                retry_after = max(1, int(self.window_secs - (now - dq[0])) + 1)
                return False, retry_after
            dq.append(now)
            return True, 0


# ---------------------------------------------------------------------------
# Route Normalization & Allowlist
# ---------------------------------------------------------------------------


def normalize_public_path(raw_path: str) -> str:
    """Strip query string and optional ``/maker`` mount prefix."""
    path = raw_path.split("?", 1)[0]
    if path == "/maker" or path == "/maker/":
        return "/status"
    if path.startswith("/maker/"):
        path = path[len("/maker") :]
    return path


def is_allowed_upstream_route(method: str, path: str) -> bool:
    if method == "GET":
        return path in ALLOWED_GET_PATHS or bool(SWAP_STATUS_RE.match(path))
    if method == "POST":
        return path in ALLOWED_POST_PATHS
    return False


# ---------------------------------------------------------------------------
# Runtime State & Process Supervisor / Watchtower
# ---------------------------------------------------------------------------


@dataclass
class MakerBotState:
    cfg: MakerBotConfig
    started_at: float = field(default_factory=time.time)
    lock: threading.Lock = field(default_factory=threading.Lock)

    btc_chain_verified: Optional[str] = None
    xmr_network_verified: Optional[str] = None
    btc_height: Optional[int] = None
    xmr_height: Optional[int] = None
    last_chain_check_unix: Optional[int] = None
    last_chain_error: Optional[str] = None

    upstream_alive: bool = False
    upstream_restarts: int = 0

    watchtower_last_run_unix: Optional[int] = None
    watchtower_last_report: Optional[Dict[str, Any]] = None
    watchtower_last_error: Optional[str] = None

    requests_total: int = 0
    requests_rate_limited: int = 0
    cap_rejections: int = 0

    def chain_health_ok(self, now: Optional[float] = None) -> bool:
        with self.lock:
            return self._chain_health_ok_locked(now)

    def _chain_health_ok_locked(self, now: Optional[float] = None) -> bool:
        if self.btc_chain_verified != REQUIRED_BTC_CHAIN or self.xmr_network_verified != REQUIRED_XMR_NETWORK:
            return False
        if self.last_chain_error is not None or self.last_chain_check_unix is None:
            return False
        ts = time.time() if now is None else now
        fresh_for = max(90.0, float(self.cfg.health_poll_interval_secs) * 3.0)
        return (ts - float(self.last_chain_check_unix)) <= fresh_for

    def status_snapshot(self) -> Tuple[int, Dict[str, Any]]:
        with self.lock:
            healthy = self._chain_health_ok_locked() and self.upstream_alive
            payload = {
                "service": "mastercoin-public-signet-swap-maker",
                "status": "ok" if healthy else "degraded",
                "experimental_warning": (
                    "EXPERIMENTAL & UNAUDITED — Bitcoin Signet <-> Monero Stagenet testnet only"
                ),
                "networks": {
                    "btc": REQUIRED_BTC_CHAIN,
                    "xmr": REQUIRED_XMR_NETWORK,
                },
                "guardrails": {
                    "mainnet_refused": True,
                    "btc_chain_verified": self.btc_chain_verified,
                    "xmr_network_verified": self.xmr_network_verified,
                    "max_btc_sats": self.cfg.max_btc_sats,
                    "max_xmr_piconero": self.cfg.max_xmr_piconero,
                    "rate_limit_rpm": self.cfg.rate_limit_rpm,
                    "write_rate_limit_rpm": self.cfg.write_rate_limit_rpm,
                    "poll_rate_limit_rpm": self.cfg.poll_rate_limit_rpm,
                },
                "quote": {
                    "btc_amount_sats": self.cfg.btc_sats,
                    "xmr_amount_piconero": self.cfg.xmr_piconero,
                    "csv_refund_blocks": self.cfg.csv_blocks,
                    "protocol_fee_msc": 0,
                },
                "upstream_maker": {
                    "alive": self.upstream_alive,
                    "restarts": self.upstream_restarts,
                },
                "chains": {
                    "btc_height": self.btc_height,
                    "xmr_height": self.xmr_height,
                    "last_check_unix": self.last_chain_check_unix,
                    "last_error": redact_credentials(self.last_chain_error, self.cfg) if self.last_chain_error else None,
                },
                "watchtower": {
                    "enabled": self.cfg.watchtower_enabled,
                    "interval_secs": self.cfg.watchtower_interval_secs,
                    "last_run_unix": self.watchtower_last_run_unix,
                    "last_report": _sanitize_public(self.watchtower_last_report, self.cfg),
                    "last_error": redact_credentials(self.watchtower_last_error, self.cfg) if self.watchtower_last_error else None,
                },
                "stats": {
                    "uptime_secs": max(0, int(time.time() - self.started_at)),
                    "requests_total": self.requests_total,
                    "requests_rate_limited": self.requests_rate_limited,
                    "cap_rejections": self.cap_rejections,
                },
            }
            return (200 if healthy else 503), payload


def build_maker_serve_cmd(cfg: MakerBotConfig) -> List[str]:
    """Construct the ``mastercoin-swap maker-serve`` command line."""
    cmd = [
        cfg.maker_bin,
        "maker-serve",
        "--bind",
        f"{cfg.upstream_host}:{cfg.upstream_port}",
        "--network",
        REQUIRED_BTC_CHAIN,
        "--xmr-network",
        REQUIRED_XMR_NETWORK,
        "--btc-sats",
        str(cfg.btc_sats),
        "--xmr-piconero",
        str(cfg.xmr_piconero),
        "--csv-blocks",
        str(cfg.csv_blocks),
        "--journal-dir",
        cfg.journal_dir,
        "--btc-rpc",
        cfg.btc_rpc,
        "--xmr-rpc",
        cfg.xmr_rpc,
        "--btc-min-confs",
        str(cfg.btc_min_confs),
        "--xmr-min-confs",
        str(cfg.xmr_min_confs),
        "--btc-fee-sats",
        str(cfg.btc_fee_sats),
    ]
    if cfg.btc_auth:
        cmd.extend(["--btc-auth", cfg.btc_auth])
    if cfg.xmr_auth:
        cmd.extend(["--xmr-auth", cfg.xmr_auth])
    if cfg.xmr_claim_dest:
        cmd.extend(["--xmr-claim-dest", cfg.xmr_claim_dest])
    return cmd


def build_watchtower_once_cmd(cfg: MakerBotConfig) -> List[str]:
    """Construct the ``mastercoin-swap watchtower --once`` command line."""
    cmd = [
        cfg.maker_bin,
        "watchtower",
        "--journal-dir",
        cfg.journal_dir,
        "--btc-rpc",
        cfg.btc_rpc,
        "--xmr-rpc",
        cfg.xmr_rpc,
        "--warning-blocks",
        str(cfg.watchtower_warning_blocks),
        "--once",
    ]
    if cfg.btc_auth:
        cmd.extend(["--btc-auth", cfg.btc_auth])
    if cfg.xmr_auth:
        cmd.extend(["--xmr-auth", cfg.xmr_auth])
    return cmd


def run_watchtower_sweep_once(cfg: MakerBotConfig, state: MakerBotState) -> Optional[Dict[str, Any]]:
    """Run one ``watchtower --once`` pass and record its JSON report into state."""
    cmd = build_watchtower_once_cmd(cfg)
    now_unix = int(time.time())
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(30, cfg.watchtower_interval_secs),
            check=False,
        )
    except subprocess.TimeoutExpired:
        # Never store str(exc): it embeds the full argv incl. RPC credentials.
        with state.lock:
            state.watchtower_last_run_unix = now_unix
            state.watchtower_last_error = "watchtower sweep timed out"
        return None
    except (OSError, subprocess.SubprocessError) as exc:
        with state.lock:
            state.watchtower_last_run_unix = now_unix
            state.watchtower_last_error = f"watchtower_error:{type(exc).__name__}"
        return None

    if proc.returncode != 0:
        # Coarse code only: raw stderr/stdout may echo credentials.
        with state.lock:
            state.watchtower_last_run_unix = now_unix
            state.watchtower_last_error = f"watchtower exited with code {proc.returncode}"
        return None

    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    report: Optional[Dict[str, Any]] = None
    if lines:
        try:
            parsed = json.loads(lines[-1])
            if isinstance(parsed, dict):
                report = parsed
        except json.JSONDecodeError:
            report = None

    with state.lock:
        state.watchtower_last_run_unix = now_unix
        if report is not None:
            state.watchtower_last_report = report
            state.watchtower_last_error = None
        else:
            state.watchtower_last_error = "watchtower output was not valid JSON"
    return report


# ---------------------------------------------------------------------------
# Hardened HTTP Reverse Proxy + /status Server
# ---------------------------------------------------------------------------


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def __init__(self, *args: Any, max_connections: int = 64, **kwargs: Any) -> None:
        self._conn_sem = threading.BoundedSemaphore(max(1, max_connections))
        super().__init__(*args, **kwargs)

    def handle_error(self, request: Any, client_address: Any) -> None:  # noqa: ARG002
        pass  # Suppress tracebacks (timeouts from slow clients are expected).

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()


def make_handler(
    state: MakerBotState,
    limiter: SlidingWindowRateLimiter,
) -> type[http.server.BaseHTTPRequestHandler]:
    class SignetMakerHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = ""
        sys_version = ""

        def version_string(self) -> str:
            return ""

        def setup(self) -> None:
            # StreamRequestHandler.setup() assigns self.connection = self.request.
            # Touching the socket before that raises AttributeError on every request.
            super().setup()
            try:
                self.connection.settimeout(state.cfg.socket_timeout_secs)
            except OSError:
                pass

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Concise structured stderr logging without credentials or request bodies.
            sys.stderr.write(
                f"[signet-maker] {self._client_ip()} - {format % args}\n"
            )

        def _client_ip(self) -> str:
            peer_ip = self.client_address[0] if self.client_address else "unknown"
            if state.cfg.trust_cf_headers and peer_ip in ("127.0.0.1", "::1"):
                cf_ip = (self.headers.get("CF-Connecting-IP") or "").strip()
                if cf_ip:
                    try:
                        return str(ipaddress.ip_address(cf_ip))
                    except ValueError:
                        return peer_ip
            return peer_ip

        def _send_json(
            self,
            status_code: int,
            payload: Dict[str, Any],
            extra_headers: Optional[Dict[str, str]] = None,
        ) -> None:
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self._send_raw(status_code, raw, "application/json", extra_headers)

        def _send_raw(
            self,
            status_code: int,
            body: bytes,
            content_type: str = "application/json",
            extra_headers: Optional[Dict[str, str]] = None,
        ) -> None:
            self.send_response(status_code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if getattr(self, "command", None) != "HEAD":
                self.wfile.write(body)
                self.wfile.flush()
            self.close_connection = True
            if status_code == 413:
                try:
                    self.connection.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        def _handle(self, method: str) -> None:
            with state.lock:
                state.requests_total += 1

            path = normalize_public_path(self.path)
            is_write = method == "POST"
            # Framing validation before rate limiting: malformed requests are
            # cheap rejects and must not consume (or be masked by) a bucket.
            content_length = 0
            if self.headers.get("Transfer-Encoding") is not None:
                self._send_json(400, {"error": "transfer_encoding_not_supported"})
                return
            if is_write:
                cl_values = self.headers.get_all("Content-Length", failobj=[]) or []
                if len(cl_values) == 0:
                    self._send_json(411, {"error": "content_length_required"})
                    return
                if len(cl_values) != 1:
                    self._send_json(400, {"error": "invalid_content_length"})
                    return
                try:
                    content_length = int(str(cl_values[0]).strip())
                except ValueError:
                    self._send_json(400, {"error": "invalid_content_length"})
                    return
                if content_length < 0 or content_length > state.cfg.max_body_bytes:
                    self._send_json(413, {"error": "payload_too_large", "max_body_bytes": state.cfg.max_body_bytes})
                    return
            if is_write and path in POLL_WRITE_PATHS:
                bucket = "poll"
            elif is_write:
                bucket = "write"
            else:
                bucket = "read"
            allowed, retry_after = limiter.allow(self._client_ip(), bucket=bucket)
            if not allowed:
                with state.lock:
                    state.requests_rate_limited += 1
                self._send_json(
                    429,
                    {"error": "rate_limit_exceeded", "retry_after_secs": retry_after},
                    extra_headers={"Retry-After": str(retry_after)},
                )
                return

            if method not in ("GET", "POST"):
                self._send_json(405, {"error": "method_not_allowed"})
                return

            if method == "GET" and path in ("/status", "/healthz"):
                code, snap = state.status_snapshot()
                self._send_json(code, snap)
                return

            if path.startswith("/swap/") and not state.chain_health_ok():
                self._send_json(503, {"error": "chain_guardrail_unavailable"})
                return

            if not is_allowed_upstream_route(method, path):
                self._send_json(404, {"error": "not_found"})
                return

            body = self.rfile.read(content_length) if is_write and content_length > 0 else b""

            try:
                up_timeout = state.cfg.upstream_timeout_secs
                if path == "/swap/settle":
                    up_timeout = max(up_timeout, 120.0)
                conn = http.client.HTTPConnection(
                    state.cfg.upstream_host,
                    state.cfg.upstream_port,
                    timeout=up_timeout,
                )
                req_headers = {"Accept": "application/json"}
                if is_write:
                    req_headers["Content-Type"] = "application/json"
                    req_headers["Content-Length"] = str(len(body))
                conn.request(method, path, body=body if is_write else None, headers=req_headers)
                resp = conn.getresponse()
                resp_body = resp.read(262_144)
                resp_status = resp.status
                conn.close()
            except (OSError, http.client.HTTPException):
                self._send_json(502, {"error": "upstream_maker_unavailable"})
                return

            # Defense-in-depth guardrail on /swap/quote responses.
            if method == "GET" and path == "/swap/quote" and resp_status == 200:
                try:
                    parsed = json.loads(resp_body.decode("utf-8"))
                    validate_quote_payload(parsed, state.cfg)
                except (UnicodeDecodeError, json.JSONDecodeError, GuardrailError) as exc:
                    with state.lock:
                        state.cap_rejections += 1
                    self._send_json(
                        502,
                        {"error": f"quote_guardrail_rejected: {redact_credentials(exc, state.cfg)}"},
                    )
                    return

            self._send_raw(resp_status, resp_body, "application/json")

        def do_GET(self) -> None:  # noqa: N802
            self._handle("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._handle("POST")

        def do_PUT(self) -> None:  # noqa: N802
            self._handle("PUT")

        def do_DELETE(self) -> None:  # noqa: N802
            self._handle("DELETE")

        def do_HEAD(self) -> None:  # noqa: N802
            self._handle("HEAD")

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._handle("OPTIONS")

        def do_PATCH(self) -> None:  # noqa: N802
            self._handle("PATCH")

        def do_TRACE(self) -> None:  # noqa: N802
            self._handle("TRACE")

    return SignetMakerHandler


# ---------------------------------------------------------------------------
# Service Lifecycle
# ---------------------------------------------------------------------------


class SignetMakerService:
    """Coordinates preflight guardrails, upstream maker process, watchtower, and HTTP proxy."""

    def __init__(self, cfg: MakerBotConfig) -> None:
        self.cfg = cfg
        self.state = MakerBotState(cfg=cfg)
        self.limiter = SlidingWindowRateLimiter(
            read_limit=cfg.rate_limit_rpm,
            write_limit=cfg.write_rate_limit_rpm,
            window_secs=cfg.rate_window_secs,
            poll_write_limit=cfg.poll_rate_limit_rpm,
        )
        self.fatal_exit_code: Optional[int] = None
        self._stop_event = threading.Event()
        self._upstream_proc: Optional[subprocess.Popen[str]] = None
        self._http_server: Optional[ThreadingHTTPServer] = None
        self._threads: List[threading.Thread] = []

    def preflight_verify(self) -> Dict[str, Any]:
        """Run all static + live RPC testnet-only guardrails. Raises GuardrailError on failure."""
        validate_static_config(self.cfg)
        btc_info = verify_btc_signet_rpc(
            self.cfg.btc_rpc, auth=self.cfg.btc_auth, timeout=self.cfg.rpc_timeout_secs
        )
        xmr_info = verify_xmr_stagenet_rpc(
            self.cfg.xmr_rpc, auth=self.cfg.xmr_auth, timeout=self.cfg.rpc_timeout_secs
        )
        with self.state.lock:
            self.state.btc_chain_verified = btc_info["chain"]
            self.state.btc_height = btc_info["blocks"]
            self.state.xmr_network_verified = xmr_info["network"]
            self.state.xmr_height = xmr_info["height"]
            self.state.last_chain_check_unix = int(time.time())
            self.state.last_chain_error = None
        return {"btc": btc_info, "xmr": xmr_info}

    def _probe_upstream_quote(self) -> bool:
        try:
            conn = http.client.HTTPConnection(
                self.cfg.upstream_host,
                self.cfg.upstream_port,
                timeout=3.0,
            )
            conn.request("GET", "/swap/quote")
            resp = conn.getresponse()
            raw = resp.read(65_536)
            conn.close()
            if resp.status != 200:
                return False
            parsed = json.loads(raw.decode("utf-8"))
            validate_quote_payload(parsed, self.cfg)
            return True
        except Exception:
            return False

    def _supervisor_loop(self) -> None:
        while not self._stop_event.is_set():
            if not self.cfg.external_upstream:
                proc = self._upstream_proc
                if proc is None or proc.poll() is not None:
                    if proc is not None:
                        with self.state.lock:
                            self.state.upstream_alive = False
                            self.state.upstream_restarts += 1
                    try:
                        os.makedirs(self.cfg.journal_dir, mode=0o700, exist_ok=True)
                    except OSError:
                        pass
                    cmd = build_maker_serve_cmd(self.cfg)
                    self._upstream_proc = subprocess.Popen(
                        cmd,
                        stdout=subprocess.DEVNULL,
                        stderr=sys.stderr,
                        text=True,
                    )
                    # Wait briefly for upstream TCP bind.
                    for _ in range(20):
                        if self._stop_event.is_set():
                            return
                        if self._probe_upstream_quote():
                            break
                        time.sleep(0.25)

            alive = self._probe_upstream_quote()
            with self.state.lock:
                self.state.upstream_alive = alive
            self._stop_event.wait(5.0)

    def _apply_chain_health_failure(self, exc: GuardrailError) -> None:
        msg = redact_credentials(exc, self.cfg)
        with self.state.lock:
            self.state.last_chain_check_unix = int(time.time())
            self.state.last_chain_error = msg
            self.state.btc_chain_verified = None
            self.state.xmr_network_verified = None
        fatal = any(m in msg for m in ("MAINNET REFUSED", "NON-SIGNET REFUSED", "NON-STAGENET REFUSED"))
        if fatal:
            self.fatal_exit_code = 2
            proc = self._upstream_proc
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
            self._stop_event.set()
            srv = self._http_server
            if srv is not None:
                threading.Thread(target=srv.shutdown, daemon=True).start()

    def _health_poll_loop(self) -> None:
        while not self._stop_event.wait(max(5, self.cfg.health_poll_interval_secs)):
            try:
                btc_info = verify_btc_signet_rpc(
                    self.cfg.btc_rpc, auth=self.cfg.btc_auth, timeout=self.cfg.rpc_timeout_secs
                )
                xmr_info = verify_xmr_stagenet_rpc(
                    self.cfg.xmr_rpc, auth=self.cfg.xmr_auth, timeout=self.cfg.rpc_timeout_secs
                )
                with self.state.lock:
                    self.state.btc_chain_verified = btc_info["chain"]
                    self.state.btc_height = btc_info["blocks"]
                    self.state.xmr_network_verified = xmr_info["network"]
                    self.state.xmr_height = xmr_info["height"]
                    self.state.last_chain_check_unix = int(time.time())
                    self.state.last_chain_error = None
            except GuardrailError as exc:
                self._apply_chain_health_failure(exc)

    def _watchtower_loop(self) -> None:
        while not self._stop_event.is_set():
            if self.state.chain_health_ok():
                run_watchtower_sweep_once(self.cfg, self.state)
            self._stop_event.wait(max(5, self.cfg.watchtower_interval_secs))

    def start(self) -> Tuple[str, int]:
        """Verify guardrails, start background loops, and bind the HTTP server."""
        self.preflight_verify()

        handler_cls = make_handler(self.state, self.limiter)
        self._http_server = ThreadingHTTPServer(
            (self.cfg.listen_host, self.cfg.listen_port), handler_cls,
            max_connections=self.cfg.max_concurrent_connections,
        )
        bound_host, bound_port = self._http_server.server_address

        if self.cfg.external_upstream:
            with self.state.lock:
                self.state.upstream_alive = self._probe_upstream_quote()

        sup_t = threading.Thread(target=self._supervisor_loop, name="maker-supervisor", daemon=True)
        sup_t.start()
        self._threads.append(sup_t)

        health_t = threading.Thread(target=self._health_poll_loop, name="rpc-health", daemon=True)
        health_t.start()
        self._threads.append(health_t)

        if self.cfg.watchtower_enabled:
            wt_t = threading.Thread(target=self._watchtower_loop, name="watchtower", daemon=True)
            wt_t.start()
            self._threads.append(wt_t)

        http_t = threading.Thread(
            target=self._http_server.serve_forever,
            kwargs={"poll_interval": 0.5},
            name="http-proxy",
            daemon=True,
        )
        http_t.start()
        self._threads.append(http_t)
        return bound_host, bound_port

    def stop(self) -> None:
        self._stop_event.set()
        if self._http_server is not None:
            self._http_server.shutdown()
            self._http_server.server_close()
            self._http_server = None
        if self._upstream_proc is not None and self._upstream_proc.poll() is None:
            self._upstream_proc.terminate()
            try:
                self._upstream_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._upstream_proc.kill()
            self._upstream_proc = None


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return int(raw.strip())


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def load_env_file(path: str) -> Dict[str, str]:
    """Parse a systemd-style KEY=VALUE file without any shell expansion/execution."""
    out: Dict[str, str] = {}
    for raw_line in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        key, value = line.split("=", 1)
        key = key.strip()
        if not _ENV_KEY_RE.match(key):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        out[key] = value  # literal: $, backticks and ; are never evaluated
    return out


def parse_args(argv: Optional[List[str]] = None) -> Tuple[MakerBotConfig, bool]:
    # argparse treats argv=None as sys.argv[1:]; --env-file must see the same list
    # so a CLI invocation actually loads the file before defaults are read.
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list:
        for i, tok in enumerate(args_list):
            env_path = None
            if tok == "--env-file" and i + 1 < len(args_list):
                env_path = args_list[i + 1]
            elif tok.startswith("--env-file="):
                env_path = tok.split("=", 1)[1]
            if env_path:
                for k, v in load_env_file(env_path).items():
                    os.environ.setdefault(k, v)
    p = argparse.ArgumentParser(
        description="Hardened Public Signet <-> Monero Stagenet Atomic Swap Maker Bot (#916)"
    )
    p.add_argument("--listen-host", default=os.environ.get("SIGNET_MAKER_LISTEN_HOST", "127.0.0.1"))
    p.add_argument("--listen-port", type=int, default=_env_int("SIGNET_MAKER_LISTEN_PORT", 18800))
    p.add_argument(
        "--upstream-host", default=os.environ.get("SIGNET_MAKER_UPSTREAM_HOST", "127.0.0.1")
    )
    p.add_argument(
        "--upstream-port", type=int, default=_env_int("SIGNET_MAKER_UPSTREAM_PORT", 18801)
    )
    p.add_argument(
        "--maker-bin",
        default=os.environ.get("SIGNET_MAKER_BIN", "/usr/local/bin/mastercoin-swap"),
    )
    p.add_argument(
        "--journal-dir",
        default=os.environ.get(
            "SIGNET_MAKER_JOURNAL_DIR", "/var/lib/mastercoin-signet-maker/journal"
        ),
    )
    p.add_argument(
        "--btc-network", default=os.environ.get("SIGNET_MAKER_BTC_NETWORK", REQUIRED_BTC_CHAIN)
    )
    p.add_argument(
        "--xmr-network", default=os.environ.get("SIGNET_MAKER_XMR_NETWORK", REQUIRED_XMR_NETWORK)
    )
    p.add_argument("--btc-rpc", default=os.environ.get("SIGNET_MAKER_BTC_RPC", "127.0.0.1:38332"))
    p.add_argument("--btc-auth", default=os.environ.get("SIGNET_MAKER_BTC_AUTH") or None)
    p.add_argument("--xmr-rpc", default=os.environ.get("SIGNET_MAKER_XMR_RPC", "127.0.0.1:38083"))
    p.add_argument("--xmr-auth", default=os.environ.get("SIGNET_MAKER_XMR_AUTH") or None)
    p.add_argument(
        "--xmr-claim-dest", default=os.environ.get("SIGNET_MAKER_XMR_CLAIM_DEST") or None
    )
    p.add_argument("--btc-sats", type=int, default=_env_int("SIGNET_MAKER_BTC_SATS", DEFAULT_BTC_SATS))
    p.add_argument(
        "--xmr-piconero",
        type=int,
        default=_env_int("SIGNET_MAKER_XMR_PICONERO", DEFAULT_XMR_PICONERO),
    )
    p.add_argument(
        "--max-btc-sats",
        type=int,
        default=_env_int("SIGNET_MAKER_MAX_BTC_SATS", DEFAULT_MAX_BTC_SATS),
    )
    p.add_argument(
        "--max-xmr-piconero",
        type=int,
        default=_env_int("SIGNET_MAKER_MAX_XMR_PICONERO", DEFAULT_MAX_XMR_PICONERO),
    )
    p.add_argument(
        "--csv-blocks", type=int, default=_env_int("SIGNET_MAKER_CSV_BLOCKS", DEFAULT_CSV_BLOCKS)
    )
    p.add_argument("--btc-min-confs", type=int, default=_env_int("SIGNET_MAKER_BTC_MIN_CONFS", 1))
    p.add_argument("--xmr-min-confs", type=int, default=_env_int("SIGNET_MAKER_XMR_MIN_CONFS", 10))
    p.add_argument("--btc-fee-sats", type=int, default=_env_int("SIGNET_MAKER_BTC_FEE_SATS", 500))
    p.add_argument(
        "--rate-limit-rpm",
        type=int,
        default=_env_int("SIGNET_MAKER_RATE_LIMIT_RPM", DEFAULT_RATE_LIMIT_RPM),
    )
    p.add_argument(
        "--write-rate-limit-rpm",
        type=int,
        default=_env_int("SIGNET_MAKER_WRITE_RATE_LIMIT_RPM", DEFAULT_WRITE_RATE_LIMIT_RPM),
    )
    p.add_argument(
        "--poll-rate-limit-rpm",
        type=int,
        default=_env_int("SIGNET_MAKER_POLL_RATE_LIMIT_RPM", DEFAULT_POLL_RATE_LIMIT_RPM),
    )
    p.add_argument(
        "--upstream-timeout-secs",
        type=float,
        default=float(os.environ.get("SIGNET_MAKER_UPSTREAM_TIMEOUT_SECS", "120") or 120),
    )
    p.add_argument("--env-file", default=None, help="Safe KEY=VALUE env file (no shell expansion).")
    p.add_argument(
        "--trust-cf-headers",
        action="store_true",
        default=_env_bool("SIGNET_MAKER_TRUST_CF_HEADERS", False),
    )
    p.add_argument(
        "--disable-watchtower",
        action="store_true",
        default=not _env_bool("SIGNET_MAKER_WATCHTOWER_ENABLED", False),
    )
    p.add_argument(
        "--watchtower-interval-secs",
        type=int,
        default=_env_int("SIGNET_MAKER_WATCHTOWER_INTERVAL_SECS", 30),
    )
    p.add_argument(
        "--watchtower-warning-blocks",
        type=int,
        default=_env_int("SIGNET_MAKER_WATCHTOWER_WARNING_BLOCKS", 12),
    )
    p.add_argument(
        "--external-upstream",
        action="store_true",
        default=_env_bool("SIGNET_MAKER_EXTERNAL_UPSTREAM", False),
    )
    p.add_argument(
        "--check-only",
        action="store_true",
        help="Run static + live RPC testnet-only guardrail checks, print JSON, and exit.",
    )
    ns = p.parse_args(args_list)
    cfg = MakerBotConfig(
        listen_host=ns.listen_host,
        listen_port=ns.listen_port,
        upstream_host=ns.upstream_host,
        upstream_port=ns.upstream_port,
        maker_bin=ns.maker_bin,
        journal_dir=ns.journal_dir,
        btc_network=ns.btc_network,
        xmr_network=ns.xmr_network,
        btc_rpc=ns.btc_rpc,
        btc_auth=ns.btc_auth,
        xmr_rpc=ns.xmr_rpc,
        xmr_auth=ns.xmr_auth,
        xmr_claim_dest=ns.xmr_claim_dest,
        btc_sats=ns.btc_sats,
        xmr_piconero=ns.xmr_piconero,
        max_btc_sats=ns.max_btc_sats,
        max_xmr_piconero=ns.max_xmr_piconero,
        csv_blocks=ns.csv_blocks,
        btc_min_confs=ns.btc_min_confs,
        xmr_min_confs=ns.xmr_min_confs,
        btc_fee_sats=ns.btc_fee_sats,
        rate_limit_rpm=ns.rate_limit_rpm,
        write_rate_limit_rpm=ns.write_rate_limit_rpm,
        poll_rate_limit_rpm=ns.poll_rate_limit_rpm,
        upstream_timeout_secs=ns.upstream_timeout_secs,
        trust_cf_headers=ns.trust_cf_headers,
        dry_run=bool(ns.check_only),
        watchtower_enabled=not ns.disable_watchtower,
        watchtower_interval_secs=ns.watchtower_interval_secs,
        watchtower_warning_blocks=ns.watchtower_warning_blocks,
        external_upstream=ns.external_upstream,
    )
    return cfg, ns.check_only


def main(argv: Optional[List[str]] = None) -> int:
    try:
        cfg, check_only = parse_args(argv)
        svc = SignetMakerService(cfg)
        if check_only:
            res = svc.preflight_verify()
            print(json.dumps({"ok": True, "preflight": res}, indent=2))
            return 0
        host, port = svc.start()
    except GuardrailError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 2
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"startup_failed: {exc}"}), file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "status": "listening",
                "listen": f"{host}:{port}",
                "btc_network": REQUIRED_BTC_CHAIN,
                "xmr_network": REQUIRED_XMR_NETWORK,
                "protocol_fee_msc": 0,
            }
        ),
        flush=True,
    )

    stop = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    try:
        while not stop.is_set() and not svc._stop_event.is_set():
            stop.wait(0.5)
    finally:
        svc.stop()
    return svc.fatal_exit_code if svc.fatal_exit_code is not None else 0


if __name__ == "__main__":
    raise SystemExit(main())
