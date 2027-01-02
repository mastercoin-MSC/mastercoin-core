#!/usr/bin/env python3
"""End-to-end pegged currency verification harness (`mBTC` Phase A + `mUSD` Phase B):
  - `mastercoin-bitvm-watcher verify-mbtc` (cross-binary BIP-340 `MBTC-PROFILE-V2` receipt verification)
  - `mastercoin-peg-oracle` (multi-venue outlier-resistant spot median, `MBTC-PROFILE-V2` vault
    `backed_supply` cross-check, `StrictAtRest` quantum-hygiene `Type 61` attestations, and
    Phase B `OPEN` / `CUSHION` / `RECOVERY` / `STALE_EXIT` / dilution-tripwire evaluation)
  - `mastercoin-issuer` (`Type 54-pegged`, `Type 57` `BondDeposit`, `Type 58` `IssueAgainstBond`,
    `Type 59` `RedeemRequest` queue & `amount=0` cancel, `Type 60` `BondWithdraw` timelock,
    `Type 62` `OracleSetUpdate`)
  - `mastercoin-tx` (Class C `Type 0` `SimpleSend` with strict reference-output ordering)
  - `mastercoin-proxy` (`Bearer` role auth, read/broadcast allowlist, `/healthz`, `/readyz`)
  - `mastercoin-indexer` (live block sync, `omni_getpegstatus`, `omni_getbalance`, `MSCSNAP4` roundtrip)

Zero external Python dependencies (stdlib Python 3.9+ only). Drives all six compiled Rust binaries
against a self-contained, BIP-141/UTXO-validating regtest Bitcoin JSON-RPC chain server
(`--rust-bin-dir <dir>`, `--keep-datadir`, `--json`).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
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
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def read_compact_size(raw: bytes, pos: int) -> Tuple[int, int]:
    if pos >= len(raw):
        raise ValueError("unexpected EOF reading CompactSize")
    first = raw[pos]
    pos += 1
    if first < 0xFD:
        return first, pos
    if first == 0xFD:
        if pos + 2 > len(raw):
            raise ValueError("truncated CompactSize u16")
        return struct.unpack_from("<H", raw, pos)[0], pos + 2
    if first == 0xFE:
        if pos + 4 > len(raw):
            raise ValueError("truncated CompactSize u32")
        return struct.unpack_from("<I", raw, pos)[0], pos + 4
    if pos + 8 > len(raw):
        raise ValueError("truncated CompactSize u64")
    return struct.unpack_from("<Q", raw, pos)[0], pos + 8


def decode_bitcoin_tx(raw_hex: str) -> Dict[str, Any]:
    """Decode a legacy or BIP-141 SegWit raw Bitcoin transaction and compute its exact txid."""
    raw = bytes.fromhex(raw_hex.strip())
    if len(raw) < 10:
        raise ValueError("transaction too short")
    version_bytes = raw[0:4]
    pos = 4
    is_segwit = raw[pos] == 0x00 and raw[pos + 1] == 0x01
    if is_segwit:
        pos += 2

    body_start = pos
    vin_count, pos = read_compact_size(raw, pos)
    if vin_count == 0:
        raise ValueError("transaction has 0 inputs")
    vins: List[Dict[str, Any]] = []
    for _ in range(vin_count):
        if pos + 36 > len(raw):
            raise ValueError("truncated txin outpoint")
        prev_txid = raw[pos : pos + 32][::-1].hex()
        prev_vout = struct.unpack_from("<I", raw, pos + 32)[0]
        pos += 36
        script_len, pos = read_compact_size(raw, pos)
        if pos + script_len + 4 > len(raw):
            raise ValueError("truncated txin scriptSig/sequence")
        script_sig = raw[pos : pos + script_len].hex()
        pos += script_len
        sequence = struct.unpack_from("<I", raw, pos)[0]
        pos += 4
        vins.append(
            {
                "txid": prev_txid,
                "vout": prev_vout,
                "scriptSig": {"hex": script_sig},
                "sequence": sequence,
            }
        )

    vout_count, pos = read_compact_size(raw, pos)
    if vout_count == 0:
        raise ValueError("transaction has 0 outputs")
    vouts: List[Dict[str, Any]] = []
    for idx in range(vout_count):
        if pos + 8 > len(raw):
            raise ValueError("truncated txout value")
        value_sats = struct.unpack_from("<Q", raw, pos)[0]
        pos += 8
        spk_len, pos = read_compact_size(raw, pos)
        if pos + spk_len > len(raw):
            raise ValueError("truncated txout scriptPubKey")
        spk_hex = raw[pos : pos + spk_len].hex()
        pos += spk_len
        vouts.append(
            {
                "n": idx,
                "value_sats": value_sats,
                "value": round(value_sats / 100_000_000.0, 8),
                "scriptPubKey": {"hex": spk_hex},
            }
        )
    body_end = pos

    if is_segwit:
        for vin in vins:
            wit_items, pos = read_compact_size(raw, pos)
            stack: List[str] = []
            for _ in range(wit_items):
                item_len, pos = read_compact_size(raw, pos)
                if pos + item_len > len(raw):
                    raise ValueError("truncated witness item")
                stack.append(raw[pos : pos + item_len].hex())
                pos += item_len
            vin["txinwitness"] = stack

    if pos + 4 != len(raw):
        raise ValueError(f"trailing or missing bytes at locktime (pos={pos}, len={len(raw)})")
    locktime_bytes = raw[pos : pos + 4]
    non_witness = version_bytes + raw[body_start:body_end] + locktime_bytes
    txid = sha256d(non_witness)[::-1].hex()
    return {
        "txid": txid,
        "hex": raw_hex.strip().lower(),
        "vin": vins,
        "vout": vouts,
    }


class RegtestChainState:
    """Thread-safe, UTXO-enforcing in-memory regtest Bitcoin chain for `mastercoin-indexer`."""

    def __init__(self, rpc_user: str, rpc_pass: str) -> None:
        self.lock = threading.Lock()
        self.expected_auth = "Basic " + base64.b64encode(
            f"{rpc_user}:{rpc_pass}".encode("utf-8")
        ).decode("ascii")
        genesis_hash = hashlib.sha256(b"mastercoin-peg-e2e-regtest-genesis").hexdigest()
        self.blocks: List[Dict[str, Any]] = [
            {
                "hash": genesis_hash,
                "height": 0,
                "previousblockhash": None,
                "time": 1_700_000_000,
                "tx": [],
            }
        ]
        self.hash_to_height: Dict[str, int] = {genesis_hash: 0}
        self.utxos: Dict[Tuple[str, int], Tuple[int, str]] = {}
        self.mempool: List[Dict[str, Any]] = []
        self.tx_index: Dict[str, Dict[str, Any]] = {}

    def seed_utxo(self, label: str, spk_hex: str, value_sats: int) -> Tuple[str, int, int]:
        """Mint a confirmed block containing a coinbase UTXO paying `spk_hex`."""
        with self.lock:
            height = len(self.blocks)
            prev_hash = self.blocks[-1]["hash"]
            btime = 1_700_000_000 + height * 60
            cb_txid = hashlib.sha256(f"coinbase:{height}:{label}".encode("utf-8")).hexdigest()
            cb_tx = {
                "txid": cb_txid,
                "vin": [{"coinbase": f"{height:04x}"}],
                "vout": [
                    {
                        "n": 0,
                        "value_sats": value_sats,
                        "value": round(value_sats / 100_000_000.0, 8),
                        "scriptPubKey": {"hex": spk_hex},
                    }
                ],
            }
            bhash = hashlib.sha256(
                f"block:{height}:{prev_hash}:{cb_txid}".encode("utf-8")
            ).hexdigest()
            blk = {
                "hash": bhash,
                "height": height,
                "previousblockhash": prev_hash,
                "time": btime,
                "tx": [cb_tx],
            }
            self.blocks.append(blk)
            self.hash_to_height[bhash] = height
            self.utxos[(cb_txid, 0)] = (value_sats, spk_hex)
            self.tx_index[cb_txid] = cb_tx
            return cb_txid, 0, value_sats

    def accept_raw_tx(self, raw_hex: str) -> str:
        tx = decode_bitcoin_tx(raw_hex)
        with self.lock:
            if tx["txid"] in self.tx_index:
                raise ValueError(f"duplicate transaction {tx['txid']}")
            in_total = 0
            resolved_inputs: List[Tuple[Tuple[str, int], int, str]] = []
            seen_in_tx = set()
            for vin in tx["vin"]:
                key = (vin["txid"], int(vin["vout"]))
                if key in seen_in_tx:
                    raise ValueError(f"duplicate input within tx: {key}")
                seen_in_tx.add(key)
                if key not in self.utxos:
                    raise ValueError(f"missing or already-spent UTXO {key[0]}:{key[1]}")
                val_sats, spk_hex = self.utxos[key]
                in_total += val_sats
                resolved_inputs.append((key, val_sats, spk_hex))

            out_total = sum(int(o["value_sats"]) for o in tx["vout"])
            if in_total <= out_total:
                raise ValueError(
                    f"insufficient fee: input_sats={in_total} <= output_sats={out_total}"
                )

            for idx, (key, val_sats, spk_hex) in enumerate(resolved_inputs):
                del self.utxos[key]
                tx["vin"][idx]["prevout"] = {
                    "value": round(val_sats / 100_000_000.0, 8),
                    "scriptPubKey": {"hex": spk_hex},
                }

            for vout in tx["vout"]:
                # OP_RETURN outputs (0x6a...) are unspendable and omitted from live UTXO set
                if not vout["scriptPubKey"]["hex"].startswith("6a"):
                    self.utxos[(tx["txid"], int(vout["n"]))] = (
                        int(vout["value_sats"]),
                        vout["scriptPubKey"]["hex"],
                    )

            self.mempool.append(tx)
            self.tx_index[tx["txid"]] = tx
            return str(tx["txid"])

    def mine_blocks(self, count: int, coinbase_spk_hex: str = "51") -> List[str]:
        hashes: List[str] = []
        with self.lock:
            for _ in range(count):
                height = len(self.blocks)
                prev_hash = self.blocks[-1]["hash"]
                btime = 1_700_000_000 + height * 60
                cb_txid = hashlib.sha256(f"mine-cb:{height}:{prev_hash}".encode("utf-8")).hexdigest()
                cb_tx = {
                    "txid": cb_txid,
                    "vin": [{"coinbase": f"{height:04x}"}],
                    "vout": [
                        {
                            "n": 0,
                            "value_sats": 5_000_000_000,
                            "value": 50.0,
                            "scriptPubKey": {"hex": coinbase_spk_hex},
                        }
                    ],
                }
                txs = [cb_tx] + self.mempool
                self.mempool = []
                txid_cat = ",".join(t["txid"] for t in txs)
                bhash = hashlib.sha256(
                    f"blk:{height}:{prev_hash}:{txid_cat}".encode("utf-8")
                ).hexdigest()
                blk = {
                    "hash": bhash,
                    "height": height,
                    "previousblockhash": prev_hash,
                    "time": btime,
                    "tx": txs,
                }
                self.blocks.append(blk)
                self.hash_to_height[bhash] = height
                self.tx_index[cb_txid] = cb_tx
                hashes.append(bhash)
        return hashes


def start_mock_bitcoind(state: RegtestChainState, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _reply(self, status: int, payload: Dict[str, Any]) -> None:
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            if self.headers.get("Authorization") != state.expected_auth:
                self._reply(401, {"result": None, "error": {"code": -1, "message": "unauthorized"}, "id": None})
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            req_id = body.get("id")
            method = body.get("method")
            params = body.get("params") or []
            try:
                if method == "getblockcount":
                    with state.lock:
                        tip = len(state.blocks) - 1
                    self._reply(200, {"result": tip, "error": None, "id": req_id})
                elif method == "getblockchaininfo":
                    with state.lock:
                        tip = len(state.blocks) - 1
                        best = state.blocks[-1]["hash"]
                    self._reply(
                        200,
                        {
                            "result": {
                                "chain": "regtest",
                                "blocks": tip,
                                "headers": tip,
                                "bestblockhash": best,
                            },
                            "error": None,
                            "id": req_id,
                        },
                    )
                elif method == "getblockhash":
                    h = int(params[0])
                    with state.lock:
                        if h < 0 or h >= len(state.blocks):
                            raise ValueError("Block height out of range")
                        bhash = state.blocks[h]["hash"]
                    self._reply(200, {"result": bhash, "error": None, "id": req_id})
                elif method == "getblock":
                    bhash = str(params[0])
                    verbosity = int(params[1]) if len(params) > 1 else 1
                    with state.lock:
                        if bhash not in state.hash_to_height:
                            raise ValueError("Block not found")
                        blk = dict(state.blocks[state.hash_to_height[bhash]])
                    if verbosity == 1:
                        blk = dict(blk)
                        blk["tx"] = [t["txid"] for t in blk["tx"]]
                    if blk.get("previousblockhash") is None:
                        blk = {k: v for k, v in blk.items() if k != "previousblockhash"}
                    self._reply(200, {"result": blk, "error": None, "id": req_id})
                elif method == "sendrawtransaction":
                    txid = state.accept_raw_tx(str(params[0]))
                    self._reply(200, {"result": txid, "error": None, "id": req_id})
                elif method == "getrawtransaction":
                    txid = str(params[0])
                    verbose = bool(params[1]) if len(params) > 1 else False
                    with state.lock:
                        if txid not in state.tx_index:
                            raise ValueError("No such mempool or blockchain transaction")
                        tx = state.tx_index[txid]
                    self._reply(200, {"result": tx if verbose else tx.get("hex", ""), "error": None, "id": req_id})
                elif method == "generatetoaddress":
                    hashes = state.mine_blocks(int(params[0]))
                    self._reply(200, {"result": hashes, "error": None, "id": req_id})
                elif method == "syncwithvalidationinterfacequeue":
                    self._reply(200, {"result": None, "error": None, "id": req_id})
                else:
                    self._reply(
                        500,
                        {
                            "result": None,
                            "error": {"code": -32601, "message": f"Method not found: {method}"},
                            "id": req_id,
                        },
                    )
            except Exception as exc:
                self._reply(
                    500,
                    {"result": None, "error": {"code": -25, "message": str(exc)}, "id": req_id},
                )

    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def http_request(
    url: str,
    method: str = "GET",
    body: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 10.0,
) -> Tuple[int, str]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def rpc_call(
    url: str,
    method: str,
    params: Optional[List[Any]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": "peg-e2e", "method": method, "params": params or []}
    ).encode("utf-8")
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    status, text = http_request(url, method="POST", body=payload, headers=hdrs)
    try:
        parsed = json.loads(text) if text.strip() else {}
    except json.JSONDecodeError:
        parsed = {"raw": text}
    return status, parsed


def wait_for_http_200(url: str, proc: subprocess.Popen[Any], deadline_s: float = 15.0) -> None:
    end = time.time() + deadline_s
    last_err = ""
    while time.time() < end:
        if proc.poll() is not None:
            raise RuntimeError(f"daemon exited early ({proc.returncode}) waiting for {url}")
        try:
            st, body = http_request(url)
            if st == 200:
                return
            last_err = f"status={st} body={body}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.1)
    raise RuntimeError(f"timed out waiting for {url}: {last_err}")


def run_cli_json(cmd: List[str], timeout: float = 20.0) -> Dict[str, Any]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(
            f"CLI failed ({proc.returncode}): {' '.join(cmd[:4])}...\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    return json.loads(proc.stdout.strip())


def run_cli_expect_fail(cmd: List[str], timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode == 0:
        raise AssertionError(f"expected CLI failure, but command succeeded: {proc.stdout}")
    return proc


def find_change_utxo(raw_tx_hex: str, expected_spk_hex: str) -> Tuple[str, int, int]:
    decoded = decode_bitcoin_tx(raw_tx_hex)
    for vout in decoded["vout"]:
        if vout["scriptPubKey"]["hex"] == expected_spk_hex:
            return decoded["txid"], int(vout["n"]), int(vout["value_sats"])
    raise RuntimeError(f"no change output matching spk {expected_spk_hex} in tx {decoded['txid']}")


class ActorWallet:
    """Tracks one actor's current spendable P2WPKH UTXO and rotates to fresh P2WPKH change keys."""

    def __init__(self, actors_by_idx: Dict[int, Dict[str, Any]], cursor_idx: int, utxo: Tuple[str, int, int]) -> None:
        self.actors_by_idx = actors_by_idx
        self.current = actors_by_idx[cursor_idx]
        self.txid, self.vout, self.sats = utxo

    @property
    def address(self) -> str:
        return str(self.current["p2wpkh"])

    @property
    def wif(self) -> str:
        return str(self.current["wif"])

    @property
    def xonly_pubkey(self) -> str:
        return str(self.current["xonly_pubkey"])

    def utxo_arg(self) -> str:
        return f"{self.txid}:{self.vout}:{self.sats}:p2wpkh:{self.wif}"

    def consume_to_same(self, raw_tx_hex: str) -> None:
        self.txid, self.vout, self.sats = find_change_utxo(
            raw_tx_hex, str(self.current["spk_p2wpkh_hex"])
        )

    def consume_rotating(self, raw_tx_hex: str, next_actor: Dict[str, Any]) -> None:
        self.txid, self.vout, self.sats = find_change_utxo(
            raw_tx_hex, str(next_actor["spk_p2wpkh_hex"])
        )
        self.current = next_actor


def run_peg_e2e(rust_bin_dir: Path, keep_datadir: bool = False) -> Dict[str, Any]:
    proxy_bin = rust_bin_dir / "mastercoin-proxy"
    tx_bin = rust_bin_dir / "mastercoin-tx"
    issuer_bin = rust_bin_dir / "mastercoin-issuer"
    oracle_bin = rust_bin_dir / "mastercoin-peg-oracle"
    indexer_bin = rust_bin_dir / "mastercoin-indexer"
    watcher_bin = rust_bin_dir / "mastercoin-bitvm-watcher"

    for b in (proxy_bin, tx_bin, issuer_bin, oracle_bin, indexer_bin, watcher_bin):
        if not b.is_file():
            raise FileNotFoundError(f"required Rust binary missing: {b}")

    tmpdir = Path(tempfile.mkdtemp(prefix="mastercoin-peg-e2e-"))
    btc_port = pick_free_port()
    idx_port = pick_free_port()
    proxy_port = pick_free_port()

    rpc_user = "pege2erpc"
    rpc_pass = "pege2epass_regtest_only"
    idx_user = "pegidxrpc"
    idx_pass = "pegidxpass_regtest_only"
    rw_api_key = "peg-e2e-rw-secret-key"
    ro_api_key = "peg-e2e-ro-secret-key"
    rw_headers = {"Authorization": f"Bearer {rw_api_key}"}
    ro_headers = {"Authorization": f"Bearer {ro_api_key}"}
    proxy_hostport = f"127.0.0.1:{proxy_port}"
    proxy_url = f"http://{proxy_hostport}/"

    chain = RegtestChainState(rpc_user, rpc_pass)
    btc_srv = start_mock_bitcoind(chain, btc_port)
    indexer_proc: Optional[subprocess.Popen[Any]] = None
    proxy_proc: Optional[subprocess.Popen[Any]] = None
    log_handles: List[Any] = []

    def derive_actor(idx: int) -> Dict[str, Any]:
        return run_cli_json([str(oracle_bin), "derive-regtest-actor", "--index", str(idx)])

    def sync_and_mine(blocks: int = 1) -> int:
        chain.mine_blocks(blocks)
        target = len(chain.blocks) - 1
        deadline = time.time() + 10.0
        while time.time() < deadline:
            st, info = rpc_call(proxy_url, "omni_getinfo", [], headers=ro_headers)
            if st == 200 and info.get("result", {}).get("block") == target:
                return target
            time.sleep(0.05)
        raise RuntimeError(f"indexer did not sync to block {target}")

    try:
        # Derive deterministic isolated actors (bridge issuer != peg issuer != watcher != 5 oracles != users)
        actors: Dict[int, Dict[str, Any]] = {i: derive_actor(i) for i in range(1, 25)}
        bridge_issuer = ActorWallet(actors, 1, chain.seed_utxo("bridge", actors[1]["spk_p2wpkh_hex"], 10_000_000))
        peg_issuer = ActorWallet(actors, 2, chain.seed_utxo("peg-issuer", actors[2]["spk_p2wpkh_hex"], 10_000_000))
        watcher_actor = actors[3]
        alice = ActorWallet(actors, 4, chain.seed_utxo("alice", actors[4]["spk_p2wpkh_hex"], 10_000_000))
        bob = ActorWallet(actors, 5, chain.seed_utxo("bob", actors[5]["spk_p2wpkh_hex"], 10_000_000))
        rogue = ActorWallet(actors, 6, chain.seed_utxo("rogue", actors[6]["spk_p2wpkh_hex"], 10_000_000))
        oracles = [
            ActorWallet(
                actors,
                10 + k,
                chain.seed_utxo(f"oracle-{k}", actors[10 + k]["spk_p2wpkh_hex"], 5_000_000),
            )
            for k in range(5)
        ]
        # Fresh rotation change targets for StrictAtRest oracle heartbeats (indices 15..24)
        oracle_fresh_pool = [actors[15 + k] for k in range(10)]
        fresh_cursor = 0

        # Start standalone Rust L1 indexer (`mastercoin-indexer serve`)
        idx_log = open(tmpdir / "indexer.log", "wb")
        log_handles.append(idx_log)
        indexer_proc = subprocess.Popen(
            [
                str(indexer_bin),
                "serve",
                "--listen",
                f"127.0.0.1:{idx_port}",
                "--rpc",
                f"127.0.0.1:{btc_port}",
                "--rpc-user",
                rpc_user,
                "--rpc-pass",
                rpc_pass,
                "--network",
                "regtest",
                "--poll-ms",
                "100",
                "--serve-user",
                idx_user,
                "--serve-pass",
                idx_pass,
            ],
            stdout=subprocess.DEVNULL,
            stderr=idx_log,
        )
        wait_for_http_200(f"http://127.0.0.1:{idx_port}/healthz", indexer_proc)

        # Start `mastercoin-proxy` fronting `mastercoin-indexer serve`
        rw_hash = subprocess.check_output([str(proxy_bin), "hash-key", rw_api_key], text=True).strip()
        ro_hash = subprocess.check_output([str(proxy_bin), "hash-key", ro_api_key], text=True).strip()
        rpc_auth_file = tmpdir / "indexer.rpcauth"
        rpc_auth_file.write_text(f"{idx_user}:{idx_pass}\n", encoding="utf-8")

        proxy_log = open(tmpdir / "proxy.log", "wb")
        log_handles.append(proxy_log)
        proxy_proc = subprocess.Popen(
            [
                str(proxy_bin),
                "serve",
                "--listen",
                proxy_hostport,
                "--backend",
                f"127.0.0.1:{idx_port}",
                "--rpc-auth-file",
                str(rpc_auth_file),
                "--key",
                f"operator:{rw_hash}:read,broadcast:600:120",
                "--key",
                f"auditor:{ro_hash}:read:600:0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=proxy_log,
        )
        wait_for_http_200(f"http://{proxy_hostport}/healthz", proxy_proc)
        wait_for_http_200(f"http://{proxy_hostport}/readyz", proxy_proc)

        # 1. Proxy security boundary checks
        st_unauth, _ = rpc_call(proxy_url, "omni_getinfo", [])
        assert st_unauth == 401, f"expected 401 without Bearer token, got {st_unauth}"
        st_wallet, w_body = rpc_call(proxy_url, "getwalletinfo", [], headers=rw_headers)
        assert w_body.get("error", {}).get("code") == -32601, (st_wallet, w_body)
        st_ro_bc, _ = rpc_call(proxy_url, "sendrawtransaction", ["00"], headers=ro_headers)
        assert st_ro_bc == 403, f"expected 403 on read-only broadcast, got {st_ro_bc}"

        # 2. Issue underlying bridge collateral property #3 (`BridgedBTC`, divisible, non-freezable)
        #    and mint 10.00000000 BridgedBTC (1_000_000_000 sats) to `peg_issuer`.
        issue_collateral = run_cli_json(
            [
                str(issuer_bin),
                "issue-managed",
                "--name",
                "BridgedBTC",
                "--category",
                "Bridge",
                "--subcategory",
                "BitVM2",
                "--divisible",
                "--utxo",
                bridge_issuer.utxo_arg(),
                "--change",
                bridge_issuer.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        bridge_issuer.consume_to_same(issue_collateral["raw_tx_hex"])
        sync_and_mine(1)

        mint_collateral = run_cli_json(
            [
                str(issuer_bin),
                "mint",
                "--property",
                "3",
                "--amount",
                "1000000000",
                "--to",
                peg_issuer.address,
                "--utxo",
                bridge_issuer.utxo_arg(),
                "--change",
                bridge_issuer.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        # Verify Class C output ordering: BTC change must precede highest-vout recipient output!
        mint_decoded = decode_bitcoin_tx(mint_collateral["raw_tx_hex"])
        spendable_vouts = [
            v for v in mint_decoded["vout"] if not v["scriptPubKey"]["hex"].startswith("6a")
        ]
        assert len(spendable_vouts) == 2, spendable_vouts
        assert spendable_vouts[-1]["scriptPubKey"]["hex"] == peg_issuer.current["spk_p2wpkh_hex"], (
            "highest-vout Class C reference output must pay peg_issuer"
        )
        bridge_issuer.consume_to_same(mint_collateral["raw_tx_hex"])
        sync_and_mine(1)

        _, bal_p3 = rpc_call(proxy_url, "omni_getbalance", [peg_issuer.address, 3], headers=ro_headers)
        assert bal_p3["result"]["balance"] == "10.00000000", bal_p3

        # Negative check: self-issued managed bond_property (#3 issued by bridge_issuer) MUST be
        # rejected when bridge_issuer attempts to create a pegged property bonded by its own #3!
        self_peg_attempt = run_cli_json(
            [
                str(issuer_bin),
                "issue-pegged",
                "--name",
                "SelfBondedBad",
                "--divisible",
                "--peg-mode",
                "phase-a",
                "--bond-property",
                "3",
                "--ratio-num",
                "1",
                "--ratio-den",
                "1",
                "--epoch-blocks",
                "6",
                "--min-redeem",
                "10000000",
                "--withdraw-delay",
                "2",
                "--utxo",
                bridge_issuer.utxo_arg(),
                "--change",
                bridge_issuer.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        bridge_issuer.consume_to_same(self_peg_attempt["raw_tx_hex"])
        sync_and_mine(1)
        _, self_peg_tx = rpc_call(
            proxy_url, "omni_gettransaction", [self_peg_attempt["txid"]], headers=ro_headers
        )
        assert self_peg_tx["result"]["valid"] is False, self_peg_tx

        # 3. Cross-binary `MBTC-PROFILE-V2` BIP-340 verification (`mastercoin-peg-oracle` -> `mastercoin-bitvm-watcher`)
        healthy_profile_path = tmpdir / "mbtc_healthy_profile.json"
        instance_hex = "ab" * 32
        healthy_profile = run_cli_json(
            [
                str(oracle_bin),
                "sign-bridge-profile",
                "--network",
                "regtest",
                "--property-id",
                "3",
                "--mode",
                "bitvm2",
                "--vault-sats",
                "1050000000",
                "--supply-sats",
                "1000000000",
                "--pending-pegouts-sats",
                "30000000",
                "--stale-blocks",
                "4",
                "--max-stale-blocks",
                "144",
                "--issuer-pubkey",
                bridge_issuer.xonly_pubkey,
                "--peg-issuer-pubkey",
                peg_issuer.xonly_pubkey,
                "--watcher-wif",
                str(watcher_actor["wif"]),
                "--instance-id",
                instance_hex,
                "--signers",
                "10",
                "--watchers",
                "3",
                "--tranche-sats",
                "1000000000",
                "--out",
                str(healthy_profile_path),
            ]
        )
        watcher_verify = run_cli_json(
            [
                str(watcher_bin),
                "verify-mbtc",
                "--mode",
                "bitvm2",
                "--network",
                "regtest",
                "--property-id",
                "3",
                "--vault-sats",
                "1050000000",
                "--supply-sats",
                "1000000000",
                "--pending-pegouts-sats",
                "30000000",
                "--divisible",
                "true",
                "--issuer-pubkey",
                bridge_issuer.xonly_pubkey,
                "--peg-issuer-pubkey",
                peg_issuer.xonly_pubkey,
                "--watcher-pubkey",
                str(watcher_actor["xonly_pubkey"]),
                "--attestation-sig",
                healthy_profile["watcher_signature"],
                "--stale-blocks",
                "4",
                "--max-stale-blocks",
                "144",
                "--instance-id",
                instance_hex,
                "--signers",
                "10",
                "--watchers",
                "3",
                "--tranche-sats",
                "1000000000",
            ]
        )
        assert watcher_verify["verdict"] == "SAFE_FOR_MSCP1", watcher_verify

        # 4. Phase A (`mBTC`, Property #4): 1:1 in-kind peg, zero oracles
        issue_mbtc = run_cli_json(
            [
                str(issuer_bin),
                "issue-pegged",
                "--name",
                "mBTC",
                "--category",
                "Pegged",
                "--subcategory",
                "PhaseA",
                "--divisible",
                "--peg-mode",
                "phase-a",
                "--bond-property",
                "3",
                "--ratio-num",
                "1",
                "--ratio-den",
                "1",
                "--epoch-blocks",
                "6",
                "--min-redeem",
                "10000000",
                "--withdraw-delay",
                "2",
                "--utxo",
                peg_issuer.utxo_arg(),
                "--change",
                peg_issuer.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        peg_issuer.consume_to_same(issue_mbtc["raw_tx_hex"])
        sync_and_mine(1)

        # Deposit 2.00000000 BridgedBTC bond into Phase A mBTC (#4)
        dep_mbtc = run_cli_json(
            [
                str(issuer_bin),
                "deposit-bond",
                "--property",
                "4",
                "--amount",
                "200000000",
                "--utxo",
                peg_issuer.utxo_arg(),
                "--change",
                peg_issuer.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        peg_issuer.consume_to_same(dep_mbtc["raw_tx_hex"])

        # Negative check: plain Type 55 Grant (`mint`) and `enable-freezing` MUST fail on pegged #4
        bad_grant = run_cli_json(
            [
                str(issuer_bin),
                "mint",
                "--property",
                "4",
                "--amount",
                "50000000",
                "--utxo",
                peg_issuer.utxo_arg(),
                "--change",
                peg_issuer.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        peg_issuer.consume_to_same(bad_grant["raw_tx_hex"])
        bad_freeze = run_cli_json(
            [
                str(issuer_bin),
                "enable-freezing",
                "--property",
                "4",
                "--utxo",
                peg_issuer.utxo_arg(),
                "--change",
                peg_issuer.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        peg_issuer.consume_to_same(bad_freeze["raw_tx_hex"])

        # Issue 1.50000000 mBTC against 2.00000000 bond (valid), then attempt 0.50000001 over-mint (rejected!)
        mint_mbtc = run_cli_json(
            [
                str(issuer_bin),
                "issue-against-bond",
                "--property",
                "4",
                "--amount",
                "150000000",
                "--utxo",
                peg_issuer.utxo_arg(),
                "--change",
                peg_issuer.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        peg_issuer.consume_to_same(mint_mbtc["raw_tx_hex"])
        over_mbtc = run_cli_json(
            [
                str(issuer_bin),
                "issue-against-bond",
                "--property",
                "4",
                "--amount",
                "50000001",
                "--utxo",
                peg_issuer.utxo_arg(),
                "--change",
                peg_issuer.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        peg_issuer.consume_to_same(over_mbtc["raw_tx_hex"])
        sync_and_mine(1)

        for rejected_txid in (bad_grant["txid"], bad_freeze["txid"], over_mbtc["txid"]):
            _, rtx = rpc_call(proxy_url, "omni_gettransaction", [rejected_txid], headers=ro_headers)
            assert rtx["result"]["valid"] is False, (rejected_txid, rtx)

        # Transfer 1.00000000 mBTC to Alice via `mastercoin-tx build-send`
        send_alice_mbtc = run_cli_json(
            [
                str(tx_bin),
                "build-send",
                "--property",
                "4",
                "--amount",
                "100000000",
                "--to",
                alice.address,
                "--utxo",
                peg_issuer.utxo_arg(),
                "--change",
                peg_issuer.address,
                "--rate",
                "2",
            ]
        )
        st_bc, res_bc = rpc_call(
            proxy_url, "sendrawtransaction", [send_alice_mbtc["raw_tx_hex"]], headers=rw_headers
        )
        assert st_bc == 200 and res_bc.get("result") == send_alice_mbtc["txid"], res_bc
        peg_issuer.consume_to_same(send_alice_mbtc["raw_tx_hex"])
        sync_and_mine(1)

        # Alice queues Type 59 RedeemRequest (0.40000000 mBTC); issuer requests Type 60 BondWithdraw (0.50000000)
        alice_redeem = run_cli_json(
            [
                str(issuer_bin),
                "redeem-request",
                "--property",
                "4",
                "--amount",
                "40000000",
                "--utxo",
                alice.utxo_arg(),
                "--change",
                alice.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        alice.consume_to_same(alice_redeem["raw_tx_hex"])

        req_wd = run_cli_json(
            [
                str(issuer_bin),
                "withdraw-bond",
                "--property",
                "4",
                "--amount",
                "50000000",
                "--action",
                "request",
                "--utxo",
                peg_issuer.utxo_arg(),
                "--change",
                peg_issuer.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        peg_issuer.consume_to_same(req_wd["raw_tx_hex"])
        sync_and_mine(2)  # advance past withdraw_delay=2

        _, alice_bal4 = rpc_call(proxy_url, "omni_getbalance", [alice.address, 4], headers=ro_headers)
        assert alice_bal4["result"]["balance"] == "0.60000000", alice_bal4
        assert alice_bal4["result"]["reserved"] == "0.40000000", alice_bal4

        # BondWithdraw Execute MUST fail while Alice's redemption is pending, then succeed once Alice cancels (amount=0)
        blocked_wd = run_cli_json(
            [
                str(issuer_bin),
                "withdraw-bond",
                "--property",
                "4",
                "--amount",
                "0",
                "--action",
                "execute",
                "--utxo",
                peg_issuer.utxo_arg(),
                "--change",
                peg_issuer.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        peg_issuer.consume_to_same(blocked_wd["raw_tx_hex"])
        sync_and_mine(1)
        _, blocked_wd_tx = rpc_call(
            proxy_url, "omni_gettransaction", [blocked_wd["txid"]], headers=ro_headers
        )
        assert blocked_wd_tx["result"]["valid"] is False, blocked_wd_tx

        alice_cancel = run_cli_json(
            [
                str(issuer_bin),
                "redeem-request",
                "--property",
                "4",
                "--amount",
                "0",
                "--utxo",
                alice.utxo_arg(),
                "--change",
                alice.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        alice.consume_to_same(alice_cancel["raw_tx_hex"])
        exec_wd = run_cli_json(
            [
                str(issuer_bin),
                "withdraw-bond",
                "--property",
                "4",
                "--amount",
                "0",
                "--action",
                "execute",
                "--utxo",
                peg_issuer.utxo_arg(),
                "--change",
                peg_issuer.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        peg_issuer.consume_to_same(exec_wd["raw_tx_hex"])
        sync_and_mine(1)

        _, peg4_status = rpc_call(proxy_url, "omni_getpegstatus", [4], headers=ro_headers)
        assert peg4_status["result"]["mode"] == "phase_a", peg4_status
        assert peg4_status["result"]["bond_reserve"] == "1.50000000", peg4_status
        assert peg4_status["result"]["total_tokens"] == "1.50000000", peg4_status
        assert peg4_status["result"]["pending_redemptions_total"] == "0.00000000", peg4_status
        assert peg4_status["result"]["pending_withdraw"] is None, peg4_status

        # 5. Phase B (`mUSD`, Property #5): 120% (`12000 bps`) BridgedBTC bond + 3-of-5 oracles via `mastercoin-peg-oracle`
        oracle_addrs = [o.address for o in oracles]
        issue_musd_cmd = [
            str(issuer_bin),
            "issue-pegged",
            "--name",
            "mUSD",
            "--category",
            "Pegged",
            "--subcategory",
            "USD",
            "--divisible",
            "--peg-mode",
            "phase-b",
            "--bond-property",
            "3",
            "--coverage-bps",
            "12000",
            "--epoch-blocks",
            "6",
            "--min-redeem",
            "1000000000",
            "--withdraw-delay",
            "6",
            "--oracle-threshold",
            "3",
        ]
        for oa in oracle_addrs:
            issue_musd_cmd.extend(["--oracle", oa])
        issue_musd_cmd.extend(
            [
                "--utxo",
                peg_issuer.utxo_arg(),
                "--change",
                peg_issuer.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        issue_musd = run_cli_json(issue_musd_cmd)
        peg_issuer.consume_to_same(issue_musd["raw_tx_hex"])

        dep_musd = run_cli_json(
            [
                str(issuer_bin),
                "deposit-bond",
                "--property",
                "5",
                "--amount",
                "200000000",  # 2.00000000 BridgedBTC
                "--utxo",
                peg_issuer.utxo_arg(),
                "--change",
                peg_issuer.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        peg_issuer.consume_to_same(dep_musd["raw_tx_hex"])

        # Issuance before 3-of-5 oracle quorum MUST fail
        pre_quorum_mint = run_cli_json(
            [
                str(issuer_bin),
                "issue-against-bond",
                "--property",
                "5",
                "--amount",
                "100000000000",
                "--utxo",
                peg_issuer.utxo_arg(),
                "--change",
                peg_issuer.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        peg_issuer.consume_to_same(pre_quorum_mint["raw_tx_hex"])
        sync_and_mine(1)
        _, pre_q_tx = rpc_call(
            proxy_url, "omni_gettransaction", [pre_quorum_mint["txid"]], headers=ro_headers
        )
        assert pre_q_tx["result"]["valid"] is False, pre_q_tx

        # Prepare multi-venue spot quotes JSON (4 honest venues around $96,000 + 1 rogue outlier at $999,999)
        now_ts = 1_700_050_000
        quotes_path = tmpdir / "spot_quotes.json"
        quotes_path.write_text(
            json.dumps(
                [
                    {"venue": "kraken", "price_1e8": 96_000_0000_0000, "timestamp_unix": now_ts - 4},
                    {"venue": "coinbase", "price_1e8": 96_020_0000_0000, "timestamp_unix": now_ts - 3},
                    {"venue": "bitstamp", "price_1e8": 95_990_0000_0000, "timestamp_unix": now_ts - 5},
                    {"venue": "gemini", "price_1e8": 96_000_0000_0000, "timestamp_unix": now_ts - 2},
                    {"venue": "rogue-dex", "price_1e8": 999_999_0000_0000, "timestamp_unix": now_ts - 1},
                ]
            ),
            encoding="utf-8",
        )

        # Negative checks on `mastercoin-peg-oracle`:
        # (a) Unauthorized sender refused locally when `--authorized-oracle` list is passed
        auth_flags: List[str] = []
        for oa in oracle_addrs:
            auth_flags.extend(["--authorized-oracle", oa])
        run_cli_expect_fail(
            [
                str(oracle_bin),
                "attest-once",
                "--property",
                "5",
                "--quotes-json",
                str(quotes_path),
                "--now",
                str(now_ts),
                "--bond-kind",
                "bridge",
                "--bond-property",
                "3",
                "--bridge-profile-json",
                str(healthy_profile_path),
                "--watcher-pubkey",
                str(watcher_actor["xonly_pubkey"]),
                *auth_flags,
                "--utxo",
                rogue.utxo_arg(),
                "--change",
                str(bob.address),
            ]
        )
        # (b) Default `StrictAtRest` quantum hygiene refuses P2TR change address & self-address key reuse
        run_cli_expect_fail(
            [
                str(oracle_bin),
                "attest-once",
                "--property",
                "5",
                "--quotes-json",
                str(quotes_path),
                "--now",
                str(now_ts),
                "--bond-kind",
                "bridge",
                "--bond-property",
                "3",
                "--bridge-profile-json",
                str(healthy_profile_path),
                "--watcher-pubkey",
                str(watcher_actor["xonly_pubkey"]),
                "--utxo",
                oracles[0].utxo_arg(),
                "--change",
                str(actors[15]["p2tr"]),
            ]
        )
        run_cli_expect_fail(
            [
                str(oracle_bin),
                "attest-once",
                "--property",
                "5",
                "--quotes-json",
                str(quotes_path),
                "--now",
                str(now_ts),
                "--bond-kind",
                "bridge",
                "--bond-property",
                "3",
                "--bridge-profile-json",
                str(healthy_profile_path),
                "--watcher-pubkey",
                str(watcher_actor["xonly_pubkey"]),
                "--utxo",
                oracles[0].utxo_arg(),
                "--change",
                oracles[0].address,
            ]
        )
        # (c) Self-signed rogue watcher profile (valid BIP-340 signature under an attacker key, or
        #     omitted `--watcher-pubkey`) MUST fail closed even under `--on-bridge-shortfall halt-zero`!
        rogue_profile_path = tmpdir / "mbtc_rogue_self_signed_profile.json"
        run_cli_json(
            [
                str(oracle_bin),
                "sign-bridge-profile",
                "--network",
                "regtest",
                "--property-id",
                "3",
                "--mode",
                "bitvm2",
                "--vault-sats",
                "0",
                "--supply-sats",
                "1000000000",
                "--issuer-pubkey",
                bridge_issuer.xonly_pubkey,
                "--peg-issuer-pubkey",
                peg_issuer.xonly_pubkey,
                "--watcher-wif",
                rogue.wif,
                "--instance-id",
                instance_hex,
                "--signers",
                "10",
                "--watchers",
                "3",
                "--tranche-sats",
                "1000000000",
                "--out",
                str(rogue_profile_path),
            ]
        )
        run_cli_expect_fail(
            [
                str(oracle_bin),
                "attest-once",
                "--property",
                "5",
                "--quotes-json",
                str(quotes_path),
                "--now",
                str(now_ts),
                "--bond-kind",
                "bridge",
                "--bond-property",
                "3",
                "--bridge-profile-json",
                str(rogue_profile_path),
                "--watcher-pubkey",
                str(watcher_actor["xonly_pubkey"]),
                "--on-bridge-shortfall",
                "halt-zero",
                "--utxo",
                oracles[0].utxo_arg(),
                "--change",
                str(oracle_fresh_pool[fresh_cursor]["p2wpkh"]),
            ]
        )
        run_cli_expect_fail(
            [
                str(oracle_bin),
                "attest-once",
                "--property",
                "5",
                "--quotes-json",
                str(quotes_path),
                "--now",
                str(now_ts),
                "--bond-kind",
                "bridge",
                "--bond-property",
                "3",
                "--bridge-profile-json",
                str(healthy_profile_path),
                "--utxo",
                oracles[0].utxo_arg(),
                "--change",
                str(oracle_fresh_pool[fresh_cursor]["p2wpkh"]),
            ]
        )

        # Broadcast 3-of-5 `Type 61` oracle heartbeats via `mastercoin-peg-oracle attest-once`
        # rotating each oracle to a fresh P2WPKH change address (`StrictAtRest` satisfied!)
        attest_txids: List[str] = []
        for idx in range(3):
            fresh_target = oracle_fresh_pool[fresh_cursor]
            fresh_cursor += 1
            att = run_cli_json(
                [
                    str(oracle_bin),
                    "attest-once",
                    "--property",
                    "5",
                    "--quotes-json",
                    str(quotes_path),
                    "--now",
                    str(now_ts),
                    "--bond-kind",
                    "bridge",
                    "--bond-property",
                    "3",
                    "--bridge-profile-json",
                    str(healthy_profile_path),
                    "--watcher-pubkey",
                    str(watcher_actor["xonly_pubkey"]),
                    *auth_flags,
                    "--utxo",
                    oracles[idx].utxo_arg(),
                    "--change",
                    str(fresh_target["p2wpkh"]),
                    "--rate",
                    "2",
                    "--proxy",
                    proxy_hostport,
                    "--api-key",
                    rw_api_key,
                    "--broadcast",
                ]
            )
            assert att["price_1e8"] == 96_000_0000_0000, att
            # net_deliverable = 1_050_000_000 - 30_000_000 = 1_020_000_000 sats
            assert att["backed_supply"] == 1_020_000_000, att
            assert att["bridge_halted"] is False, att
            assert att["outlier_venues"] == ["rogue-dex"], att
            oracles[idx].consume_rotating(att["raw_tx_hex"], fresh_target)
            attest_txids.append(att["txid"])

        sync_and_mine(1)
        _, peg5_status = rpc_call(proxy_url, "omni_getpegstatus", [5], headers=ro_headers)
        assert peg5_status["result"]["mode"] == "phase_b", peg5_status
        assert peg5_status["result"]["oracle_threshold"] == 3, peg5_status
        assert peg5_status["result"]["oracle_count"] == 5, peg5_status
        assert peg5_status["result"]["attestation_count"] == 3, peg5_status

        # At $96,000/BTC, 2.0 BTC = $192,000 -> 120% buffered cap = $160,000.00000000 mUSD
        mint_musd = run_cli_json(
            [
                str(issuer_bin),
                "issue-against-bond",
                "--property",
                "5",
                "--amount",
                "15000000000000",  # $150,000.00000000 mUSD
                "--utxo",
                peg_issuer.utxo_arg(),
                "--change",
                peg_issuer.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        peg_issuer.consume_to_same(mint_musd["raw_tx_hex"])

        over_musd = run_cli_json(
            [
                str(issuer_bin),
                "issue-against-bond",
                "--property",
                "5",
                "--amount",
                "1000000000001",  # +$10,000.00000001 -> $160,000.00000001 > $160,000 cap!
                "--utxo",
                peg_issuer.utxo_arg(),
                "--change",
                peg_issuer.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        peg_issuer.consume_to_same(over_musd["raw_tx_hex"])
        sync_and_mine(1)

        _, over_musd_tx = rpc_call(
            proxy_url, "omni_gettransaction", [over_musd["txid"]], headers=ro_headers
        )
        assert over_musd_tx["result"]["valid"] is False, over_musd_tx

        # Send $50,000 mUSD to Bob and verify Bob queues + cancels a Type 59 redemption
        send_bob_musd = run_cli_json(
            [
                str(tx_bin),
                "build-send",
                "--property",
                "5",
                "--amount",
                "5000000000000",
                "--to",
                bob.address,
                "--utxo",
                peg_issuer.utxo_arg(),
                "--change",
                peg_issuer.address,
                "--rate",
                "2",
            ]
        )
        st_b, _ = rpc_call(
            proxy_url, "sendrawtransaction", [send_bob_musd["raw_tx_hex"]], headers=rw_headers
        )
        assert st_b == 200
        peg_issuer.consume_to_same(send_bob_musd["raw_tx_hex"])
        sync_and_mine(1)

        bob_redeem = run_cli_json(
            [
                str(issuer_bin),
                "redeem-request",
                "--property",
                "5",
                "--amount",
                "2000000000000",  # $20,000 mUSD
                "--utxo",
                bob.utxo_arg(),
                "--change",
                bob.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        bob.consume_to_same(bob_redeem["raw_tx_hex"])
        sync_and_mine(1)
        _, peg5_mid = rpc_call(proxy_url, "omni_getpegstatus", [5], headers=ro_headers)
        assert peg5_mid["result"]["pending_redemptions_total"] == "20000.00000000", peg5_mid

        bob_cancel = run_cli_json(
            [
                str(issuer_bin),
                "redeem-request",
                "--property",
                "5",
                "--amount",
                "0",
                "--utxo",
                bob.utxo_arg(),
                "--change",
                bob.address,
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        bob.consume_to_same(bob_cancel["raw_tx_hex"])
        sync_and_mine(1)

        # 6. Bridge shortfall / `backed_supply` dilution tripwire (`PEG-DESIGN.md` §8.5) + regime matrix
        shortfall_profile_path = tmpdir / "mbtc_shortfall_profile.json"
        run_cli_json(
            [
                str(oracle_bin),
                "sign-bridge-profile",
                "--network",
                "regtest",
                "--property-id",
                "3",
                "--mode",
                "bitvm2",
                "--vault-sats",
                "800000000",  # 8.0 BTC vault < 10.0 BTC circulating BridgedBTC!
                "--supply-sats",
                "1000000000",
                "--pending-pegouts-sats",
                "0",
                "--stale-blocks",
                "4",
                "--max-stale-blocks",
                "144",
                "--issuer-pubkey",
                bridge_issuer.xonly_pubkey,
                "--peg-issuer-pubkey",
                peg_issuer.xonly_pubkey,
                "--watcher-wif",
                str(watcher_actor["wif"]),
                "--instance-id",
                instance_hex,
                "--signers",
                "10",
                "--watchers",
                "3",
                "--tranche-sats",
                "1000000000",
                "--out",
                str(shortfall_profile_path),
            ]
        )

        # `--on-bridge-shortfall refuse` fails closed; `--on-bridge-shortfall halt-zero` attests live
        # market price ($96,000) with `backed_supply = 0` (`PEG-DESIGN.md` §8.5)!
        run_cli_expect_fail(
            [
                str(oracle_bin),
                "attest-once",
                "--property",
                "5",
                "--quotes-json",
                str(quotes_path),
                "--now",
                str(now_ts),
                "--bond-kind",
                "bridge",
                "--bond-property",
                "3",
                "--bridge-profile-json",
                str(shortfall_profile_path),
                "--watcher-pubkey",
                str(watcher_actor["xonly_pubkey"]),
                "--on-bridge-shortfall",
                "refuse",
                "--utxo",
                oracles[3].utxo_arg(),
                "--change",
                str(oracle_fresh_pool[fresh_cursor]["p2wpkh"]),
            ]
        )
        fresh_target = oracle_fresh_pool[fresh_cursor]
        fresh_cursor += 1
        halt_att = run_cli_json(
            [
                str(oracle_bin),
                "attest-once",
                "--property",
                "5",
                "--quotes-json",
                str(quotes_path),
                "--now",
                str(now_ts),
                "--bond-kind",
                "bridge",
                "--bond-property",
                "3",
                "--bridge-profile-json",
                str(shortfall_profile_path),
                "--watcher-pubkey",
                str(watcher_actor["xonly_pubkey"]),
                "--on-bridge-shortfall",
                "halt-zero",
                "--utxo",
                oracles[3].utxo_arg(),
                "--change",
                str(fresh_target["p2wpkh"]),
                "--rate",
                "2",
                "--proxy",
                proxy_hostport,
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        assert halt_att["price_1e8"] == 96_000_0000_0000, halt_att
        assert halt_att["backed_supply"] == 0, halt_att
        assert halt_att["bridge_halted"] is True, halt_att
        oracles[3].consume_rotating(halt_att["raw_tx_hex"], fresh_target)
        tip_height = sync_and_mine(1)

        # Evaluate OPEN / CUSHION / RECOVERY / STALE_EXIT + dilution tripwire + 145-block staleness + supply=0
        eval_zero_supply = run_cli_json(
            [
                str(oracle_bin),
                "evaluate-regime",
                "--bond-total",
                "200000000",
                "--price",
                "9600000000000",
                "--supply",
                "0",
                "--delta-supply",
                "15000000000000",
            ]
        )
        assert eval_zero_supply["coverage_bps"] is None and eval_zero_supply["issuance_allowed"] is True

        eval_tripwire = run_cli_json(
            [
                str(oracle_bin),
                "evaluate-regime",
                "--bond-total",
                "200000000",
                "--price",
                "9600000000000",
                "--supply",
                "15000000000000",
                "--delta-supply",
                "100000000000",
                "--bridge-bond",
                "--total-bond-supply",
                "1000000000",
                "--backed-supply",
                "0",
            ]
        )
        assert eval_tripwire["regime"] == "OPEN" and eval_tripwire["coverage_bps"] == 12800
        assert eval_tripwire["backed_supply_tripwire_ok"] is False
        assert eval_tripwire["issuance_allowed"] is False

        eval_stale_145 = run_cli_json(
            [
                str(oracle_bin),
                "evaluate-regime",
                "--bond-total",
                "200000000",
                "--price",
                "9600000000000",
                "--supply",
                "15000000000000",
                "--current-block",
                "245",
                "--last-attest-block",
                "100",  # age = 145 > 144 staleness_blocks -> regime still OPEN, issuance_allowed=false!
                "--delta-supply",
                "100000000",
            ]
        )
        assert eval_stale_145["regime"] == "OPEN" and eval_stale_145["issuance_allowed"] is False

        eval_cushion = run_cli_json(
            [
                str(oracle_bin),
                "evaluate-regime",
                "--bond-total",
                "200000000",
                "--price",
                "8400000000000",  # $84k/BTC -> $168k / $150k = 11,200 bps (CUSHION)
                "--supply",
                "15000000000000",
                "--delta-supply",
                "500000000000",
            ]
        )
        assert eval_cushion["regime"] == "CUSHION" and eval_cushion["issuance_allowed"] is True

        eval_recovery = run_cli_json(
            [
                str(oracle_bin),
                "evaluate-regime",
                "--bond-total",
                "200000000",
                "--price",
                "6000000000000",  # $60k/BTC -> $120k / $150k = 8,000 bps (RECOVERY, 80% pro-rata)
                "--supply",
                "15000000000000",
                "--delta-supply",
                "100000000",
                "--redeem-amount",
                "3000000000000",  # $30k redeem -> par 0.50 BTC, pro-rata 0.40 BTC!
            ]
        )
        assert eval_recovery["regime"] == "RECOVERY"
        assert eval_recovery["issuance_allowed"] is False
        assert eval_recovery["redeem_par_bond"] == 50_000_000
        assert eval_recovery["redeem_payout_bond"] == 40_000_000

        eval_stale = run_cli_json(
            [
                str(oracle_bin),
                "evaluate-regime",
                "--bond-total",
                "200000000",
                "--price",
                "9600000000000",
                "--supply",
                "15000000000000",
                "--current-block",
                "2000",
                "--last-attest-block",
                "500",
                "--delta-supply",
                "100000000",
            ]
        )
        assert eval_stale["regime"] == "STALE_EXIT" and eval_stale["issuance_allowed"] is False

        # 7. Verify `MSCSNAP4` snapshot save + reload parity across pegged properties #4 and #5
        snap_path = tmpdir / "peg_e2e.snap"
        snap_sync = run_cli_json(
            [
                str(indexer_bin),
                "sync",
                "--rpc",
                f"127.0.0.1:{btc_port}",
                "--rpc-user",
                rpc_user,
                "--rpc-pass",
                rpc_pass,
                "--network",
                "regtest",
                "--save-snapshot",
                str(snap_path),
            ]
        )
        snap_reload = run_cli_json(
            [
                str(indexer_bin),
                "sync",
                "--rpc",
                f"127.0.0.1:{btc_port}",
                "--rpc-user",
                rpc_user,
                "--rpc-pass",
                rpc_pass,
                "--network",
                "regtest",
                "--load-snapshot",
                str(snap_path),
            ]
        )
        assert snap_sync["state_hash"] == snap_reload["state_hash"], (snap_sync, snap_reload)
        _, live_hz_text = http_request(f"http://127.0.0.1:{idx_port}/healthz")
        live_hz = json.loads(live_hz_text)
        assert live_hz["state_hash"] == snap_sync["state_hash"], (live_hz, snap_sync)

        return {
            "ok": True,
            "tip_height": tip_height,
            "state_hash": snap_sync["state_hash"],
            "mbtc_property_id": 4,
            "musd_property_id": 5,
            "oracle_attestation_txids": attest_txids + [halt_att["txid"]],
            "watcher_verdict": watcher_verify["verdict"],
        }
    finally:
        for proc in (proxy_proc, indexer_proc):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
        btc_srv.shutdown()
        btc_srv.server_close()
        for fh in log_handles:
            try:
                fh.close()
            except Exception:
                pass
        if not keep_datadir:
            shutil.rmtree(tmpdir, ignore_errors=True)


def main() -> int:
    repo_root = Path(__file__).resolve().parents[3]
    parser = argparse.ArgumentParser(
        description="End-to-end pegged currency harness (Phase A mBTC + Phase B mUSD)"
    )
    parser.add_argument(
        "--rust-bin-dir",
        default=str(repo_root / "rust" / "target" / "release"),
        help="Directory containing release Rust binaries",
    )
    parser.add_argument("--keep-datadir", action="store_true", help="Keep temporary workdir")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary")
    args = parser.parse_args()

    res = run_peg_e2e(Path(args.rust_bin_dir), keep_datadir=args.keep_datadir)
    if args.json:
        print(json.dumps(res, sort_keys=True))
    else:
        print(
            f"[PASS] regtest_peg_e2e: tip={res['tip_height']} "
            f"mBTC=#{res['mbtc_property_id']} mUSD=#{res['musd_property_id']} "
            f"watcher={res['watcher_verdict']} state_hash={res['state_hash']}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
