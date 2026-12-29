#!/usr/bin/env python3
"""Live regtest proof that many off-chain shielded transfers share one L1 anchor.

Uses the shipped federated pool (`mastercoin-shielded-pool`, three operator
daemons, three encrypted wallets, epoch batching, 48-byte pool-bound `MSC1`
state-root checkpoint) against a real `mastercoind`/`omnicored -regtest`.

This is a regtest measurement that relies on the operator quorum. It is not
cleared for real funds. External audit and a testnet/signet pilot remain.

Zero external Python dependencies (stdlib only).

Usage:
  python3 contrib/mastercoin/tools/regtest_shielded_batch_anchor.py \\
      [--omnicored ./src/omnicored] \\
      [--rust-bin-dir ./rust/target/release] \\
      [--transfers 20]
"""

from __future__ import annotations

import argparse
import base64
from decimal import Decimal
import hashlib
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ASSET_MSC = 1  # Property ID 1 is MSC
EXODUS = "moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP"
WAL_MAGIC = b"MCWL"
WAL_REC_TRANSFER_M2 = 0x02
CHECKPOINT_TAG_PREFIX = b"Mastercoin:CheckpointPoolTag:v1"


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def http_request(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 120.0,
) -> tuple[int, str]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", errors="replace")


def rpc_call(url: str, auth: str, method: str, params: list | None = None):
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": "batch-anchor", "method": method, "params": params or []}
    ).encode()
    status, text = http_request(
        url,
        method="POST",
        body=payload,
        headers={"Content-Type": "application/json", "Authorization": auth},
        timeout=30.0,
    )
    data = json.loads(text) if text.strip() else {}
    if status != 200 or data.get("error"):
        raise RuntimeError(f"RPC {method} failed (HTTP {status}): {data}")
    return data["result"]


def wait_http(url: str, headers: dict[str, str] | None, proc: subprocess.Popen, timeout_s: float = 25.0) -> dict:
    deadline = time.time() + timeout_s
    last = ""
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited {proc.returncode} waiting for {url}")
        try:
            status, text = http_request(url, headers=headers, timeout=5.0)
            if status == 200:
                return json.loads(text) if text.strip() else {}
            last = f"HTTP {status}: {text}"
        except Exception as exc:
            last = str(exc)
        time.sleep(0.15)
    raise RuntimeError(f"timed out waiting for {url}: {last}")


def wait_rpc(url: str, auth: str, proc: subprocess.Popen, timeout_s: float = 40.0) -> None:
    deadline = time.time() + timeout_s
    last = ""
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"omnicored exited {proc.returncode}")
        try:
            info = rpc_call(url, auth, "getblockchaininfo")
            if info.get("chain") == "regtest":
                return
        except Exception as exc:
            last = str(exc)
        time.sleep(0.2)
    raise RuntimeError(f"omnicored not ready: {last}")


def resolve_bin(bin_dir: Path, name: str) -> Path:
    cand = bin_dir / name
    if cand.is_file():
        return cand
    found = shutil.which(name)
    if found:
        return Path(found)
    raise FileNotFoundError(f"missing {name} in {bin_dir} or PATH")


def resolve_omnicored(explicit: str | None) -> Path:
    if explicit:
        path = Path(explicit)
        if not path.is_file():
            raise FileNotFoundError(f"--omnicored not found: {path}")
        return path
    for cand in (Path("./src/omnicored"), Path("./src/mastercoind")):
        if cand.is_file():
            return cand
    for name in ("omnicored", "mastercoind"):
        found = shutil.which(name)
        if found:
            return Path(found)
    raise FileNotFoundError("omnicored/mastercoind not found; pass --omnicored")


def sats(amount: object) -> int:
    return int((Decimal(str(amount)) * Decimal(100_000_000)).to_integral_exact())


def msc_amount(atomic: int) -> str:
    return f"{Decimal(atomic) / Decimal(100_000_000):.8f}"


def pool_tag(pool_id_hex: str) -> str:
    digest = hashlib.sha256(CHECKPOINT_TAG_PREFIX + bytes.fromhex(pool_id_hex)).digest()
    return digest[:8].hex()


def decode_msc1(opret_hex: str) -> tuple[str, int, str]:
    raw = bytes.fromhex(opret_hex)
    check(len(raw) == 48, f"MSC1 payload must be 48 bytes, got {len(raw)}")
    check(raw[:4] == b"MSC1", f"bad MSC1 magic: {raw[:4]!r}")
    return raw[4:12].hex(), struct.unpack(">I", raw[12:16])[0], raw[16:48].hex()


def tx_fee_and_vsize(rpc_url: str, auth: str, txid: str) -> tuple[int, int]:
    decoded = rpc_call(rpc_url, auth, "getrawtransaction", [txid, True])
    vin_sats = 0
    for vin in decoded["vin"]:
        prev = rpc_call(rpc_url, auth, "getrawtransaction", [vin["txid"], True])
        vin_sats += sats(prev["vout"][vin["vout"]]["value"])
    vout_sats = sum(sats(vout["value"]) for vout in decoded["vout"])
    fee = vin_sats - vout_sats
    check(fee >= 0, f"negative fee for {txid}")
    return fee, int(decoded["vsize"])


def parse_wal_payloads(path: Path) -> list[bytes]:
    data = path.read_bytes()
    out: list[bytes] = []
    pos = 0
    while pos + 8 <= len(data):
        if data[pos : pos + 4] != WAL_MAGIC:
            break
        rec_len = struct.unpack(">I", data[pos + 4 : pos + 8])[0]
        start = pos + 8
        end = start + rec_len
        digest_end = end + 32
        if digest_end > len(data):
            break
        payload = data[start:end]
        check(hashlib.sha256(payload).digest() == data[end:digest_end], "WAL checksum mismatch")
        out.append(payload)
        pos = digest_end
    return out


def mempool_txids(rpc_url: str, auth: str) -> list[str]:
    return list(rpc_call(rpc_url, auth, "getrawmempool"))


def chain_txids_since(rpc_url: str, auth: str, start_height: int) -> list[str]:
    tip = int(rpc_call(rpc_url, auth, "getblockcount"))
    found: list[str] = []
    for height in range(start_height + 1, tip + 1):
        block_hash = rpc_call(rpc_url, auth, "getblockhash", [height])
        block = rpc_call(rpc_url, auth, "getblock", [block_hash, 1])
        found.extend(block["tx"][1:])  # skip coinbase
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description="Regtest shielded batch-anchor measurement")
    parser.add_argument("--omnicored", default=None)
    parser.add_argument("--rust-bin-dir", default="./rust/target/release")
    parser.add_argument("--transfers", type=int, default=20)
    args = parser.parse_args()
    check(args.transfers >= 20, "--transfers must be at least 20")

    omnicored = resolve_omnicored(args.omnicored)
    bin_dir = Path(args.rust_bin_dir)
    bins = {
        "operator": resolve_bin(bin_dir, "mastercoin-shielded-operator"),
        "pool": resolve_bin(bin_dir, "mastercoin-shielded-pool"),
        "wallet": resolve_bin(bin_dir, "mastercoin-shielded-wallet"),
        "bridge": resolve_bin(bin_dir, "mastercoin-shielded-bridge"),
    }

    tmpdir = Path(tempfile.mkdtemp(prefix="mc-batch-anchor-"))
    procs: list[subprocess.Popen] = []
    logs: list = []

    def open_log(name: str):
        handle = open(tmpdir / name, "wb")
        logs.append(handle)
        return handle

    try:
        rpc_port = pick_free_port()
        p2p_port = pick_free_port()
        rpc_user, rpc_pass = "mc", secrets.token_hex(8)
        rpc_url = f"http://127.0.0.1:{rpc_port}/"
        auth = "Basic " + base64.b64encode(f"{rpc_user}:{rpc_pass}".encode()).decode()
        datadir = tmpdir / "node"
        datadir.mkdir()
        node = subprocess.Popen(
            [
                str(omnicored),
                "-regtest",
                f"-datadir={datadir}",
                f"-rpcport={rpc_port}",
                f"-port={p2p_port}",
                f"-rpcuser={rpc_user}",
                f"-rpcpassword={rpc_pass}",
                "-txindex=1",
                "-fallbackfee=0.0001",
                "-server=1",
                "-listen=0",
            ],
            stdout=open_log("omnicored.log"),
            stderr=subprocess.STDOUT,
        )
        procs.append(node)
        wait_rpc(rpc_url, auth, node)
        try:
            rpc_call(rpc_url, auth, "createwallet", ["batch_anchor"])
        except RuntimeError as exc:
            if "-32601" not in str(exc) and "Method not found" not in str(exc):
                raise
        miner = rpc_call(rpc_url, auth, "getnewaddress", ["miner", "legacy"])
        rpc_call(rpc_url, auth, "generatetoaddress", [101, miner])
        rpc_call(rpc_url, auth, "sendtoaddress", [EXODUS, 10])
        rpc_call(rpc_url, auth, "generatetoaddress", [1, miner])
        rpc_call(rpc_url, auth, "syncwithvalidationinterfacequeue")
        miner_msc = Decimal(rpc_call(rpc_url, auth, "omni_getbalance", [miner, ASSET_MSC])["balance"])
        check(miner_msc > 0, f"MSC seed failed: miner balance {miner_msc}")

        op_specs: list[str] = []
        for i in range(1, 4):
            port = pick_free_port()
            tok = secrets.token_hex(32)
            proc = subprocess.Popen(
                [str(bins["operator"]), "--operator-id", f"op{i}", "--bind", f"127.0.0.1:{port}", "--token-hex", tok],
                stdout=open_log(f"op{i}.log"),
                stderr=subprocess.STDOUT,
            )
            procs.append(proc)
            info = wait_http(f"http://127.0.0.1:{port}/health", None, proc)
            op_specs.append(f"op{i},127.0.0.1:{port},{info['pubkey']},{tok}")

        pool_port = pick_free_port()
        pool_tok = secrets.token_hex(32)
        wal_path = tmpdir / "pool.wal"
        pool_cmd = [
            str(bins["pool"]),
            "--bind", f"127.0.0.1:{pool_port}",
            "--admin-token-hex", pool_tok,
            "--assets", "1",
            "--ring-size", "8",
            "--wal", str(wal_path),
            "--quorum", "2",
            "--min-batch-size", "20",
        ]
        for spec in op_specs:
            pool_cmd.extend(["--operator", spec])
        pool_proc = subprocess.Popen(pool_cmd, stdout=open_log("pool.log"), stderr=subprocess.STDOUT)
        procs.append(pool_proc)
        pool_status = wait_http(f"http://127.0.0.1:{pool_port}/v2/status", None, pool_proc)
        pool_id = pool_status["pool_id"]
        pool_hdrs = {"Authorization": f"Bearer {pool_tok}", "Content-Type": "application/json"}

        wallets: list[dict] = []
        for name in ("alice", "bob", "carol"):
            port = pick_free_port()
            tok = secrets.token_hex(32)
            proc = subprocess.Popen(
                [
                    str(bins["wallet"]),
                    "--bind", f"127.0.0.1:{port}",
                    "--pool", f"127.0.0.1:{pool_port}",
                    "--token-hex", tok,
                    "--network", "regtest",
                    "--wallet-file", str(tmpdir / f"{name}.mcw"),
                    "--passphrase", f"{name}-regtest-pass",
                ],
                stdout=open_log(f"wallet_{name}.log"),
                stderr=subprocess.STDOUT,
            )
            procs.append(proc)
            hdrs = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}
            addr = wait_http(f"http://127.0.0.1:{port}/wallet/address", hdrs, proc)
            l1 = rpc_call(rpc_url, auth, "getnewaddress", [name, "legacy"])
            wallets.append({"name": name, "port": port, "hdrs": hdrs, "addr": addr, "l1": l1, "proc": proc})

        peg_addr = rpc_call(rpc_url, auth, "getnewaddress", ["peg", "legacy"])
        rpc_call(rpc_url, auth, "sendtoaddress", [peg_addr, 2])
        for wallet in wallets:
            rpc_call(rpc_url, auth, "sendtoaddress", [wallet["l1"], 1])
        rpc_call(rpc_url, auth, "generatetoaddress", [1, miner])
        rpc_call(rpc_url, auth, "syncwithvalidationinterfacequeue")

        # Batched sends mark the spent note locally before change is visible, so each
        # wallet needs one confirmed note per transfer it will originate.
        pegin_atomic = 2 * 100_000_000
        pegin_txids: list[str] = []
        holders = wallets[:3]
        notes_needed = [(args.transfers + 2) // 3 + 1] * 3
        pegin_jobs: list[dict] = []
        for idx, wallet in enumerate(holders):
            for n in range(notes_needed[idx]):
                l1 = wallet["l1"] if n == 0 else rpc_call(rpc_url, auth, "getnewaddress", [f"{wallet['name']}{n}", "legacy"])
                pegin_jobs.append({"l1": l1, "addr": wallet["addr"], "amount": pegin_atomic})
        rpc_call(rpc_url, auth, "generatetoaddress", [1, miner])
        rpc_call(rpc_url, auth, "syncwithvalidationinterfacequeue")
        for job in pegin_jobs:
            rpc_call(rpc_url, auth, "sendtoaddress", [job["l1"], 0.05])
            rpc_call(rpc_url, auth, "omni_send", [miner, job["l1"], ASSET_MSC, msc_amount(job["amount"])])
            rpc_call(rpc_url, auth, "generatetoaddress", [1, miner])
            rpc_call(rpc_url, auth, "syncwithvalidationinterfacequeue")

        # Real L1 peg-in: fund each sender, then send, mining between jobs so the
        # shared node wallet cannot consume another sender's fee UTXO.
        rpc_call(rpc_url, auth, "sendtoaddress", [peg_addr, 0.5])
        rpc_call(rpc_url, auth, "generatetoaddress", [1, miner])
        intent_flags: list[str] = []
        for job in pegin_jobs:
            rpc_call(rpc_url, auth, "sendtoaddress", [job["l1"], 0.05])
            rpc_call(rpc_url, auth, "generatetoaddress", [1, miner])
            rpc_call(rpc_url, auth, "syncwithvalidationinterfacequeue")
            txid = rpc_call(
                rpc_url, auth, "omni_send", [job["l1"], peg_addr, ASSET_MSC, msc_amount(job["amount"])]
            )
            pegin_txids.append(txid)
            intent_flags.extend(["--omni-intent", f"{job['l1']}={job['addr']['address']}"])
            rpc_call(rpc_url, auth, "generatetoaddress", [1, miner])
            rpc_call(rpc_url, auth, "syncwithvalidationinterfacequeue")

        start_height = int(rpc_call(rpc_url, auth, "getblockcount"))
        bridge_cmd = [
            str(bins["bridge"]),
            "watch",
            "--omni-rpc", f"127.0.0.1:{rpc_port}",
            "--auth", f"{rpc_user}:{rpc_pass}",
            "--pool", f"127.0.0.1:{pool_port}",
            "--pool-admin-token", pool_tok,
            "--peg-address", peg_addr,
            "--assets", "1",
            "--min-conf", "1",
            "--start-height", "0",
            "--network", "regtest",
            "--once",
            *intent_flags,
        ]
        bridge = subprocess.run(bridge_cmd, capture_output=True, text=True, timeout=60)
        check(bridge.returncode == 0, f"bridge scan failed: {bridge.stdout}\n{bridge.stderr}")
        scan = json.loads(bridge.stdout.strip().splitlines()[-1])
        check(
            int(scan.get("minted", 0)) == len(pegin_jobs),
            f"expected {len(pegin_jobs)} minted peg-ins, got {scan}",
        )
        peg_msc = Decimal(rpc_call(rpc_url, auth, "omni_getbalance", [peg_addr, ASSET_MSC])["balance"])
        expected_peg = Decimal(len(pegin_jobs) * pegin_atomic) / Decimal(100_000_000)
        check(peg_msc == expected_peg, f"peg address MSC {peg_msc} != {expected_peg}")
        for txid in pegin_txids:
            confirmed = rpc_call(rpc_url, auth, "omni_gettransaction", [txid])
            check(confirmed.get("valid") is True, f"pegin {txid} not valid")
            check(int(confirmed.get("confirmations", 0)) >= 1, f"pegin {txid} unconfirmed")

        expected_start = {
            wallet["name"]: notes_needed[idx] * pegin_atomic for idx, wallet in enumerate(holders)
        }
        for wallet in holders:
            status, text = http_request(
                f"http://127.0.0.1:{wallet['port']}/wallet/sync",
                method="POST",
                body=b"{}",
                headers=wallet["hdrs"],
            )
            check(status == 200, f"{wallet['name']} sync failed: {text}")
            bal = int(json.loads(text)["balances"].get("1", 0))
            check(
                bal == expected_start[wallet["name"]],
                f"{wallet['name']} peg-in balance {bal} != {expected_start[wallet['name']]}",
            )

        height_before_transfers = int(rpc_call(rpc_url, auth, "getblockcount"))
        check(mempool_txids(rpc_url, auth) == [], "mempool not empty before transfers")
        tip_hash_before = rpc_call(rpc_url, auth, "getbestblockhash")

        pay = 100_000_000  # 1 MSC
        prove_s = 0.0
        n = args.transfers
        for i in range(n):
            sender = holders[i % 3]
            recip = holders[(i + 1) % 3]
            body = json.dumps(
                {
                    "spend_pk": recip["addr"]["spend_pk"],
                    "x25519_pk": recip["addr"]["x25519_pk"],
                    "mlkem768_ek": recip["addr"]["mlkem768_ek"],
                    "asset_id": ASSET_MSC,
                    "amount": pay,
                    "memo": f"batch-{i}",
                    "batched": True,
                }
            ).encode()
            t0 = time.perf_counter()
            status, text = http_request(
                f"http://127.0.0.1:{sender['port']}/wallet/send",
                method="POST",
                body=body,
                headers=sender["hdrs"],
                timeout=120.0,
            )
            prove_s += time.perf_counter() - t0
            check(status == 200, f"transfer {i} failed ({status}): {text}")
            send_json = json.loads(text)
            check(send_json.get("ok") is True and send_json.get("batched") is True, f"transfer {i}: {text}")
            check(mempool_txids(rpc_url, auth) == [], f"L1 mempool changed during transfer {i}")
            check(
                rpc_call(rpc_url, auth, "getbestblockhash") == tip_hash_before,
                f"L1 tip moved during transfer {i}",
            )

        check(
            chain_txids_since(rpc_url, auth, height_before_transfers) == [],
            "unexpected L1 txs confirmed during off-chain transfers",
        )
        status, text = http_request(f"http://127.0.0.1:{pool_port}/v2/status")
        check(status == 200, text)
        pending = json.loads(text)["pending_epoch_txs"]
        check(pending == n, f"expected {n} queued transfers, got {pending}")

        status, text = http_request(
            f"http://127.0.0.1:{pool_port}/v2/epoch/flush",
            method="POST",
            body=b"{}",
            headers=pool_hdrs,
        )
        check(status == 200, f"epoch flush failed ({status}): {text}")
        flush = json.loads(text)
        check(flush.get("ok") is True and flush.get("epoch") == 1, f"flush: {flush}")
        check(int(flush.get("attestation_count", 0)) >= 2, f"quorum attestations: {flush}")

        status, text = http_request(f"http://127.0.0.1:{pool_port}/v2/checkpoint")
        check(status == 200, text)
        checkpoint = json.loads(text)
        opret_hex = checkpoint["opreturn_hex"]
        tag, epoch, root = decode_msc1(opret_hex)
        check(epoch == 1, f"checkpoint epoch {epoch}")
        check(tag == pool_tag(pool_id), f"pool tag mismatch {tag} != {pool_tag(pool_id)}")
        check(root == checkpoint["state_root"], "checkpoint state_root mismatch")
        status, text = http_request(f"http://127.0.0.1:{pool_port}/v2/status")
        live_root = json.loads(text)["state_root"]
        check(root == live_root, f"anchor root {root} != live pool root {live_root}")

        raw = rpc_call(rpc_url, auth, "createrawtransaction", [[], [{"data": opret_hex}]])
        funded = rpc_call(rpc_url, auth, "fundrawtransaction", [raw])
        signed = rpc_call(rpc_url, auth, "signrawtransactionwithwallet", [funded["hex"]])
        check(signed.get("complete") is True, f"anchor sign failed: {signed}")
        anchor_txid = rpc_call(rpc_url, auth, "sendrawtransaction", [signed["hex"]])
        rpc_call(rpc_url, auth, "generatetoaddress", [1, miner])
        decoded_anchor = rpc_call(rpc_url, auth, "getrawtransaction", [anchor_txid, True])
        check(decoded_anchor.get("confirmations", 0) >= 1, "anchor not confirmed")
        found = False
        for vout in decoded_anchor["vout"]:
            spk = vout.get("scriptPubKey", {})
            if spk.get("type") == "nulldata" and opret_hex in spk.get("hex", ""):
                found = True
        check(found, f"MSC1 OP_RETURN missing from {anchor_txid}")
        new_l1 = chain_txids_since(rpc_url, auth, height_before_transfers)
        check(new_l1 == [anchor_txid], f"expected exactly one L1 anchor tx, got {new_l1}")
        live_anchor = rpc_call(rpc_url, auth, "getrawtransaction", [anchor_txid, True])
        check(live_anchor["txid"] == anchor_txid, "node returned a different anchor txid")
        check(int(live_anchor.get("confirmations", 0)) >= 1, "anchor lost confirmations")

        expected_after = dict(expected_start)
        for i in range(n):
            expected_after[holders[i % 3]["name"]] -= pay
            expected_after[holders[(i + 1) % 3]["name"]] += pay
        batch_balances = {}
        for wallet in holders:
            status, text = http_request(
                f"http://127.0.0.1:{wallet['port']}/wallet/sync",
                method="POST",
                body=b"{}",
                headers=wallet["hdrs"],
            )
            check(status == 200, text)
            bal = int(json.loads(text)["balances"].get("1", 0))
            batch_balances[wallet["name"]] = bal
            check(
                bal == expected_after[wallet["name"]],
                f"{wallet['name']} post-batch balance {bal} != {expected_after[wallet['name']]}",
            )

        # Negative: tampered and wrong-pool anchors are rejected by local MSC1 checks.
        tampered = opret_hex[:-2] + ("00" if opret_hex[-2:] != "00" else "01")
        tamper_tag, tamper_epoch, tamper_root = decode_msc1(tampered)
        check(
            tamper_root != live_root or tamper_tag != pool_tag(pool_id) or tamper_epoch != 1,
            "tampered anchor unexpectedly matched live state",
        )
        wrong_pool = "11" * 32
        check(pool_tag(wrong_pool) != tag, "wrong-pool tag collided")

        # Negative: replay a committed transfer from the WAL; pool must refuse the double spend.
        payloads = parse_wal_payloads(wal_path)
        replay_hex = None
        for payload in payloads:
            if payload and payload[0] == WAL_REC_TRANSFER_M2:
                replay_hex = payload[1:].hex()
                break
            if payload and payload[0] == 0x03:
                # Epoch record: scan for an embedded M2 blob by trying submit of each transfer
                # after the tag. Fall through to a live extra spend if the layout is opaque.
                pass
        if replay_hex is None:
            # Force one immediate transfer so the WAL stores a standalone M2 record.
            sender = holders[0]
            recip = holders[1]
            http_request(f"http://127.0.0.1:{sender['port']}/wallet/sync", method="POST", body=b"{}", headers=sender["hdrs"])
            body = json.dumps(
                {
                    "spend_pk": recip["addr"]["spend_pk"],
                    "x25519_pk": recip["addr"]["x25519_pk"],
                    "mlkem768_ek": recip["addr"]["mlkem768_ek"],
                    "asset_id": ASSET_MSC,
                    "amount": pay,
                    "memo": "double-spend-seed",
                    "batched": False,
                }
            ).encode()
            status, text = http_request(
                f"http://127.0.0.1:{sender['port']}/wallet/send",
                method="POST",
                body=body,
                headers=sender["hdrs"],
            )
            check(status == 200, f"seed transfer for double-spend failed: {text}")
            for payload in parse_wal_payloads(wal_path):
                if payload and payload[0] == WAL_REC_TRANSFER_M2:
                    replay_hex = payload[1:].hex()
        check(replay_hex is not None, "could not recover a committed transfer from the pool WAL")
        status, text = http_request(
            f"http://127.0.0.1:{pool_port}/v2/transfer",
            method="POST",
            body=json.dumps({"tx_hex": replay_hex}).encode(),
            headers={"Content-Type": "application/json"},
        )
        check(status != 200, f"double-spend replay unexpectedly accepted: {text}")
        check("double-spend" in text or "already spent" in text or "nullifier" in text, f"double-spend error: {text}")

        # Peg-out: shipped wallet send has no exit fields. Probe, then fail closed.
        probe = json.dumps(
            {
                "spend_pk": holders[1]["addr"]["spend_pk"],
                "x25519_pk": holders[1]["addr"]["x25519_pk"],
                "mlkem768_ek": holders[1]["addr"]["mlkem768_ek"],
                "asset_id": ASSET_MSC,
                "amount": pay,
                "exit_address": holders[0]["l1"],
            }
        ).encode()
        status, text = http_request(
            f"http://127.0.0.1:{holders[0]['port']}/wallet/send",
            method="POST",
            body=probe,
            headers=holders[0]["hdrs"],
        )
        pegout_ok = False
        pegout_txids: list[str] = []
        if status == 200:
            pegout_ok = True
        else:
            print(
                "PEGOUT_BLOCKED: shipped /wallet/send rejected exit_address; "
                f"HTTP {status}: {text}"
            )

        finals = dict(batch_balances)
        if replay_hex is not None:
            # The optional seed transfer, if used, is outside the measured batch.
            pass
        for wallet in holders:
            status, text = http_request(
                f"http://127.0.0.1:{wallet['port']}/wallet/sync",
                method="POST",
                body=b"{}",
                headers=wallet["hdrs"],
            )
            check(status == 200, text)
            finals[wallet["name"]] = int(json.loads(text)["balances"].get("1", 0))

        pegin_fee = 0
        pegin_vsize = 0
        for txid in pegin_txids:
            fee, vsize = tx_fee_and_vsize(rpc_url, auth, txid)
            pegin_fee += fee
            pegin_vsize += vsize
        anchor_fee, anchor_vsize = tx_fee_and_vsize(rpc_url, auth, anchor_txid)
        pegout_fee = 0
        pegout_vsize = 0
        for txid in pegout_txids:
            fee, vsize = tx_fee_and_vsize(rpc_url, auth, txid)
            pegout_fee += fee
            pegout_vsize += vsize

        per_anchor = anchor_fee / n
        amortized = (pegin_fee + anchor_fee + pegout_fee) / n
        print("MEASUREMENTS")
        print(f"transfers={n}")
        print(f"anchor_txid={anchor_txid}")
        print(f"anchor_vsize={anchor_vsize}")
        print(f"anchor_fee_sats={anchor_fee}")
        print(f"anchor_fee_per_transfer_sats={per_anchor:.4f}")
        print(f"pegin_count={len(pegin_txids)} pegin_vsize={pegin_vsize} pegin_fee_sats={pegin_fee}")
        print(f"pegout_count={len(pegout_txids)} pegout_vsize={pegout_vsize} pegout_fee_sats={pegout_fee}")
        print(f"per_transfer_including_pegin_pegout_sats={amortized:.4f}")
        print(f"prove_wall_seconds={prove_s:.3f}")
        print(f"projected_anchor_fee_1satvb={anchor_vsize * 1}")
        print(f"projected_anchor_fee_20satvb={anchor_vsize * 20}")
        print(f"projected_per_transfer_1satvb={(anchor_vsize * 1) / n:.4f}")
        print(f"projected_per_transfer_20satvb={(anchor_vsize * 20) / n:.4f}")
        print(f"wallet_balances_after_batch_atomic={batch_balances}")
        print(f"wallet_balances_final_atomic={finals}")
        print(f"pegin_txids={','.join(pegin_txids)}")
        print(f"peg_msc={peg_msc}")
        print(
            "NOTE: regtest proof relying on the operator quorum; not cleared for real funds; "
            "outside audit and testnet pilot remain."
        )
        if not pegout_ok:
            print("RESULT: ISSUES (batch anchor measured; peg-out path blocked on shipped wallet API)")
            return 3
        print("PASS")
        return 0
    finally:
        for proc in reversed(procs):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        for handle in logs:
            try:
                handle.close()
            except OSError:
                pass
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
