#!/usr/bin/env python3
"""Live regtest rehearsal for REVIVAL-ROADMAP step 13 (private stablecoin issuer pilot).

Runs against a real `omnicored -regtest` (non-custodial, `-disablewallet`):
  issue -> enable-freezing -> mint -> freeze -> unfreeze -> revoke -> report
  -> dual-signed MCPR1 proof-of-reserve L1 anchor
  -> shield (when mastercoin-shielded binaries are present)
  -> time-boxed disclosure (records the current static-view-key gap)

Zero external Python dependencies. Local/regtest only.

Usage:
  python3 rust/crates/mastercoin-issuer/scripts/regtest_pilot.py \\
      [--omnicored ./src/omnicored] \\
      [--rust-bin-dir ./rust/target/release]
"""

from __future__ import annotations

import argparse
import base64
from decimal import Decimal
import hashlib
import json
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

# Deterministic regtest test keys. Not for public networks or real funds.
ISSUER_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA"
ISSUER_ADDR = "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r"
HOLDER_WIF = "cQJ9wruMRmReEbcfJYHiCrayD2FngfqzqKetTKwLxtCeuYRxVMi7"
HOLDER_ADDR = "n4hvvq4DJg6qK1Rxd9CSi2YbKzbCFhQrgW"
AUDITOR_WIF = "cQJ9wruMRmReEbcfJYHiCrayD2FngfqzqKetTKwLxtCetYdLwVEf"
MINER_ADDR = "mugvichuPBajc6d6gpvsd6gSGQBFxmoFBF"

MINT_HOLDER = 500_00000000  # 500.00000000
MINT_ISSUER = 100_00000000  # 100.00000000 held by issuer so revoke can burn
REVOKE_AMOUNT = 40_00000000
SHIELD_AMOUNT = 25_00000000


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(f"pilot verification failed: {msg}")


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_request(url, method="GET", body=None, headers=None, timeout=30.0):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def rpc_call(url, auth, method, params=None):
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": "pilot", "method": method, "params": params or []}
    ).encode()
    status, text = http_request(
        url,
        method="POST",
        body=payload,
        headers={"Content-Type": "application/json", "Authorization": auth},
    )
    data = json.loads(text) if text.strip() else {}
    if status != 200 or data.get("error"):
        raise RuntimeError(f"RPC {method} failed (HTTP {status}): {data}")
    return data["result"]


def wait_rpc(url, auth, proc, timeout_s=40.0):
    deadline = time.time() + timeout_s
    last = ""
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"omnicored exited early ({proc.returncode})")
        try:
            rpc_call(url, auth, "getblockchaininfo")
            return
        except Exception as e:
            last = str(e)
            time.sleep(0.2)
    raise RuntimeError(f"timed out waiting for omnicored: {last}")


def wait_http(url, timeout_s=20.0, proc=None):
    deadline = time.time() + timeout_s
    last = ""
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"process exited early waiting for {url}")
        try:
            st, txt = http_request(url, timeout=5.0)
            if st == 200:
                return json.loads(txt) if txt.strip() else {}
            last = f"HTTP {st}: {txt}"
        except Exception as e:
            last = str(e)
        time.sleep(0.15)
    raise RuntimeError(f"timed out waiting for {url}: {last}")


def redact_cmd(cmd):
    redacted = []
    hide_next = False
    secret_flags = {
        "--issuer-wif",
        "--auditor-wif",
        "--api-key",
        "--issuer-wif-file",
        "--auditor-wif-file",
    }
    for part in cmd:
        if hide_next:
            redacted.append("<redacted>")
            hide_next = False
            continue
        if part in secret_flags:
            redacted.append(part)
            hide_next = True
            continue
        if part.startswith("--utxo") or part.startswith("--fee-utxo"):
            redacted.append(part)
            continue
        if ":" in part and part.count(":") >= 4:
            bits = part.split(":")
            bits[-1] = "<redacted>"
            redacted.append(":".join(bits))
            continue
        redacted.append(part)
    return " ".join(redacted)


def run_json(cmd, timeout=30.0):
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(
            f"CLI failed ({proc.returncode}): {redact_cmd(cmd)}\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    return json.loads(proc.stdout.strip())


def btc_to_sats(val) -> int:
    return int((Decimal(str(val)) * Decimal("100000000")).to_integral_exact())


def find_vout(decoded, addr):
    for vout in decoded["vout"]:
        if vout.get("scriptPubKey", {}).get("address") == addr:
            return int(vout["n"]), btc_to_sats(vout["value"])
    raise RuntimeError(f"no output paying {addr} in {decoded.get('txid')}")


def stop_proc(proc):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def divisible_to_atomic(amount: str) -> int:
    return int((Decimal(amount) * Decimal(100_000_000)).to_integral_exact())


def main() -> int:
    parser = argparse.ArgumentParser(description="Step 13 issuer pilot rehearsal on live regtest")
    parser.add_argument("--omnicored", default="./src/omnicored")
    parser.add_argument("--rust-bin-dir", default="./rust/target/release")
    args = parser.parse_args()

    omnicored = Path(args.omnicored).resolve()
    bin_dir = Path(args.rust_bin_dir).resolve()
    issuer_bin = bin_dir / "mastercoin-issuer"
    proxy_bin = bin_dir / "mastercoin-proxy"
    for p in (omnicored, issuer_bin, proxy_bin):
        if not p.is_file():
            print(f"ERROR: missing binary {p}", file=sys.stderr)
            return 2

    tmpdir = Path(tempfile.mkdtemp(prefix="mastercoin-issuer-pilot-"))
    procs = []
    logs = []
    gaps = []
    try:
        rpc_port = pick_free_port()
        p2p_port = pick_free_port()
        proxy_port = pick_free_port()
        rpc_user, rpc_pass = "pilotr", "pilotp"
        node_url = f"http://127.0.0.1:{rpc_port}/"
        node_auth = "Basic " + base64.b64encode(f"{rpc_user}:{rpc_pass}".encode()).decode()
        rw_key = "pilot-issuer-rw-" + secrets.token_hex(8)
        ro_key = "pilot-auditor-ro-" + secrets.token_hex(8)

        print("[1/8] Starting omnicored -regtest + mastercoin-proxy")
        (tmpdir / "data").mkdir()
        node_log = open(tmpdir / "omnicored.log", "wb")
        logs.append(node_log)
        node = subprocess.Popen(
            [
                str(omnicored),
                "-regtest",
                f"-datadir={tmpdir / 'data'}",
                f"-rpcport={rpc_port}",
                f"-port={p2p_port}",
                f"-rpcuser={rpc_user}",
                f"-rpcpassword={rpc_pass}",
                "-server=1",
                "-txindex=1",
                "-disablewallet",
                "-listen=0",
                "-fallbackfee=0.0001",
                "-printtoconsole=0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=node_log,
        )
        procs.append(node)
        wait_rpc(node_url, node_auth, node)
        rpc_call(node_url, node_auth, "syncwithvalidationinterfacequeue")

        rw_hash = subprocess.check_output([str(proxy_bin), "hash-key", rw_key], text=True).strip()
        ro_hash = subprocess.check_output([str(proxy_bin), "hash-key", ro_key], text=True).strip()
        auth_file = tmpdir / "backend.rpcauth"
        auth_file.write_text(f"{rpc_user}:{rpc_pass}\n", encoding="utf-8")
        proxy_log = open(tmpdir / "proxy.log", "wb")
        logs.append(proxy_log)
        proxy = subprocess.Popen(
            [
                str(proxy_bin),
                "serve",
                "--listen",
                f"127.0.0.1:{proxy_port}",
                "--backend",
                f"127.0.0.1:{rpc_port}",
                "--rpc-auth-file",
                str(auth_file),
                "--key",
                f"issuer:{rw_hash}:read,broadcast:600:60",
                "--key",
                f"auditor:{ro_hash}:read:600:0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=proxy_log,
        )
        procs.append(proxy)
        wait_http(f"http://127.0.0.1:{proxy_port}/healthz", proc=proxy)

        def mine(n=1):
            rpc_call(node_url, node_auth, "generatetoaddress", [n, MINER_ADDR])
            rpc_call(node_url, node_auth, "syncwithvalidationinterfacequeue")

        def refresh_utxo(txid):
            decoded = rpc_call(node_url, node_auth, "getrawtransaction", [txid, True])
            vout, sats = find_vout(decoded, ISSUER_ADDR)
            return txid, vout, sats

        def issuer_cmd(extra, utxo):
            cmd = [
                str(issuer_bin),
                *extra,
                "--utxo",
                f"{utxo[0]}:{utxo[1]}:{utxo[2]}:p2pkh:{ISSUER_WIF}",
                "--change",
                ISSUER_ADDR,
                "--rate",
                "2",
                "--proxy",
                f"127.0.0.1:{proxy_port}",
                "--api-key",
                rw_key,
                "--broadcast",
            ]
            res = run_json(cmd)
            check(res.get("broadcast", {}).get("http_status") == 200, f"broadcast failed: {res}")
            mine(1)
            return refresh_utxo(res["txid"]), res

        print("[2/8] Funding issuer and issuing managed PilotUSD")
        fund_txid = rpc_call(node_url, node_auth, "generatetoaddress", [1, ISSUER_ADDR])[0]
        mine(101)
        blk = rpc_call(node_url, node_auth, "getblock", [fund_txid, 2])
        cb = blk["tx"][0]
        v_cb, s_cb = find_vout(cb, ISSUER_ADDR)
        utxo = (cb["txid"], v_cb, s_cb)

        utxo, iss = issuer_cmd(
            [
                "issue-managed",
                "--name",
                "PilotUSD",
                "--category",
                "Fin",
                "--subcategory",
                "USD",
                "--url",
                "https://msc.dev",
                "--data",
                "step13",
                "--ecosystem",
                "1",
                "--divisible",
            ],
            utxo,
        )
        props = rpc_call(node_url, node_auth, "omni_listproperties")
        prop_id = next(int(p["propertyid"]) for p in props if p["name"] == "PilotUSD")
        print(f"      issued property #{prop_id} tx={iss['txid']}")

        print("[3/8] Enable freezing, mint to holder and issuer")
        utxo, _ = issuer_cmd(["enable-freezing", "--property", str(prop_id)], utxo)
        prop = rpc_call(node_url, node_auth, "omni_getproperty", [prop_id])
        check(prop.get("freezingenabled") is True, f"freezing not enabled: {prop}")

        utxo, _ = issuer_cmd(
            [
                "mint",
                "--property",
                str(prop_id),
                "--amount",
                str(MINT_HOLDER),
                "--to",
                HOLDER_ADDR,
                "--memo",
                "pilot-holder",
            ],
            utxo,
        )
        holder_bal = rpc_call(node_url, node_auth, "omni_getbalance", [HOLDER_ADDR, prop_id])
        check(holder_bal["balance"] == "500.00000000", f"holder mint mismatch: {holder_bal}")

        utxo, _ = issuer_cmd(
            [
                "mint",
                "--property",
                str(prop_id),
                "--amount",
                str(MINT_ISSUER),
                "--memo",
                "pilot-issuer-inventory",
            ],
            utxo,
        )
        issuer_bal = rpc_call(node_url, node_auth, "omni_getbalance", [ISSUER_ADDR, prop_id])
        check(issuer_bal["balance"] == "100.00000000", f"issuer mint mismatch: {issuer_bal}")

        print("[4/8] Freeze holder, confirm frozen balance, unfreeze")
        utxo, _ = issuer_cmd(
            ["freeze", "--property", str(prop_id), "--target", HOLDER_ADDR], utxo
        )
        frozen = rpc_call(node_url, node_auth, "omni_getbalance", [HOLDER_ADDR, prop_id])
        # Omni reports the confirmed token balance in `balance` and the freeze in `frozen`.
        check(frozen["frozen"] == "500.00000000", f"frozen amount mismatch: {frozen}")
        check(frozen["balance"] == "500.00000000", f"holder balance changed on freeze: {frozen}")

        utxo, _ = issuer_cmd(
            ["unfreeze", "--property", str(prop_id), "--target", HOLDER_ADDR], utxo
        )
        thawed = rpc_call(node_url, node_auth, "omni_getbalance", [HOLDER_ADDR, prop_id])
        check(thawed["balance"] == "500.00000000", f"unfreeze mismatch: {thawed}")
        check(thawed["frozen"] == "0.00000000", f"still frozen after unfreeze: {thawed}")

        print("[5/8] Revoke issuer inventory and fetch compliance report")
        utxo, _ = issuer_cmd(
            [
                "burn",
                "--property",
                str(prop_id),
                "--amount",
                str(REVOKE_AMOUNT),
                "--memo",
                "pilot-redeem",
            ],
            utxo,
        )
        after_revoke = rpc_call(node_url, node_auth, "omni_getbalance", [ISSUER_ADDR, prop_id])
        check(after_revoke["balance"] == "60.00000000", f"revoke mismatch: {after_revoke}")

        report = run_json(
            [
                str(issuer_bin),
                "report",
                "--proxy",
                f"127.0.0.1:{proxy_port}",
                "--api-key",
                ro_key,
                "--property",
                str(prop_id),
            ]
        )
        check(report["property_id"] == prop_id, f"report property mismatch: {report}")
        total = report["property"]["result"]["totaltokens"]
        check(total == "560.00000000", f"circulating supply mismatch: {total}")
        report_sha = hashlib.sha256(
            json.dumps(report, separators=(",", ":"), sort_keys=True).encode()
        ).hexdigest()

        print("[6/8] Dual-sign MCPR1 proof-of-reserve and anchor on L1")
        now = int(time.time())
        circulating = divisible_to_atomic(total)
        por_flags = [
            "--network-tag",
            "regtest",
            "--property",
            str(prop_id),
            "--epoch",
            "1",
            "--l1-circulating",
            str(circulating),
            "--offchain-reserves",
            str(circulating + 10_00000000),
            "--l2-shielded",
            "0",
            "--issuer-wif",
            ISSUER_WIF,
            "--auditor-wif",
            AUDITOR_WIF,
            "--report-sha256",
            report_sha,
            "--timestamp",
            str(now),
            "--expiry",
            str(now + 86400),
            "--now",
            str(now),
        ]
        por_proc = subprocess.run(
            [str(issuer_bin), "por-sign", *por_flags],
            capture_output=True,
            text=True,
            timeout=30.0,
        )
        if por_proc.returncode != 0:
            raise RuntimeError(
                f"por-sign failed ({por_proc.returncode}): {redact_cmd(['por-sign', *por_flags])}\n"
                f"stdout: {por_proc.stdout}\nstderr: {por_proc.stderr}"
            )
        att_raw = por_proc.stdout.strip()
        att = json.loads(att_raw)
        check("mcpr1_anchor_hex" in att, f"por-sign missing anchor: {att}")
        att_path = tmpdir / "por-attestation.json"
        att_path.write_text(att_raw, encoding="utf-8")
        decoded = run_json(
            [
                str(issuer_bin),
                "por-decode",
                "--mcpr1-hex",
                att["mcpr1_anchor_hex"],
                "--now",
                str(now),
            ]
        )
        check(decoded["property_id"] == prop_id, f"por-decode mismatch: {decoded}")
        verified = run_json(
            [
                str(issuer_bin),
                "por-verify",
                "--attestation-file",
                str(att_path),
                "--issuer-pubkey",
                att["issuer_pubkey"],
                "--auditor-pubkey",
                att["auditor_pubkey"],
                "--network-tag",
                "regtest",
                "--mcpr1-hex",
                att["mcpr1_anchor_hex"],
                "--now",
                str(now),
            ]
        )
        check(verified.get("ok") is True, f"por-verify failed: {verified}")
        check(verified.get("anchor_source") == "external", f"expected external anchor: {verified}")
        check(verified.get("issuer_pubkey") == att["issuer_pubkey"], f"issuer pin missing: {verified}")

        utxo, por_tx = issuer_cmd(
            [
                "anchor-por",
                "--attestation-file",
                str(att_path),
                "--issuer-pubkey",
                att["issuer_pubkey"],
                "--auditor-pubkey",
                att["auditor_pubkey"],
                "--network-tag",
                "regtest",
                "--now",
                str(now),
            ],
            utxo,
        )
        # omni_gettransaction requires a wallet loader on ENABLE_WALLET builds,
        # even when the node is started with -disablewallet. Confirm the mined
        # Type 200 payload through wallet-independent RPCs instead.
        raw_por = rpc_call(node_url, node_auth, "getrawtransaction", [por_tx["txid"], True])
        check(
            int(raw_por.get("confirmations") or 0) >= 1,
            f"MCPR1 tx not confirmed: {raw_por}",
        )
        payload_obj = rpc_call(node_url, node_auth, "omni_getpayload", [por_tx["txid"]])
        payload_hex = str(payload_obj.get("payload") or "").lower()
        check(
            payload_hex.startswith("000000c8"),
            f"MCPR1 not AnyData type 200: {payload_obj}",
        )
        onchain = payload_hex[8:]
        check(
            onchain == att["mcpr1_anchor_hex"].lower(),
            f"on-chain MCPR1 {onchain} != signed {att['mcpr1_anchor_hex']}",
        )
        print(f"      MCPR1 anchored tx={por_tx['txid']}")

        print("[7/8] Shield (when mastercoin-shielded binaries are present)")
        pool_bin = bin_dir / "mastercoin-shielded-pool"
        wallet_bin = bin_dir / "mastercoin-shielded-wallet"
        op_bin = bin_dir / "mastercoin-shielded-operator"
        if not (pool_bin.is_file() and wallet_bin.is_file() and op_bin.is_file()):
            gaps.append(
                "shield: mastercoin-shielded binaries were not built in this rehearsal"
            )
            print("      SKIP shield: shielded binaries missing")
        else:
            op_port = pick_free_port()
            pool_port = pick_free_port()
            wallet_port = pick_free_port()
            op_tok = secrets.token_hex(32)
            pool_tok = secrets.token_hex(32)
            wallet_tok = secrets.token_hex(32)
            op_sk = "00" + secrets.token_hex(31)
            op_log = open(tmpdir / "op.log", "wb")
            logs.append(op_log)
            op = subprocess.Popen(
                [
                    str(op_bin),
                    "--operator-id",
                    "op1",
                    "--bind",
                    f"127.0.0.1:{op_port}",
                    "--token-hex",
                    op_tok,
                    "--sk-hex",
                    op_sk,
                ],
                stdout=op_log,
                stderr=op_log,
            )
            procs.append(op)
            health = wait_http(f"http://127.0.0.1:{op_port}/health", proc=op)
            pool_log = open(tmpdir / "pool.log", "wb")
            logs.append(pool_log)
            pool = subprocess.Popen(
                [
                    str(pool_bin),
                    "--bind",
                    f"127.0.0.1:{pool_port}",
                    "--admin-token-hex",
                    pool_tok,
                    "--assets",
                    f"1,{prop_id}",
                    "--ring-size",
                    "8",
                    "--quorum",
                    "1",
                    "--operator",
                    f"op1,127.0.0.1:{op_port},{health['pubkey']},{op_tok}",
                ],
                stdout=pool_log,
                stderr=pool_log,
            )
            procs.append(pool)
            wait_http(f"http://127.0.0.1:{pool_port}/v2/status", proc=pool)
            wallet_log = open(tmpdir / "wallet.log", "wb")
            logs.append(wallet_log)
            wallet = subprocess.Popen(
                [
                    str(wallet_bin),
                    "--bind",
                    f"127.0.0.1:{wallet_port}",
                    "--pool",
                    f"127.0.0.1:{pool_port}",
                    "--token-hex",
                    wallet_tok,
                    "--wallet-file",
                    str(tmpdir / "holder.mcw"),
                    "--passphrase",
                    "pilot-holder-pass",
                    "--network",
                    "regtest",
                ],
                stdout=wallet_log,
                stderr=wallet_log,
            )
            procs.append(wallet)
            wh = {
                "Authorization": f"Bearer {wallet_tok}",
                "Content-Type": "application/json",
            }
            ph = {
                "Authorization": f"Bearer {pool_tok}",
                "Content-Type": "application/json",
            }
            deadline = time.time() + 30
            st, txt = 0, ""
            while time.time() < deadline:
                if wallet.poll() is not None:
                    raise RuntimeError("shielded wallet exited early")
                try:
                    st, txt = http_request(
                        f"http://127.0.0.1:{wallet_port}/wallet/address", headers=wh
                    )
                    if st == 200:
                        break
                except Exception as e:
                    txt = str(e)
                time.sleep(0.2)
            check(st == 200, f"wallet address failed ({st}): {txt}")

            st, txt = http_request(
                f"http://127.0.0.1:{wallet_port}/wallet/pegin-payload",
                method="POST",
                body=json.dumps(
                    {
                        "asset_id": prop_id,
                        "amount": SHIELD_AMOUNT,
                        "memo": "pilot-shield",
                    }
                ).encode(),
                headers=wh,
            )
            check(st == 200, f"pegin-payload failed ({st}): {txt}")
            st, txt = http_request(
                f"http://127.0.0.1:{pool_port}/v2/pegin",
                method="POST",
                body=txt.encode(),
                headers=ph,
            )
            check(st == 200, f"v2/pegin failed ({st}): {txt}")
            st, txt = http_request(
                f"http://127.0.0.1:{wallet_port}/wallet/sync",
                method="POST",
                body=b"{}",
                headers=wh,
            )
            check(st == 200, f"wallet/sync failed ({st}): {txt}")
            sync = json.loads(txt)
            check(
                sync.get("balances", {}).get(str(prop_id)) == SHIELD_AMOUNT,
                f"shielded balance mismatch: {sync}",
            )
            print(f"      shielded {SHIELD_AMOUNT} atomic units of property #{prop_id}")

            print("[8/8] Time-boxed disclosure")
            st, txt = http_request(
                f"http://127.0.0.1:{wallet_port}/wallet/audit-key", headers=wh
            )
            check(st == 200, f"audit-key failed ({st}): {txt}")
            # Probe for a time-boxed disclosure capability API. None is shipped on main.
            st_tb, txt_tb = http_request(
                f"http://127.0.0.1:{pool_port}/v2/disclosure",
                method="POST",
                body=b"{}",
                headers=ph,
            )
            if st_tb == 404 or "not found" in txt_tb.lower() or st_tb >= 400:
                gaps.append(
                    "time-boxed disclosure: mastercoin-shielded still exports a static "
                    "GET /wallet/audit-key; DisclosurePolicy (PRIVACY-FOUNDATION.md §2.4.1) "
                    "is not implemented in the shielded crate"
                )
                print("      GAP: time-boxed disclosure is not implemented in mastercoin-shielded")
            else:
                print(f"      disclosure endpoint responded HTTP {st_tb}")

        if not (pool_bin.is_file() and wallet_bin.is_file() and op_bin.is_file()):
            print("[8/8] Time-boxed disclosure")
            gaps.append(
                "time-boxed disclosure: not rehearsed because shielded binaries were missing; "
                "main still has no DisclosurePolicy engine"
            )
            print("      SKIP disclosure: shielded binaries missing")

        print("\nSTEP 13 ISSUER PILOT REHEARSAL PASSED")
        print(f"property_id={prop_id} circulating={total} mcpr1_txid={por_tx['txid']}")
        if gaps:
            print("GAPS:")
            for g in gaps:
                print(f"  - {g}")
        return 0
    except Exception:
        for name in ("omnicored.log", "proxy.log", "op.log", "pool.log", "wallet.log"):
            p = tmpdir / name
            if p.is_file():
                tail = p.read_text(encoding="utf-8", errors="replace").splitlines()[-30:]
                if tail:
                    print(f"--- {name} ---", file=sys.stderr)
                    print("\n".join(tail), file=sys.stderr)
        raise
    finally:
        for p in reversed(procs):
            stop_proc(p)
        for fh in logs:
            try:
                fh.close()
            except OSError:
                pass
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
