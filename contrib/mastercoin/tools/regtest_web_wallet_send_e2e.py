#!/usr/bin/env python3
"""Regtest proof for the web wallet Signet-only send (Mastercoin home-services demo).

Experimental, Signet/regtest only, not audited, no real funds. Never broadcasts
to Signet or mainnet: everything runs on an isolated local regtest node.

Same code path as the web wallet: Omni Simple Send is built and signed by
mastercoin-tx (the builder mastercoin-wasm delegates to), and the plain BTC
send is signed with mastercoin-tx sign-input (the same sighash signers the
WASM BTC path uses). Keys below are the well-known regtest-only k=1/k=2 keys
already used by regtest_rust_e2e.py; no seed words or new private keys are
stored in this file beyond those public test vectors.

Usage:
  cargo build --release --manifest-path rust/Cargo.toml --bin mastercoin-tx
  python3 contrib/mastercoin/tools/regtest_web_wallet_send_e2e.py \
      [--omnicored ./src/omnicored] [--rust-bin-dir ./rust/target/release]
Prints BTC and Omni txids on success.
"""
import argparse, base64, json, socket, subprocess, sys, tempfile, time
import urllib.request, urllib.error
from decimal import Decimal
from pathlib import Path

# Well-known regtest-only keys (k=1, k=2) already used by existing tests.
ISSUER_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA"
ISSUER_ADDR = "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r"
USER_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87K7XCyj5v"
USER_ADDR = "mg8Jz5776UdyiYcBb9Z873NTozEiADRW5H"

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]

def rpc(url, headers, method, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": "e2e", "method": method, "params": params or []}).encode()
    req = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=15) as r: return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return json.loads(e.read() or b"{}")

def must(url, headers, method, params=None):
    r = rpc(url, headers, method, params)
    assert r.get("error") is None and r.get("result") is not None, f"{method} failed: {r}"
    return r["result"]

def mine(url, headers, n, addr):
    must(url, headers, "generatetoaddress", [n, addr])
    must(url, headers, "syncwithvalidationinterfacequeue", [])

def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, f"{cmd[0]} failed: {p.stdout} {p.stderr}"
    return json.loads(p.stdout.strip())

def sats(v): return int(Decimal(str(v)) * 100_000_000)

def out_for(tx, addr):
    for o in tx["vout"]:
        if o.get("scriptPubKey", {}).get("address") == addr:
            return o["n"], sats(o["value"])
    raise AssertionError(f"no output to {addr}")

def main():
    ap = argparse.ArgumentParser()
    root = Path(__file__).resolve().parents[3]
    ap.add_argument("--omnicored", default=str(root / "src" / "omnicored"))
    ap.add_argument("--rust-bin-dir", default=str(root / "rust" / "target" / "release"))
    args = ap.parse_args()
    tx_bin = Path(args.rust_bin_dir) / "mastercoin-tx"
    for p in (Path(args.omnicored), tx_bin):
        if not p.is_file():
            print(f"NOT BUILT: required binary not found: {p}", file=sys.stderr); return 2
    tmp = Path(tempfile.mkdtemp(prefix="mastercoin-web-wallet-send-"))
    port, p2p = free_port(), free_port()
    auth = {"Authorization": "Basic " + base64.b64encode(b"e2e:e2e_regtest_only").decode()}
    url = f"http://127.0.0.1:{port}/"
    proc = subprocess.Popen([args.omnicored, "-regtest", f"-datadir={tmp}", f"-rpcport={port}",
        f"-port={p2p}", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", "-rpcuser=e2e",
        "-rpcpassword=e2e_regtest_only", "-txindex=1", "-server=1", "-listen=0",
        "-omniactivationallowsender=any"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(120):
            try:
                if rpc(url, auth, "getblockchaininfo").get("result"): break
            except Exception: pass
            time.sleep(0.25)
        else: raise RuntimeError("omnicored did not start")
        r = rpc(url, auth, "createwallet", ["regtest"])
        assert r.get("result") is not None or (r.get("error") or {}).get("code") == -32601, r
        wurl = url + "wallet/regtest" if r.get("result") is not None else url
        if r.get("result") is not None:
            must(wurl, auth, "importprivkey", [ISSUER_WIF, "", False])
            must(wurl, auth, "importprivkey", [USER_WIF, "", False])
        mine(url, auth, 101, ISSUER_ADDR)
        blk = must(url, auth, "getblock", [must(url, auth, "getblockhash", [1]), 2])
        cb_vout, cb_sats = out_for(blk["tx"][0], ISSUER_ADDR)

        # Property setup via node Omni RPCs (regtest only).
        issue = must(wurl, auth, "omni_sendissuancefixed",
                     [ISSUER_ADDR, 1, 0, "WebWallet", "Demo", "Home services demo", "", "", "100.00000000", ""])
        mine(url, auth, 1, ISSUER_ADDR)
        props = must(url, auth, "omni_listproperties")
        prop = next(p["propertyid"] for p in props if p.get("name") == "WebWallet")
        print(f"property={prop} issue_txid={issue}")

        # Fund USER with tokens: issuer sends via Omni RPC for setup only.
        must(wurl, auth, "omni_send", [ISSUER_ADDR, USER_ADDR, prop, "10.00000000"])
        mine(url, auth, 1, ISSUER_ADDR)
        assert must(url, auth, "omni_getbalance", [USER_ADDR, prop])["balance"] == "10.00000000"

        # --- Plain BTC send: unsigned via createrawtransaction, signed by mastercoin-tx sign-input (same sighash signers as WASM) ---
        utxos = must(url, auth, "listunspent", [1, 9999999, [USER_ADDR]]) if r.get("result") is not None else []
        if not utxos:
            # USER has only Omni dust; fund it with a plain node payment for the BTC leg.
            must(wurl, auth, "sendtoaddress", [USER_ADDR, "0.1"])
            mine(url, auth, 1, ISSUER_ADDR)
            utxos = must(wurl, auth, "listunspent", [1, 9999999, [USER_ADDR]])
        u = next(x for x in utxos if sats(x["amount"]) > 20000)
        unsigned = must(wurl, auth, "createrawtransaction",
                        [[{"txid": u["txid"], "vout": u["vout"]}], {ISSUER_ADDR: "0.00005"}])
        signed = run([str(tx_bin), "sign-input", "--tx", unsigned, "--index", "0",
                      "--kind", "p2pkh", "--wif", USER_WIF])
        btc_hex = signed.get("raw_tx_hex") or signed.get("tx_hex") or signed.get("hex")
        assert btc_hex, f"sign-input output has no tx hex: {list(signed)}"
        btc_txid = must(url, auth, "sendrawtransaction", [btc_hex])
        mine(url, auth, 1, ISSUER_ADDR)
        print(f"BTC_TXID={btc_txid}")

        # --- Omni Simple Send via mastercoin-tx build-send (WASM config: fee_inputs empty) ---
        # Distinct recipient (ISSUER) and change (USER); the single sender
        # UTXO is USER's funded BTC UTXO, so no separate fee input is used.
        all_u = must(wurl, auth, "listunspent", [0, 9999999, [USER_ADDR]])
        fee_free_u = next(x for x in all_u if sats(x["amount"]) > 50000)
        issuer_before = Decimal(must(url, auth, "omni_getbalance", [ISSUER_ADDR, prop])["balance"])
        send = run([str(tx_bin), "build-send", "--property", str(prop), "--amount", "100000000",
                    "--to", ISSUER_ADDR,
                    "--utxo", f"{fee_free_u['txid']}:{fee_free_u['vout']}:{sats(fee_free_u['amount'])}:p2pkh:{USER_WIF}",
                    "--change", USER_ADDR, "--rate", "5"])
        assert send["signed"] is True
        omni_txid = must(url, auth, "sendrawtransaction", [send["raw_tx_hex"]])
        assert omni_txid == send["txid"]
        mine(url, auth, 1, ISSUER_ADDR)
        # Intended recipient (ISSUER, distinct from change USER) gains exactly 1.00000000 (100000000 base units).
        assert Decimal(must(url, auth, "omni_getbalance", [ISSUER_ADDR, prop])["balance"]) == issuer_before + Decimal("1.00000000")
        assert must(url, auth, "omni_getbalance", [USER_ADDR, prop])["balance"] == "9.00000000"
        print(f"OMNI_TXID={omni_txid}")

        # Negatives: mainnet recipient refused by the builder; double-spend refused by the node.
        neg_u = must(wurl, auth, "listunspent", [0, 9999999, [USER_ADDR]])[0]
        bad = subprocess.run([str(tx_bin), "build-send", "--property", str(prop), "--amount", "1",
            "--to", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "--utxo", f"{neg_u['txid']}:{neg_u['vout']}:{sats(neg_u['amount'])}:p2pkh:{USER_WIF}",
            "--change", ISSUER_ADDR, "--rate", "5"], capture_output=True, text=True, timeout=60)
        assert bad.returncode != 0, "mainnet recipient must be refused"
        assert rpc(url, auth, "sendrawtransaction", [btc_hex]).get("error") is not None, "double-spend must be refused by node"
        print("PASS: BTC + Omni Simple Send confirmed on regtest; negatives refused")
        return 0
    finally:
        try: rpc(url, auth, "stop")
        except Exception: pass
        proc.wait(timeout=30)

if __name__ == "__main__":
    sys.exit(main())
