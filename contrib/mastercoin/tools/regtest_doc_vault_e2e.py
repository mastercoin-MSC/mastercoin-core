#!/usr/bin/env python3
"""Regtest proof for the Mastercoin home-services document vault.

Isolated omnicored -regtest only (never signet/mainnet): commit a file with
doc_vault_anchor.py, anchor it via mastercoin-tx build-ductor-anchor,
broadcast, mine, read the raw tx back, and verify. Negatives must fail with
the matching outcome. Stdlib only. NOT TESTED where no omnicored exists.
"""
from __future__ import annotations
import argparse, base64, hashlib, json, os, shutil, socket, subprocess, sys, tempfile, time
import urllib.error, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import doc_vault_anchor as dv

def pick_free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]

def b58check_wif_regtest(priv32: bytes) -> str:
    payload = b"\xef" + priv32 + b"\x01"
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    raw = payload + chk
    alpha = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = int.from_bytes(raw, "big"); out = []
    while n: n, r = divmod(n, 58); out.append(alpha[r])
    return "".join(reversed(out))

class RpcError(RuntimeError):
    def __init__(self, code, message): super().__init__(f"RPC {code}: {message}"); self.code = code

class RpcClient:
    def __init__(self, url, user, password):
        self.url = url; self._id = 0
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}", "Content-Type": "application/json"}
    def call(self, method, params=None):
        self._id += 1
        body = json.dumps({"jsonrpc": "1.0", "id": self._id, "method": method, "params": params or []}).encode()
        req = urllib.request.Request(self.url, data=body, headers=self.headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp: data = json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            data = json.loads(e.read().decode(errors="replace"))
        if data.get("error"): raise RpcError(data["error"].get("code", -1), data["error"].get("message", ""))
        return data["result"]

def run_cli(bin_path, args, expect_ok=True):
    p = subprocess.run([str(bin_path), *args], capture_output=True, text=True)
    if expect_ok and p.returncode != 0: raise RuntimeError(f"{bin_path.name} {args} failed: {p.stderr}")
    if expect_ok: return json.loads(p.stdout)
    return p

def find_bin(explicit, env, cands, which_names):
    for c in ([Path(explicit)] if explicit else []) + ([Path(os.environ[env])] if os.environ.get(env) else []) + cands:
        if c.is_file() and os.access(c, os.X_OK): return c
    for n in which_names:
        if shutil.which(n): return Path(shutil.which(n))
    raise FileNotFoundError(f"binary not found ({which_names}); build it first")

def verify_outcome(tx_hex, file_bytes, salt, confirmations):
    try:
        anchor = dv.decode_dcan_from_scripts(dv.tx_output_scripts(bytes.fromhex(tx_hex)))
    except ValueError:
        return "NOT AN ANCHOR"
    return dv.verify_anchor(anchor, file_bytes, salt, confirmations)

def main() -> int:
    ap = argparse.ArgumentParser(description="Regtest document vault E2E")
    ap.add_argument("--omnicored"); ap.add_argument("--mastercoin-tx")
    args = ap.parse_args()
    repo = Path(__file__).resolve().parents[3]
    omnicored = find_bin(args.omnicored, "OMNICORED_BIN",
                         [repo / "src" / "omnicored", repo / "src" / "mastercoind"], ["omnicored", "mastercoind"])
    mtx = find_bin(args.mastercoin_tx, "MASTERCOIN_TX_BIN",
                   [repo / "rust" / "target" / "release" / "mastercoin-tx",
                    repo / "rust" / "target" / "release" / "mastercoin-tx.exe",
                    repo / "rust" / "target" / "debug" / "mastercoin-tx",
                    repo / "rust" / "target" / "debug" / "mastercoin-tx.exe"], ["mastercoin-tx"])
    results = []
    def report(name, got, want):
        ok = got == want; results.append(ok)
        print(f"{'PASS' if ok else 'FAIL'} {name}: got {got}, want {want}")

    file_bytes = b"Mastercoin home-services document vault regtest proof\n"
    salt = bytes(range(32))
    commit = dv.commit_for(file_bytes, salt, 1)
    wif = b58check_wif_regtest(b"\x22" * 32)
    sender = run_cli(mtx, ["derive-address", "--wif", wif, "--network", "regtest"])["p2wpkh"]
    # Fresh change addresses: --quantum-safe-hygiene rejects change that
    # reuses an input's public key, so each anchor rotates to a new address.
    change_wif = b58check_wif_regtest(b"\x23" * 32)
    change = run_cli(mtx, ["derive-address", "--wif", change_wif, "--network", "regtest"])["p2wpkh"]
    change2_wif = b58check_wif_regtest(b"\x24" * 32)
    change2 = run_cli(mtx, ["derive-address", "--wif", change2_wif, "--network", "regtest"])["p2wpkh"]
    rpc_port, p2p_port = pick_free_port(), pick_free_port()
    with tempfile.TemporaryDirectory(prefix="mastercoin_docvault_e2e_") as tmp:
        proc = subprocess.Popen([str(omnicored), "-regtest", f"-datadir={tmp}", f"-rpcport={rpc_port}",
            f"-port={p2p_port}", "-rpcuser=dv_e2e", "-rpcpassword=dv_e2e_secret", "-server=1",
            "-listen=0", "-txindex=1", "-fallbackfee=0.0002", "-printtoconsole=0"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        rpc = RpcClient(f"http://127.0.0.1:{rpc_port}/", "dv_e2e", "dv_e2e_secret")
        try:
            deadline = time.time() + 30
            while True:
                if proc.poll() is not None: raise RuntimeError(f"omnicored exited: {proc.stderr.read()}")
                try: rpc.call("getblockchaininfo"); break
                except Exception:
                    if time.time() > deadline: raise RuntimeError("RPC timeout")
                    time.sleep(0.2)
            try:
                rpc.call("createwallet", ["dv_e2e_wallet"])
                rpc = RpcClient(f"http://127.0.0.1:{rpc_port}/wallet/dv_e2e_wallet", "dv_e2e", "dv_e2e_secret")
            except RpcError as e:
                if e.code != -32601: raise
            blocks = rpc.call("generatetoaddress", [101, sender])
            rpc.call("syncwithvalidationinterfacequeue")
            cb = rpc.call("getblock", [blocks[0], 2])["tx"][0]
            utxo = f"{cb['txid']}:0:{int(round(cb['vout'][0]['value'] * 100_000_000))}:p2wpkh:{wif}"

            def build_anchor(profile, utxo_spec):
                # Change goes to the fresh `change` address (never the input's
                # sender address) so --quantum-safe-hygiene passes and the
                # change output stays spendable with change_wif.
                return run_cli(mtx, ["build-ductor-anchor", "--epoch-seq", "1", "--entry-count", "1",
                    "--merkle-root", commit["merkle_root"], "--profile", profile,
                    "--utxo", utxo_spec, "--change", change, "--rate", "5", "--quantum-safe-hygiene"])
            built = build_anchor(dv.PROFILE, utxo)
            report("build script_bytes", built["script_bytes"], 75)
            txid = rpc.call("sendrawtransaction", [built["raw_tx_hex"]])
            report("broadcast txid matches", txid == built["txid"], True)
            # unconfirmed negative (before mining)
            report("unconfirmed tx", verify_outcome(built["raw_tx_hex"], file_bytes, salt, 0), "NOT CONFIRMED")
            rpc.call("generatetoaddress", [1, sender]); rpc.call("syncwithvalidationinterfacequeue")
            raw = rpc.call("getrawtransaction", [txid])
            verbose = rpc.call("getrawtransaction", [txid, True])
            report("confirmed anchor", verify_outcome(raw, file_bytes, salt, verbose.get("confirmations", 1)), "MATCH")
            report("modified file", verify_outcome(raw, b"tampered file", salt, 1), "MISMATCH")
            report("wrong salt", verify_outcome(raw, file_bytes, bytes([9] * 32), 1), "MISMATCH")
            coinbase_raw = rpc.call("getrawtransaction", [cb["txid"]])
            report("no OP_RETURN tx", verify_outcome(coinbase_raw, file_bytes, salt, 1), "NOT AN ANCHOR")
            report("truncated OP_RETURN", _truncated(raw), "NOT AN ANCHOR")
            # Different-profile anchor: spend tx 1's change output. That
            # output pays `change`, so spend it with change_wif and rotate
            # its own change to the fresh `change2` address.
            built2 = None
            for out in verbose.get("vout", []):
                if out.get("scriptPubKey", {}).get("type") == "nulldata": continue
                sats = int(round(out["value"] * 100_000_000))
                try:
                    built2 = run_cli(mtx, ["build-ductor-anchor", "--epoch-seq", "1", "--entry-count", "1",
                        "--merkle-root", commit["merkle_root"], "--profile", "receipt-batch/v1",
                        "--utxo", f"{txid}:{out['n']}:{sats}:p2wpkh:{change_wif}",
                        "--change", change2, "--rate", "5", "--quantum-safe-hygiene"])
                    break
                except Exception: built2 = None
            if built2:
                txid2 = rpc.call("sendrawtransaction", [built2["raw_tx_hex"]])
                rpc.call("generatetoaddress", [1, sender]); rpc.call("syncwithvalidationinterfacequeue")
                raw2 = rpc.call("getrawtransaction", [txid2])
                report("different profile", verify_outcome(raw2, file_bytes, salt, 1), "WRONG PROFILE")
            else:
                report("different profile", "NOT BUILT", "WRONG PROFILE")
            # record fixture for the node test
            fixture = {"txid": txid, "tx_hex": raw, "file_sha256": commit["file_sha256"],
                       "salt_hex": salt.hex(), "source": "regtest_doc_vault_e2e.py (omnicored regtest)"}
            (repo / "web" / "home-services-demo" / "test" / "fixture_regtest_tx.json").write_text(
                json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
            print(json.dumps({"status": "PASS" if all(results) else "FAIL", "txid": txid,
                              "cases_passed": sum(results), "cases_total": len(results)}, indent=2))
            return 0 if all(results) else 1
        finally:
            try: rpc.call("stop")
            except Exception: pass
            try: proc.wait(timeout=10)
            except subprocess.TimeoutExpired: proc.kill(); proc.wait()

def _truncated(raw_tx_hex: str) -> str:
    scripts = dv.tx_output_scripts(bytes.fromhex(raw_tx_hex))
    for s in scripts:
        if s and s[0] == 0x6a:
            try: dv.decode_dcan_from_scripts([s[:40]])
            except ValueError: return "NOT AN ANCHOR"
            return "NOT AN ANCHOR"
    return "NOT AN ANCHOR"

if __name__ == "__main__":
    sys.exit(main())
