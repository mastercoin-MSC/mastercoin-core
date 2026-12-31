#!/usr/bin/env python3
"""Regtest proof for the Mastercoin home-services warranty/title demo.

Isolated omnicored -regtest only (never signet/mainnet, no real funds):
issue a warranty with mastercoin-home-demo, seal its DCAN anchor, broadcast
that anchor via mastercoin-tx build-ductor-anchor, mine it, read the raw
transaction back, and verify the exported attestation offline against the
on-chain anchor. Stdlib only.

Local status in the authoring sandbox: NOT TESTED (no omnicored / node
available there); CI or a host with the binaries runs it for real.
"""
from __future__ import annotations

import argparse, base64, hashlib, json, os, shutil, socket, subprocess, sys, tempfile, time
import urllib.error, urllib.request
from pathlib import Path


def pick_free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def b58check_wif_regtest(priv32: bytes) -> str:
    # Well-known regtest-only key material already used by existing tests.
    payload = b"\xef" + priv32 + b"\x01"
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    raw = payload + chk
    alpha = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = int.from_bytes(raw, "big")
    out = []
    while n:
        n, r = divmod(n, 58)
        out.append(alpha[r])
    return "".join(reversed(out))


class RpcError(RuntimeError):
    def __init__(self, code, message):
        super().__init__(f"RPC {code}: {message}")
        self.code = code


class RpcClient:
    def __init__(self, url, user, password):
        self.url = url
        self._id = 0
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}", "Content-Type": "application/json"}

    def call(self, method, params=None):
        self._id += 1
        body = json.dumps({"jsonrpc": "1.0", "id": self._id, "method": method, "params": params or []}).encode()
        req = urllib.request.Request(self.url, data=body, headers=self.headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            data = json.loads(e.read().decode(errors="replace"))
        if data.get("error"):
            raise RpcError(data["error"].get("code", -1), data["error"].get("message", ""))
        return data["result"]


def run_json(bin_path, args):
    p = subprocess.run([str(bin_path), *args], capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"{bin_path.name} {args} failed: {p.stderr}")
    return json.loads(p.stdout)


def run_ok(bin_path, args):
    p = subprocess.run([str(bin_path), *args], capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"{bin_path.name} {args} failed: {p.stderr}")
    return p.stdout


def find_bin(explicit, env, cands, which_names):
    for c in ([Path(explicit)] if explicit else []) + ([Path(os.environ[env])] if os.environ.get(env) else []) + cands:
        if c.is_file():
            return c
    for n in which_names:
        if shutil.which(n):
            return Path(shutil.which(n))
    raise FileNotFoundError(f"binary not found ({which_names}); build it first (NOT TESTED without it)")


def main() -> int:
    ap = argparse.ArgumentParser(description="Regtest home-demo warranty anchor E2E")
    ap.add_argument("--omnicored")
    ap.add_argument("--mastercoin-tx")
    ap.add_argument("--home-demo")
    args = ap.parse_args()
    repo = Path(__file__).resolve().parents[3]
    omnicored = find_bin(args.omnicored, "OMNICORED_BIN",
                         [repo / "src" / "omnicored", repo / "src" / "mastercoind"], ["omnicored", "mastercoind"])
    mtx = find_bin(args.mastercoin_tx, "MASTERCOIN_TX_BIN",
                   [repo / "rust" / "target" / "release" / "mastercoin-tx",
                    repo / "rust" / "target" / "release" / "mastercoin-tx.exe"], ["mastercoin-tx"])
    demo = find_bin(args.home_demo, "HOME_DEMO_BIN",
                    [repo / "rust" / "target" / "release" / "mastercoin-home-demo",
                     repo / "rust" / "target" / "release" / "mastercoin-home-demo.exe"], ["mastercoin-home-demo"])

    results = []

    def report(name, ok):
        results.append(bool(ok))
        print(f"{'PASS' if ok else 'FAIL'} {name}")

    wif = b58check_wif_regtest(b"\x22" * 32)
    sender = run_json(mtx, ["derive-address", "--wif", wif, "--network", "regtest"])["p2wpkh"]
    change_wif = b58check_wif_regtest(b"\x23" * 32)
    change = run_json(mtx, ["derive-address", "--wif", change_wif, "--network", "regtest"])["p2wpkh"]

    with tempfile.TemporaryDirectory(prefix="mastercoin_home_demo_") as work:
        work = Path(work)
        # 1. Build the warranty passport entirely through the demo CLI.
        issuer_key, owner_key = work / "issuer.key", work / "owner.key"
        issuer_pk = run_ok(demo, ["keygen", "--out", str(issuer_key)]).strip()
        owner_pk = run_ok(demo, ["keygen", "--out", str(owner_key)]).strip()
        terms = work / "terms.txt"
        terms.write_bytes(b"home warranty coverage terms (regtest demo)\n")
        passport = work / "passport.json"
        run_ok(demo, ["passport-create", "--passport", str(passport),
                      "--property-ref", "vault-regtest-1", "--owner-pubkey", owner_pk])
        run_ok(demo, ["warranty-issue", "--passport", str(passport), "--issuer-key", str(issuer_key),
                      "--warranty-id", "w1", "--category", "hvac", "--start", "1000",
                      "--expires", "9999999999", "--transferable", "true", "--terms-file", str(terms)])
        attestation = work / "attestation.json"
        run_ok(demo, ["export", "--passport", str(passport), "--out", str(attestation)])
        anchor = json.loads(run_ok(demo, ["anchor-payload", "--passport", str(passport), "--epoch-seq", "1"]))
        report("anchor profile is warranty passport", anchor["profile"] == "mastercoin-warranty-passport/v1")

        # 2. Start an isolated regtest node and fund the sender from coinbase.
        datadir = work / "node"
        datadir.mkdir()
        rpc_port, p2p_port = pick_free_port(), pick_free_port()
        proc = subprocess.Popen(
            [str(omnicored), "-regtest", f"-datadir={datadir}", f"-rpcport={rpc_port}",
             f"-port={p2p_port}", "-rpcuser=hw_e2e", "-rpcpassword=hw_e2e_secret", "-server=1",
             "-listen=0", "-txindex=1", "-fallbackfee=0.0002", "-printtoconsole=0"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        rpc = RpcClient(f"http://127.0.0.1:{rpc_port}/", "hw_e2e", "hw_e2e_secret")
        try:
            deadline = time.time() + 30
            while True:
                if proc.poll() is not None:
                    raise RuntimeError(f"omnicored exited: {proc.stderr.read()}")
                try:
                    rpc.call("getblockchaininfo")
                    break
                except Exception:
                    if time.time() > deadline:
                        raise RuntimeError("RPC timeout")
                    time.sleep(0.2)
            try:
                rpc.call("createwallet", ["hw_e2e_wallet"])
                rpc = RpcClient(f"http://127.0.0.1:{rpc_port}/wallet/hw_e2e_wallet", "hw_e2e", "hw_e2e_secret")
            except RpcError as e:
                if e.code != -32601:
                    raise
            blocks = rpc.call("generatetoaddress", [101, sender])
            rpc.call("syncwithvalidationinterfacequeue")
            cb = rpc.call("getblock", [blocks[0], 2])["tx"][0]
            utxo = f"{cb['txid']}:0:{int(round(cb['vout'][0]['value'] * 100_000_000))}:p2wpkh:{wif}"

            built = run_json(mtx, ["build-ductor-anchor", "--epoch-seq", str(anchor["epoch_seq"]),
                                   "--entry-count", str(anchor["entry_count"]),
                                   "--merkle-root", anchor["merkle_root"], "--profile", anchor["profile"],
                                   "--utxo", utxo, "--change", change, "--rate", "5",
                                   "--quantum-safe-hygiene"])
            txid = rpc.call("sendrawtransaction", [built["raw_tx_hex"]])
            report("broadcast txid matches", txid == built["txid"])
            rpc.call("generatetoaddress", [1, sender])
            rpc.call("syncwithvalidationinterfacequeue")
            raw = rpc.call("getrawtransaction", [txid])

            # 3. Read the mined anchor back and verify the attestation offline.
            out = subprocess.run([str(demo), "verify", "--attestation", str(attestation),
                                  "--anchor-tx", raw, "--anchor-txid", txid, "--pinned-head-anchor-txid", txid,
                                  "--expected-warrantor-pubkeys", issuer_pk], capture_output=True, text=True)
            report("attestation verifies against mined anchor", out.returncode == 0)
            # negative: tampered attestation must fail against the same anchor
            bad = work / "bad.json"
            bad.write_text(attestation.read_text().replace('"category":"hvac"', '"category":"roof"'))
            out = subprocess.run([str(demo), "verify", "--attestation", str(bad),
                                  "--anchor-tx", raw, "--anchor-txid", txid, "--pinned-head-anchor-txid", txid,
                                  "--expected-warrantor-pubkeys", issuer_pk], capture_output=True, text=True)
            report("tampered attestation rejected", out.returncode != 0)
            # Honest title flow. Its anchors use the demo's fundless regtest
            # anchor-tx test evidence pinned by txid (never broadcast); on
            # Signet the same flags would carry the mined tx + pinned txid.
            seller_key, buyer_key = work / "seller.key", work / "buyer.key"
            seller_pk = run_ok(demo, ["keygen", "--out", str(seller_key)]).strip()
            buyer_pk = run_ok(demo, ["keygen", "--out", str(buyer_key)]).strip()
            vault = work / "vault.json"
            run_ok(demo, ["vault-create", "--vault", str(vault), "--vault-id", "vault-regtest-1", "--controller-pubkey", seller_pk, "--hold-authorities", buyer_pk])
            genesis = run_json(demo, ["title-anchor-tx", "--vault", str(vault), "--epoch-seq", "1"])
            run_ok(demo, ["title-transfer", "--vault", str(vault), "--controller-key", str(seller_key), "--new-controller", buyer_pk, "--price", "250000", "--sale-unix", "4000", "--anchor-tx", genesis["tx_hex"], "--anchor-txid", genesis["txid"], "--pinned-head-anchor-txid", genesis["txid"], "--expected-hold-authorities", buyer_pk])
            title_att = work / "title.json"
            run_ok(demo, ["export", "--vault", str(vault), "--controller-key", str(buyer_key), "--out", str(title_att)])
            title_anchor = run_json(demo, ["title-anchor-tx", "--vault", str(vault), "--epoch-seq", "2", "--prev-anchor-txid", genesis["txid"]])
            out = subprocess.run([str(demo), "verify-title", "--attestation", str(title_att), "--anchor-tx", title_anchor["tx_hex"], "--anchor-txid", title_anchor["txid"], "--pinned-head-anchor-txid", title_anchor["txid"], "--anchor-prev-txid", genesis["txid"], "--expected-hold-authorities", buyer_pk, "--expected-genesis-pubkey", seller_pk], capture_output=True, text=True)
            report("title attestation verifies against current anchor", out.returncode == 0)
            out = subprocess.run([str(demo), "verify-title", "--attestation", str(title_att), "--expected-genesis-pubkey", seller_pk], capture_output=True, text=True)
            report("genesis pubkey alone does not verify title", out.returncode != 0)
            print(json.dumps({"status": "PASS" if all(results) else "FAIL", "txid": txid,
                              "cases_passed": sum(results), "cases_total": len(results)}, indent=2))
            return 0 if all(results) else 1
        finally:
            try:
                rpc.call("stop")
            except Exception:
                pass
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    sys.exit(main())
