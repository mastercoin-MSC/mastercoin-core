#!/usr/bin/env python3
"""Live regtest end-to-end verification of Ductor -> Mastercoin / Bitcoin L1 anchoring.

Spins up an isolated `omnicored -regtest` node, builds and signs a 75-byte
`DCAN` v1 Class C `OP_RETURN` (`MSC_TYPE_ANYDATA = 200`) transaction via
`mastercoin-tx build-ductor-anchor` committing Ductor's real checked-in `V13`
selective-disclosure RFC 9162 §2.1 Merkle root, broadcasts and mines it on
Bitcoin regtest, verifies `omni_gettransaction` sees valid Type 200 AnyData,
reads the mined raw Bitcoin transaction back from `omnicored`, and runs
`mastercoin-tx verify-ductor-anchor` on both positive (`V13` receipt & anchor
paths) and adversarial negative (`V14` tampered sibling, `V15` empty path,
wrong profile, uppercase hash) cases.

Stdlib Python only; zero external dependencies.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

# Real checked-in Ductor V13 selective-disclosure proof from
# ductor-io/ductor/tests/conformance/receipts/testdata/public.json
DEFAULT_V13 = {
    "profile": "ledger-selective-receipt-v1",
    "epoch_seq": 1,
    "entry_count": 5,
    "merkle_root": "0d7be24cc222790f9c2a6dc1ee4d1a2991fdab65a52f7e43421dbfa6b26f93cf",
    "receipt": {
        "index": 3,
        "chain_hash": "75407d112c9c3499f1d0f98e61356e719baf4fe4c032fdd70120752f2bfb2ab2",
        "path": [
            "04dfbe64e97ccf940c7d5a8c7e4531c4bd3efc6ccf92fd25c73f63e32399a518",
            "c6c43145e8367abba42557e14baf799dc170da75e73e116fea2828d7048c9c9d",
            "083e1f3571f5976e1031fe22de557c138df1fbf40a34e36f3b990418543e9736",
        ],
    },
    "anchor": {
        "index": 4,
        "chain_hash": "6c4e7b3e0cadc32b17a33eb75c2cf4e85b2eb25948465406ee7739fb3433100d",
        "path": [
            "cc37ed245136b28dd09e4cc4f404ed5d19bc051c4de716ce8002006aafacc951",
        ],
    },
}

def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def b58check_wif_regtest(priv32: bytes) -> str:
    import hashlib

    payload = b"\xef" + priv32 + b"\x01"
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    raw = payload + chk
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = int.from_bytes(raw, "big")
    out = []
    while n > 0:
        n, rem = divmod(n, 58)
        out.append(alphabet[rem])
    for b in raw:
        if b == 0:
            out.append("1")
        else:
            break
    return "".join(reversed(out))


class RpcClient:
    def __init__(self, url: str, user: str, password: str) -> None:
        self.url = url
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.headers = {
            "Authorization": f"Basic {token}",
            "Content-Type": "application/json",
        }
        self._id = 0

    def call(self, method: str, params: list | None = None):
        self._id += 1
        body = json.dumps(
            {"jsonrpc": "1.0", "id": self._id, "method": method, "params": params or []}
        ).encode()
        req = urllib.request.Request(self.url, data=body, headers=self.headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            payload = e.read().decode(errors="replace")
            try:
                data = json.loads(payload)
            except Exception:
                raise RuntimeError(f"RPC {method} HTTP {e.code}: {payload}") from e
        if data.get("error"):
            err = data["error"]
            raise RpcError(err.get("code", -1), err.get("message", str(err)))
        return data["result"]


class RpcError(RuntimeError):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(f"RPC error {code}: {message}")
        self.code = code


def load_v13_from_public_json(path: Path) -> dict:
    d = json.loads(path.read_text(encoding="utf-8"))
    v13 = d["proofs"]["V13"]
    sel = v13["selective"]
    anchor_parts = v13["anchor"].split("\t")
    first_seq = int(sel["first_seq"])
    anchor_seq = int(anchor_parts[1])
    receipt_seq = int(v13["receipt"]["settlement"]["ledger_head_seq"])
    return {
        "profile": sel["version"],
        "epoch_seq": 1,
        "entry_count": anchor_seq - first_seq + 1,
        "merkle_root": sel["merkle_root"],
        "receipt": {
            "index": receipt_seq - first_seq,
            "chain_hash": v13["receipt"]["settlement"]["ledger_head_hash"],
            "path": list(sel["receipt_path"]),
        },
        "anchor": {
            "index": anchor_seq - first_seq,
            "chain_hash": anchor_parts[2],
            "path": list(sel["anchor_path"]),
        },
    }


def run_cli(bin_path: Path, args: list[str], expect_ok: bool = True) -> dict | str:
    proc = subprocess.run(
        [str(bin_path), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if expect_ok and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {bin_path.name} {' '.join(args)}\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    if not expect_ok and proc.returncode == 0:
        raise RuntimeError(
            f"expected command failure, but succeeded: {bin_path.name} {' '.join(args)}\n"
            f"stdout: {proc.stdout}"
        )
    if expect_ok:
        return json.loads(proc.stdout)
    return proc.stderr.strip()


def find_omnicored(explicit: str | None, repo_root: Path) -> Path:
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    if os.environ.get("OMNICORED_BIN"):
        candidates.append(Path(os.environ["OMNICORED_BIN"]))
    candidates.extend(
        [
            repo_root / "src" / "omnicored",
            repo_root / "src" / "mastercoind",
        ]
    )
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c
    found = shutil.which("omnicored") or shutil.which("mastercoind")
    if found:
        return Path(found)
    raise FileNotFoundError(
        "omnicored binary not found; pass --omnicored <path> or set OMNICORED_BIN"
    )


def find_mastercoin_tx(explicit: str | None, repo_root: Path) -> Path:
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    if os.environ.get("MASTERCOIN_TX_BIN"):
        candidates.append(Path(os.environ["MASTERCOIN_TX_BIN"]))
    candidates.extend(
        [
            repo_root / "rust" / "target" / "release" / "mastercoin-tx",
            repo_root / "rust" / "target" / "debug" / "mastercoin-tx",
        ]
    )
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c
    raise FileNotFoundError(
        "mastercoin-tx binary not found; build with "
        "`cargo build --release --manifest-path rust/Cargo.toml --bin mastercoin-tx`"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Live regtest Ductor -> Bitcoin L1 anchor E2E")
    parser.add_argument("--omnicored", help="Path to omnicored / mastercoind binary")
    parser.add_argument("--mastercoin-tx", help="Path to mastercoin-tx binary")
    parser.add_argument(
        "--ductor-public-json",
        help="Optional path to ductor tests/conformance/receipts/testdata/public.json",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[3]
    omnicored = find_omnicored(args.omnicored, repo_root)
    mastercoin_tx = find_mastercoin_tx(args.mastercoin_tx, repo_root)
    v13 = (
        load_v13_from_public_json(Path(args.ductor_public_json))
        if args.ductor_public_json
        else DEFAULT_V13
    )

    wif = b58check_wif_regtest(b"\x22" * 32)
    derived = run_cli(mastercoin_tx, ["derive-address", "--wif", wif, "--network", "regtest"])
    sender_addr = derived["p2wpkh"]
    change_wif = b58check_wif_regtest(b"\x23" * 32)
    change_addr = run_cli(
        mastercoin_tx, ["derive-address", "--wif", change_wif, "--network", "regtest"]
    )["p2wpkh"]

    rpc_port = pick_free_port()
    p2p_port = pick_free_port()
    rpc_user = "ductor_e2e"
    rpc_pass = "ductor_e2e_secret"

    with tempfile.TemporaryDirectory(prefix="mastercoin_ductor_e2e_") as tmpdir:
        proc = subprocess.Popen(
            [
                str(omnicored),
                "-regtest",
                f"-datadir={tmpdir}",
                f"-rpcport={rpc_port}",
                f"-port={p2p_port}",
                f"-rpcuser={rpc_user}",
                f"-rpcpassword={rpc_pass}",
                "-server=1",
                "-listen=0",
                "-txindex=1",
                "-fallbackfee=0.0002",
                "-printtoconsole=0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            rpc = RpcClient(f"http://127.0.0.1:{rpc_port}/", rpc_user, rpc_pass)
            deadline = time.time() + 30
            while True:
                if proc.poll() is not None:
                    raise RuntimeError(f"omnicored exited early: {proc.stderr.read()}")
                try:
                    rpc.call("getblockchaininfo")
                    break
                except Exception:
                    if time.time() > deadline:
                        raise RuntimeError("timed out waiting for omnicored RPC")
                    time.sleep(0.2)

            # Create wallet if built with wallet support (tolerate -32601 on --disable-wallet)
            has_wallet = True
            try:
                rpc.call("createwallet", ["ductor_e2e_wallet"])
                rpc = RpcClient(
                    f"http://127.0.0.1:{rpc_port}/wallet/ductor_e2e_wallet",
                    rpc_user,
                    rpc_pass,
                )
            except RpcError as e:
                if e.code == -32601:
                    has_wallet = False
                elif "already exists" not in str(e).lower():
                    raise

            # Mine 101 blocks directly to sender_addr so coinbase[0] is mature & spendable
            blocks = rpc.call("generatetoaddress", [101, sender_addr])
            rpc.call("syncwithvalidationinterfacequeue")
            first_block = rpc.call("getblock", [blocks[0], 2])
            coinbase_tx = first_block["tx"][0]
            utxo_txid = coinbase_tx["txid"]
            utxo_vout = 0
            utxo_sats = int(round(coinbase_tx["vout"][0]["value"] * 100_000_000))
            assert utxo_sats >= 5_000_000_000, f"unexpected coinbase value {utxo_sats}"

            # 1. Build & offline-sign Bitcoin L1 DCAN AnyData (Type 200) transaction
            utxo_spec = f"{utxo_txid}:{utxo_vout}:{utxo_sats}:p2wpkh:{wif}"
            built = run_cli(
                mastercoin_tx,
                [
                    "build-ductor-anchor",
                    "--epoch-seq",
                    str(v13["epoch_seq"]),
                    "--entry-count",
                    str(v13["entry_count"]),
                    "--merkle-root",
                    v13["merkle_root"],
                    "--profile",
                    v13["profile"],
                    "--utxo",
                    utxo_spec,
                    "--change",
                    change_addr,
                    "--rate",
                    "5",
                    "--quantum-safe-hygiene",
                ],
            )
            assert built["signed"] is True
            assert built["script_bytes"] == 75

            # 2. Broadcast onto Bitcoin L1 regtest & mine 1 confirmation
            broadcast_txid = rpc.call("sendrawtransaction", [built["raw_tx_hex"]])
            assert broadcast_txid == built["txid"]
            rpc.call("generatetoaddress", [1, sender_addr])
            rpc.call("syncwithvalidationinterfacequeue")

            # 3. Verify Omni Core L1 parser recognizes valid Type 200 AnyData
            omni_tx = rpc.call("omni_gettransaction", [broadcast_txid])
            assert omni_tx["valid"] is True, f"omni tx invalid: {omni_tx}"
            assert omni_tx["type_int"] == 200, f"expected type 200 AnyData, got {omni_tx}"
            assert omni_tx["confirmations"] >= 1

            # 4. Read raw confirmed Bitcoin L1 tx back from node & verify V13 proofs
            onchain_raw_hex = rpc.call("getrawtransaction", [broadcast_txid])

            ver_receipt = run_cli(
                mastercoin_tx,
                [
                    "verify-ductor-anchor",
                    "--tx",
                    onchain_raw_hex,
                    "--expected-epoch",
                    str(v13["epoch_seq"]),
                    "--expected-count",
                    str(v13["entry_count"]),
                    "--expected-profile",
                    v13["profile"],
                    "--index",
                    str(v13["receipt"]["index"]),
                    "--chain-hash",
                    v13["receipt"]["chain_hash"],
                    "--path",
                    ",".join(v13["receipt"]["path"]),
                ],
            )
            assert ver_receipt["verified"] is True
            assert ver_receipt["inclusion_verified"] is True
            assert ver_receipt["merkle_root"] == v13["merkle_root"]

            ver_anchor = run_cli(
                mastercoin_tx,
                [
                    "verify-ductor-anchor",
                    "--tx",
                    onchain_raw_hex,
                    "--expected-epoch",
                    str(v13["epoch_seq"]),
                    "--expected-count",
                    str(v13["entry_count"]),
                    "--expected-profile",
                    v13["profile"],
                    "--index",
                    str(v13["anchor"]["index"]),
                    "--chain-hash",
                    v13["anchor"]["chain_hash"],
                    "--sibling",
                    v13["anchor"]["path"][0],
                ],
            )
            assert ver_anchor["verified"] is True
            assert ver_anchor["inclusion_verified"] is True

            # 5. Adversarial negative checks against the REAL mined Bitcoin L1 tx
            # V14 tampered first sibling
            bad_path = ["0" * 64, *v13["receipt"]["path"][1:]]
            run_cli(
                mastercoin_tx,
                [
                    "verify-ductor-anchor",
                    "--tx",
                    onchain_raw_hex,
                    "--index",
                    str(v13["receipt"]["index"]),
                    "--chain-hash",
                    v13["receipt"]["chain_hash"],
                    "--path",
                    ",".join(bad_path),
                ],
                expect_ok=False,
            )
            # V15 empty anchor path
            run_cli(
                mastercoin_tx,
                [
                    "verify-ductor-anchor",
                    "--tx",
                    onchain_raw_hex,
                    "--index",
                    str(v13["anchor"]["index"]),
                    "--chain-hash",
                    v13["anchor"]["chain_hash"],
                    "--path",
                    "",
                ],
                expect_ok=False,
            )
            # Non-canonical uppercase chain_hash
            run_cli(
                mastercoin_tx,
                [
                    "verify-ductor-anchor",
                    "--tx",
                    onchain_raw_hex,
                    "--index",
                    str(v13["anchor"]["index"]),
                    "--chain-hash",
                    v13["anchor"]["chain_hash"].upper(),
                    "--sibling",
                    v13["anchor"]["path"][0],
                ],
                expect_ok=False,
            )
            # Wrong expected profile
            run_cli(
                mastercoin_tx,
                [
                    "verify-ductor-anchor",
                    "--tx",
                    onchain_raw_hex,
                    "--expected-profile",
                    "receipt-batch/v1",
                ],
                expect_ok=False,
            )

            print(
                json.dumps(
                    {
                        "status": "PASS",
                        "txid": broadcast_txid,
                        "omni_type_int": omni_tx["type_int"],
                        "omni_valid": omni_tx["valid"],
                        "confirmations": omni_tx["confirmations"],
                        "script_bytes": built["script_bytes"],
                        "merkle_root": v13["merkle_root"],
                        "verified_v13_receipt_index": v13["receipt"]["index"],
                        "verified_v13_anchor_index": v13["anchor"]["index"],
                        "negative_cases_rejected": 4,
                        "wallet_mode": "wallet" if has_wallet else "disable-wallet",
                    },
                    indent=2,
                )
            )
            return 0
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
