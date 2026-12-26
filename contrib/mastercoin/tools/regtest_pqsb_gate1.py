#!/usr/bin/env python3
"""Gate 1 live regtest proof for PQSB-SegWit (`P2SH-P2WSH`, 2,526 B / 201 ops /
44 witness items / 33 ECDSA checks) against `omnicored` (issue #65, sub-job 3).

Proves all four Gate 1 burdens from `doc/mastercoin/PQSB-SEGWIT-DESIGN.md` §5
end-to-end on a live regtest `omnicored` daemon (zero external Python deps,
zero wallet RPCs required — compatible with `--disable-wallet` builds):

  1. Sender attribution through the `P2SH-P2WSH` wrapper:
     A Class C Simple Send whose `vin[0]` is a real 105-commitment, 2,526-byte,
     201-counted-op, 44-witness-item, 33-ECDSA-check `PQSB-SegWit` lock is
     accepted by `testmempoolaccept` under standard Bitcoin Core relay policy
     and attributed by `omnicored` (`omni_gettransaction`) to the lock's
     classical `P2SH` (`2...`) address as `sendingaddress`.
  2. Highest-`vout` Class C recipient selection + adversarial orderings:
     - Live `omnicored` fixture (a): placing BTC change *after* the intended
       recipient (`vout[2] = change`) is proven on regtest to misroute tokens
       to `change`.
     - Live `omnicored` fixture (b): placing `ExodusAddress`
       (`mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`) at highest `vout` is proven on
       regtest to be skipped by `omnicored`, misrouting tokens to `change`.
     - Builder exclusion (c): `mastercoin-pqsb` refuses Exodus and Bech32
       witness destinations and places optional classical change *before* the
       classical recipient so `referenceaddress == RECIPIENT_ADDR`.
  3. Ground `(nLockTime, vin[0].nSequence)` acceptance & tamper rejection:
     - Timestamp-form `nLockTime <= MTP` and BIP 68-disabled `vin[0].nSequence`
       pass `testmempoolaccept`, enter `getrawmempool`, and mine cleanly.
     - Tampered spends (1-byte recipient redirect in `TxOut`, 1-byte pin-tag
       corruption in witness) are rejected by `omnicored` `testmempoolaccept`.
  4. Crash-safe burn-first one-time lock discipline:
     - A deliberately failed grind (`--max-trials 0`) leaves the persistent
       lock-state file burned on disk (`BURNED ...`), and a subsequent retry is
       refused with `LockAlreadyUsed`.
     - Re-spending an already-used lock after a successful grind is likewise
       refused with `LockAlreadyUsed`.

SECURITY NOTICE (`doc/mastercoin/PQSB-SEGWIT-DESIGN.md` §0):
PQSB-SegWit provides **80-96 bits of classical forgery resistance while a spend
is unconfirmed in the mempool** (~150-bit classical security at rest). This
regtest harness exercises the identical 2,526-byte / 201-op witness script at
the `rehearsal56` threshold schedule (`[59; 8]`, ~27 expected CPU trials) so CI
completes in seconds; rehearsal grind times are NOT a production security figure.
Config A QSB remains Mastercoin's high-assurance treasury line.
"""

from __future__ import annotations

import argparse
import base64
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

# Deterministic regtest test keys (k=1 issuer, k=2 recipient, k=3 change).
ISSUER_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA"
ISSUER_ADDR = "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r"

RECIPIENT_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87K7XCyj5v"
RECIPIENT_ADDR = "mg8Jz5776UdyiYcBb9Z873NTozEiADRW5H"

# Fresh non-sender change address (k=3 compressed regtest P2PKH) — critical for one-time PQSB locks
# where change is never returned to sendingaddress.
FRESH_CHANGE_ADDR = "mrzKXEpXfEDHk7vFS3LBXVXoa4YXFcCkje"

REGTEST_EXODUS_ADDR = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv"

# Deterministic 32-byte test seeds (regtest only).
PQSB_LIVE_SEED_HEX = "51" * 32
PQSB_FAIL_BURN_SEED_HEX = "52" * 32

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode_check(s: str) -> bytes:
    num = 0
    for ch in s:
        num = num * 58 + B58_ALPHABET.index(ch)
    raw = num.to_bytes(25, "big")
    pad = 0
    for ch in s:
        if ch == "1":
            pad += 1
        else:
            break
    full = b"\x00" * pad + raw.lstrip(b"\x00")
    payload, csum = full[:-4], full[-4:]
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    assert chk == csum, f"bad base58 checksum on {s}"
    return payload


def p2pkh_spk(addr: str) -> bytes:
    raw = b58decode_check(addr)
    assert len(raw) == 21 and raw[0] in (0x6F, 0x00), f"not P2PKH: {addr}"
    return b"\x76\xa9\x14" + raw[1:] + b"\x88\xac"


def omni_simple_send_payload(property_id: int, amount_willets: int) -> bytes:
    # Version 0 (u16 BE) | Type 0 (u16 BE) | PropertyId (u32 BE) | Amount (u64 BE)
    return struct.pack(">HHLQ", 0, 0, property_id, amount_willets)


def omni_op_return_spk(payload: bytes) -> bytes:
    data = b"omni" + payload
    assert len(data) <= 75
    return bytes([0x6A, len(data)]) + data


def build_unsigned_legacy_tx(
    prev_txid_hex: str,
    prev_vout: int,
    outputs: list[tuple[int, bytes]],
    sequence: int = 0xFFFFFFFE,
    locktime: int = 0,
) -> str:
    out = bytearray()
    out += struct.pack("<i", 2)  # version
    out += b"\x01"  # 1 input
    out += bytes.fromhex(prev_txid_hex)[::-1]
    out += struct.pack("<I", prev_vout)
    out += b"\x00"  # empty scriptSig
    out += struct.pack("<I", sequence)
    out += bytes([len(outputs)])
    for sats, spk in outputs:
        out += struct.pack("<Q", sats)
        out += bytes([len(spk)]) + spk
    out += struct.pack("<I", locktime)
    return out.hex()


def fabricated_funding_tx(script_pubkey: bytes, sats: int) -> tuple[str, str]:
    """Fictional (never broadcast) legacy funding tx paying `sats` to
    `script_pubkey` at vout 0, for the mandatory `--prev-tx-hex` guard.

    `mastercoin-pqsb` verifies the raw funding transaction offline
    (txid, value, and lock scriptPubKey) before burning the one-time
    lock, on every network including regtest. Negative and burn-first
    fixtures that run before the lock is funded on-chain therefore
    fabricate a cryptographically valid funding transaction for the
    lock under test, so each fixture reaches the specific refusal it
    means to exercise instead of the missing/mismatched prev-tx guard.
    Returns (display txid, raw hex); the txid is the reversed double
    SHA-256 of the legacy serialization, exactly as
    `Transaction::txid_bytes` computes it.
    """
    raw_hex = build_unsigned_legacy_tx("11" * 32, 0, [(sats, script_pubkey)])
    raw = bytes.fromhex(raw_hex)
    txid = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()
    return txid, raw_hex


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def rpc_call(url: str, method: str, params: list | None, headers: dict[str, str]) -> tuple[int, dict]:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": "gate1", "method": method, "params": params or []}
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json", **headers},
    )
    try:
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            status = resp.status
            text = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        status = e.code
        text = e.read().decode("utf-8", errors="replace")
    return status, (json.loads(text) if text.strip() else {})


def rpc_ok(url: str, method: str, params: list | None, headers: dict[str, str]):
    st, body = rpc_call(url, method, params, headers)
    if st != 200 or body.get("error") is not None:
        raise RuntimeError(f"RPC {method} failed (HTTP {st}): {body}")
    return body["result"]


def wait_for_rpc(url: str, headers: dict[str, str], proc: subprocess.Popen, log_path: Path) -> None:
    deadline = time.time() + 30.0
    last_err = None
    while time.time() < deadline:
        if proc.poll() is not None:
            tail = log_path.read_bytes()[-4096:].decode("utf-8", errors="replace") if log_path.is_file() else ""
            raise RuntimeError(f"omnicored exited early ({proc.returncode}):\n{tail}")
        try:
            st, body = rpc_call(url, "getblockchaininfo", [], headers)
            if st == 200 and body.get("result") is not None:
                return
            last_err = f"{st} {body}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.25)
    raise RuntimeError(f"omnicored RPC did not become ready: {last_err}")


def mine_blocks(url: str, headers: dict[str, str], count: int, addr: str) -> list[str]:
    hashes = rpc_ok(url, "generatetoaddress", [count, addr], headers)
    assert len(hashes) == count
    # AGENTS.md rule: always sync validation interface queue before reading omni_* state.
    rpc_ok(url, "syncwithvalidationinterfacequeue", [], headers)
    return hashes


def btc_to_sats(val: object) -> int:
    return int(Decimal(str(val)) * 100_000_000)


def find_output(decoded_tx: dict, addr: str) -> tuple[int, int]:
    for vout in decoded_tx["vout"]:
        if vout.get("scriptPubKey", {}).get("address") == addr:
            return vout["n"], btc_to_sats(vout["value"])
    raise RuntimeError(f"address {addr} not found in tx {decoded_tx.get('txid')}")


def run_json_cli(cmd: list[str], timeout: float = 30.0) -> dict:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(
            f"CLI failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    return json.loads(proc.stdout.strip())


def extract_tx_hex(obj: dict) -> str:
    for k in ("raw_tx_hex", "tx_hex", "hex"):
        if k in obj and isinstance(obj[k], str):
            return obj[k]
    raise KeyError(f"no tx hex field in {list(obj.keys())}")


def main() -> int:
    repo_root = Path(__file__).resolve().parents[3]
    parser = argparse.ArgumentParser(description="Gate 1 regtest proof for PQSB-SegWit on omnicored")
    parser.add_argument("--omnicored", default=str(repo_root / "src" / "omnicored"))
    parser.add_argument("--rust-bin-dir", default=str(repo_root / "rust" / "target" / "release"))
    parser.add_argument("--keep-datadir", action="store_true")
    args = parser.parse_args()

    omnicored = Path(args.omnicored)
    bin_dir = Path(args.rust_bin_dir)
    pqsb_bin = bin_dir / "mastercoin-pqsb"
    tx_bin = bin_dir / "mastercoin-tx"
    issuer_bin = bin_dir / "mastercoin-issuer"

    for req_bin in (omnicored, pqsb_bin, tx_bin, issuer_bin):
        if not req_bin.is_file():
            print(f"ERROR: missing required binary {req_bin}", file=sys.stderr)
            return 2

    print("=== PQSB-SegWit Gate 1 Regtest Verification (issue #65) ===")
    print("NOTICE: PQSB-SegWit has an 80-96-bit classical in-flight mempool window (~150-bit at rest).")
    print("        Config A QSB remains Mastercoin's high-assurance treasury line.")

    tmpdir = Path(tempfile.mkdtemp(prefix="mastercoin-pqsb-gate1-"))
    pqsb_home = tmpdir / 'pqsb-home'
    pqsb_home.mkdir()
    os.environ['HOME'] = str(pqsb_home)
    os.environ['USERPROFILE'] = str(pqsb_home)
    rpc_port = pick_free_port()
    p2p_port = pick_free_port()
    rpc_user = "pqsb_gate1"
    rpc_pass = "pqsb_gate1_regtest_only"
    auth = "Basic " + base64.b64encode(f"{rpc_user}:{rpc_pass}".encode()).decode()
    headers = {"Authorization": auth}
    rpc_url = f"http://127.0.0.1:{rpc_port}/"

    node_proc = None
    log_fh = None
    prev_sigterm = signal.getsignal(signal.SIGTERM)
    signal.signal(
        signal.SIGTERM,
        lambda *_: (_ for _ in ()).throw(KeyboardInterrupt("SIGTERM received")),
    )

    try:
        # 1. Start live regtest omnicored (standard mempool policy enabled!)
        log_path = tmpdir / "omnicored.stderr.log"
        log_fh = open(log_path, "wb")
        print(f"[1/7] Starting live omnicored -regtest on 127.0.0.1:{rpc_port}")
        node_proc = subprocess.Popen(
            [
                str(omnicored),
                "-regtest",
                f"-datadir={tmpdir}",
                f"-rpcport={rpc_port}",
                f"-port={p2p_port}",
                "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1",
                f"-rpcuser={rpc_user}",
                f"-rpcpassword={rpc_pass}",
                "-txindex=1",
                "-server=1",
                "-listen=0",
                "-printtoconsole=0",
                "-acceptnonstdtxn=0",  # ENFORCE STRICT STANDARD MEMPOOL POLICY ON REGTEST!
            ],
            stdout=subprocess.DEVNULL,
            stderr=log_fh,
        )
        wait_for_rpc(rpc_url, headers, node_proc, log_path)

        # AGENTS.md: tolerate -32601 on --disable-wallet builds.
        _, cw_body = rpc_call(rpc_url, "createwallet", ["gate1"], headers)
        if cw_body.get("error") and cw_body["error"].get("code") != -32601:
            raise RuntimeError(f"unexpected createwallet error: {cw_body}")

        # 2. Derive real 2,526-byte / 201-op P2SH-P2WSH PQSB lock
        print("[2/7] Deriving 2,526-byte / 201-op P2SH-P2WSH PQSB-SegWit lock via mastercoin-pqsb")
        lock_info = run_json_cli(
            [
                str(pqsb_bin),
                "lock-info",
                '--create-lock-registry',
                "--seed-hex",
                PQSB_LIVE_SEED_HEX,
                "--network",
                "regtest",
                "--profile",
                "rehearsal56",
            ]
        )
        assert lock_info["witness_script_len"] == 2526, lock_info
        assert lock_info["witness_script_ops"] == 201, lock_info
        assert lock_info["is_rehearsal"] is True, lock_info
        assert "80-96-bit" in lock_info["security_notice"], lock_info
        pqsb_addr = lock_info["p2sh_address"]
        assert pqsb_addr.startswith("2"), f"expected regtest P2SH '2...' address, got {pqsb_addr}"
        print(f"      PQSB P2SH-P2WSH address: {pqsb_addr} (script=2,526 B, ops=201)")

        # Also verify production 88-bit profile emits exact 2,526 B / 201 ops.
        lock_88 = run_json_cli(
            [
                str(pqsb_bin),
                "lock-info",
                '--create-lock-registry',
                "--seed-hex",
                PQSB_LIVE_SEED_HEX,
                "--network",
                "regtest",
                "--profile",
                "bits88",
            ]
        )
        assert lock_88["witness_script_len"] == 2526 and lock_88["witness_script_ops"] == 201
        assert lock_88["is_rehearsal"] is False and lock_88["nominal_in_flight_bits"] == 88

        # 3. Mine 101 blocks, issue divisible property PQSBGate1USD, mint & fund PQSB lock
        print(f"[3/7] Mining 101 blocks & issuing PQSBGate1USD from {ISSUER_ADDR}")
        mine_blocks(rpc_url, headers, 101, ISSUER_ADDR)
        blk1_hash = rpc_ok(rpc_url, "getblockhash", [1], headers)
        blk1 = rpc_ok(rpc_url, "getblock", [blk1_hash, 2], headers)
        cb_tx = blk1["tx"][0]
        cb_txid = cb_tx["txid"]
        cb_vout, cb_sats = find_output(cb_tx, ISSUER_ADDR)

        issue_tx = run_json_cli(
            [
                str(issuer_bin),
                "issue-managed",
                "--name",
                "PQSBGate1USD",
                "--category",
                "PQSB",
                "--subcategory",
                "Gate1",
                "--url",
                "https://mastercoin.org",
                "--data",
                "issue-65-gate-1",
                "--ecosystem",
                "1",
                "--divisible",
                "--utxo",
                f"{cb_txid}:{cb_vout}:{cb_sats}:p2pkh:{ISSUER_WIF}",
                "--change",
                ISSUER_ADDR,
                "--rate",
                "5",
            ]
        )
        issue_txid = rpc_ok(rpc_url, "sendrawtransaction", [extract_tx_hex(issue_tx)], headers)
        mine_blocks(rpc_url, headers, 1, ISSUER_ADDR)

        props = rpc_ok(rpc_url, "omni_listproperties", [], headers)
        prop = next(p for p in props if p.get("name") == "PQSBGate1USD")
        prop_id = prop["propertyid"]
        issue_dec = rpc_ok(rpc_url, "getrawtransaction", [issue_txid, True], headers)
        iss_vout, iss_sats = find_output(issue_dec, ISSUER_ADDR)

        # Mint 20.00000000 PQSBGate1USD to ISSUER_ADDR first so ISSUER_ADDR can run
        # the two adversarial misrouting fixtures AND fund the PQSB lock with 10.00000000 + 50,000 sats!
        mint_tx = run_json_cli(
            [
                str(issuer_bin),
                "mint",
                "--property",
                str(prop_id),
                "--amount",
                "2000000000",
                "--to",
                ISSUER_ADDR,
                "--utxo",
                f"{issue_txid}:{iss_vout}:{iss_sats}:p2pkh:{ISSUER_WIF}",
                "--change",
                ISSUER_ADDR,
                "--rate",
                "5",
            ]
        )
        mint_txid = rpc_ok(rpc_url, "sendrawtransaction", [extract_tx_hex(mint_tx)], headers)
        mine_blocks(rpc_url, headers, 1, ISSUER_ADDR)
        mint_dec = rpc_ok(rpc_url, "getrawtransaction", [mint_txid, True], headers)
        # Pick the large BTC change output on ISSUER_ADDR
        iss_utxos = [
            (v["n"], btc_to_sats(v["value"]))
            for v in mint_dec["vout"]
            if v.get("scriptPubKey", {}).get("address") == ISSUER_ADDR
        ]
        iss_vout, iss_sats = max(iss_utxos, key=lambda t: t[1])

        # 4. Gate 1 Burden #2: Demonstrate adversarial Class C misrouting on live omnicored
        #    AND verify mastercoin-pqsb excludes both footguns!
        print("[4/7] Proving Class C adversarial misrouting fixtures on live omnicored + builder exclusions")
        payload_1_token = omni_simple_send_payload(prop_id, 100_000_000)

        # (4a) Fixture A: Fresh BTC change (FRESH_CHANGE_ADDR != sendingaddress, as required by
        # one-time PQSB locks!) placed AFTER intended recipient -> misroutes tokens to FRESH_CHANGE_ADDR!
        adv_change_after_unsigned = build_unsigned_legacy_tx(
            mint_txid,
            iss_vout,
            [
                (0, omni_op_return_spk(payload_1_token)),
                (546, p2pkh_spk(RECIPIENT_ADDR)),             # vout 1 (intended, NOT highest non-sender vout!)
                (10_000, p2pkh_spk(FRESH_CHANGE_ADDR)),       # vout 2 (fresh change placed AFTER recipient!)
                (iss_sats - 13_000, p2pkh_spk(ISSUER_ADDR)),  # vout 3 (sender self-output skipped by Omni)
            ],
        )
        adv_a_signed = run_json_cli(
            [
                str(tx_bin),
                "sign-input",
                "--tx",
                adv_change_after_unsigned,
                "--index",
                "0",
                "--kind",
                "p2pkh",
                "--wif",
                ISSUER_WIF,
            ]
        )
        adv_a_txid = rpc_ok(rpc_url, "sendrawtransaction", [extract_tx_hex(adv_a_signed)], headers)
        mine_blocks(rpc_url, headers, 1, ISSUER_ADDR)
        adv_a_omni = rpc_ok(rpc_url, "omni_gettransaction", [adv_a_txid], headers)
        assert adv_a_omni["valid"] is True, adv_a_omni
        assert adv_a_omni["referenceaddress"] == FRESH_CHANGE_ADDR, (
            f"expected fresh change-after-recipient to misroute to {FRESH_CHANGE_ADDR}, got {adv_a_omni}"
        )
        assert float(rpc_ok(rpc_url, "omni_getbalance", [RECIPIENT_ADDR, prop_id], headers)["balance"]) == 0.0
        print("      Fixture 4a verified: fresh change-after-recipient silently misroutes tokens to change")

        # (4b) Fixture B: ExodusAddress placed at highest non-sender vout -> skipped by omnicored,
        # misrouting tokens to FRESH_CHANGE_ADDR at vout[1]!
        adv_a_dec = rpc_ok(rpc_url, "getrawtransaction", [adv_a_txid, True], headers)
        iss_vout, iss_sats = 3, btc_to_sats(adv_a_dec["vout"][3]["value"])
        adv_exodus_unsigned = build_unsigned_legacy_tx(
            adv_a_txid,
            iss_vout,
            [
                (0, omni_op_return_spk(payload_1_token)),
                (10_000, p2pkh_spk(FRESH_CHANGE_ADDR)),       # vout 1 (fresh change)
                (546, p2pkh_spk(REGTEST_EXODUS_ADDR)),        # vout 2 (Exodus at highest non-sender vout!)
                (iss_sats - 13_000, p2pkh_spk(ISSUER_ADDR)),  # vout 3 (sender self-output)
            ],
        )
        adv_b_signed = run_json_cli(
            [
                str(tx_bin),
                "sign-input",
                "--tx",
                adv_exodus_unsigned,
                "--index",
                "0",
                "--kind",
                "p2pkh",
                "--wif",
                ISSUER_WIF,
            ]
        )
        adv_b_txid = rpc_ok(rpc_url, "sendrawtransaction", [extract_tx_hex(adv_b_signed)], headers)
        mine_blocks(rpc_url, headers, 1, ISSUER_ADDR)
        adv_b_omni = rpc_ok(rpc_url, "omni_gettransaction", [adv_b_txid], headers)
        assert adv_b_omni["valid"] is True, adv_b_omni
        assert adv_b_omni["referenceaddress"] == FRESH_CHANGE_ADDR, (
            f"expected omnicored to skip Exodus at highest vout and misroute to {FRESH_CHANGE_ADDR}, got {adv_b_omni}"
        )
        print("      Fixture 4b verified: omnicored skips Exodus at highest vout and misroutes to change")

        # (4c) Verify mastercoin-pqsb refuses Exodus, Bech32 witness, mainnet addresses, AND
        # stateless CLI errors (bad MTP, zero sats, oversize payload, unwritable hit-out, typoed flags)
        # BEFORE burning the one-time lock on disk!
        # The prev-tx guard is mandatory on every network, so the base
        # invocation carries a fabricated funding transaction that pays
        # the LIVE lock's own scriptPubKey. Without it every case below
        # would be refused at the missing-prev-tx check and would prove
        # nothing about the refusal it names.
        live_funding_txid, live_funding_raw = fabricated_funding_tx(
            bytes.fromhex(lock_info["script_pubkey_hex"]), 50_000
        )
        base_valid_flags = [
            "--seed-hex",
            PQSB_LIVE_SEED_HEX,
            "--hit-out",
            str(tmpdir / "unused.hit"),
            "--network",
            "regtest",
            "--profile",
            "rehearsal56",
            "--prev-txid",
            live_funding_txid,
            "--prev-vout",
            "0",
            "--prev-sats",
            "50000",
            "--prev-tx-hex",
            live_funding_raw,
            "--recipient",
            RECIPIENT_ADDR,
            "--recipient-sats",
            "546",
            "--omni-payload-hex",
            payload_1_token.hex(),
            "--mtp",
            "1796000000",
        ]

        def replace_flag(flags_list: list[str], key: str, val: str) -> list[str]:
            out = list(flags_list)
            idx = out.index(key)
            out[idx + 1] = val
            return out

        # Each case must be refused for its OWN reason (asserted
        # substring), never for a missing/mismatched prev-tx, and none
        # may burn the live lock (registry bytes unchanged).
        live_registry_before = Path(lock_info["lock_registry_path"]).read_bytes()
        pre_burn_invalid_invocations = [
            (replace_flag(base_valid_flags, "--recipient", REGTEST_EXODUS_ADDR), "invalid classical address"),
            (replace_flag(base_valid_flags, "--recipient", "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"), "invalid classical address"),
            (replace_flag(base_valid_flags, "--recipient", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"), "invalid classical address"),
            (replace_flag(base_valid_flags, "--mtp", "0"), "invalid --mtp"),
            (replace_flag(base_valid_flags, "--mtp", "500000000"), "invalid --mtp"),
            (replace_flag(base_valid_flags, "--recipient-sats", "0"), "--recipient-sats must be greater than zero"),
            (replace_flag(base_valid_flags, "--omni-payload-hex", "00" * 120), "invalid --omni-payload-hex"),
            (replace_flag(base_valid_flags, "--hit-out", str(tmpdir / "no_such_dir" / "out.hit")), "--hit-out"),
            (base_valid_flags + ["--max-trial", "0"], "unknown or unsupported flag '--max-trial'"),  # typoed flag (singular)
        ]
        for bad_flags, expected in pre_burn_invalid_invocations:
            bad_proc = subprocess.run(
                [str(pqsb_bin), "spend-class-c", *bad_flags],
                capture_output=True,
                text=True,
            )
            combined = (bad_proc.stderr + bad_proc.stdout).lower()
            assert bad_proc.returncode != 0, f"expected refusal for flags {bad_flags}"
            assert "missing required --prev-tx-hex" not in combined, (
                f"case masked by the prev-tx guard instead of '{expected}': {bad_proc.stderr}"
            )
            assert expected.lower() in combined, (
                f"expected refusal containing '{expected}', got: {bad_proc.stderr}"
            )
            assert Path(lock_info["lock_registry_path"]).read_bytes() == live_registry_before, (
                f"pre-burn refusal for '{expected}' must not burn the live lock"
            )
        print("      Fixture 4c verified: stateless & recipient errors fail cleanly before burning lock")

        # 5. Gate 1 Burden #4: One-time lock burn-first persistence under failure!
        print("[5/7] Proving crash-safe burn-first one-time lock retirement on grind failure")
        fail_info = run_json_cli([str(pqsb_bin), "lock-info", "--create-lock-registry", "--seed-hex", PQSB_FAIL_BURN_SEED_HEX, "--network", "regtest", "--profile", "rehearsal56"])
        fail_lock_file = Path(fail_info["lock_registry_path"])
        fail_hit_file = tmpdir / "fail_burn_test.hit"
        # Fabricated funding pays the FAIL lock's own scriptPubKey, so
        # the mandatory prev-tx guard passes and `--max-trials 0`
        # actually reaches (and burns past) the lock reservation.
        # `adv_b_txid:1` pays a P2PKH change output, not this lock, so
        # it could never satisfy the guard.
        fail_funding_txid, fail_funding_raw = fabricated_funding_tx(
            bytes.fromhex(fail_info["script_pubkey_hex"]), 50_000
        )

        def fail_spend_args(max_trials: str) -> list[str]:
            return [
                str(pqsb_bin),
                "spend-class-c",
                "--seed-hex",
                PQSB_FAIL_BURN_SEED_HEX,
                "--hit-out",
                str(fail_hit_file),
                "--network",
                "regtest",
                "--profile",
                "rehearsal56",
                "--prev-txid",
                fail_funding_txid,
                "--prev-vout",
                "0",
                "--prev-sats",
                "50000",
                "--prev-tx-hex",
                fail_funding_raw,
                "--recipient",
                RECIPIENT_ADDR,
                "--recipient-sats",
                "546",
                "--omni-payload-hex",
                payload_1_token.hex(),
                "--mtp",
                "1796000000",
                "--max-trials",
                max_trials,
            ]

        fail_registry_before = fail_lock_file.read_bytes()
        fail_proc = subprocess.run(
            fail_spend_args("0"),  # Force grind exhaustion error AFTER lock reservation!
            capture_output=True,
            text=True,
        )
        assert fail_proc.returncode != 0, "expected --max-trials 0 to fail"
        assert "missing required --prev-tx-hex" not in fail_proc.stderr.lower(), (
            f"failed grind must pass the prev-tx guard and reach the grind, got: {fail_proc.stderr}"
        )
        assert "lock remains burned" in fail_proc.stderr.lower(), (
            f"expected grind failure after burn, got: {fail_proc.stderr}"
        )
        assert fail_lock_file.is_file() and fail_lock_file.read_bytes() != fail_registry_before, (
            "failed grind must leave persistent lock file BURNED on disk"
        )
        retry_proc = subprocess.run(
            fail_spend_args("50000"),
            capture_output=True,
            text=True,
        )
        assert retry_proc.returncode != 0 and "already used" in retry_proc.stderr.lower(), (
            f"retry on burned lock must fail with LockAlreadyUsed, got: {retry_proc.stderr}"
        )
        print("      Burn-first persistence verified: failed grind burned lock on disk; retry refused")
        fail_lock_file.unlink()
        deleted_proc = subprocess.run(
            fail_spend_args("50000"),
            capture_output=True,
            text=True,
        )
        assert deleted_proc.returncode != 0 and not fail_lock_file.exists(), 'spend after deleting lock registry must refuse and not recreate it'
        assert "missing required --prev-tx-hex" not in deleted_proc.stderr.lower(), (
            f"delete-state refusal must come from the registry guard, got: {deleted_proc.stderr}"
        )
        print('      Delete-state attack verified: spend refused, registry not recreated')

        # 6. Fund PQSB P2SH-P2WSH lock with 50,000 sats BTC + 10.00000000 PQSBGate1USD!
        print(f"[6/7] Funding PQSB P2SH-P2WSH lock {pqsb_addr} with 50,000 sats + 10.00000000 PQSBGate1USD")
        adv_b_dec = rpc_ok(rpc_url, "getrawtransaction", [adv_b_txid, True], headers)
        iss_vout, iss_sats = 3, btc_to_sats(adv_b_dec["vout"][3]["value"])
        fund_pqsb = run_json_cli(
            [
                str(tx_bin),
                "build-send",
                "--property",
                str(prop_id),
                "--amount",
                "1000000000",  # 10.00000000 PQSBGate1USD
                "--to",
                pqsb_addr,
                "--ref-sats",
                "50000",
                "--utxo",
                f"{adv_b_txid}:{iss_vout}:{iss_sats}:p2pkh:{ISSUER_WIF}",
                "--change",
                ISSUER_ADDR,
                "--rate",
                "5",
            ]
        )
        fund_txid = rpc_ok(rpc_url, "sendrawtransaction", [extract_tx_hex(fund_pqsb)], headers)
        mine_blocks(rpc_url, headers, 1, ISSUER_ADDR)

        pqsb_bal_before = rpc_ok(rpc_url, "omni_getbalance", [pqsb_addr, prop_id], headers)
        assert pqsb_bal_before["balance"] == "10.00000000", pqsb_bal_before
        fund_dec = rpc_ok(rpc_url, "getrawtransaction", [fund_txid, True], headers)
        pqsb_vout, pqsb_sats = find_output(fund_dec, pqsb_addr)
        assert pqsb_sats == 50_000, f"expected 50,000 sats on PQSB lock, got {pqsb_sats}"
        # Raw confirmed funding transaction for the mandatory prev-tx
        # guard (non-verbose `getrawtransaction` returns the hex).
        fund_raw_hex = rpc_ok(rpc_url, "getrawtransaction", [fund_txid, False], headers)
        assert isinstance(fund_raw_hex, str) and fund_raw_hex, fund_raw_hex

        # 7. Gate 1 Burdens #1 & #3: Grind, prove, tamper-test, standard-relay accept, broadcast,
        #    mine, and prove Omni sender/recipient attribution on live omnicored!
        chain_info = rpc_ok(rpc_url, "getblockchaininfo", [], headers)
        mtp = int(chain_info["mediantime"])
        payload_3_25 = omni_simple_send_payload(prop_id, 325_000_000)  # 3.25000000 PQSBGate1USD
        live_lock_file = Path(lock_info["lock_registry_path"])
        live_hit_file = tmpdir / "pqsb_live.hit"

        print(f"[7/7] Grinding & proving 2,526-byte / 201-op P2SH-P2WSH Class C spend (MTP={mtp})")
        t0 = time.time()
        spend = run_json_cli(
            [
                str(pqsb_bin),
                "spend-class-c",
                "--seed-hex",
                PQSB_LIVE_SEED_HEX,
                "--hit-out",
                str(live_hit_file),
                "--network",
                "regtest",
                "--profile",
                "rehearsal56",
                "--prev-txid",
                fund_txid,
                "--prev-vout",
                str(pqsb_vout),
                "--prev-sats",
                str(pqsb_sats),
                "--prev-tx-hex",
                fund_raw_hex,
                "--recipient",
                RECIPIENT_ADDR,
                "--recipient-sats",
                "546",
                "--change",
                FRESH_CHANGE_ADDR,  # Fresh classical change placed BEFORE recipient (vout[1]), never back to spent lock!
                "--change-sats",
                "44000",
                "--omni-payload-hex",
                payload_3_25.hex(),
                "--mtp",
                str(mtp),
                "--max-trials",
                "100000",
            ]
        )
        elapsed_ms = (time.time() - t0) * 1000.0
        pqsb_tx_hex = spend["tx_hex"]
        pqsb_txid = spend["txid"]
        print(
            f"      Ground in {spend['trials']} trials ({elapsed_ms:.1f} ms): "
            f"txid={pqsb_txid} vsize={spend['vsize']} vB weight={spend['weight']} WU "
            f"locktime={spend['locktime']} seq={spend['sequence_vin0']:#x} mu={spend['mu']}"
        )
        assert spend["witness_script_len"] == 2526
        assert spend["witness_script_ops"] == 201
        assert spend["witness_items_before_script"] == 44
        assert spend["mu"] == 1
        assert live_hit_file.is_file() and live_hit_file.stat().st_size > 0
        assert live_lock_file.is_file()

        # Second spend attempt on live_lock_file must fail closed immediately!
        replay_proc = subprocess.run(
            [
                str(pqsb_bin),
                "spend-class-c",
                "--seed-hex",
                PQSB_LIVE_SEED_HEX,
                "--hit-out",
                str(live_hit_file),
                "--network",
                "regtest",
                "--profile",
                "rehearsal56",
                "--prev-txid",
                fund_txid,
                "--prev-vout",
                str(pqsb_vout),
                "--prev-sats",
                str(pqsb_sats),
                "--prev-tx-hex",
                fund_raw_hex,
                "--recipient",
                RECIPIENT_ADDR,
                "--recipient-sats",
                "546",
                "--omni-payload-hex",
                payload_3_25.hex(),
                "--mtp",
                str(mtp),
            ],
            capture_output=True,
            text=True,
        )
        assert replay_proc.returncode != 0 and "already used" in replay_proc.stderr.lower(), (
            f"replay on the spent live lock must fail with LockAlreadyUsed, got: {replay_proc.stderr}"
        )

        # Adversarial mempool tamper checks on live omnicored:
        # (a) Flip 1 byte in recipient P2PKH hash -> rejected by OP_CHECKSIGVERIFY / NULLFAIL:
        recip_hash_hex = p2pkh_spk(RECIPIENT_ADDR).hex()
        assert recip_hash_hex in pqsb_tx_hex
        flipped_spk = (p2pkh_spk(RECIPIENT_ADDR)[:10] + bytes([p2pkh_spk(RECIPIENT_ADDR)[10] ^ 0x01]) + p2pkh_spk(RECIPIENT_ADDR)[11:]).hex()
        tampered_redirect_hex = pqsb_tx_hex.replace(recip_hash_hex, flipped_spk, 1)
        tamper_res = rpc_ok(rpc_url, "testmempoolaccept", [[tampered_redirect_hex]], headers)
        assert tamper_res[0]["allowed"] is False, f"tampered recipient tx MUST be rejected by omnicored: {tamper_res}"
        print(f"      Adversarial redirect rejected by omnicored: {tamper_res[0].get('reject-reason')}")

        # (b) Corrupt 1 byte inside witness pin tag (before the 2,526-byte witnessScript suffix) -> rejected by OP_EQUALVERIFY:
        ws_hex = lock_info["witness_script_hex"]
        ws_offset = pqsb_tx_hex.index(ws_hex)
        # Just before compactSize(2526 = 0xfdde09) + ws_hex sit the minimal j_8..j_1 items and 32-byte pin tags;
        # walk back 40 hex chars (20 bytes) before 0xfdde09 into tag_1 / j area — or locate the last 0x20 (32-byte tag push) before ws_offset:
        pre_ws_bytes = bytearray.fromhex(pqsb_tx_hex[:ws_offset])
        # Find the 32-byte tag_1 item just before the 8 minimal j items + 3-byte compactSize(2526 = fd de 09):
        # Scan backwards from len - 3 (fd de 09) across 8 items of len 0 or 1:
        pos_cursor = len(pre_ws_bytes) - 3
        # Simpler: we know tag_3, tag_2, tag_1 are three consecutive [0x20 <32B>] = 33-byte chunks ending <= 16 bytes before pos_cursor!
        tag_chunk_end = None
        for back in range(8, 20):
            cand_end = pos_cursor - back
            if (
                cand_end >= 99
                and pre_ws_bytes[cand_end - 33] == 0x20
                and pre_ws_bytes[cand_end - 66] == 0x20
                and pre_ws_bytes[cand_end - 99] == 0x20
            ):
                tag_chunk_end = cand_end
                break
        assert tag_chunk_end is not None, "could not locate 3x 32-byte pin tags in witness"
        pre_ws_bytes[tag_chunk_end - 5] ^= 0x01  # flip 1 bit inside tag_1 payload
        tampered_tag_hex = pre_ws_bytes.hex() + pqsb_tx_hex[ws_offset:]
        tamper_tag_res = rpc_ok(rpc_url, "testmempoolaccept", [[tampered_tag_hex]], headers)
        assert tamper_tag_res[0]["allowed"] is False, f"tampered pin tag MUST be rejected by omnicored: {tamper_tag_res}"
        print(f"      Adversarial pin-tag tamper rejected by omnicored: {tamper_tag_res[0].get('reject-reason')}")

        # Standard mempool relay check on unmodified omnicored (-acceptnonstdtxn=0!):
        mempool_res = rpc_ok(rpc_url, "testmempoolaccept", [[pqsb_tx_hex]], headers)
        assert mempool_res[0]["allowed"] is True, f"PQSB-SegWit spend rejected by standard mempool policy: {mempool_res}"
        assert mempool_res[0]["vsize"] == spend["vsize"], (mempool_res[0]["vsize"], spend["vsize"])
        print(f"      testmempoolaccept (-acceptnonstdtxn=0): allowed=True, vsize={mempool_res[0]['vsize']} vB")

        # Broadcast into live mempool and confirm presence before mining:
        sent_txid = rpc_ok(rpc_url, "sendrawtransaction", [pqsb_tx_hex], headers)
        assert sent_txid == pqsb_txid
        mempool_txids = rpc_ok(rpc_url, "getrawmempool", [], headers)
        assert pqsb_txid in mempool_txids, f"{pqsb_txid} missing from getrawmempool"

        # Verify output ordering on decoded transaction: vout[0]=OP_RETURN, vout[1]=change, vout[2]=RECIPIENT_ADDR!
        pqsb_dec = rpc_ok(rpc_url, "getrawtransaction", [pqsb_txid, True], headers)
        assert len(pqsb_dec["vout"]) == 3
        assert pqsb_dec["vout"][0]["scriptPubKey"]["type"] == "nulldata"
        assert pqsb_dec["vout"][1]["scriptPubKey"]["address"] == FRESH_CHANGE_ADDR
        assert pqsb_dec["vout"][2]["scriptPubKey"]["address"] == RECIPIENT_ADDR

        # Mine 1 block + syncwithvalidationinterfacequeue and verify Omni L1 state!
        mine_blocks(rpc_url, headers, 1, ISSUER_ADDR)
        omni_tx = rpc_ok(rpc_url, "omni_gettransaction", [pqsb_txid], headers)
        print(
            f"      omni_gettransaction: valid={omni_tx.get('valid')} "
            f"sendingaddress={omni_tx.get('sendingaddress')} "
            f"referenceaddress={omni_tx.get('referenceaddress')} "
            f"amount={omni_tx.get('amount')}"
        )
        assert omni_tx["valid"] is True, f"Omni invalidated PQSB-SegWit spend: {omni_tx}"
        assert omni_tx["type_int"] == 0, omni_tx
        assert omni_tx["propertyid"] == prop_id, omni_tx
        assert omni_tx["sendingaddress"] == pqsb_addr, (
            f"GATE 1 SENDER ATTRIBUTION FAILED: expected {pqsb_addr}, got {omni_tx['sendingaddress']}"
        )
        assert omni_tx["referenceaddress"] == RECIPIENT_ADDR, (
            f"GATE 1 RECIPIENT ATTRIBUTION FAILED: expected {RECIPIENT_ADDR}, got {omni_tx['referenceaddress']}"
        )
        assert omni_tx["amount"] == "3.25000000", omni_tx

        pqsb_bal_after = rpc_ok(rpc_url, "omni_getbalance", [pqsb_addr, prop_id], headers)
        recip_bal_after = rpc_ok(rpc_url, "omni_getbalance", [RECIPIENT_ADDR, prop_id], headers)
        assert pqsb_bal_after["balance"] == "6.75000000", pqsb_bal_after
        assert recip_bal_after["balance"] == "3.25000000", recip_bal_after

        print("\n=== GATE 1 REGTEST PROOF PASSED ===")
        print(f"  P2SH-P2WSH sender attributed : {pqsb_addr}")
        print(f"  Classical recipient credited : {RECIPIENT_ADDR} (+3.25000000 PQSBGate1USD)")
        print(f"  Standard mempool relay       : allowed=True (-acceptnonstdtxn=0), {spend['vsize']} vB, {spend['weight']} WU")
        print(f"  On-chain witness script      : 2,526 B, 201 counted ops, 44 witness items, 33 ECDSA checks")
        print(f"  Grind nonce                  : locktime={spend['locktime']}, sequence={spend['sequence_vin0']:#x}, trials={spend['trials']}, mu={spend['mu']}")
        return 0

    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)
        if node_proc is not None and node_proc.poll() is None:
            try:
                rpc_call(rpc_url, "stop", [], headers)
                node_proc.wait(timeout=10.0)
            except Exception:
                node_proc.kill()
                node_proc.wait(timeout=5.0)
        if log_fh is not None:
            log_fh.close()
        if not args.keep_datadir:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
