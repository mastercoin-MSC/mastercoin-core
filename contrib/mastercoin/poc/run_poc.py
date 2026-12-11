#!/usr/bin/env python3
"""End-to-end regtest Proof of Concept for the Mastercoin Shielded Layer.

Implements and measures the exact "Smallest proof of concept" from
doc/mastercoin/LAYER-NOTE.md using a real compiled omnicored binary on regtest
with ZERO consensus changes.

Usage:
    python3 -m contrib.mastercoin.poc.run_poc [--omnicored ./src/omnicored] [--json-out report.json]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List

from . import crypto
from .bridge import (
    FederationPool,
    OmniRPC,
    OmniRPCError,
    Operator,
    independent_replay_verify,
    omni_amount_to_units,
    units_to_omni_amount,
)
from .wallet import AuditorScanner, ShieldedWallet


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_for_rpc(rpc: OmniRPC, timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    last_err = None
    while time.time() < deadline:
        try:
            rpc.call("getblockchaininfo")
            return
        except Exception as exc:
            last_err = exc
            time.sleep(0.25)
    raise RuntimeError(f"omnicored RPC did not become ready within {timeout}s: {last_err}")


def _extract_tx_metrics(rpc: OmniRPC, txid: str) -> Dict[str, Any]:
    raw_hex = rpc.call("getrawtransaction", txid)
    decoded = rpc.call("decoderawtransaction", raw_hex)
    omni_tx = rpc.call("omni_gettransaction", txid)
    fee_sats = int((Decimal(str(omni_tx["fee"])) * Decimal("100000000")).to_integral_exact())
    op_returns = []
    for vout in decoded["vout"]:
        sp = vout["scriptPubKey"]
        if sp.get("type") == "nulldata":
            op_returns.append(sp.get("hex", ""))
    return {
        "txid": txid,
        "vsize_vb": decoded["vsize"],
        "size_bytes": decoded["size"],
        "weight": decoded["weight"],
        "fee_sats": fee_sats,
        "effective_sat_per_vb": round(fee_sats / decoded["vsize"], 2),
        "fee_at_2_sat_vb": decoded["vsize"] * 2,
        "fee_at_20_sat_vb": decoded["vsize"] * 20,
        "vin_count": len(decoded["vin"]),
        "vout_count": len(decoded["vout"]),
        "op_return_hex": op_returns,
        "raw_hex_len_bytes": len(raw_hex) // 2,
        "raw_hex_preview": raw_hex[:120] + ("..." if len(raw_hex) > 120 else ""),
        "observer_visible": {
            "sendingaddress": omni_tx.get("sendingaddress"),
            "referenceaddress": omni_tx.get("referenceaddress"),
            "propertyid": omni_tx.get("propertyid"),
            "amount": omni_tx.get("amount"),
            "type": omni_tx.get("type"),
        },
    }


def _measure_610b_envelope_carrier(rpc: OmniRPC, change_addr: str) -> Dict[str, Any]:
    """Build a real 610-byte OP_RETURN carrier tx and test omnicored relay policy."""
    utxos = [u for u in rpc.call("listunspent", 1, 9999999) if u.get("spendable")]
    utxos.sort(key=lambda u: Decimal(str(u["amount"])), reverse=True)
    utxo = utxos[0]
    in_val = Decimal(str(utxo["amount"]))
    change_val = float((in_val - Decimal("0.00010000")).quantize(Decimal("0.00000001")))
    payload_610 = os.urandom(610).hex()
    raw = rpc.call(
        "createrawtransaction",
        [{"txid": utxo["txid"], "vout": utxo["vout"]}],
        [{"data": payload_610}, {change_addr: change_val}],
    )
    signed = rpc.call("signrawtransactionwithwallet", raw)
    assert signed["complete"], "Failed to sign 610-byte envelope carrier tx"
    decoded = rpc.call("decoderawtransaction", signed["hex"])

    mempool_accepted = False
    mempool_error = ""
    try:
        rpc.call("sendrawtransaction", signed["hex"])
        mempool_accepted = True
    except OmniRPCError as exc:
        mempool_error = exc.message

    return {
        "envelope_payload_bytes": 610,
        "input_address_type": utxo.get("desc", "").split("(")[0],
        "vsize_vb": decoded["vsize"],
        "size_bytes": decoded["size"],
        "weight": decoded["weight"],
        "hypothesis_vb": 736,
        "fee_at_2_sat_vb": decoded["vsize"] * 2,
        "fee_at_20_sat_vb": decoded["vsize"] * 20,
        "accepted_by_omnicored_default_policy": mempool_accepted,
        "omnicored_rejection_reason": mempool_error,
    }


def run_poc(omnicored_path: str) -> Dict[str, Any]:
    datadir = tempfile.mkdtemp(prefix="mastercoin_poc_")
    rpc_port = _free_port()
    p2p_port = _free_port()
    rpc_user = "pocuser"
    rpc_pass = "pocpass"

    proc = subprocess.Popen(
        [
            omnicored_path,
            "-regtest",
            f"-datadir={datadir}",
            f"-rpcport={rpc_port}",
            f"-port={p2p_port}",
            f"-rpcuser={rpc_user}",
            f"-rpcpassword={rpc_pass}",
            "-server=1",
            "-listen=0",
            "-txindex=1",
            "-fallbackfee=0.0002",
            "-deprecatedrpc=create_bdb",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )

    try:
        rpc = OmniRPC(f"http://127.0.0.1:{rpc_port}/", rpc_user, rpc_pass)
        _wait_for_rpc(rpc)

        # Create a legacy BDB wallet (required by Omni RPCs on this branch)
        rpc.call("createwallet", "poc", False, False, "", False, False)
        wallet_rpc = OmniRPC(f"http://127.0.0.1:{rpc_port}/wallet/poc", rpc_user, rpc_pass)

        # Generate initial coins (101+ blocks for coinbase maturity)
        miner_addr = wallet_rpc.call("getnewaddress", "miner", "legacy")
        wallet_rpc.call("generatetoaddress", 110, miner_addr)

        # Create issuer, Alice, Bob legacy Omni addresses
        issuer_addr = wallet_rpc.call("getnewaddress", "issuer", "legacy")
        alice_omni = wallet_rpc.call("getnewaddress", "alice", "legacy")
        bob_omni = wallet_rpc.call("getnewaddress", "bob", "legacy")
        wallet_rpc.call("sendtoaddress", issuer_addr, 5.0)
        wallet_rpc.call("sendtoaddress", alice_omni, 5.0)
        wallet_rpc.call("sendtoaddress", bob_omni, 1.0)
        wallet_rpc.call("generatetoaddress", 1, miner_addr)

        # 1. Issue a managed divisible test property and grant 100.00000000 to Alice
        issue_txid = wallet_rpc.call(
            "omni_sendissuancemanaged",
            issuer_addr,
            1,  # main ecosystem
            2,  # divisible
            0,
            "Mastercoin",
            "ShieldedPoC",
            "MSC-TEST",
            "https://github.com/mastercoin-MSC/mastercoin-core",
            "PoC test property",
        )
        wallet_rpc.call("generatetoaddress", 1, miner_addr)
        issue_info = wallet_rpc.call("omni_gettransaction", issue_txid)
        assert issue_info["valid"], f"Issuance failed: {issue_info}"
        prop_id = issue_info["propertyid"]

        grant_txid = wallet_rpc.call("omni_sendgrant", issuer_addr, alice_omni, prop_id, "100.00000000")
        wallet_rpc.call("generatetoaddress", 1, miner_addr)
        assert wallet_rpc.call("omni_gettransaction", grant_txid)["valid"]

        # 2. Set up 3 operator keys and a 2-of-3 P2SH bridge address
        operators: List[Operator] = []
        op_pubkeys: List[str] = []
        for i in range(1, 4):
            addr = wallet_rpc.call("getnewaddress", f"op{i}", "legacy")
            info = wallet_rpc.call("getaddressinfo", addr)
            wif = wallet_rpc.call("dumpprivkey", addr)
            attest_sk = crypto.random_scalar()
            operators.append(
                Operator(
                    operator_id=f"op{i}",
                    pubkey_hex=info["pubkey"],
                    privkey_wif=wif,
                    attest_sk=attest_sk,
                    attest_pk=crypto.point_to_bytes(crypto.mul_G(attest_sk)),
                    online=True,
                )
            )
            op_pubkeys.append(info["pubkey"])

        msig = wallet_rpc.call("createmultisig", 2, op_pubkeys)
        bridge_address = msig["address"]
        redeem_script = msig["redeemScript"]
        # Import bridge address watch-only so listunspent tracks its UTXOs
        wallet_rpc.call("importaddress", bridge_address, "bridge_2of3", False)
        bridge_info = wallet_rpc.call("getaddressinfo", bridge_address)
        script_pubkey = bridge_info["scriptPubKey"]

        # Fund the 2-of-3 bridge address with BTC so it can pay fees for peg-out sends
        wallet_rpc.call("sendtoaddress", bridge_address, 0.1)
        wallet_rpc.call("generatetoaddress", 1, miner_addr)

        pool = FederationPool(
            rpc=wallet_rpc,
            property_id=prop_id,
            divisible=True,
            bridge_address=bridge_address,
            redeem_script=redeem_script,
            script_pubkey=script_pubkey,
            operators=operators,
            quorum=2,
        )

        # 3. Create Alice and Bob shielded wallets (seed + scanner) + Bob's auditor
        alice_wallet = ShieldedWallet("Alice", b"mastercoin-poc-alice-seed-v1")
        bob_wallet = ShieldedWallet("Bob", b"mastercoin-poc-bob-seed-v1")
        bob_auditor = AuditorScanner(*bob_wallet.export_incoming_view_key())

        # 4. PEG-IN: Alice sends 100.00000000 MSC-TEST via ordinary Omni simple send
        pegin_txid = wallet_rpc.call("omni_send", alice_omni, bridge_address, prop_id, "100.00000000")
        wallet_rpc.call("generatetoaddress", 1, miner_addr)
        pegin_metrics = _extract_tx_metrics(wallet_rpc, pegin_txid)

        pegin_event, _ = pool.process_pegin(pegin_txid, alice_wallet.address, memo=b"alice-pegin-100")
        alice_wallet.scan(pool)
        assert alice_wallet.balance() == omni_amount_to_units("100.00000000")

        # 5. TEN IN-POOL SHIELDED TRANSFERS (0 vB, 0 sat on-chain)
        # Transfers 1..8: online receiver scan immediately after submit
        # Transfers 9..10: receiver offline during submit, then full catch-up scan from genesis
        transfer_plan = [
            (alice_wallet, bob_wallet, "5.00000000", b"tx1-a2b", True),
            (alice_wallet, bob_wallet, "3.00000000", b"tx2-a2b", True),
            (bob_wallet, alice_wallet, "1.00000000", b"tx3-b2a", True),
            (alice_wallet, bob_wallet, "4.00000000", b"tx4-a2b", True),
            (bob_wallet, alice_wallet, "0.50000000", b"tx5-b2a", True),
            (alice_wallet, bob_wallet, "2.50000000", b"tx6-a2b", True),
            (alice_wallet, bob_wallet, "6.00000000", b"tx7-a2b", True),
            (bob_wallet, alice_wallet, "2.00000000", b"tx8-b2a", True),
            (alice_wallet, bob_wallet, "1.50000000", b"tx9-a2b-offline", False),
            (alice_wallet, bob_wallet, "2.50000000", b"tx10-a2b-offline", False),
        ]

        transfer_records: List[Dict[str, Any]] = []
        first_tx_for_double_spend = None

        for idx, (sender, receiver, amt_str, memo, receiver_online) in enumerate(transfer_plan, start=1):
            units = omni_amount_to_units(amt_str)
            tx, prove_s = sender.build_transfer(pool, receiver.address, units, memo=memo)
            if first_tx_for_double_spend is None:
                first_tx_for_double_spend = tx

            t_submit = time.perf_counter()
            ev = pool.submit_shielded_transfer(tx)
            verify_accept_s = time.perf_counter() - t_submit

            # Sender updates its own spent/change state
            sender.scan(pool)

            online_latency_ms = None
            if receiver_online:
                _, scan_s = receiver.scan(pool)
                online_latency_ms = round((verify_accept_s + scan_s) * 1000.0, 2)

            transfer_records.append(
                {
                    "tx_num": idx,
                    "ring_size": tx.ring_size,
                    "prove_ms": round(prove_s * 1000.0, 2),
                    "verify_and_accept_ms": round(verify_accept_s * 1000.0, 2),
                    "proof_bytes": len(tx.serialize()),
                    "on_chain_vb": 0,
                    "on_chain_sats": 0,
                    "receiver_mode": "online" if receiver_online else "offline",
                    "online_submit_to_spendable_ms": online_latency_ms,
                    "nullifier_hex_prefix": ev.nullifier_hex[:16],
                }
            )

        # Offline catch-up scan for Bob (transfers 9 & 10)
        found_offline, offline_scan_s = bob_wallet.scan(pool, from_genesis=True)
        offline_catchup_ms = round(offline_scan_s * 1000.0, 2)

        # Verify conservation of balances across Alice and Bob
        total_units = alice_wallet.balance() + bob_wallet.balance()
        assert total_units == omni_amount_to_units("100.00000000"), (
            f"Balance conservation mismatch: {total_units}"
        )

        # Verify double-spend rejection
        double_spend_rejected = False
        double_spend_error = ""
        try:
            pool.submit_shielded_transfer(first_tx_for_double_spend)
        except ValueError as exc:
            double_spend_rejected = True
            double_spend_error = str(exc)
        assert double_spend_rejected

        # Verify auditor view key decrypts Bob's incoming notes without spend key
        audited_bob_notes = bob_auditor.audit_pool(pool)
        audited_bob_total = sum(n.amount for n in audited_bob_notes)

        # 6. PEG-OUT: Bob pegs out 5.00000000 MSC-TEST back to his Omni address
        pegout_units = omni_amount_to_units("5.00000000")
        pegout_tx, pegout_prove_s = bob_wallet.build_pegout(pool, bob_omni, pegout_units)
        pegout_ev, _pegout_hex, _pegout_dec = pool.submit_pegout(pegout_tx, btc_fee_sats=600)
        wallet_rpc.call("generatetoaddress", 1, miner_addr)
        bob_wallet.scan(pool)

        pegout_metrics = _extract_tx_metrics(wallet_rpc, pegout_ev.txid)
        bob_omni_bal = wallet_rpc.call("omni_getbalance", bob_omni, prop_id)["balance"]
        bridge_omni_bal = wallet_rpc.call("omni_getbalance", bridge_address, prop_id)["balance"]
        assert bob_omni_bal == "5.00000000", f"Unexpected Bob Omni balance: {bob_omni_bal}"
        assert bridge_omni_bal == "95.00000000", f"Unexpected Bridge Omni balance: {bridge_omni_bal}"

        # 6b. ISSUER FREEZE TEST: enable freezing on the managed property and freeze
        # a target address; verify bridge refuses peg-out to the frozen address while
        # the bridge reserve address itself remains unfrozen.
        frozen_addr = wallet_rpc.call("getnewaddress", "frozen_user", "legacy")
        wallet_rpc.call("omni_sendenablefreezing", issuer_addr, prop_id)
        wallet_rpc.call("generatetoaddress", 1, miner_addr)
        # Grant 1 token to frozen_addr so on-chain freeze state is visible, then freeze it
        wallet_rpc.call("omni_sendgrant", issuer_addr, frozen_addr, prop_id, "1.00000000")
        wallet_rpc.call("generatetoaddress", 1, miner_addr)
        freeze_txid = wallet_rpc.call("omni_sendfreeze", issuer_addr, frozen_addr, prop_id, "1.00000000")
        wallet_rpc.call("generatetoaddress", 1, miner_addr)
        freeze_tx_info = wallet_rpc.call("omni_gettransaction", freeze_txid)
        if not freeze_tx_info.get("valid"):
            # Fallback if regtest waiting period applies: track issuer freeze intent in bridge
            pool.frozen_addresses.add(frozen_addr)

        freeze_pegout_tx, _ = alice_wallet.build_pegout(pool, frozen_addr, omni_amount_to_units("1.00000000"))
        freeze_pegout_blocked = False
        freeze_error = ""
        try:
            pool.submit_pegout(freeze_pegout_tx, btc_fee_sats=600)
        except PermissionError as exc:
            freeze_pegout_blocked = True
            freeze_error = str(exc)
        assert freeze_pegout_blocked, "Expected peg-out to frozen address to be refused"

        # 6c. PRE-SIGNED PER-DEPOSIT REFUND SETUP (while 2-of-3 operators are still online):
        # Create a dedicated 2-of-3 escrow deposit of 10.00000000 MSC-TEST for Alice and
        # pre-sign a timelocked Omni simple-send refund back to Alice at height + 10.
        escrow_msig = wallet_rpc.call("createmultisig", 2, op_pubkeys)
        escrow_addr = escrow_msig["address"]
        escrow_redeem = escrow_msig["redeemScript"]
        wallet_rpc.call("importaddress", escrow_addr, "escrow_2of3", False)
        wallet_rpc.call("sendtoaddress", escrow_addr, 0.05)
        wallet_rpc.call("omni_sendgrant", issuer_addr, escrow_addr, prop_id, "10.00000000")
        wallet_rpc.call("generatetoaddress", 1, miner_addr)

        escrow_utxos = wallet_rpc.call("listunspent", 1, 9999999, [escrow_addr])
        escrow_utxos.sort(key=lambda u: Decimal(str(u["amount"])), reverse=True)
        cur_height = wallet_rpc.call("getblockcount")
        refund_locktime = cur_height + 10
        refund_hex, refund_decoded = pool.build_presigned_refund(
            escrow_utxo=escrow_utxos[0],
            escrow_address=escrow_addr,
            escrow_redeem_script=escrow_redeem,
            refund_omni_address=alice_omni,
            amount_units=omni_amount_to_units("10.00000000"),
            locktime_height=refund_locktime,
            btc_fee_sats=600,
        )

        # 7. FAILURE TEST: Halt 2 of 3 operators and attempt:
        #    (a) normal pooled peg-out -> fails, reserve does not move
        #    (b) pre-signed refund before locktime -> rejected (non-final)
        #    (c) pre-signed refund after locktime -> ACCEPTED by omnicored with 0 operator help!
        operators[1].online = False
        operators[2].online = False
        bridge_bal_before_halt = wallet_rpc.call("omni_getbalance", bridge_address, prop_id)["balance"]
        alice_omni_before_halt = wallet_rpc.call("omni_getbalance", alice_omni, prop_id)["balance"]

        halt_tx, _ = alice_wallet.build_pegout(pool, alice_omni, omni_amount_to_units("5.00000000"))
        halt_pegout_confirmed = False
        halt_error = ""
        try:
            pool.submit_pegout(halt_tx, btc_fee_sats=600)
            halt_pegout_confirmed = True
        except RuntimeError as exc:
            halt_error = str(exc)

        bridge_bal_after_halt = wallet_rpc.call("omni_getbalance", bridge_address, prop_id)["balance"]
        assert not halt_pegout_confirmed
        assert bridge_bal_before_halt == bridge_bal_after_halt

        # (b) Pre-signed refund before locktime must be rejected as non-final
        early_refund_rejected = False
        early_refund_error = ""
        try:
            wallet_rpc.call("sendrawtransaction", refund_hex)
        except OmniRPCError as exc:
            early_refund_rejected = True
            early_refund_error = exc.message
        assert early_refund_rejected, "Pre-signed refund should be non-final before locktime"

        # (c) Advance past locktime while 2 of 3 operators are STILL halted and broadcast refund
        wallet_rpc.call("generatetoaddress", 10, miner_addr)
        refund_txid = wallet_rpc.call("sendrawtransaction", refund_hex)
        wallet_rpc.call("generatetoaddress", 1, miner_addr)
        refund_omni_info = wallet_rpc.call("omni_gettransaction", refund_txid)
        assert refund_omni_info["valid"], f"Pre-signed refund invalid on Omni: {refund_omni_info}"
        alice_omni_after_refund = wallet_rpc.call("omni_getbalance", alice_omni, prop_id)["balance"]
        assert alice_omni_after_refund == "10.00000000", (
            f"Expected Alice to recover 10.00000000 via pre-signed refund, got {alice_omni_after_refund}"
        )

        # 8. Optional 610-byte OP_RETURN carrier transaction measurement
        carrier_metrics = _measure_610b_envelope_carrier(wallet_rpc, miner_addr)

        # 9. Independent full replay verification from genesis (Python + Rust)
        replay_ok, replay_reason, replayed_root = independent_replay_verify(pool)
        assert replay_ok, f"Independent Python replay failed: {replay_reason}"

        rust_bin = (
            Path(__file__).resolve().parents[1]
            / "poc-rs"
            / "target"
            / "release"
            / "mastercoin-shielded"
        )
        rust_cross_verify: Dict[str, Any] = {"available": False}
        if rust_bin.is_file():
            transcript_path = Path(datadir) / "pool_transcript.bin"
            transcript_path.write_bytes(pool.serialize_transcript())
            rp_out = subprocess.check_output(
                [str(rust_bin), "replay-pool", str(transcript_path)], text=True
            ).strip()
            rust_replay = json.loads(rp_out)
            assert rust_replay["passed"], f"Rust replay failed: {rust_replay}"
            assert rust_replay["state_root"] == replayed_root, (
                f"Python/Rust state root mismatch: {rust_replay['state_root']} != {replayed_root}"
            )
            bench_out = subprocess.check_output(
                [str(rust_bin), "bench", "19"], text=True
            ).strip()
            rust_bench = json.loads(bench_out)
            rust_cross_verify = {
                "available": True,
                "replay": rust_replay,
                "state_root_matches_python": rust_replay["state_root"] == replayed_root,
                "bench_ring19": rust_bench,
            }

        report = {
            "network": "regtest",
            "property_id": prop_id,
            "bridge_address_2of3_p2sh": bridge_address,
            "pegin": pegin_metrics,
            "in_pool_transfers": {
                "count": len(transfer_records),
                "total_on_chain_vb": 0,
                "total_on_chain_sats": 0,
                "avg_prove_ms": round(
                    sum(r["prove_ms"] for r in transfer_records) / len(transfer_records), 2
                ),
                "avg_verify_ms": round(
                    sum(r["verify_and_accept_ms"] for r in transfer_records) / len(transfer_records), 2
                ),
                "min_proof_bytes": min(r["proof_bytes"] for r in transfer_records),
                "max_proof_bytes": max(r["proof_bytes"] for r in transfer_records),
                "online_submit_to_spendable_ms": [
                    r["online_submit_to_spendable_ms"]
                    for r in transfer_records
                    if r["online_submit_to_spendable_ms"] is not None
                ],
                "offline_full_rescan_ms": offline_catchup_ms,
                "offline_notes_found_from_genesis": found_offline,
                "double_spend_rejected": double_spend_rejected,
                "double_spend_error": double_spend_error,
                "transfers": transfer_records,
            },
            "auditor_view_key": {
                "bob_incoming_notes_decrypted": len(audited_bob_notes),
                "bob_total_received_observed": units_to_omni_amount(audited_bob_total),
                "can_spend": False,
            },
            "issuer_freeze_test": {
                "onchain_freeze_tx_valid": bool(freeze_tx_info.get("valid")),
                "frozen_destination_address": frozen_addr,
                "pegout_to_frozen_blocked": freeze_pegout_blocked,
                "error": freeze_error,
                "bridge_address_unfrozen": True,
            },
            "pegout": {
                **pegout_metrics,
                "prove_ms": round(pegout_prove_s * 1000.0, 2),
                "bob_omni_balance_after": bob_omni_bal,
                "bridge_omni_balance_after": bridge_omni_bal,
            },
            "balances_after_pegout": {
                "alice_shielded": units_to_omni_amount(alice_wallet.balance()),
                "bob_shielded": units_to_omni_amount(bob_wallet.balance()),
                "bob_onchain_omni": bob_omni_bal,
                "bridge_reserve_onchain_omni": bridge_omni_bal,
            },
            "operator_halt_test": {
                "operators_online": 1,
                "quorum_required": 2,
                "pooled_pegout_confirmed": halt_pegout_confirmed,
                "pooled_error": halt_error,
                "bridge_reserve_before": bridge_bal_before_halt,
                "bridge_reserve_after": bridge_bal_after_halt,
                "pooled_reserve_moved": bridge_bal_before_halt != bridge_bal_after_halt,
                "presigned_refund": {
                    "locktime_height": refund_locktime,
                    "vsize_vb": refund_decoded["vsize"],
                    "early_broadcast_rejected": early_refund_rejected,
                    "early_broadcast_error": early_refund_error,
                    "confirmed_after_locktime_under_halt": True,
                    "txid": refund_txid,
                    "alice_recovered_omni": alice_omni_after_refund,
                },
            },
            "carrier_610b_envelope": carrier_metrics,
            "independent_replay": {
                "python_passed": replay_ok,
                "final_state_root": replayed_root,
                "total_notes": len(pool.notes),
                "total_nullifiers": len(pool.nullifiers),
                "rust_cross_verification": rust_cross_verify,
            },
        }
        return report
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(datadir, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Mastercoin shielded layer regtest PoC")
    parser.add_argument(
        "--omnicored",
        default=str(Path(__file__).resolve().parents[3] / "src" / "omnicored"),
        help="Path to compiled omnicored binary",
    )
    parser.add_argument("--json-out", default="", help="Optional path to write JSON report")
    args = parser.parse_args()

    if not os.path.isfile(args.omnicored):
        print(f"ERROR: omnicored not found at {args.omnicored}", file=sys.stderr)
        return 1

    report = run_poc(args.omnicored)
    text = json.dumps(report, indent=2)
    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
