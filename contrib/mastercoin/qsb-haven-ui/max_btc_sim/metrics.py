"""Recomputes and Script-VM-verifies exact weight, vByte, and fee budgets across all 4 hops."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .bitcoin_l1 import (
    MAX_STANDARD_TX_WEIGHT,
    OutPoint,
    TxOut,
    make_p2wpkh_script_pubkey,
    verify_transaction,
)
from .bond_vault import (
    DEFAULT_TRANCHE_SATS,
    HardenedP2wshVault,
    TrancheKeySet,
    build_l1_coop_spend,
    build_l4_winddown_spend,
    build_u1_release_spend,
    create_presigned_package,
    finalize_watchtower_clawback,
)
from .crypto_l1 import KeyPair, ecdsa_sign_compact, sha256
from .qsb_pqsb import (
    PqsbVault,
    gate2_security_profile,
    measure_production_pqsb_tx_weight,
)
from .stark_pool import (
    InputNoteWitness,
    NoteMerkleTree,
    OutputNoteWitness,
    PrivateTransfer,
    ShieldAuth,
    build_taproot_carrier_pair,
    derive_stark_sk,
    encode_mcpt_wire,
    hash_pk,
    prove_private_transfer,
    shield_signing_bytes,
)


def compute_all_metrics() -> Dict[str, Any]:
    # 1. PQSB-SegWit (#65) production weight + Gate 2 math
    pqsb_to_vault_prod = measure_production_pqsb_tx_weight(
        include_omni_op_return=False, include_change=True, target_output_spk_len=34
    )
    pqsb_class_c_prod = measure_production_pqsb_tx_weight(
        include_omni_op_return=True, include_change=True, target_output_spk_len=23
    )

    # 2. Hardened P2WSH Bond Vault (#38 / #428) exact measured & verified transactions
    keys = TrancheKeySet.derive("metrics-tranche-1", m=3, k=5)
    p_arb = sha256(b"metrics:p_arb")
    p_iss = sha256(b"metrics:p_iss")
    vault = HardenedP2wshVault.build(
        tranche_id="tranche-metrics",
        roles=keys.roles(),
        funding_height=200_000,
        h_arb=sha256(p_arb),
        h_iss=sha256(p_iss),
    )
    funding_op = OutPoint("aa" * 32, 0)
    vault_out = TxOut(DEFAULT_TRANCHE_SATS, vault.script_pubkey)
    bob_pqsb = PqsbVault.create("bob-dest", "bob-metrics", network="signet")
    change_keys = TrancheKeySet.derive("metrics-tranche-change", m=3, k=5)
    change_vault = HardenedP2wshVault.build(
        tranche_id="tranche-metrics-change",
        roles=change_keys.roles(),
        funding_height=200_010,
        h_arb=sha256(b"metrics:chg:arb"),
        h_iss=sha256(b"metrics:chg:iss"),
    )

    arb3 = keys.arbiters[:3]
    tx_l1_1out = build_l1_coop_spend(
        vault, funding_op, DEFAULT_TRANCHE_SATS, [TxOut(DEFAULT_TRANCHE_SATS - 600, bob_pqsb.script_pubkey)], keys.issuer, arb3
    )
    assert verify_transaction(tx_l1_1out, [vault_out], current_height=200_010).ok

    tx_l1_2out = build_l1_coop_spend(
        vault,
        funding_op,
        DEFAULT_TRANCHE_SATS,
        [TxOut(4_000_000, bob_pqsb.script_pubkey), TxOut(5_999_300, change_vault.script_pubkey)],
        keys.issuer,
        arb3,
    )
    assert verify_transaction(tx_l1_2out, [vault_out], current_height=200_010).ok

    pkg = create_presigned_package(
        vault, keys, funding_op, DEFAULT_TRANCHE_SATS, p_arb, p_iss, clawback_height=200_050
    )
    assert verify_transaction(pkg.tx_stage_arb, [vault_out], current_height=200_020).ok
    assert verify_transaction(pkg.tx_stage_iss, [vault_out], current_height=200_020).ok

    u_val = DEFAULT_TRANCHE_SATS - 500
    tx_u1_arb = build_u1_release_spend(
        vault.u_arb, OutPoint(pkg.tx_stage_arb.txid, 0), u_val, [TxOut(u_val - 600, bob_pqsb.script_pubkey)], arb3
    )
    assert verify_transaction(
        tx_u1_arb, [TxOut(u_val, vault.u_arb.script_pubkey)], current_height=201_028, prevout_confirm_heights=[200_020]
    ).ok

    tx_u2_arb = finalize_watchtower_clawback(vault.u_arb, pkg.tx_claw_arb_partial, u_val, keys.watchtower)
    assert verify_transaction(tx_u2_arb, [TxOut(u_val, vault.u_arb.script_pubkey)], current_height=200_030).ok

    tx_u1_iss = build_u1_release_spend(
        vault.u_iss, OutPoint(pkg.tx_stage_iss.txid, 0), u_val, [TxOut(u_val - 600, bob_pqsb.script_pubkey)], [keys.issuer]
    )
    assert verify_transaction(
        tx_u1_iss, [TxOut(u_val, vault.u_iss.script_pubkey)], current_height=200_164, prevout_confirm_heights=[200_020]
    ).ok

    tx_u2_iss = finalize_watchtower_clawback(vault.u_iss, pkg.tx_claw_iss_partial, u_val, keys.watchtower)
    assert verify_transaction(tx_u2_iss, [TxOut(u_val, vault.u_iss.script_pubkey)], current_height=200_030).ok

    tx_l4 = build_l4_winddown_spend(
        vault, funding_op, DEFAULT_TRANCHE_SATS, [TxOut(DEFAULT_TRANCHE_SATS - 500, bob_pqsb.script_pubkey)], keys.issuer
    )
    assert verify_transaction(tx_l4, [vault_out], current_height=vault.expiry_height).ok

    # 3. #767 Plonky3 STARK Taproot Commit + Reveal at REAL 238,958-byte MCPT wire size
    alice = KeyPair.from_seed("metrics:alice")
    sk_a = derive_stark_sk("signet", sha256(b"metrics:alice:stark"))
    pk_a = hash_pk("signet", sk_a)
    tree = NoteMerkleTree("signet")
    stmt, proof_real = prove_private_transfer(
        network="signet",
        asset_id=2001,
        mode=1,
        delta_amount=10_000_000,
        bound_account=alice.pubkey_compressed,
        merkle_root=tree.root(),
        inputs=(InputNoteWitness.dummy("signet"), InputNoteWitness.dummy("signet")),
        outputs=(
            OutputNoteWitness(10_000_000, pk_a, derive_stark_sk("signet", sha256(b"s0"))),
            OutputNoteWitness(0, pk_a, derive_stark_sk("signet", sha256(b"s1"))),
        ),
        pad_to_bytes=238_643,  # yields exact ~238,958 B MCPT wire (matching mastercoin-private-sender test)
    )
    msg = shield_signing_bytes(
        "signet", alice.pubkey_compressed, 2001, 10_000_000, 0, stmt.new_commitments[0], stmt.new_commitments[1]
    )
    pt = PrivateTransfer(
        statement=stmt,
        shield_auth=ShieldAuth(alice.pubkey_compressed, 0, ecdsa_sign_compact(sha256(msg), alice.seckey)),
        stark_proof=proof_real,
    )
    wire = encode_mcpt_wire("signet", pt)
    commit_tx, reveal_tx = build_taproot_carrier_pair(
        wire, OutPoint("bb" * 32, 0), 5_000_000, alice, fee_rate_sat_vb=2
    )
    assert reveal_tx.weight < MAX_STANDARD_TX_WEIGHT

    def _tx_row(tx: Any, script_bytes: int = 0) -> Dict[str, int]:
        return {
            "script_bytes": script_bytes,
            "base_bytes": tx.base_size,
            "witness_bytes": tx.witness_bytes,
            "total_bytes": tx.total_size,
            "weight_wu": tx.weight,
            "vsize_vb": tx.vsize,
            "fee_at_1_sat_vb": tx.fee_at_rate(1),
            "fee_at_2_sat_vb": tx.fee_at_rate(2),
            "fee_at_10_sat_vb": tx.fee_at_rate(10),
            "fee_at_50_sat_vb": tx.fee_at_rate(50),
        }

    return {
        "pqsb_gate2_profiles": {
            p: gate2_security_profile(p) for p in ("rehearsal56", "bits80", "bits88", "bits95", "bits96")  # type: ignore[arg-type]
        },
        "hop1_pqsb_to_vault_spend_prod": pqsb_to_vault_prod,
        "hop1_pqsb_class_c_spend_prod": pqsb_class_c_prod,
        "hop2_bond_vault_p2wsh": {
            "main_witness_script_bytes": len(vault.witness_script),
            "u_arb_witness_script_bytes": len(vault.u_arb.witness_script),
            "u_iss_witness_script_bytes": len(vault.u_iss.witness_script),
            "l1_coop_1out_to_pqsb": _tx_row(tx_l1_1out, len(vault.witness_script)),
            "l1_coop_2out_with_change_vault": _tx_row(tx_l1_2out, len(vault.witness_script)),
            "l2_stage_arb": _tx_row(pkg.tx_stage_arb, len(vault.witness_script)),
            "l2_u1_arb_release": _tx_row(tx_u1_arb, len(vault.u_arb.witness_script)),
            "l2_u2_arb_clawback": _tx_row(tx_u2_arb, len(vault.u_arb.witness_script)),
            "l3_stage_iss": _tx_row(pkg.tx_stage_iss, len(vault.witness_script)),
            "l3_u1_iss_release": _tx_row(tx_u1_iss, len(vault.u_iss.witness_script)),
            "l3_u2_iss_clawback": _tx_row(tx_u2_iss, len(vault.u_iss.witness_script)),
            "l4_winddown_cltv": _tx_row(tx_l4, len(vault.witness_script)),
        },
        "hop3_stark_taproot_carrier_real_239kb": {
            "mcpt_wire_bytes": len(wire),
            "stark_proof_bytes": len(proof_real),
            "tapscript_leaf_bytes": len(reveal_tx.vin[0].witness[1]),
            "slices_520b": (len(wire) + 519) // 520,
            "commit_tx": _tx_row(commit_tx, 34),
            "reveal_tx": _tx_row(reveal_tx, len(reveal_tx.vin[0].witness[1])),
            "combined_vsize_vb": commit_tx.vsize + reveal_tx.vsize,
            "combined_fee_at_1_sat_vb": commit_tx.fee_at_rate(1) + reveal_tx.fee_at_rate(1),
            "combined_fee_at_2_sat_vb": commit_tx.fee_at_rate(2) + reveal_tx.fee_at_rate(2),
            "combined_fee_at_10_sat_vb": commit_tx.fee_at_rate(10) + reveal_tx.fee_at_rate(10),
            "under_max_standard_weight": reveal_tx.weight < MAX_STANDARD_TX_WEIGHT,
        },
    }


def main() -> None:
    metrics = compute_all_metrics()
    out_path = Path(__file__).resolve().parent / "metrics.json"
    out_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"Wrote verified metrics to {out_path}")
    print(
        f"  PQSB->Vault (prod): {metrics['hop1_pqsb_to_vault_spend_prod']['vsize_vb']} vB "
        f"({metrics['hop1_pqsb_to_vault_spend_prod']['weight_wu']} WU)"
    )
    print(
        f"  P2WSH Vault script: {metrics['hop2_bond_vault_p2wsh']['main_witness_script_bytes']} B | "
        f"L1 1-out: {metrics['hop2_bond_vault_p2wsh']['l1_coop_1out_to_pqsb']['vsize_vb']} vB | "
        f"L1 2-out: {metrics['hop2_bond_vault_p2wsh']['l1_coop_2out_with_change_vault']['vsize_vb']} vB"
    )
    st = metrics["hop3_stark_taproot_carrier_real_239kb"]
    print(
        f"  STARK Taproot (wire {st['mcpt_wire_bytes']} B): commit {st['commit_tx']['vsize_vb']} vB + "
        f"reveal {st['reveal_tx']['vsize_vb']} vB ({st['reveal_tx']['weight_wu']} WU < 400000) = "
        f"{st['combined_vsize_vb']} vB total"
    )


if __name__ == "__main__":
    main()
