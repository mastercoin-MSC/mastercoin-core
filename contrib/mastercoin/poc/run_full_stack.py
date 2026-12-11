"""One-Command Full-Stack Mastercoin Privacy & Whitepaper Demo Runner (Milestone 7).

Run with:
    python3 -m contrib.mastercoin.poc.run_full_stack

Exercises the complete Mastercoin L2 privacy + whitepaper stack end-to-end:
  1. 3 isolated OperatorSignerServer HTTP daemons (with 1-of-3 halt resilience)
  2. MastercoinQtProxy unified localhost REST API (Hybrid PQ ML-KEM-768 + X25519)
  3. Managed Smart Property (MUSD) creation, Schnorr-signed Grant, and Issuer Freeze
  4. Blinded Atomic Shielded DEX Swap (OMNI <-> MUSD) via ShieldedDEXRelay + Rust prove-m2/verify-m2
  5. Savings / Guardian Vault rate-limit & Guardian Clawback to Hybrid PQ recovery address
  6. Oracle-Attested CFD (+20% price move) settling into Hybrid PQ stealth notes
  7. Rust <-> Python Depth-32 Incremental Merkle Root & Inclusion Proof parity (`merkle-prove`)
  8. 40-byte L1 OP_RETURN checkpoint quorum & anti-equivocation verification via MastercoinQtProxy
"""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
from typing import Any, Dict, List, Tuple

from . import crypto, pq_kem
from .cfd import CFDContractSpec, OracleFeed, ShieldedCFDEngine
from .dex_relay import (
    ShieldedDEXRelay,
    SwapIntent,
    rust_merkle_root,
    rust_verify_m2,
)
from .l1_anchor import build_opreturn_script
from .m2 import IncrementalMerkleTree, MerkleProof, hash_note_leaf, verify_merkle_proof
from .operator_node import (
    OperatorSignerServer,
    QuorumCoordinator,
    RemoteOperatorEndpoint,
)
from .qt_proxy import MastercoinQtProxy, QtProxyClient
from .v2 import (
    HybridShieldedAddress,
    default_rust_bin,
    derive_stealth_output_pq,
    try_decrypt_envelope_pq,
)
from .vault import SavingsVaultEngine, VaultPolicy
from .wallet import ShieldedWallet


def rust_merkle_prove(
    pool_notes: List[Tuple[bytes, bytes]],
    index: int,
) -> Dict[str, Any]:
    buf = bytearray(struct.pack(">I", len(pool_notes)))
    for c_b, p_b in pool_notes:
        buf.extend(c_b)
        buf.extend(p_b)
    proc = subprocess.run(
        [default_rust_bin(), "merkle-prove", str(index)],
        input=bytes(buf),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"rust merkle-prove failed: {proc.stderr.decode('utf-8', errors='replace')}")
    return json.loads(proc.stdout.decode("utf-8"))


def run_full_stack_demo() -> Dict[str, Any]:
    # 1. Start 3 isolated federation operator signer daemons
    op_servers: List[OperatorSignerServer] = []
    op_endpoints: List[RemoteOperatorEndpoint] = []
    for i in range(1, 4):
        sk = crypto.random_scalar()
        tok = f"stack-op{i}-token"
        srv = OperatorSignerServer(f"op{i}", sk, tok)
        srv.start()
        op_servers.append(srv)
        op_endpoints.append(RemoteOperatorEndpoint(srv.operator_id, srv.base_url, tok, srv.attest_pk))

    # 2. Start Mastercoin-Qt local shielded wallet proxy
    proxy_tok = "stack-qt-proxy-token"
    proxy = MastercoinQtProxy("MastercoinQt-FullStack", b"fullstack-issuer-seed", auth_token=proxy_tok)
    proxy.start()

    try:
        client = QtProxyClient(proxy.base_url, proxy_tok)
        wallet_info = client.request("GET", "/wallet/info")

        # 3. Create & grant Managed Smart Property (MUSD = property 202) + freeze check via Qt proxy
        client.request(
            "POST",
            "/wallet/property/create",
            {"property_id": 202, "name": "MasterUSD", "ticker": "MUSD", "managed": True, "max_supply": 100_000_000_000},
        )
        grant_res = client.request("POST", "/wallet/property/grant", {"property_id": 202, "amount": 50_000_000_000})
        freeze_res = client.request(
            "POST",
            "/wallet/property/freeze",
            {"property_id": 202, "target_address": "1FrozenTestAddr", "frozen": True},
        )

        # 4. Blinded Atomic Shielded DEX Swap (OMNI=1 <-> MUSD=202) with 1,229B Hybrid PQ envelopes
        alice = ShieldedWallet("Alice", b"stack-alice")
        alice_pq = pq_kem.derive_hybrid_pq_keypair(b"stack-alice")
        alice_addr = HybridShieldedAddress(alice.address.spend_pk, alice_pq.public_key())

        bob = ShieldedWallet("Bob", b"stack-bob")
        bob_pq = pq_kem.derive_hybrid_pq_keypair(b"stack-bob")
        bob_addr = HybridShieldedAddress(bob.address.spend_pk, bob_pq.public_key())

        pool_id = b"\xAA" * 32
        allowed_assets = [1, 202]
        a_c, a_p, _, a_env = derive_stealth_output_pq(alice_addr, 10_000_000_000, 1, b"omni-in")
        b_c, b_p, _, b_env = derive_stealth_output_pq(bob_addr, 30_000_000_000, 202, b"musd-in")
        pool_notes: List[Tuple[bytes, bytes]] = [
            (crypto.point_to_bytes(a_c), crypto.point_to_bytes(a_p)),
            (crypto.point_to_bytes(b_c), crypto.point_to_bytes(b_p)),
        ]
        for i in range(14):
            pool_notes.append(
                (
                    crypto.point_to_bytes(crypto.pedersen_commit(1000 + i, i + 9)),
                    crypto.point_to_bytes(crypto.mul_G(i + 55)),
                )
            )
        dec_a = try_decrypt_envelope_pq(alice_pq, alice.spend_pk_pt, a_c, a_p, a_env)
        dec_b = try_decrypt_envelope_pq(bob_pq, bob.spend_pk_pt, b_c, b_p, b_env)
        assert dec_a and dec_b

        relay = ShieldedDEXRelay(decoy_ring_size=8)
        relay.post_intent(
            SwapIntent(
                intent_id=hashlib.sha256(b"s-a").digest(),
                party_name="Alice",
                sell_asset=1, sell_amount=10_000_000_000,
                buy_asset=202, buy_amount=30_000_000_000,
                receive_address=alice_addr, change_address=alice_addr,
                note_index=0, note_amount=dec_a[0], note_blinding=dec_a[2],
                note_sk=(alice.spend_sk + dec_a[4]) % crypto.N,
            )
        )
        relay.post_intent(
            SwapIntent(
                intent_id=hashlib.sha256(b"s-b").digest(),
                party_name="Bob",
                sell_asset=202, sell_amount=30_000_000_000,
                buy_asset=1, buy_amount=10_000_000_000,
                receive_address=bob_addr, change_address=bob_addr,
                note_index=1, note_amount=dec_b[0], note_blinding=dec_b[2],
                note_sk=(bob.spend_sk + dec_b[4]) % crypto.N,
            )
        )
        matched = relay.match_and_build_blinded_swap(pool_id, allowed_assets, pool_notes)
        assert matched is not None
        dex_ok, _ = rust_verify_m2(pool_id, allowed_assets, pool_notes, matched.tx_bytes)
        assert dex_ok
        for c_b, _, p_b, _ in matched.parsed.outputs:
            pool_notes.append((c_b, p_b))

        # 5. Depth-32 Merkle Root & Inclusion Proof parity (Rust == Python)
        py_tree = IncrementalMerkleTree()
        for c_b, p_b in pool_notes:
            py_tree.append(hash_note_leaf(c_b, p_b))
        py_root = py_tree.root()
        rs_root = rust_merkle_root(pool_notes)
        assert py_root == rs_root
        rs_proof = rust_merkle_prove(pool_notes, index=len(pool_notes) - 1)
        py_proof_obj = MerkleProof(
            index=rs_proof["index"],
            siblings=[bytes.fromhex(s) for s in rs_proof["siblings"]],
        )
        assert verify_merkle_proof(bytes.fromhex(rs_proof["leaf"]), py_proof_obj, py_root)

        # 6. Savings/Guardian Vault clawback + Oracle-Attested CFD settlement
        guardian = ShieldedWallet("Guardian", b"stack-guardian")
        guardian_pq = pq_kem.derive_hybrid_pq_keypair(b"stack-guardian")
        guardian_addr = HybridShieldedAddress(guardian.address.spend_pk, guardian_pq.public_key())

        vault_eng = SavingsVaultEngine(initial_epoch=1)
        v_pol = VaultPolicy(
            vault_id=hashlib.sha256(b"stack-vault").digest(),
            asset_id=1,
            owner_spend_pk=alice.address.spend_pk,
            guardian_pk=guardian.address.spend_pk,
            delay_epochs=2,
            epoch_limit=5_000_000_000,
        )
        vault_eng.create_vault(v_pol, 20_000_000_000)
        claw_sig = crypto.prove_schnorr(
            guardian.spend_sk,
            vault_eng.clawback_auth_context(v_pol, guardian_addr.spend_pk, 1),
        )
        recovered_amt, _ = vault_eng.guardian_clawback(v_pol.vault_id, guardian_addr, claw_sig)

        oracle = OracleFeed("BTCUSD", b"stack-oracle")
        cfd_eng = ShieldedCFDEngine(initial_epoch=10)
        cid = hashlib.sha256(b"stack-cfd").digest()
        cfd_eng.open_contract(
            CFDContractSpec(
                contract_id=cid, asset_id=202,
                collateral_long=10_000_000_000, collateral_short=10_000_000_000,
                strike_price_e8=100_000_00000000, expiry_epoch=10, timeout_epoch=20,
                oracle_pk=oracle.oracle_pk, long_address=alice_addr, short_address=bob_addr,
            )
        )
        (pay_l, pay_s), _ = cfd_eng.settle_with_oracle(oracle.sign_price(cid, 10, 120_000_00000000))

        # 7. Halt 1 of 3 operators -> collect 2-of-3 quorum 40B L1 OP_RETURN checkpoint -> verify in Qt proxy
        op_servers[2].stop()
        coord = QuorumCoordinator(op_endpoints, quorum=2, timeout_sec=1.5)
        cp, op_errs = coord.collect_checkpoint(pool_id, epoch=1, state_root=rs_root)
        proxy.l1_verifier.ingest_decoded_tx(
            {"txid": "cc" * 32, "vout": [{"n": 0, "scriptPubKey": {"hex": build_opreturn_script(cp).hex()}}]},
            block_height=300_000,
        )
        cp_verify = client.request(
            "POST",
            "/wallet/checkpoint/verify",
            {
                "pool_id": pool_id.hex(),
                "epoch": 1,
                "state_root": rs_root.hex(),
                "attestations": cp.attestations,
                "operator_pubkeys": {ep.operator_id: ep.attest_pk.hex() for ep in op_endpoints},
                "quorum": 2,
            },
        )

        return {
            "ok": True,
            "qt_proxy_mlkem768_ek_bytes": wallet_info["mlkem768_ek_bytes"],
            "smart_property_musd_supply": grant_res["circulating_supply"],
            "issuer_freeze_blocks_target": not freeze_res["can_pegout"],
            "dex_blinded_swap_bytes": len(matched.tx_bytes),
            "merkle_root_rust_eq_python": py_root == rs_root,
            "merkle_root_hex": rs_root.hex(),
            "vault_guardian_clawback_recovered": recovered_amt,
            "cfd_payout_long_short": [pay_l, pay_s],
            "operators_halted": len(op_errs),
            "quorum_checkpoint_verified": cp_verify["ok"],
            "l1_opreturn_bytes": len(bytes.fromhex(cp_verify["opreturn_hex"])),
        }
    finally:
        proxy.stop()
        for srv in op_servers:
            try:
                srv.stop()
            except Exception:
                pass


if __name__ == "__main__":
    print(json.dumps(run_full_stack_demo(), indent=2))
