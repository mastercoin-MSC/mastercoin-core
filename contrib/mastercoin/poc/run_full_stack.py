"""One-Command Full-Stack Mastercoin Privacy & Whitepaper Demo Runner (Milestone 7).

Run with:
    python3 -m contrib.mastercoin.poc.run_full_stack

Exercises the complete Mastercoin L2 privacy + whitepaper stack end-to-end,
with every step flowing through the shared state of one
`MultiAssetShieldedPool` and the unified `MastercoinQtProxy` HTTP API:

  1. 3 isolated OperatorSignerServer HTTP daemons (with 1-of-3 halt resilience)
  2. MastercoinQtProxy unified localhost REST API (Hybrid PQ ML-KEM-768 +
     X25519) backed by the shared MultiAssetShieldedPool
  3. Managed Smart Property (MUSD) creation, a Schnorr-signed Grant *to a
     recipient* whose note lands in the pool, and an Issuer Freeze that the
     registry's peg-out gate (`can_pegout`) enforces
  4. Blinded Atomic Shielded DEX Swap (OMNI <-> MUSD) via ShieldedDEXRelay +
     Rust prove-m2/verify-m2, spending the very note granted in step 3
     (with change) against a pool peg-in note
  5. Merkle root & inclusion proof served by the proxy's own
     /wallet/merkle/* routes over the pool note tree, cross-checked against
     the Rust `merkle-prove` CLI
  6. Savings Vault withdrawal finalized *through the proxy* so the pool
     consumes the escrow nullifier and verifies the Bulletproof range
     proof, a Guardian Clawback through the proxy, and an Oracle-Attested
     CFD (+20% price move) opened & settled through the proxy CFD routes
  7. 48-byte L1 OP_RETURN checkpoint of `pool.compute_state_root()`:
     quorum-collected, anchored on a (fake) L1 chain, ingested through the
     proxy's /wallet/checkpoint/scan route, verified through
     /wallet/checkpoint/verify, and a conflicting anchor for the same
     (pool, epoch) is rejected with an equivocation error on the next scan
"""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
from typing import Any, Dict, List, Tuple

from . import crypto, pq_kem
from .cfd import OracleFeed
from .dex_relay import (
    ShieldedDEXRelay,
    SwapIntent,
    rust_merkle_root,
    rust_verify_m2,
)
from .l1_anchor import build_opreturn_script
from .m2 import MerkleProof, verify_merkle_proof
from .operator_node import (
    OperatorSignerServer,
    QuorumCoordinator,
    RemoteOperatorEndpoint,
)
from .qt_proxy import MastercoinQtProxy, QtProxyClient
from .v2 import (
    HybridPQEnvelope,
    HybridShieldedAddress,
    MultiAssetShieldedPool,
    PoolCheckpoint,
    default_rust_bin,
    try_decrypt_envelope_pq,
)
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


class _FakeChainRPC:
    """Minimal OmniRPC-shaped fake L1 chain for the checkpoint step.

    Serves getblockcount / getblockhash / getblock (verbosity 2) over a
    mutable list of blocks, each block a list of decoded transactions, so
    the demo can append anchor transactions and let the proxy's
    /wallet/checkpoint/scan route ingest them via L1AnchorVerifier.
    """

    def __init__(self, blocks: List[List[Dict[str, Any]]]) -> None:
        self.blocks = blocks

    def call(self, method: str, *params: Any) -> Any:
        if method == "getblockcount":
            return len(self.blocks) - 1
        if method == "getblockhash":
            return f"hash{params[0]}"
        if method == "getblock":
            height = int(str(params[0]).removeprefix("hash"))
            return {"tx": self.blocks[height]}
        raise ValueError(f"unexpected RPC {method}")


def _anchor_tx(checkpoint: PoolCheckpoint, txid: str) -> Dict[str, Any]:
    return {
        "txid": txid,
        "vout": [
            {"n": 0, "scriptPubKey": {"hex": build_opreturn_script(checkpoint).hex()}}
        ],
    }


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

    # Wallets used across the demo
    alice = ShieldedWallet("Alice", b"stack-alice")
    alice_pq = pq_kem.derive_hybrid_pq_keypair(b"stack-alice")
    alice_addr = HybridShieldedAddress(alice.address.spend_pk, alice_pq.public_key())

    bob = ShieldedWallet("Bob", b"stack-bob")
    bob_pq = pq_kem.derive_hybrid_pq_keypair(b"stack-bob")
    bob_addr = HybridShieldedAddress(bob.address.spend_pk, bob_pq.public_key())

    guardian = ShieldedWallet("Guardian", b"stack-guardian")

    # 2. Shared shielded pool + Mastercoin-Qt proxy backed by it, with a
    # fake L1 chain attached for the checkpoint scan route.
    pool_id = b"\xAA" * 32
    allowed_assets = [1, 202]
    pool = MultiAssetShieldedPool(
        pool_id=pool_id, allowed_assets=allowed_assets, operators=[], quorum=2
    )
    chain_blocks: List[List[Dict[str, Any]]] = [[], []]
    fake_rpc = _FakeChainRPC(chain_blocks)

    proxy_tok = "stack-qt-proxy-token"
    proxy = MastercoinQtProxy(
        "MastercoinQt-FullStack",
        b"fullstack-issuer-seed",
        auth_token=proxy_tok,
        pool=pool,
        l1_rpc=fake_rpc,  # type: ignore[arg-type]
    )
    proxy.start()

    try:
        client = QtProxyClient(proxy.base_url, proxy_tok)
        wallet_info = client.request("GET", "/wallet/info")

        # 3. Create Managed Smart Property (MUSD = property 202), grant
        # 500 MUSD *to Bob* (the note is inserted into the pool), and
        # freeze an L1 address; the registry peg-out gate enforces it.
        client.request(
            "POST",
            "/wallet/property/create",
            {"property_id": 202, "name": "MasterUSD", "ticker": "MUSD", "managed": True, "max_supply": 100_000_000_000},
        )
        grant_res = client.request(
            "POST",
            "/wallet/property/grant",
            {
                "property_id": 202,
                "amount": 50_000_000_000,
                "recipient_spend_pk": bob_addr.spend_pk.hex(),
                "recipient_x25519_pk": bob_addr.pq_view_pk.x25519_pk.hex(),
                "recipient_mlkem768_ek": bob_addr.pq_view_pk.mlkem768_ek.hex(),
            },
        )
        bob_note_index = grant_res["merkle_index"]
        # Bob (and only Bob / his auditor) can decrypt the granted note
        # from the HTTP response alone: commitment + note_pk + envelope.
        bob_env = HybridPQEnvelope.deserialize(bytes.fromhex(grant_res["envelope"]))
        dec_b = try_decrypt_envelope_pq(
            bob_pq,
            bob.spend_pk_pt,
            crypto.bytes_to_point(bytes.fromhex(grant_res["commitment"])),
            crypto.bytes_to_point(bytes.fromhex(grant_res["note_pk"])),
            bob_env,
        )
        if dec_b is None or dec_b[0] != 50_000_000_000 or dec_b[1] != 202:
            raise RuntimeError("granted MUSD note does not decrypt for the recipient")
        freeze_res = client.request(
            "POST",
            "/wallet/property/freeze",
            {"property_id": 202, "target_address": "1FrozenTestAddr", "frozen": True},
        )
        if freeze_res["can_pegout"]:
            raise RuntimeError("issuer freeze did not block peg-out to the frozen address")

        # 4. Blinded Atomic Shielded DEX Swap (OMNI=1 <-> MUSD=202).
        # Alice pegs OMNI into the pool; Bob spends the granted MUSD note
        # itself (50_000_000_000 in, 30_000_000_000 sold, change back).
        alice_rec = pool.mint_pegin(1, alice_addr, 10_000_000_000, source="stack:omni-in")
        dec_a = try_decrypt_envelope_pq(
            alice_pq,
            alice.spend_pk_pt,
            crypto.bytes_to_point(alice_rec.commitment),
            crypto.bytes_to_point(alice_rec.note_pk),
            alice_rec.envelope,
        )
        if dec_a is None:
            raise RuntimeError("Alice peg-in note does not decrypt")

        ring: List[Tuple[bytes, bytes]] = list(pool.ring_bytes())
        for i in range(16 - len(ring)):
            ring.append(
                (
                    crypto.point_to_bytes(crypto.pedersen_commit(1000 + i, i + 9)),
                    crypto.point_to_bytes(crypto.mul_G(i + 55)),
                )
            )
        relay = ShieldedDEXRelay(decoy_ring_size=8)
        relay.post_intent(
            SwapIntent(
                intent_id=hashlib.sha256(b"s-a").digest(),
                party_name="Alice",
                sell_asset=1, sell_amount=10_000_000_000,
                buy_asset=202, buy_amount=30_000_000_000,
                receive_address=alice_addr, change_address=alice_addr,
                note_index=alice_rec.index, note_amount=dec_a[0], note_blinding=dec_a[2],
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
                note_index=bob_note_index, note_amount=dec_b[0], note_blinding=dec_b[2],
                note_sk=(bob.spend_sk + dec_b[4]) % crypto.N,
            )
        )
        matched = relay.match_and_build_blinded_swap(pool_id, allowed_assets, ring)
        if matched is None:
            raise RuntimeError("DEX relay failed to match the swap intents")
        dex_ok, _ = rust_verify_m2(pool_id, allowed_assets, ring, matched.tx_bytes)
        if not dex_ok:
            raise RuntimeError("Rust verify-m2 rejected the blinded swap")

        # 5. Merkle root & inclusion proof via the proxy's own routes over
        # the pool note tree, cross-checked against Rust merkle-prove.
        root_res = client.request("GET", "/wallet/merkle/root")
        if root_res["source"] != "pool" or root_res["count"] != len(pool.notes):
            raise RuntimeError("proxy Merkle root is not serving the pool note tree")
        py_root = pool.note_tree_root()
        if bytes.fromhex(root_res["root"]) != py_root:
            raise RuntimeError("proxy Merkle root != pool note tree root")
        rs_root = rust_merkle_root(pool.ring_bytes())
        if rs_root != py_root:
            raise RuntimeError("Rust merkle root != Python pool note tree root")
        proof_res = client.request("GET", f"/wallet/merkle/proof?index={bob_note_index}")
        proof_obj = MerkleProof(
            index=proof_res["index"],
            siblings=[bytes.fromhex(s) for s in proof_res["siblings"]],
        )
        if not verify_merkle_proof(bytes.fromhex(proof_res["leaf"]), proof_obj, py_root):
            raise RuntimeError("proxy Merkle proof does not verify")
        rs_proof = rust_merkle_prove(pool.ring_bytes(), index=bob_note_index)
        if rs_proof["siblings"] != proof_res["siblings"] or rs_proof["leaf"] != proof_res["leaf"]:
            raise RuntimeError("Rust merkle-prove disagrees with the proxy proof route")

        # 6. Vault withdrawal + guardian clawback and a CFD, all through
        # the proxy routes with the pool attached (pool settlement).
        vault1 = client.request(
            "POST",
            "/wallet/vault/create",
            {
                "label": "stack-vault",
                "asset_id": 1,
                "guardian_pk": guardian.address.spend_pk.hex(),
                "delay_epochs": 2,
                "epoch_limit": 5_000_000_000,
                "initial_amount": 20_000_000_000,
            },
        )
        nullifiers_before = len(pool.nullifiers)
        wd = client.request(
            "POST",
            "/wallet/vault/withdraw",
            {"vault_id": vault1["vault_id"], "amount": 5_000_000_000},
        )
        client.request("POST", "/wallet/epoch/advance", {"delta": 2})
        fin = client.request(
            "POST",
            "/wallet/vault/finalize",
            {"vault_id": vault1["vault_id"], "withdrawal_id": wd["withdrawal_id"]},
        )
        if not fin["ok"] or fin["reason"] != "withdrawal":
            raise RuntimeError("vault withdrawal did not finalize through the proxy")
        if len(pool.nullifiers) != nullifiers_before + 1:
            raise RuntimeError("vault finalization did not consume the escrow nullifier")

        vault2 = client.request(
            "POST",
            "/wallet/vault/create",
            {
                "label": "stack-vault-2",
                "asset_id": 1,
                "guardian_pk": guardian.address.spend_pk.hex(),
                "delay_epochs": 2,
                "epoch_limit": 5_000_000_000,
                "initial_amount": 20_000_000_000,
            },
        )
        rec2 = proxy.vault_engine.vaults[bytes.fromhex(vault2["vault_id"])]
        claw_ctx = proxy.vault_engine.clawback_auth_context(
            rec2.policy, proxy.pq_addr.spend_pk, proxy.vault_engine.current_epoch
        )
        claw_sig = crypto.prove_schnorr(guardian.spend_sk, claw_ctx)
        claw = client.request(
            "POST",
            "/wallet/vault/clawback",
            {"vault_id": vault2["vault_id"], "guardian_sig_hex": claw_sig.serialize().hex()},
        )
        if not claw["ok"]:
            raise RuntimeError("guardian clawback failed through the proxy")
        if len(pool.nullifiers) != nullifiers_before + 2:
            raise RuntimeError("guardian clawback did not consume the escrow nullifier")

        epoch_now = client.request("GET", "/wallet/info")["epoch"]
        oracle = OracleFeed("BTCUSD", b"stack-oracle")
        cfd_open = client.request(
            "POST",
            "/wallet/cfd/open",
            {
                "label": "stack-cfd",
                "asset_id": 202,
                "collateral_long": 10_000_000_000,
                "collateral_short": 10_000_000_000,
                "strike_price_e8": 100_000_00000000,
                "expiry_epoch": epoch_now,
                "timeout_epoch": epoch_now + 10,
                "oracle_pk": oracle.oracle_pk.hex(),
                "short_spend_pk": bob_addr.spend_pk.hex(),
                "short_x25519_pk": bob_addr.pq_view_pk.x25519_pk.hex(),
                "short_mlkem768_ek": bob_addr.pq_view_pk.mlkem768_ek.hex(),
            },
        )
        att = oracle.sign_price(bytes.fromhex(cfd_open["contract_id"]), epoch_now, 120_000_00000000)
        cfd_settled = client.request(
            "POST",
            "/wallet/cfd/settle",
            {
                "contract_id": cfd_open["contract_id"],
                "epoch": epoch_now,
                "price_e8": 120_000_00000000,
                "oracle_sig_hex": att.signature.serialize().hex(),
            },
        )
        if not cfd_settled["ok"]:
            raise RuntimeError("CFD did not settle through the proxy")

        # 7. Quorum checkpoint of the pool state root: halt 1 of 3
        # operators, collect 2-of-3, anchor on the fake L1 chain, ingest
        # via the proxy scan route, verify, then confirm a conflicting
        # anchor for the same (pool, epoch) trips equivocation detection.
        op_servers[2].stop()
        state_root = pool.compute_state_root()
        coord = QuorumCoordinator(op_endpoints, quorum=2, timeout_sec=1.5)
        cp, op_errs = coord.collect_checkpoint(pool_id, epoch=1, state_root=state_root)
        chain_blocks.append([_anchor_tx(cp, "cc" * 32)])
        scan = client.request("POST", "/wallet/checkpoint/scan", {})
        if not scan["ok"] or scan["anchors_found"] < 1:
            raise RuntimeError("checkpoint scan route did not ingest the L1 anchor")
        cp_verify = client.request(
            "POST",
            "/wallet/checkpoint/verify",
            {
                "pool_id": pool_id.hex(),
                "epoch": 1,
                "state_root": state_root.hex(),
                "attestations": cp.attestations,
                "operator_pubkeys": {ep.operator_id: ep.attest_pk.hex() for ep in op_endpoints},
                "quorum": 2,
            },
        )
        if not cp_verify["ok"]:
            raise RuntimeError("quorum checkpoint did not verify against the L1 anchor")

        evil_cp = PoolCheckpoint(
            pool_id=pool_id,
            epoch=1,
            state_root=hashlib.sha256(b"conflicting-root").digest(),
            attestations={},
        )
        chain_blocks.append([_anchor_tx(evil_cp, "ee" * 32)])
        equivocation_detected = False
        try:
            client.request("POST", "/wallet/checkpoint/scan", {})
        except RuntimeError as exc:
            equivocation_detected = "equivocation" in str(exc).lower()
        if not equivocation_detected:
            raise RuntimeError("conflicting L1 anchor did not trip equivocation detection")

        return {
            "ok": True,
            "qt_proxy_mlkem768_ek_bytes": wallet_info["mlkem768_ek_bytes"],
            "smart_property_musd_supply": grant_res["circulating_supply"],
            "grant_note_decrypts_for_recipient": True,
            "issuer_freeze_blocks_target": not freeze_res["can_pegout"],
            "dex_blinded_swap_bytes": len(matched.tx_bytes),
            "merkle_root_rust_eq_python": rs_root == py_root,
            "merkle_proof_verified_via_proxy": True,
            "vault_withdrawal_reason": fin["reason"],
            "vault_pool_nullifiers_consumed": len(pool.nullifiers) - nullifiers_before,
            "vault_guardian_clawback_recovered": claw["recovered"],
            "cfd_payout_long_short": [cfd_settled["payout_long"], cfd_settled["payout_short"]],
            "operators_halted": len(op_errs),
            "checkpoint_scan_anchors_found": scan["anchors_found"],
            "quorum_checkpoint_verified": cp_verify["ok"],
            "equivocation_detected": equivocation_detected,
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
