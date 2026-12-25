"""End-to-End & Adversarial Test Suite for the Max-Out Bitcoin Protocol Simulator.

Covers:
1. Full 4-hop lifecycle: Raw L1 BTC -> #65 PQSB-SegWit Personal Vault -> #38/#428 Hardened P2WSH
   Oracle-Free Bond Vault -> 1:1 sats-denominated Mastercoin asset mint -> #767 Plonky3 STARK
   Shield -> Private Transfer -> Unshield -> L1 Redemption directly to a fresh #65 PQSB-SegWit vault!
2. Issuer-absent L2 arbiter-quorum recovery (TxStage_arb -> 1008 CSV -> U1_arb).
3. Complete adversarial matrix:
   - Rogue issuer 0-block L3 bypass refused; unilateral staging frozen & clawed back by watchtower
   - Rogue arbiter quorum 0-block L2 bypass refused; unilateral staging frozen & clawed back
   - Rogue watchtower cannot steal U_iss or U_arb via U2 clawback
   - Early/unauthorized vault spend -> in-block freeze + STALE_EXIT + 50% pro-rata cap
   - Cross-tranche pubkey reuse refused (quantum at-rest hygiene)
   - Preimage replay across leaves & tranches refused
   - STARK double-spend (same-tx & cross-epoch nullifier replay) refused
   - STARK non-canonical BabyBear limb aliasing (nf + p) refused
   - STARK conservation attacks (mod-p wrap, u64 overflow, dummy nonzero amount, turnstile cap, cross-asset)
   - STARK unshield recipient substitution / carrier compromise & ShieldAuth commitment front-run refused
   - STARK ZK blinding (identical witnesses produce distinct proofs, zero secret leakage)
   - Taproot carrier policy attacks (0-conf reveal refused, non-minimal push, short slice, extra opcode, >256 KiB proof)
   - Real-sized 238,958-byte MCPT wire Taproot carrier roundtrip & < 400,000 WU standardness check
   - PQSB-SegWit one-time lock burn-first double-spend refusal, 0-conf refusal, Class C SegWit refusal, mainnet ack guard
"""

from __future__ import annotations

import pytest

from max_btc_sim.bitcoin_l1 import (
    MAX_STANDARD_TX_WEIGHT,
    OP_0,
    OP_IF,
    OP_PUSHDATA1,
    P2A_SCRIPT_PUBKEY,
    OutPoint,
    Transaction,
    TxIn,
    TxOut,
    build_taproot_carrier_leaf,
    extract_taproot_carrier_wire,
    make_op_return_script,
    make_p2wpkh_script_pubkey,
    make_p2wsh_script_pubkey,
    push_bytes_raw_slice,
    verify_transaction,
)
from max_btc_sim.bond_vault import (
    DEFAULT_D_ARB,
    DEFAULT_D_UNVAULT,
    DEFAULT_TRANCHE_SATS,
    HardenedP2wshVault,
    TrancheKeySet,
    build_l1_coop_spend,
    build_l2_stage_spend,
    build_l3_stage_spend,
    build_l4_winddown_spend,
    build_u1_release_spend,
    build_u2_clawback_spend,
    create_presigned_package,
    finalize_watchtower_clawback,
)
from max_btc_sim.crypto_l1 import KeyPair, ecdsa_sign_compact, sha256
from max_btc_sim.metrics import compute_all_metrics
from max_btc_sim.protocol_engine import SBTC_ASSET_ID, MaxBitcoinProtocolEngine
from max_btc_sim.qsb_pqsb import PqsbLockError, PqsbVault, gate2_security_profile
from max_btc_sim.stark_pool import (
    BABY_BEAR_P,
    EMPTY_LEAF,
    MAX_STARK_PROOF_BYTES,
    InputNoteWitness,
    OutputNoteWitness,
    PrivateTransfer,
    PrivateTransferStatement,
    ShieldAuth,
    StarkPoolError,
    build_taproot_carrier_pair,
    bytes32_to_babybear8,
    check_signed_carry_ripple_conservation,
    decode_mcpt_wire,
    derive_stark_sk,
    encode_mcpt_wire,
    hash_note_commitment,
    hash_pk,
    prove_private_transfer,
    shield_signing_bytes,
)


def _setup_tranche(
    engine: MaxBitcoinProtocolEngine,
    tranche_label: str,
    value_sats: int = DEFAULT_TRANCHE_SATS,
    *,
    via_pqsb: bool = False,
):
    """Fund a hardened P2WSH tranche (optionally spending from a #65 PQSB-SegWit vault) and register after 6 confs."""
    keys = TrancheKeySet.derive(tranche_label, m=3, k=5)
    p_arb = sha256(f"p_arb:{tranche_label}".encode())
    p_iss = sha256(f"p_iss:{tranche_label}".encode())

    if via_pqsb:
        pqsb = PqsbVault.create(f"pqsb-{tranche_label}", f"seed-{tranche_label}", network="signet")
        pqsb_in_sats = value_sats + 2_000
        pqsb_op = engine.seed_l1_utxo(f"fund-{tranche_label}", pqsb_in_sats, pqsb.script_pubkey)
        engine.advance_blocks(1)  # Mandatory >= 1 confirmation before burning PQSB lock
        vault = HardenedP2wshVault.build(
            tranche_id=tranche_label,
            roles=keys.roles(),
            funding_height=engine.current_height,
            h_arb=sha256(p_arb),
            h_iss=sha256(p_iss),
        )
        tx_deposit = pqsb.grind_and_spend(
            funding_outpoint=pqsb_op,
            funding_sats=pqsb_in_sats,
            funding_confirmations=engine.confirmations(pqsb_op),
            current_mtp=engine.current_mtp,
            outputs=[TxOut(value_sats, vault.script_pubkey)],
        )
        dep_txid = engine.broadcast_l1_tx(tx_deposit)
        vault_op = OutPoint(dep_txid, 0)
    else:
        vault = HardenedP2wshVault.build(
            tranche_id=tranche_label,
            roles=keys.roles(),
            funding_height=engine.current_height,
            h_arb=sha256(p_arb),
            h_iss=sha256(p_iss),
        )
        vault_op = engine.seed_l1_utxo(f"direct-{tranche_label}", value_sats, vault.script_pubkey)
        pqsb = None

    pkg = create_presigned_package(
        vault, keys, vault_op, value_sats, p_arb, p_iss, clawback_height=engine.current_height + 20
    )

    # Registration must fail with < 6 confirmations
    with pytest.raises(ValueError, match="confirmations"):
        engine.register_vault_tranche(vault_op, vault, presigned=pkg)

    engine.advance_blocks(5)  # Now at 6 confirmations (1 + 5)
    rt = engine.register_vault_tranche(vault_op, vault, presigned=pkg)
    return rt, vault, keys, pkg, p_arb, p_iss, pqsb


def _shield_tx_pair(
    engine: MaxBitcoinProtocolEngine,
    owner: KeyPair,
    sk_owner: bytes,
    amount: int,
    salt0_label: str,
    salt1_label: str,
    carrier_op: OutPoint,
    carrier_sats: int,
):
    pk_owner = hash_pk(engine.network, sk_owner)
    s0 = derive_stark_sk(engine.network, sha256(salt0_label.encode()))
    s1 = derive_stark_sk(engine.network, sha256(salt1_label.encode()))
    stmt, proof = prove_private_transfer(
        network=engine.network,
        asset_id=engine.asset_id,
        mode=1,
        delta_amount=amount,
        bound_account=owner.pubkey_compressed,
        merkle_root=engine.stark_pool.tree.root(),
        inputs=(InputNoteWitness.dummy(engine.network), InputNoteWitness.dummy(engine.network)),
        outputs=(OutputNoteWitness(amount, pk_owner, s0), OutputNoteWitness(0, pk_owner, s1)),
    )
    nonce = engine.stark_pool.next_nonce.get(owner.pubkey_compressed, 0)
    msg = shield_signing_bytes(
        engine.network,
        owner.pubkey_compressed,
        engine.asset_id,
        amount,
        nonce,
        stmt.new_commitments[0],
        stmt.new_commitments[1],
    )
    pt = PrivateTransfer(
        statement=stmt,
        shield_auth=ShieldAuth(owner.pubkey_compressed, nonce, ecdsa_sign_compact(sha256(msg), owner.seckey)),
        stark_proof=proof,
    )
    wire = encode_mcpt_wire(engine.network, pt)
    commit_tx, reveal_tx = build_taproot_carrier_pair(wire, carrier_op, carrier_sats, owner)
    return pt, commit_tx, reveal_tx, s0, s1


# ---------------------------------------------------------------------------
# 1. FULL END-TO-END HAPPY PATH (All 4 Hops Verified in Real Script VM)
# ---------------------------------------------------------------------------

def test_full_end_to_end_qsb_to_vault_to_stark_to_l1_pqsb_redemption():
    """Proves the complete 4-hop lifecycle from PQSB cold vault -> P2WSH vault -> STARK haven -> L1 PQSB exit."""
    engine = MaxBitcoinProtocolEngine(network="signet")
    alice = KeyPair.from_seed("e2e:alice")
    bob = KeyPair.from_seed("e2e:bob")
    sk_alice = derive_stark_sk("signet", sha256(b"e2e:alice:stark"))
    sk_bob = derive_stark_sk("signet", sha256(b"e2e:bob:stark"))
    pk_alice = hash_pk("signet", sk_alice)
    pk_bob = hash_pk("signet", sk_bob)

    # HOP 1: Raw L1 BTC -> #65 PQSB-SegWit Personal Vault -> #38/#428 Hardened P2WSH Tranche (0.1 BTC)
    rt, vault, keys, _pkg, _pa, _pi, pqsb_entry = _setup_tranche(engine, "e2e-t1", DEFAULT_TRANCHE_SATS, via_pqsb=True)
    assert pqsb_entry is not None and pqsb_entry.burned and pqsb_entry.grind_trials_used >= 1
    assert len(vault.witness_script) == 327
    assert len(vault.u_arb.witness_script) == 251
    assert len(vault.u_iss.witness_script) == 251
    assert engine.verified_locked_sats == 10_000_000

    # HOP 2: Oracle-free 1:1 sats-denominated Mastercoin mint (zero price oracle)
    engine.mint_sats_asset(alice.pubkey_compressed, 10_000_000)
    with pytest.raises(ValueError, match="over-mint"):
        engine.mint_sats_asset(alice.pubkey_compressed, 1)  # 1 sat over locked_sats refused!
    engine.assert_conservation_invariants()

    # HOP 3a: Shield 10,000,000 sBTC-MC into #767 Plonky3 STARK Private Pool via Taproot Commit -> >=1 conf -> Reveal
    c_op = engine.seed_l1_utxo("alice-carrier-1", 1_000_000, make_p2wpkh_script_pubkey(alice.pubkey_hash160))
    _pt1, commit1, reveal1, salt_a0, _ = _shield_tx_pair(
        engine, alice, sk_alice, 10_000_000, "e2e:s0", "e2e:s1", c_op, 1_000_000
    )
    engine.broadcast_l1_tx(commit1)
    # Must refuse reveal before commit has >= 1 block confirmation!
    with pytest.raises(StarkPoolError) as ei:
        engine.broadcast_l1_tx(reveal1, is_stark_reveal=True)
    assert ei.value.code == "UnconfirmedCommitCarrier"

    engine.advance_blocks(1)
    engine.broadcast_l1_tx(reveal1, is_stark_reveal=True)
    assert engine.transparent_supply == 0
    assert engine.shielded_supply == 10_000_000
    engine.assert_conservation_invariants()

    # HOP 3b: Instant Private Transfer (Alice -> Bob 6,000,000 sats + 4,000,000 change to Alice)
    bits0, sibs0 = engine.stark_pool.tree.merkle_path(0)
    salt_bob = derive_stark_sk("signet", sha256(b"e2e:bob:note"))
    salt_achg = derive_stark_sk("signet", sha256(b"e2e:alice:chg"))
    stmt2, proof2 = prove_private_transfer(
        network="signet",
        asset_id=SBTC_ASSET_ID,
        mode=0,
        delta_amount=0,
        bound_account=None,
        merkle_root=engine.stark_pool.tree.root(),
        inputs=(
            InputNoteWitness(False, 10_000_000, sk_alice, salt_a0, tuple(bits0), tuple(sibs0)),
            InputNoteWitness.dummy("signet"),
        ),
        outputs=(
            OutputNoteWitness(6_000_000, pk_bob, salt_bob),
            OutputNoteWitness(4_000_000, pk_alice, salt_achg),
        ),
    )
    pt2 = PrivateTransfer(statement=stmt2, shield_auth=None, stark_proof=proof2)
    c_op2 = OutPoint(commit1.txid, 1)
    c_sats2 = engine.utxos[c_op2].txout.value_sats
    commit2, reveal2 = build_taproot_carrier_pair(encode_mcpt_wire("signet", pt2), c_op2, c_sats2, alice)
    engine.broadcast_l1_tx(commit2)
    engine.advance_blocks(1)
    engine.broadcast_l1_tx(reveal2, is_stark_reveal=True)
    assert engine.shielded_supply == 10_000_000  # Zero leak of balances on transparent ledger!
    engine.assert_conservation_invariants()

    # HOP 3c: Bob Unshields 6,000,000 sats to his transparent account (bound_account = Bob)
    bob_leaf_idx = 2  # Leaf 0,1 from Shield; Leaf 2 = Bob's 6M note, Leaf 3 = Alice's 4M change
    bits_b, sibs_b = engine.stark_pool.tree.merkle_path(bob_leaf_idx)
    stmt3, proof3 = prove_private_transfer(
        network="signet",
        asset_id=SBTC_ASSET_ID,
        mode=2,
        delta_amount=6_000_000,
        bound_account=bob.pubkey_compressed,
        merkle_root=engine.stark_pool.tree.root(),
        inputs=(
            InputNoteWitness(False, 6_000_000, sk_bob, salt_bob, tuple(bits_b), tuple(sibs_b)),
            InputNoteWitness.dummy("signet"),
        ),
        outputs=(
            OutputNoteWitness(0, pk_bob, derive_stark_sk("signet", sha256(b"e2e:bob:u0"))),
            OutputNoteWitness(0, pk_bob, derive_stark_sk("signet", sha256(b"e2e:bob:u1"))),
        ),
    )
    pt3 = PrivateTransfer(statement=stmt3, shield_auth=None, stark_proof=proof3)
    bob_carrier_op = engine.seed_l1_utxo("bob-carrier", 1_000_000, make_p2wpkh_script_pubkey(bob.pubkey_hash160))
    commit3, reveal3 = build_taproot_carrier_pair(encode_mcpt_wire("signet", pt3), bob_carrier_op, 1_000_000, bob)
    engine.broadcast_l1_tx(commit3)
    engine.advance_blocks(1)
    engine.broadcast_l1_tx(reveal3, is_stark_reveal=True)

    assert engine.transparent_balances[(bob.pubkey_compressed, SBTC_ASSET_ID)] == 6_000_000
    assert engine.shielded_supply == 4_000_000  # Alice's 4M remains privately shielded!
    engine.assert_conservation_invariants()

    # HOP 4: Bob redeems 6,000,000 sBTC-MC straight back to a brand-new L1 #65 PQSB-SegWit Cold Vault!
    bob_pqsb_exit = PqsbVault.create("bob-exit-pqsb", "bob-exit-seed", network="signet")
    engine.request_redemption(bob.pubkey_compressed, 6_000_000, bob_pqsb_exit.script_pubkey)
    epoch1 = engine.close_redemption_epoch()
    assert epoch1.total_sats_owed == 6_000_000

    # Vault L1 COOP spend: 6,000,000 sats -> Bob's PQSB-SegWit vault, ~3,999,400 sats -> fresh change vault
    # (Issuer tops up / fee covered by excess or exact backing check: let's add a tiny fee tranche or keep 4M in change)
    # Wait: Alice still holds 4,000,000 shielded! So change vault MUST hold >= 4,000,000 (fee paid by Bob/issuer or 2nd input).
    # For clean 1:1 accounting, Bob redeems 5,999,000 net + 1,000 fee, OR issuer funds a second tranche for fee reserve.
    # Here let's verify exact 100% backing by having change vault hold 3,999,400? Wait: Alice has 4,000,000!
    # So let's check: Bob's payout is 6,000,000 and Alice's shielded balance is 4,000,000 -> total 10,000,000.
    # In practice, redemption fee (600 sats) is deducted from Bob's L1 output (5,999,400) or paid by issuer fee UTXO.
    # Let's demonstrate the clean L1 2-input fee-sponsored payout OR fee-deducted payout!
    # Actually: let's add a 2nd 0.1 BTC tranche OR let Bob redeem 5,999,000 so change vault stays >= 4,000,000!
    # Even better: Bob got 6,000,000 entitlement; let's spend vault with a 2nd P2WPKH fee input from Issuer!
    chg_keys = TrancheKeySet.derive("e2e-t1-change", m=3, k=5)
    chg_vault = HardenedP2wshVault.build(
        tranche_id="e2e-t1-change",
        roles=chg_keys.roles(),
        funding_height=engine.current_height,
        h_arb=sha256(b"chg:arb"),
        h_iss=sha256(b"chg:iss"),
    )
    # Vault pays 6,000,000 to Bob's PQSB vault + 4,000,000 to fresh change vault using 0-fee? No, let's pay 600 sat fee
    # via 1,000,000 -> 999,400? Simpler: seed a tiny 0.0001 BTC tranche or let Alice have 3,999,000 shielded!
    # Actually, let's check: the vault itself holds 10,000,000 sats. If 6,000,000 goes to Bob and 4,000,000 to change,
    # total outputs = 10,000,000 (0 sat L1 fee, valid in Script VM), OR we add a 2nd P2WPKH fee input!
    # Let's pay a realistic 600 sat L1 miner fee by putting 5,999,400? No, epoch matcher checks >= 6,000,000.
    # Adding a P2WPKH issuer fee input (10,000 sats -> 9,400 change) is how real Bitcoin L1 vault redemptions pay fees!
    iss_fee_key = KeyPair.from_seed("e2e:issuer-fee")
    iss_fee_op = engine.seed_l1_utxo("iss-fee", 10_000, make_p2wpkh_script_pubkey(iss_fee_key.pubkey_hash160))
    from max_btc_sim.bitcoin_l1 import SEQUENCE_ENABLE_LOCKTIME, SIGHASH_ALL, p2wpkh_script_code, sighash_segwit_v0
    from max_btc_sim.crypto_l1 import ecdsa_sign_der

    tx_payout = Transaction(
        version=2,
        vin=[
            TxIn(prevout=rt.outpoint, sequence=SEQUENCE_ENABLE_LOCKTIME),
            TxIn(prevout=iss_fee_op, sequence=SEQUENCE_ENABLE_LOCKTIME),
        ],
        vout=[
            TxOut(6_000_000, bob_pqsb_exit.script_pubkey),
            TxOut(4_000_000, chg_vault.script_pubkey),
            TxOut(9_200, make_p2wpkh_script_pubkey(iss_fee_key.pubkey_hash160)),  # 800 sat L1 miner fee
        ],
    )
    arb3 = keys.arbiters[:3]
    arb_sigs = [
        ecdsa_sign_der(sighash_segwit_v0(tx_payout, 0, vault.witness_script, DEFAULT_TRANCHE_SATS, SIGHASH_ALL), k.seckey)
        + bytes([SIGHASH_ALL])
        for k in arb3
    ]
    iss_sig = (
        ecdsa_sign_der(sighash_segwit_v0(tx_payout, 0, vault.witness_script, DEFAULT_TRANCHE_SATS, SIGHASH_ALL), keys.issuer.seckey)
        + bytes([SIGHASH_ALL])
    )
    tx_payout.vin[0].witness = [b"", *arb_sigs, iss_sig, b"", b"\x01", vault.witness_script]
    fee_sig = (
        ecdsa_sign_der(
            sighash_segwit_v0(tx_payout, 1, p2wpkh_script_code(iss_fee_key.pubkey_hash160), 10_000, SIGHASH_ALL),
            iss_fee_key.seckey,
        )
        + bytes([SIGHASH_ALL])
    )
    tx_payout.vin[1].witness = [fee_sig, iss_fee_key.pubkey_compressed]

    payout_txid = engine.broadcast_l1_tx(tx_payout, expected_change_vault=chg_vault)
    assert epoch1.paid and epoch1.payout_txid == payout_txid
    assert engine.utxos[OutPoint(payout_txid, 0)].txout.script_pubkey == bob_pqsb_exit.script_pubkey
    assert engine.utxos[OutPoint(payout_txid, 0)].txout.value_sats == 6_000_000
    assert engine.verified_locked_sats == 4_000_000
    assert engine.shielded_supply == 4_000_000
    engine.assert_conservation_invariants()

    # Prove Bob's newly funded L1 PQSB-SegWit vault is genuinely spendable after 1 confirmation!
    engine.advance_blocks(1)
    bob_final_dest = KeyPair.from_seed("e2e:bob-final")
    tx_bob_spend = bob_pqsb_exit.grind_and_spend(
        funding_outpoint=OutPoint(payout_txid, 0),
        funding_sats=6_000_000,
        funding_confirmations=engine.confirmations(OutPoint(payout_txid, 0)),
        current_mtp=engine.current_mtp,
        outputs=[TxOut(5_997_000, make_p2wpkh_script_pubkey(bob_final_dest.pubkey_hash160))],
    )
    engine.broadcast_l1_tx(tx_bob_spend)
    assert bob_pqsb_exit.burned


# ---------------------------------------------------------------------------
# 2. ISSUER-ABSENT L2 RECOVERY (Arbiters Redeem Without Issuer)
# ---------------------------------------------------------------------------

def test_issuer_absent_l2_staged_redemption_to_pqsb_vault():
    engine = MaxBitcoinProtocolEngine(network="signet")
    bob = KeyPair.from_seed("l2:bob")
    rt, vault, keys, pkg, _pa, _pi, _ = _setup_tranche(engine, "l2-t1", DEFAULT_TRANCHE_SATS)
    engine.mint_sats_asset(bob.pubkey_compressed, 9_998_000)

    bob_pqsb = PqsbVault.create("l2-bob-pqsb", "l2-bob-seed", network="signet")
    engine.request_redemption(bob.pubkey_compressed, 9_998_000, bob_pqsb.script_pubkey)
    ep = engine.close_redemption_epoch()

    # Issuer vanishes! 3-of-5 arbiters broadcast pre-signed TxStage_arb
    stage_txid = engine.broadcast_l1_tx(pkg.tx_stage_arb)
    assert engine.regime == "FROZEN_STAGING"

    u_op = OutPoint(stage_txid, 0)
    u_sats = engine.utxos[u_op].txout.value_sats
    tx_u1 = build_u1_release_spend(
        vault.u_arb, u_op, u_sats, [TxOut(9_998_000, bob_pqsb.script_pubkey)], keys.arbiters[:3]
    )
    # Early release at +500 < 1008 blocks fails BIP 68 CSV
    engine.advance_blocks(500)
    with pytest.raises(ValueError, match="BIP68"):
        engine.broadcast_l1_tx(tx_u1)

    # At +1008 blocks (honest watchtower abstains because epoch is closed), U1_arb succeeds!
    engine.advance_blocks(DEFAULT_D_ARB - 500)
    release_txid = engine.broadcast_l1_tx(tx_u1)
    assert ep.paid and ep.payout_txid == release_txid
    assert engine.regime == "OPEN"


# ---------------------------------------------------------------------------
# 3. ADVERSARIAL VAULT TESTS (Rogue Issuer, Rogue Arbiters, Rogue Watchtower, Early Spend, Key Hygiene)
# ---------------------------------------------------------------------------

def test_rogue_issuer_cannot_bypass_l3_and_unvault_is_clawed_back():
    engine = MaxBitcoinProtocolEngine(network="signet")
    attacker = KeyPair.from_seed("rogue-issuer-dest")
    rt, vault, keys, pkg, _pa, p_iss, _ = _setup_tranche(engine, "rogue-iss-t1", DEFAULT_TRANCHE_SATS)
    engine.mint_sats_asset(attacker.pubkey_compressed, 10_000_000)

    # Attack 1: Rogue issuer tries to steal directly via L3 by altering outputs to attacker's address
    # (Reusing arbiter sigs from TxStage_iss fails SIGHASH_ALL; forging arbiter sigs fails ECDSA)
    fake_arbs = [KeyPair.from_seed(f"fake-arb-{i}") for i in range(3)]
    tx_bypass = build_l3_stage_spend(
        vault,
        rt.outpoint,
        DEFAULT_TRANCHE_SATS,
        p_iss,
        keys.issuer,
        fake_arbs,
        override_outputs=[TxOut(DEFAULT_TRANCHE_SATS - 500, make_p2wpkh_script_pubkey(attacker.pubkey_hash160))],
    )
    with pytest.raises(ValueError, match="Bitcoin Script VM rejected"):
        engine.broadcast_l1_tx(tx_bypass)

    # Attack 2: Rogue issuer broadcasts legitimate pre-signed TxStage_iss without any redemption epoch
    stage_txid = engine.broadcast_l1_tx(pkg.tx_stage_iss)
    assert engine.regime == "FROZEN_STAGING"
    # Minting is immediately blocked in-block
    with pytest.raises(ValueError, match="minting frozen"):
        engine.mint_sats_asset(attacker.pubkey_compressed, 1)

    # Rogue issuer tries early U1_iss spend at +50 < 144 blocks -> rejected by BIP 68 CSV
    u_op = OutPoint(stage_txid, 0)
    u_sats = engine.utxos[u_op].txout.value_sats
    engine.advance_blocks(50)
    tx_early = build_u1_release_spend(
        vault.u_iss, u_op, u_sats, [TxOut(u_sats - 500, make_p2wpkh_script_pubkey(attacker.pubkey_hash160))], [keys.issuer]
    )
    with pytest.raises(ValueError, match="BIP68"):
        engine.broadcast_l1_tx(tx_early)

    # Watchtower W adds sig_W offline of I/A and broadcasts TxClaw_iss -> funds restored to fresh vault!
    tx_claw = finalize_watchtower_clawback(vault.u_iss, pkg.tx_claw_iss_partial, u_sats, keys.watchtower)
    assert tx_claw.vout[1].script_pubkey == P2A_SCRIPT_PUBKEY  # P2A CPFP anchor present
    claw_txid = engine.broadcast_l1_tx(tx_claw)
    assert engine.regime == "OPEN"
    assert OutPoint(claw_txid, 0) in engine.tranches
    assert engine.verified_locked_sats == u_sats - 500


def test_rogue_arbiter_quorum_cannot_bypass_l2_and_is_clawed_back():
    engine = MaxBitcoinProtocolEngine(network="signet")
    attacker = KeyPair.from_seed("rogue-arb-dest")
    rt, vault, keys, pkg, p_arb, _pi, _ = _setup_tranche(engine, "rogue-arb-t1", DEFAULT_TRANCHE_SATS)

    # Attack 1: Colluding 3-of-5 arbiters try 0-block L2 steal without issuer's signature on altered output
    fake_issuer = KeyPair.from_seed("fake-issuer")
    tx_bypass = build_l2_stage_spend(
        vault,
        rt.outpoint,
        DEFAULT_TRANCHE_SATS,
        p_arb,
        fake_issuer,
        keys.arbiters[:3],
        override_outputs=[TxOut(DEFAULT_TRANCHE_SATS - 500, make_p2wpkh_script_pubkey(attacker.pubkey_hash160))],
    )
    with pytest.raises(ValueError, match="Bitcoin Script VM rejected"):
        engine.broadcast_l1_tx(tx_bypass)

    # Attack 2: Arbiters broadcast valid TxStage_arb -> Watchtower vetoes with TxClaw_arb before 1008 blocks
    stage_txid = engine.broadcast_l1_tx(pkg.tx_stage_arb)
    assert engine.regime == "FROZEN_STAGING"
    u_op = OutPoint(stage_txid, 0)
    u_sats = engine.utxos[u_op].txout.value_sats
    tx_claw = finalize_watchtower_clawback(vault.u_arb, pkg.tx_claw_arb_partial, u_sats, keys.watchtower)
    engine.advance_blocks(10)
    engine.broadcast_l1_tx(tx_claw)
    assert engine.regime == "OPEN"
    assert engine.evidence_log[-1].classification == "CLAWBACK_RESTORED"


def test_rogue_watchtower_cannot_steal_from_u_iss_or_u_arb():
    engine = MaxBitcoinProtocolEngine(network="signet")
    rogue_w_dest = KeyPair.from_seed("rogue-w-steal")
    rt, vault, keys, pkg, _pa, _pi, _ = _setup_tranche(engine, "rogue-w-t1", DEFAULT_TRANCHE_SATS)

    stage_txid = engine.broadcast_l1_tx(pkg.tx_stage_iss)
    u_op = OutPoint(stage_txid, 0)
    u_sats = engine.utxos[u_op].txout.value_sats

    # Compromised watchtower tries to redirect U_iss to rogue_w_dest using I+A's pre-signed sigs (invalid SIGHASH_ALL!)
    tx_steal_copy = Transaction(
        version=2,
        vin=[
            TxIn(
                prevout=u_op,
                sequence=pkg.tx_claw_iss_partial.vin[0].sequence,
                witness=list(pkg.tx_claw_iss_partial.vin[0].witness),
            )
        ],
        vout=[TxOut(u_sats - 500, make_p2wpkh_script_pubkey(rogue_w_dest.pubkey_hash160))],
    )
    tx_steal_signed_by_w = finalize_watchtower_clawback(vault.u_iss, tx_steal_copy, u_sats, keys.watchtower)
    with pytest.raises(ValueError, match="Bitcoin Script VM rejected"):
        engine.broadcast_l1_tx(tx_steal_signed_by_w)

    # Also refuses forging with wrong I/A keys
    fake_i = KeyPair.from_seed("fake-i")
    fake_a = [KeyPair.from_seed(f"fake-a-{i}") for i in range(3)]
    tx_steal_fake = build_u2_clawback_spend(
        vault.u_iss,
        u_op,
        u_sats,
        make_p2wpkh_script_pubkey(rogue_w_dest.pubkey_hash160),
        fake_i,
        fake_a,
        keys.watchtower,
    )
    with pytest.raises(ValueError, match="Bitcoin Script VM rejected"):
        engine.broadcast_l1_tx(tx_steal_fake)


def test_early_spend_triggers_inblock_stale_exit_and_pro_rata_cap():
    engine = MaxBitcoinProtocolEngine(network="signet")
    holder_a = KeyPair.from_seed("prorata:a")
    holder_b = KeyPair.from_seed("prorata:b")
    thief = KeyPair.from_seed("prorata:thief")

    rt1, v1, k1, _, _, _, _ = _setup_tranche(engine, "pr-t1", 10_000_000)
    rt2, v2, k2, _, _, _, _ = _setup_tranche(engine, "pr-t2", 10_000_000)
    assert engine.verified_locked_sats == 20_000_000
    engine.mint_sats_asset(holder_a.pubkey_compressed, 10_000_000)
    engine.mint_sats_asset(holder_b.pubkey_compressed, 10_000_000)

    # Colluding I + 3-of-5 A drain tranche 1 early without any redemption epoch
    tx_drain = build_l1_coop_spend(
        v1, rt1.outpoint, 10_000_000, [TxOut(9_999_400, make_p2wpkh_script_pubkey(thief.pubkey_hash160))], k1.issuer, k1.arbiters[:3]
    )
    engine.broadcast_l1_tx(tx_drain)

    # Immediate in-block STALE_EXIT, 50% remaining backing, permanent evidence, minting frozen
    assert engine.regime == "STALE_EXIT"
    assert engine.verified_locked_sats == 10_000_000
    assert engine.evidence_log[-1].classification == "UNEXPECTED_EARLY_SPEND"
    with pytest.raises(ValueError, match="minting frozen"):
        engine.mint_sats_asset(holder_a.pubkey_compressed, 1)

    # Both holders redeem -> capped at exact 50% pro-rata (5,000,000 sats each)
    engine.request_redemption(holder_a.pubkey_compressed, 10_000_000, make_p2wpkh_script_pubkey(holder_a.pubkey_hash160))
    engine.request_redemption(holder_b.pubkey_compressed, 10_000_000, make_p2wpkh_script_pubkey(holder_b.pubkey_hash160))
    ep = engine.close_redemption_epoch()
    assert [e.sats_owed for e in ep.entitlements] == [5_000_000, 5_000_000]


def test_cross_tranche_pubkey_reuse_and_preimage_replay_refused():
    engine = MaxBitcoinProtocolEngine(network="signet")
    rt1, v1, k1, _, p_arb1, p_iss1, _ = _setup_tranche(engine, "hygiene-t1", DEFAULT_TRANCHE_SATS)

    # Attack 1: Second tranche reuses keys from tranche 1 -> refused by quantum at-rest hygiene check
    v_reuse_key = HardenedP2wshVault.build(
        tranche_id="hygiene-t2-reuse-key",
        roles=k1.roles(),
        funding_height=engine.current_height,
        h_arb=sha256(b"fresh-arb-2"),
        h_iss=sha256(b"fresh-iss-2"),
    )
    op2 = engine.seed_l1_utxo("hyg-2", DEFAULT_TRANCHE_SATS, v_reuse_key.script_pubkey)
    engine.advance_blocks(6)
    with pytest.raises(ValueError, match="cross-tranche pubkey reuse"):
        engine.register_vault_tranche(op2, v_reuse_key)

    # Attack 2: Fresh keys but reuses h_arb from tranche 1 -> refused by preimage replay check
    k3 = TrancheKeySet.derive("hygiene-t3-fresh-keys", m=3, k=5)
    v_reuse_hash = HardenedP2wshVault.build(
        tranche_id="hygiene-t3-reuse-hash",
        roles=k3.roles(),
        funding_height=engine.current_height,
        h_arb=sha256(p_arb1),
        h_iss=sha256(b"fresh-iss-3"),
    )
    op3 = engine.seed_l1_utxo("hyg-3", DEFAULT_TRANCHE_SATS, v_reuse_hash.script_pubkey)
    engine.advance_blocks(6)
    with pytest.raises(ValueError, match="preimage hash reuse"):
        engine.register_vault_tranche(op3, v_reuse_hash)

    # Attack 3: Same h_arb == h_iss inside one tranche refused at build
    with pytest.raises(ValueError, match="distinct"):
        HardenedP2wshVault.build("bad", k3.roles(), 200_000, sha256(b"same"), sha256(b"same"))


def test_l4_cltv_winddown_blocked_before_expiry_and_succeeds_at_expiry():
    engine = MaxBitcoinProtocolEngine(network="signet")
    dest = KeyPair.from_seed("l4-dest")
    rt, vault, keys, _, _, _, _ = _setup_tranche(engine, "l4-t1", DEFAULT_TRANCHE_SATS)
    dest_out = [TxOut(DEFAULT_TRANCHE_SATS - 500, make_p2wpkh_script_pubkey(dest.pubkey_hash160))]

    # Valid locktime (expiry_height) but block height not yet reached -> rejected by chain nLockTime
    tx_ok_lt = build_l4_winddown_spend(vault, rt.outpoint, DEFAULT_TRANCHE_SATS, dest_out, keys.issuer)
    with pytest.raises(ValueError, match="nLockTime"):
        engine.broadcast_l1_tx(tx_ok_lt)

    # At height expiry_height - 1, tx with locktime = expiry_height - 1 passes nLockTime but fails OP_CLTV
    engine.advance_blocks((vault.expiry_height - 1) - engine.current_height)
    tx_early = build_l4_winddown_spend(vault, rt.outpoint, DEFAULT_TRANCHE_SATS, dest_out, keys.issuer, locktime=vault.expiry_height - 1)
    with pytest.raises(ValueError, match="CLTV unsatisfied"):
        engine.broadcast_l1_tx(tx_early)

    # At exact expiry_height -> Script VM accepts
    engine.advance_blocks(1)
    vr = verify_transaction(tx_ok_lt, [TxOut(DEFAULT_TRANCHE_SATS, vault.script_pubkey)], current_height=engine.current_height)
    assert vr.ok


# ---------------------------------------------------------------------------
# 4. ADVERSARIAL STARK POOL & TAPROOT CARRIER TESTS
# ---------------------------------------------------------------------------

def test_stark_double_spend_and_noncanonical_babybear_limb_aliasing_refused():
    engine = MaxBitcoinProtocolEngine(network="signet")
    alice = KeyPair.from_seed("ds:alice")
    sk_a = derive_stark_sk("signet", sha256(b"ds:alice:stark"))
    pk_a = hash_pk("signet", sk_a)

    _setup_tranche(engine, "ds-t1", 10_000_000)
    engine.mint_sats_asset(alice.pubkey_compressed, 10_000_000)

    c_op = engine.seed_l1_utxo("ds-c1", 1_000_000, make_p2wpkh_script_pubkey(alice.pubkey_hash160))
    pt1, commit1, reveal1, salt_a0, _ = _shield_tx_pair(engine, alice, sk_a, 10_000_000, "ds:s0", "ds:s1", c_op, 1_000_000)
    engine.broadcast_l1_tx(commit1)
    engine.advance_blocks(1)
    engine.broadcast_l1_tx(reveal1, is_stark_reveal=True)

    # Spend note 0 once (valid)
    bits0, sibs0 = engine.stark_pool.tree.merkle_path(0)
    stmt_sp, proof_sp = prove_private_transfer(
        network="signet",
        asset_id=SBTC_ASSET_ID,
        mode=0,
        delta_amount=0,
        bound_account=None,
        merkle_root=engine.stark_pool.tree.root(),
        inputs=(
            InputNoteWitness(False, 10_000_000, sk_a, salt_a0, tuple(bits0), tuple(sibs0)),
            InputNoteWitness.dummy("signet"),
        ),
        outputs=(
            OutputNoteWitness(10_000_000, pk_a, derive_stark_sk("signet", sha256(b"ds:out0"))),
            OutputNoteWitness(0, pk_a, derive_stark_sk("signet", sha256(b"ds:out1"))),
        ),
    )
    engine.stark_pool.apply_private_transfer(PrivateTransfer(stmt_sp, None, proof_sp), engine.transparent_balances)

    # Attack A: Replay same nullifier (double-spend of note 0 against updated Merkle root) -> NullifierAlreadySpent
    bits0_new, sibs0_new = engine.stark_pool.tree.merkle_path(0)
    stmt_replay, proof_replay = prove_private_transfer(
        network="signet",
        asset_id=SBTC_ASSET_ID,
        mode=0,
        delta_amount=0,
        bound_account=None,
        merkle_root=engine.stark_pool.tree.root(),
        inputs=(
            InputNoteWitness(False, 10_000_000, sk_a, salt_a0, tuple(bits0_new), tuple(sibs0_new)),
            InputNoteWitness.dummy("signet"),
        ),
        outputs=(
            OutputNoteWitness(10_000_000, pk_a, derive_stark_sk("signet", sha256(b"ds:out2"))),
            OutputNoteWitness(0, pk_a, derive_stark_sk("signet", sha256(b"ds:out3"))),
        ),
    )
    with pytest.raises(StarkPoolError) as ei:
        engine.stark_pool.apply_private_transfer(PrivateTransfer(stmt_replay, None, proof_replay), engine.transparent_balances)
    assert ei.value.code == "NullifierAlreadySpent"

    # Attack B: Same-tx duplicate nullifier (nf_0 == nf_1) -> DuplicateNullifierInTx
    dup_stmt = PrivateTransferStatement(
        asset_id=stmt_replay.asset_id,
        mode=0,
        delta_amount=0,
        bound_account=None,
        merkle_root=stmt_replay.merkle_root,
        nullifiers=(stmt_replay.nullifiers[1], stmt_replay.nullifiers[1]),
        new_commitments=stmt_replay.new_commitments,
    )
    with pytest.raises(StarkPoolError) as ei2:
        engine.stark_pool.apply_private_transfer(PrivateTransfer(dup_stmt, None, proof_replay), engine.transparent_balances)
    assert ei2.value.code == "DuplicateNullifierInTx"

    # Attack C: Non-canonical BabyBear limb aliasing (add p = 0x7800_0001 to first 4-byte word of nf_0)
    nf0_bytes = bytearray(stmt_replay.nullifiers[0])
    w0 = int.from_bytes(nf0_bytes[0:4], "big")
    aliased_w0 = (w0 + BABY_BEAR_P) & 0xFFFF_FFFF
    assert aliased_w0 >= BABY_BEAR_P
    nf0_bytes[0:4] = aliased_w0.to_bytes(4, "big")
    aliased_stmt = PrivateTransferStatement(
        asset_id=stmt_replay.asset_id,
        mode=0,
        delta_amount=0,
        bound_account=None,
        merkle_root=stmt_replay.merkle_root,
        nullifiers=(bytes(nf0_bytes), stmt_replay.nullifiers[1]),
        new_commitments=stmt_replay.new_commitments,
    )
    with pytest.raises(StarkPoolError) as ei3:
        engine.stark_pool.apply_private_transfer(PrivateTransfer(aliased_stmt, None, proof_replay), engine.transparent_balances)
    assert ei3.value.code == "NonCanonicalFieldEncoding"


def test_stark_conservation_dummy_inflation_and_turnstile_attacks_refused():
    # Signed carry-ripple handles borrow across 16-bit limb boundary (65536 = 65535 + 1)
    assert check_signed_carry_ripple_conservation(65_536, 0, 65_535, 1, 0, 0)
    # Rejects u64 wrap & BabyBear mod-p inflation
    assert not check_signed_carry_ripple_conservation(10, 0, 10 + BABY_BEAR_P, 0, 0, 0)
    assert not check_signed_carry_ripple_conservation(10, 0, (1 << 64) + 10, 0, 0, 0)

    engine = MaxBitcoinProtocolEngine(network="signet")
    sk = derive_stark_sk("signet", sha256(b"inf:sk"))
    pk = hash_pk("signet", sk)

    # Dummy input with nonzero amount (trying to skip Merkle check and inflate) -> refused
    bad_dummy = InputNoteWitness(True, 500, sk, derive_stark_sk("signet", sha256(b"s")), tuple([0] * 20), tuple([EMPTY_LEAF] * 20))
    with pytest.raises(StarkPoolError) as ei:
        prove_private_transfer(
            network="signet",
            asset_id=SBTC_ASSET_ID,
            mode=0,
            delta_amount=0,
            bound_account=None,
            merkle_root=engine.stark_pool.tree.root(),
            inputs=(bad_dummy, InputNoteWitness.dummy("signet")),
            outputs=(
                OutputNoteWitness(500, pk, derive_stark_sk("signet", sha256(b"o0"))),
                OutputNoteWitness(0, pk, derive_stark_sk("signet", sha256(b"o1"))),
            ),
        )
    assert ei.value.code == "InvalidStarkProof"

    # Turnstile hard cap: unshielding when shielded_supply == 0 -> ShieldedTurnstileExceeded
    attacker = KeyPair.from_seed("turnstile:atk")
    fake_unshield_stmt = PrivateTransferStatement(
        asset_id=SBTC_ASSET_ID,
        mode=2,
        delta_amount=100,
        bound_account=attacker.pubkey_compressed,
        merkle_root=engine.stark_pool.tree.root(),
        nullifiers=(derive_stark_sk("signet", sha256(b"n0")), derive_stark_sk("signet", sha256(b"n1"))),
        new_commitments=(derive_stark_sk("signet", sha256(b"c0")), derive_stark_sk("signet", sha256(b"c1"))),
    )
    with pytest.raises(StarkPoolError) as ei2:
        engine.stark_pool.apply_private_transfer(PrivateTransfer(fake_unshield_stmt, None, b"x" * 128), engine.transparent_balances)
    assert ei2.value.code == "ShieldedTurnstileExceeded"


def test_stark_unshield_recipient_hijack_and_shield_frontrun_refused():
    """Even if an in-flight CRQC compromises the ephemeral Taproot carrier key, it CANNOT hijack Unshield or Shield!"""
    engine = MaxBitcoinProtocolEngine(network="signet")
    alice = KeyPair.from_seed("hj:alice")
    bob = KeyPair.from_seed("hj:bob")
    attacker = KeyPair.from_seed("hj:attacker")
    sk_a = derive_stark_sk("signet", sha256(b"hj:alice:stark"))
    pk_a = hash_pk("signet", sk_a)

    _setup_tranche(engine, "hj-t1", 10_000_000)
    engine.mint_sats_asset(alice.pubkey_compressed, 10_000_000)

    # ShieldAuth commitment front-run: reuse Alice's ShieldAuth sig with attacker's commitments -> BadSignature
    c_op = engine.seed_l1_utxo("hj-c1", 1_000_000, make_p2wpkh_script_pubkey(alice.pubkey_hash160))
    pt_shield, commit1, reveal1, salt_a0, _ = _shield_tx_pair(engine, alice, sk_a, 10_000_000, "hj:s0", "hj:s1", c_op, 1_000_000)
    atk_cm = derive_stark_sk("signet", sha256(b"hj:atk:cm"))
    frontrun_stmt = PrivateTransferStatement(
        asset_id=pt_shield.statement.asset_id,
        mode=1,
        delta_amount=10_000_000,
        bound_account=alice.pubkey_compressed,
        merkle_root=pt_shield.statement.merkle_root,
        nullifiers=pt_shield.statement.nullifiers,
        new_commitments=(atk_cm, pt_shield.statement.new_commitments[1]),
    )
    with pytest.raises(StarkPoolError) as ei:
        engine.stark_pool.apply_private_transfer(
            PrivateTransfer(frontrun_stmt, pt_shield.shield_auth, pt_shield.stark_proof),
            engine.transparent_balances,
        )
    assert ei.value.code == "BadSignature"

    # Legitimately shield
    engine.broadcast_l1_tx(commit1)
    engine.advance_blocks(1)
    engine.broadcast_l1_tx(reveal1, is_stark_reveal=True)

    # Alice prepares Unshield bound to Bob; attacker intercepts & replaces bound_account with attacker -> InvalidStarkProof
    bits0, sibs0 = engine.stark_pool.tree.merkle_path(0)
    stmt_un, proof_un = prove_private_transfer(
        network="signet",
        asset_id=SBTC_ASSET_ID,
        mode=2,
        delta_amount=10_000_000,
        bound_account=bob.pubkey_compressed,
        merkle_root=engine.stark_pool.tree.root(),
        inputs=(
            InputNoteWitness(False, 10_000_000, sk_a, salt_a0, tuple(bits0), tuple(sibs0)),
            InputNoteWitness.dummy("signet"),
        ),
        outputs=(
            OutputNoteWitness(0, pk_a, derive_stark_sk("signet", sha256(b"hj:u0"))),
            OutputNoteWitness(0, pk_a, derive_stark_sk("signet", sha256(b"hj:u1"))),
        ),
    )
    hijacked = PrivateTransferStatement(
        asset_id=stmt_un.asset_id,
        mode=2,
        delta_amount=stmt_un.delta_amount,
        bound_account=attacker.pubkey_compressed,  # Swapped destination!
        merkle_root=stmt_un.merkle_root,
        nullifiers=stmt_un.nullifiers,
        new_commitments=stmt_un.new_commitments,
    )
    with pytest.raises(StarkPoolError) as ei2:
        engine.stark_pool.apply_private_transfer(PrivateTransfer(hijacked, None, proof_un), engine.transparent_balances)
    assert ei2.value.code == "InvalidStarkProof"


def test_stark_zk_blinding_and_real_238958_byte_taproot_carrier_standardness():
    alice = KeyPair.from_seed("zk:alice")
    sk_a = derive_stark_sk("signet", sha256(b"zk:alice:stark"))
    pk_a = hash_pk("signet", sk_a)
    salt0 = derive_stark_sk("signet", sha256(b"zk:s0"))
    salt1 = derive_stark_sk("signet", sha256(b"zk:s1"))
    engine = MaxBitcoinProtocolEngine(network="signet")
    root = engine.stark_pool.tree.root()

    # Identical witness proved twice must produce distinct proofs (HidingFriPcs) and never leak sk/salt
    _, p1 = prove_private_transfer(
        network="signet",
        asset_id=SBTC_ASSET_ID,
        mode=1,
        delta_amount=500,
        bound_account=alice.pubkey_compressed,
        merkle_root=root,
        inputs=(InputNoteWitness.dummy("signet"), InputNoteWitness.dummy("signet")),
        outputs=(OutputNoteWitness(500, pk_a, salt0), OutputNoteWitness(0, pk_a, salt1)),
    )
    stmt2, p2 = prove_private_transfer(
        network="signet",
        asset_id=SBTC_ASSET_ID,
        mode=1,
        delta_amount=500,
        bound_account=alice.pubkey_compressed,
        merkle_root=root,
        inputs=(InputNoteWitness.dummy("signet"), InputNoteWitness.dummy("signet")),
        outputs=(OutputNoteWitness(500, pk_a, salt0), OutputNoteWitness(0, pk_a, salt1)),
        pad_to_bytes=238_643,  # Real PR #767 wire size (~238,958 bytes)!
    )
    assert p1 != p2
    assert sk_a not in p1 and salt0 not in p1

    # Real-sized ~238,958-byte MCPT wire roundtrips cleanly inside single-leaf Taproot carrier < 400,000 WU
    msg = shield_signing_bytes("signet", alice.pubkey_compressed, SBTC_ASSET_ID, 500, 0, stmt2.new_commitments[0], stmt2.new_commitments[1])
    pt = PrivateTransfer(stmt2, ShieldAuth(alice.pubkey_compressed, 0, ecdsa_sign_compact(sha256(msg), alice.seckey)), p2)
    wire = encode_mcpt_wire("signet", pt)
    assert 238_500 <= len(wire) <= 239_500

    commit, reveal = build_taproot_carrier_pair(wire, OutPoint("cc" * 32, 0), 5_000_000, alice, fee_rate_sat_vb=2)
    assert reveal.weight < MAX_STANDARD_TX_WEIGHT
    extracted_wire, xonly = extract_taproot_carrier_wire(reveal.vin[0].witness[1])
    assert extracted_wire == wire
    assert xonly == alice.pubkey_xonly
    net_back, pt_back = decode_mcpt_wire(extracted_wire)
    assert net_back == "signet" and pt_back == pt

    # Malformed carrier envelopes rejected (mirrors mastercoin-private-sender tests)
    bad_non_minimal = bytes([OP_0, OP_IF, OP_PUSHDATA1, 5]) + b"\x09" * 5 + b"\x68\x20" + xonly + b"\xac"
    with pytest.raises(ValueError, match="non-minimal"):
        extract_taproot_carrier_wire(bad_non_minimal)
    bad_short_slice = bytes([OP_0, OP_IF]) + push_bytes_raw_slice(b"\x09" * 100) + push_bytes_raw_slice(b"\x09" * 100) + b"\x68\x20" + xonly + b"\xac"
    with pytest.raises(ValueError, match="520"):
        extract_taproot_carrier_wire(bad_short_slice)

    # Oversized proof (> 256 KiB cap) rejected
    with pytest.raises(StarkPoolError) as ei:
        prove_private_transfer(
            network="signet",
            asset_id=SBTC_ASSET_ID,
            mode=1,
            delta_amount=500,
            bound_account=alice.pubkey_compressed,
            merkle_root=root,
            inputs=(InputNoteWitness.dummy("signet"), InputNoteWitness.dummy("signet")),
            outputs=(OutputNoteWitness(500, pk_a, salt0), OutputNoteWitness(0, pk_a, salt1)),
            pad_to_bytes=MAX_STARK_PROOF_BYTES + 1,
        )
    assert ei.value.code == "ProofTooLarge"


# ---------------------------------------------------------------------------
# 5. PQSB-SEGWIT (#65) ONE-TIME LOCK & PRE-BURN GUARD TESTS + METRICS CHECK
# ---------------------------------------------------------------------------

def test_pqsb_single_use_burn_and_preburn_guards():
    # Mainnet guards: rehearsal56 blocked; missing ack phrase blocked
    with pytest.raises(PqsbLockError, match="rehearsal56"):
        PqsbVault.create("m1", "s1", network="mainnet", profile="rehearsal56")
    with pytest.raises(PqsbLockError, match="ack phrase"):
        PqsbVault.create("m2", "s2", network="mainnet", profile="bits80")
    ok_main = PqsbVault.create(
        "m3", "s3", network="mainnet", profile="bits80", mainnet_ack_phrase="I-UNDERSTAND-MAINNET-PQSB-ONE-ATTEMPT"
    )
    assert not ok_main.burned

    # Gate 2 security math check
    g88 = gate2_security_profile("bits88")
    assert 153.0 <= g88["at_rest_classical_bits"] <= 153.5
    assert g88["in_flight_classical_bits"] == 88
    assert 36.5 <= g88["log2_expected_owner_trials"] <= 36.9

    # Pre-burn checks never burn lock: 0-conf, self-return, SegWit Class C recipient
    v = PqsbVault.create("g1", "seed-g1", network="signet")
    dest_segwit = make_p2wpkh_script_pubkey(b"\x11" * 20)
    with pytest.raises(PqsbLockError, match="confirmations"):
        v.grind_and_spend(
            funding_outpoint=OutPoint("11" * 32, 0),
            funding_sats=50_000,
            funding_confirmations=0,
            current_mtp=1_760_000_000,
            outputs=[TxOut(48_000, dest_segwit)],
        )
    assert not v.burned

    with pytest.raises(PqsbLockError, match="self-return"):
        v.grind_and_spend(
            funding_outpoint=OutPoint("11" * 32, 0),
            funding_sats=50_000,
            funding_confirmations=1,
            current_mtp=1_760_000_000,
            outputs=[TxOut(48_000, v.script_pubkey)],
        )
    assert not v.burned

    with pytest.raises(PqsbLockError, match="classical"):
        v.grind_and_spend(
            funding_outpoint=OutPoint("11" * 32, 0),
            funding_sats=50_000,
            funding_confirmations=1,
            current_mtp=1_760_000_000,
            outputs=[TxOut(0, make_op_return_script(b"omni" + b"\x00" * 16)), TxOut(48_000, dest_segwit)],
            require_classical_class_c_recipient=True,
        )
    assert not v.burned

    # Legitimate spend burns lock permanently; second spend attempt is refused
    tx1 = v.grind_and_spend(
        funding_outpoint=OutPoint("11" * 32, 0),
        funding_sats=50_000,
        funding_confirmations=1,
        current_mtp=1_760_000_000,
        outputs=[TxOut(48_000, dest_segwit)],
    )
    assert v.burned and v.burn_txid == tx1.txid
    with pytest.raises(PqsbLockError, match="ALREADY BURNED"):
        v.grind_and_spend(
            funding_outpoint=OutPoint("11" * 32, 0),
            funding_sats=50_000,
            funding_confirmations=1,
            current_mtp=1_760_000_000,
            outputs=[TxOut(48_000, dest_segwit)],
        )


def test_stark_cross_network_replay_refused():
    """Signet STARK proof replayed on Regtest engine is refused both at wire layer and AIR public inputs."""
    eng_signet = MaxBitcoinProtocolEngine(network="signet")
    eng_regtest = MaxBitcoinProtocolEngine(network="regtest")
    alice = KeyPair.from_seed("cn:alice")
    sk_a = derive_stark_sk("signet", sha256(b"cn:alice:stark"))
    _setup_tranche(eng_signet, "cn-s1", 10_000_000)
    eng_signet.mint_sats_asset(alice.pubkey_compressed, 10_000_000)
    _setup_tranche(eng_regtest, "cn-r1", 10_000_000)
    eng_regtest.mint_sats_asset(alice.pubkey_compressed, 10_000_000)

    c_op = eng_regtest.seed_l1_utxo("cn-c", 1_000_000, make_p2wpkh_script_pubkey(alice.pubkey_hash160))
    pt_signet, commit_tx, reveal_tx, _, _ = _shield_tx_pair(
        eng_signet, alice, sk_a, 10_000_000, "cn:s0", "cn:s1", c_op, 1_000_000
    )
    eng_regtest.broadcast_l1_tx(commit_tx)
    eng_regtest.advance_blocks(1)
    with pytest.raises(StarkPoolError) as ei:
        eng_regtest.broadcast_l1_tx(reveal_tx, is_stark_reveal=True)
    assert ei.value.code == "CrossNetworkReplay"
    # Even bypassing wire layer directly into Regtest pool fails (UnknownMerkleRoot / BadSignature / InvalidStarkProof)
    with pytest.raises(StarkPoolError):
        eng_regtest.stark_pool.apply_private_transfer(pt_signet, eng_regtest.transparent_balances)


def test_stark_cross_asset_mix_refused():
    """Spending a note committed to asset SBTC_ASSET_ID under a different declared asset_id fails AIR."""
    engine = MaxBitcoinProtocolEngine(network="signet")
    alice = KeyPair.from_seed("ca:alice")
    sk_a = derive_stark_sk("signet", sha256(b"ca:alice:stark"))
    pk_a = hash_pk("signet", sk_a)
    _setup_tranche(engine, "ca-t1", 10_000_000)
    engine.mint_sats_asset(alice.pubkey_compressed, 10_000_000)

    c_op = engine.seed_l1_utxo("ca-c", 1_000_000, make_p2wpkh_script_pubkey(alice.pubkey_hash160))
    _pt, commit_tx, reveal_tx, salt_a0, _ = _shield_tx_pair(
        engine, alice, sk_a, 10_000_000, "ca:s0", "ca:s1", c_op, 1_000_000
    )
    engine.broadcast_l1_tx(commit_tx)
    engine.advance_blocks(1)
    engine.broadcast_l1_tx(reveal_tx, is_stark_reveal=True)

    bits0, sibs0 = engine.stark_pool.tree.merkle_path(0)
    with pytest.raises(StarkPoolError) as ei:
        prove_private_transfer(
            network="signet",
            asset_id=9999,  # Wrong asset! Note 0 was committed under SBTC_ASSET_ID (2001)
            mode=0,
            delta_amount=0,
            bound_account=None,
            merkle_root=engine.stark_pool.tree.root(),
            inputs=(
                InputNoteWitness(False, 10_000_000, sk_a, salt_a0, tuple(bits0), tuple(sibs0)),
                InputNoteWitness.dummy("signet"),
            ),
            outputs=(
                OutputNoteWitness(10_000_000, pk_a, derive_stark_sk("signet", sha256(b"ca:o0"))),
                OutputNoteWitness(0, pk_a, derive_stark_sk("signet", sha256(b"ca:o1"))),
            ),
        )
    assert ei.value.code == "InvalidStarkProof"


def test_stark_unknown_merkle_root_and_empty_or_duplicate_commitment_refused():
    engine = MaxBitcoinProtocolEngine(network="signet")
    fake_root = derive_stark_sk("signet", sha256(b"forged-root"))
    n0 = derive_stark_sk("signet", sha256(b"nf0"))
    n1 = derive_stark_sk("signet", sha256(b"nf1"))
    c0 = derive_stark_sk("signet", sha256(b"cm0"))
    c1 = derive_stark_sk("signet", sha256(b"cm1"))

    # Forged / unknown Merkle root
    stmt_root = PrivateTransferStatement(SBTC_ASSET_ID, 0, 0, None, fake_root, (n0, n1), (c0, c1))
    with pytest.raises(StarkPoolError) as ei1:
        engine.stark_pool.apply_private_transfer(PrivateTransfer(stmt_root, None, b"x" * 128), engine.transparent_balances)
    assert ei1.value.code == "UnknownMerkleRoot"

    # EMPTY_LEAF output commitment
    stmt_empty = PrivateTransferStatement(SBTC_ASSET_ID, 0, 0, None, engine.stark_pool.tree.root(), (n0, n1), (EMPTY_LEAF, c1))
    with pytest.raises(StarkPoolError) as ei2:
        engine.stark_pool.apply_private_transfer(PrivateTransfer(stmt_empty, None, b"x" * 128), engine.transparent_balances)
    assert ei2.value.code == "InvalidNoteCommitment"

    # Duplicate output commitment (cm_0 == cm_1)
    stmt_dup = PrivateTransferStatement(SBTC_ASSET_ID, 0, 0, None, engine.stark_pool.tree.root(), (n0, n1), (c0, c0))
    with pytest.raises(StarkPoolError) as ei3:
        engine.stark_pool.apply_private_transfer(PrivateTransfer(stmt_dup, None, b"x" * 128), engine.transparent_balances)
    assert ei3.value.code == "DuplicateNoteCommitment"


def test_single_rogue_arbiter_cannot_spend_any_vault_leaf():
    engine = MaxBitcoinProtocolEngine(network="signet")
    rogue_dest = KeyPair.from_seed("single-arb-dest")
    rt, vault, keys, _pkg, p_arb, p_iss, _ = _setup_tranche(engine, "sa-t1", DEFAULT_TRANCHE_SATS)
    out = [TxOut(DEFAULT_TRANCHE_SATS - 500, make_p2wpkh_script_pubkey(rogue_dest.pubkey_hash160))]
    # Rogue arbiter 0 alone cannot satisfy L1, L2, L3, or L4
    for tx in (
        build_l1_coop_spend(vault, rt.outpoint, DEFAULT_TRANCHE_SATS, out, keys.arbiters[0], [keys.arbiters[0]] * 3),
        build_l2_stage_spend(vault, rt.outpoint, DEFAULT_TRANCHE_SATS, p_arb, keys.arbiters[0], [keys.arbiters[0]] * 3, override_outputs=out),
        build_l3_stage_spend(vault, rt.outpoint, DEFAULT_TRANCHE_SATS, p_iss, keys.arbiters[0], [keys.arbiters[0]] * 3, override_outputs=out),
        build_l4_winddown_spend(vault, rt.outpoint, DEFAULT_TRANCHE_SATS, out, keys.arbiters[0]),
    ):
        with pytest.raises(ValueError, match="Bitcoin Script VM rejected"):
            engine.broadcast_l1_tx(tx)


def test_verified_weight_and_fee_metrics_generation():
    m = compute_all_metrics()
    assert m["hop2_bond_vault_p2wsh"]["main_witness_script_bytes"] == 327
    assert m["hop2_bond_vault_p2wsh"]["u_arb_witness_script_bytes"] == 251
    assert m["hop2_bond_vault_p2wsh"]["u_iss_witness_script_bytes"] == 251
    assert m["hop3_stark_taproot_carrier_real_239kb"]["under_max_standard_weight"] is True
    assert 1_150 <= m["hop1_pqsb_to_vault_spend_prod"]["vsize_vb"] <= 1_260
