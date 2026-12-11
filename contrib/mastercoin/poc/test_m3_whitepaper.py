"""End-to-end tests for Milestone 3:
- Original Mastercoin Whitepaper: Savings / Rate-Limited Guardian Vaults (with Hybrid PQ recovery)
- Original Mastercoin Whitepaper: Oracle-Attested Bets / CFDs (with Hybrid PQ settlement & timeout refund)
- Split Multi-Process Federation Operator Signer Daemons (2-of-3 quorum & operator halt tests)
"""

from __future__ import annotations

import hashlib
import unittest

from . import crypto, pq_kem
from .cfd import CFDContractSpec, OracleFeed, ShieldedCFDEngine
from .operator_node import (
    OperatorSignerServer,
    QuorumCoordinator,
    RemoteOperatorEndpoint,
)
from .v2 import (
    CHECKPOINT_PAYLOAD_LEN,
    HybridShieldedAddress,
    try_decrypt_envelope_pq,
)
from .vault import SavingsVaultEngine, VaultPolicy
from .wallet import ShieldedWallet


def _make_pq_wallet(name: str, seed: bytes):
    w = ShieldedWallet(name, seed)
    pq_sk = pq_kem.derive_hybrid_pq_keypair(seed)
    pq_addr = HybridShieldedAddress(spend_pk=w.address.spend_pk, pq_view_pk=pq_sk.public_key())
    return w, pq_sk, pq_addr


class TestMilestone3WhitepaperFeatures(unittest.TestCase):
    def test_savings_vault_rate_limit_timelock_and_guardian_clawback(self) -> None:
        owner, owner_pq_sk, owner_pq_addr = _make_pq_wallet("Owner", b"m3-vault-owner")
        guardian, guardian_pq_sk, guardian_pq_addr = _make_pq_wallet("Guardian", b"m3-vault-guardian")
        attacker, _, attacker_pq_addr = _make_pq_wallet("Attacker", b"m3-vault-attacker")

        engine = SavingsVaultEngine(initial_epoch=10)
        policy = VaultPolicy(
            vault_id=hashlib.sha256(b"alice-savings-vault").digest(),
            asset_id=1,  # OMNI
            owner_spend_pk=owner.address.spend_pk,
            guardian_pk=guardian.address.spend_pk,
            delay_epochs=3,
            epoch_limit=20_000_000_000,  # 200.00000000 OMNI per epoch
        )
        engine.create_vault(policy, initial_amount=100_000_000_000)  # 1,000 OMNI

        # 1. Exceeding per-epoch rate limit must be rejected
        ctx_over = engine.withdraw_auth_context(policy, 25_000_000_000, owner_pq_addr.spend_pk, 10)
        sig_over = crypto.prove_schnorr(owner.spend_sk, ctx_over)
        with self.assertRaises(PermissionError):
            engine.initiate_withdrawal(policy.vault_id, 25_000_000_000, owner_pq_addr, sig_over)

        # 2. Valid withdrawal of 150 OMNI queues with unlock_epoch = 13
        ctx_ok = engine.withdraw_auth_context(policy, 15_000_000_000, owner_pq_addr.spend_pk, 10)
        sig_ok = crypto.prove_schnorr(owner.spend_sk, ctx_ok)
        pw = engine.initiate_withdrawal(policy.vault_id, 15_000_000_000, owner_pq_addr, sig_ok, b"monthly-draw")
        self.assertEqual(pw.unlock_epoch, 13)

        # Premature finalization at epoch 12 must fail
        engine.advance_epoch(2)  # epoch = 12
        with self.assertRaises(PermissionError):
            engine.finalize_withdrawal(policy.vault_id, pw.withdrawal_id)

        # Finalization at epoch 13 succeeds and mints a Hybrid PQ stealth note
        engine.advance_epoch(1)  # epoch = 13
        note = engine.finalize_withdrawal(policy.vault_id, pw.withdrawal_id)
        dec = try_decrypt_envelope_pq(
            owner_pq_sk,
            owner.spend_pk_pt,
            crypto.bytes_to_point(note.commitment),
            crypto.bytes_to_point(note.note_pk),
            note.envelope,
        )
        self.assertIsNotNone(dec)
        assert dec
        self.assertEqual((dec[0], dec[1], dec[3]), (15_000_000_000, 1, b"monthly-draw"))

        # 3. Compromised owner key scenario: attacker initiates 200 OMNI withdrawal at epoch 13,
        #    Guardian detects it at epoch 14 (before unlock_epoch=16) and executes Clawback!
        ctx_theft = engine.withdraw_auth_context(policy, 20_000_000_000, attacker_pq_addr.spend_pk, 13)
        sig_theft = crypto.prove_schnorr(owner.spend_sk, ctx_theft)  # stolen owner key
        pw_theft = engine.initiate_withdrawal(
            policy.vault_id, 20_000_000_000, attacker_pq_addr, sig_theft, b"theft"
        )
        engine.advance_epoch(1)  # epoch = 14 (< 16)

        ctx_claw = engine.clawback_auth_context(policy, guardian_pq_addr.spend_pk, 14)
        sig_claw = crypto.prove_schnorr(guardian.spend_sk, ctx_claw)
        recovered, recovery_note = engine.guardian_clawback(
            policy.vault_id, guardian_pq_addr, sig_claw, b"clawback-safe"
        )
        # Remaining 650 OMNI + pending 200 OMNI = 850 OMNI fully recovered!
        self.assertEqual(recovered, 85_000_000_000)

        # Even after epoch 16, attacker's stolen withdrawal cannot be finalized
        engine.advance_epoch(5)
        with self.assertRaises(PermissionError):
            engine.finalize_withdrawal(policy.vault_id, pw_theft.withdrawal_id)

        # Guardian decrypts the Hybrid PQ recovery note
        dec_rec = try_decrypt_envelope_pq(
            guardian_pq_sk,
            guardian.spend_pk_pt,
            crypto.bytes_to_point(recovery_note.commitment),
            crypto.bytes_to_point(recovery_note.note_pk),
            recovery_note.envelope,
        )
        self.assertIsNotNone(dec_rec)
        assert dec_rec
        self.assertEqual((dec_rec[0], dec_rec[1], dec_rec[3]), (85_000_000_000, 1, b"clawback-safe"))

    def test_oracle_attested_cfd_settlement_and_timeout_refund(self) -> None:
        long_w, long_pq_sk, long_pq_addr = _make_pq_wallet("Long", b"m3-cfd-long")
        short_w, short_pq_sk, short_pq_addr = _make_pq_wallet("Short", b"m3-cfd-short")
        oracle = OracleFeed("BTCUSD-Oracle", b"m3-oracle-seed")
        rogue_oracle = OracleFeed("Rogue-Oracle", b"m3-rogue-seed")

        engine = ShieldedCFDEngine(initial_epoch=100)
        cid_up = hashlib.sha256(b"btc-usd-cfd-up").digest()
        spec_up = CFDContractSpec(
            contract_id=cid_up,
            asset_id=31,  # USDT collateral
            collateral_long=10_000_000_000,   # 100 USDT
            collateral_short=10_000_000_000,  # 100 USDT
            strike_price_e8=100_000_00000000, # $100,000.00
            expiry_epoch=110,
            timeout_epoch=120,
            oracle_pk=oracle.oracle_pk,
            long_address=long_pq_addr,
            short_address=short_pq_addr,
        )
        engine.open_contract(spec_up)

        # 1. Early settlement before expiry_epoch must fail
        att_early = oracle.sign_price(cid_up, epoch=110, price_e8=125_000_00000000)
        with self.assertRaises(PermissionError):
            engine.settle_with_oracle(att_early)

        engine.advance_epoch(10)  # epoch = 110

        # 2. Forged signature from rogue oracle must fail
        att_rogue = rogue_oracle.sign_price(cid_up, epoch=110, price_e8=125_000_00000000)
        with self.assertRaises(PermissionError):
            engine.settle_with_oracle(att_rogue)

        # 3. Valid oracle attestation (+25% price move: $100k -> $125k):
        #    Long receives 125 USDT, Short receives 75 USDT (conserved = 200 USDT)
        (pay_l, pay_s), outputs = engine.settle_with_oracle(att_early)
        self.assertEqual((pay_l, pay_s), (12_500_000_000, 7_500_000_000))
        self.assertEqual(len(outputs), 2)

        dec_l = try_decrypt_envelope_pq(
            long_pq_sk, long_w.spend_pk_pt,
            crypto.bytes_to_point(outputs[0].commitment),
            crypto.bytes_to_point(outputs[0].note_pk),
            outputs[0].envelope,
        )
        dec_s = try_decrypt_envelope_pq(
            short_pq_sk, short_w.spend_pk_pt,
            crypto.bytes_to_point(outputs[1].commitment),
            crypto.bytes_to_point(outputs[1].note_pk),
            outputs[1].envelope,
        )
        assert dec_l and dec_s
        self.assertEqual((dec_l[0], dec_l[1]), (12_500_000_000, 31))
        self.assertEqual((dec_s[0], dec_s[1]), (7_500_000_000, 31))

        # 4. Double settlement must fail
        with self.assertRaises(ValueError):
            engine.settle_with_oracle(att_early)

        # 5. Oracle-offline timeout refund scenario
        cid_to = hashlib.sha256(b"btc-usd-cfd-timeout").digest()
        spec_to = CFDContractSpec(
            contract_id=cid_to,
            asset_id=31,
            collateral_long=5_000_000_000,
            collateral_short=5_000_000_000,
            strike_price_e8=100_000_00000000,
            expiry_epoch=115,
            timeout_epoch=125,
            oracle_pk=oracle.oracle_pk,
            long_address=long_pq_addr,
            short_address=short_pq_addr,
        )
        engine.open_contract(spec_to)
        with self.assertRaises(PermissionError):
            engine.refund_on_timeout(cid_to)
        engine.advance_epoch(15)  # epoch = 125
        ref_outs = engine.refund_on_timeout(cid_to)
        self.assertEqual(len(ref_outs), 2)
        dec_ref_l = try_decrypt_envelope_pq(
            long_pq_sk, long_w.spend_pk_pt,
            crypto.bytes_to_point(ref_outs[0].commitment),
            crypto.bytes_to_point(ref_outs[0].note_pk),
            ref_outs[0].envelope,
        )
        assert dec_ref_l
        self.assertEqual(dec_ref_l[0], 5_000_000_000)

    def test_split_multi_process_operator_signers_quorum_and_halt(self) -> None:
        servers = []
        endpoints = []
        for i in range(1, 4):
            sk = crypto.random_scalar()
            tok = f"op{i}-isolated-secret-token"
            srv = OperatorSignerServer(operator_id=f"op{i}", attest_sk=sk, auth_token=tok)
            srv.start()
            servers.append(srv)
            endpoints.append(
                RemoteOperatorEndpoint(
                    operator_id=srv.operator_id,
                    base_url=srv.base_url,
                    auth_token=tok,
                    attest_pk=srv.attest_pk,
                )
            )

        coord = QuorumCoordinator(endpoints=endpoints, quorum=2, timeout_sec=1.5)
        pool_id = b"\x55" * 32
        state_root = hashlib.sha256(b"m3-state-root-epoch-1").digest()

        try:
            # 1. All 3/3 operators online -> 3 valid attestations, 40-byte L1 OP_RETURN payload
            cp1, errs1 = coord.collect_checkpoint(pool_id, epoch=1, state_root=state_root)
            self.assertEqual(errs1, [])
            self.assertEqual(len(cp1.attestations), 3)
            self.assertEqual(len(cp1.encode_opreturn_payload()), CHECKPOINT_PAYLOAD_LEN)

            # 2. Halt op3 (2/3 online) -> still reaches 2-of-3 quorum cleanly!
            servers[2].stop()
            cp2, errs2 = coord.collect_checkpoint(pool_id, epoch=2, state_root=state_root)
            self.assertEqual(len(cp2.attestations), 2)
            self.assertEqual(len(errs2), 1)
            self.assertTrue(
                cp2.verify_quorum({ep.operator_id: ep.attest_pk for ep in endpoints}, quorum=2)
            )

            # 3. Halt op2 (1/3 online) -> below 2-of-3 quorum, must fail cleanly
            servers[1].stop()
            with self.assertRaises(RuntimeError):
                coord.collect_checkpoint(pool_id, epoch=3, state_root=state_root)
        finally:
            for srv in servers:
                try:
                    srv.stop()
                except Exception:
                    pass


if __name__ == "__main__":
    unittest.main()
