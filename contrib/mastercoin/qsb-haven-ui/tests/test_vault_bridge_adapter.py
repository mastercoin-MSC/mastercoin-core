"""Unit tests for haven_core/vault_bridge_adapter.py (#38 P2WSH verifier + Redemption Epoch tracker)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from max_btc_sim.bond_vault import HardenedP2wshVault, TrancheKeySet
from max_btc_sim.crypto_l1 import sha256

from haven_core.guards import VAULT_BRIDGE_ASSET_ID, encode_bech32_segwit_v0
from haven_core.pqsb_adapter import PqsbVaultManager
from haven_core.private_haven_adapter import PrivateHavenManager
from haven_core.vault_bridge_adapter import VaultBridgeManager


class TestVaultBridgeAdapter(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        self.pqsb = PqsbVaultManager(self.data_dir, mode="dry-run")
        self.haven = PrivateHavenManager(self.data_dir, mode="dry-run")
        self.bridge = VaultBridgeManager(self.data_dir, pqsb=self.pqsb, haven=self.haven, mode="dry-run")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_refuse_mainnet_everywhere(self) -> None:
        with self.assertRaisesRegex(ValueError, "mainnet"):
            VaultBridgeManager(self.data_dir, pqsb=self.pqsb, haven=self.haven, default_network="mainnet")
        with self.assertRaisesRegex(ValueError, "mainnet"):
            self.bridge.create_tranche(label="Bad Mainnet", network="mainnet", amount_sats=10_000_000)

        keys = TrancheKeySet.derive("unit:main-check", m=3, k=5)
        h_arb = sha256(b"unit:main:arb")
        h_iss = sha256(b"unit:main:iss")
        v = HardenedP2wshVault.build("t-main", keys.roles(), 200_000, h_arb, h_iss)
        with self.assertRaisesRegex(ValueError, "mainnet"):
            self.bridge.verify_external_tranche_commitment(
                network="mainnet",
                tranche_id="t-main",
                issuer_pubkey_hex=keys.issuer.pubkey_compressed.hex(),
                arbiter_pubkeys_hex=[a.pubkey_compressed.hex() for a in keys.arbiters],
                watchtower_pubkey_hex=keys.watchtower.pubkey_compressed.hex(),
                arbiter_threshold=3,
                funding_height=200_000,
                h_arb_hex=h_arb.hex(),
                h_iss_hex=h_iss.hex(),
                onchain_script_pubkey_hex=v.script_pubkey.hex(),
            )

    def test_bech32_p2wsh_encoding_and_tranche_creation(self) -> None:
        t = self.bridge.create_tranche(label="Tranche #1", network="signet", amount_sats=10_000_000)
        self.assertTrue(t["tranche_id"].startswith("tranche_"))
        self.assertTrue(t["p2wsh_address"].startswith("tb1q"))
        self.assertEqual(t["witness_script_bytes"], 327)
        self.assertEqual(t["u_arb_script_bytes"], 251)
        self.assertEqual(t["u_iss_script_bytes"], 251)
        self.assertEqual(t["pubkeys_exposed_at_rest"], 0)
        self.assertEqual(t["oracle_count"], 0)
        self.assertFalse(t["broadcast"])
        self.assertIn("<svg ", t["funding_qr_svg"])

        reg_addr = encode_bech32_segwit_v0("regtest", bytes.fromhex(t["script_pubkey_hex"])[2:])
        self.assertTrue(reg_addr.startswith("bcrt1q"))

    def test_refuse_minting_before_six_confirmations(self) -> None:
        wallet = self.haven.create_wallet(label="Alice", network="signet")
        self.haven.create_backup(wallet["wallet_id"])

        tranche = self.bridge.create_tranche(label="6-Conf Gate", network="signet", amount_sats=10_000_000)
        tid = tranche["tranche_id"]

        # Unfunded -> refused
        with self.assertRaisesRegex(ValueError, "funded"):
            self.bridge.mint_and_enter_haven(tranche_id=tid, wallet_id=wallet["wallet_id"])

        # 0/6 conf -> refused
        dep = self.bridge.deposit_tranche(tid, confirmations=0)
        self.assertEqual(dep["confirmations"], 0)
        self.assertFalse(dep["mint_unlocked"])
        self.assertTrue(dep["watchtower_armed"])
        with self.assertRaisesRegex(ValueError, "6 confirmations"):
            self.bridge.mint_and_enter_haven(tranche_id=tid, wallet_id=wallet["wallet_id"])

        # 3/6 and 5/6 conf -> still refused
        for c in (3, 5):
            st = self.bridge.confirm_tranche(tid, confirmations=c)
            self.assertEqual(st["confirmations"], c)
            self.assertFalse(st["mint_unlocked"])
            with self.assertRaisesRegex(ValueError, "6 confirmations"):
                self.bridge.mint_and_enter_haven(tranche_id=tid, wallet_id=wallet["wallet_id"])

        self.assertEqual(self.bridge.engine.total_minted_sats, 0)

        # 6/6 conf -> VERIFIED_ACTIVE and mint + shield succeeds!
        ready = self.bridge.confirm_tranche(tid, confirmations=6)
        self.assertEqual(ready["status"], "VERIFIED_ACTIVE")
        self.assertTrue(ready["mint_unlocked"])
        self.assertIn("Vault Verified", ready["verification_badge"])

        entered = self.bridge.mint_and_enter_haven(tranche_id=tid, wallet_id=wallet["wallet_id"], auto_shield=True)
        self.assertFalse(entered["broadcast"])
        self.assertEqual(entered["wallet"]["sbtc_shielded_balance"], 10_000_000)
        self.assertTrue(entered["conservation"]["conservation_invariant_ok"])
        self.assertEqual(entered["conservation"]["verified_locked_sats"], 10_000_000)
        self.assertEqual(entered["conservation"]["shielded_pool_supply"], 10_000_000)

    def test_refuse_cross_tranche_pubkey_reuse_and_preimage_replay(self) -> None:
        t1 = self.bridge.create_tranche(label="Tranche 1", network="signet", amount_sats=10_000_000)
        t1_id = t1["tranche_id"]

        # Exact role set reuse refused
        with self.assertRaisesRegex(ValueError, "pubkey reuse"):
            self.bridge.create_tranche(label="Reuse All", network="signet", reuse_pubkeys_from=t1_id)

        # Single overlapping key (watchtower reused across otherwise fresh keys) refused
        fresh_keys = TrancheKeySet.derive("unit:partial-overlap", m=3, k=5)
        t1_watchtower = self.bridge._tranche_vaults[t1_id].roles.watchtower_pub
        with self.assertRaisesRegex(ValueError, "pubkey reuse"):
            self.bridge.create_tranche(
                label="Reuse Watchtower",
                network="signet",
                role_pubkeys_override={
                    "issuer_pubkey_hex": fresh_keys.issuer.pubkey_compressed.hex(),
                    "arbiter_pubkeys_hex": [a.pubkey_compressed.hex() for a in fresh_keys.arbiters],
                    "watchtower_pubkey_hex": t1_watchtower.hex(),
                    "arbiter_threshold": 3,
                },
            )

        # Preimage hash reuse refused
        t1_h_arb = self.bridge._tranche_vaults[t1_id].h_arb.hex()
        with self.assertRaisesRegex(ValueError, "preimage hash reuse"):
            self.bridge.create_tranche(
                label="Reuse Preimage Hash",
                network="signet",
                h_arb_override_hex=t1_h_arb,
            )

        # External commitment verifier catches scriptPubKey mismatch & passes fresh valid tranche
        ext_keys = TrancheKeySet.derive("unit:ext-valid", m=3, k=5)
        h_arb = sha256(b"unit:ext:arb")
        h_iss = sha256(b"unit:ext:iss")
        v = HardenedP2wshVault.build("t-ext", ext_keys.roles(), 200_000, h_arb, h_iss)
        with self.assertRaisesRegex(ValueError, "mismatch"):
            self.bridge.verify_external_tranche_commitment(
                network="signet",
                tranche_id="t-ext",
                issuer_pubkey_hex=ext_keys.issuer.pubkey_compressed.hex(),
                arbiter_pubkeys_hex=[a.pubkey_compressed.hex() for a in ext_keys.arbiters],
                watchtower_pubkey_hex=ext_keys.watchtower.pubkey_compressed.hex(),
                arbiter_threshold=3,
                funding_height=200_000,
                h_arb_hex=h_arb.hex(),
                h_iss_hex=h_iss.hex(),
                onchain_script_pubkey_hex="0020" + "ff" * 32,
            )
        ok = self.bridge.verify_external_tranche_commitment(
            network="signet",
            tranche_id="t-ext",
            issuer_pubkey_hex=ext_keys.issuer.pubkey_compressed.hex(),
            arbiter_pubkeys_hex=[a.pubkey_compressed.hex() for a in ext_keys.arbiters],
            watchtower_pubkey_hex=ext_keys.watchtower.pubkey_compressed.hex(),
            arbiter_threshold=3,
            funding_height=200_000,
            h_arb_hex=h_arb.hex(),
            h_iss_hex=h_iss.hex(),
            onchain_script_pubkey_hex=v.script_pubkey.hex(),
        )
        self.assertTrue(ok["verified"])
        self.assertEqual(ok["witness_script_bytes"], 327)

    def test_refuse_shield_without_verified_backup_is_atomic(self) -> None:
        wallet = self.haven.create_wallet(label="NoBackup", network="signet")
        t = self.bridge.create_tranche(label="Backup Gate", network="signet", amount_sats=10_000_000)
        self.bridge.deposit_tranche(t["tranche_id"], confirmations=6)

        # Must refuse Shield without backup and leave state unmutated!
        with self.assertRaisesRegex(ValueError, "BACKUP_REQUIRED"):
            self.bridge.mint_and_enter_haven(
                tranche_id=t["tranche_id"],
                wallet_id=wallet["wallet_id"],
                auto_shield=True,
            )
        self.assertEqual(self.bridge.engine.total_minted_sats, 0)
        self.assertEqual(self.haven.get_wallet_public(wallet["wallet_id"])["sbtc_transparent_balance"], 0)
        self.assertEqual(self.haven.get_wallet_public(wallet["wallet_id"])["sbtc_shielded_balance"], 0)

        # After backup, mint + shield succeeds
        self.haven.create_backup(wallet["wallet_id"])
        res = self.bridge.mint_and_enter_haven(
            tranche_id=t["tranche_id"],
            wallet_id=wallet["wallet_id"],
            auto_shield=True,
        )
        self.assertFalse(res["broadcast"])
        self.assertEqual(res["wallet"]["sbtc_shielded_balance"], 10_000_000)

    def test_l2_fallback_csv_enforcement_watchtower_drill_and_zero_secrets(self) -> None:
        wallet = self.haven.create_wallet(label="Alice", network="signet")
        self.haven.create_backup(wallet["wallet_id"])

        t1 = self.bridge.create_tranche(label="L2 Tranche", network="signet", amount_sats=10_000_000)
        self.bridge.deposit_tranche(t1["tranche_id"], confirmations=6)
        self.bridge.mint_and_enter_haven(tranche_id=t1["tranche_id"], wallet_id=wallet["wallet_id"], auto_shield=True)

        # Exit 6M sats -> requires fresh backup (state version incremented on shield!) + privacy downgrade ack
        with self.assertRaisesRegex(ValueError, "Privacy Downgrade"):
            self.bridge.start_exit_to_cold_vault(
                wallet_id=wallet["wallet_id"],
                amount_sats=6_000_000,
                acknowledge_privacy_downgrade=False,
            )
        with self.assertRaisesRegex(ValueError, "BACKUP_REQUIRED"):
            self.bridge.start_exit_to_cold_vault(
                wallet_id=wallet["wallet_id"],
                amount_sats=6_000_000,
                acknowledge_privacy_downgrade=True,
            )

        self.haven.create_backup(wallet["wallet_id"])
        exited = self.bridge.start_exit_to_cold_vault(
            wallet_id=wallet["wallet_id"],
            amount_sats=6_000_000,
            acknowledge_privacy_downgrade=True,
        )
        eid = exited["epoch"]["epoch_id"]
        self.assertFalse(exited["broadcast"])
        self.assertTrue(exited["destination_vault"]["p2sh_address"].startswith("2"))

        # Stage issuer-absent L2 fallback
        staged = self.bridge.execute_redemption_payout(epoch_id=eid, path="l2_arb_fallback", advance_csv_blocks=False)
        self.assertEqual(staged["epoch"]["status"], "STAGED_AWAITING_CSV")
        self.assertEqual(self.bridge.engine.regime, "FROZEN_STAGING")
        self.assertFalse(staged["broadcast"])

        # Early U1_arb release at +500 < 1008 blocks MUST fail in Bitcoin Script VM!
        with self.assertRaisesRegex(ValueError, "Script VM"):
            self.bridge.complete_l2_release(epoch_id=eid, advance_blocks=500)

        # Completing remaining blocks (>= 1008 total) succeeds!
        paid = self.bridge.complete_l2_release(epoch_id=eid, advance_blocks=508)
        self.assertEqual(paid["epoch"]["status"], "PAID_L2_ARB_FALLBACK")
        self.assertTrue(paid["epoch"]["paid"])
        self.assertFalse(paid["broadcast"])
        self.assertEqual(self.bridge.engine.regime, "OPEN")
        self.assertEqual(paid["destination_vault"]["funding"]["prev_sats"], 6_000_000)
        self.assertTrue(paid["conservation"]["conservation_invariant_ok"])
        self.assertEqual(paid["conservation"]["verified_locked_sats"], 4_000_000)
        self.assertEqual(paid["conservation"]["shielded_pool_supply"], 4_000_000)

        # Watchtower clawback drill on a fresh active tranche
        t2 = self.bridge.create_tranche(label="Watchtower Tranche", network="signet", amount_sats=10_000_000)
        self.bridge.deposit_tranche(t2["tranche_id"], confirmations=6)
        drill = self.bridge.simulate_watchtower_clawback(t2["tranche_id"])
        self.assertEqual(drill["regime_during_stage"], "FROZEN_STAGING")
        self.assertEqual(drill["regime_after_clawback"], "OPEN")
        self.assertFalse(drill["broadcast"])

        # Zero secrets in overview or persisted state file!
        overview_raw = json.dumps(self.bridge.get_overview())
        state_raw = self.bridge.state_path.read_text(encoding="utf-8")
        all_secrets = self.bridge.known_secrets() + self.pqsb.known_secrets() + self.haven.known_secrets()
        self.assertGreater(len(all_secrets), 10)
        for sec in all_secrets:
            self.assertNotIn(sec, overview_raw)
            self.assertNotIn(sec, state_raw)


if __name__ == "__main__":
    unittest.main()
