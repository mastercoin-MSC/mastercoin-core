"""Unit tests for Easy QSB + Private Haven safety guards, Base58Check, and local QR SVG."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from haven_core.guards import (
    MAINNET_CONFIRMATION_PHRASE,
    PQSB_PROFILES,
    assert_no_secret_in_argv_or_text,
    audit_config_a_grind_bundle,
    make_classical_address,
    validate_classical_address,
    validate_hit_out_path,
    validate_pqsb_spend_preflight,
    validate_private_address,
    validate_pubkey33_hex,
)
from haven_core.qr_svg import build_qr_matrix, render_qr_svg


class TestGuards(unittest.TestCase):
    def setUp(self) -> None:
        self.signet_p2sh = make_classical_address("signet", "p2sh", b"\x11" * 20)
        self.signet_rec = make_classical_address("signet", "p2pkh", b"\x22" * 20)
        self.signet_chg = make_classical_address("signet", "p2pkh", b"\x33" * 20)
        self.mainnet_p2sh = make_classical_address("mainnet", "p2sh", b"\x44" * 20)
        self.mainnet_rec = make_classical_address("mainnet", "p2pkh", b"\x55" * 20)
        self.mainnet_chg = make_classical_address("mainnet", "p2pkh", b"\x66" * 20)

    def test_classical_address_and_class_c_guards(self) -> None:
        # Valid Signet & Mainnet classical addresses pass
        self.assertEqual(validate_classical_address(self.signet_rec, "signet")["kind"], "p2pkh")
        self.assertEqual(validate_classical_address(self.signet_p2sh, "signet")["kind"], "p2sh")
        self.assertEqual(validate_classical_address(self.mainnet_rec, "mainnet")["kind"], "p2pkh")

        # Bech32 / Taproot refused
        for bad in (
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
            "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
            "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv",
        ):
            with self.assertRaises(ValueError):
                validate_classical_address(bad, "signet")
            with self.assertRaises(ValueError):
                validate_classical_address(bad, "mainnet")

        # Cross-network refused
        with self.assertRaises(ValueError):
            validate_classical_address(self.mainnet_rec, "signet")
        with self.assertRaises(ValueError):
            validate_classical_address(self.signet_rec, "mainnet")

    def test_qsb_spend_blocked_at_zero_confirmations_and_lock_self(self) -> None:
        common = dict(
            network="signet",
            profile_name="rehearsal56",
            vault_address=self.signet_p2sh,
            vault_status="FUNDED_UNCONFIRMED",
            confirmations=0,
            mtp=1_796_000_000,
            prev_sats=100_000,
            recipient_address=self.signet_rec,
            recipient_sats=10_000,
            change_address=self.signet_chg,
            change_sats=85_000,
            max_trials=10_000,
            omni_payload_hex="00000000000000010000000005f5e100",
        )
        with self.assertRaisesRegex(ValueError, "confirmations"):
            validate_pqsb_spend_preflight(**common)

        # Lock-self as recipient or change must be refused pre-burn
        common["confirmations"] = 1
        common["vault_status"] = "FUNDED_CONFIRMED"
        with self.assertRaisesRegex(ValueError, "retiring"):
            validate_pqsb_spend_preflight(**{**common, "recipient_address": self.signet_p2sh})
        with self.assertRaisesRegex(ValueError, "retiring"):
            validate_pqsb_spend_preflight(**{**common, "change_address": self.signet_p2sh})
        # Change == recipient refused
        with self.assertRaisesRegex(ValueError, "distinct"):
            validate_pqsb_spend_preflight(**{**common, "change_address": self.signet_rec})

        # Valid spend returns exact [OP_RETURN, change, recipient] layout
        ok = validate_pqsb_spend_preflight(**common)
        self.assertTrue(ok["ok"])
        self.assertEqual([o["vout"] for o in ok["outputs_layout"]], [0, 1, 2])
        self.assertEqual(ok["outputs_layout"][0]["type"], "OP_RETURN")
        self.assertTrue(ok["outputs_layout"][1]["type"].startswith("CHANGE"))
        self.assertTrue(ok["outputs_layout"][2]["type"].startswith("RECIPIENT"))

    def test_fee_dust_and_trial_sizing_guards(self) -> None:
        base = dict(
            network="signet",
            profile_name="bits80",
            vault_address=self.signet_p2sh,
            vault_status="FUNDED_CONFIRMED",
            confirmations=2,
            mtp=1_796_000_000,
            prev_sats=100_000,
            recipient_address=self.signet_rec,
            recipient_sats=10_000,
            change_address=self.signet_chg,
            change_sats=85_000,
            max_trials=PQSB_PROFILES["bits80"].recommended_max_trials,
            omni_payload_hex="00000000000000010000000005f5e100",
        )
        # Sub-dust recipient refused
        with self.assertRaisesRegex(ValueError, "dust"):
            validate_pqsb_spend_preflight(**{**base, "recipient_sats": 545})
        # Sub-relay fee (500 sats) refused
        with self.assertRaisesRegex(ValueError, "relay floor"):
            validate_pqsb_spend_preflight(**{**base, "change_sats": 89_500})
        # Excessive fee (>100,000 sats) refused
        with self.assertRaisesRegex(ValueError, "ceiling"):
            validate_pqsb_spend_preflight(**{**base, "prev_sats": 500_000, "change_sats": 100_000})
        # Undersized --max-trials (<20x expected) refused
        with self.assertRaisesRegex(ValueError, "20x"):
            validate_pqsb_spend_preflight(**{**base, "max_trials": 100_000})

    def test_mainnet_hard_locks(self) -> None:
        base = dict(
            network="mainnet",
            profile_name="bits80",
            vault_address=self.mainnet_p2sh,
            vault_status="FUNDED_CONFIRMED",
            confirmations=1,
            mtp=1_796_000_000,
            prev_sats=100_000,
            recipient_address=self.mainnet_rec,
            recipient_sats=10_000,
            change_address=self.mainnet_chg,
            change_sats=85_000,
            max_trials=PQSB_PROFILES["bits80"].recommended_max_trials,
            omni_payload_hex="00000000000000010000000005f5e100",
        )
        # Locked by default
        with self.assertRaisesRegex(ValueError, "locked"):
            validate_pqsb_spend_preflight(**base)
        # Wrong phrase refused
        with self.assertRaisesRegex(ValueError, "exact typed confirmation"):
            validate_pqsb_spend_preflight(**{**base, "mainnet_unlocked": True, "mainnet_confirmation": "yes"})
        # rehearsal56 always refused on mainnet even with confirmation
        with self.assertRaisesRegex(ValueError, "rehearsal56"):
            validate_pqsb_spend_preflight(**{
                **base,
                "profile_name": "rehearsal56",
                "mainnet_unlocked": True,
                "mainnet_confirmation": MAINNET_CONFIRMATION_PHRASE,
            })
        # Valid explicit mainnet preview passes
        res = validate_pqsb_spend_preflight(**{
            **base,
            "mainnet_unlocked": True,
            "mainnet_confirmation": MAINNET_CONFIRMATION_PHRASE,
        })
        self.assertTrue(res["ok"])

    def test_hit_out_anti_alias_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            seed = p / "v.seed"
            reg = p / "v.lock"
            good = p / "v.hit.json"
            seed.write_text("x", encoding="utf-8")
            reg.write_text("y", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "registry"):
                validate_hit_out_path(reg, reg, seed)
            with self.assertRaisesRegex(ValueError, "seed"):
                validate_hit_out_path(seed, reg, seed)
            with self.assertRaisesRegex(ValueError, "device"):
                validate_hit_out_path(Path("NUL"), reg, seed)
            validate_hit_out_path(good, reg, seed)

    def test_secret_hygiene_and_delegated_bundle_audit(self) -> None:
        fake_seed = "ab" * 32
        with self.assertRaisesRegex(ValueError, "--seed-hex"):
            assert_no_secret_in_argv_or_text(["mastercoin-pqsb", "--seed-hex", fake_seed], "")
        with self.assertRaisesRegex(ValueError, "raw secret"):
            assert_no_secret_in_argv_or_text(["mastercoin-pqsb"], f"leaked={fake_seed}", [fake_seed])

        # Public Config A bundle passes; secret-containing bundle triggers SECURITY STOP
        good_bundle = {
            "network": "signet",
            "contains_preimages": False,
            "tx_template_hex": "0200000001",
            "witness_commitments_hash": "deadbeef",
        }
        self.assertTrue(audit_config_a_grind_bundle(good_bundle)["audit_passed"])
        with self.assertRaisesRegex(ValueError, "SECURITY STOP"):
            audit_config_a_grind_bundle({**good_bundle, "hors_preimage_0": "ff" * 32})
        with self.assertRaisesRegex(ValueError, "SECURITY STOP"):
            audit_config_a_grind_bundle({**good_bundle, "contains_preimages": True})

    def test_private_address_hrp_and_pubkey33_validation(self) -> None:
        valid_signet = "smscp1" + "q" * 58
        valid_testnet = "tmscp1" + "q" * 58
        self.assertEqual(validate_private_address(valid_signet, "signet")["hrp"], "smscp1")
        # Cross-network rejected
        with self.assertRaisesRegex(ValueError, "cross-network"):
            validate_private_address(valid_testnet, "signet")
        # Mainnet rejected unconditionally
        with self.assertRaisesRegex(ValueError, "mainnet"):
            validate_private_address("mscp1" + "q" * 58, "mainnet")
        # Pubkey33 validation
        pk = "02" + "1a" * 32
        self.assertEqual(validate_pubkey33_hex(pk), pk)
        with self.assertRaises(ValueError):
            validate_pubkey33_hex("04" + "1a" * 32)

    def test_local_qr_svg_generator(self) -> None:
        uri = f"bitcoin:{self.signet_p2sh}?amount=0.001&label=Mastercoin+QSB+Vault"
        mat = build_qr_matrix(uri)
        self.assertEqual(len(mat), len(mat[0]))
        self.assertGreaterEqual(len(mat), 25)
        svg = render_qr_svg(uri)
        self.assertTrue(svg.startswith('<svg xmlns="http://www.w3.org/2000/svg" '))
        self.assertIn("<rect ", svg)
        self.assertNotIn("href=", svg)
        self.assertNotIn("<image", svg)
        self.assertNotIn("https://", svg)


if __name__ == "__main__":
    unittest.main()
