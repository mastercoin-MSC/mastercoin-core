"""Unit and integration tests for `signet_musd_demo.py` and `contrib/signet-verifier/verifier.py`
Pegged Currency (`Types 54-pegged, 57-62`) + `MCPR1` Proof-of-Reserve (`Type 200`) decoding."""

from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

from contrib.mastercoin.tools import signet_musd_demo


class TestSignetVerifierPegAndMcpr1Decoding(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.verifier = signet_musd_demo.load_signet_verifier_module()

    def test_verifier_decodes_peg_types_54_57_to_62_and_rejects_malformed(self) -> None:
        # Phase B Type 54-pegged mUSD payload (2 oracles)
        header = struct.pack(">HHBHI", 0, 54, 1, 2, 0)
        cstrs = b"Pegged\x00USD\x00mUSD\x00https://signet.mastercoin.org\x00Phase B\x00"
        oracles = [
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
        ]
        trailing = struct.pack(
            ">BBIQQHHQHBB",
            1,  # peg_flag
            2,  # Phase B
            3,  # bond_property
            0,
            0,
            12000,
            6,
            100_000_000,
            144,
            2,
            2,
        ) + b"".join(a.encode("ascii") + b"\x00" for a in oracles)
        dec54 = self.verifier.decode_class_c((header + cstrs + trailing).hex())["decoded_payload"]
        self.assertEqual(dec54["type"], "Create Pegged Property (Phase B USD Parity)")
        self.assertEqual(dec54["name"], "mUSD")
        self.assertEqual(dec54["peg"]["coverage_buffer_bps"], 12000)
        self.assertEqual(dec54["peg"]["oracles"], oracles)

        # Duplicate oracle in Type 54-pegged trailing block must NOT decode as valid peg
        dup_trailing = struct.pack(
            ">BBIQQHHQHBB", 1, 2, 3, 0, 0, 12000, 6, 100_000_000, 144, 2, 2
        ) + (oracles[0].encode("ascii") + b"\x00") * 2
        dec_dup = self.verifier.decode_class_c((header + cstrs + dup_trailing).hex())["decoded_payload"]
        self.assertNotIn("peg", dec_dup)

        # Type 59 cancel (amount=0), Type 60 withdraw request, Type 61 attestation, Type 62 oracle update
        p59_cancel = struct.pack(">HHIQ", 0, 59, 5, 0).hex()
        self.assertEqual(
            self.verifier.decode_class_c(p59_cancel)["decoded_payload"]["type"],
            "Peg Redeem Cancel",
        )
        p60 = struct.pack(">HHIQB", 0, 60, 5, 50_000_000, 0).hex()
        dec60 = self.verifier.decode_class_c(p60)["decoded_payload"]
        self.assertEqual(dec60["action"], "request")
        p61 = struct.pack(">HHIQQ", 0, 61, 5, 96_000_0000_0000, 1_020_000_000).hex()
        dec61 = self.verifier.decode_class_c(p61)["decoded_payload"]
        self.assertEqual(dec61["price_usd"], "96000.00000000")
        self.assertEqual(dec61["backed_supply"], "10.20000000")
        p62 = (
            struct.pack(">HHIBB", 0, 62, 5, 2, 2)
            + b"".join(a.encode("ascii") + b"\x00" for a in oracles)
        ).hex()
        dec62 = self.verifier.decode_class_c(p62)["decoded_payload"]
        self.assertEqual(dec62["oracle_threshold"], 2)
        self.assertEqual(dec62["oracles"], oracles)

    def test_verifier_decodes_mcpr1_and_rejects_insolvent_anchor_and_loads_featured_musd(self) -> None:
        # Valid 72-byte MCPR1 inside Type 200 (76-byte Class C payload)
        exp_48 = (1_800_000_000).to_bytes(8, "big")[2:8]
        digest = bytes.fromhex("cd" * 32)
        mcpr_good = (
            b"MCPR1\x01"
            + struct.pack(">IQQQ", 5, 1, 100_000_0000_0000, 105_000_0000_0000)
            + exp_48
            + digest
        )
        p200_good = (struct.pack(">HH", 0, 200) + mcpr_good).hex()
        dec_good = self.verifier.decode_class_c(p200_good)["decoded_payload"]
        self.assertEqual(dec_good["type"], "Proof-of-Reserve Anchor (MCPR1)")
        self.assertEqual(dec_good["mcpr1"]["reserve_ratio_bps"], 10500)
        self.assertTrue(dec_good["mcpr1"]["self_reported_solvent"])
        self.assertFalse(dec_good["mcpr1"]["solvency_verified"])
        self.assertFalse(dec_good["mcpr1"]["l1_anchor_verified"])

        # Insolvent MCPR1 (reserves < circulating) must NOT mark mcpr1 decoded/solvent
        mcpr_bad = (
            b"MCPR1\x01"
            + struct.pack(">IQQQ", 5, 1, 100_000_0000_0000, 99_000_0000_0000)
            + exp_48
            + digest
        )
        p200_bad = (struct.pack(">HH", 0, 200) + mcpr_bad).hex()
        dec_bad = self.verifier.decode_class_c(p200_bad)["decoded_payload"]
        self.assertNotIn("mcpr1", dec_bad)

        # load_featured_musd validates entries and ignores malformed items
        with tempfile.TemporaryDirectory() as td:
            fpath = Path(td) / "featured-musd.json"
            fpath.write_text(
                '{"musd":[{"label":"Create mUSD","txid":"'
                + ("ab" * 32)
                + '","block":337500},{"label":"bad","txid":"not-hex"}]}',
                encoding="utf-8",
            )
            old_env = os.environ.get("SIGNET_FEATURED_MUSD_JSON")
            os.environ["SIGNET_FEATURED_MUSD_JSON"] = str(fpath)
            try:
                loaded = self.verifier.load_featured_musd()
            finally:
                if old_env is None:
                    os.environ.pop("SIGNET_FEATURED_MUSD_JSON", None)
                else:
                    os.environ["SIGNET_FEATURED_MUSD_JSON"] = old_env
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0]["txid"], "ab" * 32)
            self.assertEqual(loaded[0]["block"], 337500)

            # Boolean block heights (`true`/`false`) must not be accepted as integer heights
            fpath.write_text(
                json.dumps({"musd": [{"label": "Bool Block", "txid": "cd" * 32, "block": True}]}),
                encoding="utf-8",
            )
            os.environ["SIGNET_FEATURED_MUSD_JSON"] = str(fpath)
            try:
                loaded_bool = self.verifier.load_featured_musd()
            finally:
                if old_env is None:
                    os.environ.pop("SIGNET_FEATURED_MUSD_JSON", None)
                else:
                    os.environ["SIGNET_FEATURED_MUSD_JSON"] = old_env
            self.assertEqual(len(loaded_bool), 1)
            self.assertNotIn("block", loaded_bool[0])

        # Truncated OP_PUSHDATA1/2/4 in read_push must return None
        self.assertIsNone(self.verifier.read_push(b"\x4c\x10abcd", 0))
        self.assertIsNone(self.verifier.read_push(b"\x4d\x10\x00abcd", 0))
        self.assertIsNone(self.verifier.read_push(b"\x4e\x10\x00\x00\x00abcd", 0))

        # Non-MCPR1 Type 200 AnyData (e.g. MCQR) must not fall into generic 16-byte property/amount fallback
        mcqr_payload = (b"\x00\x00\x00\xc8" + b"MCQR" + b"\x01" + b"\xaa" * 32).hex()
        mcqr_dec = self.verifier.decode_class_c(mcqr_payload)["decoded_payload"]
        self.assertEqual(mcqr_dec["type"], "Any Data")
        self.assertNotIn("property", mcqr_dec)
        self.assertNotIn("amount", mcqr_dec)


class TestSignetMusdDemoGuardrailsAndRehearsal(unittest.TestCase):
    def test_mainnet_refusal_and_wif_redaction_and_chained_dry_broadcast(self) -> None:
        # Mainnet, Testnet Exodus, and shielded addresses must be refused on L1 sender/recipient flags
        for bad_addr in (
            "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
            "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv",
            "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc7ef2k",
            "smsc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqx8p2r9",
        ):
            with self.assertRaises(ValueError):
                signet_musd_demo.validate_signet_only_address(bad_addr)

        # allow_shielded=True permits smsc1... only
        signet_musd_demo.validate_signet_only_address(
            "smsc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqx8p2r9",
            allow_shielded=True,
        )

        # Mainnet WIF ('K...' / 'L...' / '5...') and uncompressed '9...' WIF on p2wpkh must be refused
        with self.assertRaises(ValueError):
            signet_musd_demo.parse_signet_utxo_spec(
                f"{'11' * 32}:0:50000:p2wpkh:KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
            )
        with self.assertRaises(ValueError):
            signet_musd_demo.parse_signet_utxo_spec(
                f"{'11' * 32}:0:50000:p2wpkh:92Pg46rUhgTT7romnV7iGW6W1gbGdeezqdbJCzShkCsYNzyyNcc"
            )

        # Malformed --utxo error and scrub_secrets must NEVER leak WIF secret
        secret_wif = "cNJFgo1driFnPcBdBX8BrJrpxchBWXwXCvNH5SoSkdcF6JXXwHMm"
        with self.assertRaises(ValueError) as ctx:
            signet_musd_demo.parse_signet_utxo_spec(
                f"{'11' * 32}:0:50000:p2wpkh:{secret_wif}:extra"
            )
        self.assertNotIn(secret_wif, str(ctx.exception))
        self.assertNotIn(secret_wif, signet_musd_demo.scrub_secrets(f"cmd failed with {secret_wif}"))

        # 4-field --utxo works with wif_override and rejects missing wif_override
        with self.assertRaises(ValueError):
            signet_musd_demo.parse_signet_utxo_spec(f"{'11' * 32}:0:50000:p2wpkh")
        parsed4 = signet_musd_demo.parse_signet_utxo_spec(
            f"{'11' * 32}:0:50000:p2wpkh", wif_override=secret_wif
        )
        self.assertEqual(parsed4[4], secret_wif)

    def test_signet_musd_demo_end_to_end_rehearsal_and_mock_broadcast(self) -> None:
        repo_root = Path(__file__).resolve().parents[4]
        bin_dir = repo_root / "rust" / "target" / "release"
        required = (
            "mastercoin-peg-oracle",
            "mastercoin-bitvm-watcher",
            "mastercoin-issuer",
            "mastercoin-tx",
        )
        if not all((bin_dir / b).is_file() for b in required):
            self.skipTest("release binaries not built in rust/target/release")

        verifier_mod = signet_musd_demo.load_signet_verifier_module()
        bins = {b: bin_dir / b for b in required}

        c1 = signet_musd_demo.check_phase_b_mbtc_musd_peg(bins, verifier_mod)
        self.assertTrue(c1.passed, c1.detail)
        c2 = signet_musd_demo.check_mcpr1_por_usd_issuance(bins, verifier_mod)
        self.assertTrue(c2.passed, c2.detail)

        # Test chained 4-tx Signet broadcaster with 4-field --utxo + wif_override and omitted --sender-address
        actor = signet_musd_demo.derive_signet_actor(bins["mastercoin-peg-oracle"], 44)
        other_actor = signet_musd_demo.derive_signet_actor(bins["mastercoin-peg-oracle"], 45)
        posted_raw: list[str] = []
        with tempfile.TemporaryDirectory() as td:
            fjson = Path(td) / "featured-musd.json"
            out = signet_musd_demo.broadcast_signet_musd_lifecycle(
                bins,
                f"{'55' * 32}:0:50000:p2wpkh",
                wif_override=actor["wif"],
                sender_address=None,
                recipient_address=None,
                property_id_hint=7,
                fee_rate_sat_vb=2,
                tx_post_url="https://example.invalid/tx",
                write_featured_json=fjson,
                post_fn=lambda _url, raw_hex: (posted_raw.append(raw_hex) or "ok"),
            )
            self.assertTrue(out["ok"])
            self.assertEqual(out["sender"], actor["tb1q"])
            self.assertEqual(len(out["transactions"]), 4)
            self.assertEqual(len(posted_raw), 4)
            self.assertTrue(fjson.is_file())

            # Invalid property_id_hint (< 3) and omitted --property-id on CLI must fail closed!
            with self.assertRaises(ValueError):
                signet_musd_demo.broadcast_signet_musd_lifecycle(
                    bins,
                    f"{'55' * 32}:0:50000:p2wpkh",
                    wif_override=actor["wif"],
                    sender_address=None,
                    recipient_address=None,
                    property_id_hint=2,
                    fee_rate_sat_vb=2,
                    tx_post_url="https://example.invalid/tx",
                    write_featured_json=None,
                    post_fn=lambda _url, _raw_hex: "ok",
                )
            rc_missing_pid = signet_musd_demo.main([
                "--no-cargo",
                "--rust-bin-dir",
                str(bin_dir),
                "--broadcast-signet",
                "--utxo",
                f"{'55' * 32}:0:50000:p2wpkh",
            ])
            self.assertNotEqual(rc_missing_pid, 0)

            # Mismatched --sender-address must fail closed before broadcasting anything
            with self.assertRaises(ValueError):
                signet_musd_demo.broadcast_signet_musd_lifecycle(
                    bins,
                    f"{'55' * 32}:0:50000:p2wpkh",
                    wif_override=actor["wif"],
                    sender_address=other_actor["tb1q"],
                    recipient_address=None,
                    property_id_hint=7,
                    fee_rate_sat_vb=2,
                    tx_post_url="https://example.invalid/tx",
                    write_featured_json=None,
                    post_fn=lambda _url, _raw_hex: "ok",
                )


if __name__ == "__main__":
    unittest.main()
