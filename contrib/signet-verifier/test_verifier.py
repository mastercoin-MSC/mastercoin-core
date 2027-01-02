#!/usr/bin/env python3
"""Unit tests for contrib/signet-verifier/verifier.py covering all 26 active
Omni/Mastercoin transaction types from the 30 Dec 2026 public Signet sweep
(blocks 337475-337479), DEx Purchase summary formatting, indivisible NFT
Grant formatting, and regressions for MCPR1, Pegged (54-pegged, 57-62), and
shielded MCPT decoding.
"""

import importlib.util
from pathlib import Path
import struct
import unittest


def _load_verifier():
    path = Path(__file__).resolve().parent / "verifier.py"
    spec = importlib.util.spec_from_file_location("signet_verifier", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


# Real Class C OP_RETURN payloads confirmed on public Bitcoin Signet
# in blocks 337475-337479 (30 Dec 2026 all-types sweep).
SIGNET_SWEEP_PAYLOADS = {
    0: (
        "4282e0187d11ba65437d83bb26ff952b2879e144c54b7f3293ace08e8b62e2e0",
        "000000000000000300000002540be400",
    ),
    3: (
        "8870c006543d9b529a5a5d04e9fb357b7501c1a38f6d19f5ad8c7f33078f78b4",
        "0000000300000004000000003b9aca00",
    ),
    4: (
        "ee44672357ef4ea46ed88494383a643450c34b22afc8bf022dd68e05145e4f6e",
        "0000000401",
    ),
    5: (
        "ce9abe330da78dc1224f1554ca466d47137588143bb46077470a880afd6318da",
        "000000050000000600000000000000020000000000000002",
    ),
    7: (
        "df5f417056d07c55b99c0e51eafe3b759ea8b7caa2f41c66b3b4803b6f31aa27",
        "0000000700000004030100000002540be4000200000002540be4000300000002540be400",
    ),
    20: (
        "bc7379eb2557d9853eff6fc6a885568b9cd0f4e658872292f18261429147a834",
        "0001001400000004000000003b9aca00000000000000271014000000000000012c01",
    ),
    22: (
        "162376ac0b2e4ef5514acdd2cb3d76c19c43b3a3a2b697840be636d7ce217eb4",
        "0000001600000004000000003b9aca00",
    ),
    25: (
        "2ef13b92decf1413418bce6be0b34f3307f5ae93b0f58d3571ab6a929c57d644",
        "0000001900000004000000003b9aca0000000003000000003b9aca00",
    ),
    26: (
        "a59c920775fdb3a3ca33588b2183046b46aebce465e81e0a89b4f1e2cadecc22",
        "0000001a00000004000000003b9aca0000000003000000003b9aca00",
    ),
    27: (
        "6d1942930069cb3b9a375128099b82345cf43071904b3a76317d6a9e1f54ec2a",
        "0000001b0000000400000003",
    ),
    28: (
        "3f59a41783645367100cb9af5e2bc2810709ad470527a65d3643de8fe95eee01",
        "0000001c01",
    ),
    50: (
        "c666e408b62c48f934a60c5689997d64ce9df741b8291ef4358509d3bc5952f6",
        "000000320100020000000054004300536967466978007369676e65742e6d6173746572636f696e2e6f72670066697800000000174876e800",
    ),
    51: (
        "7d290b5223eebb85cb29f302c204484a97e5bfe0ce09edbbd4d1f175cd82f60b",
        "000000330100020000000054004300536967437264000063726f77640000000003000000003b9aca00000000006b3eb0a30000",
    ),
    53: (
        "2cb4eab73bd66637528f2c88c4dd0dce98178f757502005e15a157652314aa05",
        "0000003500000007",
    ),
    54: (
        "8c013c1b3581293fec04467a46afd20856973cdf7fe97292e56311369bbc914c",
        "0000003601000200000000540043005369674d616e007369676e65742e6d6173746572636f696e2e6f7267006d616e00",
    ),
    55: (
        "f0a9534fd87d439c8a9f522f5d7d30104cca07902655104a6a5c1e42ad4ffccd",
        "000000370000000500000006fc23ac006772616e744100",
    ),
    56: (
        "729d2b3c61c3911b556a65fd295a3153bf5b8b22308d6971bd91398491d30fc9",
        "0000003800000005000000012a05f2007265766f6b6500",
    ),
    70: (
        "160782ba86d42285f085bee8045b1116837ebc51c9cce46a42534128261f9531",
        "0000004600000005",
    ),
    71: (
        "0b876bc4fc67fce04861c59685d20a723dac86cc6d1f88467a5a2f84e36a472e",
        "0000004700000005",
    ),
    72: (
        "791a069deecd3d1c9161f9b9e7e2daf7ebaf14a9e54b7948cb5856e08f63286c",
        "0000004800000005",
    ),
    73: (
        "0c138c1e92edbc7772b626dabf2f8c8dc4d84b52ebea8a578dfe4f7c9d4300cd",
        "0000004900000005",
    ),
    74: (
        "37bf2ab0d0e120712eafa91f41bf7df9dd9c38b0630a486d9dd14fcc04e6fa23",
        "0000004a00000005",
    ),
    185: (
        "5108b3ceb35cb0b7257e746358d89ef302d60a89ccc1ef466c08a4dbb9e5fc3c",
        "000000b90000000500000002540be400ff8b02651baee6bc15bd215087361626ee5f0a9838",
    ),
    186: (
        "45f43291c368afdc737be58735f8ae2f9ba1e7c3bfc5fbb82d253d046de1ef02",
        "000000ba0000000500000002540be400ff8b02651baee6bc15bd215087361626ee5f0a9838",
    ),
    200: (
        "ea8ecb260b0338931a1450fb646182f157051e27ffb003873a4d1341428af6d2",
        "000000c84d6173746572636f696e205369676e657420416c6c2d547970657320537765657020323032362d31322d3330",
    ),
    201: (
        "0942830ac8fcbcf9b40d213530cdfdc76f0ad16d7fb03c9a6caa3b3bd85390f6",
        "000000c90000000600000000000000010000000000000001015369676e6574204e465420233100",
    ),
}


class TestSignetVerifierAllTypesDecode(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.v = _load_verifier()

    def _dec(self, typ: int, **kwargs):
        return self.v.decode_class_c(SIGNET_SWEEP_PAYLOADS[typ][1], **kwargs)["decoded_payload"]

    def test_all_26_active_types_have_names_and_clean_summaries(self) -> None:
        self.assertEqual(len(SIGNET_SWEEP_PAYLOADS), 26)
        for typ, (_txid, payload_hex) in SIGNET_SWEEP_PAYLOADS.items():
            dec = self.v.decode_class_c(payload_hex)["decoded_payload"]
            self.assertEqual(dec["tx_type"], typ)
            self.assertFalse(
                dec["type"].startswith("type "),
                f"Type {typ} still returned unnamed fallback: {dec['type']}",
            )
            summary = self.v._format_decoded_payload_summary(dec)
            self.assertNotIn("None", summary)
            self.assertNotIn("n/a", summary)

    def test_type_0_simple_send(self) -> None:
        d = self._dec(0)
        self.assertEqual(d["type"], "Simple Send")
        self.assertEqual(d["property"], 3)
        self.assertEqual(d["amount_raw"], 10_000_000_000)
        self.assertEqual(d["amount"], "100.00000000")

    def test_type_3_send_to_owners_and_v1_distribution_property(self) -> None:
        d = self._dec(3)
        self.assertEqual(d["type"], "Send to Owners")
        self.assertEqual(d["property"], 4)
        self.assertEqual(d["amount_raw"], 1_000_000_000)
        self.assertEqual(d["amount"], "10.00000000")
        self.assertNotIn("distribution_property", d)

        v1_hex = struct.pack(">HHIQI", 1, 3, 4, 500_000_000, 3).hex()
        d1 = self.v.decode_class_c(v1_hex)["decoded_payload"]
        self.assertEqual(d1["type"], "Send to Owners")
        self.assertEqual(d1["property"], 4)
        self.assertEqual(d1["amount"], "5.00000000")
        self.assertEqual(d1["distribution_property"], 3)

    def test_type_4_send_all_not_mislabeled(self) -> None:
        d = self._dec(4)
        self.assertEqual(d["type"], "Send All")
        self.assertEqual(d["ecosystem"], 1)
        self.assertEqual(d["ecosystem_name"], "main")
        self.assertNotIn("property", d)
        self.assertNotIn("amount", d)

    def test_type_5_send_non_fungible(self) -> None:
        d = self._dec(5)
        self.assertEqual(d["type"], "Send Non-Fungible")
        self.assertEqual(d["property"], 6)
        self.assertEqual(d["token_start"], 2)
        self.assertEqual(d["token_end"], 2)
        self.assertNotIn("amount", d)

    def test_type_7_send_to_many(self) -> None:
        d = self._dec(7)
        self.assertEqual(d["type"], "Send To Many")
        self.assertEqual(d["property"], 4)
        self.assertNotIn("amount", d)
        self.assertEqual(
            d["outputs"],
            [
                {"output": 1, "amount_raw": 10_000_000_000, "amount": "100.00000000"},
                {"output": 2, "amount_raw": 10_000_000_000, "amount": "100.00000000"},
                {"output": 3, "amount_raw": 10_000_000_000, "amount": "100.00000000"},
            ],
        )
        self.assertEqual(d["total_amount_raw"], 30_000_000_000)
        self.assertEqual(d["total_amount"], "300.00000000")

    def test_type_20_dex_sell_offer_and_type_22_dex_accept(self) -> None:
        d20 = self._dec(20)
        self.assertEqual(d20["type"], "DEx Sell Offer")
        self.assertEqual(d20["tx_version"], 1)
        self.assertEqual(d20["property"], 4)
        self.assertEqual(d20["amount_raw"], 1_000_000_000)
        self.assertEqual(d20["amount"], "10.00000000")
        self.assertEqual(d20["amount_desired_raw"], 10_000)
        self.assertEqual(d20["amount_desired"], "0.00010000")
        self.assertEqual(d20["payment_window"], 20)
        self.assertEqual(d20["min_accept_fee_raw"], 300)
        self.assertEqual(d20["min_accept_fee"], "0.00000300")
        self.assertEqual(d20["action_code"], 1)
        self.assertEqual(d20["action"], "new")

        d22 = self._dec(22)
        self.assertEqual(d22["type"], "DEx Accept Offer")
        self.assertEqual(d22["property"], 4)
        self.assertEqual(d22["amount"], "10.00000000")

    def test_types_25_to_28_metadex(self) -> None:
        d25 = self._dec(25)
        self.assertEqual(d25["type"], "MetaDEx Trade")
        self.assertEqual(d25["property_for_sale"], 4)
        self.assertEqual(d25["amount_for_sale"], "10.00000000")
        self.assertEqual(d25["property_desired"], 3)
        self.assertEqual(d25["amount_desired"], "10.00000000")
        self.assertNotIn("property", d25)
        self.assertNotIn("amount", d25)

        d26 = self._dec(26)
        self.assertEqual(d26["type"], "MetaDEx Cancel by Price")
        self.assertEqual(d26["property_for_sale"], 4)
        self.assertEqual(d26["amount_for_sale"], "10.00000000")
        self.assertEqual(d26["property_desired"], 3)
        self.assertEqual(d26["amount_desired"], "10.00000000")

        d27 = self._dec(27)
        self.assertEqual(d27["type"], "MetaDEx Cancel by Pair")
        self.assertEqual(d27["property_for_sale"], 4)
        self.assertEqual(d27["property_desired"], 3)

        d28 = self._dec(28)
        self.assertEqual(d28["type"], "MetaDEx Cancel by Ecosystem")
        self.assertEqual(d28["ecosystem"], 1)
        self.assertEqual(d28["ecosystem_name"], "main")

    def test_types_50_51_53_54_55_56_property_lifecycle(self) -> None:
        d50 = self._dec(50)
        self.assertEqual(d50["type"], "Create Property - Fixed")
        self.assertEqual(d50["name"], "SigFix")
        self.assertEqual(d50["amount"], "1000.00000000")

        d51 = self._dec(51)
        self.assertEqual(d51["type"], "Create Property - Variable")
        self.assertEqual(d51["ecosystem"], 1)
        self.assertEqual(d51["property_type"], 2)
        self.assertTrue(d51["divisible"])
        self.assertEqual(d51["category"], "T")
        self.assertEqual(d51["subcategory"], "C")
        self.assertEqual(d51["name"], "SigCrd")
        self.assertEqual(d51["url"], "")
        self.assertEqual(d51["data"], "crowd")
        self.assertEqual(d51["desired_property"], 3)
        self.assertEqual(d51["tokens_per_unit_raw"], 1_000_000_000)
        self.assertEqual(d51["tokens_per_unit"], "10.00000000")
        self.assertEqual(d51["deadline"], 1799270563)
        self.assertEqual(d51["early_bonus"], 0)
        self.assertEqual(d51["issuer_percentage"], 0)

        d53 = self._dec(53)
        self.assertEqual(d53["type"], "Close Crowdsale")
        self.assertEqual(d53["property"], 7)

        d54 = self._dec(54)
        self.assertEqual(d54["type"], "Create Property - Manual")
        self.assertEqual(d54["name"], "SigMan")
        self.assertNotIn("peg", d54)

        d55 = self._dec(55)
        self.assertEqual(d55["type"], "Grant Tokens")
        self.assertEqual(d55["property"], 5)
        self.assertEqual(d55["amount"], "300.00000000")
        self.assertEqual(d55["memo"], "grantA")

        d56 = self._dec(56)
        self.assertEqual(d56["type"], "Revoke Tokens")
        self.assertEqual(d56["property"], 5)
        self.assertEqual(d56["amount"], "50.00000000")
        self.assertEqual(d56["memo"], "revoke")

    def test_types_70_to_74_and_185_186_admin_and_freeze(self) -> None:
        expected = {
            70: "Change Issuer Address",
            71: "Enable Freezing",
            72: "Disable Freezing",
            73: "Add Delegate",
            74: "Remove Delegate",
        }
        for typ, name in expected.items():
            d = self._dec(typ)
            self.assertEqual(d["type"], name)
            self.assertEqual(d["property"], 5)
            self.assertNotIn("amount", d)

        for typ, name in ((185, "Freeze Property Tokens"), (186, "Unfreeze Property Tokens")):
            d = self._dec(typ)
            self.assertEqual(d["type"], name)
            self.assertEqual(d["property"], 5)
            self.assertEqual(d["amount_raw"], 10_000_000_000)
            self.assertEqual(d["amount"], "100.00000000")
            self.assertEqual(d["address_version"], 0xFF)
            self.assertEqual(d["address_hash"], "8b02651baee6bc15bd215087361626ee5f0a9838")

    def test_types_200_anydata_and_201_set_nft_data(self) -> None:
        d200 = self._dec(200)
        self.assertEqual(d200["type"], "Any Data")
        self.assertEqual(d200["data_utf8"], "Mastercoin Signet All-Types Sweep 2026-12-30")
        self.assertEqual(d200["data_bytes"], len("Mastercoin Signet All-Types Sweep 2026-12-30"))
        self.assertEqual(
            d200["data_hex"],
            b"Mastercoin Signet All-Types Sweep 2026-12-30".hex(),
        )
        self.assertNotIn("property", d200)
        self.assertNotIn("amount", d200)

        # Binary non-MCPR1 Type 200 (e.g. MCQR) keeps data_hex and omits data_utf8/property/amount
        mcqr_hex = (b"\x00\x00\x00\xc8" + b"MCQR\x01" + b"\xaa" * 32).hex()
        d_mcqr = self.v.decode_class_c(mcqr_hex)["decoded_payload"]
        self.assertEqual(d_mcqr["type"], "Any Data")
        self.assertIn("data_hex", d_mcqr)
        self.assertNotIn("data_utf8", d_mcqr)
        self.assertNotIn("property", d_mcqr)
        self.assertNotIn("amount", d_mcqr)

        d201 = self._dec(201)
        self.assertEqual(d201["type"], "Set Non-Fungible Token Data")
        self.assertEqual(d201["property"], 6)
        self.assertEqual(d201["token_start"], 1)
        self.assertEqual(d201["token_end"], 1)
        self.assertIs(d201["issuer"], True)
        self.assertEqual(d201["data"], "Signet NFT #1")
        self.assertNotIn("amount", d201)

    def test_indivisible_nft_grant_uses_integer_amount(self) -> None:
        # Live Signet tx a2728e8d92c27a2a4a8e5618e1469b66057f9f0e6f9c6cb2e4cf599f41496db9
        payload_hex = "000000370000000600000000000000026e6674626174636800"
        omni_tx = {
            "type_int": 55,
            "type": "Grant Property Tokens",
            "propertyid": 6,
            "divisible": False,
            "amount": "2",
            "tokenstart": "1",
            "tokenend": "2",
            "grantdata": "nftbatch",
            "valid": True,
        }
        d = self.v.decode_class_c(payload_hex, omni_tx=omni_tx)["decoded_payload"]
        self.assertEqual(d["type"], "Grant Tokens")
        self.assertEqual(d["property"], 6)
        self.assertEqual(d["amount_raw"], 2)
        self.assertEqual(d["amount"], "2")
        self.assertEqual(d["memo"], "nftbatch")

    def test_summary_formatting_omits_none_and_derives_dex_purchase_valid(self) -> None:
        # DEx Purchase live tx 21f536fee64e014b5c6bdc090f8887b3801c1d687da549a32917423236026eb6
        dex_purchase = {
            "txid": "21f536fee64e014b5c6bdc090f8887b3801c1d687da549a32917423236026eb6",
            "type": "DEx Purchase",
            "purchases": [
                {
                    "vout": 0,
                    "amountpaid": "0.00010000",
                    "propertyid": 4,
                    "amountbought": "10.00000000",
                    "valid": True,
                }
            ],
        }
        s_dex = self.v._format_omni_summary(dex_purchase)
        self.assertEqual(
            s_dex,
            "Mastercoin DEx Purchase, property 4, bought 10.00000000, valid=True",
        )
        self.assertNotIn("None", s_dex)

        # Invalid DEx Purchase derives valid=False
        dex_purchase_bad = {
            "type": "DEx Purchase",
            "purchases": [
                {"propertyid": 4, "amountbought": "10.00000000", "valid": True},
                {"propertyid": 4, "amountbought": "5.00000000", "valid": False},
            ],
        }
        self.assertIn("valid=False", self.v._format_omni_summary(dex_purchase_bad))

        # Send All, Send To Many, MetaDEx Trade, Close Crowdsale, Any Data: never "None"
        samples = [
            {"type": "Send All", "ecosystem": "main", "subsends": [{"propertyid": 4}], "valid": True},
            {"type": "Send To Many", "propertyid": 4, "totalamount": "300.00000000", "receivers": [1, 2, 3], "valid": True},
            {"type": "MetaDEx trade", "propertyidforsale": 4, "amountforsale": "10.00000000", "propertyiddesired": 3, "amountdesired": "10.00000000", "valid": True},
            {"type": "MetaDEx cancel-pair", "propertyidforsale": 4, "propertyiddesired": 3, "valid": True},
            {"type": "MetaDEx cancel-ecosystem", "ecosystem": "main", "valid": True},
            {"type": "Close Crowdsale", "propertyid": 7, "valid": True},
            {"type": "Set Non-Fungible Token Data", "propertyid": 6, "valid": True},
            {"type": "Any Data", "valid": True},
        ]
        for o in samples:
            s = self.v._format_omni_summary(o)
            self.assertNotIn("None", s, f"Summary contained literal None: {s}")
            self.assertIn("valid=True", s)

    def test_no_regressions_mcpr1_pegged_and_shielded_mcpt(self) -> None:
        # MCPR1 Type 200
        exp_48 = (1_800_000_000).to_bytes(8, "big")[2:8]
        digest = bytes.fromhex("cd" * 32)
        mcpr = b"MCPR1\x01" + struct.pack(">IQQQ", 5, 1, 100_000_000, 105_000_000) + exp_48 + digest
        d_mcpr = self.v.decode_class_c((struct.pack(">HH", 0, 200) + mcpr).hex())["decoded_payload"]
        self.assertEqual(d_mcpr["type"], "Proof-of-Reserve Anchor (MCPR1)")
        self.assertEqual(d_mcpr["mcpr1"]["reserve_ratio_bps"], 10500)

        # Pegged Type 57 Bond Deposit
        d57 = self.v.decode_class_c(struct.pack(">HHIQ", 0, 57, 5, 250_000_000).hex())["decoded_payload"]
        self.assertEqual(d57["type"], "Peg Bond Deposit")
        self.assertEqual(d57["amount"], "2.50000000")

        # Shielded MCPT leaf parser sanity
        wire = (
            b"MCPT"
            + bytes([1, 2])
            + struct.pack(">I", 1)
            + bytes([1])
            + struct.pack(">Q", 10_000_000)
            + bytes([0])
            + b"\x11" * 32  # root
            + b"\x22" * 64  # nullifiers
            + b"\x33" * 64  # commitments
            + bytes([0])  # shield_flag
            + struct.pack(">H", 0)  # memo_len
            + struct.pack(">I", 4)
            + b"\xde\xad\xbe\xef"
        )
        # OP_0 OP_IF <push wire> OP_ENDIF <push 32-byte xonly> OP_CHECKSIG
        leaf = b"\x00\x63\x4c" + bytes([len(wire)]) + wire + b"\x68\x20" + (b"\x44" * 32) + b"\xac"
        parsed = self.v.parse_mcpt_leaf(leaf)
        self.assertIsNotNone(parsed)
        self.assertTrue(parsed["canonical"])
        self.assertEqual(parsed["mode_name"], "Shield")
        self.assertEqual(parsed["delta"], "0.10000000")

    def test_redteam_mcpr1_spoofing_supply_underreport_and_expiry(self) -> None:
        from unittest import mock

        exp_48 = (1_850_000_000).to_bytes(8, "big")[2:8]
        digest = bytes.fromhex("cd" * 32)
        mcpr = b"MCPR1\x01" + struct.pack(">IQQQ", 3, 1, 10_000_000_000_000, 10_050_000_000_000) + exp_48 + digest
        payload_hex = (struct.pack(">HH", 0, 200) + mcpr).hex()

        # Bare offline packet decode must NEVER claim solvency_verified=True without node cross-check
        base_por = self.v.decode_class_c(payload_hex)["decoded_payload"]["mcpr1"]
        self.assertFalse(base_por["solvency_verified"])
        self.assertFalse(base_por["l1_anchor_verified"])
        self.assertTrue(base_por["self_reported_solvent"])

        real_issuer = "tb1qtqlw9fvp4d2pkdktvg6zca60hydqkxjuz9yayy"
        attacker = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
        tx_confirmed = {"confirmations": 10, "blocktime": 1_800_000_000}
        mc_valid = {"consensus_valid": True}

        # 1. Legitimate issuer + sufficient L1 supply + unexpired -> l1_anchor_verified=True
        with mock.patch.object(
            self.v,
            "rpc",
            return_value={"issuer": real_issuer, "totaltokens": "100000.00000000", "divisible": True, "name": "mUSD"},
        ):
            por_ok = dict(base_por)
            self.v.verify_mcpr1_on_node(por_ok, tx_confirmed, mc_valid, real_issuer, now_unix=1_800_000_100)
            self.assertTrue(por_ok["l1_anchor_verified"])
            self.assertTrue(por_ok["issuer_authorized"])
            self.assertTrue(por_ok["supply_covered"])
            self.assertFalse(por_ok["expired"])
            # Off-chain auditor dual-sig still required before solvency_verified
            self.assertFalse(por_ok["solvency_verified"])

        # 2. Third-party Type 200 spoofing (sender != property issuer) -> REJECTED
        with mock.patch.object(
            self.v,
            "rpc",
            return_value={"issuer": real_issuer, "totaltokens": "100000.00000000", "divisible": True, "name": "mUSD"},
        ):
            por_spoof = dict(base_por)
            self.v.verify_mcpr1_on_node(por_spoof, tx_confirmed, mc_valid, attacker, now_unix=1_800_000_100)
            self.assertFalse(por_spoof["l1_anchor_verified"])
            self.assertFalse(por_spoof["issuer_authorized"])
            self.assertEqual(por_spoof["verification_status"], "rejected_or_spoofed")

        # 3. Crooked issuer minted 500,000 mUSD on L1 while claiming 100,000 mUSD in MCPR1 -> REJECTED
        with mock.patch.object(
            self.v,
            "rpc",
            return_value={"issuer": real_issuer, "totaltokens": "500000.00000000", "divisible": True, "name": "mUSD"},
        ):
            por_under = dict(base_por)
            self.v.verify_mcpr1_on_node(por_under, tx_confirmed, mc_valid, real_issuer, now_unix=1_800_000_100)
            self.assertFalse(por_under["l1_anchor_verified"])
            self.assertFalse(por_under["supply_covered"])
            self.assertEqual(por_under["verification_status"], "rejected_or_spoofed")

        # 4. Expired MCPR1 anchor -> REJECTED
        with mock.patch.object(
            self.v,
            "rpc",
            return_value={"issuer": real_issuer, "totaltokens": "100000.00000000", "divisible": True, "name": "mUSD"},
        ):
            por_exp = dict(base_por)
            self.v.verify_mcpr1_on_node(por_exp, tx_confirmed, mc_valid, real_issuer, now_unix=1_900_000_000)
            self.assertFalse(por_exp["l1_anchor_verified"])
            self.assertTrue(por_exp["expired"])

    def test_redteam_polyglot_op_return_non_vin0_mcpt_and_private_bech32m(self) -> None:
        # 1. Polyglot OP_RETURN smuggling: push starting with b"xxxxomni" MUST be ignored like omnicored
        decoy_body = b"xxxxomni" + struct.pack(">HHIQ", 0, 0, 3, 999_000_000)
        real_body = b"omni" + struct.pack(">HHIQ", 0, 0, 3, 100)
        fake_tx = {
            "vout": [
                {"scriptPubKey": {"hex": (b"\x6a" + bytes([len(decoy_body)]) + decoy_body).hex()}},
                {"scriptPubKey": {"hex": (b"\x6a" + bytes([len(real_body)]) + real_body).hex()}},
            ]
        }
        found = self.v.find_omni_payloads(fake_tx)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["vout"], 1)
        self.assertEqual(found[0]["payload"], struct.pack(">HHIQ", 0, 0, 3, 100).hex())

        # 2. Non-vin[0] decoy MCPT witness must NOT be classified as active mcpt_carrier
        wire = (
            b"MCPT"
            + bytes([1, 2])
            + struct.pack(">I", 3)
            + bytes([1])
            + struct.pack(">Q", 10_000_000)
            + bytes([0])
            + b"\x11" * 32
            + b"\x22" * 64
            + b"\x33" * 64
            + bytes([0])
            + struct.pack(">H", 0)
            + struct.pack(">I", 4)
            + b"\xde\xad\xbe\xef"
        )
        xonly = b"\x44" * 32
        leaf = b"\x00\x63\x4c" + bytes([len(wire)]) + wire + b"\x68\x20" + xonly + b"\xac"
        ctrl = (b"\xc0" + xonly).hex()
        sig = ("aa" * 64)
        decoy_mcpt_tx = {
            "vin": [
                {"txid": "11" * 32, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": ["bb" * 71, "02" + "cc" * 32]},
                {"txid": "22" * 32, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig, leaf.hex(), ctrl]},
            ]
        }
        notes = self.v.analyze_inputs(decoy_mcpt_tx)
        self.assertEqual([n for n in notes if n.get("mcpt_carrier")], [])

        # 3. Unified private address BIP-350 Bech32m checksum validation
        valid_smsc = "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu"
        self.assertTrue(self.v.is_valid_private_address(valid_smsc))
        # Flip last checksum char ('u' -> 'q') -> must reject
        self.assertFalse(self.v.is_valid_private_address(valid_smsc[:-1] + "q"))
        # Legacy/internal smscpool1 prefix -> must reject
        self.assertFalse(self.v.is_valid_private_address("smscpool1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s"))

    def test_evm_reserve_disclosures_ssrf_and_por_inspect(self) -> None:
        import hashlib
        import json
        import os
        import tempfile
        from unittest import mock

        # 1. Exact integer ERC-20 decimal conversion (floor when > 8 decimals, reject > 18)
        self.assertEqual(self.v.evm_balance_to_willets(105_000_000_000, 6), 10_500_000_000_000)
        self.assertEqual(self.v.evm_balance_to_willets(1_000_000_009_999_999_999, 18), 100_000_000)
        with self.assertRaises(ValueError):
            self.v.evm_balance_to_willets(1, 19)

        # 2. SSRF guards reject http://, localhost, loopback, and link-local metadata endpoints
        for bad_url in (
            "http://ethereum-rpc.publicnode.com",
            "https://localhost/rpc",
            "https://127.0.0.1/rpc",
            "https://169.254.169.254/latest/meta-data/",
            "https://user:pass@example.com/rpc",
        ):
            with self.assertRaises(ValueError):
                self.v._validate_evm_rpc_url(bad_url)

        # 3. evm_reserve_report validates chain/asset/vault & rejects zero-address / bad chain
        code_bad_chain, _ = self.v.evm_reserve_report(999999, "usdc", "0x" + "11" * 20)
        self.assertEqual(code_bad_chain, 400)
        code_bad_zero, _ = self.v.evm_reserve_report(42161, "usdc", "0x" + "00" * 20)
        self.assertEqual(code_bad_zero, 400)
        code_bad_asset, _ = self.v.evm_reserve_report(42161, "dai", "0x" + "11" * 20)
        self.assertEqual(code_bad_asset, 400)

        # Empty "0x" eth_call return must fail closed (rpc_error)
        with mock.patch.dict(os.environ, {"SIGNET_EVM_RPC_42161": "https://example.invalid/arb"}), \
             mock.patch.object(self.v, "_evm_jsonrpc_post", return_value="0x"):
            with self.v._EVM_CACHE_LOCK:
                self.v._EVM_BAL_CACHE.clear()
            bad_rpc = self.v.fetch_evm_erc20_balance(
                42161, "0xaf88d065e77c8cc2239327c5edb3a432268e5831", "0x" + "11" * 20, decimals=6
            )
            self.assertFalse(bad_rpc["ok"])
            self.assertEqual(bad_rpc["status"], "rpc_error")

        # 4. Canonical reserve report & verify_mcpr1_on_node: covered vs undercollateralized EVM vault!
        rep_obj = {
            "schema": "mcpr1_reserve_report_v1",
            "network_tag": "signet",
            "property_id": 7,
            "token_label": "mUSD (Arb USDC-backed)",
            "backing_model": "evm_usdc_backed",
            "l1_freeze_enabled": True,
            "evm_reserve": {
                "chain_id": 42161,
                "asset": "usdc",
                "token_contract": "0xaf88d065e77c8cc2239327c5edb3a432268e5831",
                "canonical_token_pinned": True,
                "token_decimals": 6,
                "vault_address": "0x" + "11" * 20,
                "vault_kind": "multisig",
                "snapshot_block": 290000000,
                "snapshot_balance_raw": "105000000000",
            },
        }
        rep_norm, rep_canon, rep_sha = self.v.validate_reserve_report_obj(rep_obj)
        self.assertEqual(rep_sha, hashlib.sha256(rep_canon.encode("utf-8")).hexdigest())

        # Trademark impersonation rejected
        bad_rep = dict(rep_obj, token_label="USDC")
        with self.assertRaises(ValueError):
            self.v.validate_reserve_report_obj(bad_rep)

        real_issuer = "tb1q" + "q" * 38
        att_digest = "ab" * 32
        base_por = {
            "property": 7,
            "epoch": 1,
            "l1_circulating_raw": 100_000_0000_0000,
            "l1_circulating": "100000.00000000",
            "offchain_reserves_raw": 105_000_0000_0000,
            "offchain_reserves": "105000.00000000",
            "expiry_unix": 1_900_000_000,
            "attestation_digest": att_digest,
        }
        tx_confirmed = {"confirmations": 10, "blocktime": 1_800_000_000}
        mc_valid = {"consensus_valid": True}

        with tempfile.TemporaryDirectory() as td:
            dpath = os.path.join(td, "por-disclosures.json")
            with open(dpath, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "disclosures": {
                            att_digest: {
                                "reserve_report_json": rep_canon,
                                "attestation": {"report_sha256": rep_sha},
                            }
                        }
                    },
                    f,
                )
            with mock.patch.dict(os.environ, {"SIGNET_POR_DISCLOSURES_JSON": dpath}), \
                 mock.patch.object(
                     self.v,
                     "rpc",
                     return_value={"issuer": real_issuer, "totaltokens": "100000.00000000", "divisible": True, "name": "mUSD (Arb USDC-backed)"},
                 ):
                # Sufficient live EVM balance ($105,000 >= $100,000)
                with mock.patch.object(
                    self.v,
                    "fetch_evm_erc20_balance",
                    return_value={"ok": True, "status": "live", "raw_balance": "105000000000", "willets": 10_500_000_000_000, "formatted": "105000.00000000", "block_number": 290000010, "rpc_error": None},
                ):
                    por_ok = dict(base_por)
                    self.v.verify_mcpr1_on_node(por_ok, tx_confirmed, mc_valid, real_issuer, now_unix=1_800_000_100)
                    self.assertTrue(por_ok["l1_anchor_verified"])
                    self.assertTrue(por_ok["evm_supply_covered"])
                    disc = por_ok["backing_disclosure"]
                    self.assertTrue(disc["upstream_freeze_risk"])
                    self.assertIn("Circle", disc["trust_tier_badge"])
                    self.assertEqual(disc["evm_reserve"]["evm_coverage_bps"], 10500)

                # Undercollateralized live EVM balance ($80,000 < $100,000) -> FAIL CLOSED!
                with mock.patch.object(
                    self.v,
                    "fetch_evm_erc20_balance",
                    return_value={"ok": True, "status": "live", "raw_balance": "80000000000", "willets": 8_000_000_000_000, "formatted": "80000.00000000", "block_number": 290000011, "rpc_error": None},
                ):
                    por_drain = dict(base_por)
                    self.v.verify_mcpr1_on_node(por_drain, tx_confirmed, mc_valid, real_issuer, now_unix=1_800_000_100)
                    self.assertFalse(por_drain["l1_anchor_verified"])
                    self.assertFalse(por_drain["evm_supply_covered"])
                    self.assertEqual(por_drain["verification_status"], "rejected_or_spoofed")

        # 5. inspect_por_disclosure detects tampered report_sha256 mismatch fail-closed
        code_ok, res_ok = self.v.inspect_por_disclosure(
            {
                "reserve_report_json": rep_canon,
                "attestation": {"report_sha256": rep_sha, "property_id": 7, "network_tag": "signet", "attestation_digest": att_digest},
            }
        )
        self.assertEqual(code_ok, 200)
        self.assertTrue(res_ok["report_sha_matches"])
        self.assertIsNone(res_ok["dual_sig_verified"])  # honest: no fake-green without SIGNET_ISSUER_BIN

        code_tamper, res_tamper = self.v.inspect_por_disclosure(
            {
                "reserve_report_json": rep_canon.replace("11" * 20, "22" * 20),
                "attestation": {"report_sha256": rep_sha, "property_id": 7, "network_tag": "signet", "attestation_digest": att_digest},
            }
        )
        self.assertEqual(code_tamper, 200)
        self.assertFalse(res_tamper["ok"])
        self.assertFalse(res_tamper["report_sha_matches"])
        self.assertFalse(res_tamper["dual_sig_verified"])

    def test_multicurrency_optimism_eurc_paxg_xaut_and_circle_xreserve(self) -> None:
        import os
        from unittest import mock

        # 1. Optimism USDC with circle_xreserve passes and matches canonical contract
        op_rep = {
            "schema": "mcpr1_reserve_report_v1",
            "network_tag": "mainnet",
            "property_id": 21,
            "token_label": "mUSD (OP USDCx-backed)",
            "backing_model": "evm_usdc_backed",
            "l1_freeze_enabled": True,
            "evm_reserve": {
                "chain_id": 10,
                "asset": "usdc",
                "token_contract": "0x0b2c639c533813f4aa9d7837caf62653d097ff85",
                "canonical_token_pinned": True,
                "token_decimals": 6,
                "vault_address": "0x" + "22" * 20,
                "vault_kind": "circle_xreserve",
                "snapshot_block": None,
                "snapshot_balance_raw": None,
            },
        }
        norm_op, _, _ = self.v.validate_reserve_report_obj(op_rep)
        self.assertEqual(norm_op["evm_reserve"]["vault_kind"], "circle_xreserve")

        # 2. circle_xreserve refused for USDT and PAXG
        bad_xr = dict(op_rep)
        bad_xr["backing_model"] = "evm_usdt_backed"
        bad_xr["evm_reserve"] = dict(op_rep["evm_reserve"], asset="usdt", token_contract="0x94b008aa00579c1307b0ef2c499ad98a8ce58e58")
        with self.assertRaises(ValueError):
            self.v.validate_reserve_report_obj(bad_xr)

        # 3. Bare EURC / PAXG / XAUT / USDCx labels rejected
        for bad_label in ("EURC", "PAXG", "XAUt", "USDCx", "Tether Gold"):
            bad = dict(op_rep, token_label=bad_label)
            with self.assertRaises(ValueError):
                self.v.validate_reserve_report_obj(bad)

        # 4. Unsupported canonical pair (EURC on Arbitrum 42161) returns HTTP 400
        code_unsup, _ = self.v.evm_reserve_report(42161, "eurc", "0x" + "33" * 20)
        self.assertEqual(code_unsup, 400)

        # 5. Live PAXG (18 decimals) on Ethereum floors to 8-decimal Mastercoin willets
        #    1.234567899999999999 PAXG -> 123456789 willets (1.23456789, never rounded up!)
        paxg_raw = 1_234_567_899_999_999_999
        paxg_hex = "0x" + f"{paxg_raw:064x}"
        with mock.patch.dict(os.environ, {"SIGNET_EVM_RPC_1": "https://example.invalid/eth"}), \
             mock.patch.object(self.v, "_evm_jsonrpc_post", side_effect=[paxg_hex, "0x14f9000"]):
            with self.v._EVM_CACHE_LOCK:
                self.v._EVM_BAL_CACHE.clear()
            code_p, body_p = self.v.evm_reserve_report(1, "paxg", "0x" + "44" * 20)
        self.assertEqual(code_p, 200)
        self.assertEqual(body_p["evm_reserve"]["live_check"]["willets"], 123_456_789)
        self.assertIn("Paxos", body_p["backing_disclosure"]["freeze_risk_summary"])

        # 6. Base EURC and Optimism USDC endpoints succeed cleanly
        for cid, asset, expected_word in ((8453, "eurc", "EURC"), (10, "usdc", "Circle"), (1, "xaut", "Tether Gold")):
            code_m, body_m = self.v.evm_reserve_report(cid, asset, "0x" + "55" * 20)
            self.assertEqual(code_m, 200)
            self.assertIn(expected_word, body_m["backing_disclosure"]["freeze_risk_summary"])

    def test_dex_and_metadex_orderbook_endpoints(self) -> None:
        from unittest import mock

        props = [
            {"propertyid": 1, "name": "MasterCoin", "divisible": True, "issuer": "tb1qissuer1"},
            {"propertyid": 8, "name": "mUSD (OP USDC-backed)", "divisible": True, "issuer": "tb1qissuer8"},
        ]
        dex_sells = [
            {
                "txid": "a" * 64,
                "propertyid": 8,
                "seller": "tb1qseller8",
                "amountavailable": "100.00000000",
                "bitcoindesired": "0.00105000",
                "unitprice": "0.00001050",
                "timelimit": 10,
                "minimumfee": "0.00001000",
                "amountaccepted": "0.00000000",
                "accepts": [],
            },
            {
                "txid": "b" * 64,
                "propertyid": 1,
                "seller": "tb1qseller1",
                "amountavailable": "5.00000000",
                "bitcoindesired": "0.00050000",
                "unitprice": "0.00010000",
                "timelimit": 12,
                "minimumfee": "0.00000500",
                "amountaccepted": "0.00000000",
                "accepts": [],
            },
        ]
        markets = [
            {
                "propertyidforsale": 8,
                "propertyidforsaleisdivisible": True,
                "propertyiddesired": 1,
                "propertyiddesiredisdivisible": True,
                "offers": 2,
            }
        ]
        asks = [
            {
                "address": "tb1qask",
                "txid": "c" * 64,
                "propertyidforsale": 8,
                "amountremaining": "50.00000000",
                "propertyiddesired": 1,
                "amounttofill": "0.50000000",
            }
        ]
        bids = [
            {
                "address": "tb1qbid",
                "txid": "d" * 64,
                "propertyidforsale": 1,
                "amountremaining": "0.40000000",
                "propertyiddesired": 8,
                "amounttofill": "40.00000000",
            }
        ]
        disc_fixture = {
            "e" * 64: {
                "schema": "mcpr1_reserve_report_v1",
                "network_tag": "signet",
                "property_id": 8,
                "token_label": "mUSD (OP USDC-backed)",
                "backing_model": "evm_usdc_backed",
                "l1_freeze_enabled": True,
                "evm_reserve": {
                    "chain_id": 10,
                    "asset": "usdc",
                    "token_contract": "0x0b2c639c533813f4aa9d7837caf62653d097ff85",
                    "canonical_token_pinned": True,
                    "token_decimals": 6,
                    "vault_address": "0x" + "11" * 20,
                    "vault_kind": "multisig",
                    "snapshot_block": None,
                    "snapshot_balance_raw": None,
                },
            }
        }

        def fake_rpc(_which, method, params=None):
            if method == "omni_listproperties":
                return props
            if method == "omni_getactivedexsells":
                if params and params[0]:
                    return [s for s in dex_sells if s["seller"] == params[0]]
                return dex_sells
            if method == "omni_getactivemarkets":
                return markets
            if method == "omni_getorderbook":
                if params == [8, 1]:
                    return asks
                if params == [1, 8]:
                    return bids
                if params == [8]:
                    return asks
                return []
            raise AssertionError(f"unexpected rpc: {method} {params}")

        with self.v._DEX_CACHE_LOCK:
            self.v._DEX_CACHE.clear()
        with mock.patch.object(self.v, "rpc", side_effect=fake_rpc), \
             mock.patch.object(self.v, "load_por_disclosures", return_value=disc_fixture):
            code, ov = self.v.dex_orderbook_overview()
            self.assertEqual(code, 200)
            self.assertTrue(ov["available"])
            self.assertEqual(ov["dex_btc_count"], 2)
            self.assertEqual(ov["metadex_market_count"], 1)
            self.assertEqual(ov["dex_btc_sells"][1]["propertyid"], 8)
            self.assertEqual(ov["dex_btc_sells"][1]["backing_disclosure"]["backing_model"], "evm_usdc_backed")
            self.assertTrue(ov["dex_btc_sells"][1]["backing_disclosure"]["upstream_freeze_risk"])

            # Filter by property_id and seller address
            code_p, ov_p = self.v.dex_orderbook_overview(prop_id=8)
            self.assertEqual(code_p, 200)
            self.assertEqual(ov_p["dex_btc_count"], 1)
            code_a, ov_a = self.v.dex_orderbook_overview(address="tb1qseller1")
            self.assertEqual(code_a, 200)
            self.assertEqual(ov_a["dex_btc_count"], 1)
            self.assertEqual(ov_a["dex_btc_sells"][0]["propertyid"], 1)

            # Two-sided MetaDEx pair orderbook + DEx BTC sells for prop_a
            code_ob, ob = self.v.pair_orderbook(8, 1)
            self.assertEqual(code_ob, 200)
            self.assertEqual(len(ob["asks"]), 1)
            self.assertEqual(len(ob["bids"]), 1)
            self.assertEqual(len(ob["dex_btc_sells"]), 1)
            self.assertEqual(ob["property_a_name"], "mUSD (OP USDC-backed)")
            self.assertEqual(ob["property_b_name"], "MasterCoin")

            # Single-property orderbook
            code_ob1, ob1 = self.v.pair_orderbook(8)
            self.assertEqual(code_ob1, 200)
            self.assertEqual(len(ob1["asks"]), 1)
            self.assertEqual(ob1["bids"], [])

        # Identical, out-of-range uint32, or invalid IDs return HTTP 400
        self.assertEqual(self.v.pair_orderbook(8, 8)[0], 400)
        self.assertEqual(self.v.pair_orderbook(0)[0], 400)
        self.assertEqual(self.v.pair_orderbook(8, 0)[0], 400)
        self.assertEqual(self.v.pair_orderbook(0xFFFFFFFF + 1)[0], 400)
        self.assertEqual(self.v.pair_orderbook(8, 0xFFFFFFFF + 1)[0], 400)
        self.assertEqual(self.v.dex_orderbook_overview(prop_id=0xFFFFFFFF + 1)[0], 400)
        self.assertEqual(self.v.evm_reserve_report(1, "usdc", "0x" + "55" * 20, prop_id=0xFFFFFFFF + 1)[0], 400)

        # RPC outage degrades gracefully without HTTP 500
        with self.v._DEX_CACHE_LOCK:
            self.v._DEX_CACHE.clear()
        with mock.patch.object(self.v, "rpc", side_effect=RuntimeError("node down")):
            code_down, ov_down = self.v.dex_orderbook_overview()
            self.assertEqual(code_down, 200)
            self.assertFalse(ov_down["available"])
            self.assertEqual(ov_down["dex_btc_sells"], [])
            code_ob_down, ob_down = self.v.pair_orderbook(8, 1)
            self.assertEqual(code_ob_down, 200)
            self.assertFalse(ob_down["available"])

        # Invalid address rejected by node RPC (-5) returns HTTP 400 (never 200 available=False)
        with self.v._DEX_CACHE_LOCK:
            self.v._DEX_CACHE.clear()
        with mock.patch.object(self.v, "rpc", side_effect=self.v.RpcError(-5, "Invalid address")):
            code_bad_addr, _ = self.v.dex_orderbook_overview(address="aaaaaaaaaaaaaaaaaaaa")
            self.assertEqual(code_bad_addr, 400)

        # Missing property returns HTTP 404; out-of-range RPC error returns HTTP 400
        with self.v._DEX_CACHE_LOCK:
            self.v._DEX_CACHE.clear()
        with mock.patch.object(self.v, "rpc", side_effect=self.v.RpcError(-8, "Property identifier does not exist")):
            self.assertEqual(self.v.pair_orderbook(999)[0], 404)
        with self.v._DEX_CACHE_LOCK:
            self.v._DEX_CACHE.clear()
        with mock.patch.object(self.v, "rpc", side_effect=self.v.RpcError(-8, "Property identifier is out of range")):
            self.assertEqual(self.v.pair_orderbook(999)[0], 400)

        # HTTP api_get validation (including B-1 5000-digit DoS, UINT32_MAX+1, trailing newline)
        class _DummyHandler:
            def __init__(self):
                self.status = None
                self.body = None

            def _send(self, code, body, ctype="application/json"):
                self.status = code
                self.body = body
                return code, body

        from urllib.parse import urlparse
        h = _DummyHandler()
        h.api_get = self.v.ApiHandler.api_get.__get__(h, self.v.ApiHandler)
        huge_num = "9" * 5000
        for path, raw_url in [
            ("/dex", "/dex?property=abc"),
            ("/dex", f"/dex?property={huge_num}"),
            ("/dex", "/dex?property=4294967296"),
            ("/dex", "/dex?property=8%0A"),
            ("/dex", "/dex?address=bad!addr"),
            ("/dex", "/dex?address=tb1qvalidaddr00000000%0A"),
            ("/orderbook/0", "/orderbook/0"),
            (f"/orderbook/{huge_num}", f"/orderbook/{huge_num}"),
            ("/orderbook/4294967296", "/orderbook/4294967296"),
            ("/orderbook/8/4294967296", "/orderbook/8/4294967296"),
            ("/orderbook/8/bad", "/orderbook/8/bad"),
            ("/orderbook/8\n", "/orderbook/8"),
            (f"/evm-reserve/{huge_num}/usdc/0x" + "11" * 20, f"/evm-reserve/{huge_num}/usdc/0x" + "11" * 20),
            ("/evm-reserve/1/usdc/0x" + "11" * 20, f"/evm-reserve/1/usdc/0x{'11' * 20}?property={huge_num}"),
            ("/evm-reserve/1/usdc/0x" + "11" * 20, f"/evm-reserve/1/usdc/0x{'11' * 20}?property=4294967296"),
        ]:
            h.status = None
            h.api_get(path, urlparse(raw_url))
            self.assertEqual(h.status, 400, f"expected 400 for {path!r} {raw_url!r}, got {h.status}")


class TestFaucetAndFaviconHtml(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.v = _load_verifier()

    def test_faucet_html_available_state(self) -> None:
        from unittest import mock

        with mock.patch.object(
            self.v,
            "faucet_status",
            return_value={"available": True, "wallet_balance_sats": 48_210_000},
        ):
            doc = self.v.faucet_html()

        self.assertIn('action="/claim"', doc)
        self.assertIn('href="https://mastercoin.org/"', doc)
        self.assertIn('href="https://wallet.mastercoin.org/"', doc)
        self.assertIn('href="https://signet.mastercoin.org/"', doc)
        self.assertIn('href="https://records-demo.mastercoin.org/"', doc)
        self.assertIn("/favicon.svg", doc)
        self.assertIn('id="btn-theme"', doc)
        self.assertIn('id="btn-menu"', doc)
        self.assertIn("tb1", doc)
        self.assertIn("48,210,000 sats", doc)
        self.assertIn(f"{self.v.DRIP_SATS:,} sats", doc)
        self.assertIn(f"{self.v.DAILY_CAP_SATS:,} sats", doc)

    def test_faucet_html_paused_state(self) -> None:
        from unittest import mock

        with mock.patch.object(
            self.v,
            "faucet_status",
            return_value={"available": False, "wallet_balance_sats": 0},
        ):
            doc = self.v.faucet_html()

        self.assertNotIn('action="/claim"', doc)
        self.assertIn("Faucet temporarily paused", doc)
        self.assertIn("https://signetfaucet.com/", doc)
        self.assertIn("https://alt.signetfaucet.com/", doc)

    def test_faucet_html_success_result(self) -> None:
        from unittest import mock

        txid = "a" * 64
        with mock.patch.object(
            self.v,
            "faucet_status",
            return_value={"available": True, "wallet_balance_sats": 48_000_000},
        ):
            doc = self.v.faucet_html(
                result={
                    "ok": True,
                    "amount_sats": 100_000,
                    "address": "tb1qexampleaddress0000000000000000000000000",
                    "txid": txid,
                    "explorer": f"https://signet.mastercoin.org/?q={txid}",
                }
            )

        self.assertIn("Sent 100,000 Signet sats", doc)
        self.assertIn(txid, doc)
        self.assertIn(f"https://signet.mastercoin.org/?q={txid}", doc)
        self.assertIn(f"https://mempool.space/signet/tx/{txid}", doc)

    def test_faucet_html_error_and_xss_escaping(self) -> None:
        from unittest import mock

        txid = '"><script>alert(1)</script>'
        with mock.patch.object(
            self.v,
            "faucet_status",
            return_value={"available": True, "wallet_balance_sats": 10_000_000},
        ):
            doc_err = self.v.faucet_html(
                result={
                    "ok": False,
                    "address": '<script>alert("x")</script>',
                    "error": "<img onerror=1>",
                }
            )
            doc_ok = self.v.faucet_html(
                result={
                    "ok": True,
                    "amount_sats": 10_000,
                    "address": '<script>alert("x")</script>',
                    "txid": txid,
                    "explorer": "https://signet.mastercoin.org/",
                }
            )

        self.assertIn("Request refused:", doc_err)
        self.assertIn("&lt;img onerror=1&gt;", doc_err)
        self.assertNotIn("<img onerror", doc_err)
        self.assertNotIn("<script>alert", doc_err)
        self.assertIn("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;", doc_ok)
        self.assertNotIn("<script>alert", doc_ok)

    def test_faucet_html_prefill_address_and_escaping(self) -> None:
        from unittest import mock

        with mock.patch.object(
            self.v,
            "faucet_status",
            return_value={"available": True, "wallet_balance_sats": 10_000_000},
        ):
            doc = self.v.faucet_html(prefill_address="tb1qprefilltest0000000000000000000000000")
            doc_xss = self.v.faucet_html(prefill_address='"><script>alert(1)</script>')

        self.assertIn('value="tb1qprefilltest0000000000000000000000000"', doc)
        self.assertIn('og:image" content="https://mastercoin.org/og/faucet.png"', doc)
        self.assertNotIn("<script>alert", doc_xss)
        self.assertIn("&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;", doc_xss)

    def test_faucet_refill_address_env_override_and_mainnet_refusal(self) -> None:
        from unittest import mock

        with mock.patch.object(self.v, "_refill_addr_cache", None), \
             mock.patch.object(self.v, "FAUCET_REFILL_ADDRESS", "tb1qoverride0000000000000000000000000000"):
            self.assertEqual(self.v.faucet_refill_address(), "tb1qoverride0000000000000000000000000000")

        for bad in ("bc1qmainnet0000000000000000000000000000", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"):
            with mock.patch.object(self.v, "_refill_addr_cache", None), \
                 mock.patch.object(self.v, "FAUCET_REFILL_ADDRESS", bad), \
                 mock.patch.object(self.v, "rpc", side_effect=RuntimeError("offline")):
                self.assertIsNone(self.v.faucet_refill_address())

    def test_faucet_refill_address_label_reuse_create_and_cache(self) -> None:
        from unittest import mock

        with mock.patch.object(self.v, "_refill_addr_cache", None), \
             mock.patch.object(self.v, "FAUCET_REFILL_ADDRESS", ""), \
             mock.patch.dict("os.environ", {"SIGNET_FAUCET_REFILL_ADDRESS": ""}, clear=False), \
             mock.patch.object(
                 self.v,
                 "rpc",
                 return_value={"tb1qzeta0000000000000000000000000000000": {}, "tb1qalpha000000000000000000000000000000": {}},
             ) as m_rpc:
            self.assertEqual(self.v.faucet_refill_address(), "tb1qalpha000000000000000000000000000000")
            self.assertEqual(self.v.faucet_refill_address(), "tb1qalpha000000000000000000000000000000")
            self.assertEqual(m_rpc.call_count, 1)

        calls = []

        def fake_rpc(_which, method, params=None, wallet=None, timeout=30):
            calls.append((method, params, wallet))
            if method == "getaddressesbylabel":
                raise self.v.RpcError(-11, "No addresses with label faucet-refill")
            if method == "getnewaddress":
                return "tb1qcreated00000000000000000000000000000"
            raise AssertionError(f"unexpected rpc {method}")

        with mock.patch.object(self.v, "_refill_addr_cache", None), \
             mock.patch.object(self.v, "FAUCET_REFILL_ADDRESS", ""), \
             mock.patch.dict("os.environ", {"SIGNET_FAUCET_REFILL_ADDRESS": ""}, clear=False), \
             mock.patch.object(self.v, "rpc", side_effect=fake_rpc):
            self.assertEqual(self.v.faucet_refill_address(), "tb1qcreated00000000000000000000000000000")
            self.assertEqual(self.v.faucet_refill_address(), "tb1qcreated00000000000000000000000000000")
        self.assertEqual([c[0] for c in calls], ["getaddressesbylabel", "getnewaddress"])

        with mock.patch.object(self.v, "_refill_addr_cache", None), \
             mock.patch.object(self.v, "FAUCET_REFILL_ADDRESS", ""), \
             mock.patch.dict("os.environ", {"SIGNET_FAUCET_REFILL_ADDRESS": ""}, clear=False), \
             mock.patch.object(self.v, "rpc", side_effect=RuntimeError("rpc down")):
            self.assertIsNone(self.v.faucet_refill_address())
            self.assertIsNone(self.v._refill_addr_cache)

    def test_faucet_html_refill_card_and_escaping(self) -> None:
        from unittest import mock

        addr = "tb1qrefilltest000000000000000000000000000"
        with mock.patch.object(
            self.v,
            "faucet_status",
            return_value={"available": True, "wallet_balance_sats": 1_111_899, "refill_address": addr},
        ):
            doc = self.v.faucet_html()

        self.assertIn('id="refill"', doc)
        self.assertIn('href="#refill"', doc)
        self.assertIn("https://alt.signetfaucet.com/", doc)
        self.assertIn("https://signetfaucet.com/", doc)
        self.assertIn(f'id="refill-addr">{addr}</code>', doc)
        self.assertIn('id="btn-copy-refill"', doc)
        self.assertIn(f"https://mempool.space/signet/address/{addr}", doc)
        self.assertIn(f"https://signet.mastercoin.org/?q={addr}", doc)
        self.assertIn(f"bitcoin-cli -signet sendtoaddress {addr} 0.01", doc)

        with mock.patch.object(
            self.v,
            "faucet_status",
            return_value={"available": False, "wallet_balance_sats": 0, "refill_address": None},
        ):
            doc_none = self.v.faucet_html()

        self.assertIn('id="refill"', doc_none)
        self.assertIn("https://alt.signetfaucet.com/", doc_none)
        self.assertIn("Help refill this faucet", doc_none)
        self.assertNotIn('id="refill-addr">None</code>', doc_none)
        self.assertNotIn("sendtoaddress None", doc_none)

        with mock.patch.object(
            self.v,
            "faucet_status",
            return_value={"available": True, "wallet_balance_sats": 100_000, "refill_address": '"><script>alert(1)</script>'},
        ):
            doc_xss = self.v.faucet_html()

        self.assertNotIn("<script>alert(1)</script>", doc_xss)
        self.assertIn("&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;", doc_xss)

    def test_favicon_and_ui_html_hygiene(self) -> None:
        self.assertTrue(self.v.FAVICON_SVG.lstrip().startswith("<svg"))
        self.assertIn("/favicon.svg", self.v.UI_HTML)
        self.assertNotIn("style=", self.v.UI_HTML)


if __name__ == "__main__":
    unittest.main()
