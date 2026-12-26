import io
import json
import os
import struct
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout

TOOLS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

import verify_l1_anchor as vla


def build_mcpp1(
    *,
    version: int = 1,
    epoch: int = 42,
    state_root: bytes = b"\xaa" * 32,
    mark_price: int = 95_000_000_000,
    vault_reserves: int = 500_000_000,
    insurance_fund: int = 25_000_000,
    account_count: int = 128,
    protocol_fee_bps: int = 0,
) -> bytes:
    return (
        b"MCPP1"
        + struct.pack(">B", version)
        + struct.pack(">Q", epoch)
        + state_root
        + struct.pack(">QQQI", mark_price, vault_reserves, insurance_fund, account_count)
        + struct.pack(">H", protocol_fee_bps)
    )


def build_mcpr1(
    *,
    version: int = 1,
    property_id: int = 31,
    epoch: int = 7,
    l1_circulating: int = 1_000_000_000,
    offchain_reserves: int = 1_050_000_000,
    expiry_unix: int = 1_800_000_000,
    digest: bytes = b"\xbb" * 32,
) -> bytes:
    return (
        b"MCPR1"
        + struct.pack(">BIQQQ", version, property_id, epoch, l1_circulating, offchain_reserves)
        + expiry_unix.to_bytes(6, "big")
        + digest
    )


def build_dcan(
    *,
    version: int = 1,
    epoch_seq: int = 9,
    entry_count: int = 1024,
    merkle_root: bytes = b"\xcc" * 32,
    profile_digest: bytes = b"\xdd" * 16,
) -> bytes:
    return (
        b"DCAN"
        + struct.pack(">BQI", version, epoch_seq, entry_count)
        + merkle_root
        + profile_digest
    )


def wrap_class_c_anydata(body: bytes) -> bytes:
    pushed = b"omni" + struct.pack(">HH", 0, 200) + body
    if len(pushed) <= 75:
        return bytes([0x6A, len(pushed)]) + pushed
    return bytes([0x6A, 0x4C, len(pushed)]) + pushed


class TestVerifyL1Anchor(unittest.TestCase):
    def test_mcpp1_valid_and_adversarial(self) -> None:
        raw = build_mcpp1()
        self.assertEqual(len(raw), 76)
        res = vla.verify_l1_anchor_hex("0x" + raw.hex())
        self.assertEqual(res["kind"], "MCPP1")
        self.assertEqual(res["epoch"], "42")
        self.assertEqual(res["protocol_fee_bps"], 0)
        self.assertEqual(res["account_count"], 128)
        self.assertFalse(res["unwrapped_class_c"])

        # Zero-tollman violation MUST fail closed
        with self.assertRaisesRegex(vla.AnchorVerificationError, "zero-tollman"):
            vla.verify_l1_anchor_hex(build_mcpp1(protocol_fee_bps=1).hex())

        # Insurance fund > vault reserves MUST fail closed
        with self.assertRaisesRegex(vla.AnchorVerificationError, "insurance_fund"):
            vla.verify_l1_anchor_hex(
                build_mcpp1(vault_reserves=100, insurance_fund=101).hex()
            )

        # All-zero state root, epoch 0, mark price 0, wrong version MUST fail closed
        with self.assertRaises(vla.AnchorVerificationError):
            vla.verify_l1_anchor_hex(build_mcpp1(state_root=b"\x00" * 32).hex())
        with self.assertRaises(vla.AnchorVerificationError):
            vla.verify_l1_anchor_hex(build_mcpp1(epoch=0).hex())
        with self.assertRaises(vla.AnchorVerificationError):
            vla.verify_l1_anchor_hex(build_mcpp1(mark_price=0).hex())
        with self.assertRaises(vla.AnchorVerificationError):
            vla.verify_l1_anchor_hex(build_mcpp1(version=2).hex())

    def test_mcpr1_valid_class_c_unwrap_and_adversarial(self) -> None:
        raw = build_mcpr1()
        self.assertEqual(len(raw), 72)
        script = wrap_class_c_anydata(raw)
        # 1 (OP_RETURN) + 2 (OP_PUSHDATA1 + 80) + 4 (omni) + 4 (AnyData) + 72 = 83 bytes exact!
        self.assertEqual(len(script), 83)

        res = vla.verify_l1_anchor_hex(script.hex(), unwrap_class_c=True, now_unix=1_799_999_999)
        self.assertEqual(res["kind"], "MCPR1")
        self.assertEqual(res["property_id"], 31)
        self.assertEqual(res["reserve_surplus_atomic"], "50000000")
        self.assertTrue(res["unwrapped_class_c"])

        # Expired attestation fails closed when now_unix > expiry_unix
        with self.assertRaisesRegex(vla.AnchorVerificationError, "expired"):
            vla.verify_l1_anchor_hex(raw.hex(), now_unix=1_800_000_001)

        # Under-collateralized reserves fail closed
        with self.assertRaisesRegex(vla.AnchorVerificationError, "under-collateralized"):
            vla.verify_l1_anchor_hex(
                build_mcpr1(l1_circulating=1_000, offchain_reserves=999).hex()
            )

        # Property ID 0, epoch 0, all-zero digest fail closed
        with self.assertRaises(vla.AnchorVerificationError):
            vla.verify_l1_anchor_hex(build_mcpr1(property_id=0).hex())
        with self.assertRaises(vla.AnchorVerificationError):
            vla.verify_l1_anchor_hex(build_mcpr1(epoch=0).hex())
        with self.assertRaises(vla.AnchorVerificationError):
            vla.verify_l1_anchor_hex(build_mcpr1(digest=b"\x00" * 32).hex())

    def test_dcan_valid_class_c_unwrap_and_adversarial(self) -> None:
        raw = build_dcan()
        self.assertEqual(len(raw), 65)
        script = wrap_class_c_anydata(raw)
        # 1 (OP_RETURN) + 1 (push 73) + 4 (omni) + 4 (AnyData) + 65 = 75 bytes <= 83
        self.assertEqual(len(script), 75)

        res = vla.verify_l1_anchor_hex(script.hex())
        self.assertEqual(res["kind"], "DCAN")
        self.assertEqual(res["epoch_seq"], "9")
        self.assertEqual(res["entry_count"], 1024)
        self.assertTrue(res["unwrapped_class_c"])

        # Out-of-bounds entry_count or zero digests fail closed
        with self.assertRaisesRegex(vla.AnchorVerificationError, "entry_count"):
            vla.verify_l1_anchor_hex(build_dcan(entry_count=50_001).hex())
        with self.assertRaises(vla.AnchorVerificationError):
            vla.verify_l1_anchor_hex(build_dcan(entry_count=0).hex())
        with self.assertRaises(vla.AnchorVerificationError):
            vla.verify_l1_anchor_hex(build_dcan(profile_digest=b"\x00" * 16).hex())

    def test_class_c_envelope_and_input_hygiene(self) -> None:
        # Non-minimal OP_PUSHDATA1 for <= 75 bytes rejected
        bad_push = b"\x6a\x4c\x49" + b"omni" + struct.pack(">HH", 0, 200) + build_dcan()
        with self.assertRaisesRegex(vla.AnchorVerificationError, "non-minimal"):
            vla.verify_l1_anchor_hex(bad_push.hex(), unwrap_class_c=True)

        # Oversized OP_RETURN (> 83 bytes) rejected
        oversized = b"\x6a\x4c\x51" + b"omni" + struct.pack(">HH", 0, 200) + build_mcpr1() + b"\x00"
        with self.assertRaisesRegex(vla.AnchorVerificationError, "MAX_OP_RETURN_RELAY"):
            vla.verify_l1_anchor_hex(oversized.hex(), unwrap_class_c=True)

        # NUL byte, unknown magic, odd-length hex rejected
        with self.assertRaises(vla.AnchorVerificationError):
            vla.verify_l1_anchor_hex(build_dcan().hex() + "\x00")
        with self.assertRaises(vla.AnchorVerificationError):
            vla.verify_l1_anchor_hex("deadbeef")
        with self.assertRaises(vla.AnchorVerificationError):
            vla.verify_l1_anchor_hex("abc")

    def test_evaluate_perps_halt_status(self) -> None:
        ok = vla.evaluate_perps_halt_status(last_checkpoint_height=900_000, current_tip_height=900_143)
        self.assertFalse(ok["force_exit_open"])
        self.assertEqual(ok["blocks_since_checkpoint"], 143)

        stalled = vla.evaluate_perps_halt_status(last_checkpoint_height=900_000, current_tip_height=900_144)
        self.assertTrue(stalled["force_exit_open"])
        self.assertIn("checkpoint_stalled_144_blocks", stalled["reasons"])

        equiv = vla.evaluate_perps_halt_status(
            last_checkpoint_height=900_000,
            current_tip_height=900_001,
            equivocation_detected=True,
        )
        self.assertTrue(equiv["force_exit_open"])
        self.assertIn("operator_equivocation", equiv["reasons"])

    def test_cli_json_and_exit_codes(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = vla.main([build_mcpp1().hex(), "--json"])
        self.assertEqual(code, 0)
        parsed = json.loads(stdout.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["anchor"]["kind"], "MCPP1")

        stderr = io.StringIO()
        with redirect_stderr(stderr):
            bad_code = vla.main([build_mcpp1(protocol_fee_bps=5).hex()])
        self.assertEqual(bad_code, 2)
        self.assertIn("zero-tollman", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
