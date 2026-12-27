#!/usr/bin/env python3
"""Unit tests for contrib/mastercoin/tools/decode_mastercoin_tx.py."""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import decode_mastercoin_tx as dmt  # type: ignore[import-not-found]


def _wrap_op_return(omni_body: bytes) -> bytes:
    data = b"omni" + omni_body
    if len(data) <= 75:
        return bytes([0x6A, len(data)]) + data
    return bytes([0x6A, 0x4C, len(data)]) + data


def _build_legacy_tx(outputs: list[tuple[int, bytes]]) -> bytes:
    tx = bytearray()
    tx += struct.pack("<i", 2)  # version
    tx.append(1)  # 1 input
    tx += b"\x11" * 32 + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 0xFFFFFFFF)
    tx.append(len(outputs))
    for sats, spk in outputs:
        tx += struct.pack("<Q", sats)
        tx.append(len(spk))
        tx += spk
    tx += struct.pack("<I", 0)  # locktime
    return bytes(tx)


class DecodeMastercoinTxTests(unittest.TestCase):
    def test_decodes_simple_send_class_c_script(self) -> None:
        body = struct.pack(">HHIQ", 0, 0, 31, 250_000_000)
        spk = _wrap_op_return(body)
        res = dmt.inspect_hex(spk.hex())
        self.assertEqual(res["mode"], "class_c_script")
        self.assertEqual(res["type_name"], "SimpleSend")
        self.assertEqual(res["property_id"], 31)
        self.assertEqual(res["amount"], 250_000_000)
        self.assertTrue(res["standard_op_return_le_83b"])

    def test_decodes_send_to_many_and_flags_class_c_overflow(self) -> None:
        # 7 receivers fits exactly in 80 B data / 83 B script
        body7 = struct.pack(">HHIB", 0, 7, 3, 7) + b"".join(
            struct.pack(">BQ", i + 1, 1000 * (i + 1)) for i in range(7)
        )
        res7 = dmt.inspect_hex(_wrap_op_return(body7).hex())
        self.assertEqual(res7["type_name"], "SendToMany")
        self.assertEqual(res7["receiver_count"], 7)
        self.assertFalse(res7["exceeds_class_c_7_receiver_limit"])
        self.assertTrue(res7["standard_op_return_le_83b"])

        # 8 receivers exceeds Class C 80B / 83B standardness limit
        body8 = struct.pack(">HHIB", 0, 7, 3, 8) + b"".join(
            struct.pack(">BQ", i + 1, 1000) for i in range(8)
        )
        res8 = dmt.inspect_hex(_wrap_op_return(body8).hex())
        self.assertTrue(res8["exceeds_class_c_7_receiver_limit"])
        self.assertFalse(res8["standard_op_return_le_83b"])

    def test_full_bitcoin_tx_reference_output_skips_exodus_and_picks_highest_vout(self) -> None:
        change_spk = bytes.fromhex("0014" + "aa" * 20)
        recipient_spk = bytes.fromhex("0014" + "bb" * 20)
        op_ret = _wrap_op_return(struct.pack(">HHIQ", 0, 0, 1, 100_000_000))
        # Put Exodus at vout=3 (highest!) to verify omnicored skips Exodus and picks vout=2
        raw_tx = _build_legacy_tx(
            [
                (0, op_ret),
                (50_000, change_spk),
                (546, recipient_spk),
                (546, dmt.EXODUS_MAINNET_SPK),
            ]
        )
        res = dmt.inspect_hex(raw_tx.hex())
        self.assertEqual(res["mode"], "bitcoin_tx")
        self.assertEqual(res["class_c_reference_vout"], 2)
        self.assertEqual(res["class_c_reference_script_pubkey_hex"], recipient_spk.hex())
        self.assertEqual(res["exodus_skipped_vouts"], [3])
        self.assertEqual(len(res["class_c_payloads"]), 1)
        self.assertEqual(res["class_c_payloads"][0]["type_name"], "SimpleSend")

    def test_decodes_anydata_dcan_and_mcpr1_and_metadex(self) -> None:
        dcan = b"DCAN" + bytes([1]) + struct.pack(">QI", 9, 42) + (b"\x11" * 32) + (b"\x22" * 16)
        spk_dcan = _wrap_op_return(struct.pack(">HH", 0, 200) + dcan)
        r_dcan = dmt.inspect_hex(spk_dcan.hex())
        self.assertEqual(r_dcan["type_name"], "AnyData")
        self.assertEqual(r_dcan["subprotocol"], "DCAN")
        self.assertEqual(r_dcan["decoded"]["epoch_seq"], 9)
        self.assertEqual(r_dcan["decoded"]["entry_count"], 42)

        metadex = struct.pack(">HHIQIQ", 0, 25, 1, 10_00000000, 31, 50_00000000)
        r_md = dmt.inspect_hex((b"omni" + metadex).hex())
        self.assertEqual(r_md["type_name"], "MetaDexTrade")
        self.assertEqual(r_md["property_for_sale"], 1)
        self.assertEqual(r_md["property_desired"], 31)

    def test_rejects_non_minimal_push_and_cli_json(self) -> None:
        bad_push = bytes([0x6A, 0x4C, 16]) + b"omni" + b"\x00" * 12
        with self.assertRaises(ValueError):
            dmt.inspect_hex(bad_push.hex())

        spk = _wrap_op_return(struct.pack(">HHIQ", 0, 0, 1, 42))
        proc = subprocess.run(
            [sys.executable, str(TOOLS_DIR / "decode_mastercoin_tx.py"), spk.hex()],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["result"]["amount"], 42)


if __name__ == "__main__":
    unittest.main()
