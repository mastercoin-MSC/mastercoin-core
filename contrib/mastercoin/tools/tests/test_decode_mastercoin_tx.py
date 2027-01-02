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

    def test_change_removed_strips_first_sender_output_when_multiple_candidates(self) -> None:
        # Mirror src/omnicore/omnicore.cpp:1141-1171: when >1 non-Exodus outputs exist,
        # the FIRST output matching strSender is stripped as change (changeRemoved = True).
        import hashlib

        pub33 = bytes.fromhex("02" + "11" * 32)
        h160 = hashlib.new("ripemd160", hashlib.sha256(pub33).digest()).digest()
        sender_spk = b"\x00\x14" + h160
        foreign_change_spk = bytes.fromhex("0014" + "cc" * 20)
        op_ret = _wrap_op_return(struct.pack(">HHIQ", 0, 55, 3, 100_000_000))

        def _segwit_tx(vouts: list[tuple[int, bytes]]) -> bytes:
            tx = bytearray()
            tx += struct.pack("<i", 2) + b"\x00\x01"  # version + segwit marker/flag
            tx.append(1)  # 1 input
            tx += b"\x22" * 32 + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 0xFFFFFFFF)
            tx.append(len(vouts))
            for sats, spk in vouts:
                tx += struct.pack("<Q", sats) + bytes([len(spk)]) + spk
            # P2WPKH witness: [71-byte dummy DER sig, 33-byte compressed pubkey]
            sig71 = b"\x30" + b"\x44" * 69 + b"\x01"
            tx += bytes([2, len(sig71)]) + sig71 + bytes([len(pub33)]) + pub33
            tx += struct.pack("<I", 0)
            return bytes(tx)

        # Buggy ordering [OP_RETURN, foreign_change, sender]: first sender match (vout=2)
        # gets stripped as change, misrouting tokens to foreign_change (vout=1)!
        bad_tx = _segwit_tx([(0, op_ret), (49_000, foreign_change_spk), (546, sender_spk)])
        res_bad = dmt.inspect_hex(bad_tx.hex())
        self.assertEqual(res_bad["inferred_sender_script_pubkey_hex"], sender_spk.hex())
        self.assertEqual(res_bad["class_c_reference_vout"], 1)
        self.assertEqual(res_bad["class_c_reference_script_pubkey_hex"], foreign_change_spk.hex())

        # Safe self-recipient ordering [OP_RETURN, sender_dust, foreign_change, sender_ref]:
        # vout=1 strips changeRemoved, leaving vout=3 (sender_spk) as highest remaining vout!
        good_tx = _segwit_tx(
            [(0, op_ret), (546, sender_spk), (48_000, foreign_change_spk), (546, sender_spk)]
        )
        res_good = dmt.inspect_hex(good_tx.hex())
        self.assertEqual(res_good["class_c_reference_vout"], 3)
        self.assertEqual(res_good["class_c_reference_script_pubkey_hex"], sender_spk.hex())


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


def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def _push(data: bytes) -> bytes:
    if len(data) <= 75:
        return bytes([len(data)]) + data
    if len(data) <= 0xFF:
        return b"\x4c" + bytes([len(data)]) + data
    return b"\x4d" + struct.pack("<H", len(data)) + data


# Synthetic carriers are built locally (no network fetch of the ~240 KB real
# Signet transactions); field values below are the real decoded values from
# 30 Dec 2026 given in the task, with invented shield-auth/proof filler bytes.
_SHIELD_FROM = bytes.fromhex("02" + "aa" * 32)


def _mcpt_wire(
    *,
    mode: int,
    delta: int,
    bound: bytes | None,
    merkle_root: bytes,
    nullifiers: tuple[bytes, bytes],
    commitments: tuple[bytes, bytes],
    shield_auth: tuple[bytes, int, bytes] | None,
    proof_len: int,
    memo: bytes = b"",
    network: int = 2,
    asset: int = 1,
) -> bytes:
    wire = bytearray()
    wire += b"MCPT" + bytes([1, network]) + struct.pack(">I", asset)
    wire += bytes([mode]) + struct.pack(">Q", delta)
    wire += b"\x01" + bound if bound is not None else b"\x00"
    wire += merkle_root + nullifiers[0] + nullifiers[1]
    wire += commitments[0] + commitments[1]
    if shield_auth is not None:
        frm, nonce, sig = shield_auth
        wire += b"\x01" + frm + struct.pack(">Q", nonce) + sig
    else:
        wire += b"\x00"
    wire += struct.pack(">H", len(memo)) + memo
    wire += struct.pack(">I", proof_len) + b"\x5a" * proof_len
    return bytes(wire)


def _carrier_tx(wire: bytes) -> bytes:
    xonly = b"\x11" * 32
    leaf = bytearray(b"\x00\x63")  # OP_0 OP_IF
    for off in range(0, len(wire), 520):
        leaf += _push(wire[off : off + 520])
    leaf += b"\x68\x20" + xonly + b"\xac"  # OP_ENDIF <key> OP_CHECKSIG
    witness = [b"\x22" * 64, bytes(leaf), b"\xc0" + xonly]
    tx = bytearray()
    tx += struct.pack("<i", 2) + b"\x00\x01"  # version + SegWit marker/flag
    tx.append(1)
    tx += b"\x33" * 32 + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 0xFFFFFFFF)
    tx.append(1)
    spk = bytes.fromhex("5120" + "44" * 32)  # P2TR output
    tx += struct.pack("<Q", 0) + _varint(len(spk)) + spk
    tx.append(len(witness))
    for item in witness:
        tx += _varint(len(item)) + item
    tx += struct.pack("<I", 0)
    return bytes(tx)


def _small_wire(**overrides) -> bytes:  # type: ignore[no-untyped-def]
    args = dict(
        mode=0,
        delta=0,
        bound=None,
        merkle_root=b"\x01" * 32,
        nullifiers=(b"\x02" * 32, b"\x03" * 32),
        commitments=(b"\x04" * 32, b"\x05" * 32),
        shield_auth=None,
        proof_len=10,
    )
    args.update(overrides)
    return _mcpt_wire(**args)  # type: ignore[arg-type]


class ShieldedMcptCarrierTests(unittest.TestCase):
    def _check(self, wire: bytes, expected: dict) -> None:  # type: ignore[type-arg]
        res = dmt.inspect_hex(_carrier_tx(wire).hex())
        carrier = res["shielded_mcpt_carrier"]
        self.assertIsNotNone(carrier)
        for key, value in expected.items():
            self.assertEqual(carrier[key], value, key)
        self.assertEqual(carrier["consensus_verdict"], "not checked: offline decode only")
        self.assertNotIn((b"\x5a" * 32).hex(), json.dumps(carrier))  # proof bytes never printed

    def test_shield_synthetic_matches_real_signet_values(self) -> None:
        wire = _mcpt_wire(
            mode=1, delta=10_000_000,
            bound=bytes.fromhex("022a62ee451cc56da855ffb89c1361ba99015ce948cdc779dc30d41165e2ee4bd8"),
            merkle_root=bytes.fromhex("44282ccf7668e1236b3810a86c7eb256419dc05d65e200b846c277c83194db05"),
            nullifiers=(bytes.fromhex("5847ad6d3eac79852b998cc42cc6865d312baef354f0751073b75b8109f8a989"),
                        bytes.fromhex("592f25d45028ab6a34a12abb291455c53149ea6b5b01b3ae5e5de698744a34de")),
            commitments=(bytes.fromhex("5bf6ab304c74267a53d0b64e029eef1a569055bf4bd61c320d155c0a6b9bfbeb"),
                         bytes.fromhex("1272f1ef6dd60c9667d744e3670e09e90ee5c17c3a13ad4510d1b5c45c1b545f")),
            shield_auth=(_SHIELD_FROM, 0, b"\x07" * 64),
            proof_len=238_313,
        )
        self._check(wire, {
            "magic": "MCPT", "version": 1, "network": 2, "network_name": "signet",
            "property": 1, "mode": 1, "mode_name": "Shield", "delta_raw": 10_000_000,
            "delta": "0.10000000",
            "bound_account": "022a62ee451cc56da855ffb89c1361ba99015ce948cdc779dc30d41165e2ee4bd8",
            "merkle_root": "44282ccf7668e1236b3810a86c7eb256419dc05d65e200b846c277c83194db05",
            "nullifiers": ["5847ad6d3eac79852b998cc42cc6865d312baef354f0751073b75b8109f8a989",
                           "592f25d45028ab6a34a12abb291455c53149ea6b5b01b3ae5e5de698744a34de"],
            "new_commitments": ["5bf6ab304c74267a53d0b64e029eef1a569055bf4bd61c320d155c0a6b9bfbeb",
                                "1272f1ef6dd60c9667d744e3670e09e90ee5c17c3a13ad4510d1b5c45c1b545f"],
            "shield_auth": {"from": _SHIELD_FROM.hex(), "nonce": 0},
            "memo_len": 0, "proof_len": 238_313, "wire_bytes": 238_638,
        })

    def test_private_transfer_synthetic_matches_real_signet_values(self) -> None:
        wire = _mcpt_wire(
            mode=0, delta=0, bound=None,
            merkle_root=bytes.fromhex("015ca433524c6f6e036aedc96f7308ab65a6b7536910e1823d251fa85515df2b"),
            nullifiers=(bytes.fromhex("5bc7034f16296bf600cfb183625532f5650b6fcb5e3375224822ff6871e42e66"),
                        bytes.fromhex("0d9b59f92ccdb0de6d1d683924a0014f22f899d7445f86136b0259702d0d78a1")),
            commitments=(bytes.fromhex("5fd8aaec2053bfb36d98e5aa474d2a0f38e55d7d15f1fb53366d56222f725f2d"),
                         bytes.fromhex("3517fd5f5327b2933ae2e32b6017a1c92db37eb94fb41bb13182951362d89102")),
            shield_auth=None, proof_len=239_017,
        )
        self._check(wire, {
            "mode": 0, "mode_name": "Private Transfer", "delta_raw": 0, "delta": "0.00000000",
            "bound_account": None, "shield_auth": None,
            "merkle_root": "015ca433524c6f6e036aedc96f7308ab65a6b7536910e1823d251fa85515df2b",
            "nullifiers": ["5bc7034f16296bf600cfb183625532f5650b6fcb5e3375224822ff6871e42e66",
                           "0d9b59f92ccdb0de6d1d683924a0014f22f899d7445f86136b0259702d0d78a1"],
            "new_commitments": ["5fd8aaec2053bfb36d98e5aa474d2a0f38e55d7d15f1fb53366d56222f725f2d",
                                "3517fd5f5327b2933ae2e32b6017a1c92db37eb94fb41bb13182951362d89102"],
            "memo_len": 0, "proof_len": 239_017, "wire_bytes": 239_204,
        })

    def test_unshield_synthetic_matches_real_signet_values(self) -> None:
        wire = _mcpt_wire(
            mode=2, delta=6_000_000,
            bound=bytes.fromhex("03ae9093ca75a679464e969ff89dd265f7de70b86dfe018f1116d8c5eec3af8ebe"),
            merkle_root=bytes.fromhex("45e4f53b0d0136c93e31b5ad57b0ece942edc8b04f98120e4d462b0935f5ae03"),
            nullifiers=(bytes.fromhex("17c507d265bdeee44977020f3a610eeb773f6c3b3958eac71f5668d308a972a8"),
                        bytes.fromhex("5f8cc67d1ea69bc507742f09601c6b4b56eb136c6ff06a182dd78b282fd28328")),
            commitments=(bytes.fromhex("3ce379661b45d87477a69fbe53763a9d70f98598115375d52b3aa73f1dfefdbf"),
                         bytes.fromhex("0e254aaa3c7696e567a1d43b2e54e522023d420920c326e121bd9ef524de7d60")),
            shield_auth=None, proof_len=240_361,
        )
        self._check(wire, {
            "mode": 2, "mode_name": "Unshield", "delta_raw": 6_000_000, "delta": "0.06000000",
            "bound_account": "03ae9093ca75a679464e969ff89dd265f7de70b86dfe018f1116d8c5eec3af8ebe",
            "merkle_root": "45e4f53b0d0136c93e31b5ad57b0ece942edc8b04f98120e4d462b0935f5ae03",
            "nullifiers": ["17c507d265bdeee44977020f3a610eeb773f6c3b3958eac71f5668d308a972a8",
                           "5f8cc67d1ea69bc507742f09601c6b4b56eb136c6ff06a182dd78b282fd28328"],
            "new_commitments": ["3ce379661b45d87477a69fbe53763a9d70f98598115375d52b3aa73f1dfefdbf",
                                "0e254aaa3c7696e567a1d43b2e54e522023d420920c326e121bd9ef524de7d60"],
            "shield_auth": None, "memo_len": 0, "proof_len": 240_361, "wire_bytes": 240_581,
        })

    def test_negative_wires_fail_closed(self) -> None:
        wire = _small_wire()
        # Via the wire decoder directly (bad magic cannot be a tx candidate).
        with self.assertRaises(ValueError):
            dmt.decode_mcpt_wire(b"XCPT" + wire[4:])
        with self.assertRaises(ValueError):
            dmt.decode_mcpt_wire(wire[:-1])  # truncated
        with self.assertRaises(ValueError):
            dmt.decode_mcpt_wire(wire + b"\x00")  # trailing byte
        bad_mode = bytearray(wire); bad_mode[10] = 9
        with self.assertRaises(ValueError):
            dmt.decode_mcpt_wire(bytes(bad_mode))
        bad_bound = bytearray(wire); bad_bound[19] = 2
        with self.assertRaises(ValueError):
            dmt.decode_mcpt_wire(bytes(bad_bound))
        # shield_flag is at offset 180 for this no-bound wire.
        bad_shield = bytearray(wire); bad_shield[180] = 2
        with self.assertRaises(ValueError):
            dmt.decode_mcpt_wire(bytes(bad_shield))
        bad_network = bytearray(wire); bad_network[5] = 9
        with self.assertRaises(ValueError):
            dmt.decode_mcpt_wire(bytes(bad_network))
        # memo_len (offset 181..182) beyond remaining bytes.
        bad_memo = bytearray(wire); bad_memo[181:183] = struct.pack(">H", 100)
        with self.assertRaises(ValueError):
            dmt.decode_mcpt_wire(bytes(bad_memo))
        # proof_len (offset 183..186) beyond remaining / oversize.
        bad_proof = bytearray(wire); bad_proof[183:187] = struct.pack(">I", 9999)
        with self.assertRaises(ValueError):
            dmt.decode_mcpt_wire(bytes(bad_proof))
        # Same failures surface through a full carrier transaction.
        with self.assertRaises(ValueError):
            dmt.inspect_hex(_carrier_tx(bytes(bad_mode)).hex())
        with self.assertRaises(ValueError):
            dmt.inspect_hex(_carrier_tx(wire[:-1]).hex())
        with self.assertRaises(ValueError):
            dmt.inspect_hex(_carrier_tx(wire + b"\x00").hex())
        with self.assertRaises(ValueError):
            dmt.inspect_hex(_carrier_tx(bytes(bad_proof)).hex())

    def test_non_carrier_transaction_unchanged(self) -> None:
        raw_tx = _build_legacy_tx([(546, bytes.fromhex("0014" + "bb" * 20))])
        res = dmt.inspect_hex(raw_tx.hex())
        self.assertEqual(res["mode"], "bitcoin_tx")
        self.assertIsNone(res["shielded_mcpt_carrier"])
        self.assertEqual(res["class_c_payloads"], [])
        self.assertEqual(res["class_c_reference_vout"], 0)


if __name__ == "__main__":
    unittest.main()
