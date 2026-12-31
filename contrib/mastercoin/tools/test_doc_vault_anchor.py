#!/usr/bin/env python3
"""Attack tests for doc_vault_anchor.py (Gemini B-1/B-2/B-3). Stdlib only.

Run: python3 -m pytest contrib/mastercoin/tools/test_doc_vault_anchor.py
or:  python3 contrib/mastercoin/tools/test_doc_vault_anchor.py
"""
from __future__ import annotations
import json, subprocess, sys, tempfile, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import doc_vault_anchor as dv

VECTORS = json.loads((Path(__file__).resolve().parents[3] / "web" / "home-services-demo"
                      / "test" / "doc_vault_vectors.json").read_text(encoding="utf-8"))
V0 = VECTORS["vectors"][0]
FILE_BYTES = V0["file_text"].encode()
SALT = bytes.fromhex(V0["salt_hex"])
GOOD_SCRIPT = bytes.fromhex(V0["op_return_hex"])
DCAN = bytes.fromhex(V0["dcan_hex"])


def build_tx(scripts, segwit=False):
    out = bytearray(b"\x02\x00\x00\x00")
    if segwit:
        out += b"\x00\x01"
    out += b"\x01" + b"\x00" * 32 + b"\xff\xff\xff\xff" + b"\x00" + b"\xff\xff\xff\xff"
    out += bytes([len(scripts)])
    for s in scripts:
        out += (0).to_bytes(8, "little") + bytes([len(s)]) + s
    if segwit:
        out += b"\x00"  # one witness stack with zero items
    out += b"\x00\x00\x00\x00"
    return bytes(out)


def omni_script(payload):
    pushed = b"omni" + payload
    return b"\x6a" + bytes([len(pushed)]) + pushed


class TestDocVaultAnchorAttacks(unittest.TestCase):
    def outcome(self, tx):
        try:
            anchor = dv.decode_dcan_from_scripts(dv.tx_output_scripts(tx))
        except ValueError:
            return "NOT AN ANCHOR"
        return dv.verify_anchor(anchor, FILE_BYTES, SALT, 1)

    def test_good_tx_match_and_segwit(self):
        self.assertEqual(self.outcome(build_tx([GOOD_SCRIPT])), "MATCH")
        self.assertEqual(self.outcome(build_tx([GOOD_SCRIPT], segwit=True)), "MATCH")

    def test_b1_entry_count_not_one(self):
        bad_dcan = dv.dcan_encode(1, 2, bytes.fromhex(V0["merkle_root"]), dv.profile_digest())
        anchor = dv.decode_dcan_from_scripts([dv.op_return_script(bad_dcan)])
        self.assertEqual(dv.verify_anchor(anchor, FILE_BYTES, SALT, 1), "NOT AN ANCHOR")
        manual = {"entry_count": 2, "merkle_root": V0["merkle_root"],
                  "profile_digest": dv.profile_digest().hex()}
        self.assertEqual(dv.verify_anchor(manual, FILE_BYTES, SALT, 1), "NOT AN ANCHOR")

    def test_b1_type0_before_dcan_rejected(self):
        type0 = omni_script(b"\x00\x00\x00\x00" + b"\x07" * 16)
        self.assertEqual(self.outcome(build_tx([type0, GOOD_SCRIPT])), "NOT AN ANCHOR")

    def test_b1_split_class_c_concatenates(self):
        payload = b"\x00\x00\x00\xc8" + DCAN
        tx = build_tx([omni_script(payload[:30]), omni_script(payload[30:])])
        self.assertEqual(self.outcome(tx), "MATCH")

    def test_b1_headerless_and_xxomni_rejected(self):
        headerless = b"\x6a\x45omni" + DCAN
        self.assertEqual(self.outcome(build_tx([headerless])), "NOT AN ANCHOR")
        xx = b"\x6a\x4bXXomni" + b"\x00\x00\x00\xc8" + DCAN
        self.assertEqual(self.outcome(build_tx([xx])), "NOT AN ANCHOR")

    def test_b2_untrusted_confirmations_fail_closed(self):
        anchor = dv.decode_dcan_from_scripts([GOOD_SCRIPT])
        for bad in ("pending", {}, [1, 2], True, float("nan"), float("inf"), "1", -1, 0):
            self.assertEqual(dv.verify_anchor(anchor, FILE_BYTES, SALT, bad),
                             "NOT CONFIRMED", repr(bad))
        self.assertEqual(dv.verify_anchor(anchor, FILE_BYTES, SALT, 1), "MATCH")

    def test_b3_truncated_and_trailing_tx(self):
        good = build_tx([GOOD_SCRIPT])
        for bad in (good[:-10], good + b"\x00", bytes.fromhex("02000000010000000000")):
            with self.assertRaises(ValueError, msg=bad.hex()):
                dv.tx_output_scripts(bad)
            self.assertEqual(self.outcome(bad), "NOT AN ANCHOR")
        with self.assertRaises(ValueError):
            dv.tx_output_scripts(build_tx([GOOD_SCRIPT], segwit=True)[:-5])

    def test_b3_commit_epoch_seq_validation(self):
        for bad in (0, -1, 2**64):
            with self.assertRaises(ValueError, msg=str(bad)):
                dv.commit_for(FILE_BYTES, SALT, bad)

    def test_b3_cli_no_traceback(self):
        tool = Path(__file__).resolve().parent / "doc_vault_anchor.py"
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "f.txt"; f.write_bytes(FILE_BYTES)
            salt = V0["salt_hex"]
            for args, want in [
                (["verify", "--tx-hex", "02000000010000000000", "--file", str(f), "--salt", salt],
                 "NOT AN ANCHOR"),
                (["commit", "--file", str(f), "--salt", salt, "--epoch-seq", "0"], "BAD INPUT"),
                (["commit", "--file", str(f), "--salt", salt, "--epoch-seq", "-1"], "BAD INPUT"),
            ]:
                p = subprocess.run([sys.executable, str(tool), *args],
                                   capture_output=True, text=True)
                self.assertNotIn("Traceback", p.stderr, p.stderr)
                self.assertIn(want, p.stdout, (args, p.stdout, p.stderr))
                self.assertNotEqual(p.returncode, 0)


if __name__ == "__main__":
    unittest.main()
