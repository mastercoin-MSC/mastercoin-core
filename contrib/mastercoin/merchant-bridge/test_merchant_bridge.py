#!/usr/bin/env python3
"""Tests for merchant_bridge (stdlib unittest only)."""
import csv
import hashlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import merchant_bridge as mb  # noqa: E402

EAN13 = "5901234123457"        # valid
UPCA = "036000291452"          # valid
ISBN13 = "9780201379624"       # valid
GTIN14 = "09506000134352"      # valid


def _rows(fmt, header, rows):
    delim = "\t" if fmt == "gmc" else ","
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=delim, lineterminator="\n")
    w.writerow(header)
    w.writerows(rows)
    return buf.getvalue()


SHOPIFY = _rows("shopify",
    ["Handle", "Title", "Body (HTML)", "Variant SKU", "Variant Barcode", "Variant Price", "Variant Inventory Qty", "Status"],
    [["mug", "Cool Mug", "<p>Hot <b>drinks</b></p><script>alert(1)</script>", "SKU1", EAN13, "19.99", "5", "active"]])
WOO = _rows("woocommerce",
    ["SKU", "Name", "Short description", "Regular price", "Sale price", "Stock", "GTIN/UPC/EAN/ISBN", "Categories"],
    [["SKU2", "Widget", "<p>Nice</p>", "25.00", "20.50", "3", UPCA, "Tools, Hardware"]])
SQUARE = _rows("square",
    ["Token", "Item Name", "Description", "SKU", "GTIN", "Price", "Current Quantity", "Location Name"],
    [["tok1", "Gadget", "Shiny", "SKU3", GTIN14, "9.99", "7", "Main St Store"]])
GMC = _rows("gmc",
    ["id", "title", "description", "price", "availability", "gtin", "mpn", "brand", "condition"],
    [["SKU4", "Book", "A book", "12.00 USD", "in stock", ISBN13, "MPN1", "Acme", "new"]])


class TestGtin(unittest.TestCase):
    def test_ean13_pass_to_gtin14(self):
        self.assertEqual(mb.normalize_gtin(EAN13), "05901234123457")

    def test_upca_pass_to_gtin14(self):
        self.assertEqual(mb.normalize_gtin(UPCA), "00036000291452")

    def test_gtin14_pass_unchanged(self):
        self.assertEqual(mb.normalize_gtin(GTIN14), GTIN14)
        self.assertTrue(mb.validate_gtin(GTIN14))

    def test_isbn13_pass(self):
        self.assertEqual(mb.normalize_gtin(ISBN13), "09780201379624")

    def test_bad_check_digit_fails(self):
        with self.assertRaises(ValueError):
            mb.normalize_gtin("5901234123458")
        self.assertFalse(mb.validate_gtin("036000291453"))

    def test_non_numeric_and_length_fail(self):
        for bad in ("ABC123", "12345", "", "59012341234570"):
            with self.assertRaises(ValueError):
                mb.normalize_gtin(bad)


class TestPrice(unittest.TestCase):
    def test_exact_atomic_no_float_drift(self):
        self.assertEqual(mb.parse_price_atomic("19.99"), 1999)
        self.assertEqual(mb.parse_price_atomic("0.10"), 10)
        self.assertEqual(mb.parse_price_atomic("20"), 2000)
        with self.assertRaises(ValueError):  # sub-cent, no silent rounding
            mb.parse_price_atomic("2.675")

    def test_gmc_currency_suffix(self):
        self.assertEqual(mb.parse_price_atomic("12.00 USD"), 1200)

    def test_zero_negative_rejected(self):
        for bad in ("0", "0.00", "-1.00", "-0.01"):
            with self.assertRaises(ValueError):
                mb.parse_price_atomic(bad)

    def test_overflow_and_nonfinite_rejected(self):
        for bad in ("99999999999999999999.00", "NaN", "Infinity", "-Infinity", "", "abc"):
            with self.assertRaises(ValueError):
                mb.parse_price_atomic(bad)
        self.assertEqual(mb.parse_price_atomic("92233720368547758.07"), mb.MAX_ATOMIC)

    def test_float_input_rejected(self):
        with self.assertRaises(ValueError):
            mb.parse_price_atomic(19.99)


class TestChecksum(unittest.TestCase):
    def test_cs_matches_commerce_link_rs(self):
        uri = mb.build_draft_pay_uri(sku="SKU1", gtin14="05901234123457", amount_atomic=1999)
        payload, cs = uri.rsplit("&cs=", 1)
        expected = hashlib.sha256(b"Mastercoin:CommerceLinkCS:v1\0" + payload.encode()).digest()[:4].hex()
        self.assertEqual(cs, expected)
        self.assertEqual(len(cs), 8)
        self.assertTrue(mb.verify_draft_pay_uri(uri))

    def test_cs_tamper_fails(self):
        uri = mb.build_draft_pay_uri(sku="SKU1", gtin14="05901234123457", amount_atomic=1999)
        self.assertFalse(mb.verify_draft_pay_uri(uri.replace("amt=1999", "amt=1")))
        self.assertFalse(mb.verify_draft_pay_uri(uri[:-1] + ("0" if uri[-1] != "0" else "1")))


class TestFormats(unittest.TestCase):
    def _offers(self, text, fmt):
        doc, report = mb.build_offers(mb.parse_import_text(text, fmt))
        return doc, report

    def test_shopify(self):
        doc, report = self._offers(SHOPIFY, "shopify")
        self.assertEqual(report["accepted"], 1, report)
        o = doc["offers"][0]
        self.assertEqual((o["sku"], o["gtin14"], o["price_atomic"], o["stock_qty"]), ("SKU1", "05901234123457", 1999, 5))
        self.assertEqual(o["description"], "Hot drinks")  # HTML stripped, script gone
        self.assertNotIn("alert", o["description"])
        self.assertTrue(mb.verify_draft_pay_uri(o["pay_uri"]))

    def test_woocommerce_sale_price_preferred(self):
        doc, _ = self._offers(WOO, "woocommerce")
        o = doc["offers"][0]
        self.assertEqual(o["price_atomic"], 2050)
        self.assertEqual(o["category"], "Tools")
        self.assertEqual(o["gtin14"], "00036000291452")

    def test_square(self):
        doc, _ = self._offers(SQUARE, "square")
        o = doc["offers"][0]
        self.assertEqual((o["sku"], o["price_atomic"], o["stock_qty"]), ("SKU3", 999, 7))

    def test_gmc_tsv(self):
        doc, _ = self._offers(GMC, "gmc")
        o = doc["offers"][0]
        self.assertEqual((o["brand"], o["mpn"], o["price_atomic"]), ("Acme", "MPN1", 1200))

    def test_bad_gtin_flagged_in_report_not_crash(self):
        bad = SHOPIFY.replace(EAN13, "5901234123458")
        doc, report = self._offers(bad, "shopify")
        self.assertEqual((report["accepted"], report["rejected"]), (0, 1))
        self.assertIn("check digit", report["errors"][0]["reason"])


class TestPosAndFreebay(unittest.TestCase):
    def test_zip3_feed_no_pii(self):
        doc, _ = mb.build_offers(mb.parse_import_text(SHOPIFY, "shopify"))
        feed = mb.build_pos_feed(doc["offers"], "902", 14)
        mb.assert_no_pii(feed)
        e = feed["entries"][0]
        self.assertEqual((e["zip3"], e["same_day_cutoff_hour"], e["stock_qty"]), ("902", 14, 5))
        blob = json.dumps(feed).lower()
        for pii in ("street", "address", "location", "main st"):
            self.assertNotIn(pii, blob)
        with self.assertRaises(ValueError):
            mb.build_pos_feed(doc["offers"], "90210", 14)  # full ZIP rejected
        with self.assertRaises(ValueError):
            mb.build_pos_feed(doc["offers"], "902", 24)

    def test_freebay_bundle_compatible_with_node(self):
        doc, _ = mb.build_offers(mb.parse_import_text(WOO, "woocommerce"))
        bundle = mb.build_freebay_bundle(doc["offers"], seller="alice")
        node_path = HERE.parent / "freebay" / "freebay_node.py"
        spec = importlib.util.spec_from_file_location("freebay_node", node_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        store = mod.FreebayStore()
        for listing in bundle["listings"]:
            created = store.create_listing(dict(listing))
            self.assertEqual(created["price_atomic"], listing["price_atomic"])
            self.assertEqual(created["status"], "Active")


class TestHygiene(unittest.TestCase):
    def test_csv_injection_neutralized(self):
        for evil in ("=2+5", "+SUM(A1)", "-cmd", "@SUM", "|calc", "\t=1", "\n=1"):
            out = mb.sanitize_csv_cell(evil)
            self.assertTrue(out.startswith("'"), (evil, out))
        self.assertEqual(mb.sanitize_csv_cell("plain"), "plain")
        doc, _ = mb.build_offers(mb.parse_import_text(SHOPIFY, "shopify"))
        self.assertIn("sku,title", mb.offers_to_csv(doc["offers"]))

    def test_strip_html_no_script(self):
        self.assertEqual(mb.strip_html("<p>a</p><script>x</script>"), "a")

    def test_oversized_file_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "big.csv"
            p.write_bytes(b"x" * (mb.MAX_IMPORT_BYTES + 1))
            with self.assertRaises(ValueError):
                mb.load_products(p, "shopify")

    def test_row_cap(self):
        header = ["Handle", "Title", "Body (HTML)", "Variant SKU", "Variant Barcode", "Variant Price", "Variant Inventory Qty", "Status"]
        text = _rows("shopify", header, [["h", "T", "", "S", EAN13, "1.00", "1", "active"]] * (mb.MAX_ROWS + 1))
        with self.assertRaises(ValueError):
            mb.parse_import_text(text, "shopify")

    def test_json_allow_nan(self):
        with self.assertRaises(ValueError):
            mb.json_dumps({"x": float("nan")})


class TestCli(unittest.TestCase):
    def test_cli_end_to_end(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "in.csv"
            src.write_text(SHOPIFY, encoding="utf-8")
            out = Path(td) / "out"
            rc = mb.main(["--format", "shopify", "--input", str(src), "--out-dir", str(out),
                          "--zip3", "902", "--seller", "alice"])
            self.assertEqual(rc, 0)
            offers = json.loads((out / "universal_offers.json").read_text())
            self.assertEqual(offers["offers"][0]["price_atomic"], 1999)
            self.assertTrue((out / "universal_offers.csv").exists())
            feed = json.loads((out / "pos_feed.json").read_text())
            self.assertEqual(feed["entries"][0]["zip3"], "902")
            bundle = json.loads((out / "freebay_bundle.json").read_text())
            self.assertEqual(bundle["listings"][0]["seller"], "alice")
            report = json.loads((out / "validation_report.json").read_text())
            self.assertEqual(report["accepted"], 1)


if __name__ == "__main__":
    unittest.main()
