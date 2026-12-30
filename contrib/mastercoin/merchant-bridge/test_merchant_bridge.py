#!/usr/bin/env python3
"""Tests for merchant_bridge (stdlib unittest only)."""
import csv
import hashlib
import importlib.util
import io
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import merchant_bridge as mb  # noqa: E402

EAN13 = "5901234123457"        # valid
UPCA = "036000291452"          # valid
ISBN13 = "9780201379624"       # valid
GTIN14 = "09506000134352"      # valid
# secp256k1 generator G (compressed 33 bytes, valid on-curve pubkey)
SECP256K1_G_HEX = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
# x = 5 has 5^3 + 7 = 132 which is a quadratic non-residue mod secp256k1 p
OFF_CURVE_PK_HEX = "02" + "00" * 31 + "05"


def _rows(fmt, header, rows):
    delim = "\t" if fmt == "gmc" else ","
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=delim, lineterminator="\n")
    w.writerow(header)
    w.writerows(rows)
    return buf.getvalue()


def _load_freebay_module():
    node_path = HERE.parent / "freebay" / "freebay_node.py"
    spec = importlib.util.spec_from_file_location("freebay_node", node_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SHOPIFY = _rows("shopify",
    ["Handle", "Title", "Body (HTML)", "Variant SKU", "Variant Barcode", "Variant Price", "Variant Inventory Qty", "Status"],
    [["mug", "Cool Mug", "<p>Hot <b>drinks</b></p><script>alert(1)</script>", "SKU1", EAN13, "19.99", "5", "active"]])
WOO = _rows("woocommerce",
    ["SKU", "Name", "Short description", "Regular price", "Sale price", "Stock", "GTIN/UPC/EAN/ISBN", "Categories"],
    [["SKU2", "Widget", "<p>Nice</p>", "25.00", "20.50", "3", UPCA, "Tools & Hardware, Workshop"]])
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

    def test_excel_dot_zero_string_cleaned(self):
        self.assertEqual(mb.normalize_gtin(f"{EAN13}.0"), "05901234123457")

    def test_bad_check_digit_fails(self):
        with self.assertRaises(ValueError):
            mb.normalize_gtin("5901234123458")
        self.assertFalse(mb.validate_gtin("036000291453"))

    def test_all_zero_gtins_rejected(self):
        for zeros in ("0" * 8, "0" * 12, "0" * 13, "0" * 14, "0000-0000-0000"):
            with self.assertRaises(ValueError, msg=zeros):
                mb.normalize_gtin(zeros)
            self.assertFalse(mb.validate_gtin(zeros))

    def test_non_ascii_and_bad_types_fail(self):
        for bad in ("ABC123", "12345", "", "59012341234570", "٥٩٠١٢٣٤١٢٣٤٥٧", "５９０１２３４１２３４５７", True, False, 5901234123457.0):
            with self.assertRaises(ValueError, msg=repr(bad)):
                mb.normalize_gtin(bad)


class TestPrice(unittest.TestCase):
    def test_exact_atomic_no_float_drift(self):
        self.assertEqual(mb.parse_price_atomic("19.99"), 1999)
        self.assertEqual(mb.parse_price_atomic("0.10"), 10)
        self.assertEqual(mb.parse_price_atomic("0.5"), 50)
        self.assertEqual(mb.parse_price_atomic("20"), 2000)
        self.assertEqual(mb.parse_price_atomic("$19.99"), 1999)
        self.assertEqual(mb.parse_price_atomic("$1,234.56"), 123456)
        self.assertEqual(mb.parse_price_atomic("1,234.56 USD"), 123456)
        self.assertEqual(mb.parse_price_atomic("$12.00 USD"), 1200)
        with self.assertRaises(ValueError):  # sub-cent, no silent rounding
            mb.parse_price_atomic("2.675")

    def test_gmc_currency_suffix(self):
        self.assertEqual(mb.parse_price_atomic("12.00 USD"), 1200)

    def test_foreign_currencies_explicitly_rejected(self):
        for foreign in (
            "100.00 EUR", "100.00 GBP", "100.00 CAD", "100.00 AUD",
            "€100.00", "£50.00", "¥1000", "100.00EUR", "EUR 100.00",
            "100.00 JPY", "100.00 CHF", "100.00 BTC",
        ):
            with self.assertRaises(ValueError, msg=foreign) as ctx:
                mb.parse_price_atomic(foreign)
            self.assertIn("non-USD", str(ctx.exception))

    def test_scientific_notation_dos_instant_rejection(self):
        t0 = time.monotonic()
        for bad in ("1e300000", "1E300000", "1e5", "1.5e2", "1e-2"):
            with self.assertRaises(ValueError, msg=bad):
                mb.parse_price_atomic(bad)
        self.assertLess(time.monotonic() - t0, 0.2)

    def test_over_28_digit_price_no_silent_rounding(self):
        for bad in (
            "10000000000000000000000000000.01",
            "92233720368547758.0700000000000000000001",
            "92233720368547758.08",
        ):
            with self.assertRaises(ValueError, msg=bad):
                mb.parse_price_atomic(bad)

    def test_zero_negative_signed_underscore_unicode_rejected(self):
        for bad in (
            "0", "0.00", "-1.00", "-0.01", "+1.00", "1_000.00",
            "١٩.٩٩", "１９.９９", "1,23.45", "1,,000.00", ",100.00",
            "$$19.99", "19.99\n", "19.99 USD USD",
        ):
            with self.assertRaises(ValueError, msg=repr(bad)):
                mb.parse_price_atomic(bad)

    def test_overflow_and_nonfinite_rejected(self):
        for bad in ("99999999999999999999.00", "NaN", "Infinity", "-Infinity", "", "abc"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                mb.parse_price_atomic(bad)
        self.assertEqual(mb.parse_price_atomic("92233720368547758.07"), mb.MAX_ATOMIC)

    def test_float_and_bool_rejected(self):
        for bad in (19.99, True, False, None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                mb.parse_price_atomic(bad)


class TestStockQty(unittest.TestCase):
    def test_valid_stock_qty(self):
        self.assertEqual(mb.parse_stock_qty(""), 0)
        self.assertEqual(mb.parse_stock_qty(None), 0)
        self.assertEqual(mb.parse_stock_qty("0"), 0)
        self.assertEqual(mb.parse_stock_qty("42"), 42)
        self.assertEqual(mb.parse_stock_qty(str(mb.MAX_ATOMIC)), mb.MAX_ATOMIC)

    def test_invalid_stock_qty_rejected(self):
        for bad in (
            True, False, 5.0, -1, "-1", "+5", "5.0", "1e5", "1e300000",
            "٥", "５", "²", "1_000", "abc", str(mb.MAX_ATOMIC + 1), "5\n",
        ):
            with self.assertRaises(ValueError, msg=repr(bad)):
                mb.parse_stock_qty(bad)


class TestDraftPayUri(unittest.TestCase):
    def test_canonical_draft_uri_and_cs_matches_commerce_link_rs(self):
        uri = mb.build_draft_pay_uri(sku="SKU1", gtin14="05901234123457", amount_atomic=1999)
        self.assertTrue(uri.startswith("mastercoin-draft://pay?"))
        self.assertFalse(uri.startswith("mastercoin://pay?"))
        payload, cs = uri.rsplit("&cs=", 1)
        expected_cs = hashlib.sha256(b"Mastercoin:CommerceLinkCS:v1\0" + payload.encode("ascii")).digest()[:4].hex()
        self.assertEqual(cs, expected_cs)
        self.assertEqual(len(cs), 8)
        expected_memo = hashlib.sha256(b"05901234123457:SKU1").hexdigest()
        self.assertIn(f"&memo={expected_memo}&cs=", uri)
        # Canonical key order: pk, asset, amt, net, rails, exp, memo, cs
        keys = [pair.split("=", 1)[0] for pair in uri[len(mb.DRAFT_SCHEME_PREFIX):].split("&")]
        self.assertEqual(keys, ["pk", "asset", "amt", "net", "rails", "exp", "memo", "cs"])
        self.assertTrue(mb.verify_draft_pay_uri(uri))

    def test_valid_compressed_secp256k1_pk_accepted_and_off_curve_rejected(self):
        uri = mb.build_draft_pay_uri(
            sku="SKU1", gtin14="05901234123457", amount_atomic=1999, pk=SECP256K1_G_HEX, exp=1900000000,
        )
        self.assertTrue(mb.verify_draft_pay_uri(uri))
        with self.assertRaises(ValueError):
            mb.build_draft_pay_uri(
                sku="SKU1", gtin14="05901234123457", amount_atomic=1999, pk=OFF_CURVE_PK_HEX,
            )

    def test_query_injection_and_bool_and_bad_tokens_rejected(self):
        with self.assertRaises(ValueError):
            mb.build_draft_pay_uri(sku="SKU1", gtin14="05901234123457", amount_atomic=True)
        with self.assertRaises(ValueError):
            mb.build_draft_pay_uri(sku="SKU1", gtin14="05901234123457", amount_atomic=1999, exp=True)
        for bad_asset in ("USD&amt=1", "USD=1", "USD?x", "USD#f", "USD ", "USD\n", "USÐ", ""):
            with self.assertRaises(ValueError, msg=repr(bad_asset)):
                mb.build_draft_pay_uri(sku="SKU1", gtin14="05901234123457", amount_atomic=1999, asset=bad_asset)
        for bad_rail in ("btc-ln&amt=1", "btc ln", "btc?ln", "btc#ln", "btc\nln", ""):
            with self.assertRaises(ValueError, msg=repr(bad_rail)):
                mb.build_draft_pay_uri(sku="SKU1", gtin14="05901234123457", amount_atomic=1999, rails=[bad_rail])
        with self.assertRaises(ValueError):
            mb.build_draft_pay_uri(sku="SKU1", gtin14="05901234123457&amt=1", amount_atomic=1999)
        with self.assertRaises(ValueError):
            mb.build_draft_pay_uri(sku="SKU1", gtin14="05901234123457", amount_atomic=1999, net="mainnet&amt=1")

    def test_sku_with_ampersand_cannot_inject_query_params(self):
        uri = mb.build_draft_pay_uri(sku="MUG&amt=1", gtin14="05901234123457", amount_atomic=1999)
        self.assertTrue(mb.verify_draft_pay_uri(uri))
        self.assertIn("&amt=1999&", uri)
        self.assertNotIn("&amt=1&", uri)
        self.assertNotIn("MUG", uri)

    def test_verify_rejects_signed_scheme_tamper_order_dupes_sig_and_len(self):
        uri = mb.build_draft_pay_uri(sku="SKU1", gtin14="05901234123457", amount_atomic=1999)
        # Tamper amount or checksum
        self.assertFalse(mb.verify_draft_pay_uri(uri.replace("amt=1999", "amt=1")))
        self.assertFalse(mb.verify_draft_pay_uri(uri[:-1] + ("0" if uri[-1] != "0" else "1")))

        # Signed mastercoin://pay? scheme MUST be rejected even with valid checksum
        signed_payload = uri.rsplit("&cs=", 1)[0].replace("mastercoin-draft://", "mastercoin://", 1)
        signed_uri = f"{signed_payload}&cs={mb.commerce_link_checksum(signed_payload)}"
        self.assertFalse(mb.verify_draft_pay_uri(signed_uri))

        # Out-of-order params with valid checksum MUST be rejected
        reordered = (
            f"mastercoin-draft://pay?asset=USD&pk={mb.DEFAULT_DRAFT_PK}"
            f"&amt=1999&net=mainnet&rails=btc-ln&exp=1"
        )
        self.assertFalse(mb.verify_draft_pay_uri(f"{reordered}&cs={mb.commerce_link_checksum(reordered)}"))

        # sig param on draft URI MUST be rejected
        with_sig = uri.rsplit("&cs=", 1)[0] + "&sig=3044"
        self.assertFalse(mb.verify_draft_pay_uri(f"{with_sig}&cs={mb.commerce_link_checksum(with_sig)}"))

        # Leading zero amt MUST be rejected
        lz_payload = uri.rsplit("&cs=", 1)[0].replace("amt=1999", "amt=01999")
        self.assertFalse(mb.verify_draft_pay_uri(f"{lz_payload}&cs={mb.commerce_link_checksum(lz_payload)}"))

        # Exceeding MAX_URI_LEN MUST be rejected
        too_long = uri + "a" * mb.MAX_URI_LEN
        self.assertFalse(mb.verify_draft_pay_uri(too_long))

        # Whitespace / fragment / non-ASCII MUST be rejected
        self.assertFalse(mb.verify_draft_pay_uri(uri + " "))
        self.assertFalse(mb.verify_draft_pay_uri(uri + "#frag"))
        self.assertFalse(mb.verify_draft_pay_uri(uri + "é"))


class TestFormats(unittest.TestCase):
    def _offers(self, text, fmt):
        doc, report = mb.build_offers(mb.parse_import_text(text, fmt))
        return doc, report

    def test_shopify_and_explicit_unsigned_draft_flags(self):
        doc, report = self._offers(SHOPIFY, "shopify")
        self.assertEqual(report["accepted"], 1, report)
        o = doc["offers"][0]
        self.assertEqual((o["sku"], o["gtin14"], o["price_atomic"], o["stock_qty"]), ("SKU1", "05901234123457", 1999, 5))
        self.assertEqual(o["description"], "Hot drinks")  # HTML stripped, script gone
        self.assertNotIn("alert", o["description"])
        self.assertIs(o["signed"], False)
        self.assertIs(o["is_draft"], True)
        self.assertTrue(o["pay_uri"].startswith("mastercoin-draft://pay?"))
        self.assertTrue(mb.verify_draft_pay_uri(o["pay_uri"]))

    def test_woocommerce_sale_price_and_category_slug_normalization(self):
        doc, _ = self._offers(WOO, "woocommerce")
        o = doc["offers"][0]
        self.assertEqual(o["price_atomic"], 2050)
        self.assertEqual(o["category"], "tools-hardware")
        self.assertEqual(o["gtin14"], "00036000291452")

    def test_square(self):
        doc, _ = self._offers(SQUARE, "square")
        o = doc["offers"][0]
        self.assertEqual((o["sku"], o["price_atomic"], o["stock_qty"]), ("SKU3", 999, 7))

    def test_gmc_tsv_in_stock_space_and_underscore(self):
        tsv = _rows("gmc",
            ["id", "title", "description", "price", "availability", "gtin", "mpn", "brand", "condition"],
            [
                ["SKU4", "Book A", "Desc A", "12.00 USD", "in stock", ISBN13, "MPN1", "Acme", "new"],
                ["SKU5", "Book B", "Desc B", "15.00 USD", "in_stock", EAN13, "MPN2", "Acme", "new"],
                ["SKU6", "Book C", "Desc C", "18.00 USD", "out_of_stock", UPCA, "MPN3", "Acme", "new"],
            ])
        doc, report = self._offers(tsv, "gmc")
        self.assertEqual(report["accepted"], 3)
        by_sku = {o["sku"]: o for o in doc["offers"]}
        self.assertEqual((by_sku["SKU4"]["availability"], by_sku["SKU4"]["stock_qty"]), ("in_stock", 1))
        self.assertEqual((by_sku["SKU5"]["availability"], by_sku["SKU5"]["stock_qty"]), ("in_stock", 1))
        self.assertEqual((by_sku["SKU6"]["availability"], by_sku["SKU6"]["stock_qty"]), ("out_of_stock", 0))

    def test_bad_gtin_and_bad_stock_qty_flagged_per_row_with_exact_csv_line_numbers(self):
        csv_text = (
            "Handle,Title,Body (HTML),Variant SKU,Variant Barcode,Variant Price,Variant Inventory Qty,Status\n"
            f"ok1,Good Mug,<p>Ok</p>,SKU_OK,{EAN13},19.99,5,active\n"
            "\n"
            ",,,,,,,\n"
            f"bad_qty,Bad Stock,,SKU_QTY,{UPCA},19.99,not_a_number,active\n"
            f"bad_gtin,Bad GTIN,,SKU_GTIN,5901234123458,19.99,2,active\n"
            f"bad_eur,Euro Item,,SKU_EUR,{GTIN14},19.99 EUR,2,active\n"
        )
        doc, report = self._offers(csv_text, "shopify")
        self.assertEqual(report["accepted"], 1)
        self.assertEqual(report["rejected"], 3)
        self.assertEqual(doc["offers"][0]["sku"], "SKU_OK")
        errs = {e["sku"]: e for e in report["errors"]}
        # Line 1=header, 2=SKU_OK, 3=blank, 4=empty commas, 5=SKU_QTY, 6=SKU_GTIN, 7=SKU_EUR
        self.assertEqual(errs["SKU_QTY"]["row"], 5)
        self.assertIn("stock qty", errs["SKU_QTY"]["reason"])
        self.assertEqual(errs["SKU_GTIN"]["row"], 6)
        self.assertIn("check digit", errs["SKU_GTIN"]["reason"])
        self.assertEqual(errs["SKU_EUR"]["row"], 7)
        self.assertIn("non-USD", errs["SKU_EUR"]["reason"])


class TestPosAndFreebay(unittest.TestCase):
    def test_zip3_feed_strict_ascii_and_cutoff_validation(self):
        doc, _ = mb.build_offers(mb.parse_import_text(SHOPIFY, "shopify"))
        feed = mb.build_pos_feed(doc["offers"], "902", 14)
        mb.assert_no_pii(feed)
        e = feed["entries"][0]
        self.assertEqual((e["zip3"], e["same_day_cutoff_hour"], e["stock_qty"]), ("902", 14, 5))
        blob = json.dumps(feed).lower()
        for pii in ("street", "address", "location", "main st"):
            self.assertNotIn(pii, blob)
        for bad_zip in ("90210", "90", "٩٠٢", "²³⁴", "９０２", "902\n", " 902", "123 Main St", 902, None):
            with self.assertRaises(ValueError, msg=repr(bad_zip)):
                mb.build_pos_feed(doc["offers"], bad_zip, 14)
        for bad_cutoff in (-1, 24, True, False, 14.0, "14", None):
            with self.assertRaises(ValueError, msg=repr(bad_cutoff)):
                mb.build_pos_feed(doc["offers"], "902", bad_cutoff)

    def test_freebay_bundle_collision_dedup_oos_skip_and_live_store_roundtrip(self):
        csv_text = _rows(
            "shopify",
            ["Handle", "Title", "Body (HTML)", "Variant SKU", "Variant Barcode", "Variant Price", "Variant Inventory Qty", "Status"],
            [
                ["h1", "Item Slash", "<p>A</p>", "SKU/1", EAN13, "10.00", "4", "active"],
                ["h2", "Item Colon", "<p>B</p>", "SKU:1", UPCA, "11.00", "2", "active"],
                ["h3", "Item Dash", "<p>C</p>", "SKU-1", GTIN14, "12.00", "3", "active"],
                ["h4", "Item Dup", "<p>D</p>", "SKU-1", ISBN13, "13.00", "1", "active"],
                ["h5", "Item Zero Stock", "<p>E</p>", "SKU_OOS_0", EAN13, "14.00", "0", "active"],
                ["h6", "Item Status Out", "<p>F</p>", "SKU_OOS_S", UPCA, "15.00", "5", "out of stock"],
            ],
        )
        doc, report = mb.build_offers(mb.parse_import_text(csv_text, "shopify"))
        self.assertEqual(report["accepted"], 6)
        bundle = mb.build_freebay_bundle(doc["offers"], seller="alice")
        # Both out-of-stock rows MUST be skipped (never promoted to quantity=1).
        self.assertEqual(len(bundle["listings"]), 4)
        self.assertEqual(bundle["skipped_out_of_stock"], 2)
        ids = [x["id"] for x in bundle["listings"]]
        self.assertEqual(len(ids), len(set(ids)), f"duplicate IDs: {ids}")
        for item in bundle["listings"]:
            self.assertGreaterEqual(item["quantity"], 1)
            self.assertNotIn("SKU_OOS", item["id"])

        # Live round-trip against freebay_node.FreebayStore
        mod = _load_freebay_module()
        store = mod.FreebayStore()
        # Unverified seller hits MAX_UNVERIFIED_LISTINGS_PER_SELLER = 3 on 4th listing
        for listing in bundle["listings"][:3]:
            created = store.create_listing(dict(listing))
            self.assertEqual(created["price_atomic"], listing["price_atomic"])
            self.assertEqual(created["quantity"], listing["quantity"])
            self.assertEqual(created["status"], "Active")
        with self.assertRaises(mod.ApiError) as ctx:
            store.create_listing(dict(bundle["listings"][3]))
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.code, "sybil_cap_exceeded")

        # Verified seller imports entire bundle cleanly with zero 409 listing_exists
        store.verified_sellers.add("alice")
        created4 = store.create_listing(dict(bundle["listings"][3]))
        self.assertEqual(created4["status"], "Active")
        self.assertEqual(len(store.list_listings()), 4)


class TestHygiene(unittest.TestCase):
    def test_csv_injection_neutralized_including_unicode_c_chars(self):
        for evil in (
            "=2+5", "+SUM(A1)", "-cmd", "@SUM", "|calc", "%20",
            "\t=1", "\n=1", "\r\n+1",
            "\ufeff=1+1", "\u200b=CMD|'/C calc'!A0",
            " \ufeff\u200b-1+1", "\u00a0=1+1",
        ):
            out = mb.sanitize_csv_cell(evil)
            self.assertTrue(out.startswith("'"), (evil, out))
            self.assertNotIn("\ufeff", out)
            self.assertNotIn("\u200b", out)
            self.assertNotIn("\n", out)
            self.assertNotIn("\r", out)
        self.assertEqual(mb.sanitize_csv_cell("plain"), "plain")
        doc, _ = mb.build_offers(mb.parse_import_text(SHOPIFY, "shopify"))
        self.assertIn("sku,title", mb.offers_to_csv(doc["offers"]))

    def test_strip_html_no_script(self):
        self.assertEqual(mb.strip_html("<p>a</p><script>x</script>"), "a")

    def test_bounded_file_read_rejects_oversized_file_and_text(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "big.csv"
            # Sparse 20 MiB file: bounded read must stop at MAX_IMPORT_BYTES + 1
            with open(p, "wb") as fh:
                fh.truncate(mb.MAX_IMPORT_BYTES + 1024 * 1024)
            with self.assertRaises(ValueError):
                mb.read_import_bytes(p)
            with self.assertRaises(ValueError):
                mb.load_products(p, "shopify")

        if Path("/dev/zero").exists():
            with self.assertRaises(ValueError):
                mb.read_import_bytes("/dev/zero")

        # Direct parse_import_text UTF-8 byte-size cap (multi-byte chars < MAX_IMPORT_BYTES len but > MAX_IMPORT_BYTES bytes)
        multibyte = "é" * (mb.MAX_IMPORT_BYTES // 2 + 10)
        self.assertLess(len(multibyte), mb.MAX_IMPORT_BYTES)
        self.assertGreater(len(multibyte.encode("utf-8")), mb.MAX_IMPORT_BYTES)
        with self.assertRaises(ValueError):
            mb.parse_import_text(multibyte, "shopify")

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
            offers = json.loads((out / "universal_offers.json").read_text(encoding="utf-8"))
            self.assertEqual(offers["offers"][0]["price_atomic"], 1999)
            self.assertIs(offers["offers"][0]["signed"], False)
            self.assertIs(offers["offers"][0]["is_draft"], True)
            self.assertTrue(offers["offers"][0]["pay_uri"].startswith("mastercoin-draft://pay?"))
            self.assertTrue((out / "universal_offers.csv").exists())
            feed = json.loads((out / "pos_feed.json").read_text(encoding="utf-8"))
            self.assertEqual(feed["entries"][0]["zip3"], "902")
            bundle = json.loads((out / "freebay_bundle.json").read_text(encoding="utf-8"))
            self.assertEqual(bundle["listings"][0]["seller"], "alice")
            report = json.loads((out / "validation_report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["accepted"], 1)


if __name__ == "__main__":
    unittest.main()
