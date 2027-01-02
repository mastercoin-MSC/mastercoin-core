#!/usr/bin/env python3
"""Unit tests for contrib/mastercoin/tools/verify_pr.py."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import verify_pr  # noqa: E402


class TestVerifyPr(unittest.TestCase):
    def setUp(self) -> None:
        self.repo_root = Path(__file__).resolve().parents[3]

    def test_classify_pr_tier_fast_track_2of2_and_maintainer_only(self) -> None:
        fast = verify_pr.classify_pr_tier([
            "web/mastercoin-classifieds/app.js",
            "sdk/mastercoin-commerce-js/src/records.mjs",
            "rust/crates/mastercoin-escrow/src/freebay.rs",
        ])
        self.assertEqual(fast["tier"], "1-of-1-fast-track")
        self.assertEqual(fast["required_verdicts"], 1)
        self.assertFalse(fast["touches_omnicore"])

        ci_tier = verify_pr.classify_pr_tier([".github/workflows/commerce-web-tests.yml"])
        self.assertEqual(ci_tier["tier"], "2-of-2")
        self.assertEqual(ci_tier["required_verdicts"], 2)

        crypto_tier = verify_pr.classify_pr_tier(["rust/crates/mastercoin-shielded/src/lib.rs"])
        self.assertEqual(crypto_tier["tier"], "2-of-2")
        self.assertEqual(crypto_tier["crypto_crates"], ["mastercoin-shielded"])

        consensus_tier = verify_pr.classify_pr_tier(["src/omnicore/rules.cpp"])
        self.assertEqual(consensus_tier["tier"], "maintainer-only")
        self.assertTrue(consensus_tier["touches_omnicore"])

        for gov_file in ("AGENTS.md", "CONTRIBUTING.md", "SECURITY.md"):
            gov_tier = verify_pr.classify_pr_tier([gov_file, "contrib/mastercoin/tools/verify_pr.py"])
            self.assertEqual(gov_tier["tier"], "maintainer-only", f"{gov_file} must never be fast-track")
            self.assertTrue(gov_tier["touches_governance"])
            self.assertNotEqual(gov_tier["tier"], "1-of-1-fast-track")

    def test_plan_test_suites_selects_matching_node_python_rust_and_cohesion(self) -> None:
        suites = verify_pr.plan_test_suites(
            self.repo_root,
            [
                "sdk/mastercoin-commerce-js/src/index.mjs",
                "web/mastercoin-pos/pos_engine.mjs",
                "contrib/mastercoin/commerce-e2e/run_commerce_e2e.py",
                "rust/crates/mastercoin-escrow/src/freebay.rs",
            ],
        )
        labels = [label for label, _ in suites]
        self.assertIn("Commerce JS SDK", labels)
        self.assertIn("Merchant POS", labels)
        self.assertIn("Commerce E2E (Python unittest)", labels)
        self.assertIn("Rust crate (mastercoin-escrow)", labels)
        self.assertIn("Codebase Cohesion Audit", labels)

        no_rust = verify_pr.plan_test_suites(
            self.repo_root,
            ["rust/crates/mastercoin-escrow/src/freebay.rs"],
            skip_rust=True,
        )
        self.assertFalse(any(label.startswith("Rust crate") for label, _ in no_rust))

    def test_format_verdict_markdown_withholds_pass_as_draft_and_renders_fail(self) -> None:
        report = {
            "ok": True,
            "pr_number": 1215,
            "head_sha": "a" * 40,
            "changed_files": ["web/mastercoin-classifieds/app.js"],
            "tier_info": verify_pr.classify_pr_tier(["web/mastercoin-classifieds/app.js"]),
            "results": [
                {"label": "Classifieds Explorer", "cmd": ["node", "--test"], "ok": True, "returncode": 0, "duration_s": 0.42},
            ],
        }
        md = verify_pr.format_verdict_markdown(report)
        self.assertIn("Community QA verdict: DRAFT", md)
        self.assertNotIn("Community QA verdict: PASS", md)
        self.assertIn("PR #1215", md)
        self.assertIn("0 changes", md)

        report_fail = {
            **report,
            "ok": False,
            "results": [
                {"label": "Classifieds Explorer", "cmd": ["node", "--test"], "ok": False, "returncode": 1, "duration_s": 0.12},
            ],
        }
        md_fail = verify_pr.format_verdict_markdown(report_fail)
        self.assertIn("Community QA verdict: FAIL", md_fail)
        self.assertIn("FAIL (exit 1)", md_fail)


if __name__ == "__main__":
    unittest.main()
