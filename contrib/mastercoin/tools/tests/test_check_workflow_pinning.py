"""Unit tests for contrib/mastercoin/tools/check_workflow_pinning.py."""

import pathlib
import sys
import tempfile
import unittest

TOOLS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import check_workflow_pinning as cwp  # noqa: E402


class TestCheckWorkflowPinning(unittest.TestCase):
    def test_repo_workflows_are_all_sha_pinned(self):
        repo_root = pathlib.Path(__file__).resolve().parents[4]
        violations = cwp.check_workflows_dir(repo_root / ".github" / "workflows")
        self.assertEqual(violations, [], f"Unpinned actions found: {violations}")

    def test_rejects_mutable_tags_and_short_shas_allows_local_and_40_hex(self):
        sample = """\
name: Sample
jobs:
  build:
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
      - uses: ./.github/workflows/local-reusable.yml
      # - uses: actions/checkout@v4
      - uses: actions/cache@v6
      - uses: dtolnay/rust-toolchain@stable
      - uses: foo/bar@deadbeef
      - uses: foo/baz@AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
"""
        with tempfile.TemporaryDirectory() as td:
            wf_dir = pathlib.Path(td)
            (wf_dir / "sample.yml").write_text(sample, encoding="utf-8")
            violations = cwp.check_workflows_dir(wf_dir)
            self.assertEqual(len(violations), 4)
            joined = "\n".join(violations)
            self.assertIn("actions/cache@v6", joined)
            self.assertIn("dtolnay/rust-toolchain@stable", joined)
            self.assertIn("foo/bar@deadbeef", joined)
            self.assertIn("foo/baz@AAAA", joined)


if __name__ == "__main__":
    unittest.main()
