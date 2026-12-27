#!/usr/bin/env python3
"""CI auto-discovery bridge for contrib/mastercoin/tools/test_verify_milestones.py.

`shielded-ci.yml` and `nightly.yml` run `unittest discover -s contrib/mastercoin/tools/tests`.
Re-exporting the test classes from `contrib/mastercoin/tools/test_verify_milestones.py` ensures
both direct execution of `contrib/mastercoin/tools/test_verify_milestones.py` and CI discovery
execute the exact same test suite without duplication.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from test_verify_milestones import (  # noqa: E402, F401
    TestMilestone30,
    TestMilestone65Live,
    TestMilestone751Wrapper,
    TestSecurityAndCli,
)

if __name__ == "__main__":
    unittest.main()
