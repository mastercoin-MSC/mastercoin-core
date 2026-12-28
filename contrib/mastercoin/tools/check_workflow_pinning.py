#!/usr/bin/env python3
"""Verify every external GitHub Action in .github/workflows/ is pinned to a 40-hex commit SHA.

Defends release binaries, Guix attestations, and GitHub Pages Web Wallet deployments against
mutable-tag supply-chain hijacks (e.g., tj-actions / DPRK workflow compromises).
"""

from __future__ import annotations

import pathlib
import re
import sys

USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
SHA_PIN_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")


def check_workflows_dir(workflows_dir: pathlib.Path) -> list[str]:
    violations: list[str] = []
    files = sorted(
        list(workflows_dir.glob("*.yml")) + list(workflows_dir.glob("*.yaml"))
    )
    for wf in files:
        for lineno, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            m = USES_RE.match(line)
            if not m:
                continue
            ref = m.group(1).strip("'\"")
            # Local reusable workflows (./.github/...) do not take external git refs.
            if ref.startswith("./"):
                continue
            if not SHA_PIN_RE.match(ref):
                violations.append(
                    f"{wf.name}:{lineno}: unpinned action '{ref}' (must pin to 40-char lowercase hex commit SHA)"
                )
    return violations


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parents[3]
    wf_dir = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else repo_root / ".github" / "workflows"
    if not wf_dir.is_dir():
        print(f"ERROR: workflows directory not found: {wf_dir}", file=sys.stderr)
        return 2
    violations = check_workflows_dir(wf_dir)
    if violations:
        for v in violations:
            print(f"FAIL: {v}", file=sys.stderr)
        return 1
    count = len(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml")))
    print(f"OK: all external GitHub Actions across {count} workflow files are pinned to 40-char commit SHAs.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
