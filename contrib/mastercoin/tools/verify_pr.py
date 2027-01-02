#!/usr/bin/env python3
"""One-command community PR verifier for Mastercoin Core.

Zero external Python dependencies (Python 3 stdlib only).

Fetches a PR into an isolated temporary git worktree (never modifies your
working tree), detects touched surfaces against `origin/main`, classifies the
merge tier per `AGENTS.md` Rule 4, checks whether `src/omnicore/` consensus
files were touched, runs every matching test suite + `audit_codebase_cohesion.py`,
and prints a ready-to-paste GitHub QA verdict template.

Usage:
  python3 contrib/mastercoin/tools/verify_pr.py 1215
  python3 contrib/mastercoin/tools/verify_pr.py --local
  python3 contrib/mastercoin/tools/verify_pr.py 1196 --json
"""

from __future__ import annotations

import argparse
import glob
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

CRYPTO_FUND_SAFETY_CRATES = frozenset({
    "mastercoin-shielded",
    "mastercoin-stark",
    "mastercoin-swap",
    "mastercoin-perps",
    "mastercoin-pqsb",
    "mastercoin-ledger-core",
    "mastercoin-consensus-ffi",
    "mastercoin-badge",
})

GOVERNANCE_RULE_FILES = frozenset({
    "AGENTS.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
})

# Path prefix -> (label, command_builder(repo_root))
NODE_SUITE_MAP: tuple[tuple[str, str, str], ...] = (
    ("sdk/mastercoin-commerce-js/", "Commerce JS SDK", "sdk/mastercoin-commerce-js/test/*.mjs"),
    ("web/mastercoin-classifieds/", "Classifieds Explorer", "web/mastercoin-classifieds/tests/*.mjs"),
    ("web/mastercoin-pos/", "Merchant POS", "web/mastercoin-pos/tests/*.mjs"),
    ("web/mastercoin-subscriptions/", "Subscriptions", "web/mastercoin-subscriptions/tests/*.mjs"),
    ("web/mastercoin-extension/", "Browser Extension", "web/mastercoin-extension/test/*_test.mjs"),
    ("web/mastercoin-wallet/", "PWA Wallet", "web/mastercoin-wallet/test/*_test.mjs"),
    ("web/mastercoin-property-mls/", "Property MLS", "web/mastercoin-property-mls/tests/*.mjs"),
    ("contrib/mastercoin/wallet-commerce-bridge/", "Wallet Commerce Bridge", "contrib/mastercoin/wallet-commerce-bridge/*test*.mjs"),
    ("contrib/mastercoin/freebay/", "Freebay Web UI", "contrib/mastercoin/freebay/test_freebay_ui.mjs"),
)


def classify_pr_tier(changed_files: list[str]) -> dict:
    """Classify merge tier & consensus/governance impact strictly per AGENTS.md Rule 4."""
    touches_omnicore = any(p.startswith("src/omnicore/") for p in changed_files)
    touches_governance = any(p in GOVERNANCE_RULE_FILES for p in changed_files)
    touches_src_non_omni = any(p.startswith("src/") and not p.startswith("src/omnicore/") for p in changed_files)
    touches_depends = any(p.startswith("depends/") for p in changed_files)
    touches_ci = any(p.startswith(".github/") for p in changed_files)

    rust_crates: set[str] = set()
    for p in changed_files:
        parts = p.split("/")
        if len(parts) >= 3 and parts[0] == "rust" and parts[1] == "crates":
            rust_crates.add(parts[2])
    crypto_crates = sorted(rust_crates & CRYPTO_FUND_SAFETY_CRATES)

    reasons: list[str] = []
    if touches_omnicore or touches_governance:
        tier = "maintainer-only"
        required_verdicts = 2
        if touches_omnicore:
            reasons.append("touches src/omnicore/ (L1 consensus / RPC surface — maintainer review required)")
        if touches_governance:
            reasons.append("touches repo governance/QA rule file(s) (AGENTS.md / CONTRIBUTING.md / SECURITY.md — maintainer review required)")
    elif crypto_crates or touches_src_non_omni or touches_depends or touches_ci:
        tier = "2-of-2"
        required_verdicts = 2
        if crypto_crates:
            reasons.append(f"crypto/fund-safety Rust crate(s): {', '.join(crypto_crates)}")
        if touches_src_non_omni:
            reasons.append("non-consensus src/ changes")
        if touches_depends:
            reasons.append("depends/ changes")
        if touches_ci:
            reasons.append(".github/ CI workflow changes")
    else:
        tier = "1-of-1-fast-track"
        required_verdicts = 1
        reasons.append("docs / contrib / web / sdk / non-crypto rust fast lane")

    return {
        "tier": tier,
        "required_verdicts": required_verdicts,
        "touches_omnicore": touches_omnicore,
        "touches_governance": touches_governance,
        "rust_crates": sorted(rust_crates),
        "crypto_crates": crypto_crates,
        "reasons": reasons,
    }


def plan_test_suites(
    repo_root: Path,
    changed_files: list[str],
    *,
    skip_rust: bool = False,
) -> list[tuple[str, list[str]]]:
    """Select exact zero-dep Node, Python, Rust, and cohesion suites for changed files."""
    suites: list[tuple[str, list[str]]] = []
    seen_labels: set[str] = set()

    for prefix, label, pattern in NODE_SUITE_MAP:
        if any(p.startswith(prefix) for p in changed_files):
            matches = sorted(glob.glob(str(repo_root / pattern)))
            if matches and label not in seen_labels:
                rel_matches = [str(Path(m).relative_to(repo_root)) for m in matches]
                suites.append((label, ["node", "--test", *rel_matches]))
                seen_labels.add(label)

    if any(p.startswith("contrib/mastercoin/commerce-e2e/") for p in changed_files):
        suites.append((
            "Commerce E2E (Python unittest)",
            ["python3", "-W", "error::ResourceWarning", "-m", "unittest", "discover", "-s", "contrib/mastercoin/commerce-e2e", "-v"],
        ))
    if any(p.startswith("contrib/mastercoin/freebay/") for p in changed_files):
        suites.append((
            "Freebay Node (Python unittest)",
            ["python3", "-m", "unittest", "discover", "-s", "contrib/mastercoin/freebay", "-v"],
        ))
    if any(p.startswith("contrib/mastercoin/tools/verify_pr.py") or p.startswith("contrib/mastercoin/tools/test_verify_pr.py") for p in changed_files):
        suites.append((
            "PR Verifier (Python unittest)",
            ["python3", "-m", "unittest", "contrib/mastercoin/tools/test_verify_pr.py", "-v"],
        ))

    if not skip_rust:
        crates = sorted({
            p.split("/")[2]
            for p in changed_files
            if len(p.split("/")) >= 3 and p.split("/")[0] == "rust" and p.split("/")[1] == "crates"
        })
        for crate in crates:
            suites.append((
                f"Rust crate ({crate})",
                ["cargo", "test", "--release", "--manifest-path", "rust/Cargo.toml", "-p", crate],
            ))

    cohesion_script = repo_root / "contrib" / "mastercoin" / "tools" / "audit_codebase_cohesion.py"
    if cohesion_script.is_file():
        suites.append((
            "Codebase Cohesion Audit",
            ["python3", "contrib/mastercoin/tools/audit_codebase_cohesion.py"],
        ))

    return suites


def format_verdict_markdown(report: dict) -> str:
    """Format a copy-pasteable GitHub QA review draft (never pre-fills PASS)."""
    all_ok = all(r["ok"] for r in report["results"])
    tier_info = report["tier_info"]
    pr_label = f"PR #{report['pr_number']}" if report.get("pr_number") else "local branch"
    header = (
        "**Community QA verdict: DRAFT (automated suites green — replace with PASS or FAIL only after completing the adversarial diff review below)**"
        if all_ok
        else "**Community QA verdict: FAIL** — automated suite failure (via `verify_pr.py`)"
    )
    lines = [
        header,
        "",
        f"- **Target:** {pr_label} at exact HEAD `{report['head_sha']}`",
        f"- **Tier:** `{tier_info['tier']}` ({'; '.join(tier_info['reasons'])})",
        f"- **`src/omnicore/` changes:** {'YES — consensus review required' if tier_info['touches_omnicore'] else '0 changes'}",
        f"- **Changed files:** {len(report['changed_files'])}",
        "",
        "### Suite Results",
    ]
    for r in report["results"]:
        status = "PASS" if r["ok"] else f"FAIL (exit {r['returncode']})"
        lines.append(f"- `{r['label']}` (`{' '.join(r['cmd'])}`): **{status}** ({r['duration_s']:.2f}s)")
    lines.extend([
        "",
        "### Required Adversarial Diff Review (must complete before changing DRAFT -> PASS)",
        "- [ ] Independently inspected the full diff for untrusted-input bounds, integer overflow / `BigInt` safety, and fail-closed defaults.",
        "- [ ] Verified negative / replay / tamper test cases (and targeted attack tests for bug fixes) actually exercise the failure paths.",
        "- [ ] Confirmed zero external dependencies, strict CSP / zero `innerHTML` (for `web/`), and zero PII leakage.",
    ])
    return "\n".join(lines)


def _run_cmd(cmd: list[str], cwd: Path, timeout: float = 300.0) -> dict:
    t0 = time.monotonic()
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout)
    dt = time.monotonic() - t0
    tail = (proc.stdout + ("\n" + proc.stderr if proc.stderr else "")).strip().splitlines()[-12:]
    return {
        "cmd": cmd,
        "returncode": proc.returncode,
        "ok": proc.returncode == 0,
        "duration_s": round(dt, 3),
        "output_tail": tail,
    }


def verify_worktree(
    repo_root: Path,
    *,
    base_ref: str = "origin/main",
    pr_number: int | None = None,
    skip_rust: bool = False,
) -> dict:
    head_sha = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=str(repo_root), text=True
    ).strip()
    diff_out = subprocess.check_output(
        ["git", "diff", "--name-only", f"{base_ref}...HEAD"], cwd=str(repo_root), text=True
    )
    changed_files = [line.strip() for line in diff_out.splitlines() if line.strip()]
    # Include uncommitted local changes in --local mode.
    if pr_number is None:
        status_out = subprocess.check_output(
            ["git", "status", "--porcelain"], cwd=str(repo_root), text=True
        )
        for line in status_out.splitlines():
            if len(line) >= 4:
                path = line[3:].strip().split(" -> ")[-1]
                if path and path not in changed_files:
                    changed_files.append(path)
        changed_files.sort()

    tier_info = classify_pr_tier(changed_files)
    suites = plan_test_suites(repo_root, changed_files, skip_rust=skip_rust)
    results = []
    for label, cmd in suites:
        res = _run_cmd(cmd, repo_root)
        res["label"] = label
        results.append(res)

    report = {
        "ok": all(r["ok"] for r in results),
        "pr_number": pr_number,
        "head_sha": head_sha,
        "base_ref": base_ref,
        "changed_files": changed_files,
        "tier_info": tier_info,
        "results": results,
    }
    report["verdict_markdown"] = format_verdict_markdown(report)
    return report


def verify_pr_number(
    repo_root: Path,
    pr_number: int,
    *,
    remote: str = "origin",
    base_ref: str = "origin/main",
    skip_rust: bool = False,
) -> dict:
    if not isinstance(pr_number, int) or pr_number < 1 or pr_number > 10_000_000:
        raise ValueError("PR number must be a positive integer")
    subprocess.run(
        ["git", "fetch", "--no-tags", remote, "main"],
        cwd=str(repo_root),
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "fetch", "--no-tags", remote, f"pull/{pr_number}/head"],
        cwd=str(repo_root),
        check=True,
        capture_output=True,
        text=True,
    )
    pr_sha = subprocess.check_output(
        ["git", "rev-parse", "FETCH_HEAD"], cwd=str(repo_root), text=True
    ).strip()

    tmpdir = Path(tempfile.mkdtemp(prefix=f"mastercoin-verify-pr-{pr_number}-"))
    wt_dir = tmpdir / "wt"
    try:
        subprocess.run(
            ["git", "worktree", "add", "--detach", str(wt_dir), pr_sha],
            cwd=str(repo_root),
            check=True,
            capture_output=True,
            text=True,
        )
        return verify_worktree(wt_dir, base_ref=base_ref, pr_number=pr_number, skip_rust=skip_rust)
    finally:
        subprocess.run(
            ["git", "worktree", "remove", "--force", str(wt_dir)],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
        )
        shutil.rmtree(tmpdir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="One-command Mastercoin Core community PR verifier"
    )
    parser.add_argument("pr_number", nargs="?", type=int, help="GitHub PR number to fetch and verify")
    parser.add_argument("--local", action="store_true", help="Verify current checkout against origin/main")
    parser.add_argument("--remote", default="origin", help="Git remote name (default: origin)")
    parser.add_argument("--base", default="origin/main", help="Base ref for diffing (default: origin/main)")
    parser.add_argument("--skip-rust", action="store_true", help="Skip cargo test suites")
    parser.add_argument("--json", action="store_true", help="Output JSON report instead of Markdown")
    args = parser.parse_args(argv)

    if bool(args.pr_number) == bool(args.local):
        parser.error("Provide either a PR number (e.g. 1215) OR --local")

    repo_root = Path(__file__).resolve().parents[3]
    if args.local:
        report = verify_worktree(repo_root, base_ref=args.base, pr_number=None, skip_rust=args.skip_rust)
    else:
        report = verify_pr_number(
            repo_root,
            args.pr_number,
            remote=args.remote,
            base_ref=args.base,
            skip_rust=args.skip_rust,
        )

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(report["verdict_markdown"])
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
