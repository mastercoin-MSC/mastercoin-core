#!/usr/bin/env python3
"""Check that the shared pure-Rust shielded modules are mirrored byte for byte.

AGENTS.md and CONTRIBUTING.md require these files to be identical in
contrib/mastercoin/poc-rs/src/ and rust/crates/mastercoin-shielded/src/:

    pq_kem.rs wal.rs keccak.rs triptych.rs shielded_m2.rs shielded_v2.rs secp256k1.rs

Usage:
    check_shielded_mirror.py [--repo-root DIR]

Exit 0 when all seven match; otherwise list the missing or differing files
and exit 1. Stdlib only.
"""
import argparse
import sys
from pathlib import Path

MIRRORED = (
    "pq_kem.rs",
    "wal.rs",
    "keccak.rs",
    "triptych.rs",
    "shielded_m2.rs",
    "shielded_v2.rs",
    "secp256k1.rs",
)
POC_DIR = Path("contrib/mastercoin/poc-rs/src")
SHIELDED_DIR = Path("rust/crates/mastercoin-shielded/src")


def default_root():
    """The repository root: this file lives in contrib/mastercoin/tools/."""
    return Path(__file__).resolve().parents[3]


def compare(root, names=MIRRORED):
    """Return [(name, reason)] for every mirrored file that is missing or differs."""
    problems = []
    for name in names:
        poc = root / POC_DIR / name
        shielded = root / SHIELDED_DIR / name
        missing = [str(p) for p in (poc, shielded) if not p.is_file()]
        if missing:
            problems.append((name, "missing: " + ", ".join(missing)))
        elif poc.read_bytes() != shielded.read_bytes():
            problems.append((name, "differs"))
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo-root", type=Path, default=default_root())
    args = parser.parse_args(argv)
    problems = compare(args.repo_root)
    if problems:
        for name, reason in problems:
            print(f"{name}: {reason}", file=sys.stderr)
        print(f"shielded mirror drift: {len(problems)} of {len(MIRRORED)} files", file=sys.stderr)
        return 1
    print(f"shielded mirror OK: {len(MIRRORED)} files match")
    return 0


if __name__ == "__main__":
    sys.exit(main())
