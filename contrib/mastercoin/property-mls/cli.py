#!/usr/bin/env python3
"""Open MLS / PropertyDossier offline CLI (stdlib only).

Subcommands:
  import-reso        Import a RESO JSON or IDX CSV feed into Open MLS listings.
  verify-underwriting  Verify a PropertyDossier JSON offline (fail-closed).
  calc-closing       Compute an exact, conserving closing payout split.
  handoff-check      Run the PersonalRecord privacy firewall on a handoff.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from dossier_verifier import (PrivacyFirewallError, VerificationError,
                              check_handoff, score_health_report, verify_dossier)
from reso_mls_bridge import (ImportRejected, OpenMlsRegistry, calc_closing_split,
                             import_idx_csv, import_reso_json)


def _read(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    return Path(path).read_text(encoding="utf-8")


def _emit(obj) -> None:
    print(json.dumps(obj, indent=2, sort_keys=True))


def cmd_import_reso(args) -> int:
    text = _read(args.file)
    if args.format == "csv":
        listings = import_idx_csv(text)
    else:
        listings = import_reso_json(text)
    registry = OpenMlsRegistry()
    registry.add_all(listings)
    _emit(registry.to_dict())
    return 0


def cmd_verify_underwriting(args) -> int:
    dossier = json.loads(_read(args.file))
    result = verify_dossier(dossier, context="underwriting")
    if isinstance(dossier, dict) and isinstance(dossier.get("health_report"), dict):
        result["health"] = score_health_report(dossier["health_report"])
    _emit(result)
    return 0


def cmd_calc_closing(args) -> int:
    _emit(calc_closing_split(args.price, args.buyer_bps, args.listing_bps, args.title_bps))
    return 0


def cmd_handoff_check(args) -> int:
    types = [t.strip() for t in args.types.split(",") if t.strip()]
    check_handoff(args.context, types)
    _emit({"context": args.context, "record_types": types, "allowed": True})
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="property-mls")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("import-reso")
    p.add_argument("file")
    p.add_argument("--format", choices=("json", "csv"), default="json")
    p.set_defaults(func=cmd_import_reso)

    p = sub.add_parser("verify-underwriting")
    p.add_argument("file")
    p.set_defaults(func=cmd_verify_underwriting)

    p = sub.add_parser("calc-closing")
    p.add_argument("price", type=int)
    p.add_argument("--buyer-bps", type=int, default=0)
    p.add_argument("--listing-bps", type=int, default=0)
    p.add_argument("--title-bps", type=int, default=0)
    p.set_defaults(func=cmd_calc_closing)

    p = sub.add_parser("handoff-check")
    p.add_argument("context")
    p.add_argument("types", help="comma-separated record types")
    p.set_defaults(func=cmd_handoff_check)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ImportRejected, VerificationError, PrivacyFirewallError) as exc:
        print(f"REJECTED: {exc}", file=sys.stderr)
        return 1
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
