"""Turnkey CLI for the 3PL Hub Operator Kit.

Subcommands: init-hub, scan-stock, dispatch-check, intake-return,
sla-report (JSON or formula-safe CSV), serve.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from datetime import datetime, timezone

from hub_node import HubError, HubState, serve
from return_intake import process_return


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _csv_safe(value) -> str:
    """Neutralize spreadsheet formula injection in CSV cells."""
    text = str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def sla_csv(state: HubState) -> str:
    report = state.sla_report()
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["metric", "value"])
    for key in ("total", "on_time", "on_time_rate", "badge"):
        writer.writerow([_csv_safe(key), _csv_safe(report.get(key))])
    return out.getvalue()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="operator_cli")
    parser.add_argument("--state", default="hub_state.json")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init-hub")
    p.add_argument("--pubkey", required=True)
    p.add_argument("--bond-ref", required=True)
    p.add_argument("--zip3", required=True)
    p.add_argument("--zones", required=True, help="comma-separated Zone 1-2 prefixes")
    p.add_argument("--cutoff", required=True, help="daily dispatch cutoff HH:MM")

    p = sub.add_parser("scan-stock")
    p.add_argument("--sku", required=True)
    p.add_argument("--qty", type=int, required=True, help="signed delta; negative depletes")
    p.add_argument("--weight-g", type=int, required=True)
    p.add_argument("--inspected", action="store_true")

    p = sub.add_parser("dispatch-check")
    p.add_argument("--at", required=True, help="dispatch time HH:MM")

    p = sub.add_parser("intake-return")
    p.add_argument("--sku", required=True)
    p.add_argument("--serial", required=True)
    p.add_argument("--expected-weight-g", type=int, required=True)
    p.add_argument("--actual-weight-g", type=int, required=True)
    p.add_argument("--refund-cents", type=int, required=True)

    p = sub.add_parser("sla-report")
    p.add_argument("--format", choices=("json", "csv"), default="json")

    p = sub.add_parser("serve")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8790)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    state = HubState(args.state)
    try:
        if args.cmd == "init-hub":
            out = state.register_hub(args.pubkey, args.bond_ref, args.zip3,
                                     [z.strip() for z in args.zones.split(",") if z.strip()],
                                     args.cutoff)
        elif args.cmd == "scan-stock":
            out = state.attest_stock(args.sku, args.qty, args.weight_g,
                                     args.inspected, _now())
        elif args.cmd == "dispatch-check":
            out = state.record_dispatch(args.at, _now())
        elif args.cmd == "intake-return":
            out = process_return(state, args.sku, args.serial, args.expected_weight_g,
                                 args.actual_weight_g, args.refund_cents, _now())
        elif args.cmd == "sla-report":
            if args.format == "csv":
                print(sla_csv(state), end="")
                return 0
            out = state.sla_report()
        elif args.cmd == "serve":
            server = serve(state, args.host, args.port)
            print(f"serving on {args.host}:{args.port}", flush=True)
            server.serve_forever()
            return 0
    except HubError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
