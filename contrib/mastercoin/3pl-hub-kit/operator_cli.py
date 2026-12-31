"""Turnkey CLI for the 3PL Hub Operator Kit.

Subcommands: init-hub, scan-stock, dispatch-check, intake-return,
sla-report (JSON or formula-safe CSV), serve.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sys
import unicodedata
from datetime import datetime, timezone

from hub_node import HubError, HubState, serve
from return_intake import process_return


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _csv_safe(value) -> str:
    """Collapse control/newline whitespace and neutralize spreadsheet formula injection."""
    text = "" if value is None else str(value)
    collapsed = "".join(
        " "
        if (
            c in "\r\n\t\x0b\x0c"
            or ord(c) < 0x20
            or ord(c) == 0x7F
            or unicodedata.category(c).startswith("C")
        )
        else c
        for c in text
    )
    idx = 0
    while idx < len(collapsed) and (
        collapsed[idx].isspace() or unicodedata.category(collapsed[idx]).startswith("C")
    ):
        idx += 1
    trimmed = collapsed[idx:]
    if trimmed[:1] in ("=", "+", "-", "@", "|", "%"):
        return "'" + collapsed
    return collapsed


def sla_csv(state: HubState) -> str:
    report = state.sla_report()
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(["metric", "value"])
    for key in ("total", "on_time", "on_time_bps", "on_time_rate", "badge"):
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
    p.add_argument("--zones", required=True, help="comma-separated Zone 1-2 3-digit ZIP prefixes")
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
    p.add_argument(
        "--receipt-mac-key",
        default=os.environ.get("HUB_RECEIPT_MAC_KEY"),
        help="hex-encoded >=32-byte operator HMAC key for authenticated return receipts",
    )

    p = sub.add_parser("sla-report")
    p.add_argument("--format", choices=("json", "csv"), default="json")

    p = sub.add_parser("serve")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8790)
    p.add_argument(
        "--admin-token",
        default=os.environ.get("HUB_ADMIN_TOKEN"),
        help="operator bearer token (X-Hub-Admin-Token / Authorization: Bearer)",
    )
    p.add_argument(
        "--read-only",
        action="store_true",
        help="force read-only mode (disables all mutating POST endpoints)",
    )
    p.add_argument(
        "--receipt-mac-key",
        default=os.environ.get("HUB_RECEIPT_MAC_KEY"),
        help="hex-encoded >=32-byte operator HMAC key for /returns receipts",
    )
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        state = HubState(args.state)
        if args.cmd == "init-hub":
            zones = [z.strip() for z in args.zones.split(",")]
            out = state.register_hub(
                args.pubkey, args.bond_ref, args.zip3, zones, args.cutoff
            )
        elif args.cmd == "scan-stock":
            out = state.attest_stock(
                args.sku, args.qty, args.weight_g, args.inspected, _now()
            )
        elif args.cmd == "dispatch-check":
            out = state.record_dispatch(args.at, _now())
        elif args.cmd == "intake-return":
            out = process_return(
                state,
                args.sku,
                args.serial,
                args.expected_weight_g,
                args.actual_weight_g,
                args.refund_cents,
                _now(),
                receipt_mac_key=args.receipt_mac_key,
            )
        elif args.cmd == "sla-report":
            if args.format == "csv":
                print(sla_csv(state), end="")
                return 0
            out = state.sla_report()
        elif args.cmd == "serve":
            read_only = True if args.read_only else None
            server = serve(
                state,
                args.host,
                args.port,
                admin_token=args.admin_token,
                read_only=read_only,
                receipt_mac_key=args.receipt_mac_key,
            )
            mode = (
                "read-only"
                if server.read_only
                else ("admin-authenticated" if server.admin_token else "loopback-no-admin")
            )
            print(f"serving on {args.host}:{args.port} ({mode})", flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                server.server_close()
            return 0
    except HubError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
