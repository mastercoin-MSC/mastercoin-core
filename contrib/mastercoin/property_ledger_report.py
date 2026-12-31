#!/usr/bin/env python3
"""Reproducible property ledger report and holder export.

Wind-down / holder-migration aid: exports every holder and balance of one
Omni/Mastercoin property at the current chain tip, in a deterministic
format a migration, claims or reconciliation process could consume, and
reconciles the totals against a published supply figure supplied as input.

Read-only. Python 3 standard library only. Talks JSON-RPC over HTTP to a
running node (or via an external CLI binary). Adds no node RPC methods.

Historical state is NOT faked: the read RPCs serve the current tip only,
so export refuses any requested height other than the current tip.

Usage:
  property_ledger_report.py export --rpc-url http://user:pass@127.0.0.1:8332 \
      [--property-id 31] [--block-height N] [--published-supply FILE] \
      --output-dir DIR
  property_ledger_report.py export --cli /path/to/omnicore-cli [--cli-arg=-regtest ...] \
      --output-dir DIR
  property_ledger_report.py verify --output-dir DIR   (offline, no node)
"""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

TOOL_NAME = "property_ledger_report"
TOOL_VERSION = "1.0.0"
# Omni divisible properties use 8 decimal places; indivisible use 0.
DIVISIBLE_DECIMALS = 8
CSV_FIELDS = [
    "property_id", "block_height", "block_hash", "address",
    "available", "reserved", "frozen", "total_held",
    "available_decimal", "reserved_decimal", "frozen_decimal", "total_held_decimal",
]
INT_RE = re.compile(r"^(0|[1-9][0-9]*)$")
DEC_RE = re.compile(r"^(0|[1-9][0-9]*)(\.[0-9]+)?$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
REPORT_FILES = ["holders.csv", "holders.json", "summary.json"]


class LedgerError(Exception):
    """Clear, user-facing failure (no traceback in CLI output)."""


# ---------------------------------------------------------------- amounts
def parse_amount_to_base_units(value, decimals, what="amount"):
    """Parse a decimal string/int into integer base units. Never floats.

    Rejects floats, non-integer strings, exponent/comma forms, negative
    values, and precision beyond `decimals` decimal places.
    """
    if isinstance(value, bool):
        raise LedgerError(f"{what}: boolean is not an amount")
    if isinstance(value, float):
        raise LedgerError(f"{what}: floating-point amount rejected ({value!r}); use a decimal string")
    if isinstance(value, int):
        if value < 0:
            raise LedgerError(f"{what}: negative amount rejected")
        return value * (10 ** decimals)
    if not isinstance(value, str):
        raise LedgerError(f"{what}: unsupported amount type {type(value).__name__}")
    text = value.strip()
    if not DEC_RE.match(text):
        raise LedgerError(f"{what}: malformed or non-integer amount {value!r}")
    if "." in text:
        whole, frac = text.split(".", 1)
    else:
        whole, frac = text, ""
    if len(frac) > decimals:
        raise LedgerError(
            f"{what}: over-precise amount {value!r} (more than {decimals} decimal places)")
    frac_padded = frac.ljust(decimals, "0") if decimals else ""
    if decimals and frac_padded.strip("0") and decimals == 0:
        raise LedgerError(f"{what}: fractional amount for indivisible property")
    units = int(whole) * (10 ** decimals) + (int(frac_padded) if frac_padded else 0)
    if decimals == 0 and frac and int(frac) != 0:
        raise LedgerError(f"{what}: fractional amount {value!r} for indivisible property")
    return units


def format_base_units(units, decimals):
    """Integer base units -> canonical decimal display string."""
    if not isinstance(units, int) or isinstance(units, bool) or units < 0:
        raise LedgerError(f"cannot format invalid base-unit amount {units!r}")
    if decimals == 0:
        return str(units)
    whole, frac = divmod(units, 10 ** decimals)
    return f"{whole}.{frac:0{decimals}d}"


# ---------------------------------------------------------------- RPC
class RpcError(LedgerError):
    pass


class HttpRpc:
    def __init__(self, url, timeout=30):
        if not url.startswith(("http://", "https://")):
            raise LedgerError("--rpc-url must start with http:// or https://")
        from urllib.parse import urlparse, urlunparse
        parsed = urlparse(url)
        try:
            port = parsed.port
        except ValueError:
            raise LedgerError("--rpc-url has a malformed port") from None
        if parsed.hostname is None:
            raise LedgerError("--rpc-url has no host")
        self.url = url
        self.timeout = timeout
        self._id = 0
        self._parsed = parsed
        # Strip any embedded credentials from the URL before handing it
        # to urllib: urllib would otherwise add its own Authorization
        # header from the userinfo, duplicating the explicit one below
        # (and node HTTP servers may reject duplicate auth headers).
        host = parsed.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"  # IPv6 literal needs brackets in a netloc
        netloc = host
        if port:
            netloc += f":{port}"
        self.clean_url = urlunparse(parsed._replace(netloc=netloc))

    def call(self, method, params=None):
        self._id += 1
        payload = json.dumps({"jsonrpc": "1.0", "id": self._id,
                              "method": method, "params": params or []}).encode()
        from urllib.parse import unquote
        parsed = self._parsed
        req = urllib.request.Request(self.clean_url, data=payload,
                                     headers={"Content-Type": "application/json"})
        if parsed.username:
            creds = f"{unquote(parsed.username)}:{unquote(parsed.password or '')}"
            req.add_header("Authorization",
                           "Basic " + base64.b64encode(creds.encode()).decode())
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            try:
                body = json.loads(e.read().decode("utf-8"))
            except Exception:
                raise RpcError(f"RPC {method}: HTTP {e.code}") from e
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise RpcError(f"RPC {method}: connection failed: {e}") from e
        if body.get("error"):
            err = body["error"]
            msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
            raise RpcError(f"RPC {method} failed: {msg}")
        return body.get("result")


def _redact_cli_args(args):
    redacted, hide_next = [], False
    for arg in args:
        text = str(arg)
        if hide_next:
            redacted.append("***")
            hide_next = False
        elif "password" in text.lower():
            redacted.append(text.split("=", 1)[0] + "=***" if "=" in text else "***")
            hide_next = "=" not in text
        else:
            redacted.append(text)
    return redacted


class CliRpc:
    def __init__(self, cli_path, cli_args=None):
        self.cli_path = cli_path
        self.cli_args = cli_args or []

    def call(self, method, params=None):
        args = [self.cli_path, *self.cli_args, method]
        args += [str(p) for p in (params or [])]
        try:
            proc = subprocess.run(args, capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired as e:
            # Never echo the raw command: --cli-arg may carry credentials.
            raise RpcError(
                f"CLI {method}: timed out after 60s "
                f"(command: {' '.join(_redact_cli_args(args))})") from e
        except OSError as e:
            raise RpcError(f"CLI {method}: {e}") from e
        if proc.returncode != 0:
            raise RpcError(f"CLI {method} failed: {proc.stderr.strip() or proc.stdout.strip()}")
        out = proc.stdout.strip()
        try:
            return json.loads(out)
        except ValueError:
            return out


# ---------------------------------------------------------------- published supply
def _published_amounts(raw, decimals):
    out = {}
    for key in ("total", "reserve", "quarantined", "circulating"):
        if key in raw and raw[key] not in (None, ""):
            out[key] = parse_amount_to_base_units(raw[key], decimals, f"published {key}")
    return out


def load_published_supply(path, decimals):
    """Load published-supply JSON or CSV. Returns dict of base-unit ints.

    JSON: {"source":..., "retrieved_at":..., "total":"...", "reserve":"...",
           "quarantined":"...", "circulating":"...", "explanation":...}
    CSV: either a header row naming those fields (one data row), or
         two-column field,value rows.
    Amounts must be decimal strings/ints; JSON floats are rejected.
    """
    p = Path(path)
    if not p.is_file():
        raise LedgerError(f"published-supply file not found: {path}")
    text = p.read_text(encoding="utf-8")
    raw = {}
    if p.suffix.lower() == ".json" or text.lstrip().startswith("{"):
        try:
            # parse_float=str keeps decimal amounts exact and lets
            # parse_amount_to_base_units reject over-precise values.
            raw = json.loads(text, parse_float=str)
        except ValueError as e:
            raise LedgerError(f"malformed published-supply JSON: {e}") from e
        if not isinstance(raw, dict):
            raise LedgerError("malformed published-supply input: JSON top level must be an object")
    elif p.suffix.lower() == ".csv":
        rows = [r for r in csv.reader(io.StringIO(text)) if r and any(c.strip() for c in r)]
        if not rows:
            raise LedgerError("malformed published-supply CSV: empty file")
        header = [c.strip().lower() for c in rows[0]]
        known_fields = {"total", "reserve", "quarantined", "circulating",
                        "source", "retrieved_at", "explanation", "note"}
        # Two-column field,value rows whose first row is e.g. total,<amount>
        # must not be misread as a header row naming a "total" column.
        if (all(len(r) == 2 for r in rows) and header[0] in known_fields
                and header[1] not in known_fields and header[0] != "field"):
            raw = {r[0].strip().lower(): r[1].strip() for r in rows}
        elif len(rows) >= 2 and "total" in header:
            if len(rows) != 2:
                raise LedgerError("malformed published-supply CSV: expected exactly one data row")
            raw = {header[i]: rows[1][i].strip() for i in range(min(len(header), len(rows[1])))}
        elif all(len(r) == 2 for r in rows):
            raw = {r[0].strip().lower(): r[1].strip() for r in rows}
        else:
            raise LedgerError("malformed published-supply CSV: expected header row or field,value rows")
    else:
        raise LedgerError("published-supply input must be .json or .csv")
    if "total" not in raw or str(raw.get("total", "")).strip() == "":
        raise LedgerError("malformed published-supply input: missing required 'total' field")
    amounts = _published_amounts(raw, decimals)
    if "reserve" in amounts and "quarantined" in amounts:
        computed = amounts["total"] - amounts["reserve"] - amounts["quarantined"]
        if computed < 0:
            raise LedgerError("malformed published-supply input: reserve + quarantined exceeds total")
        if "circulating" in amounts and amounts["circulating"] != computed:
            # Rounded published inputs can disagree by a unit; the computed
            # value wins and the provided one stays visible, never hidden.
            amounts["circulating_provided"] = amounts["circulating"]
        amounts["circulating"] = computed
    result = {"amounts": amounts}
    for key in ("source", "retrieved_at", "explanation", "note"):
        if raw.get(key) not in (None, ""):
            result[key] = str(raw[key])
    return result


def build_reconciliation(ledger_total, published, decimals):
    """Comparisons stay visible; ledger numbers are never adjusted."""
    if published is None:
        return {"status": "not_provided", "comparisons": []}
    amounts = published["amounts"]
    explanation = published.get("explanation") or published.get("note")
    comparisons = []

    def add(name, published_units):
        diff = ledger_total - published_units
        comparisons.append({
            "name": name,
            "ledger_total": ledger_total,
            "ledger_total_decimal": format_base_units(ledger_total, decimals),
            "published_value": published_units,
            "published_value_decimal": format_base_units(published_units, decimals),
            "difference": diff,
            "difference_decimal": format_base_units(abs(diff), decimals) if diff >= 0
            else "-" + format_base_units(-diff, decimals),
            "status": "match" if diff == 0 else ("explained" if explanation else "unexplained"),
        })

    add("ledger_total_vs_published_total", amounts["total"])
    if "circulating" in amounts:
        add("ledger_total_vs_published_circulating", amounts["circulating"])
    recon = {
        "status": "provided",
        "published": {
            k: {"base_units": v, "decimal": format_base_units(v, decimals)}
            for k, v in sorted(amounts.items())
        },
        "comparisons": comparisons,
    }
    for key in ("source", "retrieved_at", "explanation", "note"):
        if key in published:
            recon[key] = published[key]
    if "reserve" in amounts and "quarantined" in amounts:
        recon["circulating_computed_as"] = "total - reserve - quarantined"
    return recon


# ---------------------------------------------------------------- export
_WALLET_DISABLED_MARKERS = ("Wallet loader not found", "Wallet context not found",
                            "Method not found")
_NO_WALLET_MARKER = "No wallet is loaded"
_MULTI_WALLET_MARKER = "Wallet file not specified"


def _pending_property_ids(entry):
    """Property ids a pending entry may move, or None if one is unparseable."""
    ids = []
    for field in ("propertyid", "propertyidforsale"):
        if field in entry and entry[field] is not None:
            value = entry[field]
            if isinstance(value, bool):
                return None
            try:
                ids.append(int(value))
            except (TypeError, ValueError):
                return None
    return ids


def _pending_affects_property(entry, property_id):
    """True if a pending entry may affect `property_id` and export must refuse.

    Entries that are not the local wallet's (``ismine`` is False) never
    block, even for this property: unrelated third-party mempool traffic
    must not reject a read-only export. For the wallet's own entries, both
    ``propertyid`` and ``propertyidforsale`` (MetaDEx trades) are matched.
    An entry whose ownership or property cannot be determined fails
    closed, except that a known-mine entry with no property fields at
    all (for example AnyData or an activation) cannot move this
    property's tokens and is ignored.
    """
    if not isinstance(entry, dict):
        return True
    if entry.get("ismine") is False:
        return False
    ids = _pending_property_ids(entry)
    if ids is None:
        return True
    if ids:
        return property_id in ids
    return entry.get("ismine") is not True


def tool_commit():
    try:
        proc = subprocess.run(["git", "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=5,
                              cwd=str(Path(__file__).resolve().parent))
        return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "unknown"
    except Exception:
        return "unknown"


def export_report(rpc, property_id, requested_height, published_path, output_dir):
    """Run the export against an rpc object with .call(method, params).

    Returns the summary dict. Raises LedgerError before writing anything
    on tip movement, unknown property, zero holders, or bad input.
    """
    if not isinstance(property_id, int) or property_id < 0:
        raise LedgerError("property id must be a non-negative integer")
    # Snapshot: record height and hash before reading.
    try:
        tip_before = rpc.call("getblockcount", [])
    except RpcError as e:
        raise LedgerError(str(e)) from e
    if not isinstance(tip_before, int):
        raise LedgerError("node returned a non-integer block count")
    if requested_height is not None:
        if requested_height > tip_before:
            raise LedgerError(
                f"requested block height {requested_height} is above the current tip {tip_before}")
        if requested_height != tip_before:
            raise LedgerError(
                f"historical export at height {requested_height} is not supported: the read "
                f"RPCs serve the current tip ({tip_before}) only; refusing to fake historical state")
    height = tip_before
    try:
        hash_before = rpc.call("getblockhash", [height])
        prop = rpc.call("omni_getproperty", [property_id])
    except RpcError as e:
        msg = str(e)
        if "does not exist" in msg or "Property identifier" in msg or "Invalid property" in msg:
            raise LedgerError(f"unknown property id {property_id}: {msg}") from e
        raise LedgerError(msg) from e
    if not isinstance(prop, dict) or "totaltokens" not in prop:
        raise LedgerError(f"unknown property id {property_id}: unexpected omni_getproperty result")
    if not isinstance(hash_before, str) or not HASH_RE.match(hash_before):
        raise LedgerError(f"node returned an invalid block hash: {hash_before!r}")
    divisible = bool(prop.get("divisible"))
    decimals = DIVISIBLE_DECIMALS if divisible else 0
    total_tokens = parse_amount_to_base_units(prop["totaltokens"], decimals, "omni_getproperty totaltokens")

    try:
        balances = rpc.call("omni_getallbalancesforid", [property_id])
        balances_hash = rpc.call("omni_getbalanceshash", [property_id])
        consensus = rpc.call("omni_getcurrentconsensushash", [])
    except RpcError as e:
        raise LedgerError(str(e)) from e
    # omni_listpendingtransactions needs a wallet. On a walletless or
    # -disablewallet node it fails instead of returning an empty list;
    # that must not by itself abort a read-only export (see below).
    pending = []
    pending_no_wallet = False
    try:
        pending = rpc.call("omni_listpendingtransactions", [])
    except RpcError as e:
        msg = str(e)
        if _MULTI_WALLET_MARKER in msg:
            wallets_note = ""
            try:
                loaded = rpc.call("listwallets", [])
            except Exception:
                loaded = None
            if isinstance(loaded, list) and loaded:
                wallets_note = (" Loaded wallets: "
                                + ", ".join(str(w) for w in loaded) + ".")
            raise LedgerError(
                "omni_listpendingtransactions failed: Wallet file not specified "
                "because multiple wallets are loaded; refusing export until a "
                "single wallet is selected (for example via a wallet-specific "
                f"RPC endpoint) or all but one wallet are unloaded.{wallets_note} "
                f"Original error: {msg}") from e
        if any(marker in msg for marker in _WALLET_DISABLED_MARKERS):
            # Wallets are disabled: there is no local wallet, so there
            # are no local pending deductions to rule out.
            pending = []
        elif _NO_WALLET_MARKER in msg:
            # No wallet is loaded, so pending cannot be listed. Export
            # may continue only if the ledger totals below show no
            # pending deduction; that check runs once rows are built.
            pending = []
            pending_no_wallet = True
        else:
            raise LedgerError(msg) from e
    # BalanceToJSON reports confirmed balance minus negative PENDING and
    # omits BOND/REDEEM reserves from total_held, so either would misstate
    # confirmed balances here. Refuse instead of silently misstating them.
    if not isinstance(pending, list):
        raise LedgerError("omni_listpendingtransactions returned a non-list result; refusing export")
    for entry in pending:
        if _pending_affects_property(entry, property_id):
            raise LedgerError(
                "unconfirmed pending Omni transactions may affect this property; "
                "refusing export until they confirm or leave the mempool")
    grants_total = None
    if prop.get("managedissuance"):
        try:
            grants = rpc.call("omni_getgrants", [property_id])
            grants_total = parse_amount_to_base_units(
                grants["totaltokens"], decimals, "omni_getgrants totaltokens")
        except (RpcError, KeyError, TypeError) as e:
            raise LedgerError(f"omni_getgrants failed for managed property: {e}") from e
    if not isinstance(balances, list):
        raise LedgerError("omni_getallbalancesforid returned a non-list result")

    rows = []
    seen = set()
    for entry in balances:
        if not isinstance(entry, dict) or "address" not in entry:
            raise LedgerError(f"malformed balance entry: {entry!r}")
        address = str(entry["address"])
        if address in seen:
            raise LedgerError(f"duplicate holder address from node: {address}")
        seen.add(address)
        for bucket in ("bondreserve", "redeemreserve"):
            if entry.get(bucket) not in (None, ""):
                extra = parse_amount_to_base_units(entry[bucket], decimals, f"{bucket} of {address}")
                if extra > 0:
                    raise LedgerError(
                        f"holder {address} has {bucket}={extra} base units, which "
                        "total_held (available+reserved) does not represent; refusing "
                        "to export a misstated confirmed balance")
        avail = parse_amount_to_base_units(entry.get("balance", "0"), decimals, f"balance of {address}")
        reserved = parse_amount_to_base_units(entry.get("reserved", "0"), decimals, f"reserved of {address}")
        frozen = parse_amount_to_base_units(entry.get("frozen", "0"), decimals, f"frozen of {address}")
        # Node semantics (BalanceToJSON / GetFrozenTokenBalance): "frozen"
        # is the frozen subset of the available BALANCE, not a separate
        # bucket, and getTotalTokens sums BALANCE + reserves only. So
        # total_held = available + reserved; adding frozen would
        # double-count every frozen holder.
        rows.append({"address": address, "available": avail, "reserved": reserved,
                     "frozen": frozen, "total_held": avail + reserved})
    rows.sort(key=lambda r: r["address"])
    if not rows:
        raise LedgerError(
            f"property {property_id} has zero holders; refusing to write an empty ledger report")
    if pending_no_wallet:
        held = sum(r["available"] + r["reserved"] for r in rows)
        if held != total_tokens:
            raise LedgerError(
                "omni_listpendingtransactions is unavailable because no wallet "
                "is loaded, and the ledger totals show a possible pending "
                f"deduction (total held {held} != totaltokens {total_tokens}); "
                "refusing export until a wallet is loaded or the totals match")

    # Re-read the tip after reading; fail with no report if it moved.
    try:
        tip_after = rpc.call("getblockcount", [])
        hash_after = rpc.call("getblockhash", [height])
    except RpcError as e:
        raise LedgerError(str(e)) from e
    if tip_after != height or hash_after != hash_before:
        raise LedgerError(
            f"chain tip moved during export (before {height}/{hash_before}, "
            f"after {tip_after}/{hash_after}); no report written")
    if isinstance(balances_hash, dict):
        if balances_hash.get("block") != height or balances_hash.get("blockhash") != hash_before:
            raise LedgerError(
                "omni_getbalanceshash does not match the recorded height/hash; no report written")
        balances_hash_value = balances_hash.get("balanceshash", "")
    else:
        balances_hash_value = str(balances_hash)
    consensus_hash = ""
    if isinstance(consensus, dict):
        consensus_hash = str(consensus.get("consensushash", "") or consensus.get("hash", ""))
    elif isinstance(consensus, str):
        consensus_hash = consensus

    published = load_published_supply(published_path, decimals) if published_path else None
    sum_avail = sum(r["available"] for r in rows)
    sum_res = sum(r["reserved"] for r in rows)
    sum_frozen = sum(r["frozen"] for r in rows)  # subset of sum_available, not additive
    total_held = sum_avail + sum_res
    summary = {
        "tool": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "tool_commit": tool_commit(),
        "property_id": property_id,
        "property_name": str(prop.get("name", "")),
        "issuer": str(prop.get("issuer", "")),
        "divisible": divisible,
        "decimals": decimals,
        "block_height": height,
        "block_hash": hash_before,
        "holder_count": len(rows),
        "sum_available": sum_avail,
        "sum_available_decimal": format_base_units(sum_avail, decimals),
        "sum_reserved": sum_res,
        "sum_reserved_decimal": format_base_units(sum_res, decimals),
        "sum_frozen": sum_frozen,
        "sum_frozen_decimal": format_base_units(sum_frozen, decimals),
        "total_held": total_held,
        "total_held_decimal": format_base_units(total_held, decimals),
        "totaltokens": total_tokens,
        "totaltokens_decimal": format_base_units(total_tokens, decimals),
        "sums_equal_totaltokens": total_held == total_tokens,
        "consensus_hash": consensus_hash,
        "balances_hash": str(balances_hash_value),
        "grants_total": grants_total,
        "grants_total_matches_property": (grants_total == total_tokens) if grants_total is not None else None,
        "reconciliation": build_reconciliation(total_held, published, decimals),
    }
    if not summary["sums_equal_totaltokens"]:
        # Visible mismatch, never hidden or adjusted.
        summary["sums_vs_totaltokens_status"] = "mismatch"
    holder_rows = [{
        "property_id": property_id, "block_height": height, "block_hash": hash_before,
        "address": r["address"], "available": r["available"], "reserved": r["reserved"],
        "frozen": r["frozen"], "total_held": r["total_held"],
        "available_decimal": format_base_units(r["available"], decimals),
        "reserved_decimal": format_base_units(r["reserved"], decimals),
        "frozen_decimal": format_base_units(r["frozen"], decimals),
        "total_held_decimal": format_base_units(r["total_held"], decimals),
    } for r in rows]
    holders_doc = {"property_id": property_id, "block_height": height,
                   "block_hash": hash_before, "holders": holder_rows}

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    csv_text = _render_csv(holder_rows)
    json_text = _render_json(holders_doc)
    summary_text = _render_json(summary)
    files = {"holders.csv": csv_text, "holders.json": json_text, "summary.json": summary_text}
    for name in REPORT_FILES:
        (out / name).write_bytes(files[name].encode("utf-8"))
    sums = "".join(f"{hashlib.sha256(files[n].encode()).hexdigest()}  {n}\n" for n in REPORT_FILES)
    (out / "SHA256SUMS").write_bytes(sums.encode("utf-8"))
    return summary


def _render_csv(rows):
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(CSV_FIELDS)
    for r in rows:
        writer.writerow([r[f] for f in CSV_FIELDS])
    return buf.getvalue()


def _render_json(doc):
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------- verifier
def verify_report(output_dir):
    """Offline re-check of a report directory. Returns (ok, problems list)."""
    problems = []
    out = Path(output_dir)
    if not out.is_dir():
        return False, [f"report directory not found: {output_dir}"]
    for name in REPORT_FILES + ["SHA256SUMS"]:
        if not (out / name).is_file():
            problems.append(f"missing report file: {name}")
    if problems:
        return False, problems
    texts = {}
    for name in REPORT_FILES + ["SHA256SUMS"]:
        data = (out / name).read_bytes()
        if b"\r" in data:
            problems.append(f"{name}: CR found; report files must use LF line endings")
        texts[name] = data.decode("utf-8", errors="replace")
    # SHA256SUMS covers exactly the report files and matches.
    listed = {}
    for line in texts["SHA256SUMS"].splitlines():
        parts = line.split()
        if len(parts) != 2 or not HASH_RE.match(parts[0]):
            problems.append(f"SHA256SUMS: malformed line {line!r}")
            continue
        listed[parts[1]] = parts[0]
    for name in REPORT_FILES:
        if name not in listed:
            problems.append(f"SHA256SUMS: {name} not listed")
        elif hashlib.sha256((out / name).read_bytes()).hexdigest() != listed[name]:
            problems.append(f"SHA256SUMS: hash mismatch for {name}")
    try:
        summary = json.loads(texts["summary.json"])
        holders_doc = json.loads(texts["holders.json"])
    except ValueError as e:
        return False, problems + [f"invalid JSON in report: {e}"]
    if not isinstance(summary, dict):
        problems.append("summary.json: top level is not an object")
        summary = {}
    if not isinstance(holders_doc, dict):
        problems.append("holders.json: top level is not an object")
        holders_doc = {}
    summary_pid = summary.get("property_id")
    if not isinstance(summary_pid, int) or isinstance(summary_pid, bool) or summary_pid < 0:
        problems.append("summary: missing or invalid property_id")
        summary_pid = None
    if holders_doc.get("property_id") != summary_pid:
        problems.append("holders.json: property_id does not match the summary property_id")
    height, block_hash = summary.get("block_height"), summary.get("block_hash")
    if not isinstance(height, int) or isinstance(height, bool) or height < 0:
        problems.append("summary: missing or invalid block_height")
    if not isinstance(block_hash, str) or not HASH_RE.match(block_hash or ""):
        problems.append("summary: missing or invalid block_hash")
    decimals = summary.get("decimals", 8)
    if not isinstance(decimals, int) or decimals not in (0, DIVISIBLE_DECIMALS):
        problems.append("summary: missing or invalid decimals")
        decimals = 8
    # CSV rows.
    csv_rows = []
    try:
        reader = csv.reader(io.StringIO(texts["holders.csv"]))
        all_rows = list(reader)
    except csv.Error as e:
        return False, problems + [f"holders.csv: {e}"]
    if not all_rows or all_rows[0] != CSV_FIELDS:
        problems.append("holders.csv: header does not match the canonical field order")
        all_rows = all_rows[1:] if all_rows else []
    else:
        all_rows = all_rows[1:]
    for i, raw in enumerate(all_rows):
        if len(raw) != len(CSV_FIELDS):
            problems.append(f"holders.csv row {i + 2}: wrong field count")
            continue
        row = dict(zip(CSV_FIELDS, raw))
        for f in ("available", "reserved", "frozen", "total_held"):
            if not INT_RE.match(row[f]):
                problems.append(f"holders.csv row {i + 2}: {f} is not an integer base-unit amount")
        for f in ("property_id", "block_height"):
            if not INT_RE.match(row[f]):
                problems.append(f"holders.csv row {i + 2}: {f} is not an integer")
        if INT_RE.match(row["property_id"]) and summary_pid is not None and int(row["property_id"]) != summary_pid:
            problems.append(f"holders.csv row {i + 2}: property_id does not match the summary")
        if INT_RE.match(row["block_height"]) and isinstance(height, int) and int(row["block_height"]) != height:
            problems.append(f"holders.csv row {i + 2}: block_height does not match the summary")
        if not HASH_RE.match(row["block_hash"]):
            problems.append(f"holders.csv row {i + 2}: block_hash is not a 64-char hex hash")
        elif isinstance(block_hash, str) and row["block_hash"] != block_hash:
            problems.append(f"holders.csv row {i + 2}: block_hash does not match the summary")
        csv_rows.append(row)
    addresses = [r["address"] for r in csv_rows]
    if addresses != sorted(addresses) or len(set(addresses)) != len(addresses):
        problems.append("holders.csv: rows are not strictly sorted by address")
    # Cross-file identity: mixed heights/hashes are caught here.
    for label, doc in (("summary", summary), ("holders.json", holders_doc)):
        if doc.get("block_height") != height or doc.get("block_hash") != block_hash:
            problems.append(f"{label}: block height/hash do not match the summary")
    json_holders = holders_doc.get("holders")
    if not isinstance(json_holders, list):
        problems.append("holders.json: 'holders' is not a list")
        json_holders = []
    if len(json_holders) != len(csv_rows):
        problems.append("holders.json / holders.csv: holder counts differ (a holder may be missing)")
    for i, (jr, cr) in enumerate(zip(json_holders, csv_rows)):
        if not isinstance(jr, dict):
            problems.append(f"holders.json row {i}: not an object")
            continue
        for f in ("available", "reserved", "frozen", "total_held", "property_id", "block_height"):
            if not isinstance(jr.get(f), int) or isinstance(jr.get(f), bool):
                problems.append(f"holders.json row {i}: {f} is not an integer")
            elif str(jr[f]) != cr[f]:
                problems.append(f"holders.json row {i}: {f} differs from holders.csv")
        for f in ("address", "block_hash"):
            if jr.get(f) != cr[f]:
                problems.append(f"holders.json row {i}: {f} differs from holders.csv")
        if summary_pid is not None and jr.get("property_id") != summary_pid:
            problems.append(f"holders.json row {i}: property_id does not match the summary")
        if isinstance(height, int) and jr.get("block_height") != height:
            problems.append(f"holders.json row {i}: block_height does not match the summary")
        if not isinstance(jr.get("block_hash"), str) or not HASH_RE.match(jr.get("block_hash") or ""):
            problems.append(f"holders.json row {i}: block_hash is not a 64-char hex hash")
        elif isinstance(block_hash, str) and jr.get("block_hash") != block_hash:
            problems.append(f"holders.json row {i}: block_hash does not match the summary")
        for base, dec in (("available", "available_decimal"), ("reserved", "reserved_decimal"),
                          ("frozen", "frozen_decimal"), ("total_held", "total_held_decimal")):
            if isinstance(jr.get(base), int) and not isinstance(jr.get(base), bool) and jr[base] < 0:
                problems.append(f"holders.json row {i}: {base} is negative")
            if isinstance(jr.get(base), int) and not isinstance(jr.get(base), bool) and jr[base] >= 0 and jr.get(dec) != format_base_units(jr[base], decimals):
                problems.append(f"holders.json row {i}: {dec} does not match {base}")
            if INT_RE.match(cr[base]) and cr[dec] != format_base_units(int(cr[base]), decimals):
                problems.append(f"holders.csv row {i}: {dec} does not match {base}")
        if all(INT_RE.match(cr[f]) for f in ("available", "reserved", "frozen", "total_held")):
            # frozen is a subset of available (see exporter), not additive.
            if int(cr["available"]) + int(cr["reserved"]) != int(cr["total_held"]):
                problems.append(f"holders.csv row {i}: total_held != available+reserved")
            if int(cr["frozen"]) > int(cr["available"]):
                problems.append(f"holders.csv row {i}: frozen exceeds available")
    # Summary integer/decimal pairs must agree with each other.
    for base_key in ("sum_available", "sum_reserved", "sum_frozen", "total_held", "totaltokens"):
        val = summary.get(base_key)
        if not isinstance(val, int) or isinstance(val, bool) or val < 0:
            problems.append(f"summary: {base_key} is not a non-negative integer base-unit amount")
        elif summary.get(base_key + "_decimal") != format_base_units(val, decimals):
            problems.append(f"summary: {base_key}_decimal does not match {base_key}")
    # Sums vs summary. Runs even for an empty holder list (sums are zero);
    # all four amount columns are validated by INT_RE before any int().
    if all(INT_RE.match(r[f]) for r in csv_rows for f in ("available", "reserved", "frozen", "total_held")):
        sums = {f: sum(int(r[f]) for r in csv_rows) for f in ("available", "reserved", "frozen", "total_held")}
        for f, key in (("available", "sum_available"), ("reserved", "sum_reserved"),
                       ("frozen", "sum_frozen"), ("total_held", "total_held")):
            if summary.get(key) != sums[f]:
                problems.append(f"summary: {key} does not equal the sum of holders.csv {f}")
        if summary.get("holder_count") != len(csv_rows):
            problems.append("summary: holder_count does not equal the number of holder rows")
        total_tokens = summary.get("totaltokens")
        if not isinstance(total_tokens, int) or isinstance(total_tokens, bool):
            problems.append("summary: totaltokens is not an integer base-unit amount")
        else:
            equal = sums["total_held"] == total_tokens
            if summary.get("sums_equal_totaltokens") != equal:
                problems.append("summary: sums_equal_totaltokens flag disagrees with the actual sums")
            if not equal:
                problems.append(
                    f"mismatch: ledger total_held {sums['total_held']} != totaltokens {total_tokens} "
                    "(reported, not hidden)")
        if "reconciliation" not in summary:
            problems.append("summary: missing reconciliation")
        else:
            _verify_reconciliation(summary["reconciliation"], sums["total_held"], decimals, problems)
    return (not problems), problems


def _format_signed(units, decimals):
    return format_base_units(units, decimals) if units >= 0 else "-" + format_base_units(-units, decimals)


def _verify_reconciliation(recon, ledger_total, decimals, problems):
    if not isinstance(recon, dict):
        problems.append("summary: reconciliation is missing or not an object")
        return
    if recon.get("status") == "not_provided":
        # A genuinely absent published-supply input; it must carry no
        # published figures or comparisons that could hide a discrepancy.
        if recon.get("comparisons") not in (None, []):
            problems.append("reconciliation: status not_provided but comparisons are present")
        if recon.get("published"):
            problems.append("reconciliation: status not_provided but published figures are present")
        return
    if recon.get("status") != "provided":
        problems.append("reconciliation: missing or unknown status")
        return
    published = recon.get("published")
    if not isinstance(published, dict):
        problems.append("reconciliation: published is missing or not an object")
        published = {}
    amounts = {}
    for key, val in published.items():
        if isinstance(val, dict) and isinstance(val.get("base_units"), int) and not isinstance(val.get("base_units"), bool) and val["base_units"] >= 0:
            amounts[key] = val["base_units"]
            if val.get("decimal") != format_base_units(val["base_units"], decimals):
                problems.append(f"reconciliation: published {key} decimal does not match base units")
        else:
            problems.append(f"reconciliation: published {key} is malformed")
    if "total" in amounts and "reserve" in amounts and "quarantined" in amounts:
        if amounts.get("circulating") != amounts["total"] - amounts["reserve"] - amounts["quarantined"]:
            problems.append("reconciliation: circulating != total - reserve - quarantined")
    if "total" not in amounts:
        problems.append("reconciliation: published total is missing")
    comparisons = recon.get("comparisons")
    if not isinstance(comparisons, list):
        problems.append("reconciliation: comparisons is missing or not a list")
        comparisons = []
    expected_names = []
    if "total" in amounts:
        expected_names.append("ledger_total_vs_published_total")
    if "circulating" in amounts:
        expected_names.append("ledger_total_vs_published_circulating")
    actual_names = [c.get("name") if isinstance(c, dict) else None for c in comparisons]
    if actual_names != expected_names:
        problems.append(f"reconciliation: comparisons must be exactly {expected_names}, got {actual_names}")
    explained = bool(recon.get("explanation") or recon.get("note"))
    for comp in comparisons:
        if not isinstance(comp, dict):
            problems.append("reconciliation: comparison is not an object")
            continue
        name = comp.get("name")
        expected_pub = None
        if name == "ledger_total_vs_published_total":
            expected_pub = amounts.get("total")
        elif name == "ledger_total_vs_published_circulating":
            expected_pub = amounts.get("circulating")
        if expected_pub is None:
            problems.append(f"reconciliation: unknown or incomplete comparison {name!r}")
            continue
        if comp.get("published_value") != expected_pub:
            problems.append(f"reconciliation: {name} published_value is wrong")
        if comp.get("ledger_total") != ledger_total:
            problems.append(f"reconciliation: {name} ledger_total does not match the ledger sum")
        diff = ledger_total - expected_pub
        if comp.get("difference") != diff:
            problems.append(f"reconciliation: {name} difference arithmetic is wrong")
        want_status = "match" if diff == 0 else ("explained" if explained else "unexplained")
        if comp.get("status") != want_status:
            problems.append(f"reconciliation: {name} status should be {want_status!r}")
        for int_key, dec_key in (("ledger_total", "ledger_total_decimal"), ("published_value", "published_value_decimal"), ("difference", "difference_decimal")):
            ival = comp.get(int_key)
            if not isinstance(ival, int) or isinstance(ival, bool):
                problems.append(f"reconciliation: {name} {int_key} is not an integer")
            elif comp.get(dec_key) != _format_signed(ival, decimals):
                problems.append(f"reconciliation: {name} {dec_key} does not match {int_key}")


# ---------------------------------------------------------------- CLI
def main(argv=None):
    parser = argparse.ArgumentParser(prog=TOOL_NAME, description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    exp = sub.add_parser("export", help="export a holder ledger report from a running node")
    exp.add_argument("--rpc-url", default=None, help="JSON-RPC URL, credentials may be embedded")
    exp.add_argument("--cli", default=None, help="path to omnicore-cli / mastercoin-cli binary")
    exp.add_argument("--cli-arg", action="append", default=[], help="extra CLI arg (repeatable)")
    exp.add_argument("--property-id", type=int, default=31)
    exp.add_argument("--block-height", type=int, default=None,
                     help="must equal the current tip; historical export is refused")
    exp.add_argument("--published-supply", default=None, help="published-supply JSON or CSV file")
    exp.add_argument("--output-dir", required=True)
    ver = sub.add_parser("verify", help="offline verification of a report directory (no node)")
    ver.add_argument("--output-dir", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            ok, problems = verify_report(args.output_dir)
            if ok:
                print(f"OK: report in {args.output_dir} verified")
                return 0
            for p in problems:
                print(f"FAIL: {p}", file=sys.stderr)
            return 1
        if bool(args.rpc_url) == bool(args.cli):
            raise LedgerError("export requires exactly one of --rpc-url or --cli")
        rpc = HttpRpc(args.rpc_url) if args.rpc_url else CliRpc(args.cli, args.cli_arg)
        summary = export_report(rpc, args.property_id, args.block_height,
                                args.published_supply, args.output_dir)
        print(f"wrote report for property {summary['property_id']} at "
              f"{summary['block_height']} ({summary['block_hash']}) to {args.output_dir}")
        if not summary["sums_equal_totaltokens"]:
            print("WARNING: ledger sums do not equal totaltokens (see summary.json mismatch)",
                  file=sys.stderr)
        return 0
    except LedgerError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
