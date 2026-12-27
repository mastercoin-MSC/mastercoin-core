#!/usr/bin/env python3
"""Binary-search consensus-hash parity divergence between two Mastercoin/Omni traces.

Compares two sources of ``(height -> consensus_hash)`` — JSON dumps, CSV dumps,
or live JSON-RPC endpoints (for example, a Stage 0 / Core 32.1 ported node vs.
an independent 0.11 / 0.12.0.1 oracle node) — and binary-searches the exact
first divergence height in O(log N) probes.

Prints the last matching height, the first diverging height, whether the
underlying Bitcoin block hash agrees (distinguishing an Omni state divergence
from a Bitcoin chain fork), the offending block range, and any available Omni
transactions in that range.

Exit codes:
  0  No divergence detected across the compared height range.
  1  Divergence found (first divergence height and offending range reported).
  2  Input, RPC, or configuration error.
"""

from __future__ import annotations

import argparse
import base64
import csv
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class ConsensusRecord:
    """Single consensus-hash observation at a block height."""

    height: int
    consensus_hash: str
    block_hash: Optional[str] = None
    txs: Tuple[str, ...] = ()


@dataclass(frozen=True)
class BisectProbe:
    """Record of one binary-search comparison step."""

    height: int
    hash_a: Optional[str]
    hash_b: Optional[str]
    matched: bool


@dataclass
class BisectResult:
    """Outcome of a consensus-hash binary search."""

    status: str  # "match" | "diverged" | "no_common_heights"
    label_a: str
    label_b: str
    common_count: int
    min_height: Optional[int]
    max_height: Optional[int]
    probes: List[BisectProbe] = field(default_factory=list)
    last_matching_height: Optional[int] = None
    last_matching_hash: Optional[str] = None
    first_divergence_height: Optional[int] = None
    hash_a: Optional[str] = None
    hash_b: Optional[str] = None
    block_hash_a: Optional[str] = None
    block_hash_b: Optional[str] = None
    block_hash_match: Optional[bool] = None
    offending_start_height: Optional[int] = None
    offending_end_height: Optional[int] = None
    offending_block_count: Optional[int] = None
    offending_txs_a: List[str] = field(default_factory=list)
    offending_txs_b: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _norm_hash(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip().lower()


def _parse_tx_list(raw: Any) -> Tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, (list, tuple)):
        return tuple(str(x).strip() for x in raw if str(x).strip())
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return ()
        sep = ";" if ";" in text else ("|" if "|" in text else ",")
        return tuple(part.strip() for part in text.split(sep) if part.strip())
    return ()


def _record_from_mapping(height: int, obj: Dict[str, Any]) -> ConsensusRecord:
    lowered = {str(k).strip().lower(): v for k, v in obj.items()}
    chash = (
        lowered.get("consensus_hash")
        or lowered.get("consensushash")
        or lowered.get("hash")
        or ""
    )
    bhash = lowered.get("block_hash") or lowered.get("blockhash")
    txs = _parse_tx_list(
        lowered.get("txs")
        if "txs" in lowered
        else lowered.get("txids", lowered.get("transactions"))
    )
    return ConsensusRecord(
        height=int(height),
        consensus_hash=_norm_hash(chash),
        block_hash=_norm_hash(bhash) if bhash is not None and str(bhash).strip() else None,
        txs=txs,
    )


def load_json_dump(path: Path) -> Dict[int, ConsensusRecord]:
    """Load a JSON consensus-hash trace into a height -> ConsensusRecord map.

    Accepted shapes:
      1. ``{"252317": "abcd...", ...}``
      2. ``{"252317": {"consensushash": "abcd...", "blockhash": "...", "txs": [...]}}``
      3. ``[{"height": 252317, "consensus_hash": "abcd...", ...}, ...]``
      4. ``{"entries"|"heights"|"checkpoints"|"samples": <shape 1/2/3>}``
    """
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        for wrapper_key in ("entries", "heights", "checkpoints", "samples", "data"):
            if wrapper_key in raw and isinstance(raw[wrapper_key], (list, dict)):
                raw = raw[wrapper_key]
                break

    records: Dict[int, ConsensusRecord] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            height = int(k)
            if isinstance(v, dict):
                rec = _record_from_mapping(height, v)
            else:
                rec = ConsensusRecord(height=height, consensus_hash=_norm_hash(v))
            if not rec.consensus_hash:
                raise ValueError(f"{path}: missing consensus_hash at height {height}")
            records[height] = rec
    elif isinstance(raw, list):
        for idx, item in enumerate(raw):
            if not isinstance(item, dict):
                raise ValueError(f"{path}: list entry {idx} must be an object")
            lowered = {str(k).strip().lower(): v for k, v in item.items()}
            h_val = lowered.get("height")
            if h_val is None:
                h_val = lowered.get("block")
            if h_val is None:
                raise ValueError(f"{path}: list entry {idx} missing height/block")
            rec = _record_from_mapping(int(h_val), item)
            if not rec.consensus_hash:
                raise ValueError(f"{path}: list entry {idx} missing consensus_hash")
            records[rec.height] = rec
    else:
        raise ValueError(f"{path}: unsupported JSON root type {type(raw).__name__}")

    return records


def load_csv_dump(path: Path) -> Dict[int, ConsensusRecord]:
    """Load a CSV consensus-hash trace into a height -> ConsensusRecord map.

    Supports both headered CSVs (columns such as ``height``/``block``,
    ``consensus_hash``/``consensushash``/``hash``, optional ``blockhash`` and
    ``txs``) and headerless ``height,consensus_hash[,blockhash]`` CSVs.
    """
    text = path.read_text(encoding="utf-8-sig")
    rows = [
        r
        for r in csv.reader(text.splitlines())
        if r and any(cell.strip() for cell in r) and not r[0].strip().startswith("#")
    ]
    if not rows:
        return {}

    records: Dict[int, ConsensusRecord] = {}
    first_cell = rows[0][0].strip()
    has_header = False
    try:
        int(first_cell)
    except ValueError:
        has_header = True

    if has_header:
        headers = [h.strip().lower() for h in rows[0]]
        for line_no, row in enumerate(rows[1:], start=2):
            mapping = {
                headers[i]: row[i].strip() if i < len(row) else ""
                for i in range(len(headers))
            }
            h_raw = mapping.get("height") or mapping.get("block")
            if not h_raw:
                raise ValueError(f"{path}:{line_no}: missing height/block column")
            rec = _record_from_mapping(int(h_raw), mapping)
            if not rec.consensus_hash:
                raise ValueError(f"{path}:{line_no}: missing consensus_hash")
            records[rec.height] = rec
    else:
        for line_no, row in enumerate(rows, start=1):
            if len(row) < 2:
                raise ValueError(f"{path}:{line_no}: expected at least 2 columns")
            height = int(row[0].strip())
            chash = _norm_hash(row[1])
            bhash = _norm_hash(row[2]) if len(row) >= 3 and row[2].strip() else None
            txs = _parse_tx_list(row[3]) if len(row) >= 4 else ()
            if not chash:
                raise ValueError(f"{path}:{line_no}: empty consensus_hash")
            records[height] = ConsensusRecord(
                height=height,
                consensus_hash=chash,
                block_hash=bhash,
                txs=txs,
            )

    return records


class TraceSource:
    """Abstract provider of consensus-hash records by block height."""

    def __init__(self, label: str) -> None:
        self.label = label

    def known_heights(self) -> Optional[List[int]]:
        """Return sorted heights if this source is a finite dump, else None."""
        return None

    def tip_height(self) -> Optional[int]:
        heights = self.known_heights()
        return heights[-1] if heights else None

    def get_record(self, height: int) -> Optional[ConsensusRecord]:
        raise NotImplementedError

    def get_block_txs(self, start_height: int, end_height: int) -> List[str]:
        """Return Omni txids across [start_height, end_height] if available."""
        txs: List[str] = []
        for h in range(start_height, end_height + 1):
            rec = self.get_record(h)
            if rec and rec.txs:
                txs.extend(rec.txs)
        return txs


class DictTraceSource(TraceSource):
    """In-memory trace backed by a loaded JSON/CSV dump."""

    def __init__(self, label: str, records: Dict[int, ConsensusRecord]) -> None:
        super().__init__(label)
        self._records = dict(records)
        self._heights = sorted(self._records.keys())

    def known_heights(self) -> Optional[List[int]]:
        return list(self._heights)

    def get_record(self, height: int) -> Optional[ConsensusRecord]:
        return self._records.get(height)


class RpcTraceSource(TraceSource):
    """JSON-RPC trace source for Mastercoin / Omni Core or a height-indexed proxy.

    By default calls ``rpc_method`` (default: ``omni_getconsensushash``) with
    ``[height]``. If the endpoint only exposes ``omni_getcurrentconsensushash``
    at the current tip, that method is used when ``rpc_method ==
    "omni_getcurrentconsensushash"``.
    """

    def __init__(
        self,
        url: str,
        label: Optional[str] = None,
        auth: Optional[str] = None,
        rpc_method: str = "omni_getconsensushash",
        timeout: float = 30.0,
        transport: Optional[Callable[[str, List[Any]], Any]] = None,
    ) -> None:
        parsed = urllib.parse.urlparse(url)
        clean_label = label or f"{parsed.scheme}://{parsed.hostname}:{parsed.port or ''}{parsed.path}"
        super().__init__(clean_label)
        self._url = url
        self._rpc_method = rpc_method
        self._timeout = timeout
        self._transport = transport
        self._cache: Dict[int, ConsensusRecord] = {}
        self._req_id = 0

        if auth is None and (parsed.username or parsed.password):
            user = urllib.parse.unquote(parsed.username or "")
            pwd = urllib.parse.unquote(parsed.password or "")
            auth = f"{user}:{pwd}"
            # Strip credentials from the URL used in requests.
            netloc = parsed.hostname or ""
            if parsed.port:
                netloc = f"{netloc}:{parsed.port}"
            self._url = urllib.parse.urlunparse(
                (parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment)
            )
        self._auth = auth

    def rpc_call(self, method: str, params: Optional[List[Any]] = None) -> Any:
        params = params or []
        if self._transport is not None:
            return self._transport(method, params)

        self._req_id += 1
        payload = json.dumps(
            {"jsonrpc": "1.0", "id": f"bisect-{self._req_id}", "method": method, "params": params}
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self._auth:
            token = base64.b64encode(self._auth.encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {token}"

        req = urllib.request.Request(self._url, data=payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"RPC {method} HTTP {exc.code} on {self.label}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"RPC {method} connection error on {self.label}: {exc}") from exc

        if body.get("error"):
            raise RuntimeError(f"RPC {method} error on {self.label}: {body['error']}")
        return body.get("result")

    def tip_height(self) -> Optional[int]:
        res = self.rpc_call("getblockcount", [])
        return int(res) if res is not None else None

    def get_record(self, height: int) -> Optional[ConsensusRecord]:
        if height in self._cache:
            return self._cache[height]

        if self._rpc_method == "omni_getcurrentconsensushash":
            res = self.rpc_call("omni_getcurrentconsensushash", [])
            if isinstance(res, dict) and int(res.get("block", -1)) != height:
                raise RuntimeError(
                    f"{self.label}: omni_getcurrentconsensushash is at block {res.get('block')}, "
                    f"requested height {height}"
                )
        else:
            res = self.rpc_call(self._rpc_method, [height])

        if res is None:
            return None
        if isinstance(res, str):
            rec = ConsensusRecord(height=height, consensus_hash=_norm_hash(res))
        elif isinstance(res, dict):
            rec = _record_from_mapping(height, res)
        else:
            raise RuntimeError(f"{self.label}: unexpected RPC response at height {height}: {res!r}")

        if rec.block_hash is None:
            try:
                bhash = self.rpc_call("getblockhash", [height])
                if isinstance(bhash, str) and bhash.strip():
                    rec = ConsensusRecord(
                        height=rec.height,
                        consensus_hash=rec.consensus_hash,
                        block_hash=_norm_hash(bhash),
                        txs=rec.txs,
                    )
            except RuntimeError:
                pass

        self._cache[height] = rec
        return rec

    def get_block_txs(self, start_height: int, end_height: int) -> List[str]:
        if start_height > end_height:
            return []
        try:
            if start_height == end_height:
                res = self.rpc_call("omni_listblocktransactions", [start_height])
            else:
                res = self.rpc_call("omni_listblocktransactions", [start_height, end_height])
            if isinstance(res, list):
                return [str(tx).strip() for tx in res if str(tx).strip()]
        except RuntimeError:
            # Fallback to single-block queries if range call is unavailable.
            txs: List[str] = []
            for h in range(start_height, end_height + 1):
                try:
                    res = self.rpc_call("omni_listblocktransactions", [h])
                    if isinstance(res, list):
                        txs.extend(str(tx).strip() for tx in res if str(tx).strip())
                except RuntimeError:
                    break
            return txs
        return []


def open_source(
    spec: str,
    label: Optional[str] = None,
    auth: Optional[str] = None,
    rpc_method: str = "omni_getconsensushash",
    timeout: float = 30.0,
) -> TraceSource:
    """Open a JSON file, CSV file, or HTTP(S) JSON-RPC endpoint."""
    if spec.startswith(("http://", "https://")):
        return RpcTraceSource(
            url=spec,
            label=label,
            auth=auth,
            rpc_method=rpc_method,
            timeout=timeout,
        )

    fmt: Optional[str] = None
    raw_path = spec
    if spec.startswith("json:"):
        fmt = "json"
        raw_path = spec[5:]
    elif spec.startswith("csv:"):
        fmt = "csv"
        raw_path = spec[4:]

    path = Path(raw_path)
    if not path.is_file():
        raise FileNotFoundError(f"Trace file not found: {path}")

    if fmt is None:
        suffix = path.suffix.lower()
        if suffix == ".json":
            fmt = "json"
        elif suffix == ".csv":
            fmt = "csv"
        else:
            first_char = path.read_text(encoding="utf-8-sig").lstrip()[:1]
            fmt = "json" if first_char in ("{", "[") else "csv"

    records = load_json_dump(path) if fmt == "json" else load_csv_dump(path)
    return DictTraceSource(label or path.name, records)


def _resolve_heights(
    source_a: TraceSource,
    source_b: TraceSource,
    min_height: Optional[int],
    max_height: Optional[int],
) -> List[int]:
    heights_a = source_a.known_heights()
    heights_b = source_b.known_heights()

    if heights_a is not None and heights_b is not None:
        common = sorted(set(heights_a).intersection(heights_b))
    elif heights_a is not None:
        common = list(heights_a)
    elif heights_b is not None:
        common = list(heights_b)
    else:
        lo = min_height if min_height is not None else 0
        if max_height is not None:
            hi = max_height
        else:
            tips = [t for t in (source_a.tip_height(), source_b.tip_height()) if t is not None]
            if not tips:
                raise ValueError("Cannot determine max height for RPC sources; pass --max-height")
            hi = min(tips)
        if lo > hi:
            return []
        return list(range(lo, hi + 1))

    if min_height is not None:
        common = [h for h in common if h >= min_height]
    if max_height is not None:
        common = [h for h in common if h <= max_height]
    return common


def bisect_consensus(
    source_a: TraceSource,
    source_b: TraceSource,
    min_height: Optional[int] = None,
    max_height: Optional[int] = None,
    tx_source: Optional[TraceSource] = None,
    max_tx_window: int = 500,
) -> BisectResult:
    """Binary-search the first consensus-hash divergence between two sources."""
    heights = _resolve_heights(source_a, source_b, min_height, max_height)
    if not heights:
        return BisectResult(
            status="no_common_heights",
            label_a=source_a.label,
            label_b=source_b.label,
            common_count=0,
            min_height=None,
            max_height=None,
            notes=["No overlapping block heights in the requested range."],
        )

    probes: List[BisectProbe] = []
    cache_a: Dict[int, Optional[ConsensusRecord]] = {}
    cache_b: Dict[int, Optional[ConsensusRecord]] = {}

    def check_height(h: int) -> bool:
        if h not in cache_a:
            cache_a[h] = source_a.get_record(h)
        if h not in cache_b:
            cache_b[h] = source_b.get_record(h)
        rec_a = cache_a[h]
        rec_b = cache_b[h]
        ha = rec_a.consensus_hash if rec_a else None
        hb = rec_b.consensus_hash if rec_b else None
        matched = ha is not None and hb is not None and ha == hb
        probes.append(BisectProbe(height=h, hash_a=ha, hash_b=hb, matched=matched))
        return matched

    # Fast check at the top of the range first.
    hi_idx = len(heights) - 1
    if check_height(heights[hi_idx]):
        top_rec = cache_a[heights[hi_idx]]
        return BisectResult(
            status="match",
            label_a=source_a.label,
            label_b=source_b.label,
            common_count=len(heights),
            min_height=heights[0],
            max_height=heights[-1],
            probes=probes,
            last_matching_height=heights[-1],
            last_matching_hash=top_rec.consensus_hash if top_rec else None,
        )

    # Check the lowest height to establish the binary-search invariant.
    lo_idx = 0
    notes: List[str] = []
    if len(heights) == 1 or not check_height(heights[lo_idx]):
        div_h = heights[lo_idx]
        rec_a = cache_a[div_h]
        rec_b = cache_b[div_h]
        last_match_h = None
        last_match_hash = None
        offending_start = div_h
        offending_end = div_h
        notes.append(
            f"Traces already diverge at the lowest compared height ({div_h}); "
            "actual first divergence may be at or before this height."
        )
    else:
        # Invariant: heights[lo_idx] matches, heights[hi_idx] diverges.
        while hi_idx - lo_idx > 1:
            mid = (lo_idx + hi_idx) // 2
            if check_height(heights[mid]):
                lo_idx = mid
            else:
                hi_idx = mid

        last_match_h = heights[lo_idx]
        div_h = heights[hi_idx]
        last_match_rec = cache_a[last_match_h]
        last_match_hash = last_match_rec.consensus_hash if last_match_rec else None
        rec_a = cache_a[div_h]
        rec_b = cache_b[div_h]
        offending_start = last_match_h + 1
        offending_end = div_h
        if offending_start < offending_end:
            notes.append(
                f"Sparse trace gap: {offending_end - offending_start + 1} blocks between "
                f"last matching height {last_match_h} and first diverging sample {div_h}."
            )

    bhash_a = rec_a.block_hash if rec_a else None
    bhash_b = rec_b.block_hash if rec_b else None
    bhash_match: Optional[bool] = None
    if bhash_a and bhash_b:
        bhash_match = bhash_a == bhash_b
        if not bhash_match:
            notes.append(
                "Bitcoin block hashes differ at the divergence height: check for a chain fork "
                "or reorg before investigating Omni state rules."
            )

    block_count = offending_end - offending_start + 1
    txs_a: List[str] = []
    txs_b: List[str] = []
    if block_count <= max_tx_window:
        txs_a = source_a.get_block_txs(offending_start, offending_end)
        txs_b = source_b.get_block_txs(offending_start, offending_end)
        if tx_source is not None and not txs_a and not txs_b:
            txs_a = tx_source.get_block_txs(offending_start, offending_end)
    else:
        notes.append(
            f"Offending window spans {block_count} blocks (> --max-tx-window {max_tx_window}); "
            "skipping per-block transaction lookup. Narrow with denser dumps or RPC."
        )

    return BisectResult(
        status="diverged",
        label_a=source_a.label,
        label_b=source_b.label,
        common_count=len(heights),
        min_height=heights[0],
        max_height=heights[-1],
        probes=probes,
        last_matching_height=last_match_h,
        last_matching_hash=last_match_hash,
        first_divergence_height=div_h,
        hash_a=rec_a.consensus_hash if rec_a else None,
        hash_b=rec_b.consensus_hash if rec_b else None,
        block_hash_a=bhash_a,
        block_hash_b=bhash_b,
        block_hash_match=bhash_match,
        offending_start_height=offending_start,
        offending_end_height=offending_end,
        offending_block_count=block_count,
        offending_txs_a=txs_a,
        offending_txs_b=txs_b,
        notes=notes,
    )


def format_report(result: BisectResult, verbose: bool = False) -> str:
    """Format a human-readable summary of the bisect result."""
    lines: List[str] = []
    lines.append(f"Consensus-Hash Parity Bisect: {result.status.upper()}")
    lines.append(f"  Source A : {result.label_a}")
    lines.append(f"  Source B : {result.label_b}")

    if result.status == "no_common_heights":
        for note in result.notes:
            lines.append(f"  Note     : {note}")
        return "\n".join(lines)

    lines.append(
        f"  Range    : {result.min_height}..{result.max_height} "
        f"({result.common_count} common heights, {len(result.probes)} probes)"
    )

    if result.status == "match":
        lines.append(
            f"  Tip Match: height {result.last_matching_height} "
            f"hash={result.last_matching_hash}"
        )
    else:
        if result.last_matching_height is not None:
            lines.append(
                f"  Last Match      : height {result.last_matching_height} "
                f"hash={result.last_matching_hash}"
            )
        else:
            lines.append("  Last Match      : none (diverged at first compared height)")
        lines.append(f"  First Divergence: height {result.first_divergence_height}")
        lines.append(f"    A consensus   : {result.hash_a}")
        lines.append(f"    B consensus   : {result.hash_b}")
        if result.block_hash_a or result.block_hash_b:
            status_str = (
                "MATCH (same BTC block, Omni state divergence)"
                if result.block_hash_match is True
                else (
                    "MISMATCH (Bitcoin chain fork / different block)"
                    if result.block_hash_match is False
                    else "PARTIAL"
                )
            )
            lines.append(f"    BTC blockhash : {status_str}")
            if result.block_hash_a:
                lines.append(f"      A blockhash : {result.block_hash_a}")
            if result.block_hash_b:
                lines.append(f"      B blockhash : {result.block_hash_b}")

        if result.offending_start_height == result.offending_end_height:
            lines.append(f"  Offending Block : {result.offending_end_height} (1 block)")
        else:
            lines.append(
                f"  Offending Range : {result.offending_start_height}..{result.offending_end_height} "
                f"({result.offending_block_count} blocks)"
            )

        if result.offending_txs_a or result.offending_txs_b:
            if result.offending_txs_a == result.offending_txs_b or not result.offending_txs_b:
                txs = result.offending_txs_a or result.offending_txs_b
                lines.append(f"  Offending Txs   : {len(txs)} Omni tx(s)")
                for tx in txs:
                    lines.append(f"    - {tx}")
            elif not result.offending_txs_a:
                lines.append(f"  Offending Txs (B): {len(result.offending_txs_b)} Omni tx(s)")
                for tx in result.offending_txs_b:
                    lines.append(f"    - {tx}")
            else:
                lines.append(
                    f"  Offending Txs   : tx lists differ "
                    f"(A={len(result.offending_txs_a)}, B={len(result.offending_txs_b)})"
                )
                only_a = [t for t in result.offending_txs_a if t not in result.offending_txs_b]
                only_b = [t for t in result.offending_txs_b if t not in result.offending_txs_a]
                common_txs = [t for t in result.offending_txs_a if t in result.offending_txs_b]
                if common_txs:
                    lines.append(f"    Common ({len(common_txs)}): {', '.join(common_txs)}")
                if only_a:
                    lines.append(f"    Only A ({len(only_a)}): {', '.join(only_a)}")
                if only_b:
                    lines.append(f"    Only B ({len(only_b)}): {', '.join(only_b)}")

    for note in result.notes:
        lines.append(f"  Note            : {note}")

    if verbose and result.probes:
        lines.append("  Probe Trace:")
        for idx, p in enumerate(result.probes, start=1):
            mark = "OK  " if p.matched else "DIFF"
            lines.append(
                f"    {idx:2d}. height={p.height} [{mark}] "
                f"A={p.hash_a} B={p.hash_b}"
            )

    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Binary-search the exact first consensus-hash divergence height "
            "between two JSON/CSV dumps or JSON-RPC endpoints."
        )
    )
    parser.add_argument(
        "source_a",
        help="First trace (JSON/CSV file path, json:/csv: prefixed path, or http(s):// RPC URL).",
    )
    parser.add_argument(
        "source_b",
        help="Second trace (JSON/CSV file path, json:/csv: prefixed path, or http(s):// RPC URL).",
    )
    parser.add_argument("--label-a", help="Display label for source A.")
    parser.add_argument("--label-b", help="Display label for source B.")
    parser.add_argument("--min-height", type=int, help="Minimum block height (inclusive).")
    parser.add_argument("--max-height", type=int, help="Maximum block height (inclusive).")
    parser.add_argument("--rpc-auth-a", help="Basic auth 'user:pass' for RPC source A.")
    parser.add_argument("--rpc-auth-b", help="Basic auth 'user:pass' for RPC source B.")
    parser.add_argument(
        "--rpc-method-a",
        default="omni_getconsensushash",
        help="Height-indexed RPC method for source A (default: omni_getconsensushash).",
    )
    parser.add_argument(
        "--rpc-method-b",
        default="omni_getconsensushash",
        help="Height-indexed RPC method for source B (default: omni_getconsensushash).",
    )
    parser.add_argument(
        "--tx-rpc",
        help="Optional Omni Core JSON-RPC URL used to list Omni txs in the offending block range.",
    )
    parser.add_argument("--tx-rpc-auth", help="Basic auth 'user:pass' for --tx-rpc.")
    parser.add_argument(
        "--max-tx-window",
        type=int,
        default=500,
        help="Maximum offending block span for automatic tx lookup (default: 500).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="HTTP timeout in seconds for RPC calls (default: 30).",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    parser.add_argument("--verbose", "-v", action="store_true", help="Include binary-search probe trace.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        src_a = open_source(
            args.source_a,
            label=args.label_a,
            auth=args.rpc_auth_a,
            rpc_method=args.rpc_method_a,
            timeout=args.timeout,
        )
        src_b = open_source(
            args.source_b,
            label=args.label_b,
            auth=args.rpc_auth_b,
            rpc_method=args.rpc_method_b,
            timeout=args.timeout,
        )
        tx_src = (
            RpcTraceSource(url=args.tx_rpc, auth=args.tx_rpc_auth, timeout=args.timeout)
            if args.tx_rpc
            else None
        )
        result = bisect_consensus(
            src_a,
            src_b,
            min_height=args.min_height,
            max_height=args.max_height,
            tx_source=tx_src,
            max_tx_window=args.max_tx_window,
        )
    except Exception as exc:  # noqa: BLE001 - clean CLI error exit
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(format_report(result, verbose=args.verbose))

    if result.status == "match":
        return 0
    if result.status == "diverged":
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
