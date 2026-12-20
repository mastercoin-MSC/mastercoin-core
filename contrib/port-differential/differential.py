#!/usr/bin/env python3
"""Core 32.1 port differential harness (Mac, mainnet).

Frozen subjects (do not adapt mid-run; any consensus-surface change
invalidates the run):
  port:     f160441ede13da4829ba1e32953bdd7f50f83e65 (port/core-v32.1)
  baseline: b3f96767b7e96a904d21bc1f8a1911abefd75deb (maintained, v0.12.0.1)

Method. Neither build exposes a per-height consensus-hash RPC (only
omni_getcurrentconsensushash at the parsed tip), so the exact
height-by-height comparison uses the 29 consensus checkpoints embedded
in src/omnicore/rules.cpp (250000-520000 every 10000, plus 562708;
checkpoints.tsv, verified byte-identical between the two trees). The
baseline already parsed genesis->tip in Stage 0 and self-verified those
checkpoints in-node (VerifyCheckpoint); this harness replays the same
blocks from genesis on the port build in a SEPARATE datadir and fails on
the first VerifyCheckpoint mismatch line in the port node's
omnicore.log. It also polls omni_getcurrentconsensushash, records a row
at every 10000-block boundary crossed, and attempts an exact capture at
the Stage 0 oracle block 980413 for comparison with
~/AI/mastercoin-replay/oracle-consensushashes.txt.

The live Stage 0 replay node (~/AI/mastercoin-replay/datadir) is the
standing oracle: this harness never reads or writes it except that the
port datadir was seeded once with APFS clones of its blk/rev files
(blocks/index excluded; fresh chainstate built by -reindex).

Outputs (in DIFF_HOME, default ~/AI/mastercoin-differential):
  progress.json, PROGRESS.md, checkpoints-observed.tsv, harness.log,
  node.log. The node runs network-off (listen=0, connect=0, dnsseed=0)
  on RPC port 38332 so the compared tip cannot move during the run.
"""
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

PORT_HEAD = "f160441ede13da4829ba1e32953bdd7f50f83e65"
BASE_HEAD = "b3f96767b7e96a904d21bc1f8a1911abefd75deb"
ORACLE_BLOCK = 980413
ORACLE_BLOCKHASH = "00000000000000000000df5fbb056d433d97a2bcac526ca243cf451fb6b92f94"
ORACLE_HASH = "1ce1212edc3279449a7c70488b02e6eaa5abe146ba2bef9c93f6d2f0060b925e"
RPCPORT = 38332
P2PPORT = 38333
START_HEIGHT = 0  # genesis; -reindex wipes Omni state (fWipe) in both builds

HOME = Path(os.environ.get("DIFF_HOME", Path.home() / "AI/mastercoin-differential"))
DATADIR = Path(os.environ.get("DIFF_DATADIR", HOME / "port-datadir"))
BITCOIND = Path(os.environ.get("DIFF_BITCOIND", Path.home() / "AI/mastercoin-32.1-build/build/bin/bitcoind"))
BITCOIN_CLI = Path(os.environ.get("DIFF_BITCOIN_CLI", Path.home() / "AI/mastercoin-32.1-build/build/bin/bitcoin-cli"))
CHECKPOINTS_TSV = Path(__file__).with_name("checkpoints.tsv")
PROGRESS_JSON = HOME / "progress.json"
PROGRESS_MD = HOME / "PROGRESS.md"
OBSERVED_TSV = HOME / "checkpoints-observed.tsv"
NODE_LOG = HOME / "node.log"
OMNI_LOG = DATADIR / "omnicore.log"
REINDEX_MARKER = HOME / ".reindex-launched"

MISMATCH_RE = re.compile(r"(consensus hash mismatch|block hash mismatch) - expected ([0-9a-f]{64}), received ([0-9a-f]{64})")


def ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_checkpoints():
    rows = []
    for line in CHECKPOINTS_TSV.read_text().splitlines():
        if not line or line.startswith("#") or line.startswith("height"):
            continue
        h, bh, ch = line.split("\t")
        rows.append({"height": int(h), "blockhash": bh, "consensushash": ch})
    return rows


CHECKPOINTS = load_checkpoints()
BY_EXPECTED = {c["consensushash"]: c for c in CHECKPOINTS}
BY_BLOCKHASH = {c["blockhash"]: c for c in CHECKPOINTS}


def ensure_conf() -> str:
    conf = DATADIR / "bitcoin.conf"
    if conf.exists():
        for line in conf.read_text().splitlines():
            if line.startswith("rpcpassword="):
                return line.split("=", 1)[1].strip()
    pw = secrets.token_hex(24)
    DATADIR.mkdir(parents=True, exist_ok=True)
    conf.write_text(
        "server=1\ntxindex=1\nlisten=0\ndnsseed=0\nconnect=0\n"
        "rpcbind=127.0.0.1\nrpcallowip=127.0.0.1\n"
        f"rpcport={RPCPORT}\nport={P2PPORT}\n"
        f"rpcuser=mastercoin-differential\nrpcpassword={pw}\n"
    )
    conf.chmod(0o600)
    return pw


PW = None


def rpc(method, *params, timeout=180):
    cmd = [str(BITCOIN_CLI), f"-datadir={DATADIR}", f"-rpcport={RPCPORT}",
           "-rpcuser=mastercoin-differential", f"-rpcpassword={PW}", method]
    cmd += [str(p) for p in params]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError):
        return None
    if out.returncode != 0:
        return None
    txt = out.stdout.strip()
    if not txt:
        return None
    try:
        return json.loads(txt)
    except json.JSONDecodeError:
        return txt


class State:
    def __init__(self):
        self.started_at = ts()
        self.btc_blocks = 0
        self.btc_headers = 0
        self.omni_block = 0
        self.current = None            # omni_getcurrentconsensushash result
        self.mismatch_count = 0
        self.first_divergence = None   # dict once seen
        self.oracle_comparison = None  # exact capture at ORACLE_BLOCK
        self.restarts = 0
        self.status = "starting"
        self.samples = []              # [epoch, omni_block]
        self.log_offset = 0
        self.last_boundary = 0         # last 10k boundary recorded
        self.stable_polls = 0
        self.final = None
        self.omni_rpc_ok = None       # None=unknown, False=RPC absent/erroring
        self.omni_rpc_failures = 0    # consecutive omni_getinfo failures


def passed_checkpoints(st: State):
    """Embedded checkpoints the port parse has passed with no mismatch
    attributed to them (VerifyCheckpoint is silent on success)."""
    if st.first_divergence:
        bad = st.first_divergence.get("height")
        return [c for c in CHECKPOINTS if c["height"] <= st.omni_block and c["height"] != bad]
    return [c for c in CHECKPOINTS if c["height"] <= st.omni_block]


def scan_log(st: State):
    if not OMNI_LOG.exists():
        return
    try:
        with OMNI_LOG.open("rb") as f:
            f.seek(0, 2)
            size = f.tell()
            if size < st.log_offset:
                st.log_offset = 0
            f.seek(st.log_offset)
            chunk = f.read()
            st.log_offset = f.tell()
    except OSError:
        return
    if not chunk:
        return
    for m in MISMATCH_RE.finditer(chunk.decode("utf-8", "replace")):
        st.mismatch_count += 1
        if st.first_divergence is None:
            kind, expected, received = m.groups()
            cp = BY_EXPECTED.get(expected) or BY_BLOCKHASH.get(expected)
            st.first_divergence = {
                "kind": kind,
                "height": cp["height"] if cp else None,
                "blockhash": cp["blockhash"] if cp else None,
                "expected_baseline": expected,
                "received_port": received,
                "detected_at": ts(),
            }
            st.status = "DIVERGED"


def rate_and_eta(st: State):
    now = time.time()
    win = [s for s in st.samples if now - s[0] <= 3600]
    if len(win) < 2 or win[-1][0] == win[0][0]:
        return None, None
    rate = (win[-1][1] - win[0][1]) / ((win[-1][0] - win[0][0]) / 60.0)  # blocks/min
    if rate <= 0:
        return rate, None
    target = st.btc_headers or st.btc_blocks
    remaining = max(target - st.omni_block, 0)
    return rate, remaining / rate / 60.0  # hours


def write_progress(st: State):
    rate, eta_h = rate_and_eta(st)
    passed = passed_checkpoints(st)
    data = {
        "run": "port-differential-mac",
        "port_head": PORT_HEAD,
        "baseline_head": BASE_HEAD,
        "start_height": START_HEIGHT,
        "datadir": str(DATADIR),
        "rpcport": RPCPORT,
        "started_at": st.started_at,
        "updated_at": ts(),
        "status": st.status,
        "btc_blocks": st.btc_blocks,
        "btc_headers": st.btc_headers,
        "omni_rpc_ok": st.omni_rpc_ok,
        "omni_parsed_block": st.omni_block,
        "heights_compared": st.omni_block,
        "current_consensushash": st.current,
        "embedded_checkpoints_passed": [c["height"] for c in passed],
        "last_checkpoint_passed": passed[-1] if passed else None,
        "mismatch_count": st.mismatch_count,
        "first_divergence": st.first_divergence,
        "oracle": {"block": ORACLE_BLOCK, "blockhash": ORACLE_BLOCKHASH, "consensushash": ORACLE_HASH},
        "oracle_comparison": st.oracle_comparison,
        "rate_blocks_per_min_last_hour": rate,
        "eta_hours_at_that_rate": eta_h,
        "node_restarts": st.restarts,
        "final": st.final,
    }
    HOME.mkdir(parents=True, exist_ok=True)
    tmp = PROGRESS_JSON.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    tmp.replace(PROGRESS_JSON)

    lines = [
        "# Port differential (Mac) — live progress record",
        "",
        f"- Port head: `{PORT_HEAD}` (`port/core-v32.1`, freeze candidate)",
        f"- Baseline: `{BASE_HEAD}` (`maintained`, v0.12.0.1 consensus, Stage 0 oracle)",
        f"- Start height: {START_HEIGHT} (genesis; fresh chainstate + fresh Omni parse via `-reindex`)",
        f"- Port datadir: `{DATADIR}` (APFS-cloned blk/rev files, network off, RPC {RPCPORT})",
        f"- Live oracle node: `~/AI/mastercoin-replay/datadir` — untouched, not opened by this run",
        f"- Started: {st.started_at}; last update: {data['updated_at']}; status: **{st.status}**",
        f"- Bitcoin height (reindexed chain): {st.btc_blocks} (headers {st.btc_headers})",
        f"- Omni parsed / heights compared: **{st.omni_block}**",
    ]
    if rate:
        lines.append(f"- Parse rate (last hour): {rate:.1f} blocks/min; ETA at that rate: "
                     f"{eta_h:.1f} h to seeded tip" if eta_h is not None else
                     f"- Parse rate (last hour): {rate:.1f} blocks/min")
    if st.current:
        lines.append(f"- Last polled consensus hash: block {st.current.get('block')} "
                     f"`{st.current.get('consensushash')}` (blockhash `{st.current.get('blockhash')}`)")
    lines.append(f"- Embedded checkpoints passed ({len(passed)}/29): "
                 f"{', '.join(str(c['height']) for c in passed) or 'none yet'}")
    if passed:
        last = passed[-1]
        lines.append(f"- Last checkpoint: height {last['height']}, expected/baseline hash "
                     f"`{last['consensushash']}` — port matched (VerifyCheckpoint silent)")
    lines.append(f"- Checkpoint mismatches seen: {st.mismatch_count}")
    if st.first_divergence:
        d = st.first_divergence
        lines += ["", "## DIVERGENCE (headline)", "",
                  f"- First divergent height: **{d['height']}** (block `{d['blockhash']}`)",
                  f"- Baseline/expected hash: `{d['expected_baseline']}`",
                  f"- Port/received hash: `{d['received_port']}`",
                  f"- Detected: {d['detected_at']} ({d['kind']})", ""]
    lines.append(f"- Oracle tip target: block {ORACLE_BLOCK} hash `{ORACLE_HASH}`; "
                 f"exact capture: {st.oracle_comparison or 'pending'}")
    if st.final:
        lines += ["", "## Final", "", f"```json\n{json.dumps(st.final, indent=2)}\n```"]
    lines += ["", "Method and limits: see README.md in this directory. "
              "This file is rewritten by the harness each poll; snapshots are "
              "committed to the PR branch as follow-on commits.", ""]
    PROGRESS_MD.write_text("\n".join(lines))


def record_boundary(st: State):
    boundary = (st.omni_block // 10000) * 10000
    if boundary <= st.last_boundary or boundary == 0:
        return
    st.last_boundary = boundary
    cur = st.current or {}
    row = (f"{ts()}\t{boundary}\t{st.omni_block}\t{cur.get('block','')}\t"
           f"{cur.get('consensushash','')}\tmismatches={st.mismatch_count}\n")
    new = not OBSERVED_TSV.exists()
    with OBSERVED_TSV.open("a") as f:
        if new:
            f.write("observed_at\tboundary_crossed\tomni_block\thash_block\tconsensushash\tnotes\n")
        f.write(row)


def launch_node(st: State):
    args = [str(BITCOIND), f"-datadir={DATADIR}", "-dbcache=4096"]
    if not REINDEX_MARKER.exists():
        args.append("-reindex")
    log = NODE_LOG.open("ab")
    log.write(f"\n=== launch {ts()} {' '.join(args)} ===\n".encode())
    log.flush()
    proc = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT,
                            start_new_session=True)
    if "-reindex" in args:
        REINDEX_MARKER.write_text(ts() + "\n")
    return proc


def main():
    global PW
    PW = ensure_conf()
    st = State()
    if "--dry-run" in sys.argv:
        assert len(CHECKPOINTS) == 29, CHECKPOINTS
        assert BITCOIND.exists() and BITCOIN_CLI.exists(), (BITCOIND, BITCOIN_CLI)
        assert (DATADIR / "blocks").exists(), DATADIR
        print(f"dry-run OK: 29 checkpoints, binaries present, datadir {DATADIR}")
        return 0

    proc = None
    if rpc("getblockchaininfo", timeout=20) is None:
        proc = launch_node(st)
        st.status = "node-launched"
        write_progress(st)
    last_hash_poll = 0.0

    while True:
        info = rpc("getblockchaininfo", timeout=60)
        if info is None:
            if proc is not None and proc.poll() is not None:
                if st.status == "completed":
                    break
                st.restarts += 1
                if st.restarts > 5:
                    st.status = "node-failed"
                    write_progress(st)
                    return 1
                st.status = "node-restarting"
                write_progress(st)
                time.sleep(30)
                proc = launch_node(st)
            time.sleep(15)
            continue

        st.btc_blocks = int(info.get("blocks", 0))
        st.btc_headers = int(info.get("headers", 0))
        omni = rpc("omni_getinfo", timeout=60)
        if isinstance(omni, dict) and "block" in omni:
            st.omni_rpc_ok = True
            st.omni_rpc_failures = 0
            if st.status == "omni-rpc-absent":
                st.status = "running"
            new_block = int(omni["block"])
            if new_block != st.omni_block:
                st.samples.append([time.time(), new_block])
                st.samples = st.samples[-2000:]
            st.omni_block = new_block
        else:
            # Never let an absent/erroring Omni RPC look like "block 0"
            # (2026-12-20: freeze head's bitcoind has no Omni RPCs at all).
            st.omni_rpc_ok = False
            st.omni_rpc_failures += 1
            if st.omni_rpc_failures >= 10 and st.btc_blocks > 0:
                st.status = "omni-rpc-absent"

        scan_log(st)

        near_oracle = abs(st.omni_block - ORACLE_BLOCK) < 2000 and st.oracle_comparison is None
        if near_oracle or time.time() - last_hash_poll >= 300:
            cur = rpc("omni_getcurrentconsensushash")
            if isinstance(cur, dict) and "consensushash" in cur:
                st.current = cur
                last_hash_poll = time.time()
                if int(cur.get("block", -1)) == ORACLE_BLOCK and st.oracle_comparison is None:
                    st.oracle_comparison = {
                        "port_block": cur["block"],
                        "port_blockhash": cur.get("blockhash"),
                        "port_consensushash": cur["consensushash"],
                        "matches_oracle_blockhash": cur.get("blockhash") == ORACLE_BLOCKHASH,
                        "matches_oracle_consensushash": cur["consensushash"] == ORACLE_HASH,
                        "captured_at": ts(),
                    }
                    if not st.oracle_comparison["matches_oracle_consensushash"] and st.first_divergence is None:
                        st.first_divergence = {
                            "kind": "oracle-tip mismatch",
                            "height": ORACLE_BLOCK,
                            "blockhash": cur.get("blockhash"),
                            "expected_baseline": ORACLE_HASH,
                            "received_port": cur["consensushash"],
                            "detected_at": ts(),
                        }
                        st.status = "DIVERGED"

        record_boundary(st)

        # Completion: chain tip stable, Omni caught up, no in-flight reindex.
        if (st.btc_blocks > 900000 and st.omni_block >= st.btc_blocks
                and not info.get("initialblockdownload", True)):
            st.stable_polls += 1
        else:
            st.stable_polls = 0
        if st.stable_polls >= 3:
            cur = rpc("omni_getcurrentconsensushash")
            if isinstance(cur, dict):
                st.current = cur
            scan_log(st)
            verdict = "PASS" if st.mismatch_count == 0 and (
                st.oracle_comparison is None
                or st.oracle_comparison["matches_oracle_consensushash"]) else "DIVERGED"
            if st.oracle_comparison is None and st.omni_block > ORACLE_BLOCK:
                verdict_note = ("oracle-height exact capture missed (parse crossed "
                                "980413 between polls); embedded-checkpoint verdict only")
            else:
                verdict_note = "embedded checkpoints + oracle-tip capture"
            st.final = {
                "verdict": verdict,
                "verdict_basis": verdict_note,
                "seeded_tip_height": st.btc_blocks,
                "omni_parsed_block": st.omni_block,
                "final_consensushash": st.current,
                "mismatch_count": st.mismatch_count,
                "finished_at": ts(),
            }
            st.status = "completed-" + verdict.lower()
            write_progress(st)
            rpc("stop", timeout=30)
            return 0 if verdict == "PASS" else 2

        if st.status.startswith("node-"):
            st.status = "running"
        write_progress(st)

        if st.oracle_comparison is None and 0 <= ORACLE_BLOCK - st.omni_block < 100:
            time.sleep(1)
        elif near_oracle:
            time.sleep(5)
        else:
            time.sleep(30)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    raise SystemExit(main())
