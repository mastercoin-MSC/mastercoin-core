#!/usr/bin/env python3
"""Mastercoin Public Signet Verifier: web UI (:5000), read-only JSON API (:3002), Signet faucet (:8124).

Backends (all loopback):
  * Bitcoin Core public default Signet node  (SIGNET_BTC_DATADIR, RPC SIGNET_BTC_RPCPORT) - block/tx truth
  * Mastercoin Core public Signet node       (SIGNET_MC_DATADIR, RPC SIGNET_MC_RPCPORT) - Omni / MCPT decoding

Deployment paths and ports come from environment variables (see README.md). Defaults are placeholders.
  * mempool.space/signet/api                   - txid -> block lookup (local node has no txindex) and address history
Signet only. Never touches mainnet. Never exposes RPC or credentials.
"""
import base64
import hashlib
import html
import ipaddress
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BTC_CLI = os.environ.get("SIGNET_BTC_CLI", "bitcoin-cli")
BTC_DATADIR = os.environ.get("SIGNET_BTC_DATADIR", os.path.expanduser("~/.bitcoin"))
BTC_ARGS = ["-datadir=" + BTC_DATADIR]
MC_CLI = os.environ.get("SIGNET_MC_CLI", "mastercoin-cli")
MC_DIR = os.environ.get("SIGNET_MC_DATADIR", os.path.expanduser("~/.mastercoin-signet-verifier"))
MC_ARGS = ["-datadir=" + MC_DIR, "-signet", "-rpcport=" + os.environ.get("SIGNET_MC_RPCPORT", "38332")]
MC_LOG = MC_DIR + "/signet/omnicore.log"
MEMPOOL = "https://mempool.space/signet/api"
STATE_DIR = os.environ.get("SIGNET_VERIFIER_STATE_DIR", os.path.dirname(os.path.abspath(__file__)))
FAUCET_STATE = STATE_DIR + "/faucet-state.json"
FAUCET_WALLET = os.environ.get("SIGNET_FAUCET_WALLET", "signet-faucet")
FAUCET_REFILL_ADDRESS = os.environ.get("SIGNET_FAUCET_REFILL_ADDRESS", "").strip()
FAUCET_REFILL_LABEL = "faucet-refill"
DRIP_SATS = 50000
WINDOW_S = 24 * 3600
DAILY_CAP_SATS = 2000000
MIN_RESERVE_SATS = 10000

TXID_RE = re.compile(r"^[0-9a-fA-F]{64}$")
ADDR_RE = re.compile(r"^[a-zA-Z0-9]{14,100}$")
# Candidate Mastercoin private address prefixes (must pass strict BIP-350 Bech32m validation below).
PRIVATE_ADDR_PREFIX_RE = re.compile(r"^(?:smsc1|tmsc1|rmsc1|msc1|smscpool1|tmscpool1|rmscpool1|mscpool1|mscp1|smscp1|tmscp1|rmscp1|mscq1)", re.I)
PRIVATE_ADDR_RE = re.compile(r"^(?:smsc1|tmsc1|rmsc1|msc1)[02-9ac-hj-np-z]{58,113}$", re.I)
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_MAP = {c: i for i, c in enumerate(_BECH32_CHARSET)}
_BECH32M_CONST = 0x2BC830A3


def _bech32_polymod(values):
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= gen[i]
    return chk


def is_valid_private_address(addr):
    """Validate unified Mastercoin BIP-350 Bech32m private addresses (v0 33B / v1 66B)."""
    if not isinstance(addr, str) or not addr:
        return False
    if addr != addr.lower() and addr != addr.upper():
        return False
    low = addr.lower()
    sep = low.rfind("1")
    if sep <= 0 or sep + 7 > len(low):
        return False
    hrp, data_part = low[:sep], low[sep + 1:]
    if hrp not in ("smsc", "tmsc", "rmsc", "msc"):
        return False
    try:
        words = [_BECH32_MAP[ch] for ch in data_part]
    except KeyError:
        return False
    hrp_exp = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    if _bech32_polymod(hrp_exp + words) != _BECH32M_CONST:
        return False
    payload_words = words[:-6]
    acc = 0
    bits = 0
    out = bytearray()
    for w in payload_words:
        acc = (acc << 5) | w
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if bits >= 5 or ((acc << (8 - bits)) & 0xFF) != 0:
        return False
    if len(out) == 33 and out[0] == 0x00:
        return bytes(out[1:33]) != (b"\x00" * 32)
    if len(out) == 66 and out[0] == 0x01:
        return bytes(out[1:33]) != (b"\x00" * 32) and bytes(out[34:66]) != (b"\x00" * 32)
    return False


def private_address_response(addr):
    a = addr.lower()
    net = "Signet" if a.startswith("smsc") else "Testnet" if a.startswith("tmsc") else "Regtest" if a.startswith("rmsc") else "Mainnet"
    return {
        "address": a,
        "kind": "mastercoin private receive address",
        "address_network": net,
        "public_history": False,
        "note": "Mastercoin private (smsc1/msc1 family) addresses are wallet-side receive addresses. They are not written on chain, so there is no public balance or transaction history to show. Shielded transfers are visible only as Taproot MCPT carriers; look them up by txid.",
    }

FEATURED = {
    "shielded": [
        {"label": "Shield 0.10 MSC (reveal)", "txid": "aac3787846d44b3000e371b4f4dd5490893eae98edaf72227e24f0db9db5d8d9", "block": 336583},
        {"label": "Private Transfer 0.06 MSC (reveal)", "txid": "bd16d3aa3e99ecbf8533e8dd16e48349bbb892502e040d758cd8a407bb2e1dd3", "block": 336585},
        {"label": "Unshield 0.06 MSC (reveal)", "txid": "4371e359309fb510c93acf448e145dc610d79f7c0ec0fec691852fe42faa7317", "block": 336587},
        {"label": "Funding: Simple Send 0.20 MSC", "txid": "ebcc24d0f59889d44ce9171031a8705db1d445ca687539d32d7832a52a8af06f", "block": 336580},
    ],
    "qsb": [
        {"label": "PQSB-SegWit rehearsal spend (P2SH-P2WSH, 2,526-byte hash-based witness script)", "txid": "3fa3551944847a8d66f3fc7f1e9c07cfa67d5b5bfa01bfd47b431892e921399b", "block": 336575},
    ],
    "addresses": [
        {"label": "Bernardo Johnston's Signet address (QSB testing)", "address": "tb1qdf3mjfsy9z2rjdn3p3szrcfwjg5w2k3ctxjxst"},
    ],
}

# ---------------------------------------------------------------- RPC helpers
_cookie_cache = {}

def _cookie(path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    c = _cookie_cache.get(path)
    if c and c[0] == st.st_mtime:
        return c[1]
    with open(path) as f:
        val = f.read().strip()
    _cookie_cache[path] = (st.st_mtime, val)
    return val

def rpc(which, method, params=None, wallet=None, timeout=30):
    if which == "btc":
        port, cookie, cli, args = int(os.environ.get("SIGNET_BTC_RPCPORT", "38332")), os.environ.get("SIGNET_BTC_COOKIE", BTC_DATADIR + "/signet/.cookie"), BTC_CLI, BTC_ARGS
    else:
        port, cookie, cli, args = int(os.environ.get("SIGNET_MC_RPCPORT", "38332")), os.environ.get("SIGNET_MC_COOKIE", MC_DIR + "/signet/.cookie"), MC_CLI, MC_ARGS
    auth = _cookie(cookie)
    if auth is None:
        raise RuntimeError("node cookie unavailable")
    path = "/" + ("wallet/" + wallet if wallet else "")
    body = json.dumps({"jsonrpc": "1.0", "id": "verifier", "method": method, "params": params or []}).encode()
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), data=body, method="POST")
    req.add_header("Authorization", "Basic " + base64.b64encode(auth.encode()).decode())
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())["result"]
    except urllib.error.HTTPError as e:
        try:
            err = json.loads(e.read())
            raise RpcError(err.get("error", {}).get("code"), err.get("error", {}).get("message"))
        except (ValueError, AttributeError):
            raise RpcError(e.code, str(e))

class RpcError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code
        self.msg = msg

_http_cache = {}
_http_lock = threading.Lock()

def mempool_get(path, ttl=20, raw=False):
    now = time.time()
    with _http_lock:
        c = _http_cache.get(path)
        if c and now - c[0] < ttl:
            return c[1]
    req = urllib.request.Request(MEMPOOL + path, headers={"User-Agent": "mastercoin-signet-verifier/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            data = r.read().decode()
    except urllib.error.HTTPError as e:
        if e.code in (400, 404):
            data = None
        else:
            raise
    val = data if raw else (json.loads(data) if data is not None else None)
    with _http_lock:
        if len(_http_cache) > 2000:
            _http_cache.clear()
        _http_cache[path] = (now, val)
    return val

# ---------------------------------------------------------------- chain info
def btc_tip():
    return rpc("btc", "getblockcount")

SYNC_MAX_LAG_BLOCKS = 2

def mc_build_label():
    """Label of the Mastercoin node binary, from MC_BUILD_LABEL or the default."""
    return os.environ.get("MC_BUILD_LABEL", "Mastercoin Core #767 (8c2d808e4d)")

def mc_status():
    """synced means the Mastercoin node is within SYNC_MAX_LAG_BLOCKS of the local
    Bitcoin Signet tip. blocks == headers alone only means the node has caught up
    with the headers it knows about, which is also true when it has no peers."""
    try:
        info = rpc("mc", "getblockchaininfo")
    except Exception as e:
        return {"available": False, "error": str(e)[:200], "build": mc_build_label()}
    out = {"available": True, "blocks": info["blocks"], "headers": info["headers"], "build": mc_build_label()}
    try:
        tip = int(btc_tip())
    except Exception:
        tip = None
    if tip is None:
        out["synced"] = False
        out["blocks_behind_tip"] = None
        out["sync_note"] = "Bitcoin Signet tip unavailable; sync state unknown"
        return out
    lag = tip - int(info["blocks"])
    out["signet_tip"] = tip
    out["blocks_behind_tip"] = lag
    out["synced"] = (not info.get("initialblockdownload", True)) and lag <= SYNC_MAX_LAG_BLOCKS
    return out

_mcpt_cache = {"mtime": None, "events": {}}

def mcpt_events():
    """Parse Mastercoin Core #767 log for MCPT (shielded) consensus outcomes."""
    try:
        st = os.stat(MC_LOG)
    except OSError:
        return {}
    key = (st.st_mtime, mc_status().get("synced"))
    if _mcpt_cache["mtime"] == key:
        return _mcpt_cache["events"]
    ev = {}
    pat = re.compile(r"^(\S+) MCPT: (.*?) in tx ([0-9a-f]{64})")
    lines = []
    try:
        ms = mc_status()
    except Exception:
        ms = {}
    # While the local #767 node is still replaying, use a snapshot of the synced #767 node's log (same binary).
    if not ms.get("synced"):
        try:
            with open(STATE_DIR + "/mc767-consensus-snapshot.log", errors="replace") as f:
                lines += f.readlines()
        except OSError:
            pass
    with open(MC_LOG, errors="replace") as f:
        lines += f.readlines()
    for line in lines:
            m = pat.match(line.strip())
            if not m:
                continue
            msg = m.group(2)
            txid = m.group(3)
            e = {"time": m.group(1), "message": msg}
            am = re.match(r"applied mode (\d+) delta (\d+) property (\d+)", msg)
            if am:
                e["applied"] = True
                e["mode"] = int(am.group(1))
                e["delta"] = int(am.group(2))
                e["property"] = int(am.group(3))
            else:
                e["applied"] = False
            bucket = ev.setdefault(txid, [])
            if any(prev["message"] == msg for prev in bucket):
                continue  # same record read from both the snapshot and the live log
            bucket.append(e)
    _mcpt_cache["mtime"] = key
    _mcpt_cache["events"] = ev
    return ev

MODE_NAMES = {0: "Private Transfer", 1: "Shield", 2: "Unshield"}
NET_NAMES = {0: "mainnet", 1: "testnet", 2: "signet", 3: "regtest"}

def shielded_pool_summary():
    ev = mcpt_events()
    applied = []
    refused = 0
    supply = {}
    for txid, lst in ev.items():
        for e in lst:
            if e.get("applied"):
                applied.append((txid, e))
            else:
                refused += 1
    counts = {"Shield": 0, "Private Transfer": 0, "Unshield": 0}
    for txid, e in applied:
        name = MODE_NAMES.get(e["mode"], str(e["mode"]))
        counts[name] = counts.get(name, 0) + 1
        p = str(e["property"])
        supply.setdefault(p, 0)
        if e["mode"] == 1:
            supply[p] += e["delta"]
        elif e["mode"] == 2:
            supply[p] -= e["delta"]

    formatted_supply = {p: "%.8f" % (v / 1e8) for p, v in supply.items()}
    pool_rpc_meta = {}
    ms = mc_status()
    if ms.get("available"):
        # Prefer authoritative reorg-safe, divisibility-aware omni_getprivatepoolinfo per property
        cand_props = sorted({int(p) for p in supply.keys() if p.isdigit()} | {1, 3})
        try:
            base_pool = rpc("mc", "omni_getprivatepoolinfo", [])
            if isinstance(base_pool, dict):
                pool_rpc_meta = {
                    k: base_pool.get(k)
                    for k in ("activated", "note_count", "current_note_root", "exit_only_mode", "terminal_drain_mode")
                    if k in base_pool
                }
            rpc_supply = {}
            for pid in cand_props:
                try:
                    pinfo = rpc("mc", "omni_getprivatepoolinfo", [pid])
                    raw_s = pinfo.get("shielded_supply_raw", 0)
                    if pid == 1 or raw_s > 0 or str(pid) in supply:
                        rpc_supply[str(pid)] = str(pinfo.get("shielded_supply", "%.8f" % (raw_s / 1e8)))
                except Exception:
                    pass
            if rpc_supply:
                formatted_supply = rpc_supply
        except Exception:
            pass

    res = {
        "source": ("Mastercoin Core #767 consensus state (omni_getprivatepoolinfo + MCPT log), local public Signet node"
                   if ms.get("synced") else
                   "Mastercoin Core #767 consensus log (MCPT apply/refuse records); local #767 node is still replaying, so records come from a snapshot of the synced #767 public Signet node (identical binary) taken 24 Dec 2026"),
        "local_mc767_node": ms,
        "applied_total": len(applied),
        "applied_by_mode": counts,
        "refused_records": refused,
        "shielded_supply_by_property": formatted_supply,
        "applied_txids": sorted({t for t, _ in applied}),
    }
    res.update(pool_rpc_meta)
    return res

# ---------------------------------------------------------------- script parsing
def read_push(s, pos):
    if pos >= len(s):
        return None
    op = s[pos]
    if op == 0:
        return (b"", pos + 1, 1)
    if op < 0x4C:
        return (s[pos + 1:pos + 1 + op], pos + 1 + op, 1) if pos + 1 + op <= len(s) else None
    if op == 0x4C:
        if pos + 2 > len(s):
            return None
        n = s[pos + 1]
        return (s[pos + 2:pos + 2 + n], pos + 2 + n, 2) if pos + 2 + n <= len(s) else None
    if op == 0x4D:
        if pos + 3 > len(s):
            return None
        n = int.from_bytes(s[pos + 1:pos + 3], "little")
        return (s[pos + 3:pos + 3 + n], pos + 3 + n, 3) if pos + 3 + n <= len(s) else None
    if op == 0x4E:
        if pos + 5 > len(s):
            return None
        n = int.from_bytes(s[pos + 1:pos + 5], "little")
        return (s[pos + 5:pos + 5 + n], pos + 5 + n, 5) if pos + 5 + n <= len(s) else None
    return None

def parse_mcpt_leaf(leaf):
    """Canonical envelope: OP_0 OP_IF <520-byte slices> OP_ENDIF <32-byte x-only> OP_CHECKSIG."""
    if len(leaf) < 4 or leaf[0] != 0x00 or leaf[1] != 0x63:
        return None
    pos = 2
    slice_list = []
    while pos < len(leaf) and leaf[pos] != 0x68:
        p = read_push(leaf, pos)
        if p is None:
            return {"canonical": False, "reason": "bad push in envelope"}
        slice_list.append(p[0])
        pos = p[1]
    if pos >= len(leaf) or not slice_list:
        return {"canonical": False, "reason": "unterminated or empty envelope"}
    wire = b"".join(slice_list)
    slices = len(slice_list)
    slices_canonical = all(len(chunk) == 520 for chunk in slice_list[:-1]) and 0 < len(slice_list[-1]) <= 520
    pos += 1
    p = read_push(leaf, pos)
    xonly = p[0].hex() if p and len(p[0]) == 32 and p[2] == 1 else None
    if p:
        pos = p[1]
    checksig = pos + 1 == len(leaf) and leaf[pos] == 0xAC
    out = {"slices": slices, "wire_bytes": len(wire), "leaf_bytes": len(leaf), "leaf_xonly_key": xonly,
           "ends_with_checksig": checksig}
    if len(wire) < 20 or wire[:4] != b"MCPT":
        out["canonical"] = False
        out["reason"] = "wire does not start with MCPT"
        return out
    prop_id = int.from_bytes(wire[6:10], "big")
    delta_raw = int.from_bytes(wire[11:19], "big")
    out.update({
        "magic": "MCPT",
        "version": wire[4],
        "network": NET_NAMES.get(wire[5], str(wire[5])),
        "property": prop_id,
        "mode": wire[10],
        "mode_name": MODE_NAMES.get(wire[10], "unknown(%d)" % wire[10]),
        "delta_raw": delta_raw,
        "bound_account": bool(wire[19]),
    })
    out["delta"] = "%.8f" % (delta_raw / 1e8)
    out["canonical"] = bool(
        xonly
        and checksig
        and slices_canonical
        and wire[4] == 1
        and prop_id > 0
        and delta_raw <= ((1 << 63) - 1)
    )
    pub = decode_mcpt_public_fields(wire)
    if pub is None:
        out["canonical"] = False
        out.setdefault("reason", "MCPT wire truncated or malformed")
    else:
        out.update(pub)
    return out

def decode_mcpt_public_fields(wire):
    """Public fields of the MCPT wire (consensus-ffi wire.rs), big-endian:
    MCPT|ver|net|asset u32|mode|delta u64|bound_flag [bound 33]|root 32|nf 2x32|cm 2x32|
    shield_flag [from 33|nonce u64|sig 64]|memo_len u16|memo|proof_len u32|proof.
    Returns None if the wire is truncated, has an unknown flag, or has trailing bytes."""
    try:
        p = 20
        bound = None
        if wire[19] == 1:
            bound = wire[p:p + 33].hex(); p += 33
            if len(bound) != 66:
                return None
        elif wire[19] != 0:
            return None
        if len(wire) < p + 160 + 1:
            return None
        root = wire[p:p + 32].hex(); p += 32
        nfs = [wire[p:p + 32].hex(), wire[p + 32:p + 64].hex()]; p += 64
        cms = [wire[p:p + 32].hex(), wire[p + 32:p + 64].hex()]; p += 64
        sf = wire[p]; p += 1
        auth = None
        if sf == 1:
            if len(wire) < p + 105:
                return None
            auth = {"from": wire[p:p + 33].hex(), "nonce": int.from_bytes(wire[p + 33:p + 41], "big")}
            p += 105
        elif sf != 0:
            return None
        if len(wire) < p + 2:
            return None
        memo_len = int.from_bytes(wire[p:p + 2], "big"); p += 2
        if memo_len > len(wire) - p:
            return None
        p += memo_len
        if len(wire) < p + 4:
            return None
        proof_len = int.from_bytes(wire[p:p + 4], "big"); p += 4
        if proof_len != len(wire) - p:
            return None
        return {"bound_account_pubkey": bound, "merkle_root": root, "nullifiers": nfs,
                "new_commitments": cms, "shield_auth": auth, "memo_len": memo_len,
                "proof_len": proof_len, "wire_decoded": True}
    except Exception:
        return None

def find_omni_payloads(tx):
    """Match src/omnicore/omnicore.cpp:1277-1314 Class C OP_RETURN extraction strictly:
    every OP_RETURN push must parse cleanly, push[0] must start with b'omni' (never
    substring-match b'xxxxomni'), and multi-OP_RETURN Class C segments concatenate in vout order."""
    segments = []
    first_vout = None
    for n, o in enumerate(tx["vout"]):
        spk = bytes.fromhex(o["scriptPubKey"]["hex"])
        if spk[:1] != b"\x6a":
            continue
        pushes = []
        pos = 1
        valid_script = True
        while pos < len(spk):
            p = read_push(spk, pos)
            if p is None:
                valid_script = False
                break
            pushes.append(p[0])
            pos = p[1]
        if not valid_script or not pushes:
            continue
        if pushes[0].startswith(b"omni"):
            joined = b"".join(pushes)[4:]
            if first_vout is None:
                first_vout = n
            segments.append((n, joined))
    if not segments:
        return []
    combined = b"".join(seg for _, seg in segments)
    item = {"vout": first_vout, "class": "C (OP_RETURN)", "payload": combined.hex()}
    if len(segments) > 1:
        item["vouts"] = [v for v, _ in segments]
    if len(combined) >= 4:
        item["tx_version"] = int.from_bytes(combined[0:2], "big")
        item["tx_type"] = int.from_bytes(combined[2:4], "big")
    return [item]

def analyze_inputs(tx):
    notes = []
    for i, vin in enumerate(tx["vin"]):
        if "coinbase" in vin:
            continue
        w = vin.get("txinwitness", [])
        prev = vin.get("prevout") or {}
        ptype = (prev.get("scriptPubKey") or {}).get("type")
        ss = bytes.fromhex((vin.get("scriptSig") or {}).get("hex", ""))
        info = {"input": i, "prevout_type": ptype, "witness_items": len(w),
                "witness_bytes": sum(len(x) // 2 for x in w)}
        # P2SH-P2WSH: scriptSig pushes a 34-byte 0x0020<32> redeem script
        nested = ss.hex().startswith("220020") and len(ss) == 35
        taproot_shape = len(w) >= 3 and len(w[-1]) in (66, 130) and w[-1][:2].lower() in ("c0", "c1") and len(w[0]) in (128, 130)
        # Native P2WSH without txindex/prevout has empty scriptSig, >=2 witness items, and non-Taproot witness
        inferred_native_p2wsh = (ptype is None and not nested and len(ss) == 0 and len(w) >= 2 and not taproot_shape and not (len(w) == 2 and len(w[1]) in (66, 130)))
        if w and (ptype == "witness_v0_scripthash" or nested or inferred_native_p2wsh):
            ws = bytes.fromhex(w[-1])
            info["spend_type"] = "P2SH-P2WSH" if nested else "P2WSH"
            info["witness_script_bytes"] = len(ws)
            info["witness_script_sha256"] = hashlib.sha256(ws).hexdigest()
            info["stack_items_before_script"] = len(w) - 1
            if len(ws) >= 1000 or info["witness_bytes"] >= 2000:
                info["pqsb_candidate"] = True
                info["note"] = "Large hash-based witness script: consistent with a PQSB-SegWit (hash-based, post-quantum) spend"
        if len(w) >= 2 and (ptype == "witness_v1_taproot" or (ptype is None and taproot_shape)):
            # Strip BIP-341 annex (0x50...) if present before inspecting script-path stack
            eff_w = w[:-1] if (len(w) >= 2 and w[-1][:2].lower() == "50") else w
            leaf = bytes.fromhex(eff_w[-2]) if len(eff_w) >= 3 else bytes.fromhex(eff_w[-1])
            ctrl = bytes.fromhex(eff_w[-1]) if len(eff_w) >= 3 else b""
            if leaf[:2] == b"\x00\x63":
                m = parse_mcpt_leaf(leaf)
                if m:
                    info["spend_type"] = "P2TR script path"
                    info["control_block_bytes"] = len(ctrl)
                    # Consensus (src/omnicore/privatetransfer.cpp:318-335) only accepts MCPT on vin[0]
                    # with exact 3-item witness (no annex), 64-byte signature, and 33-byte control block matching xonly.
                    witness_canonical = (
                        i == 0
                        and len(w) == 3
                        and len(w[0]) == 128
                        and len(ctrl) == 33
                        and (ctrl[0] & 0xFE) == 0xC0
                        and m.get("leaf_xonly_key") == ctrl[1:].hex()
                    )
                    if not witness_canonical:
                        m["canonical"] = False
                        m.setdefault("reason", "non-canonical MCPT witness stack or non-zero input index")
                    if i == 0:
                        info["mcpt_carrier"] = m
                    else:
                        info["ignored_non_vin0_mcpt"] = m
            elif len(leaf) > 0:
                info.setdefault("spend_type", "P2TR script path")
                info["leaf_bytes"] = len(leaf)
        if info.get("pqsb_candidate") or info.get("mcpt_carrier") or info.get("ignored_non_vin0_mcpt") or info.get("witness_script_bytes", 0) > 500:
            notes.append(info)
        elif len(w) > 0 and info["witness_bytes"] > 1000:
            info["note"] = "Large witness"
            notes.append(info)
    return notes

def recordtx_lookup(txid):
    txts = []
    ms = mc_status()
    if not ms.get("synced"):
        try:
            txts.append(open(STATE_DIR + "/mc767-consensus-snapshot.log", errors="replace").read())
        except OSError:
            pass
    try:
        txts.append(open(MC_LOG, errors="replace").read())
    except OSError:
        pass
    res = None
    pat = re.compile(r"recordTX\(" + re.escape(txid) + r", valid=(YES|NO)")
    for t in txts:
        for m in pat.finditer(t):
            res = m.group(1) == "YES"
    return res

MAX_OMNI_CLASS_C_BYTES = 7905
MAX_INT_8_BYTES = (1 << 63) - 1

def _read_cstr(buf, pos, max_len=256):
    if pos >= len(buf):
        return None, pos
    nul = buf.find(0, pos)
    if nul < 0 or (nul - pos) > max_len:
        return None, pos
    try:
        s = buf[pos:nul].decode("utf-8")
    except UnicodeDecodeError:
        return None, pos
    return s, nul + 1

def _fmt_willets(raw, divisible=True):
    return ("%.8f" % (raw / 1e8)) if divisible else str(raw)

def _decode_peg_trailing(buf, pos, divisible=True):
    """Decode PEG-DESIGN.md section 3 Type 54 trailing peg block starting at buf[pos:]."""
    if len(buf) - pos < 38:
        return None
    peg_flag = buf[pos]
    peg_mode = buf[pos + 1]
    if peg_flag != 1 or peg_mode not in (1, 2):
        return None
    bond_prop = int.from_bytes(buf[pos + 2:pos + 6], "big")
    ratio_num = int.from_bytes(buf[pos + 6:pos + 14], "big")
    ratio_den = int.from_bytes(buf[pos + 14:pos + 22], "big")
    cov_bps = int.from_bytes(buf[pos + 22:pos + 24], "big")
    epoch_blocks = int.from_bytes(buf[pos + 24:pos + 26], "big")
    min_redeem = int.from_bytes(buf[pos + 26:pos + 34], "big")
    withdraw_delay = int.from_bytes(buf[pos + 34:pos + 36], "big")
    oracle_threshold = buf[pos + 36]
    oracle_count = buf[pos + 37]
    cur = pos + 38
    if bond_prop == 0 or withdraw_delay == 0:
        return None
    if min_redeem == 0 or min_redeem > MAX_INT_8_BYTES or oracle_count > 15:
        return None
    oracles = []
    for _ in range(oracle_count):
        addr, cur = _read_cstr(buf, cur, max_len=128)
        if not addr or not all(0x21 <= ord(ch) <= 0x7E and ch not in ",|" for ch in addr):
            return None
        oracles.append(addr)
    if cur != len(buf) or len(set(oracles)) != len(oracles):
        return None
    if peg_mode == 1:
        if (
            epoch_blocks < 2
            or ratio_num == 0
            or ratio_den == 0
            or ratio_num > MAX_INT_8_BYTES
            or ratio_den > MAX_INT_8_BYTES
            or cov_bps != 0
            or oracle_threshold != 0
            or oracle_count != 0
        ):
            return None
        mode_name = "phase_a"
    else:
        if (
            epoch_blocks < 3
            or epoch_blocks > 144
            or ratio_num != 0
            or ratio_den != 0
            or cov_bps < 10000
            or oracle_count == 0
            or oracle_threshold == 0
            or oracle_threshold > oracle_count
        ):
            return None
        mode_name = "phase_b"
    return {
        "peg_flag": 1,
        "mode": mode_name,
        "mode_label": "Phase A (In-Kind Fixed Ratio)" if peg_mode == 1 else "Phase B (USD Parity Oracle Peg)",
        "bond_property": bond_prop,
        "ratio_num": ratio_num,
        "ratio_den": ratio_den,
        "coverage_buffer_bps": cov_bps,
        "epoch_blocks": epoch_blocks,
        "min_redeem_raw": min_redeem,
        "min_redeem": _fmt_willets(min_redeem, divisible),
        "withdraw_delay_blocks": withdraw_delay,
        "oracle_threshold": oracle_threshold,
        "oracle_count": oracle_count,
        "oracles": oracles,
    }

ECO_NAMES = {1: "main", 2: "test"}
DEX_ACTION_NAMES = {1: "new", 2: "update", 3: "cancel"}

def _omni_valid(o):
    """Return transaction validity from omni_gettransaction, deriving from purchases[*].valid for DEx Purchase."""
    v = o.get("valid")
    if v is not None:
        return v
    purchases = o.get("purchases")
    if isinstance(purchases, list) and purchases:
        p_valids = [p.get("valid") for p in purchases if isinstance(p, dict) and isinstance(p.get("valid"), bool)]
        if p_valids:
            return all(p_valids)
    return None

def _format_omni_summary(o):
    """Format a concise summary from omni_gettransaction without printing literal None fields."""
    tname = o.get("type") or "Transaction"
    parts = ["Mastercoin %s" % tname]
    pid = o.get("propertyid")
    amt = o.get("amount")
    if pid is not None:
        parts.append("property %s" % pid)
    if amt is not None:
        parts.append("amount %s" % amt)
    elif o.get("totalamount") is not None:
        rc = len(o["receivers"]) if isinstance(o.get("receivers"), list) else None
        if rc is not None:
            parts.append("total %s (%d receivers)" % (o["totalamount"], rc))
        else:
            parts.append("total %s" % o["totalamount"])
    elif o.get("propertyidforsale") is not None and o.get("propertyiddesired") is not None:
        if o.get("amountforsale") is not None and o.get("amountdesired") is not None:
            parts.append("sell %s #%s for %s #%s" % (
                o["amountforsale"], o["propertyidforsale"], o["amountdesired"], o["propertyiddesired"]))
        else:
            parts.append("pair #%s/#%s" % (o["propertyidforsale"], o["propertyiddesired"]))
    elif o.get("ecosystem") is not None and pid is None:
        parts.append("ecosystem %s" % o["ecosystem"])
        if isinstance(o.get("subsends"), list):
            n = len(o["subsends"])
            parts.append("%d %s" % (n, "subsend" if n == 1 else "subsends"))
    elif isinstance(o.get("purchases"), list) and o["purchases"]:
        if len(o["purchases"]) == 1 and isinstance(o["purchases"][0], dict):
            p0 = o["purchases"][0]
            if p0.get("propertyid") is not None:
                parts.append("property %s" % p0["propertyid"])
            if p0.get("amountbought") is not None:
                parts.append("bought %s" % p0["amountbought"])
        else:
            parts.append("%d purchases" % len(o["purchases"]))
    valid = _omni_valid(o)
    if valid is not None:
        parts.append("valid=%s" % valid)
    return ", ".join(parts)

def _format_decoded_payload_summary(dp, consensus_valid=None):
    """Format a concise summary from decode_class_c() output when omni_gettransaction is unavailable."""
    if dp.get("peg"):
        pg = dp["peg"]
        s = "Mastercoin %s '%s' (bond property #%s)" % (
            dp.get("type"), dp.get("name", ""), pg.get("bond_property"))
    elif dp.get("tx_type") == 61 and "price_usd" in dp:
        s = "Mastercoin Peg Price Attestation, property #%s, price $%s, backed_supply %s" % (
            dp.get("property"), dp.get("price_usd"), dp.get("backed_supply"))
    else:
        parts = ["Mastercoin %s (Class C OP_RETURN)" % dp.get("type")]
        if "property" in dp:
            parts.append("property %s" % dp["property"])
        if "amount" in dp:
            parts.append("amount %s" % dp["amount"])
        elif "total_amount" in dp:
            parts.append("total %s (%d outputs)" % (dp["total_amount"], len(dp.get("outputs") or [])))
        elif "property_for_sale" in dp and "property_desired" in dp:
            if "amount_for_sale" in dp and "amount_desired" in dp:
                parts.append("sell %s #%s for %s #%s" % (
                    dp["amount_for_sale"], dp["property_for_sale"], dp["amount_desired"], dp["property_desired"]))
            else:
                parts.append("pair #%s/#%s" % (dp["property_for_sale"], dp["property_desired"]))
        elif "ecosystem_name" in dp and "property" not in dp:
            parts.append("ecosystem %s" % dp["ecosystem_name"])
        s = ", ".join(parts)
    if consensus_valid is not None:
        s += ", valid=%s (Mastercoin Core #767 consensus)" % consensus_valid
    return s

def decode_class_c(payload_hex, divisible=None, omni_tx=None):
    """Decode Class C Omni payloads locally, covering active Omni/Mastercoin types,
    Pegged Currencies (Types 54-pegged, 57-62), and 72-byte MCPR1 Proof-of-Reserve anchors (Type 200)."""
    try:
        p = bytes.fromhex(payload_hex)
    except ValueError:
        return {}
    if len(p) < 4 or len(p) > MAX_OMNI_CLASS_C_BYTES:
        return {}
    ver = int.from_bytes(p[0:2], "big")
    typ = int.from_bytes(p[2:4], "big")
    if divisible is None and isinstance(omni_tx, dict):
        if isinstance(omni_tx.get("divisible"), bool):
            divisible = omni_tx["divisible"]
        elif "tokenstart" in omni_tx or "tokenend" in omni_tx:
            divisible = False
    is_div = True if divisible is None else bool(divisible)

    names = {
        0: "Simple Send",
        3: "Send to Owners",
        4: "Send All",
        5: "Send Non-Fungible",
        7: "Send To Many",
        20: "DEx Sell Offer",
        22: "DEx Accept Offer",
        25: "MetaDEx Trade",
        26: "MetaDEx Cancel by Price",
        27: "MetaDEx Cancel by Pair",
        28: "MetaDEx Cancel by Ecosystem",
        50: "Create Property - Fixed",
        51: "Create Property - Variable",
        53: "Close Crowdsale",
        54: "Create Property - Manual",
        55: "Grant Tokens",
        56: "Revoke Tokens",
        57: "Peg Bond Deposit",
        58: "Issue Against Peg Bond",
        59: "Peg Redeem Request",
        60: "Peg Bond Withdraw",
        61: "Peg Price Attestation",
        62: "Peg Oracle Set Update",
        70: "Change Issuer Address",
        71: "Enable Freezing",
        72: "Disable Freezing",
        73: "Add Delegate",
        74: "Remove Delegate",
        185: "Freeze Property Tokens",
        186: "Unfreeze Property Tokens",
        200: "Any Data",
        201: "Set Non-Fungible Token Data",
    }
    dec = {"tx_version": ver, "tx_type": typ, "type": names.get(typ, "type %d" % typ)}

    if typ == 0 and len(p) == 16 and ver == 0:
        prop = int.from_bytes(p[4:8], "big")
        amt = int.from_bytes(p[8:16], "big")
        dec["property"] = prop
        dec["amount_raw"] = amt
        dec["amount"] = _fmt_willets(amt, is_div)
    elif typ == 3 and ver in (0, 1) and len(p) >= (16 if ver == 0 else 20):
        prop = int.from_bytes(p[4:8], "big")
        amt = int.from_bytes(p[8:16], "big")
        dec["property"] = prop
        dec["amount_raw"] = amt
        dec["amount"] = _fmt_willets(amt, is_div)
        if ver >= 1:
            dec["distribution_property"] = int.from_bytes(p[16:20], "big")
    elif typ == 4 and ver == 0 and len(p) >= 5:
        eco = p[4]
        dec["ecosystem"] = eco
        dec["ecosystem_name"] = ECO_NAMES.get(eco, str(eco))
    elif typ == 5 and ver == 0 and len(p) >= 24:
        dec["property"] = int.from_bytes(p[4:8], "big")
        dec["token_start"] = int.from_bytes(p[8:16], "big")
        dec["token_end"] = int.from_bytes(p[16:24], "big")
    elif typ == 7 and ver == 0 and len(p) >= 9:
        prop = int.from_bytes(p[4:8], "big")
        cnt = p[8]
        if len(p) >= 9 + cnt * 9:
            outputs = []
            total = 0
            for i in range(cnt):
                off = 9 + i * 9
                vout = p[off]
                amt = int.from_bytes(p[off + 1:off + 9], "big")
                total += amt
                outputs.append({
                    "output": vout,
                    "amount_raw": amt,
                    "amount": _fmt_willets(amt, is_div),
                })
            dec["property"] = prop
            dec["outputs"] = outputs
            dec["total_amount_raw"] = total
            dec["total_amount"] = _fmt_willets(total, is_div)
    elif typ == 20 and ver in (0, 1) and len(p) >= (33 if ver == 0 else 34):
        prop = int.from_bytes(p[4:8], "big")
        amt = int.from_bytes(p[8:16], "big")
        amt_des = int.from_bytes(p[16:24], "big")
        pay_win = p[24]
        min_fee = int.from_bytes(p[25:33], "big")
        dec["property"] = prop
        dec["amount_raw"] = amt
        dec["amount"] = _fmt_willets(amt, is_div)
        dec["amount_desired_raw"] = amt_des
        dec["amount_desired"] = "%.8f" % (amt_des / 1e8)
        dec["payment_window"] = pay_win
        dec["min_accept_fee_raw"] = min_fee
        dec["min_accept_fee"] = "%.8f" % (min_fee / 1e8)
        if ver >= 1:
            act_code = p[33]
            dec["action_code"] = act_code
            dec["action"] = DEX_ACTION_NAMES.get(act_code, "unknown(%d)" % act_code)
    elif typ == 22 and ver == 0 and len(p) >= 16:
        prop = int.from_bytes(p[4:8], "big")
        amt = int.from_bytes(p[8:16], "big")
        dec["property"] = prop
        dec["amount_raw"] = amt
        dec["amount"] = _fmt_willets(amt, is_div)
    elif typ in (25, 26) and ver == 0 and len(p) >= 28:
        p_sale = int.from_bytes(p[4:8], "big")
        a_sale = int.from_bytes(p[8:16], "big")
        p_des = int.from_bytes(p[16:20], "big")
        a_des = int.from_bytes(p[20:28], "big")
        sale_div = (
            omni_tx["propertyidforsaleisdivisible"]
            if isinstance(omni_tx, dict) and isinstance(omni_tx.get("propertyidforsaleisdivisible"), bool)
            else is_div
        )
        des_div = (
            omni_tx["propertyiddesiredisdivisible"]
            if isinstance(omni_tx, dict) and isinstance(omni_tx.get("propertyiddesiredisdivisible"), bool)
            else is_div
        )
        dec["property_for_sale"] = p_sale
        dec["amount_for_sale_raw"] = a_sale
        dec["amount_for_sale"] = _fmt_willets(a_sale, sale_div)
        dec["property_desired"] = p_des
        dec["amount_desired_raw"] = a_des
        dec["amount_desired"] = _fmt_willets(a_des, des_div)
    elif typ == 27 and ver == 0 and len(p) >= 12:
        dec["property_for_sale"] = int.from_bytes(p[4:8], "big")
        dec["property_desired"] = int.from_bytes(p[8:12], "big")
    elif typ == 28 and ver == 0 and len(p) >= 5:
        eco = p[4]
        dec["ecosystem"] = eco
        dec["ecosystem_name"] = ECO_NAMES.get(eco, str(eco))
    elif typ in (53, 70, 71, 72, 73, 74) and ver == 0 and len(p) >= 8:
        dec["property"] = int.from_bytes(p[4:8], "big")
    elif typ in (57, 58, 59) and len(p) == 16 and ver == 0:
        prop = int.from_bytes(p[4:8], "big")
        amt = int.from_bytes(p[8:16], "big")
        if prop > 0 and amt <= MAX_INT_8_BYTES and (typ == 59 or amt > 0):
            dec["property"] = prop
            dec["amount_raw"] = amt
            dec["amount"] = "%.8f" % (amt / 1e8)
            if typ == 59 and amt == 0:
                dec["type"] = "Peg Redeem Cancel"
                dec["action"] = "cancel"
            dec["peg_operation"] = dec["type"]
    elif typ in (55, 56) and len(p) >= 16 and ver == 0:
        prop = int.from_bytes(p[4:8], "big")
        amt = int.from_bytes(p[8:16], "big")
        dec["property"] = prop
        dec["amount_raw"] = amt
        dec["amount"] = _fmt_willets(amt, is_div)
        if len(p) > 16:
            memo, _ = _read_cstr(p, 16, max_len=256)
            if memo:
                dec["memo"] = memo
    elif typ == 60 and len(p) == 17 and ver == 0:
        prop = int.from_bytes(p[4:8], "big")
        amt = int.from_bytes(p[8:16], "big")
        act = {0: "request", 1: "execute", 2: "cancel"}.get(p[16])
        if prop > 0 and act is not None and amt <= MAX_INT_8_BYTES:
            dec["property"] = prop
            dec["amount_raw"] = amt
            dec["amount"] = "%.8f" % (amt / 1e8)
            dec["action"] = act
            dec["peg_operation"] = "Peg Bond Withdraw (%s)" % act
    elif typ == 61 and len(p) == 24 and ver == 0:
        prop = int.from_bytes(p[4:8], "big")
        price_1e8 = int.from_bytes(p[8:16], "big")
        backed = int.from_bytes(p[16:24], "big")
        if prop > 0 and 0 < price_1e8 <= MAX_INT_8_BYTES and backed <= MAX_INT_8_BYTES:
            dec["property"] = prop
            dec["price_1e8"] = price_1e8
            dec["price_usd"] = "%.8f" % (price_1e8 / 1e8)
            dec["backed_supply_raw"] = backed
            dec["backed_supply"] = "%.8f" % (backed / 1e8)
            dec["peg_operation"] = "Peg Price Attestation"
    elif typ == 62 and len(p) >= 11 and ver == 0:
        prop = int.from_bytes(p[4:8], "big")
        thresh = p[8]
        cnt = p[9]
        cur = 10
        oracles = []
        ok_oracles = prop > 0 and 1 <= thresh <= cnt <= 15
        while ok_oracles and len(oracles) < cnt:
            addr, cur = _read_cstr(p, cur, max_len=128)
            if not addr or not all(0x21 <= ord(ch) <= 0x7E and ch not in ",|" for ch in addr):
                ok_oracles = False
                break
            oracles.append(addr)
        if ok_oracles and cur == len(p) and len(set(oracles)) == len(oracles):
            dec["property"] = prop
            dec["oracle_threshold"] = thresh
            dec["oracle_count"] = cnt
            dec["oracles"] = oracles
            dec["peg_operation"] = "Peg Oracle Set Update"
    elif typ in (50, 51, 54) and len(p) >= 16 and ver == 0:
        eco = p[4]
        ptype = int.from_bytes(p[5:7], "big")
        prev_id = int.from_bytes(p[7:11], "big")
        divisible_prop = ptype == 2
        cur = 11
        strs = []
        for _ in range(5):
            s, cur = _read_cstr(p, cur, max_len=256)
            if s is None:
                strs = []
                break
            strs.append(s)
        if len(strs) == 5:
            dec.update({
                "ecosystem": eco,
                "property_type": ptype,
                "divisible": divisible_prop,
                "previous_property_id": prev_id,
                "category": strs[0],
                "subcategory": strs[1],
                "name": strs[2],
                "url": strs[3],
                "data": strs[4],
            })
            if typ == 50 and cur + 8 == len(p):
                amt = int.from_bytes(p[cur:cur + 8], "big")
                dec["amount_raw"] = amt
                dec["amount"] = _fmt_willets(amt, divisible_prop)
            elif typ == 51 and cur + 22 <= len(p):
                des_prop = int.from_bytes(p[cur:cur + 4], "big")
                tpu = int.from_bytes(p[cur + 4:cur + 12], "big")
                deadline = int.from_bytes(p[cur + 12:cur + 20], "big")
                early_bonus = p[cur + 20]
                issuer_pct = p[cur + 21]
                dec.update({
                    "desired_property": des_prop,
                    "tokens_per_unit_raw": tpu,
                    "tokens_per_unit": _fmt_willets(tpu, divisible_prop),
                    "deadline": deadline,
                    "early_bonus": early_bonus,
                    "issuer_percentage": issuer_pct,
                })
            elif typ == 54 and cur < len(p):
                peg_info = _decode_peg_trailing(p, cur, divisible_prop)
                if peg_info is not None:
                    dec["type"] = "Create Pegged Property (%s)" % (
                        "Phase A In-Kind" if peg_info["mode"] == "phase_a" else "Phase B USD Parity"
                    )
                    dec["peg"] = peg_info
    elif typ in (185, 186) and ver == 0 and len(p) >= 37:
        prop = int.from_bytes(p[4:8], "big")
        amt = int.from_bytes(p[8:16], "big")
        addr_ver = p[16]
        addr_hash = p[17:49] if len(p) == 49 else p[17:37]
        dec["property"] = prop
        dec["amount_raw"] = amt
        dec["amount"] = _fmt_willets(amt, is_div)
        dec["address_version"] = addr_ver
        dec["address_hash"] = addr_hash.hex()
    elif typ == 200 and ver == 0:
        decoded_mcpr1 = False
        if len(p) == 76 and p[4:9] == b"MCPR1" and p[9] == 1:
            anchor = p[4:76]
            prop = int.from_bytes(anchor[6:10], "big")
            epoch = int.from_bytes(anchor[10:18], "big")
            l1_circ = int.from_bytes(anchor[18:26], "big")
            reserves = int.from_bytes(anchor[26:34], "big")
            expiry = int.from_bytes(b"\x00\x00" + anchor[34:40], "big")
            digest = anchor[40:72].hex()
            if prop > 0 and epoch > 0 and reserves >= l1_circ and expiry > 0 and digest != ("00" * 32):
                ratio_bps = 10000 if l1_circ == 0 else min((reserves * 10000) // l1_circ, (1 << 64) - 1)
                dec["type"] = "Proof-of-Reserve Anchor (MCPR1)"
                dec["property"] = prop
                dec["mcpr1"] = {
                    "magic": "MCPR1",
                    "version": 1,
                    "property": prop,
                    "epoch": epoch,
                    "l1_circulating_raw": l1_circ,
                    "l1_circulating": "%.8f" % (l1_circ / 1e8),
                    "offchain_reserves_raw": reserves,
                    "offchain_reserves": "%.8f" % (reserves / 1e8),
                    "reserve_ratio_bps": ratio_bps,
                    "self_reported_solvent": reserves >= l1_circ,
                    "solvency_verified": False,
                    "l1_anchor_verified": False,
                    "auditor_quorum_verified": False,
                    "verification_status": "packet_decoded_unverified",
                    "expiry_unix": expiry,
                    "attestation_digest": digest,
                }
                decoded_mcpr1 = True
        if not decoded_mcpr1:
            raw = p[4:]
            dec["data_bytes"] = len(raw)
            dec["data_hex"] = raw[:256].hex() + ("..." if len(raw) > 256 else "")
            if raw:
                try:
                    txt = raw[:256].decode("utf-8")
                    if txt and all(ch.isprintable() or ch in "\t\n\r" for ch in txt):
                        dec["data_utf8"] = txt
                except UnicodeDecodeError:
                    pass
    elif typ == 201 and ver == 0 and len(p) >= 26:
        prop = int.from_bytes(p[4:8], "big")
        tok_start = int.from_bytes(p[8:16], "big")
        tok_end = int.from_bytes(p[16:24], "big")
        issuer = bool(p[24])
        data_str, _ = _read_cstr(p, 25, max_len=256)
        dec["property"] = prop
        dec["token_start"] = tok_start
        dec["token_end"] = tok_end
        dec["issuer"] = issuer
        if data_str is not None:
            dec["data"] = data_str

    return {"decoded_payload": dec}

def analyze_outputs(tx):
    notes = []
    for n, o in enumerate(tx["vout"]):
        t = o["scriptPubKey"].get("type")
        if t == "scripthash":
            notes.append({"vout": n, "type": "P2SH", "address": o["scriptPubKey"].get("address"),
                          "note": "P2SH output (a PQSB-SegWit lock is P2SH-wrapped P2WSH; the witness script is only revealed when spent)"})
        if t == "witness_v0_scripthash":
            notes.append({"vout": n, "type": "P2WSH", "address": o["scriptPubKey"].get("address")})
    return notes

def _parse_omni_amount_raw(amount_str, divisible):
    s = str(amount_str or "").strip()
    m = re.match(r"^(\d+)(?:\.(\d+))?$", s)
    if not m:
        return None
    whole = int(m.group(1))
    frac = m.group(2) or ""
    if not divisible:
        return whole if frac in ("", "0" * len(frac)) else None
    if len(frac) > 8:
        return None
    return whole * 100_000_000 + int(frac.ljust(8, "0"))

# ---------------------------------------------------------------- tx lookup
def locate_tx(txid):
    """Return (tx_verbose, source) using local node; mempool first, then block hash from mempool.space."""
    try:
        return rpc("btc", "getrawtransaction", [txid, True]), "local node mempool"
    except RpcError:
        pass
    m = mempool_get("/tx/" + txid)
    if m is None:
        return None, None
    st = m.get("status", {})
    if st.get("confirmed"):
        bh = st["block_hash"]
        # confirm block is on our local chain
        try:
            hdr = rpc("btc", "getblockheader", [bh])
        except RpcError:
            return None, "block not on local node"
        if hdr.get("confirmations", 0) <= 0:
            return None, "block not on local node's active chain"
        tx = rpc("btc", "getrawtransaction", [txid, True, bh])
        return tx, "local node (block %d)" % hdr["height"]
    return None, None

def _resolve_local_prevout(prev_txid, prev_vout):
    """Resolve an input's spent prevout trustlessly from the local Bitcoin Core Signet node."""
    try:
        ptx, _ = locate_tx(prev_txid)
        if not ptx or prev_vout >= len(ptx.get("vout", [])):
            return None
        pout = ptx["vout"][prev_vout]
        spk = pout.get("scriptPubKey") or {}
        return {
            "address": spk.get("address"),
            "type": spk.get("type"),
            "value": pout.get("value"),
            "scriptPubKey": spk,
        }
    except Exception:
        return None

def _fetch_peg_info(pid):
    if not isinstance(pid, int) or pid <= 0:
        return None
    try:
        info = rpc("mc", "omni_getpeginfo", [pid])
        if isinstance(info, dict):
            norm = dict(info)
            if "coveragebps" in norm and "coverage_bps" not in norm:
                norm["coverage_bps"] = norm["coveragebps"]
            return norm
    except Exception:
        pass
    return None

def mc_decode(txid, blockhash=None):
    out = {}
    try:
        params = [txid]
        r = rpc("mc", "omni_gettransaction", params)
        out["omni_gettransaction"] = r
        pid = r.get("propertyid")
        peg_info = _fetch_peg_info(pid)
        if peg_info is not None:
            out["omni_getpeginfo"] = peg_info
            out["omni_getpegstatus"] = peg_info
    except RpcError as e:
        out["omni_gettransaction_note"] = e.msg
    except Exception as e:
        out["mastercoin_node_note"] = "Mastercoin Core node unavailable: %s" % str(e)[:120]
    try:
        p = rpc("mc", "omni_getpayload", [txid])
        out["omni_payload"] = p
    except RpcError:
        pass
    except Exception:
        pass
    return out

# ---------------------------------------------------------------- EVM proxy-dollar & PoR disclosure
RESERVE_REPORT_SCHEMA = "mcpr1_reserve_report_v1"
EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
EVM_UINT256_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
EVM_HEX_QTY_RE = re.compile(r"^0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)$")
EVM_ZERO_ADDR = "0x" + ("0" * 40)

CANONICAL_EVM_CHAINS = {
    1: {
        "name": "Ethereum Mainnet",
        "explorer": "https://etherscan.io",
        "default_rpc": "https://ethereum-rpc.publicnode.com",
        "testnet": False,
    },
    10: {
        "name": "Optimism",
        "explorer": "https://optimistic.etherscan.io",
        "default_rpc": "https://optimism-rpc.publicnode.com",
        "testnet": False,
    },
    42161: {
        "name": "Arbitrum One",
        "explorer": "https://arbiscan.io",
        "default_rpc": "https://arbitrum-one-rpc.publicnode.com",
        "testnet": False,
    },
    8453: {
        "name": "Base",
        "explorer": "https://basescan.org",
        "default_rpc": "https://base-rpc.publicnode.com",
        "testnet": False,
    },
    11155111: {
        "name": "Ethereum Sepolia (Testnet)",
        "explorer": "https://sepolia.etherscan.io",
        "default_rpc": "",
        "testnet": True,
    },
    11155420: {
        "name": "OP Sepolia (Testnet)",
        "explorer": "https://sepolia-optimism.etherscan.io",
        "default_rpc": "",
        "testnet": True,
    },
    421614: {
        "name": "Arbitrum Sepolia (Testnet)",
        "explorer": "https://sepolia.arbiscan.io",
        "default_rpc": "",
        "testnet": True,
    },
    84532: {
        "name": "Base Sepolia (Testnet)",
        "explorer": "https://sepolia.basescan.org",
        "default_rpc": "",
        "testnet": True,
    },
}

CANONICAL_EVM_TOKENS = {
    (1, "usdt"): ("0xdac17f958d2ee523a2206206994597c13d831ec7", 6),
    (1, "usdc"): ("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", 6),
    (1, "eurc"): ("0x1abaea1f7c830bd89acc67ec4af516284b1bc33c", 6),
    (1, "paxg"): ("0x45804880de22913dafe09f4980848ece6ecbaf78", 18),
    (1, "xaut"): ("0x68749665ff8d2d112fa859aa293f07a622782f38", 6),
    (10, "usdt"): ("0x94b008aa00579c1307b0ef2c499ad98a8ce58e58", 6),
    (10, "usdc"): ("0x0b2c639c533813f4aa9d7837caf62653d097ff85", 6),
    (42161, "usdt"): ("0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9", 6),
    (42161, "usdc"): ("0xaf88d065e77c8cc2239327c5edb3a432268e5831", 6),
    (8453, "usdt"): ("0xfde4c96c8593536e31f229ea8f37b2ada2699bb2", 6),
    (8453, "usdc"): ("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", 6),
    (8453, "eurc"): ("0x60a3e35cc302bfa44cb288bc5a4f316fdb1adb42", 6),
}

_EVM_MODEL_ASSET = {
    "evm_usdc_backed": "usdc",
    "evm_usdt_backed": "usdt",
    "evm_eurc_backed": "eurc",
    "evm_paxg_backed": "paxg",
    "evm_xaut_backed": "xaut",
}

_FORBIDDEN_PROXY_LABELS = frozenset((
    "usdc",
    "usdt",
    "usd coin",
    "tether",
    "usdcx",
    "eurc",
    "euro coin",
    "paxg",
    "pax gold",
    "paxos gold",
    "xaut",
    "tether gold",
))
_EVM_BAL_CACHE = {}
_EVM_CACHE_LOCK = threading.Lock()
_EVM_CACHE_TTL_S = 60


def evm_balance_to_willets(raw_units, decimals):
    """Convert raw ERC-20 integer units to 8-decimal Mastercoin willets (floor if decimals > 8)."""
    if not isinstance(raw_units, int) or isinstance(raw_units, bool) or raw_units < 0:
        raise ValueError("raw_units must be a non-negative integer")
    if not isinstance(decimals, int) or isinstance(decimals, bool) or decimals < 0 or decimals > 18:
        raise ValueError("decimals must be an integer in 0..=18")
    if decimals <= 8:
        return raw_units * (10 ** (8 - decimals))
    return raw_units // (10 ** (decimals - 8))


def _fmt_willets_exact(willets):
    return "%d.%08d" % (willets // 100_000_000, willets % 100_000_000)


def _validate_evm_rpc_url(url):
    """SSRF-safe HTTPS-only validator rejecting loopback/private/link-local/reserved IPs."""
    if not isinstance(url, str) or not url.startswith("https://"):
        raise ValueError("EVM RPC URL must use https://")
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip()
    if not host or parsed.username or parsed.password:
        raise ValueError("EVM RPC URL must have a plain hostname without credentials")
    if host.lower() in ("localhost", "ip6-localhost"):
        raise ValueError("EVM RPC URL cannot target localhost")
    try:
        infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError("EVM RPC hostname could not be resolved: %s" % str(exc)[:80])
    if not infos:
        raise ValueError("EVM RPC hostname resolved to no addresses")
    for info in infos:
        ip_str = info[4][0]
        ip = ipaddress.ip_address(ip_str)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ValueError("EVM RPC URL resolves to disallowed non-public IP %s" % ip_str)
    return url


def _evm_rpc_url_for_chain(chain_id):
    env_url = os.environ.get("SIGNET_EVM_RPC_%d" % chain_id, "").strip()
    if env_url:
        return env_url
    if os.environ.get("SIGNET_EVM_PUBLIC_RPC", "").strip() == "1":
        info = CANONICAL_EVM_CHAINS.get(chain_id)
        if info and info.get("default_rpc"):
            return info["default_rpc"]
    return ""


def _evm_jsonrpc_post(url, method, params):
    _validate_evm_rpc_url(url)
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "mastercoin-signet-verifier/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=8) as resp:
        raw = resp.read(65536)
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("invalid JSON-RPC response")
    if parsed.get("error"):
        raise ValueError(str(parsed["error"])[:120])
    return parsed.get("result")


def fetch_evm_erc20_balance(chain_id, token_contract, vault_address, decimals=6):
    """Query ERC-20 balanceOf(vault_address) via env-configured SSRF-safe HTTPS JSON-RPC."""
    tok = str(token_contract or "").lower()
    vault = str(vault_address or "").lower()
    if not isinstance(chain_id, int) or chain_id not in CANONICAL_EVM_CHAINS:
        return {"ok": False, "status": "unsupported_chain", "rpc_error": "unsupported EVM chain_id"}
    if not EVM_ADDR_RE.match(tok) or tok == EVM_ZERO_ADDR:
        return {"ok": False, "status": "invalid_token", "rpc_error": "invalid token_contract"}
    if not EVM_ADDR_RE.match(vault) or vault == EVM_ZERO_ADDR:
        return {"ok": False, "status": "invalid_vault", "rpc_error": "invalid vault_address"}
    if not isinstance(decimals, int) or isinstance(decimals, bool) or decimals < 0 or decimals > 18:
        return {"ok": False, "status": "invalid_decimals", "rpc_error": "decimals must be 0..=18"}

    rpc_url = _evm_rpc_url_for_chain(chain_id)
    if not rpc_url:
        return {
            "ok": False,
            "status": "rpc_unconfigured",
            "rpc_error": "Set SIGNET_EVM_RPC_%d or SIGNET_EVM_PUBLIC_RPC=1 to enable live EVM balance checks" % chain_id,
        }

    cache_key = (chain_id, tok, vault, decimals)
    now_m = time.monotonic()
    with _EVM_CACHE_LOCK:
        cached = _EVM_BAL_CACHE.get(cache_key)
        if cached and (now_m - cached[0]) < _EVM_CACHE_TTL_S:
            return dict(cached[1])

    calldata = "0x70a08231" + ("0" * 24) + vault[2:]
    try:
        res_hex = _evm_jsonrpc_post(rpc_url, "eth_call", [{"to": tok, "data": calldata}, "latest"])
        if not isinstance(res_hex, str) or not EVM_UINT256_RE.match(res_hex):
            raise ValueError("eth_call returned empty or non-uint256 payload")
        raw_bal = int(res_hex, 16)
        willets = evm_balance_to_willets(raw_bal, decimals)
        blk_num = None
        try:
            blk_hex = _evm_jsonrpc_post(rpc_url, "eth_blockNumber", [])
            if isinstance(blk_hex, str) and EVM_HEX_QTY_RE.match(blk_hex):
                blk_num = int(blk_hex, 16)
        except Exception:
            blk_num = None
        out = {
            "ok": True,
            "status": "live",
            "raw_balance": str(raw_bal),
            "willets": willets,
            "formatted": _fmt_willets_exact(willets),
            "block_number": blk_num,
            "rpc_error": None,
        }
        with _EVM_CACHE_LOCK:
            if len(_EVM_BAL_CACHE) > 256:
                _EVM_BAL_CACHE.clear()
            _EVM_BAL_CACHE[cache_key] = (now_m, out)
        return dict(out)
    except Exception as exc:
        return {"ok": False, "status": "rpc_error", "rpc_error": str(exc)[:140]}


def validate_reserve_report_obj(obj):
    """Validate an mcpr1_reserve_report_v1 dict and return (normalized_obj, canonical_json, sha256_hex)."""
    if not isinstance(obj, dict):
        raise ValueError("reserve report must be a JSON object")
    req_keys = ("schema", "network_tag", "property_id", "token_label", "backing_model", "l1_freeze_enabled", "evm_reserve")
    if set(obj.keys()) != set(req_keys):
        raise ValueError("reserve report must contain exact mcpr1_reserve_report_v1 keys")
    if obj["schema"] != RESERVE_REPORT_SCHEMA:
        raise ValueError("unsupported reserve report schema")
    net = obj["network_tag"]
    if net not in ("mainnet", "testnet", "signet", "regtest"):
        raise ValueError("invalid network_tag")
    pid = obj["property_id"]
    if not isinstance(pid, int) or isinstance(pid, bool) or pid < 1 or pid > 0xFFFFFFFF:
        raise ValueError("property_id must be integer >= 1")
    label = obj["token_label"]
    if (
        not isinstance(label, str)
        or not (1 <= len(label) <= 64)
        or label != label.strip()
        or any(ord(c) < 0x20 or ord(c) > 0x7E or c in ('"', "\\") for c in label)
    ):
        raise ValueError("token_label must be 1..=64 printable ASCII chars without quotes/backslashes")
    model = obj["backing_model"]
    if model not in (
        "bank_custody_usd",
        "evm_usdc_backed",
        "evm_usdt_backed",
        "evm_eurc_backed",
        "evm_paxg_backed",
        "evm_xaut_backed",
        "bankless_mbtc_bond",
    ):
        raise ValueError("unsupported backing_model")
    if model in _EVM_MODEL_ASSET and label.strip().lower() in _FORBIDDEN_PROXY_LABELS:
        raise ValueError("proxy token_label must not impersonate native Circle/Tether/Paxos tokens")
    l1_freeze = obj["l1_freeze_enabled"]
    if not isinstance(l1_freeze, bool):
        raise ValueError("l1_freeze_enabled must be boolean")
    if model == "bankless_mbtc_bond" and l1_freeze:
        raise ValueError("bankless_mbtc_bond cannot have l1_freeze_enabled=true")

    evm_in = obj["evm_reserve"]
    evm_norm = None
    if model in _EVM_MODEL_ASSET:
        if not isinstance(evm_in, dict):
            raise ValueError("evm_reserve object is required for EVM-backed models")
        ekeys = (
            "chain_id", "asset", "token_contract", "canonical_token_pinned",
            "token_decimals", "vault_address", "vault_kind", "snapshot_block", "snapshot_balance_raw",
        )
        if set(evm_in.keys()) != set(ekeys):
            raise ValueError("evm_reserve must contain exact canonical keys")
        cid = evm_in["chain_id"]
        if not isinstance(cid, int) or isinstance(cid, bool) or cid not in CANONICAL_EVM_CHAINS:
            raise ValueError("unsupported evm_reserve.chain_id")
        if net == "mainnet" and CANONICAL_EVM_CHAINS[cid]["testnet"]:
            raise ValueError("mainnet reserve report refuses testnet EVM chain_id")
        expected_asset = _EVM_MODEL_ASSET[model]
        asset = evm_in["asset"]
        if asset != expected_asset:
            raise ValueError("evm_reserve.asset does not match backing_model")
        tok = evm_in["token_contract"]
        if not isinstance(tok, str) or not EVM_ADDR_RE.match(tok) or tok != tok.lower() or tok == EVM_ZERO_ADDR:
            raise ValueError("evm_reserve.token_contract must be lowercase non-zero 0x address")
        pinned = evm_in["canonical_token_pinned"]
        if not isinstance(pinned, bool):
            raise ValueError("evm_reserve.canonical_token_pinned must be boolean")
        dec = evm_in["token_decimals"]
        if not isinstance(dec, int) or isinstance(dec, bool) or dec < 0 or dec > 18:
            raise ValueError("evm_reserve.token_decimals must be 0..=18")
        canon = CANONICAL_EVM_TOKENS.get((cid, asset))
        if canon is not None:
            if pinned and (tok != canon[0] or dec != canon[1]):
                raise ValueError("evm_reserve token_contract/decimals do not match pinned canonical token")
        elif pinned:
            raise ValueError("no canonical pinned token for this EVM chain/asset pair")
        vault = evm_in["vault_address"]
        if not isinstance(vault, str) or not EVM_ADDR_RE.match(vault) or vault != vault.lower() or vault == EVM_ZERO_ADDR:
            raise ValueError("evm_reserve.vault_address must be lowercase non-zero 0x address")
        vkind = evm_in["vault_kind"]
        if vkind not in ("multisig", "immutable_contract", "circle_xreserve", "eoa_custodian"):
            raise ValueError("invalid evm_reserve.vault_kind")
        if vkind == "circle_xreserve" and model not in ("evm_usdc_backed", "evm_eurc_backed"):
            raise ValueError("vault_kind 'circle_xreserve' is only valid for Circle-issued assets (evm_usdc_backed or evm_eurc_backed)")
        sblk = evm_in["snapshot_block"]
        if sblk is not None and (not isinstance(sblk, int) or isinstance(sblk, bool) or sblk < 0):
            raise ValueError("evm_reserve.snapshot_block must be uint or null")
        sbal = evm_in["snapshot_balance_raw"]
        if sbal is not None:
            if not isinstance(sbal, str) or not re.match(r"^(?:0|[1-9][0-9]*)$", sbal):
                raise ValueError("evm_reserve.snapshot_balance_raw must be canonical decimal string or null")
        evm_norm = {
            "chain_id": cid,
            "asset": asset,
            "token_contract": tok,
            "canonical_token_pinned": pinned,
            "token_decimals": dec,
            "vault_address": vault,
            "vault_kind": vkind,
            "snapshot_block": sblk,
            "snapshot_balance_raw": sbal,
        }
    elif evm_in is not None:
        raise ValueError("evm_reserve must be null for non-EVM backing_model")

    norm = {
        "schema": RESERVE_REPORT_SCHEMA,
        "network_tag": net,
        "property_id": pid,
        "token_label": label,
        "backing_model": model,
        "l1_freeze_enabled": l1_freeze,
        "evm_reserve": evm_norm,
    }
    canon_json = json.dumps(norm, separators=(",", ":"), ensure_ascii=True)
    digest_hex = hashlib.sha256(canon_json.encode("utf-8")).hexdigest()
    return norm, canon_json, digest_hex


def build_backing_disclosure(report_obj, live_l1_supply_raw=None, evm_check=None):
    """Build deterministic, non-suppressible Trust & Freeze-Risk Disclosure metadata."""
    if not isinstance(report_obj, dict):
        return {
            "backing_model": "undisclosed_offchain",
            "trust_tier_badge": "Undisclosed Off-Chain Custody (Verify Report)",
            "upstream_freeze_risk": True,
            "custody_model": "Undisclosed Reserve Model (bare 72-byte MCPR1 digest)",
            "freeze_risk_summary": "No reserve_report.json disclosure is attached to this anchor. Holders must inspect the published reserve report and dual BIP-340 auditor attestation to determine whether funds rely on a bank, EVM vault, or bankless mBTC bond.",
            "shielding_note": "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and internal amounts inside Plonky3 STARKs, but cannot remove upstream issuer/custodian freeze power over the backing reserve.",
            "l1_freeze_enabled": None,
            "token_label": None,
            "evm_reserve": None,
        }

    model = report_obj["backing_model"]
    if model == "evm_usdc_backed":
        badge = "Proxy Dollar — Circle EVM Freeze Risk"
        custody = "EVM USDC Vault Proxy (Custodial/Contract Wrapper)"
        freeze_sum = "Circle holds a global EVM blacklist/freeze switch over USDC; freezing the reserve vault freezes backing even inside an immutable contract. Holders also assume wrapper/bridge custody or smart-contract risk."
        shield_note = "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and transfer amounts inside Plonky3 STARKs (and blocks L1 Type 185 freezes on internal transfers), but does NOT remove Circle's upstream freeze power over the EVM vault or hide Shield/Unshield edge amounts."
        freeze_risk = True
    elif model == "evm_usdt_backed":
        badge = "Proxy Dollar — Tether EVM Freeze Risk"
        custody = "EVM USDT Vault Proxy (Custodial/Contract Wrapper)"
        freeze_sum = "Tether holds a global EVM blacklist/freeze switch over USDT; freezing the reserve vault freezes backing even inside an immutable contract. Holders also assume wrapper/bridge custody or smart-contract risk."
        shield_note = "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and transfer amounts inside Plonky3 STARKs (and blocks L1 Type 185 freezes on internal transfers), but does NOT remove Tether's upstream freeze power over the EVM vault or hide Shield/Unshield edge amounts."
        freeze_risk = True
    elif model == "evm_eurc_backed":
        badge = "Proxy Euro — Circle EURC Freeze Risk"
        custody = "EVM EURC Euro Vault Proxy (Custodial/Contract Wrapper)"
        freeze_sum = "Circle holds a global EVM blacklist/freeze switch over EURC; freezing the reserve vault freezes Euro backing even inside an immutable contract. Holders also assume wrapper/bridge custody or smart-contract risk."
        shield_note = "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and transfer amounts inside Plonky3 STARKs (and blocks L1 Type 185 freezes on internal transfers), but does NOT remove Circle's upstream freeze power over the EVM EURC vault or hide Shield/Unshield edge amounts."
        freeze_risk = True
    elif model == "evm_paxg_backed":
        badge = "Proxy Gold — Paxos PAXG Freeze & Vault Risk"
        custody = "EVM PAXG Gold Vault Proxy (Custodial/Contract Wrapper)"
        freeze_sum = "Paxos holds a global EVM freeze/wipe switch over PAXG and custodies the underlying London Good Delivery gold bars; freezing the reserve vault freezes backing even inside an immutable contract. Holders also assume wrapper/bridge custody or smart-contract risk."
        shield_note = "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and transfer amounts inside Plonky3 STARKs (and blocks L1 Type 185 freezes on internal transfers), but does NOT remove Paxos's upstream freeze power over the EVM PAXG vault or hide Shield/Unshield edge amounts."
        freeze_risk = True
    elif model == "evm_xaut_backed":
        badge = "Proxy Gold — Tether XAUt Freeze & Vault Risk"
        custody = "EVM XAUt Gold Vault Proxy (Custodial/Contract Wrapper)"
        freeze_sum = "Tether Gold holds a global EVM freeze/blacklist switch over XAUt and custodies the underlying Swiss gold bars; freezing the reserve vault freezes backing even inside an immutable contract. Holders also assume wrapper/bridge custody or smart-contract risk."
        shield_note = "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and transfer amounts inside Plonky3 STARKs (and blocks L1 Type 185 freezes on internal transfers), but does NOT remove Tether's upstream freeze power over the EVM XAUt vault or hide Shield/Unshield edge amounts."
        freeze_risk = True
    elif model == "bank_custody_usd":
        badge = "Bank/T-Bill Custody — Off-Chain Freeze & Audit Risk"
        custody = "Off-Chain Bank / T-Bill Custody (Dual-Signed MCPR1)"
        freeze_sum = "Off-chain bank deposits and T-bills carry custodian insolvency, legal seizure, and issuer+auditor collusion risk. Bitcoin L1 cannot inspect bank vaults directly."
        shield_note = "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and internal transfer amounts inside Plonky3 STARKs (blocking L1 Type 185 freezes on internal transfers), while transparent Shield/Unshield edges obey L1 freeze rules."
        freeze_risk = True
    else:
        badge = "Bankless mBTC Bond — Zero Issuer Freeze"
        custody = "Protocol-Locked mBTC Bond (Feature 22 Phase B)"
        freeze_sum = "Zero issuer freeze or arbitrary minting on Mastercoin L1. Residual risks: BTC volatility (>16.7% drop below 120% buffer triggers pro-rata haircuts), >50% oracle quorum capture (bounded by rolling circuit breaker), and underlying mBTC bridge vault security."
        shield_note = "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and internal transfer amounts inside Plonky3 STARKs; transparent Shield/Unshield edges expose the property ID and boundary amounts."
        freeze_risk = False

    evm_out = None
    ptr = report_obj.get("evm_reserve")
    if isinstance(ptr, dict):
        cid = ptr["chain_id"]
        cmeta = CANONICAL_EVM_CHAINS.get(cid, {})
        explorer = cmeta.get("explorer", "")
        vault = ptr["vault_address"]
        tok = ptr["token_contract"]
        evm_out = {
            "chain_id": cid,
            "chain_name": cmeta.get("name", "EVM Chain %d" % cid),
            "asset": ptr["asset"],
            "token_contract": tok,
            "canonical_token_pinned": ptr["canonical_token_pinned"],
            "token_decimals": ptr["token_decimals"],
            "vault_address": vault,
            "vault_kind": ptr["vault_kind"],
            "snapshot_block": ptr.get("snapshot_block"),
            "snapshot_balance_raw": ptr.get("snapshot_balance_raw"),
            "vault_explorer_url": ("%s/token/%s?a=%s" % (explorer, tok, vault)) if explorer else None,
            "live_check": evm_check,
            "evm_covers_l1_supply": None,
            "evm_coverage_bps": None,
        }
        if isinstance(evm_check, dict) and evm_check.get("ok") and live_l1_supply_raw is not None:
            bal_w = evm_check["willets"]
            evm_out["evm_covers_l1_supply"] = bal_w >= live_l1_supply_raw
            evm_out["evm_coverage_bps"] = (
                10000 if live_l1_supply_raw == 0 else min((bal_w * 10000) // live_l1_supply_raw, (1 << 64) - 1)
            )

    return {
        "backing_model": model,
        "trust_tier_badge": badge,
        "upstream_freeze_risk": freeze_risk,
        "custody_model": custody,
        "freeze_risk_summary": freeze_sum,
        "shielding_note": shield_note,
        "l1_freeze_enabled": report_obj.get("l1_freeze_enabled"),
        "token_label": report_obj.get("token_label"),
        "evm_reserve": evm_out,
    }


def load_por_disclosures():
    """Load optional operator-pinned MCPR1 disclosure reports keyed by attestation_digest."""
    path = os.environ.get("SIGNET_POR_DISCLOSURES_JSON", STATE_DIR + "/por-disclosures.json")
    try:
        st = os.stat(path)
        if st.st_size <= 0 or st.st_size > 65536:
            return {}
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
    except Exception:
        return {}
    if not isinstance(raw, dict):
        return {}
    entries = raw.get("disclosures", raw)
    if not isinstance(entries, dict):
        return {}
    out = {}
    for k, val in list(entries.items())[:32]:
        key = str(k).strip().lower()
        if not TXID_RE.match(key) or not isinstance(val, dict):
            continue
        out[key] = val
    return out


def evm_reserve_report(chain_id, asset, vault, prop_id=None):
    """Public live check for a canonical EVM USDC/USDT/EURC/PAXG/XAUT vault vs optional Mastercoin L1 property supply."""
    if chain_id not in (1, 10, 42161, 8453):
        return 400, {"error": "chain_id must be 1 (Ethereum), 10 (Optimism), 42161 (Arbitrum One), or 8453 (Base)"}
    asset_l = str(asset or "").lower()
    if asset_l not in ("usdc", "usdt", "eurc", "paxg", "xaut"):
        return 400, {"error": "asset must be usdc, usdt, eurc, paxg, or xaut"}
    if (chain_id, asset_l) not in CANONICAL_EVM_TOKENS:
        return 400, {"error": "no canonical pinned %s contract on chain %d" % (asset_l.upper(), chain_id)}
    vault_l = str(vault or "").lower()
    if not EVM_ADDR_RE.match(vault_l) or vault_l == EVM_ZERO_ADDR:
        return 400, {"error": "vault must be a non-zero 0x + 40 hex EVM address"}
    tok_addr, tok_dec = CANONICAL_EVM_TOKENS[(chain_id, asset_l)]
    live_check = fetch_evm_erc20_balance(chain_id, tok_addr, vault_l, decimals=tok_dec)

    live_supply_raw = None
    live_supply_str = None
    prop_name = None
    prop_issuer = None
    if prop_id is not None:
        if not isinstance(prop_id, int) or isinstance(prop_id, bool) or prop_id <= 0 or prop_id > 0xFFFFFFFF:
            return 400, {"error": "property query parameter must be an integer in 1..=4294967295"}
        try:
            pi = rpc("mc", "omni_getproperty", [prop_id])
            if isinstance(pi, dict):
                prop_name = pi.get("name")
                prop_issuer = pi.get("issuer")
                live_supply_str = pi.get("totaltokens")
                live_supply_raw = _parse_omni_amount_raw(live_supply_str, bool(pi.get("divisible", True)))
        except Exception:
            pass

    unit_prefix = "mEUR" if asset_l == "eurc" else ("mXAU" if asset_l in ("paxg", "xaut") else "mUSD")
    synth_report = {
        "schema": RESERVE_REPORT_SCHEMA,
        "network_tag": "signet",
        "property_id": prop_id or 1,
        "token_label": "%s (EVM %s-backed)" % (unit_prefix, asset_l.upper()),
        "backing_model": "evm_%s_backed" % asset_l,
        "l1_freeze_enabled": None,
        "evm_reserve": {
            "chain_id": chain_id,
            "asset": asset_l,
            "token_contract": tok_addr,
            "canonical_token_pinned": True,
            "token_decimals": tok_dec,
            "vault_address": vault_l,
            "vault_kind": "multisig",
            "snapshot_block": None,
            "snapshot_balance_raw": None,
        },
    }
    disc = build_backing_disclosure(synth_report, live_l1_supply_raw=live_supply_raw, evm_check=live_check)
    return 200, {
        "ok": True,
        "property_id": prop_id,
        "property_name": prop_name,
        "property_issuer": prop_issuer,
        "actual_l1_supply": str(live_supply_str) if live_supply_str is not None else None,
        "actual_l1_supply_raw": live_supply_raw,
        "backing_disclosure": disc,
        "evm_reserve": disc["evm_reserve"],
    }


_UINT32_MAX = 0xFFFFFFFF
_UINT32_RE = re.compile(r"\A[1-9][0-9]{0,9}\Z")
_DEX_CACHE_LOCK = threading.Lock()
_DEX_CACHE = {}
_DEX_CACHE_TTL_S = 15.0
_DEX_MAX_ITEMS = 200


def _parse_uint32_id(raw):
    """Parse a positive uint32 decimal string without triggering Python 4300-digit int() DoS."""
    if not isinstance(raw, str) or not _UINT32_RE.fullmatch(raw):
        return None
    val = int(raw)
    if val < 1 or val > _UINT32_MAX:
        return None
    return val


def _is_valid_uint32_int(val):
    return isinstance(val, int) and not isinstance(val, bool) and 1 <= val <= _UINT32_MAX


def _safe_price_key(raw):
    try:
        v = float(raw)
        return v if v >= 0 else float("inf")
    except (TypeError, ValueError):
        return float("inf")


def _disclosures_by_property():
    """Map property_id -> compact Trust & Freeze-Risk summary from operator-pinned disclosures."""
    by_prop = {}
    for _digest, val in load_por_disclosures().items():
        try:
            norm, _, _ = validate_reserve_report_obj(val)
        except Exception:
            continue
        pid = norm.get("property_id")
        if not _is_valid_uint32_int(pid) or pid in by_prop:
            continue
        disc = build_backing_disclosure(norm)
        by_prop[pid] = {
            "backing_model": disc["backing_model"],
            "trust_tier_badge": disc["trust_tier_badge"],
            "upstream_freeze_risk": disc["upstream_freeze_risk"],
            "token_label": disc.get("token_label"),
        }
    return by_prop


def _fetch_dex_props_map():
    props = {}
    raw_props = rpc("mc", "omni_listproperties", [])
    if isinstance(raw_props, list):
        for p in raw_props:
            if not isinstance(p, dict):
                continue
            pid = p.get("propertyid")
            if _is_valid_uint32_int(pid):
                props[pid] = {
                    "propertyid": pid,
                    "name": p.get("name") or ("Property #%d" % pid),
                    "divisible": bool(p.get("divisible", True)),
                    "issuer": p.get("issuer"),
                    "category": p.get("category"),
                    "subcategory": p.get("subcategory"),
                }
    return props


def _enrich_dex_sell(sell, props_map, disc_map):
    pid = sell.get("propertyid")
    pinfo = props_map.get(pid) if isinstance(pid, int) else None
    out = dict(sell)
    out["property_name"] = pinfo["name"] if pinfo else ("Property #%s" % pid)
    out["divisible"] = pinfo["divisible"] if pinfo else True
    out["backing_disclosure"] = disc_map.get(pid) if isinstance(pid, int) else None
    return out


def _get_global_dex_snapshot():
    """Fetch & cache (raw_sells, raw_markets, props_map, disc_map) once per TTL window."""
    cache_key = ("global_snapshot",)
    now_m = time.monotonic()
    with _DEX_CACHE_LOCK:
        cached = _DEX_CACHE.get(cache_key)
        if cached and (now_m - cached[0]) < _DEX_CACHE_TTL_S:
            return cached[1]
    raw_sells = rpc("mc", "omni_getactivedexsells", [])
    raw_markets = rpc("mc", "omni_getactivemarkets", [])
    props_map = _fetch_dex_props_map()
    disc_map = _disclosures_by_property()
    snap = (raw_sells, raw_markets, props_map, disc_map)
    with _DEX_CACHE_LOCK:
        if len(_DEX_CACHE) > 64:
            _DEX_CACHE.clear()
        _DEX_CACHE[cache_key] = (now_m, snap)
    return snap


def dex_orderbook_overview(prop_id=None, address=None):
    """Return active L1 DEx (Token -> BTC) offers and MetaDEx markets from the local Signet node."""
    if prop_id is not None and not _is_valid_uint32_int(prop_id):
        return 400, {"error": "property query parameter must be an integer in 1..=4294967295"}

    try:
        if address:
            raw_sells = rpc("mc", "omni_getactivedexsells", [address])
            _all_sells, raw_markets, props_map, disc_map = _get_global_dex_snapshot()
        else:
            raw_sells, raw_markets, props_map, disc_map = _get_global_dex_snapshot()
    except RpcError as e:
        msg = str(e)
        if address and (getattr(e, "code", None) == -5 or "invalid address" in msg.lower()):
            return 400, {"error": "invalid address query parameter"}
        return 200, {
            "network": "public Bitcoin Signet",
            "available": False,
            "freedex_active": True,
            "metadex_active": True,
            "error": msg[:180],
            "property_filter": prop_id,
            "address_filter": address,
            "dex_btc_count": 0,
            "dex_btc_sells": [],
            "metadex_market_count": 0,
            "metadex_markets": [],
        }
    except Exception as e:
        return 200, {
            "network": "public Bitcoin Signet",
            "available": False,
            "freedex_active": True,
            "metadex_active": True,
            "error": str(e)[:180],
            "property_filter": prop_id,
            "address_filter": address,
            "dex_btc_count": 0,
            "dex_btc_sells": [],
            "metadex_market_count": 0,
            "metadex_markets": [],
        }

    sells = []
    if isinstance(raw_sells, list):
        for s in raw_sells:
            if not isinstance(s, dict):
                continue
            if prop_id is not None and s.get("propertyid") != prop_id:
                continue
            sells.append(_enrich_dex_sell(s, props_map, disc_map))
    sells.sort(key=lambda s: (int(s.get("propertyid") or 0), _safe_price_key(s.get("unitprice"))))
    sells_capped = sells[:_DEX_MAX_ITEMS]

    markets = []
    if isinstance(raw_markets, list):
        for m in raw_markets:
            if not isinstance(m, dict):
                continue
            p_sale = m.get("propertyidforsale")
            p_des = m.get("propertyiddesired")
            if prop_id is not None and prop_id not in (p_sale, p_des):
                continue
            em = dict(m)
            em["for_sale_name"] = props_map[p_sale]["name"] if p_sale in props_map else ("Property #%s" % p_sale)
            em["desired_name"] = props_map[p_des]["name"] if p_des in props_map else ("Property #%s" % p_des)
            em["for_sale_disclosure"] = disc_map.get(p_sale) if isinstance(p_sale, int) else None
            em["desired_disclosure"] = disc_map.get(p_des) if isinstance(p_des, int) else None
            markets.append(em)
    markets_capped = markets[:_DEX_MAX_ITEMS]

    return 200, {
        "network": "public Bitcoin Signet",
        "available": True,
        "freedex_active": True,
        "metadex_active": True,
        "property_filter": prop_id,
        "address_filter": address,
        "dex_btc_count": len(sells),
        "dex_btc_sells": sells_capped,
        "metadex_market_count": len(markets),
        "metadex_markets": markets_capped,
    }


def pair_orderbook(prop_a, prop_b=None):
    """Return MetaDEx orderbook for prop_a (or two-sided prop_a <-> prop_b) plus L1 DEx BTC sells for prop_a."""
    if not _is_valid_uint32_int(prop_a):
        return 400, {"error": "property ID must be an integer in 1..=4294967295"}
    if prop_b is not None:
        if not _is_valid_uint32_int(prop_b):
            return 400, {"error": "counterparty property ID must be an integer in 1..=4294967295"}
        if prop_a == prop_b:
            return 400, {"error": "property IDs must differ for a trading pair"}

    cache_key = ("pair", prop_a, prop_b)
    now_m = time.monotonic()
    with _DEX_CACHE_LOCK:
        cached = _DEX_CACHE.get(cache_key)
        if cached and (now_m - cached[0]) < _DEX_CACHE_TTL_S:
            return cached[1]

    try:
        raw_sells, _raw_markets, props_map, disc_map = _get_global_dex_snapshot()
        if prop_b is not None:
            raw_asks = rpc("mc", "omni_getorderbook", [prop_a, prop_b])
            raw_bids = rpc("mc", "omni_getorderbook", [prop_b, prop_a])
        else:
            raw_asks = rpc("mc", "omni_getorderbook", [prop_a])
            raw_bids = []
    except RpcError as e:
        msg = str(e)
        low = msg.lower()
        code_err = getattr(e, "code", None)
        if "out of range" in low or code_err == -3:
            return 400, {"error": msg[:180]}
        if "does not exist" in low or "not found" in low:
            return 404, {"error": msg[:180]}
        return 200, {
            "network": "public Bitcoin Signet",
            "available": False,
            "property_a": prop_a,
            "property_b": prop_b,
            "error": msg[:180],
            "asks": [],
            "bids": [],
            "dex_btc_sells": [],
        }
    except Exception as e:
        return 200, {
            "network": "public Bitcoin Signet",
            "available": False,
            "property_a": prop_a,
            "property_b": prop_b,
            "error": str(e)[:180],
            "asks": [],
            "bids": [],
            "dex_btc_sells": [],
        }

    asks = raw_asks[:_DEX_MAX_ITEMS] if isinstance(raw_asks, list) else []
    bids = raw_bids[:_DEX_MAX_ITEMS] if isinstance(raw_bids, list) else []
    dex_sells = []
    if isinstance(raw_sells, list):
        for s in raw_sells:
            if isinstance(s, dict) and s.get("propertyid") == prop_a:
                dex_sells.append(_enrich_dex_sell(s, props_map, disc_map))
    dex_sells.sort(key=lambda s: _safe_price_key(s.get("unitprice")))

    res = (200, {
        "network": "public Bitcoin Signet",
        "available": True,
        "property_a": prop_a,
        "property_a_name": props_map[prop_a]["name"] if prop_a in props_map else ("Property #%d" % prop_a),
        "property_a_disclosure": disc_map.get(prop_a),
        "property_b": prop_b,
        "property_b_name": (
            props_map[prop_b]["name"] if prop_b in props_map else ("Property #%d" % prop_b)
        ) if prop_b is not None else None,
        "property_b_disclosure": disc_map.get(prop_b) if prop_b is not None else None,
        "asks": asks,
        "bids": bids,
        "dex_btc_sells": dex_sells[:_DEX_MAX_ITEMS],
    })
    with _DEX_CACHE_LOCK:
        if len(_DEX_CACHE) > 64:
            _DEX_CACHE.clear()
        _DEX_CACHE[cache_key] = (now_m, res)
    return res


def _try_run_issuer_por_verify(att_obj, report_canon_json, mcpr1_hex=None):
    """Optionally verify dual BIP-340 Schnorr sigs via SIGNET_ISSUER_BIN (shell=False, 0600 files)."""
    issuer_bin = os.environ.get("SIGNET_ISSUER_BIN", "").strip()
    if not issuer_bin or not os.path.isfile(issuer_bin) or not os.access(issuer_bin, os.X_OK):
        return None, "SIGNET_ISSUER_BIN not configured; run `mastercoin-issuer por-verify` locally to verify dual BIP-340 signatures"
    try:
        ipub = str(att_obj["issuer_pubkey"])
        apub = str(att_obj["auditor_pubkey"])
        net = str(att_obj["network_tag"])
        with tempfile.TemporaryDirectory(prefix="mc-por-verify-") as td:
            os.chmod(td, 0o700)
            ap = os.path.join(td, "att.json")
            rp = os.path.join(td, "rep.json")
            with open(ap, "w", encoding="utf-8") as f:
                os.chmod(ap, 0o600)
                f.write(json.dumps(att_obj, separators=(",", ":"), ensure_ascii=True))
            with open(rp, "w", encoding="utf-8") as f:
                os.chmod(rp, 0o600)
                f.write(report_canon_json)
            cmd = [
                issuer_bin, "por-verify",
                "--issuer-pubkey", ipub,
                "--auditor-pubkey", apub,
                "--network-tag", net,
                "--attestation-file", ap,
                "--report-file", rp,
            ]
            if mcpr1_hex and re.match(r"^[0-9a-f]{144}$", mcpr1_hex):
                cmd.extend(["--mcpr1-hex", mcpr1_hex])
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
            if proc.returncode == 0:
                return True, None
            return False, (proc.stderr or proc.stdout or "por-verify failed").strip()[:160]
    except Exception as exc:
        return False, str(exc)[:140]


def inspect_por_disclosure(body_obj):
    """Validate pasted reserve_report.json + optional por_attestation.json + optional Signet txid."""
    if not isinstance(body_obj, dict):
        return 400, {"ok": False, "error": "request body must be a JSON object"}

    raw_rep_str = body_obj.get("reserve_report_json")
    rep_obj = body_obj.get("reserve_report")
    if isinstance(raw_rep_str, str) and raw_rep_str.strip():
        try:
            rep_parsed = json.loads(raw_rep_str)
        except Exception:
            return 400, {"ok": False, "error": "reserve_report_json is not valid JSON"}
        try:
            rep_norm, rep_canon, rep_sha = validate_reserve_report_obj(rep_parsed)
        except ValueError as exc:
            return 400, {"ok": False, "error": str(exc)}
        if raw_rep_str != rep_canon:
            return 400, {"ok": False, "error": "reserve_report_json must be in exact canonical JSON form (matching mastercoin-issuer reserve-report --out)"}
    elif isinstance(rep_obj, dict):
        try:
            rep_norm, rep_canon, rep_sha = validate_reserve_report_obj(rep_obj)
        except ValueError as exc:
            return 400, {"ok": False, "error": str(exc)}
    else:
        return 400, {"ok": False, "error": "reserve_report_json (or reserve_report) is required"}

    att = body_obj.get("attestation")
    if isinstance(att, str) and att.strip():
        try:
            att = json.loads(att)
        except Exception:
            return 400, {"ok": False, "error": "attestation is not valid JSON"}
    txid = str(body_obj.get("txid") or "").strip().lower()
    if txid and not TXID_RE.match(txid):
        return 400, {"ok": False, "error": "txid must be 64 hex characters"}

    warnings = []
    report_sha_matches = None
    mcpr1_hex = None
    dual_sig_verified = None
    tx_digest_matches = None

    if att is not None:
        if not isinstance(att, dict):
            return 400, {"ok": False, "error": "attestation must be a JSON object"}
        att_rep_sha = str(att.get("report_sha256") or "").lower()
        if not TXID_RE.match(att_rep_sha):
            return 400, {"ok": False, "error": "attestation.report_sha256 must be 64 lowercase hex chars"}
        report_sha_matches = (att_rep_sha == rep_sha)
        if not report_sha_matches:
            warnings.append("SHA-256 of reserve_report.json (%s...) does NOT match attestation.report_sha256 (%s...)" % (rep_sha[:12], att_rep_sha[:12]))
        if att.get("property_id") != rep_norm["property_id"]:
            warnings.append("attestation.property_id does not match reserve_report.property_id")
            report_sha_matches = False
        if att.get("network_tag") != rep_norm["network_tag"]:
            warnings.append("attestation.network_tag does not match reserve_report.network_tag")
            report_sha_matches = False
        if isinstance(att.get("mcpr1_anchor_hex"), str) and re.match(r"^[0-9a-f]{144}$", att["mcpr1_anchor_hex"]):
            mcpr1_hex = att["mcpr1_anchor_hex"]
        if report_sha_matches:
            dual_sig_verified, verify_note = _try_run_issuer_por_verify(att, rep_canon, mcpr1_hex=mcpr1_hex)
            if verify_note:
                warnings.append(verify_note)
        else:
            dual_sig_verified = False

    if txid:
        txr = tx_report(txid)
        if txr is None:
            warnings.append("txid not found on local public Signet node")
            tx_digest_matches = False
        else:
            tx_mcpr1 = ((txr.get("mastercoin") or {}).get("decoded_payload") or {}).get("mcpr1")
            if not tx_mcpr1:
                warnings.append("Signet transaction does not contain an MCPR1 anchor")
                tx_digest_matches = False
            elif att is not None:
                tx_digest_matches = (tx_mcpr1.get("attestation_digest") == str(att.get("attestation_digest") or "").lower())
                if not tx_digest_matches:
                    warnings.append("On-chain MCPR1 attestation_digest does NOT match supplied attestation")

    live_supply_raw = None
    live_supply_str = None
    if rep_norm["network_tag"] == "signet":
        try:
            pi = rpc("mc", "omni_getproperty", [rep_norm["property_id"]])
            if isinstance(pi, dict):
                live_supply_str = pi.get("totaltokens")
                live_supply_raw = _parse_omni_amount_raw(live_supply_str, bool(pi.get("divisible", True)))
        except Exception:
            pass

    evm_check = None
    if isinstance(rep_norm.get("evm_reserve"), dict):
        ptr = rep_norm["evm_reserve"]
        evm_check = fetch_evm_erc20_balance(
            ptr["chain_id"], ptr["token_contract"], ptr["vault_address"], decimals=ptr["token_decimals"]
        )
        if evm_check.get("ok") and live_supply_raw is not None and evm_check["willets"] < live_supply_raw:
            warnings.append(
                "Live EVM vault balance (%s) < live Mastercoin L1 supply (%s)"
                % (evm_check["formatted"], live_supply_str)
            )

    disc = build_backing_disclosure(rep_norm, live_l1_supply_raw=live_supply_raw, evm_check=evm_check)
    cli_cmd = (
        "mastercoin-issuer por-verify --issuer-pubkey <ISSUER_XONLY> --auditor-pubkey <AUDITOR_XONLY> "
        "--network-tag %s --attestation-file por_attestation.json --report-file reserve_report.json"
        % rep_norm["network_tag"]
    )
    return 200, {
        "ok": (report_sha_matches is not False and tx_digest_matches is not False and dual_sig_verified is not False),
        "report_sha256": rep_sha,
        "report_sha_matches": report_sha_matches,
        "dual_sig_verified": dual_sig_verified,
        "tx_digest_matches": tx_digest_matches,
        "actual_l1_supply": str(live_supply_str) if live_supply_str is not None else None,
        "actual_l1_supply_raw": live_supply_raw,
        "backing_disclosure": disc,
        "verify_cli_command": cli_cmd,
        "warnings": warnings,
    }


def verify_mcpr1_on_node(por, tx, mc, sender_addr, now_unix=None):
    """Cross-verify an MCPR1 Type 200 L1 digest commitment against live Mastercoin Core state:
      1. Confirmed & consensus-valid on local Signet node
      2. Unexpired (`expiry_unix >= max(blocktime, now)`)
      3. `sender_addr == omni_getproperty(prop)['issuer']` (blocks 3rd-party Type 200 spoofing!)
      4. `l1_circulating_raw >= actual_totaltokens_raw` and `offchain_reserves_raw >= actual_totaltokens_raw`
         (blocks issuers who mint extra L1 tokens not covered by the anchor!).
      5. If a pinned `mcpr1_reserve_report_v1` disclosure exists for `attestation_digest`,
         binds it to `report_sha256` (when attestation present) and fails closed if a live EVM
         vault balance is strictly below live Mastercoin L1 `totaltokens`.
    Note: `solvency_verified` remains False on bare L1 anchors because the dual BIP-340
    auditor signature lives in off-chain `por_attestation.json` (verified via `mastercoin-issuer por-verify`)."""
    now_ts = int(now_unix if now_unix is not None else time.time())
    blocktime = int(tx.get("blocktime") or 0)
    ref_ts = max(blocktime, now_ts)
    conf = int(tx.get("confirmations") or 0)
    omni = mc.get("omni_gettransaction")
    omni_valid = (
        omni.get("valid")
        if isinstance(omni, dict) and isinstance(omni.get("valid"), bool)
        else mc.get("consensus_valid")
    )

    warnings = []
    expired = por["expiry_unix"] < ref_ts
    if conf <= 0:
        warnings.append("Unconfirmed (0-conf mempool transaction)")
    if omni_valid is False:
        warnings.append("Rejected by Mastercoin Core L1 consensus")
    if expired:
        warnings.append("MCPR1 anchor expired at unix %d" % por["expiry_unix"])

    resolved_sender = (omni.get("sendingaddress") if isinstance(omni, dict) else None) or sender_addr
    por["sender_address"] = resolved_sender
    por["expired"] = expired

    prop_info = None
    try:
        prop_info = rpc("mc", "omni_getproperty", [por["property"]])
    except Exception as e:
        warnings.append("Could not query omni_getproperty(%s): %s" % (por["property"], str(getattr(e, "msg", e))[:80]))

    issuer_authorized = None
    supply_covered = None
    actual_raw = None
    actual_str = None
    if isinstance(prop_info, dict):
        issuer_addr = prop_info.get("issuer")
        por["issuer_address"] = issuer_addr
        por["property_name"] = prop_info.get("name")
        if resolved_sender and issuer_addr:
            issuer_authorized = (resolved_sender == issuer_addr)
            if not issuer_authorized:
                warnings.append("Unauthorized sender %s != property issuer %s" % (resolved_sender, issuer_addr))
        else:
            warnings.append("Sender address could not be verified against property issuer")

        actual_str = prop_info.get("totaltokens")
        divisible = bool(prop_info.get("divisible", True))
        actual_raw = _parse_omni_amount_raw(actual_str, divisible)
        if actual_str is not None:
            por["actual_l1_supply"] = str(actual_str)
        if actual_raw is not None:
            por["actual_l1_supply_raw"] = actual_raw
            supply_covered = (
                por["l1_circulating_raw"] >= actual_raw
                and por["offchain_reserves_raw"] >= actual_raw
            )
            if not supply_covered:
                warnings.append(
                    "Claimed L1 supply (%s) or reserves (%s) < live L1 totaltokens (%s)"
                    % (por["l1_circulating"], por["offchain_reserves"], actual_str)
                )

    # Optional pinned disclosure report lookup (never suppresses risk disclosure!)
    rep_norm = None
    evm_check = None
    evm_supply_covered = None
    disclosures = load_por_disclosures()
    entry = disclosures.get(str(por.get("attestation_digest") or "").lower())
    if isinstance(entry, dict):
        raw_rep = entry.get("reserve_report_json")
        raw_rep_obj = entry.get("reserve_report")
        try:
            if isinstance(raw_rep, str):
                rep_norm, rep_canon, rep_sha = validate_reserve_report_obj(json.loads(raw_rep))
                if raw_rep != rep_canon:
                    raise ValueError("pinned reserve_report_json is non-canonical")
            elif isinstance(raw_rep_obj, dict):
                rep_norm, _, rep_sha = validate_reserve_report_obj(raw_rep_obj)
            else:
                raise ValueError("pinned disclosure missing reserve_report_json")
            att_entry = entry.get("attestation")
            if isinstance(att_entry, dict):
                expected_sha = str(att_entry.get("report_sha256") or "").lower()
                if expected_sha != rep_sha:
                    raise ValueError("pinned reserve report SHA-256 != attestation.report_sha256")
            if isinstance(rep_norm.get("evm_reserve"), dict):
                ptr = rep_norm["evm_reserve"]
                evm_check = fetch_evm_erc20_balance(
                    ptr["chain_id"], ptr["token_contract"], ptr["vault_address"], decimals=ptr["token_decimals"]
                )
                if evm_check.get("ok") and actual_raw is not None:
                    evm_supply_covered = evm_check["willets"] >= actual_raw
                    if not evm_supply_covered:
                        warnings.append(
                            "Live EVM vault balance (%s) < live Mastercoin L1 supply (%s)"
                            % (evm_check["formatted"], actual_str)
                        )
        except Exception as exc:
            rep_norm = None
            evm_supply_covered = False
            warnings.append("Invalid pinned reserve disclosure: %s" % str(exc)[:100])

    por["backing_disclosure"] = build_backing_disclosure(
        rep_norm, live_l1_supply_raw=actual_raw, evm_check=evm_check
    )
    por["evm_supply_covered"] = evm_supply_covered
    por["issuer_authorized"] = issuer_authorized
    por["supply_covered"] = supply_covered
    l1_ok = bool(
        conf > 0
        and omni_valid is not False
        and not expired
        and issuer_authorized is True
        and supply_covered is True
        and evm_supply_covered is not False
    )
    por["l1_anchor_verified"] = l1_ok
    por["solvency_verified"] = False
    por["auditor_quorum_verified"] = False
    if l1_ok:
        por["verification_status"] = "issuer_anchored_l1_supply_verified"
        warnings.append("Off-chain dual-signed auditor attestation must still be verified via `mastercoin-issuer por-verify`")
    elif issuer_authorized is False or supply_covered is False or evm_supply_covered is False or expired or omni_valid is False:
        por["verification_status"] = "rejected_or_spoofed"
    else:
        por["verification_status"] = "unverified"
    por["verification_warnings"] = warnings
    return por

def tx_report(txid):
    txid = txid.lower()
    tx, source = locate_tx(txid)
    if tx is None:
        return None
    tip = btc_tip()
    conf = tx.get("confirmations", 0)
    rep = {
        "txid": tx["txid"],
        "wtxid": tx.get("hash"),
        "network": "public Bitcoin Signet",
        "verified_against": "local Bitcoin Core 29 public Signet node on signet.mastercoin.org host",
        "source": source,
        "blockhash": tx.get("blockhash"),
        "confirmations": conf,
        "blocktime": tx.get("blocktime"),
        "tip_height": tip,
        "version": tx["version"],
        "locktime": tx["locktime"],
        "size": tx["size"],
        "vsize": tx["vsize"],
        "weight": tx["weight"],
        "inputs": [],
        "outputs": [],
    }
    if tx.get("blockhash") and conf > 0:
        rep["block_height"] = tip - conf + 1
    fee_in = 0
    all_inputs_valued = True
    for i, vin in enumerate(tx["vin"]):
        if "coinbase" in vin:
            all_inputs_valued = False
            rep["inputs"].append({"coinbase": True})
            continue
        prev = vin.get("prevout") or {}
        if not prev and i < 8:
            resolved = _resolve_local_prevout(vin["txid"], vin["vout"])
            if resolved:
                prev = resolved
                vin["prevout"] = resolved
        val = prev.get("value")
        if val is not None:
            fee_in += round(val * 1e8)
        else:
            all_inputs_valued = False
        w = vin.get("txinwitness", [])
        spk = prev.get("scriptPubKey") or {}
        rep["inputs"].append({
            "n": i, "txid": vin["txid"], "vout": vin["vout"],
            "address": prev.get("address") or spk.get("address"),
            "type": prev.get("type") or spk.get("type"),
            "value_sats": round(val * 1e8) if val is not None else None,
            "sequence": vin.get("sequence"),
            "scriptsig": (vin.get("scriptSig") or {}).get("hex", ""),
            "witness_items": len(w),
            "witness_item_bytes": [len(x) // 2 for x in w],
        })
    fee_out = 0
    for n, o in enumerate(tx["vout"]):
        fee_out += round(o["value"] * 1e8)
        rep["outputs"].append({
            "n": n, "value_sats": round(o["value"] * 1e8),
            "type": o["scriptPubKey"].get("type"),
            "address": o["scriptPubKey"].get("address"),
            "scriptpubkey": o["scriptPubKey"]["hex"],
        })
    if fee_in and all_inputs_valued:
        rep["fee_sats"] = fee_in - fee_out
    # script-level analysis
    rep["input_script_analysis"] = analyze_inputs(tx)
    rep["output_script_analysis"] = analyze_outputs(tx)
    # Mastercoin layer
    decoded = mc_decode(txid)
    carriers = [a for a in rep["input_script_analysis"] if a.get("mcpt_carrier")]
    # Consensus skips Class C OP_RETURN parsing on MCPT shielded carrier transactions
    mc = {"omni_class_c_payloads": [] if carriers else find_omni_payloads(tx)}
    if carriers:
        c = dict(carriers[0]["mcpt_carrier"])
        omni_mcpt = decoded.get("omni_gettransaction")
        ev = mcpt_events().get(tx["txid"], [])
        applied = [e for e in ev if e.get("applied")]
        refused = [e for e in ev if not e.get("applied")]
        if isinstance(omni_mcpt, dict) and omni_mcpt.get("valid") is True:
            c["consensus_verdict"] = "valid: applied by Mastercoin Core #767 consensus"
        elif isinstance(omni_mcpt, dict) and omni_mcpt.get("valid") is False:
            reason = omni_mcpt.get("invalidreason")
            c["consensus_verdict"] = "invalid/refused by Mastercoin Core #767 consensus" + (": %s" % reason if reason else "")
        elif applied:
            c["consensus_verdict"] = "valid: applied by Mastercoin Core #767 consensus"
            c["consensus_record"] = applied[-1]["message"]
        elif refused:
            c["consensus_verdict"] = "invalid/refused by Mastercoin Core #767 consensus"
            c["consensus_record"] = refused[-1]["message"]
        else:
            ms = mc_status()
            if ms.get("available") and rep.get("block_height") and ms.get("blocks", 0) < rep["block_height"]:
                c["consensus_verdict"] = "pending: local Mastercoin Core #767 node is still syncing"
            else:
                c["consensus_verdict"] = "no consensus record found in Mastercoin Core #767 log"
        mc["shielded_mcpt_carrier"] = c
    if not carriers and mc["omni_class_c_payloads"]:
        payload_hex = (decoded.get("omni_payload") or {}).get("payload") or mc["omni_class_c_payloads"][0]["payload"]
        decoded.update(decode_class_c(
            payload_hex,
            omni_tx=decoded.get("omni_gettransaction"),
        ))
    mc.update(decoded)
    dp = mc.get("decoded_payload") or {}
    if not carriers and "omni_getpeginfo" not in mc and (dp.get("peg") or dp.get("peg_operation")):
        peg_pid = dp.get("property")
        peg_info = _fetch_peg_info(peg_pid)
        if peg_info is not None:
            mc["omni_getpeginfo"] = peg_info
            mc["omni_getpegstatus"] = peg_info
    ms = mc_status()
    mc["mastercoin_core_status"] = ms
    if "omni_gettransaction" not in mc and mc["omni_class_c_payloads"]:
        rec = recordtx_lookup(txid)
        if rec is not None:
            mc["consensus_valid"] = rec
    if not carriers and dp.get("mcpr1"):
        vin0_addr = rep["inputs"][0].get("address") if rep["inputs"] and not rep["inputs"][0].get("coinbase") else None
        verify_mcpr1_on_node(dp["mcpr1"], tx, mc, vin0_addr)
    if not mc["omni_class_c_payloads"] and not carriers and "omni_gettransaction" not in mc:
        mc["summary"] = "No Mastercoin-layer payload detected (plain Bitcoin Signet transaction)"
    elif carriers:
        c = mc["shielded_mcpt_carrier"]
        mc["summary"] = "#767 shielded %s carrier (property %s, delta %s): %s" % (
            c.get("mode_name"), c.get("property"), c.get("delta"), c.get("consensus_verdict"))
    elif dp.get("mcpr1"):
        por = dp["mcpr1"]
        status_tag = (
            "issuer & L1 supply verified"
            if por.get("l1_anchor_verified")
            else ("REJECTED/UNVERIFIED (%s)" % (por.get("verification_warnings") or ["unverified"])[0])
        )
        mc["summary"] = "Mastercoin Proof-of-Reserve Anchor (MCPR1), property #%s, epoch %s, claimed reserves %s / circulating %s (%s bps) — %s" % (
            por["property"], por["epoch"], por["offchain_reserves"], por["l1_circulating"], por["reserve_ratio_bps"], status_tag)
    elif "omni_gettransaction" in mc:
        mc["summary"] = _format_omni_summary(mc["omni_gettransaction"])
    elif dp:
        mc["summary"] = _format_decoded_payload_summary(dp, consensus_valid=mc.get("consensus_valid"))
    else:
        mc["summary"] = "Mastercoin OP_RETURN payload present"
    rep["mastercoin"] = mc
    pq = [a for a in rep["input_script_analysis"] if a.get("pqsb_candidate")]
    if pq:
        rep["pqsb"] = {"detected": True, "detail": pq}
    rep["cross_check"] = "https://mempool.space/signet/tx/" + tx["txid"]
    return rep

def address_report(addr):
    try:
        stats = mempool_get("/address/" + addr)
    except urllib.error.HTTPError as e:
        if e.code == 400:
            return None  # upstream rejects the string: not a valid public Signet address
        raise
    if stats is None:
        return None
    try:
        valid = rpc("btc", "validateaddress", [addr]).get("isvalid", False)
    except Exception:
        valid = None
    if valid is False:
        return None
    txs = mempool_get("/address/%s/txs" % addr) or []
    utxos = mempool_get("/address/%s/utxo" % addr) or []
    tip = btc_tip()
    cs = stats.get("chain_stats", {})
    ms = stats.get("mempool_stats", {})
    rep = {
        "address": addr,
        "network": "public Bitcoin Signet",
        "tip_height": tip,
        "balance_sats": cs.get("funded_txo_sum", 0) - cs.get("spent_txo_sum", 0),
        "received_sats": cs.get("funded_txo_sum", 0),
        "spent_sats": cs.get("spent_txo_sum", 0),
        "tx_count": cs.get("tx_count", 0),
        "mempool_tx_count": ms.get("tx_count", 0),
        "history_source": "mempool.space/signet/api (address index); each confirmed tx's block is checked against the local public Signet node",
        "utxos": [],
        "transactions": [],
    }
    for u in utxos:
        item = {"txid": u["txid"], "vout": u["vout"], "value_sats": u["value"], "status": u.get("status")}
        try:
            o = rpc("btc", "gettxout", [u["txid"], u["vout"]])
            item["unspent_on_local_node"] = o is not None
            if o:
                item["scriptpubkey_type"] = o["scriptPubKey"].get("type")
        except Exception:
            pass
        rep["utxos"].append(item)
    for t in txs[:50]:
        st = t.get("status", {})
        item = {"txid": t["txid"], "confirmed": st.get("confirmed", False), "block_height": st.get("block_height")}
        if st.get("confirmed"):
            try:
                hdr = rpc("btc", "getblockheader", [st["block_hash"]])
                item["block_on_local_node"] = hdr.get("confirmations", 0) > 0
            except Exception:
                item["block_on_local_node"] = False
        # role (guard against coinbase inputs where Esplora sets "prevout": null)
        recv = sum(o["value"] for o in t["vout"] if o.get("scriptpubkey_address") == addr)
        spent = sum((i.get("prevout") or {}).get("value", 0) for i in t["vin"] if (i.get("prevout") or {}).get("scriptpubkey_address") == addr)
        item["received_sats"] = recv
        item["spent_sats"] = spent
        sp = []
        for i in t["vin"]:
            if (i.get("prevout") or {}).get("scriptpubkey_address") == addr:
                w = i.get("witness", [])
                if w and len(w[-1]) // 2 >= 1000:
                    sp.append("large witness script (%d bytes)" % (len(w[-1]) // 2))
        for o in t["vout"]:
            if o.get("scriptpubkey_address") == addr and o.get("scriptpubkey_type") in ("p2sh", "v0_p2wsh"):
                sp.append("script-hash output (%s)" % o.get("scriptpubkey_type"))
        if sp:
            item["script_notes"] = sp
        item["cross_check"] = "https://mempool.space/signet/tx/" + t["txid"]
        rep["transactions"].append(item)
    # Mastercoin balances
    try:
        bals = rpc("mc", "omni_getallbalancesforaddress", [addr])
        rep["mastercoin_balances"] = bals
    except Exception as e:
        rep["mastercoin_balances_note"] = "unavailable: %s" % str(getattr(e, "msg", e))[:120]
    try:
        hist = rpc("mc", "omni_getaddresstxhistory", [addr, 50])
        rep["mastercoin_tx_history"] = hist
    except Exception:
        pass
    rep["cross_check"] = "https://mempool.space/signet/address/" + addr
    return rep

def verify_report(txid):
    rep = tx_report(txid)
    if rep is None:
        return None
    v = {
        "txid": rep["txid"],
        "network": rep["network"],
        "found_on_local_public_signet_node": True,
        "confirmed": rep["confirmations"] > 0,
        "confirmations": rep["confirmations"],
        "block_height": rep.get("block_height"),
        "blockhash": rep.get("blockhash"),
        "tip_height": rep["tip_height"],
        "mastercoin_summary": rep["mastercoin"].get("summary"),
        "cross_check": rep["cross_check"],
    }
    if "shielded_mcpt_carrier" in rep["mastercoin"]:
        c = rep["mastercoin"]["shielded_mcpt_carrier"]
        v["shielded"] = {k: c.get(k) for k in ("mode_name", "property", "delta", "network", "canonical", "consensus_verdict")}
    if "omni_gettransaction" in rep["mastercoin"]:
        o = rep["mastercoin"]["omni_gettransaction"]
        mt = {k: o.get(k) for k in ("type", "propertyid", "amount", "valid", "sendingaddress", "referenceaddress")}
        if mt.get("valid") is None:
            derived = _omni_valid(o)
            if derived is not None:
                mt["valid"] = derived
        v["mastercoin_tx"] = mt
    dp = rep["mastercoin"].get("decoded_payload") or {}
    if dp.get("mcpr1"):
        v["proof_of_reserve_mcpr1"] = dp["mcpr1"]
    if dp.get("peg") or dp.get("peg_operation"):
        v["peg_payload"] = dp
    if "omni_getpeginfo" in rep["mastercoin"]:
        v["peg_status"] = rep["mastercoin"]["omni_getpeginfo"]
    elif "omni_getpegstatus" in rep["mastercoin"]:
        v["peg_status"] = rep["mastercoin"]["omni_getpegstatus"]
    if "consensus_valid" in rep["mastercoin"]:
        v["mastercoin_consensus_valid"] = rep["mastercoin"]["consensus_valid"]
    if rep.get("pqsb"):
        v["pqsb_segwit_spend_detected"] = True
        v["pqsb_detail"] = [{k: d.get(k) for k in ("input", "spend_type", "witness_script_bytes", "witness_script_sha256", "stack_items_before_script", "witness_bytes")} for d in rep["pqsb"]["detail"]]
    return v

def load_featured_musd():
    """Load optional confirmed Signet mUSD / MCPR1 featured transactions from disk."""
    path = os.environ.get("SIGNET_FEATURED_MUSD_JSON", STATE_DIR + "/featured-musd.json")
    try:
        st = os.stat(path)
        if st.st_size <= 0 or st.st_size > 65536:
            return []
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
    except Exception:
        return []
    items = raw.get("musd", raw) if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        return []
    clean = []
    for entry in items[:16]:
        if not isinstance(entry, dict):
            continue
        txid = str(entry.get("txid", "")).strip().lower()
        label = str(entry.get("label", "")).strip()[:160]
        if not TXID_RE.match(txid) or not label:
            continue
        rec = {"label": label, "txid": txid}
        blk = entry.get("block")
        if isinstance(blk, int) and not isinstance(blk, bool) and blk >= 0:
            rec["block"] = blk
        clean.append(rec)
    return clean

def summary():
    feat = dict(FEATURED)
    musd = load_featured_musd()
    if musd:
        feat["musd"] = musd
    out = {"network": "public Bitcoin Signet", "featured": feat}
    try:
        out["tip_height"] = btc_tip()
        out["tip_hash"] = rpc("btc", "getbestblockhash")
    except Exception as e:
        out["tip_error"] = str(e)[:120]
    out["mastercoin_core"] = mc_status()
    out["shielded_pool"] = shielded_pool_summary()
    return out

# ---------------------------------------------------------------- faucet
_faucet_lock = threading.Lock()
_refill_addr_cache = None

def faucet_refill_address():
    global _refill_addr_cache
    explicit = (FAUCET_REFILL_ADDRESS or os.environ.get("SIGNET_FAUCET_REFILL_ADDRESS", "")).strip()
    if explicit:
        if ADDR_RE.match(explicit) and not explicit.lower().startswith(("bc1", "mc1")) and explicit[:1] not in ("1", "3"):
            return explicit
    with _faucet_lock:
        if _refill_addr_cache:
            return _refill_addr_cache
        try:
            addrs = rpc("btc", "getaddressesbylabel", [FAUCET_REFILL_LABEL], wallet=FAUCET_WALLET)
            if isinstance(addrs, dict) and addrs:
                _refill_addr_cache = sorted(addrs.keys())[0]
                return _refill_addr_cache
        except RpcError:
            try:
                addr = rpc("btc", "getnewaddress", [FAUCET_REFILL_LABEL, "bech32"], wallet=FAUCET_WALLET)
                if isinstance(addr, str) and ADDR_RE.match(addr):
                    _refill_addr_cache = addr
                    return _refill_addr_cache
            except Exception:
                return None
        except Exception:
            return None
    return None

def faucet_state():
    try:
        with open(FAUCET_STATE) as f:
            return json.load(f)
    except Exception:
        return {"claims": []}

def save_faucet_state(s):
    tmp = FAUCET_STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(s, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, FAUCET_STATE)

def faucet_balance_sats():
    b = rpc("btc", "getbalances", [], wallet=FAUCET_WALLET)
    return round(b["mine"]["trusted"] * 1e8)

def faucet_status():
    now = time.time()
    s = faucet_state()
    recent = [c for c in s["claims"] if now - c["t"] < WINDOW_S]
    try:
        bal = faucet_balance_sats()
        ok = True
    except Exception:
        bal, ok = None, False
    sent = sum(c["sats"] for c in recent if c.get("ok"))
    return {
        "network": "public Bitcoin Signet (coins have no value)",
        "available": ok and bal is not None and bal >= DRIP_SATS + MIN_RESERVE_SATS and sent + DRIP_SATS <= DAILY_CAP_SATS,
        "wallet_balance_sats": bal,
        "drip_sats": DRIP_SATS,
        "limit": "one claim per address and per IP per 24h",
        "daily_cap_sats": DAILY_CAP_SATS,
        "sent_last_24h_sats": sent,
        "refill_address": faucet_refill_address(),
    }

def is_signet_address(addr):
    if not ADDR_RE.match(addr or ""):
        return False, "invalid address format"
    if addr.lower().startswith(("bc1", "mc1")) or addr[:1] in ("1", "3"):
        return False, "mainnet addresses are not accepted; this faucet is Signet only"
    try:
        v = rpc("btc", "validateaddress", [addr])
    except Exception:
        return False, "could not validate address"
    if not v.get("isvalid"):
        return False, "not a valid Signet address"
    return True, ""

def faucet_claim(addr, ip):
    ok, why = is_signet_address(addr)
    if not ok:
        return 400, {"ok": False, "error": why}
    norm_addr = addr.lower() if addr.lower().startswith("tb1") else addr
    with _faucet_lock:
        now = time.time()
        s = faucet_state()
        s["claims"] = [c for c in s["claims"] if now - c["t"] < 7 * WINDOW_S]
        recent = [c for c in s["claims"] if now - c["t"] < WINDOW_S and c.get("ok")]
        if any((c["address"].lower() if c["address"].lower().startswith("tb1") else c["address"]) == norm_addr for c in recent):
            return 429, {"ok": False, "error": "this address already claimed in the last 24h"}
        if any(c["ip"] == ip for c in recent):
            return 429, {"ok": False, "error": "this IP already claimed in the last 24h"}
        if sum(c["sats"] for c in recent) + DRIP_SATS > DAILY_CAP_SATS:
            return 503, {"ok": False, "error": "daily faucet cap reached; try again later", "status": faucet_status()}
        try:
            bal = faucet_balance_sats()
        except Exception:
            return 503, {"ok": False, "error": "faucet wallet unavailable"}
        if bal < DRIP_SATS + MIN_RESERVE_SATS:
            return 503, {"ok": False, "error": "faucet is low on Signet sats", "status": faucet_status()}
        try:
            txid = rpc("btc", "sendtoaddress", [norm_addr, "%.8f" % (DRIP_SATS / 1e8)], wallet=FAUCET_WALLET, timeout=60)
        except RpcError as e:
            return 500, {"ok": False, "error": "send failed: %s" % e.msg}
        s["claims"].append({"t": now, "address": norm_addr, "ip": ip, "sats": DRIP_SATS, "txid": txid, "ok": True})
        save_faucet_state(s)
        return 200, {"ok": True, "txid": txid, "amount_sats": DRIP_SATS, "address": norm_addr,
                     "explorer": "https://signet.mastercoin.org/#/tx/" + txid,
                     "cross_check": "https://mempool.space/signet/tx/" + txid}

# ---------------------------------------------------------------- HTTP
def json_bytes(o):
    return json.dumps(o, indent=2).encode()

class ApiHandler(BaseHTTPRequestHandler):
    server_version = "MastercoinSignetVerifier/1.0"
    role = "api"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="application/json", extra=None):
        if isinstance(body, (dict, list)):
            body = json_bytes(body)
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_OPTIONS(self):
        self._send(204, b"", extra={"Access-Control-Allow-Methods": "GET, POST, OPTIONS", "Access-Control-Allow-Headers": "Content-Type"})

    def do_POST(self):
        u = urlparse(self.path)
        p = u.path.rstrip("/") or "/"
        try:
            if self.role == "faucet":
                return self.faucet_post()
            if self.role == "api" and p == "/por/inspect":
                return self.por_inspect_post()
            self._send(405, {"error": "read-only API (only POST /por/inspect is accepted)"})
        except Exception:
            self._send(500, {"ok": False, "error": "internal error"})

    def por_inspect_post(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._send(400, {"ok": False, "error": "invalid Content-Length"})
        if n < 0:
            return self._send(400, {"ok": False, "error": "invalid Content-Length"})
        if n > 16384:
            return self._send(413, {"ok": False, "error": "request body exceeds 16 KiB limit"})
        raw = self.rfile.read(n) if n else b""
        try:
            body_obj = json.loads(raw.decode("utf-8"))
        except Exception:
            return self._send(400, {"ok": False, "error": "request body must be valid UTF-8 JSON"})
        code, res = inspect_por_disclosure(body_obj)
        return self._send(code, res)

    def do_GET(self):
        u = urlparse(self.path)
        p = u.path.rstrip("/") or "/"
        try:
            if self.role == "ui":
                return self.ui_get(p, u)
            if self.role == "faucet":
                return self.faucet_get(p)
            return self.api_get(p, u)
        except Exception as e:
            self._send(500, {"error": "internal error", "detail": str(e)[:200]})

    def api_get(self, p, u=None):
        if p == "/":
            return self._send(200, {
                "name": "Mastercoin Public Signet API (read-only)",
                "network": "public Bitcoin Signet",
                "endpoints": ["/blocks/tip/height", "/blocks/tip/hash", "/tx/<txid>", "/address/<addr>", "/verify/<txid>", "/evm-reserve/<chain_id>/<asset>/<vault>", "/por/inspect (POST)", "/dex", "/orderbook/<prop_a>[/<prop_b>]", "/summary", "/health"],
                "ui": "https://signet.mastercoin.org/",
            })
        if p == "/dex":
            prop_id = None
            addr = None
            if u is not None:
                qs = parse_qs(u.query or "")
                raw_prop = (qs.get("property") or [""])[0]
                if raw_prop:
                    prop_id = _parse_uint32_id(raw_prop)
                    if prop_id is None:
                        return self._send(400, {"error": "property query parameter must be an integer in 1..=4294967295"})
                raw_addr = (qs.get("address") or [""])[0]
                if raw_addr:
                    if not ADDR_RE.fullmatch(raw_addr):
                        return self._send(400, {"error": "invalid address query parameter"})
                    addr = raw_addr
            code, res = dex_orderbook_overview(prop_id=prop_id, address=addr)
            return self._send(code, res)
        m = re.fullmatch(r"/orderbook/([^/]+)(?:/([^/]+))?", p)
        if m:
            prop_a = _parse_uint32_id(m.group(1))
            if prop_a is None:
                return self._send(400, {"error": "property ID must be an integer in 1..=4294967295"})
            prop_b = None
            if m.group(2) is not None:
                prop_b = _parse_uint32_id(m.group(2))
                if prop_b is None:
                    return self._send(400, {"error": "counterparty property ID must be an integer in 1..=4294967295"})
            code, res = pair_orderbook(prop_a, prop_b)
            return self._send(code, res)
        m = re.fullmatch(r"/evm-reserve/([^/]+)/([^/]+)/([^/]+)", p)
        if m:
            cid = _parse_uint32_id(m.group(1))
            if cid is None:
                return self._send(400, {"error": "chain_id must be a valid positive integer"})
            asset = m.group(2)
            vault = m.group(3)
            prop_id = None
            if u is not None:
                qs = parse_qs(u.query or "")
                raw_prop = (qs.get("property") or [""])[0]
                if raw_prop:
                    prop_id = _parse_uint32_id(raw_prop)
                    if prop_id is None:
                        return self._send(400, {"error": "property query parameter must be an integer in 1..=4294967295"})
            code, res = evm_reserve_report(cid, asset, vault, prop_id=prop_id)
            return self._send(code, res)
        if p == "/blocks/tip/height":
            return self._send(200, str(btc_tip()), "text/plain")
        if p == "/blocks/tip/hash":
            return self._send(200, rpc("btc", "getbestblockhash"), "text/plain")
        if p == "/health":
            h = {"ok": True, "network": "public Bitcoin Signet"}
            try:
                h["local_signet_tip"] = btc_tip()
            except Exception as e:
                h["ok"] = False
                h["local_signet_error"] = str(e)[:120]
            h["mastercoin_core"] = mc_status()
            return self._send(200 if h["ok"] else 503, h)
        if p == "/summary":
            return self._send(200, summary())
        m = re.match(r"^/(tx|verify)/([^/]+)$", p)
        if m:
            txid = m.group(2)
            if not TXID_RE.match(txid):
                return self._send(400, {"error": "txid must be 64 hex characters"})
            r = tx_report(txid) if m.group(1) == "tx" else verify_report(txid)
            if r is None:
                return self._send(404, {"error": "transaction not found on public Signet", "txid": txid.lower()})
            return self._send(200, r)
        m = re.match(r"^/address/([^/]+)(/txs|/utxo)?$", p)
        if m:
            addr = m.group(1)
            if PRIVATE_ADDR_PREFIX_RE.match(addr):
                if is_valid_private_address(addr):
                    return self._send(200, private_address_response(addr))
                return self._send(400, {"error": "invalid Mastercoin private address checksum or format"})
            if not ADDR_RE.match(addr):
                return self._send(400, {"error": "invalid address"})
            if m.group(2):
                d = mempool_get("/address/%s%s" % (addr, m.group(2)))
                return self._send(200 if d is not None else 404, d if d is not None else {"error": "not found"})
            r = address_report(addr)
            if r is None:
                return self._send(400, {"error": "not a valid public Signet address", "address": addr})
            return self._send(200, r)
        m = re.match(r"^/block-height/(\d+)$", p)
        if m:
            try:
                return self._send(200, rpc("btc", "getblockhash", [int(m.group(1))]), "text/plain")
            except RpcError:
                return self._send(404, {"error": "block not found"})
        return self._send(404, {"error": "not found"})

    def ui_get(self, p, u):
        if p == "/favicon.svg":
            return self._send(200, FAVICON_SVG, "image/svg+xml; charset=utf-8")
        if p == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")
        if p == "/" or p.startswith("/tx/") or p.startswith("/address/") or p in ("/index.html",):
            try:
                with open(STATE_DIR + "/index.html", encoding="utf-8") as f:
                    ui = f.read()
            except OSError:
                ui = UI_HTML
            return self._send(200, ui, "text/html; charset=utf-8")
        if p == "/summary":
            return self._send(200, summary())
        if p == "/health":
            return self._send(200, {"ok": True})
        return self._send(404, "not found", "text/plain")

    def client_ip(self):
        return self.headers.get("CF-Connecting-IP") or self.client_address[0]

    def faucet_get(self, p):
        if p == "/favicon.svg":
            return self._send(200, FAVICON_SVG, "image/svg+xml; charset=utf-8")
        if p == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")
        if p == "/health":
            return self._send(200, faucet_status())
        if p == "/":
            qs = parse_qs(urlparse(self.path).query)
            prefill = (qs.get("address") or [""])[0].strip()
            return self._send(200, faucet_html(prefill_address=prefill), "text/html; charset=utf-8")
        if p == "/status":
            return self._send(200, faucet_status())
        return self._send(404, {"error": "not found"})

    def faucet_post(self):
        u = urlparse(self.path)
        if u.path.rstrip("/") not in ("/claim", ""):
            return self._send(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._send(400, {"ok": False, "error": "invalid Content-Length"})
        if n < 0:
            return self._send(400, {"ok": False, "error": "invalid Content-Length"})
        if n > 4096:
            return self._send(413, {"ok": False, "error": "request too large"})
        raw = self.rfile.read(n).decode(errors="replace") if n else ""
        addr = ""
        ctype = self.headers.get("Content-Type", "")
        if "json" in ctype:
            try:
                addr = str(json.loads(raw).get("address", "")).strip()
            except Exception:
                addr = ""
        else:
            addr = (parse_qs(raw).get("address") or parse_qs(u.query).get("address") or [""])[0].strip()
        code, res = faucet_claim(addr, self.client_ip())
        if "json" in ctype or "application/json" in self.headers.get("Accept", ""):
            return self._send(code, res)
        return self._send(code, faucet_html(res), "text/html; charset=utf-8")

FAVICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512" role="img" aria-label="Mastercoin Core Logo">
  <defs>
    <radialGradient id="coin-bg" cx="34%" cy="24%" r="82%" fx="30%" fy="20%">
      <stop offset="0%" stop-color="#0A9FE3"/>
      <stop offset="48%" stop-color="#0066AC"/>
      <stop offset="100%" stop-color="#002D69"/>
    </radialGradient>
    <linearGradient id="rim-bevel" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#6DD5FA" stop-opacity="0.55"/>
      <stop offset="50%" stop-color="#FFFFFF" stop-opacity="0.08"/>
      <stop offset="100%" stop-color="#001233" stop-opacity="0.55"/>
    </linearGradient>
    <linearGradient id="emblem-white" x1="0%" y1="0%" x2="0%" y2="100%">
      <stop offset="0%" stop-color="#FFFFFF"/>
      <stop offset="100%" stop-color="#EAF4FC"/>
    </linearGradient>
    <filter id="emblem-shadow" x="-15%" y="-15%" width="130%" height="130%">
      <feDropShadow dx="0" dy="3" stdDeviation="4" flood-color="#00183D" flood-opacity="0.32"/>
    </filter>
  </defs>
  <circle cx="256" cy="256" r="244" fill="url(#coin-bg)"/>
  <circle cx="256" cy="256" r="242" fill="none" stroke="url(#rim-bevel)" stroke-width="4"/>
  <circle cx="256" cy="256" r="212" fill="none" stroke="url(#emblem-white)" stroke-width="10" filter="url(#emblem-shadow)"/>
  <g fill="url(#emblem-white)" filter="url(#emblem-shadow)">
    <path d="M 206 134 L 104 336 L 178.68 318.82 A 84 84 0 0 1 238.54 203.84 Z"/>
    <path d="M 306 134 L 273.46 203.84 A 84 84 0 0 1 333.32 318.82 L 408 336 Z"/>
    <circle cx="256" cy="286" r="61"/>
  </g>
</svg>"""

CHROME_JS = """(function(){
  var r=document.documentElement;
  var m=window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)');
  function read(){try{var v=localStorage.getItem('mastercoin-org-theme');if(v==='light'||v==='dark')return v;}catch(e){}return null;}
  function isDark(){var cur=r.getAttribute('data-theme');if(cur==='dark')return true;if(cur==='light')return false;return m&&m.matches;}
  var s=read();if(s)r.setAttribute('data-theme',s);
  document.addEventListener('DOMContentLoaded',function(){
    var bt=document.getElementById('btn-theme');
    if(bt)bt.addEventListener('click',function(){
      var next=isDark()?'light':'dark';
      r.setAttribute('data-theme',next);
      try{localStorage.setItem('mastercoin-org-theme',next);}catch(e){}
    });
    var bm=document.getElementById('btn-menu');
    var dr=document.getElementById('mobile-drawer');
    if(bm&&dr){
      bm.addEventListener('click',function(){var open=dr.classList.toggle('open');bm.setAttribute('aria-expanded',String(open));});
      dr.querySelectorAll('a').forEach(function(a){a.addEventListener('click',function(){dr.classList.remove('open');bm.setAttribute('aria-expanded','false');});});
      document.addEventListener('keydown',function(e){if(e.key==='Escape'&&dr.classList.contains('open')){dr.classList.remove('open');bm.setAttribute('aria-expanded','false');bm.focus();}});
    }
    var cb=document.getElementById('btn-copy-refill');
    var ca=document.getElementById('refill-addr');
    if(cb&&ca){
      cb.addEventListener('click',function(){
        var text=(ca.textContent||'').trim();
        function flash(){var orig=cb.dataset.orig||cb.textContent;cb.dataset.orig=orig;cb.textContent='Copied ✓';cb.classList.add('is-copied');clearTimeout(cb._t);cb._t=setTimeout(function(){cb.textContent=orig;cb.classList.remove('is-copied');},1600);}
        function fb(){var ta=document.createElement('textarea');ta.value=text;ta.setAttribute('readonly','');ta.className='sr-copy-buf';document.body.appendChild(ta);ta.select();try{document.execCommand('copy');flash();}catch(e){}document.body.removeChild(ta);}
        if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(text).then(flash,fb);}else{fb();}
      });
    }
  });
})();"""

def _header_html(badge_label):
    return """<header class="nav-wrap"><div class="container"><nav class="nav" aria-label="Primary navigation">
<div class="brand"><a class="brand-root" href="https://mastercoin.org/"><img class="brand-mark" src="/favicon.svg" alt="Mastercoin emblem" width="32" height="32"><span>Mastercoin</span></a><a class="brand-env" href="./">%s</a></div>
<div class="nav-links">
<a href="https://mastercoin.org/docs/">Docs</a>
<a href="https://mastercoin.org/updates/">Updates</a>
<a href="https://wallet.mastercoin.org/">Web Wallet</a>
<a href="https://signet.mastercoin.org/">Signet Verifier</a>
<a href="https://records-demo.mastercoin.org/">Records</a>
</div>
<div class="nav-actions">
<button type="button" class="icon-btn" id="btn-theme" aria-label="Switch color theme" title="Switch color theme">
<svg class="icon-sun" viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"></circle><path d="M12 2.5v2M12 19.5v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2.5 12h2M19.5 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"></path></svg>
<svg class="icon-moon" viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" aria-hidden="true"><path d="M15.2 3.2A8.8 8.8 0 1 0 20.8 15 7 7 0 0 1 15.2 3.2z"></path></svg>
</button>
<a class="btn btn-secondary nav-cta" href="https://signet.mastercoin.org/">Open Verifier</a>
<button type="button" class="icon-btn menu-toggle" id="btn-menu" aria-label="Toggle menu" aria-expanded="false" aria-controls="mobile-drawer">
<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"></path></svg>
</button>
</div>
</nav></div>
<div class="mobile-drawer" id="mobile-drawer">
<a href="https://mastercoin.org/">mastercoin.org</a>
<a href="https://mastercoin.org/docs/">Docs &amp; Specs →</a>
<a href="https://mastercoin.org/updates/">Updates →</a>
<a href="https://wallet.mastercoin.org/">Web Wallet →</a>
<a href="https://signet.mastercoin.org/">Signet Verifier →</a>
<a href="https://records-demo.mastercoin.org/">Record Vault Demo →</a>
</div></header>""" % html.escape(badge_label)

def faucet_html(result=None, prefill_address=""):
    st = faucet_status()
    bal = st.get("wallet_balance_sats")
    bal_label = "{:,} sats".format(bal) if bal is not None else "Unavailable"
    safe_prefill = html.escape(str(prefill_address or "").strip()[:120], quote=True)
    raw_refill = str(st.get("refill_address") or "").strip()
    safe_refill = html.escape(raw_refill, quote=True) if raw_refill else ""
    msg = ""
    if result is not None:
        if result.get("ok"):
            txid = str(result.get("txid", ""))
            mempool_url = "https://mempool.space/signet/tx/" + html.escape(txid)
            msg = (
                '<div class="result-banner result-ok" role="status">'
                '<strong>Sent %s Signet sats</strong>'
                '<div>Recipient: <code>%s</code></div>'
                '<div>Transaction: <a href="%s"><code>%s</code></a></div>'
                '<div class="result-links">'
                '<a href="%s">Verify on Signet Explorer →</a>'
                '<a href="%s" target="_blank" rel="noopener">Cross-check on mempool.space →</a>'
                '</div></div>'
            ) % (
                "{:,}".format(int(result["amount_sats"])),
                html.escape(result["address"]),
                html.escape(result["explorer"]),
                html.escape(txid),
                html.escape(result["explorer"]),
                mempool_url,
            )
        else:
            msg = '<div class="result-banner result-err" role="alert"><strong>Request refused:</strong> %s</div>' % html.escape(result.get("error", "error"))
    if st["available"]:
        val_attr = (' value="%s"' % safe_prefill) if safe_prefill else ""
        form = """<form class="faucet-form" method="post" action="/claim">
<label class="field-label" for="faucet-addr">Public Bitcoin Signet address</label>
<div class="claim-row">
<input id="faucet-addr" name="address" placeholder="tb1q… or tb1p… Signet address"%s autocomplete="off" spellcheck="false" required>
<button type="submit" class="btn btn-primary claim-btn">Claim %s Signet sats</button>
</div>
<p class="field-help">Signet coins go to public Bitcoin Signet <code>tb1…</code> addresses (such as the SegWit address in the Send tab of <a href="https://wallet.mastercoin.org/">wallet.mastercoin.org</a>). Private <code>smsc1…</code> addresses are wallet-side only and cannot receive faucet drips directly.</p>
</form>""" % (val_attr, "{:,}".format(DRIP_SATS))
    else:
        form = """<div class="result-banner result-warn" role="status">
<strong>Faucet temporarily paused</strong>
<p>The faucet is paused right now (low balance or daily cap reached). You can get free public Signet coins from these public faucets instead:</p>
<div class="result-links">
<a href="https://alt.signetfaucet.com/" target="_blank" rel="noopener">alt.signetfaucet.com →</a>
<a href="https://signetfaucet.com/" target="_blank" rel="noopener">signetfaucet.com →</a>
<a href="#refill">Help refill this faucet →</a>
</div></div>"""
    if safe_refill:
        refill_box = (
            '<div class="refill-addr-wrap">'
            '<div class="refill-addr-label">Faucet wallet Signet refill address</div>'
            '<div class="refill-addr-box">'
            '<code class="refill-addr-code" id="refill-addr">%s</code>'
            '<button type="button" class="btn btn-secondary btn-copy" id="btn-copy-refill">Copy address</button>'
            '</div>'
            '<div class="result-links">'
            '<a href="https://mempool.space/signet/address/%s" target="_blank" rel="noopener">View on mempool.space ↗</a>'
            '<a href="https://signet.mastercoin.org/?q=%s">Verify on Signet →</a>'
            '</div></div>'
        ) % (safe_refill, safe_refill, safe_refill)
        cli_target = safe_refill
    else:
        refill_box = (
            '<div class="result-banner result-warn" role="status">'
            '<strong>Refill address temporarily unavailable</strong>'
            '<p>The local Bitcoin Core node could not be queried for the faucet refill address right now. Please refresh in a moment or check back once the node is online.</p>'
            '</div>'
        )
        cli_target = "&lt;faucet-tb1-address&gt;"
    refill_section = """<section class="card refill-card" id="refill" aria-labelledby="refill-h">
<p class="kicker">Community Powered · Public Signet</p>
<h2 id="refill-h">Help refill the faucet wallet</h2>
<p class="refill-lede">Signet test coins have no real value, and this faucet stays funded through community top-ups. Every <strong>%s sats</strong> received funds another free drip for testers.</p>
%s
<div class="refill-steps">
<div class="refill-step refill-step-rec">
<span class="refill-badge">Recommended · 10 sec</span>
<h3>Top up with alt.signetfaucet.com</h3>
<ol class="refill-ol">
<li>Copy the faucet's Signet <code>tb1…</code> address above.</li>
<li>Open <a href="https://alt.signetfaucet.com/" target="_blank" rel="noopener">alt.signetfaucet.com ↗</a> (no wallet needed).</li>
<li>Paste the faucet address into their form and send.</li>
</ol>
<p class="refill-sub">Backup public faucet: <a href="https://signetfaucet.com/" target="_blank" rel="noopener">signetfaucet.com ↗</a></p>
</div>
<div class="refill-step">
<span class="refill-badge refill-badge-muted">Wallet / CLI</span>
<h3>Return leftover Signet change</h3>
<p class="refill-sub">Done testing? Send unused Signet coins back from <a href="https://wallet.mastercoin.org/">wallet.mastercoin.org</a> or Bitcoin Core:</p>
<pre class="refill-pre"><code>bitcoin-cli -signet sendtoaddress %s 0.01</code></pre>
</div>
</div>
<p class="refill-note"><strong>Signet only (<code>tb1…</code>).</strong> Never send real mainnet BTC — coins sent here are used strictly for free public Signet testing.</p>
</section>""" % ("{:,}".format(DRIP_SATS), refill_box, cli_target)
    bal_sub = ('%s · <a href="#refill">Help refill →</a>' % ("Available now" if st["available"] else "Paused"))
    return """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="light dark"><meta name="theme-color" content="#005b99">
<meta name="description" content="Free public Bitcoin Signet test sats for trying Mastercoin, Post-Quantum QSB spends, and Plonky3 STARK shielded transfers.">
<link rel="canonical" href="https://faucet.mastercoin.org/">
<meta property="og:type" content="website"><meta property="og:site_name" content="Mastercoin">
<meta property="og:title" content="Mastercoin Public Signet Faucet">
<meta property="og:description" content="Free Signet test sats for trying Mastercoin, Post-Quantum QSB spends, and shielded transfers on public Bitcoin Signet.">
<meta property="og:url" content="https://faucet.mastercoin.org/">
<meta property="og:image" content="https://mastercoin.org/og/faucet.png">
<meta property="og:image:width" content="1200"><meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="Mastercoin Public Signet Faucet">
<meta name="twitter:description" content="Free Signet test sats for Mastercoin on public Bitcoin Signet.">
<meta name="twitter:image" content="https://mastercoin.org/og/faucet.png">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<title>Mastercoin Public Signet Faucet</title><style>%s</style><script>%s</script></head><body>
%s
<main class="container faucet-main">
<section class="hero">
<p class="kicker">Public Bitcoin Signet · Zero Real Value</p>
<h1>Mastercoin Signet Faucet</h1>
<p class="hero-lede">Free test coins for trying Mastercoin, Post-Quantum QSB spends, and Plonky3 STARK shielded transfers on public Bitcoin Signet. Mainnet is never used.</p>
</section>
<section class="stats-grid stats-3" aria-label="Faucet limits and balance">
<div class="stat-card"><div class="stat-label">Drip per 24h</div><div class="stat-value">%s sats</div><div class="stat-sub">Per address or IP</div></div>
<div class="stat-card"><div class="stat-label">Daily Cap</div><div class="stat-value">%s sats</div><div class="stat-sub">Network-wide limit</div></div>
<div class="stat-card"><div class="stat-label">Wallet Balance</div><div class="stat-value">%s</div><div class="stat-sub">%s</div></div>
</section>
<section class="card claim-card" aria-label="Claim Signet sats">
%s
%s
</section>
<section class="steps-grid" aria-label="Three-step Signet workflow">
<a class="step-card" href="https://wallet.mastercoin.org/"><span class="kicker">01 · Create Wallet</span><strong>Open Web Wallet</strong><span>Generate a self-custodial browser wallet and copy your Signet <code>tb1…</code> receive address.</span></a>
<div class="step-card step-card-active"><span class="kicker">02 · Fund Wallet</span><strong>Claim Test Sats</strong><span>Request %s free Signet sats above to test transactions without CLI setup.</span></div>
<a class="step-card" href="https://signet.mastercoin.org/"><span class="kicker">03 · Verify Live</span><strong>Inspect on Signet</strong><span>Look up your transaction, Class C payloads, QSB spends, and shielded proofs.</span></a>
</section>
%s
</main>
<footer class="footer"><div class="container footer-row">
<span>Mastercoin Public Signet Faucet · Testnet coins have no value</span>
<div class="footer-links">
<a href="https://mastercoin.org/">mastercoin.org</a>
<a href="https://mastercoin.org/docs/">Docs</a>
<a href="https://wallet.mastercoin.org/">Web Wallet</a>
<a href="https://signet.mastercoin.org/">Signet Verifier</a>
<a href="https://records-demo.mastercoin.org/">Records Demo</a>
<a href="https://mempool.space/signet" target="_blank" rel="noopener">mempool.space/signet</a>
</div></div></footer>
</body></html>""" % (
        CSS,
        CHROME_JS,
        _header_html("Faucet"),
        "{:,}".format(DRIP_SATS),
        "{:,}".format(DAILY_CAP_SATS),
        html.escape(bal_label),
        bal_sub,
        msg,
        form,
        "{:,}".format(DRIP_SATS),
        refill_section,
    )

CSS = """
:root,[data-theme="light"]{
  color-scheme:light;
  --bg:#f4f7fa;--bg-glow:rgba(0,91,153,0.08);--sheet:#ffffff;--sheet-2:#f7fafc;
  --ink:#0b1926;--muted:#4b6174;--line:#d6e1ea;--line-strong:#b6c8d7;
  --brand:#005b99;--brand-2:#0a78c4;--brand-ink:#ffffff;--brand-soft:rgba(0,91,153,0.08);
  --accent:#0066ac;--ok:#127051;--ok-soft:rgba(18,112,81,0.11);
  --warn:#a14b07;--warn-soft:rgba(180,83,9,0.1);--err:#b91c1c;--err-soft:rgba(185,28,28,0.09);
  --code-bg:#08131d;--code-ink:#eaf2f8;
  --shadow-sm:0 1px 2px rgba(8,22,36,0.05);--shadow-md:0 10px 28px rgba(8,22,36,0.08),0 1px 2px rgba(8,22,36,0.04);
  --radius-sm:6px;--radius-md:10px;--radius-lg:14px;
  --font-sans:"Inter",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",sans-serif;
  --font-mono:ui-monospace,"SFMono-Regular",Menlo,Monaco,Consolas,monospace;
}
[data-theme="dark"]{
  color-scheme:dark;
  --bg:#070c12;--bg-glow:rgba(10,120,196,0.16);--sheet:#0e1620;--sheet-2:#131f2d;
  --ink:#eef4f9;--muted:#93a8ba;--line:#1d2c3c;--line-strong:#2b4156;
  --brand:#0a78c4;--brand-2:#1f95e3;--brand-ink:#f8fbff;--brand-soft:rgba(10,120,196,0.16);
  --accent:#38bdf8;--ok:#34d399;--ok-soft:rgba(52,211,153,0.13);
  --warn:#f5b942;--warn-soft:rgba(245,158,11,0.13);--err:#f87171;--err-soft:rgba(248,113,113,0.13);
  --code-bg:#050a0f;--code-ink:#eef4f9;
  --shadow-sm:0 1px 3px rgba(0,0,0,0.36);--shadow-md:0 14px 34px rgba(0,0,0,0.46),inset 0 1px 0 rgba(255,255,255,0.045);
}
@media (prefers-color-scheme:dark){
  :root:not([data-theme="light"]){
    color-scheme:dark;
    --bg:#070c12;--bg-glow:rgba(10,120,196,0.16);--sheet:#0e1620;--sheet-2:#131f2d;
    --ink:#eef4f9;--muted:#93a8ba;--line:#1d2c3c;--line-strong:#2b4156;
    --brand:#0a78c4;--brand-2:#1f95e3;--brand-ink:#f8fbff;--brand-soft:rgba(10,120,196,0.16);
    --accent:#38bdf8;--ok:#34d399;--ok-soft:rgba(52,211,153,0.13);
    --warn:#f5b942;--warn-soft:rgba(245,158,11,0.13);--err:#f87171;--err-soft:rgba(248,113,113,0.13);
    --code-bg:#050a0f;--code-ink:#eef4f9;
    --shadow-sm:0 1px 3px rgba(0,0,0,0.36);--shadow-md:0 14px 34px rgba(0,0,0,0.46),inset 0 1px 0 rgba(255,255,255,0.045);
  }
}
*,*::before,*::after{box-sizing:border-box}
html{background:var(--bg);color:var(--ink);font-family:var(--font-sans);font-size:15px;line-height:1.55;-webkit-font-smoothing:antialiased}
body{margin:0;min-height:100vh;display:flex;flex-direction:column;background:radial-gradient(ellipse 75% 42% at 50% -10%,var(--bg-glow),transparent 70%),var(--bg);color:var(--ink)}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline;text-underline-offset:3px}
code{font-family:var(--font-mono);font-size:0.86em}
.container{width:min(1120px,calc(100% - 2.5rem));margin:0 auto}
.faucet-main{width:min(820px,calc(100% - 2.5rem));flex:1;padding-bottom:48px}
.ui-main{flex:1;padding-bottom:44px}
.nav-wrap{position:sticky;top:0;z-index:40;background:color-mix(in srgb,var(--bg) 86%,transparent);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);border-bottom:1px solid var(--line)}
.nav{display:flex;align-items:center;justify-content:space-between;gap:16px;height:64px}
.brand{display:inline-flex;align-items:center;gap:10px;color:var(--ink);font-weight:700;font-size:1.06rem;letter-spacing:-.035em;text-decoration:none;white-space:nowrap}
.brand-root{display:inline-flex;align-items:center;gap:10px;color:var(--ink);text-decoration:none}
.brand-root:hover{text-decoration:none;color:var(--accent)}
.brand-mark{width:32px;height:32px;border-radius:50%;display:block}
.brand-env{font-family:var(--font-mono);font-size:.68rem;font-weight:700;letter-spacing:.08em;text-transform:uppercase;padding:3px 8px;border-radius:var(--radius-sm);background:var(--brand-soft);color:var(--accent);text-decoration:none}
.brand-env:hover{text-decoration:none;background:color-mix(in srgb,var(--brand) 22%,transparent)}
.nav-links{display:flex;align-items:center;gap:6px}
.nav-links a{color:var(--muted);font-size:.9rem;font-weight:500;padding:6px 10px;border-radius:var(--radius-sm);white-space:nowrap}
.nav-links a:hover{color:var(--ink);background:var(--brand-soft);text-decoration:none}
.nav-actions{display:flex;align-items:center;gap:8px}
.icon-btn{width:40px;height:40px;border-radius:var(--radius-sm);border:1px solid var(--line);background:var(--sheet);color:var(--ink);display:inline-grid;place-items:center;cursor:pointer}
.icon-btn:hover{border-color:var(--line-strong);background:var(--sheet-2)}
.icon-moon{display:none}[data-theme="dark"] .icon-sun{display:none}[data-theme="dark"] .icon-moon{display:block}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]) .icon-sun{display:none}:root:not([data-theme="light"]) .icon-moon{display:block}}
.menu-toggle{display:none}
.mobile-drawer{display:none;border-top:1px solid var(--line);background:var(--sheet);padding:10px 20px 18px;box-shadow:var(--shadow-md)}
.mobile-drawer.open{display:block}
.mobile-drawer a{display:flex;align-items:center;min-height:44px;padding:8px 6px;font-weight:600;color:var(--ink);border-bottom:1px solid var(--line)}
.mobile-drawer a:last-child{border-bottom:0}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:42px;padding:9px 18px;border-radius:var(--radius-sm);font:600 .92rem/1 var(--font-sans);border:1px solid transparent;cursor:pointer;white-space:nowrap;text-decoration:none}
.btn:hover{text-decoration:none}
.btn-primary{background:var(--brand);color:var(--brand-ink);box-shadow:var(--shadow-sm)}.btn-primary:hover{background:var(--brand-2)}
.btn-secondary{background:var(--sheet);color:var(--ink);border-color:var(--line-strong)}.btn-secondary:hover{border-color:var(--brand);background:var(--sheet-2)}
.hero{padding:44px 0 24px}
.kicker{font-family:var(--font-mono);font-size:.72rem;font-weight:700;letter-spacing:.09em;text-transform:uppercase;color:var(--accent);margin:0 0 10px}
h1{font-size:clamp(2rem,4vw,2.75rem);line-height:1.08;letter-spacing:-.04em;margin:0 0 12px}
h2{font-size:1.2rem;margin:24px 0 10px;letter-spacing:-.02em}
.hero-lede{margin:0;color:var(--muted);font-size:1.02rem;line-height:1.6;max-width:62ch}
.stats-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin-bottom:20px}
.stat-card,.card{background:var(--sheet);border:1px solid var(--line);border-radius:var(--radius-md);padding:18px 20px;box-shadow:var(--shadow-sm)}
.card{border-radius:var(--radius-lg);padding:24px;box-shadow:var(--shadow-md);margin-bottom:20px}
.stat-label{font-family:var(--font-mono);font-size:.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.07em;color:var(--muted);margin-bottom:6px}
.stat-value{font-size:1.38rem;font-weight:700;letter-spacing:-.03em;font-variant-numeric:tabular-nums}
.stat-sub{font-size:.82rem;color:var(--muted);margin-top:4px}
.field-label{display:block;font-size:.88rem;font-weight:600;margin-bottom:8px;color:var(--ink)}
.claim-row{display:flex;gap:10px;align-items:stretch}
input{flex:1;min-width:0;min-height:46px;padding:10px 14px;border-radius:var(--radius-sm);border:1px solid var(--line-strong);background:var(--sheet-2);color:var(--ink);font-family:var(--font-mono);font-size:.92rem}
input::placeholder{font-family:var(--font-sans);color:var(--muted)}
input:focus{outline:2px solid var(--brand-2);outline-offset:1px;border-color:var(--brand-2);background:var(--sheet)}
.claim-btn{min-height:46px;padding:0 22px}
.field-help{margin:12px 0 0;font-size:.84rem;color:var(--muted);line-height:1.55}
.result-banner{padding:14px 16px;border-radius:var(--radius-sm);margin-bottom:16px;border:1px solid transparent;font-size:.9rem;line-height:1.55;word-break:break-word}
.result-banner p{margin:6px 0 8px}
.result-ok{background:var(--ok-soft);border-color:color-mix(in srgb,var(--ok) 35%,transparent);color:var(--ink)}
.result-ok strong{color:var(--ok)}
.result-err{background:var(--err-soft);border-color:color-mix(in srgb,var(--err) 35%,transparent);color:var(--err)}
.result-warn{background:var(--warn-soft);border-color:color-mix(in srgb,var(--warn) 35%,transparent);color:var(--ink)}
.result-warn strong{color:var(--warn)}
.result-links{display:flex;flex-wrap:wrap;gap:8px 18px;margin-top:8px;font-weight:600;font-size:.86rem}
.steps-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin-top:4px}
.step-card{display:flex;flex-direction:column;gap:5px;padding:18px;border-radius:var(--radius-md);background:var(--sheet);border:1px solid var(--line);box-shadow:var(--shadow-sm);color:var(--ink);text-decoration:none;transition:border-color .15s ease,transform .14s ease}
.step-card:hover{text-decoration:none;border-color:var(--brand-2);transform:translateY(-1px)}
.step-card-active{border-color:var(--brand-2);background:var(--brand-soft)}
.step-card-active:hover{transform:none}
.step-card strong{font-size:.98rem;letter-spacing:-.02em}
.step-card span:last-child{font-size:.84rem;color:var(--muted);line-height:1.48}
.muted{color:var(--muted)}.ok{color:var(--ok)}.err{color:var(--err)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-bottom:18px}
.stat{font-size:1.35rem;font-weight:700;font-variant-numeric:tabular-nums}
table{width:100%;border-collapse:collapse;font-size:.84rem}td,th{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top;word-break:break-all}
pre{white-space:pre-wrap;word-break:break-all;background:var(--code-bg);color:var(--code-ink);padding:12px;border-radius:var(--radius-sm);font-size:.78rem;overflow-x:auto}
.refill-card{margin-top:20px}
.refill-card h2{margin:0 0 8px;font-size:1.35rem;letter-spacing:-.025em}
.refill-lede{margin:0 0 18px;color:var(--muted);font-size:.94rem;line-height:1.58;max-width:66ch}
.refill-addr-wrap{margin:0 0 20px;padding:16px 18px;border-radius:var(--radius-md);background:var(--sheet-2);border:1px solid var(--line)}
.refill-addr-label{font-family:var(--font-mono);font-size:.7rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:var(--muted);margin-bottom:8px}
.refill-addr-box{display:flex;gap:10px;align-items:center}
.refill-addr-code{flex:1;min-width:0;padding:10px 12px;border-radius:var(--radius-sm);background:var(--sheet);border:1px solid var(--line-strong);font-family:var(--font-mono);font-size:.86rem;color:var(--ink);overflow-wrap:anywhere;word-break:break-all}
.btn-copy{min-height:42px;flex-shrink:0}
.btn-copy.is-copied{border-color:var(--ok);color:var(--ok)}
.sr-copy-buf{position:fixed;top:-9999px;opacity:0}
.refill-steps{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
.refill-step{min-width:0;padding:18px;border-radius:var(--radius-md);background:var(--sheet-2);border:1px solid var(--line)}
.refill-step-rec{border-color:color-mix(in srgb,var(--brand-2) 45%,var(--line));background:var(--brand-soft)}
.refill-badge{display:inline-block;margin-bottom:8px;padding:2px 8px;border-radius:999px;background:var(--brand);color:var(--brand-ink);font-family:var(--font-mono);font-size:.68rem;font-weight:700;letter-spacing:.05em;text-transform:uppercase}
.refill-badge-muted{background:var(--sheet);color:var(--muted);border:1px solid var(--line-strong)}
.refill-step h3{margin:0 0 8px;font-size:1.02rem;letter-spacing:-.02em}
.refill-ol{margin:0 0 10px;padding-left:1.2rem;font-size:.88rem;line-height:1.6;color:var(--ink)}
.refill-ol li+li{margin-top:4px}
.refill-sub{margin:0 0 10px;font-size:.85rem;color:var(--muted);line-height:1.5}
.refill-sub:last-child{margin-bottom:0}
.refill-pre{margin:0;white-space:pre-wrap;word-break:break-all;font-family:var(--font-mono);font-size:.76rem;line-height:1.5}
.refill-note{margin:16px 0 0;font-size:.82rem;color:var(--muted);line-height:1.5}
.footer{border-top:1px solid var(--line);background:var(--sheet);padding:22px 0 32px;color:var(--muted);font-size:.84rem;margin-top:auto}
.footer-row{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px 20px}
.footer-links{display:flex;flex-wrap:wrap;gap:8px 18px}
.footer-links a{color:var(--muted);font-weight:500}.footer-links a:hover{color:var(--accent)}
@media (max-width:860px){.nav-links,.nav-cta{display:none}.menu-toggle{display:inline-grid}}
@media (max-width:680px){
  .container,.faucet-main{width:calc(100% - 1.5rem)}
  .hero{padding:32px 0 20px}
  .claim-row,.refill-addr-box{flex-direction:column;align-items:stretch}
  .claim-btn,.btn-copy{width:100%}
  .steps-grid,.refill-steps{grid-template-columns:1fr}
  .card{padding:18px}
}
"""

UI_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="light dark"><meta name="theme-color" content="#005b99">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<title>Mastercoin Public Signet Verifier</title><style>%s</style><script>%s</script></head><body>
%s
<main class="container ui-main">
<section class="hero">
<p class="kicker">Public Bitcoin Signet · Mastercoin Core #767</p>
<h1>Mastercoin Public Signet Verifier</h1>
<p class="hero-lede">Verify transactions on <b>public Bitcoin Signet</b>: David &amp; Bernardo Johnston's QSB spends, Mastercoin #767 shielded MSC transactions, and your own Signet transactions and addresses. Data is read from a local public Signet node; Mastercoin-layer decoding comes from Mastercoin Core (#767).</p>
</section>
<div class="grid" id="stats"></div>
<form id="f" class="card" onsubmit="return go(event)"><div class="claim-row"><input id="q" placeholder="Paste any public Signet txid or address" autocomplete="off"><button type="submit" class="btn btn-primary claim-btn">Verify</button></div></form>
<div id="featured"></div>
<div id="out"></div>
</main>
<footer class="footer"><div class="container footer-row">
<span>Mastercoin Public Signet Verifier · Read-only verification</span>
<div class="footer-links"><a href="https://mastercoin.org/">mastercoin.org</a><a href="https://signet-api.mastercoin.org/">API</a><a href="https://faucet.mastercoin.org/">Faucet</a><a href="https://mempool.space/signet">mempool.space/signet</a></div>
</div></footer>
<script>
const API="https://signet-api.mastercoin.org";
const E=s=>String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const txl=t=>'<a href="#/tx/'+E(t)+'"><code>'+E(t)+'</code></a>';
const al=a=>'<a href="#/address/'+E(a)+'"><code>'+E(a)+'</code></a>';
async function j(p){const r=await fetch(API+p);let d;try{d=await r.json()}catch(e){d={error:"bad response"}};return {ok:r.ok,d};}
async function loadSummary(){
  const {d}=await j("/summary");
  const mc=d.mastercoin_core||{}, sp=d.shielded_pool||{};
  document.getElementById("stats").innerHTML=
   '<div class="stat-card"><div class="stat-label">Public Signet tip</div><div class="stat">'+(d.tip_height??"?")+'</div></div>'+
   '<div class="stat-card"><div class="stat-label">Mastercoin Core #767 node</div><div class="stat">'+(mc.available?(mc.synced?"synced":"syncing")+" @ "+mc.blocks:"offline")+'</div><div class="stat-sub">'+(mc.available&&mc.blocks_behind_tip!=null?(mc.blocks_behind_tip<=0?"at the Signet tip":mc.blocks_behind_tip+" block"+(mc.blocks_behind_tip==1?"":"s")+" behind the Signet tip"):"")+'</div></div>'+
   '<div class="stat-card"><div class="stat-label">Shielded pool: applied transfers</div><div class="stat">'+(sp.applied_total??"?")+'</div><div class="stat-sub">'+E(JSON.stringify(sp.applied_by_mode||{}))+'</div></div>'+
   '<div class="stat-card"><div class="stat-label">Shielded supply (MSC, property 1)</div><div class="stat">'+E((sp.shielded_supply_by_property||{})["1"]||"0")+'</div></div>';
  const f=d.featured||{};let h='<h2>Featured</h2><div class="card"><b>#767 Plonky3 STARK shielded MSC on public Signet</b><ul>';
  (f.shielded||[]).forEach(x=>h+='<li>'+E(x.label)+' (block '+x.block+'): '+txl(x.txid)+'</li>');
  h+='</ul><b>QSB (PQSB-SegWit) on public Signet</b><ul>';
  (f.qsb||[]).forEach(x=>h+='<li>'+E(x.label)+' (block '+x.block+'): '+txl(x.txid)+'</li>');
  (f.addresses||[]).forEach(x=>h+='<li>'+E(x.label)+': '+al(x.address)+'</li>');
  h+='</ul></div>';document.getElementById("featured").innerHTML=h;
}
function go(e){e.preventDefault();const v=document.getElementById("q").value.trim();if(!v)return false;
  location.hash=(/^[0-9a-fA-F]{64}$/.test(v)?"#/tx/":"#/address/")+v;return false;}
function kv(o,keys){let h='<table>';for(const k of keys){if(o[k]===undefined)continue;let v=o[k];if(typeof v==="object")v=JSON.stringify(v);h+='<tr><th>'+E(k)+'</th><td>'+E(v)+'</td></tr>';}return h+'</table>';}
async function showTx(t){
  const out=document.getElementById("out");out.innerHTML='<p class="muted">Loading...</p>';
  const {ok,d}=await j("/tx/"+t);
  if(!ok){out.innerHTML='<div class="card err">'+E(d.error||"not found")+'</div>';return;}
  const mc=d.mastercoin||{};let h='<h2>Transaction</h2><div class="card">'+kv(d,["txid","block_height","confirmations","blockhash","tip_height","fee_sats","size","vsize","weight","locktime"])+
   '<p><a target="_blank" href="'+E(d.cross_check)+'">Cross-check on mempool.space/signet</a></p></div>';
  h+='<div class="card"><b>Mastercoin layer</b><p>'+E(mc.summary)+'</p>';
  if(mc.shielded_mcpt_carrier)h+=kv(mc.shielded_mcpt_carrier,["mode_name","property","delta","network","version","canonical","wire_bytes","slices","leaf_bytes","consensus_verdict","consensus_record"]);
  if(mc.omni_gettransaction)h+=kv(mc.omni_gettransaction,["type","propertyid","amount","valid","sendingaddress","referenceaddress","block","confirmations"]);
  if((mc.omni_class_c_payloads||[]).length)h+='<pre>'+E(JSON.stringify(mc.omni_class_c_payloads,null,1))+'</pre>';
  h+='</div>';
  if(d.pqsb)h+='<div class="card"><b>PQSB-SegWit / large hash-based witness detected</b><pre>'+E(JSON.stringify(d.pqsb.detail,null,1))+'</pre></div>';
  else if((d.input_script_analysis||[]).length)h+='<div class="card"><b>Script analysis</b><pre>'+E(JSON.stringify(d.input_script_analysis,null,1))+'</pre></div>';
  if((d.output_script_analysis||[]).length)h+='<div class="card"><b>Output scripts</b><pre>'+E(JSON.stringify(d.output_script_analysis,null,1))+'</pre></div>';
  h+='<div class="card"><b>Inputs</b><table><tr><th>#</th><th>prevout</th><th>address</th><th>type</th><th>sats</th><th>witness item bytes</th></tr>';
  d.inputs.forEach(i=>h+='<tr><td>'+E(i.n??"")+'</td><td>'+(i.coinbase?"coinbase":txl(i.txid)+':'+i.vout)+'</td><td>'+(i.address?al(i.address):"")+'</td><td>'+E(i.type)+'</td><td>'+E(i.value_sats)+'</td><td>'+E((i.witness_item_bytes||[]).join(", "))+'</td></tr>');
  h+='</table><b>Outputs</b><table><tr><th>#</th><th>sats</th><th>type</th><th>address</th></tr>';
  d.outputs.forEach(o=>h+='<tr><td>'+o.n+'</td><td>'+o.value_sats+'</td><td>'+E(o.type)+'</td><td>'+(o.address?al(o.address):"")+'</td></tr>');
  h+='</table></div><details class="card"><summary>Full JSON</summary><pre>'+E(JSON.stringify(d,null,1))+'</pre></details>';
  out.innerHTML=h;
}
async function showAddr(a){
  const out=document.getElementById("out");out.innerHTML='<p class="muted">Loading...</p>';
  const {ok,d}=await j("/address/"+a);
  if(!ok){out.innerHTML='<div class="card err">'+E(d.error||"not found")+'</div>';return;}
  let h='<h2>Address</h2><div class="card">'+kv(d,["address","balance_sats","received_sats","spent_sats","tx_count","tip_height"])+'<p><a target="_blank" href="'+E(d.cross_check)+'">Cross-check on mempool.space/signet</a></p></div>';
  if(d.mastercoin_balances)h+='<div class="card"><b>Mastercoin balances</b><pre>'+E(JSON.stringify(d.mastercoin_balances,null,1))+'</pre></div>';
  h+='<div class="card"><b>Unspent outputs</b><table><tr><th>txid:vout</th><th>sats</th><th>unspent on local node</th></tr>';
  (d.utxos||[]).forEach(u=>h+='<tr><td>'+txl(u.txid)+':'+u.vout+'</td><td>'+u.value_sats+'</td><td>'+E(u.unspent_on_local_node)+'</td></tr>');
  h+='</table><b>Recent transactions</b><table><tr><th>txid</th><th>block</th><th>on local node</th><th>received</th><th>spent</th><th>notes</th></tr>';
  (d.transactions||[]).forEach(t=>h+='<tr><td>'+txl(t.txid)+'</td><td>'+E(t.block_height??"mempool")+'</td><td>'+E(t.block_on_local_node)+'</td><td>'+E(t.received_sats)+'</td><td>'+E(t.spent_sats)+'</td><td>'+E((t.script_notes||[]).join(", "))+'</td></tr>');
  h+='</table></div>';out.innerHTML=h;
}
function route(){const h=location.hash||"";let m;
  if((m=h.match(/^#\\/tx\\/([0-9a-fA-F]{64})/)))showTx(m[1]);
  else if((m=h.match(/^#\\/address\\/([a-zA-Z0-9]+)/)))showAddr(m[1]);
  else document.getElementById("out").innerHTML="";}
window.addEventListener("hashchange",route);
loadSummary();route();setInterval(loadSummary,60000);
</script></body></html>""" % (CSS, CHROME_JS, _header_html("Signet"))

def serve(role, port):
    h = type("H_" + role, (ApiHandler,), {"role": role})
    srv = ThreadingHTTPServer(("127.0.0.1", port), h)
    srv.daemon_threads = True
    srv.serve_forever()

def main():
    os.makedirs(STATE_DIR, exist_ok=True)
    threads = []
    for role, port in (("ui", int(os.environ.get("SIGNET_UI_PORT", "5000"))), ("api", int(os.environ.get("SIGNET_API_PORT", "3002"))), ("faucet", int(os.environ.get("SIGNET_FAUCET_PORT", "8124")))):
        t = threading.Thread(target=serve, args=(role, port), daemon=True)
        t.start()
        threads.append(t)
    while True:
        time.sleep(3600)

if __name__ == "__main__":
    main()
