#!/usr/bin/env python3
"""Reproducible regtest proof of the BIP-431 TRUC child-size limit.

Relay-policy test only. The "post-quantum-sized" witness is a stand-in:
a taproot script-path spend whose tapscript pushes exactly 5,777 bytes of
data (in <=520-byte pushes inside the script) and OP_SHA256-checks each
chunk. It is NOT a real post-quantum signature and tests no SHRINCS,
P2MR, or consensus behaviour. See README.md.

Nodes under test (all Bitcoin Core v32.2, regtest):
  stock        TRUC_CHILD_MAX_VSIZE = 1000 vB  (4,000 WU)
  patched3000  TRUC_CHILD_MAX_VSIZE = 3000 vB (12,000 WU)
  patched4000  TRUC_CHILD_MAX_VSIZE = 4000 vB (16,000 WU)

Python 3 standard library only. Talks JSON-RPC over HTTP to bitcoind
processes it starts itself; no pip dependencies.
"""
import argparse, hashlib, json, os, struct, subprocess, sys, time
import urllib.request, urllib.error

SIG_BYTES = 5777                      # stateless SHRINCS sig size in the post
P2A_SCRIPT = bytes.fromhex("51024e73")  # OP_1 <0x4e73> (BIP-433 anchor)
DUST = 546
STANDARD_TX_MAX_WEIGHT = 400_000

# ---------------------------------------------------------------- secp256k1
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def _add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and a[1] != b[1]: return None
    m = ((3 * a[0] * a[0]) * pow(2 * a[1], P - 2, P) if a == b
         else (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P)) % P
    x = (m * m - a[0] - b[0]) % P
    return (x, (m * (a[0] - x) - a[1]) % P)

def _mul(k, pt=G):
    r, add = None, pt
    while k:
        if k & 1: r = _add(r, add)
        add = _add(add, add); k >>= 1
    return r

def tagged_hash(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()

def xonly_pub(priv):
    return _mul(priv)[0].to_bytes(32, "big")

# ---------------------------------------------------------------- bech32m
_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
def _polymod(vals):
    chk, gen = 1, [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    for v in vals:
        top = chk >> 25; chk = ((chk & 0x1ffffff) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1: chk ^= gen[i]
    return chk
def _convertbits(data, frm, to, pad=True):
    acc = bits = 0; ret = []; maxv = (1 << to) - 1
    for v in data:
        acc = (acc << frm) | v; bits += frm
        while bits >= to:
            bits -= to; ret.append((acc >> bits) & maxv)
    if pad and bits: ret.append((acc << (to - bits)) & maxv)
    return ret
def bech32m_encode(hrp, witver, witprog):
    data = [witver] + _convertbits(witprog, 8, 5)
    vals = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + data
    pm = _polymod(vals + [0] * 6) ^ 0x2bc830a3
    cs = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_CHARSET[d] for d in data + cs)

# ---------------------------------------------------------------- taproot stand-in
def push_data(data):
    n = len(data)
    if n < 76: return bytes([n]) + data
    if n <= 0xff: return b"\x4c" + bytes([n]) + data
    return b"\x4d" + struct.pack("<H", n) + data

def build_tapscript(total_sig_bytes):
    """Tapscript that hash-checks `total_sig_bytes` of pushed data."""
    chunks, left = [], total_sig_bytes
    while left > 0:
        n = min(520, left); chunks.append(bytes([len(chunks) % 251]) * n); left -= n
    script = b""
    for c in chunks:
        script += push_data(c) + b"\xa8" + push_data(hashlib.sha256(c).digest()) + b"\x88"
    return script + b"\x51", chunks  # ... OP_EQUALVERIFY, OP_1

def taproot_output(script):
    """Return (scriptPubKey, control_block, tapscript) for a 1-leaf tree."""
    leaf = b"\xc0" + varint(len(script)) + script
    leaf_hash = tagged_hash("TapLeaf", leaf)
    internal = xonly_pub(2)  # fixed test key (bytes); key path never used
    tweak = tagged_hash("TapTweak", internal + leaf_hash)
    base = _lift_x(internal)
    out_pt = _add(base, _mul(int.from_bytes(tweak, "big")))
    out_x = out_pt[0].to_bytes(32, "big")
    control = bytes([0xc0 | (out_pt[1] & 1)]) + internal
    return b"\x51\x20" + out_x, control

def _lift_x(x_bytes):
    x = int.from_bytes(x_bytes, "big")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    return (x, y if y % 2 == 0 else P - y)

def varint(n):
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff: return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)

# ---------------------------------------------------------------- transactions
def ser_tx(version, inputs, outputs, witnesses=None, sequence=0xffffffff):
    """inputs:[(txid_hex,vout)] outputs:[(value,script_bytes)] -> (hex,weight,vsize)"""
    raw = struct.pack("<i", version)
    segwit = witnesses is not None
    if segwit: raw += b"\x00\x01"
    raw += varint(len(inputs))
    for txid, vout in inputs:
        raw += bytes.fromhex(txid)[::-1] + struct.pack("<I", vout) + b"\x00" + struct.pack("<I", sequence)
    raw += varint(len(outputs))
    for val, spk in outputs:
        raw += struct.pack("<q", val) + varint(len(spk)) + spk
    if segwit:
        for w in witnesses:
            raw += varint(len(w))
            for item in w: raw += varint(len(item)) + item
    raw += struct.pack("<I", 0)
    stripped = struct.pack("<i", version) + varint(len(inputs))
    for txid, vout in inputs:
        stripped += bytes.fromhex(txid)[::-1] + struct.pack("<I", vout) + b"\x00" + struct.pack("<I", sequence)
    stripped += varint(len(outputs))
    for val, spk in outputs:
        stripped += struct.pack("<q", val) + varint(len(spk)) + spk
    stripped += struct.pack("<I", 0)
    weight = 4 * len(stripped) + (len(raw) - len(stripped))
    return raw.hex(), weight, (weight + 3) // 4

def txid_of(hex_tx):
    raw = bytes.fromhex(hex_tx)
    # strip witness if present for txid
    return hashlib.sha256(hashlib.sha256(_stripped(raw)).digest()).digest()[::-1].hex()

def _stripped(raw):
    ver, off = raw[:4], 4
    if raw[4:6] == b"\x00\x01": seg, off = True, 6
    else: seg = False
    def vi(b, o):
        f = b[o]
        if f < 0xfd: return f, o + 1
        if f == 0xfd: return struct.unpack("<H", b[o+1:o+3])[0], o + 3
        if f == 0xfe: return struct.unpack("<I", b[o+1:o+5])[0], o + 5
        return struct.unpack("<Q", b[o+1:o+9])[0], o + 9
    nin, off = vi(raw, off); ins = b""
    for _ in range(nin):
        segm = raw[off:off+36]; off += 36
        sl, off = vi(raw, off); segm += varint(sl) + raw[off:off+sl]; off += sl
        segm += raw[off:off+4]; off += 4; ins += segm
    nout, off = vi(raw, off); outs = b""
    for _ in range(nout):
        segm = raw[off:off+8]; off += 8
        sl, off = vi(raw, off); segm += varint(sl) + raw[off:off+sl]; off += sl; outs += segm
    return ver + varint(nin) + ins + varint(nout) + outs + raw[-4:]

def make_child(parent_txid, fee_utxos, dest_spk, fee_sats):
    """fee_utxos:[(txid,vout,value,script,control)] version-3 child.

    Sequence 0xfffffffd signals BIP-125 replaceability explicitly (v3 is
    replaceable by default in Core policy, but signalling removes doubt
    when the replacement scenarios below are measured)."""
    inputs = [(parent_txid, 1)] + [(t, v) for t, v, _, _, _ in fee_utxos]
    total = sum(v for _, _, v, _, _ in fee_utxos)
    witnesses = [[]] + [[s, c] for _, _, _, s, c in fee_utxos]
    return ser_tx(3, inputs, [(total - fee_sats, dest_spk)], witnesses,
                  sequence=0xfffffffd)

def _weight_for_totals(totals, dest_spk):
    """Child (weight, vsize) for per-fee-input sig-byte totals.

    Only script/control lengths affect weight, so dummy witness bytes of
    the right length are used and no EC work is done while searching."""
    fake = []
    for t in totals:
        script, _ = build_tapscript(t)
        fake.append(("00" * 32, 0, 200000, b"\x00" * len(script), b"\x00" * 33))
    _, w, vs = make_child("11" * 32, fake, dest_spk, 10000)
    return w, vs

def sized_standin(target_vsize, dest_spk, n_fee=1):
    """Find per-input sig-byte total whose child vsize lands near target."""
    lo, hi = 100, 20000  # 12000 capped the search near 3,361 vB, below the 4,000 vB boundary
    best = None
    while lo <= hi:
        total = (lo + hi) // 2
        _, vs = _weight_for_totals([total] * n_fee, dest_spk)
        if best is None or abs(vs - target_vsize) < abs(best[1] - target_vsize):
            best = (total, vs)
        if vs < target_vsize: lo = total + 1
        elif vs > target_vsize: hi = total - 1
        else: break
    total, vs = best
    # A new 520-byte chunk adds ~35 B of digest/opcode overhead at once, so
    # some vsizes in a ~9 vB window are unattainable; accept the nearest.
    if abs(vs - target_vsize) > 12:
        raise RuntimeError(f"cannot size stand-in to {target_vsize} vB (got {vs})")
    script, _ = build_tapscript(total)
    spk, ctrl = taproot_output(script)
    w, vs = _weight_for_totals([total] * n_fee, dest_spk)
    return total, script, spk, ctrl, vs, w

def scripts_for_exact_weight(target_wu, dest_spk, n_fee=1):
    """Stand-in scripts whose whole child weighs exactly `target_wu`.

    Each extra sig byte adds 1 WU per fee input (plus a jump when a new
    520-byte chunk starts), so a 1-byte scan hits exact weights; for two
    inputs the second total is offset by a byte when parity requires it.
    Returns (totals, scripts)."""
    w_sig, _ = _weight_for_totals([SIG_BYTES] * n_fee, dest_spk)
    start = max(100, SIG_BYTES - (w_sig - target_wu) // n_fee - 200)
    for total in range(start, SIG_BYTES + 4000):
        crossed = False
        for totals in ([total] * n_fee, [total] * (n_fee - 1) + [total - 1]):
            if totals[-1] < 100: continue
            w, _ = _weight_for_totals(totals, dest_spk)
            if w == target_wu:
                return totals, [build_tapscript(t)[0] for t in totals]
            if w > target_wu: crossed = True
        if crossed: break  # weight is monotonic in total; exact was skipped
    raise RuntimeError(f"cannot pad stand-in to exactly {target_wu} WU")

# ---------------------------------------------------------------- JSON-RPC
class RPC:
    def __init__(self, port):
        self.url = f"http://127.0.0.1:{port}/"
        self.auth = ("proof", "proof")
        self._id = 0
    def call(self, method, *params, wallet=None):
        self._id += 1
        url = self.url + (f"wallet/{wallet}" if wallet else "")
        body = json.dumps({"jsonrpc": "1.0", "id": self._id, "method": method,
                           "params": list(params)}).encode()
        req = urllib.request.Request(url, body, {"Content-Type": "application/json"})
        import base64
        req.add_header("Authorization", "Basic " + base64.b64encode(b"proof:proof").decode())
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.loads(r.read())["result"]
        except urllib.error.HTTPError as e:
            data = json.loads(e.read() or b"{}")
            err = (data.get("error") or {}).get("message", str(e))
            raise RuntimeError(f"{method}: {err}") from None

def rpc_try(rpc, method, *params, wallet=None):
    try: return True, rpc.call(method, *params, wallet=wallet)
    except Exception as e: return False, str(e)

def submit_package(rpc, hexes):
    """submitpackage reports some failures in-band, not as RPC errors."""
    try:
        res = rpc.call("submitpackage", hexes)
    except Exception as e:
        return False, str(e)
    if isinstance(res, dict):
        msg = str(res.get("package_msg", ""))
        txr = res.get("tx-results", {}) or {}
        errs = [str(v.get("error", "")) for v in txr.values() if isinstance(v, dict)]
        accepted = msg == "success" and not any(errs)
        return accepted, json.dumps(res)[:1200]
    return bool(res), str(res)

def is_truc_size_reject(res, limit_vb):
    """True only when `res` rejects for the TRUC child-size limit itself.

    Run 52790381017 counted rejections as passes when the child actually
    failed with bad-txns-inputs-missingorspent, so a bare rejection is no
    longer enough: the package message must carry Core's size wording
    ('is too big: <vsize> > <limit> virtual bytes') for this node."""
    s = str(res)
    return "is too big" in s and f"> {limit_vb} virtual bytes" in s

def preflight_child(node, parent_hex, parent_dec, child_hex, fees):
    """Diagnose a package before submitting it (returns (ok, detail)).

    Checks the anchor really is parent vout 1 (0-sat P2A), that every fee
    input is a confirmed, unspent UTXO, and that each fee witness is
    [tapscript, control_block] in that order. A failure here names the
    broken input instead of surfacing as a bare 'transaction failed'."""
    probs = []
    pdec = node.rpc.call("decoderawtransaction", parent_hex)
    if len(pdec["vout"]) < 2 or pdec["vout"][1]["scriptPubKey"]["hex"] != P2A_SCRIPT.hex():
        probs.append("parent vout 1 is not the 0-sat P2A anchor")
    cdec = node.rpc.call("decoderawtransaction", child_hex)
    vin = cdec["vin"]
    if not vin or vin[0]["txid"] != parent_dec["txid"] or vin[0]["vout"] != 1:
        probs.append("child input 0 does not spend parent vout 1 (anchor)")
    if vin and vin[0].get("txinwitness"):
        probs.append("anchor input witness is not empty")
    for i, (txid, vout, _amt, script, ctrl) in enumerate(fees):
        v = vin[i + 1] if i + 1 < len(vin) else {}
        if v.get("txid") != txid or v.get("vout") != vout:
            probs.append(f"fee input {i} prevout mismatch: {v.get('txid')}:{v.get('vout')}")
            continue
        utxo = node.rpc.call("gettxout", txid, vout, True)
        if utxo is None:
            probs.append(f"fee input {i} {txid}:{vout} missing or spent (gettxout null)")
        elif utxo.get("confirmations", 0) < 1:
            probs.append(f"fee input {i} {txid}:{vout} unconfirmed")
        wit = v.get("txinwitness") or []
        if len(wit) != 2 or wit[0] != script.hex() or wit[1] != ctrl.hex():
            probs.append(f"fee input {i} witness is not [tapscript, control_block]")
    return not probs, "; ".join(probs) if probs else "anchor, fee UTXOs and witnesses ok"

# ---------------------------------------------------------------- node driver
class Node:
    def __init__(self, label, bitcoind, workdir, port, limit_vb):
        self.label, self.bitcoind, self.port, self.limit_vb = label, bitcoind, port, limit_vb
        self.dir = os.path.join(workdir, label)
        os.makedirs(self.dir, exist_ok=True)
        self.rpc = RPC(port)
        self.proc = None
    def start(self):
        self.proc = subprocess.Popen(
            [self.bitcoind, "-regtest", f"-datadir={self.dir}", "-server",
             "-rpcuser=proof", "-rpcpassword=proof", f"-rpcport={self.port}",
             "-fallbackfee=0.0002", "-txindex=0", "-listen=0"],
            stdout=open(os.path.join(self.dir, "stdout.log"), "w"),
            stderr=subprocess.STDOUT)
        log = os.path.join(self.dir, "stdout.log")
        for _ in range(120):
            if self.proc.poll() is not None:
                tail = open(log).read()[-2000:] if os.path.exists(log) else ""
                raise RuntimeError(
                    f"{self.label}: bitcoind exited rc={self.proc.returncode}: {tail}")
            try:
                self.rpc.call("getblockchaininfo"); return
            except Exception: time.sleep(0.5)
        tail = open(log).read()[-2000:] if os.path.exists(log) else ""
        raise RuntimeError(f"{self.label}: bitcoind did not start: {tail}")
    def stop(self):
        try: self.rpc.call("stop")
        except Exception: pass
        if self.proc:
            try: self.proc.wait(timeout=30)
            except Exception: self.proc.kill()
    def mine(self, addr, n=1):
        self.rpc.call("generatetoaddress", n, addr)
        try: self.rpc.call("syncwithvalidationinterfacequeue")
        except Exception: pass

def fund_standin(node, script, amount=200_000):
    """Mine a confirmed UTXO paying `amount` to the stand-in P2TR output."""
    spk, ctrl = taproot_output(script)
    addr = bech32m_encode("bcrt", 1, spk[2:])
    txid = node.rpc.call("sendtoaddress", addr, amount / 1e8, "", "", False, None, None, "unset", wallet="proof")
    dec = node.rpc.call("decoderawtransaction", node.rpc.call("getrawtransaction", txid))
    vout = next(o["n"] for o in dec["vout"] if o["scriptPubKey"]["hex"] == spk.hex())
    node.mine(node.addr)
    return (txid, vout, amount, script, ctrl)

def build_parent(node):
    """Version-3, 0-fee parent: wallet input -> [normal, 0-sat P2A]."""
    utxos = node.rpc.call("listunspent", 1, 9999999, [], False, {}, wallet="proof")
    utxos = [u for u in utxos if u["amount"] > 0.01]
    if not utxos: raise RuntimeError("no wallet UTXO for parent")
    u = utxos[0]
    dest = node.rpc.call("getaddressinfo", node.rpc.call("getnewaddress", "", wallet="proof"), wallet="proof")
    dest_spk = bytes.fromhex(dest["scriptPubKey"])
    value = round(u["amount"] * 1e8)
    unsigned, w, vs = ser_tx(3, [(u["txid"], u["vout"])],
                             [(value, dest_spk), (0, P2A_SCRIPT)])
    signed = node.rpc.call("signrawtransactionwithwallet", unsigned, None, wallet="proof")
    if not signed.get("complete"): raise RuntimeError(f"parent signing failed: {signed}")
    dec = node.rpc.call("decoderawtransaction", signed["hex"])
    return signed["hex"], dec, dest_spk

def run_node(label, bitcoind, workdir, port, limit_vb):
    node = Node(label, bitcoind, workdir, port, limit_vb)
    out = {"node": label, "limit_vbytes": limit_vb, "limit_wu": limit_vb * 4,
           "checks": [], "scenarios": {}}
    def check(name, ok, detail=""):
        out["checks"].append({"name": name, "ok": bool(ok), "detail": str(detail)})
        print(f"[{label}] {'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)
    try:
        node.start()
        out["version"] = node.rpc.call("getnetworkinfo")["subversion"]
        node.rpc.call("createwallet", "proof")
        node.addr = node.rpc.call("getnewaddress", "", wallet="proof")
        node.mine(node.addr, 101)
        dest_info = node.rpc.call("getaddressinfo",
                                  node.rpc.call("getnewaddress", "", wallet="proof"), wallet="proof")
        dest_spk = bytes.fromhex(dest_info["scriptPubKey"])

        # main stand-in: exactly 5,777 B of hash-checked data
        script, chunks = build_tapscript(SIG_BYTES)
        out["tapscript_size"] = len(script)
        out["chunks"] = [len(c) for c in chunks]
        fee1 = fund_standin(node, script)
        fee2 = fund_standin(node, script)

        parent_hex, parent_dec, _ = build_parent(node)
        out["parent"] = {"weight": parent_dec["weight"], "vsize": parent_dec["vsize"],
                         "post_weight_wu": 501,
                         "input_type": ("wallet P2WPKH: getnewaddress default bech32 "
                                        "address, coinbase-funded UTXO")}
        ok, res = rpc_try(node.rpc, "sendrawtransaction", parent_hex)
        out["parent_alone"] = {"accepted": ok, "result": str(res)}
        # This scenario is specifically about the min-relay-fee rule, so it
        # is the one rejection that must NOT be a TRUC size rejection.
        check("parent alone rejected (0-fee)",
              not ok and "min relay fee" in str(res), res)

        for name, n_fee in (("child_1fee", 1), ("child_2fee", 2)):
            # Build the fee list inside the loop: a list built in the for
            # statement is evaluated once, before the refresh below, so in run
            # 52799786760 child_2fee reused the fee1 that an accepted and mined
            # child_1fee had already spent (gettxout null on both patched nodes).
            fees = [fee1] if n_fee == 1 else [fee1, fee2]
            child_hex, w, vs = make_child(parent_dec["txid"], fees, dest_spk, 20_000)
            dec = node.rpc.call("decoderawtransaction", child_hex)
            entry_vsize = dec["vsize"]
            expect_ok = entry_vsize <= limit_vb
            pf_ok, pf = preflight_child(node, parent_hex, parent_dec, child_hex, fees)
            ok, res = submit_package(node.rpc, [parent_hex, child_hex])
            sc = {"weight": dec["weight"], "vsize": dec["vsize"], "fee_sats": 20_000,
                  "preflight": pf,
                  "witness_bytes_fee_input": len(script) + len(fees[0][4]) + 4,
                  "expected_accept": expect_ok, "accepted": ok, "result": str(res)[:800]}
            if ok:
                mem = node.rpc.call("getrawmempool")
                sc["in_mempool"] = parent_dec["txid"] in mem and dec["txid"] in mem
                try:
                    e = node.rpc.call("getmempoolentry", dec["txid"])
                    sc["mempool_vsize"] = e["vsize"]; sc["mempool_weight"] = e.get("weight")
                except Exception as ex: sc["mempool_entry_error"] = str(ex)
                if name == "child_1fee" and expect_ok:
                    node.mine(node.addr); sc["mined"] = True
                else:
                    # clear mempool for the next scenario by mining
                    node.mine(node.addr); sc["mined"] = True
            out["scenarios"][name] = sc
            # A rejection only counts when it is the TRUC size limit (see
            # is_truc_size_reject); any other reason is a FAIL.
            good = pf_ok and ok == expect_ok and (expect_ok or is_truc_size_reject(res, limit_vb))
            if ok: good = good and sc.get("in_mempool", False)
            check(f"{name} package {'accepted' if expect_ok else 'rejected'} "
                  f"(vsize {entry_vsize} vs limit {limit_vb})", good,
                  f"preflight: {pf} | {str(res)[:300]}")
            # Fresh parent + fee inputs for the next scenario. Fund FIRST:
            # build_parent only signs (never broadcasts), so funding after
            # it lets the wallet spend the parent's own input in a funding
            # tx, confirming a spend of the coin the parent needs. That is
            # what failed child_2fee in run 52790381017 with
            # bad-txns-inputs-missingorspent on every node.
            if name == "child_1fee":
                fee1 = fund_standin(node, script); fee2 = fund_standin(node, script)
                parent_hex, parent_dec, _ = build_parent(node)

        # boundary controls: just under / just over this node's limit
        for tag, target in (("just_under", limit_vb - 10), ("just_over", limit_vb + 10)):
            tot, bscript, _, bctrl, bvs, _ = sized_standin(target, dest_spk)
            bfee = fund_standin(node, bscript)  # fund before build_parent (above)
            p_hex, p_dec, _ = build_parent(node)
            child_hex, w, vs = make_child(p_dec["txid"], [bfee], dest_spk, 20_000)
            pf_ok, pf = preflight_child(node, p_hex, p_dec, child_hex, [bfee])
            ok, res = submit_package(node.rpc, [p_hex, child_hex])
            # Expectation follows the measured vsize vs the limit (chunk
            # overhead can shift the attainable size a few vB off target).
            want = vs <= limit_vb
            out["scenarios"][tag] = {"target_vsize": target, "actual_vsize": vs,
                                     "sig_bytes": tot, "accepted": ok, "result": str(res)[:500]}
            good = pf_ok and ok == want and (want or is_truc_size_reject(res, limit_vb))
            check(f"{tag} ({vs} vB)", good, f"preflight: {pf} | {str(res)[:300]}")
            if ok: node.mine(node.addr)

        # exact post weights: stand-in padded so the whole child weighs
        # exactly the post's modelled 6,378 WU (1 fee input) / 12,377 WU (2)
        for name, target_wu, n_fee in (("exact_post_1fee", POST["child_1fee_weight_wu"], 1),
                                       ("exact_post_2fee", POST["child_2fee_weight_wu"], 2)):
            totals, scripts = scripts_for_exact_weight(target_wu, dest_spk, n_fee)
            fees = [fund_standin(node, s) for s in scripts]
            p_hex, p_dec, _ = build_parent(node)
            child_hex, w, vs = make_child(p_dec["txid"], fees, dest_spk, 20_000)
            dec = node.rpc.call("decoderawtransaction", child_hex)
            expect_ok = dec["vsize"] <= limit_vb
            pf_ok, pf = preflight_child(node, p_hex, p_dec, child_hex, fees)
            ok, res = submit_package(node.rpc, [p_hex, child_hex])
            out["scenarios"][name] = {
                "target_weight_wu": target_wu, "weight": dec["weight"],
                "vsize": dec["vsize"], "sig_bytes_per_input": totals,
                "preflight": pf,
                "expected_accept": expect_ok, "accepted": ok,
                "result": str(res)[:800]}
            good = (pf_ok and dec["weight"] == target_wu and ok == expect_ok
                    and (expect_ok or is_truc_size_reject(res, limit_vb)))
            check(f"{name} exact {target_wu} WU ({dec['vsize']} vB vs limit {limit_vb})",
                  good, f"preflight: {pf} | {str(res)[:300]}")
            if ok: node.mine(node.addr)

        out.update(measure_cost(node, dest_spk, build_parent, fund_standin,
                                parent_dec, out))
        cost = out["cost"]
        check("largest pinned child accepted "
              f"({cost['largest_child_weight']} WU, "
              f"{cost['worst_case_share_of_400k_wu_pct']}% of 400,000 WU)",
              cost["largest_accepted"], cost["largest_result"])
        check("replacement of pinned child succeeded (lowest fee recorded)",
              cost.get("replacement_fee_sats") is not None,
              json.dumps(cost.get("replacement_attempts", []))[:400])
    finally:
        node.stop()
    out["ok"] = all(c["ok"] for c in out["checks"])
    return out

def measure_cost(node, dest_spk, build_parent_fn, fund_fn, _pdec, out):
    """Largest accepted child + a pinning/replacement attempt (measured, not asserted)."""
    limit = node.limit_vb
    tot, script, _, ctrl, vs, w = sized_standin(limit - 5, dest_spk)
    fee = fund_fn(node, script)
    # Pre-fund the replacement fee inputs BEFORE the big child enters the
    # mempool: fund_fn mines a block, which would mine (and un-pin) the big
    # child and spend the anchor the replacement must conflict on. Run
    # 52790381017 funded them afterwards, so both replacements failed with
    # bad-txns-inputs-missingorspent and no fee was ever measured.
    small_script = build_tapscript(600)[0]
    repl_fees = [fund_fn(node, small_script) for _ in range(5)]
    p_hex, p_dec, _ = build_parent_fn(node)
    low_fee = max(vs, 1000)  # ~1 sat/vB: cheapest max-size child
    big_hex, bw, bvs = make_child(p_dec["txid"], [fee], dest_spk, low_fee)
    ok, res = submit_package(node.rpc, [p_hex, big_hex])
    m = {"largest_child_target_vsize": limit - 5, "largest_child_vsize": bvs,
         "largest_child_weight": bw, "largest_accepted": ok,
         "largest_result": str(res)[:400], "big_child_fee_sats": low_fee,
         "worst_case_share_of_400k_wu_pct": round(100.0 * bw / STANDARD_TX_MAX_WEIGHT, 2),
         "ratio_vs_stock_4000wu": round(bw / 4000.0, 2)}
    if ok:
        # Every replacement spends the same parent anchor (vout 1) as the
        # big child, so it genuinely conflicts on it, and the big child is
        # still sitting in the mempool: nothing is mined between its
        # acceptance above and the attempts below. The parent is already
        # in the mempool, so a single sendrawtransaction can carry the
        # replacement; submitpackage is not needed.
        mem = node.rpc.call("getrawmempool")
        big_txid = node.rpc.call("decoderawtransaction", big_hex)["txid"]
        m["replacement_conflict"] = "all children spend parent vout 1 (0-sat P2A anchor)"
        m["pinned_child_in_mempool"] = big_txid in mem
        _, _, svs = make_child(p_dec["txid"], [repl_fees[0]], dest_spk, 0)
        # BIP-125: a replacement must beat the replaced fee plus 1 sat/vB
        # of its own vsize. Try fees in increasing order and record the
        # lowest one the node accepts.
        required = low_fee + svs
        ladder = sorted({500, 1500, required, required + 1000, required + 10_000})
        attempts, lowest = [], None
        for i, fee_sats in enumerate(ladder):
            r_hex, _, _ = make_child(p_dec["txid"], [repl_fees[i]], dest_spk, fee_sats)
            ok_r, res_r = rpc_try(node.rpc, "sendrawtransaction", r_hex)
            attempts.append({"fee_sats": fee_sats, "accepted": ok_r,
                             "result": str(res_r)[:300]})
            if ok_r:
                lowest = fee_sats
                break
        m.update({"bip125_min_replacement_fee_sats": required,
                  "replacement_attempts": attempts,
                  "replacement_fee_sats": lowest})
        node.mine(node.addr)
    print(f"[{node.label}] cost: {json.dumps(m)}", flush=True)
    return {"cost": m}

POST = {"parent_weight_wu": 501, "child_1fee_weight_wu": 6378,
        "child_2fee_weight_wu": 12377, "sig_bytes": SIG_BYTES}

def selftest():
    """Offline size arithmetic only; no node. Exits 0 if builder is sane."""
    script, chunks = build_tapscript(SIG_BYTES)
    assert sum(len(c) for c in chunks) == SIG_BYTES, chunks
    assert all(len(c) <= 520 for c in chunks)
    spk, ctrl = taproot_output(script)
    dest = bytes.fromhex("0014" + "00" * 20)
    fee = [("00" * 32, 0, 200000, script, ctrl)]
    _, w1, v1 = make_child("11" * 32, fee, dest, 20000)
    _, w2, v2 = make_child("11" * 32, fee * 2, dest, 20000)
    exact = {}
    for n_fee, target in ((1, POST["child_1fee_weight_wu"]), (2, POST["child_2fee_weight_wu"])):
        totals, _scripts = scripts_for_exact_weight(target, dest, n_fee)
        ew, evs = _weight_for_totals(totals, dest)
        assert ew == target, (n_fee, ew, target)
        exact[f"exact_{n_fee}fee"] = {"weight": ew, "vsize": evs, "sig_bytes": totals}
    print(json.dumps({"tapscript_size": len(script), "chunks": [len(c) for c in chunks],
                      "child_1fee_weight": w1, "child_1fee_vsize": v1,
                      "child_2fee_weight": w2, "child_2fee_vsize": v2,
                      "exact_post_weights": exact,
                      "post": POST}, indent=2))
    assert v1 > 1000 and v1 <= 3000, v1
    # Rejection-reason gate: only Core's TRUC size wording counts.
    good = ('{"package_msg": "TRUC-violation, version=3 child tx ab is too big: '
            '1692 > 1000 virtual bytes"}')
    wrong = '{"package_msg": "transaction failed", "error": "bad-txns-inputs-missingorspent"}'
    assert is_truc_size_reject(good, 1000)
    assert not is_truc_size_reject(good, 3000)
    assert not is_truc_size_reject(wrong, 1000)
    print(json.dumps({"rejection_gate_selftest": "ok"}))
    return 0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stock"); ap.add_argument("--patched3000"); ap.add_argument("--patched4000")
    ap.add_argument("--workdir", default="truc-proof-work")
    ap.add_argument("--out", default="truc-rescue-summary.json")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest: return selftest()
    if not (a.stock and a.patched3000 and a.patched4000):
        ap.error("--stock, --patched3000 and --patched4000 are required")
    specs = [("stock", a.stock, 1000), ("patched3000", a.patched3000, 3000),
             ("patched4000", a.patched4000, 4000)]
    results, port = [], 28741
    for label, binary, limit in specs:
        results.append(run_node(label, os.path.abspath(binary), a.workdir, port, limit))
        port += 1
    summary = {"post_claims": POST,
               "post_comparison": {
                   "child_1fee_measured_wu_stock_run": results[0]["scenarios"]["child_1fee"]["weight"],
                   "child_2fee_measured_wu_stock_run": results[0]["scenarios"]["child_2fee"]["weight"],
                   "parent_measured_wu_stock_run": results[0]["parent"]["weight"]},
               "nodes": results,
               "framing_note": ("Raising the child cap raises worst-case pinned-child "
                                "weight linearly; share of the 400,000 WU standardness "
                                "cap is in each node's cost block. See README.")}
    with open(a.out, "w") as f: json.dump(summary, f, indent=2)
    print("\n| node | limit (vB) | 1-fee child | 2-fee child | just under | just over | worst pinned (WU) | % of 400k WU |")
    print("|---|---|---|---|---|---|---|---|")
    for r in results:
        s = r["scenarios"]
        print(f"| {r['node']} | {r['limit_vbytes']} | "
              f"{s['child_1fee']['weight']} WU {'OK' if s['child_1fee']['accepted'] else 'REJ'} | "
              f"{s['child_2fee']['weight']} WU {'OK' if s['child_2fee']['accepted'] else 'REJ'} | "
              f"{'OK' if s['just_under']['accepted'] else 'REJ'} | "
              f"{'OK' if s['just_over']['accepted'] else 'REJ'} | "
              f"{r['cost']['largest_child_weight']} | {r['cost']['worst_case_share_of_400k_wu_pct']} |")
    print(f"\nJSON summary written to {a.out}")
    return 0 if all(r["ok"] for r in results) else 1

if __name__ == "__main__":
    sys.exit(main())


