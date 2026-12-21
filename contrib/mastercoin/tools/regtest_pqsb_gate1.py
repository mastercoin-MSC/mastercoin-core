#!/usr/bin/env python3
"""Gate 1 live regtest attribution driver for the PQSB prototype (issue #65).

Standing condition: PQSB-SegWit carries an 80-96 bit in-flight
forgery-resistance window at published profiles; Config A QSB remains the
high-assurance treasury line; this runs at prototype parameters
(PuzzleParams::prototype_test(), fixed public seed) and proves
attribution/policy only, never a security profile. REGTEST ONLY.

Flow: start omnicored with DEFAULT mempool policy (no -acceptnonstdtxn) ->
mine -> issue managed property -> grant (Type 55) to the PQSB P2SH-P2WSH
address -> fund that P2SH output with BTC -> grind+build the Class C spend
with the crate's gate1_regtest example -> testmempoolaccept differential
(valid/stranger/duplicate/short) -> broadcast -> assert mempool entry ->
mine -> omni_gettransaction attribution + balances.

The evidence JSON is written with flush+fsync BEFORE the daemon is stopped
or the datadir removed, and also on failure. Stdlib Python only.

Offline check (no daemon, no binaries):
  python3 contrib/mastercoin/tools/regtest_pqsb_gate1.py --offline-selfcheck
Live run: see doc/mastercoin/PQSB-GATE1-REGTEST-PROOF.md section 5.
"""
import argparse, base64, hashlib, hmac, json, os, shutil, socket, subprocess, sys, tempfile, time
import urllib.error, urllib.request
from decimal import Decimal
from pathlib import Path

ISSUER_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA"  # k=1, regtest fixture
ISSUER_ADDR = "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r"
USER_ADDR = "mg8Jz5776UdyiYcBb9Z873NTozEiADRW5H"  # k=2, regtest fixture
FUNDING_SATS = 100_000
RECIPIENT_SATS = 1_000
CHANGE_SATS = 90_000
GRANT_AMOUNT = 500_000_000   # 5.00000000 divisible
SEND_AMOUNT = 125_000_000    # 1.25000000
FUNDING_FEE = 10_000
MTP_MARGIN = 7200            # BIP113: grind locktime strictly below tip MTP

# --- pure-python RIPEMD160 (from the published spec; vector-checked below) ---
_RL = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
       3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,
       4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13]
_RR = [5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
       15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,
       12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11]
_SL = [11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
       11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
       9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6]
_SR = [8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
       9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,
       8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11]
_KL = [0x00000000,0x5A827999,0x6ED9EBA1,0x8F1BBCDC,0xA953FD4E]
_KR = [0x50A28BE6,0x5C4DD124,0x6D703EF3,0x7A6D76E9,0x00000000]
def _rol(x,n): return ((x<<n)|(x>>(32-n))) & 0xFFFFFFFF
def _f(j,x,y,z):
    if j<16: return x^y^z
    if j<32: return (x&y)|(~x&z)
    if j<48: return (x|~y)^z
    if j<64: return (x&z)|(y&~z)
    return x^(y|~z)
def ripemd160(data: bytes) -> bytes:
    try:
        return hashlib.new("ripemd160", data).digest()
    except Exception:
        pass
    h = [0x67452301,0xEFCDAB89,0x98BADCFE,0x10325476,0xC3D2E1F0]
    ml = len(data)*8
    data += b"\x80" + b"\x00"*(((56-(len(data)+1))%64)) + ml.to_bytes(8,"little")
    for off in range(0,len(data),64):
        X = [int.from_bytes(data[off+4*i:off+4*i+4],"little") for i in range(16)]
        al,bl,cl,dl,el = h; ar,br,cr,dr,er = h
        for j in range(80):
            t = (_rol((al+_f(j,bl,cl,dl)+X[_RL[j]]+_KL[j//16])&0xFFFFFFFF,_SL[j])+el)&0xFFFFFFFF
            al,el,dl,cl,bl = el,dl,_rol(cl,10),bl,t
            t = (_rol((ar+_f(79-j,br,cr,dr)+X[_RR[j]]+_KR[j//16])&0xFFFFFFFF,_SR[j])+er)&0xFFFFFFFF
            ar,er,dr,cr,br = er,dr,_rol(cr,10),br,t
        t = (h[1]+cl+dr)&0xFFFFFFFF
        h = [(h[2]+dl+er)&0xFFFFFFFF,(h[3]+el+ar)&0xFFFFFFFF,(h[4]+al+br)&0xFFFFFFFF,
             (h[0]+bl+cr)&0xFFFFFFFF,t]
    return b"".join(x.to_bytes(4,"little") for x in h)
def sha256(b): return hashlib.sha256(b).digest()
def hash160(b): return ripemd160(sha256(b))
def sha256d(b): return sha256(sha256(b))

# --- secp256k1 (regtest fixture keys only) ---
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
def _add(a,b):
    if a is None: return b
    if b is None: return a
    if a[0]==b[0] and a[1]!=b[1]: return None
    m = ((3*a[0]*a[0])*pow(2*a[1],P-2,P) if a==b else (b[1]-a[1])*pow(b[0]-a[0],P-2,P))%P
    x = (m*m-a[0]-b[0])%P
    return (x,(m*(a[0]-x)-a[1])%P)
def _mul(k,pt=G):
    r=None
    while k:
        if k&1: r=_add(r,pt)
        pt=_add(pt,pt); k>>=1
    return r
def pubkey_compressed(k: int) -> bytes:
    x,y = _mul(k)
    return (b"\x03" if y&1 else b"\x02") + x.to_bytes(32,"big")
def _rfc6979(k: int, h32: bytes) -> int:
    bx = k.to_bytes(32,"big"); bh = (int.from_bytes(h32,"big")%N).to_bytes(32,"big")
    v=b"\x01"*32; kk=b"\x00"*32
    for s in (b"\x00",b"\x01"):
        kk = hmac.new(kk, v+s+bx+bh, hashlib.sha256).digest()
        v = hmac.new(kk, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(kk, v, hashlib.sha256).digest()
        c = int.from_bytes(v,"big")
        if 1<=c<N: return c
        kk = hmac.new(kk, v+b"\x00", hashlib.sha256).digest()
        v = hmac.new(kk, v, hashlib.sha256).digest()
def ecdsa_sign(k: int, h32: bytes):
    z=int.from_bytes(h32,"big"); nonce=_rfc6979(k,h32)
    r=_mul(nonce)[0]%N; s=(pow(nonce,N-2,N)*(z+r*k))%N
    return r,(N-s if s>N//2 else s)
def ecdsa_verify(pub: bytes, h32: bytes, sig) -> bool:
    r,s=sig
    if not (1<=r<N and 1<=s<N): return False
    x=int.from_bytes(pub[1:33],"big"); y=pow((x*x*x+7)%P,(P+1)//4,P)
    if (y&1)!=(pub[0]&1): y=P-y
    w=pow(s,N-2,N); pt=_add(_mul(int.from_bytes(h32,"big")*w%N),_mul(r*w%N,(x,y)))
    return pt is not None and pt[0]%N==r
def der_sig(r,s) -> bytes:
    def e(v):
        b=v.to_bytes((v.bit_length()+7)//8 or 1,"big")
        return b"\x00"+b if b[0]&0x80 else b
    rb,sb=e(r),e(s)
    return b"\x30"+bytes([4+len(rb)+len(sb)])+b"\x02"+bytes([len(rb)])+rb+b"\x02"+bytes([len(sb)])+sb

# --- base58check / scripts ---
B58="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def b58decode_check(s: str) -> bytes:
    n=0
    for c in s: n=n*58+B58.index(c)
    raw=n.to_bytes((n.bit_length()+7)//8,"big")
    raw=b"\x00"*(len(s)-len(s.lstrip("1")))+raw
    assert sha256d(raw[:-4])[:4]==raw[-4:], "base58 checksum"
    return raw[:-4]
def b58encode_check(payload: bytes) -> str:
    raw=payload+sha256d(payload)[:4]; n=int.from_bytes(raw,"big"); out=""
    while n: n,r=divmod(n,58); out=B58[r]+out
    return "1"*(len(raw)-len(raw.lstrip(b"\x00")))+out
def addr_to_script(addr: str) -> bytes:
    p=b58decode_check(addr); ver,hh=p[0],p[1:]
    assert len(hh)==20
    if ver==0x6F: return b"\x76\xa9\x14"+hh+b"\x88\xac"      # regtest P2PKH
    if ver==0xC4: return b"\xa9\x14"+hh+b"\x87"              # regtest P2SH
    raise AssertionError(f"non-regtest version byte {ver:#04x} for {addr}")
def p2pkh_addr_regtest(pub: bytes) -> str:
    return b58encode_check(b"\x6f"+hash160(pub))

# --- legacy tx build/parse (single-input funding tx) ---
def varint(n):
    if n<0xFD: return bytes([n])
    if n<=0xFFFF: return b"\xfd"+n.to_bytes(2,"little")
    return b"\xfe"+n.to_bytes(4,"little")
def build_funding_tx(coinbase_txid: str, coinbase_vout: int, in_sats: int,
                     pqsb_script: bytes, issuer_priv: int = 1):
    issuer_script = addr_to_script(ISSUER_ADDR)
    change = in_sats - FUNDING_SATS - FUNDING_FEE
    outs = [(FUNDING_SATS,pqsb_script),(change,issuer_script)]
    prev = bytes.fromhex(coinbase_txid)[::-1]
    def ser(script_sig: bytes, sighash=False):
        tx = (2).to_bytes(4,"little")+varint(1)+prev+coinbase_vout.to_bytes(4,"little") \
             + varint(len(script_sig))+script_sig+b"\xff\xff\xff\xff"+varint(len(outs))
        for v,sc in outs: tx += v.to_bytes(8,"little")+varint(len(sc))+sc
        tx += (0).to_bytes(4,"little")
        return tx + ((1).to_bytes(4,"little") if sighash else b"")
    digest = sha256d(ser(issuer_script, sighash=True))
    pub = pubkey_compressed(issuer_priv)
    sig = der_sig(*ecdsa_sign(issuer_priv, digest)) + b"\x01"
    script_sig = varint(len(sig))+sig+varint(len(pub))+pub
    raw = ser(script_sig)
    return raw, sha256d(raw)[::-1].hex(), digest, sig, pub

def offline_selfcheck() -> int:
    assert ripemd160(b"").hex()=="9c1185a5c5e9fc54612808977ee8f548b2258d31"
    assert ripemd160(b"abc").hex()=="8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    assert ripemd160(b"message digest").hex()=="5d0689ef49d2fae572b881b123a85ffa21595f36"
    assert p2pkh_addr_regtest(pubkey_compressed(1))==ISSUER_ADDR
    assert p2pkh_addr_regtest(pubkey_compressed(2))==USER_ADDR
    fake_script = addr_to_script("2NEpo7TZRRrLZSi2U") if False else b"\xa9\x14"+bytes(range(1,21))+b"\x87"
    raw,txid,digest,sig,pub = build_funding_tx("11"*32, 0, 5_000_000_000, fake_script)
    assert len(txid)==64 and raw[:4]==(2).to_bytes(4,"little")
    # DER-decode signature and verify independently of the signer.
    body = sig[:-1]; assert body[0]==0x30
    rl=body[3]; r=int.from_bytes(body[4:4+rl],"big"); sl=body[5+rl]; s=int.from_bytes(body[6+rl:6+rl+sl],"big")
    assert ecdsa_verify(pub, digest, (r,s)), "funding signature self-verify"
    assert not ecdsa_verify(pub, sha256d(b"other"), (r,s))
    print("offline-selfcheck: PASS (ripemd160 vectors, k=1/k=2 addresses, RFC6979 funding-tx signature)")
    return 0

# --- RPC / process plumbing (recorded into evidence) ---
class Recorder:
    def __init__(self): self.commands=[]
    def cli(self, argv):
        self.commands.append({"kind":"subprocess","argv":[str(a) for a in argv]})
        p=subprocess.run(argv, capture_output=True, text=True, timeout=120)
        if p.returncode!=0:
            raise RuntimeError(f"command failed {argv}\nstdout:{p.stdout}\nstderr:{p.stderr}")
        return json.loads(p.stdout.strip())
    def rpc(self, url, headers, method, params=None):
        self.commands.append({"kind":"rpc","method":method,"params":params or []})
        payload=json.dumps({"jsonrpc":"2.0","id":"gate1","method":method,"params":params or []}).encode()
        req=urllib.request.Request(url, data=payload, method="POST",
                                   headers={"Content-Type":"application/json", **headers})
        try:
            with urllib.request.urlopen(req, timeout=30) as r: text=r.read().decode()
        except urllib.error.HTTPError as e:
            text=e.read().decode(errors="replace")
        return json.loads(text) if text.strip() else {}
    def rpc_ok(self, url, headers, method, params=None):
        body=self.rpc(url,headers,method,params)
        assert body.get("error") is None and body.get("result") is not None, f"{method}: {body}"
        return body["result"]
def free_port():
    with socket.socket() as s: s.bind(("127.0.0.1",0)); return s.getsockname()[1]
def sats(v): return int(Decimal(str(v))*100_000_000)
def find_out(tx, addr):
    for o in tx["vout"]:
        if o.get("scriptPubKey",{}).get("address")==addr: return o["n"], sats(o["value"])
    raise RuntimeError(f"no output to {addr} in {tx.get('txid')}")

def main() -> int:
    ap=argparse.ArgumentParser(description=__doc__.splitlines()[0])
    root=Path(__file__).resolve().parents[3]
    ap.add_argument("--offline-selfcheck", action="store_true")
    ap.add_argument("--omnicored", default=str(root/"src"/"omnicored"))
    ap.add_argument("--issuer-bin", default=str(root/"rust"/"target"/"release"/"mastercoin-issuer"))
    ap.add_argument("--gate1-bin", default=str(root/"rust"/"target"/"release"/"examples"/"gate1_regtest"))
    ap.add_argument("--evidence", default="gate1_evidence.json")
    ap.add_argument("--keep-datadir", action="store_true")
    a=ap.parse_args()
    if a.offline_selfcheck: return offline_selfcheck()
    for p in (a.omnicored,a.issuer_bin,a.gate1_bin):
        if not Path(p).is_file(): print(f"ERROR: binary not found: {p}",file=sys.stderr); return 2
    rec=Recorder(); ev={"gate":"issue65-gate1","commands":rec.commands,"result":"NOT_RUN"}
    tmp=Path(tempfile.mkdtemp(prefix="pqsb-gate1-")); proc=None; log_fh=None
    rpc_port,p2p_port=free_port(),free_port()
    user,pw="gate1rpc","gate1pass_regtest_only"
    headers={"Authorization":"Basic "+base64.b64encode(f"{user}:{pw}".encode()).decode()}
    url=f"http://127.0.0.1:{rpc_port}/"
    try:
        target=rec.cli([a.gate1_bin,"funding-target"]); ev["funding_target"]=target
        pqsb_addr=target["pqsb_address"]
        assert target["counted_ops"]<=201 and target["witness_script_len"]<=3600
        assert addr_to_script(pqsb_addr).hex()==target["script_pubkey_hex"], "P2SH address/script mismatch"
        argv=[a.omnicored,"-regtest",f"-datadir={tmp}",f"-rpcport={rpc_port}",f"-port={p2p_port}",
              "-rpcbind=127.0.0.1","-rpcallowip=127.0.0.1",f"-rpcuser={user}",f"-rpcpassword={pw}",
              "-txindex=1","-server=1","-listen=0","-printtoconsole=0","-omniactivationallowsender=any"]
        assert not any("acceptnonstdtxn" in x for x in argv), "Gate 1 must use default policy"
        ev["daemon_argv"]=[x if "rpcpassword" not in x else "-rpcpassword=<redacted>" for x in argv]
        rec.commands.append({"kind":"subprocess","argv":ev["daemon_argv"]})
        log_fh=open(tmp/"omnicored.stderr.log","wb")
        proc=subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=log_fh)
        deadline=time.time()+30
        while True:
            try:
                info=rec.rpc_ok(url,headers,"getblockchaininfo"); break
            except Exception:
                if time.time()>deadline or proc.poll() is not None: raise RuntimeError("omnicored did not start")
                time.sleep(0.25)
        assert info["chain"]=="regtest", f"REGTEST ONLY, daemon says {info['chain']}"
        ev["omni_getinfo"]=rec.rpc_ok(url,headers,"omni_getinfo")
        cw=rec.rpc(url,headers,"createwallet",["regtest"])  # tolerate -32601 (disable-wallet builds)
        if cw.get("error") and cw["error"].get("code")!=-32601: raise RuntimeError(f"createwallet: {cw}")
        def mine(n=1):
            h=rec.rpc_ok(url,headers,"generatetoaddress",[n,ISSUER_ADDR])
            rec.rpc_ok(url,headers,"syncwithvalidationinterfacequeue"); return h
        def coinbase(height):
            bh=rec.rpc_ok(url,headers,"getblockhash",[height])
            blk=rec.rpc_ok(url,headers,"getblock",[bh,2]); tx=blk["tx"][0]
            v,s=find_out(tx,ISSUER_ADDR); return tx["txid"],v,s
        mine(101)
        cb1=coinbase(1)
        issue=rec.cli([a.issuer_bin,"issue-managed","--name","Gate1USD","--category","Fin",
                       "--subcategory","USD","--url","https://msc.dev","--data","gate1",
                       "--ecosystem","1","--divisible","--utxo",f"{cb1[0]}:{cb1[1]}:{cb1[2]}:p2pkh:{ISSUER_WIF}",
                       "--change",ISSUER_ADDR,"--rate","5"])
        issue_txid=rec.rpc_ok(url,headers,"sendrawtransaction",[issue["raw_tx_hex"]])
        assert issue_txid==issue["txid"]; mine()
        props=rec.rpc_ok(url,headers,"omni_listproperties")
        prop=next(p["propertyid"] for p in props if p.get("name")=="Gate1USD")
        ev["property_id"]=prop; ev["issue_txid"]=issue_txid
        itx=rec.rpc_ok(url,headers,"getrawtransaction",[issue_txid,True])
        iv,isats=find_out(itx,ISSUER_ADDR)
        grant=rec.cli([a.issuer_bin,"mint","--property",str(prop),"--amount",str(GRANT_AMOUNT),
                       "--to",pqsb_addr,"--utxo",f"{issue_txid}:{iv}:{isats}:p2pkh:{ISSUER_WIF}",
                       "--change",ISSUER_ADDR,"--rate","5"])
        grant_txid=rec.rpc_ok(url,headers,"sendrawtransaction",[grant["raw_tx_hex"]])
        mine(); ev["grant_txid"]=grant_txid
        bal=rec.rpc_ok(url,headers,"omni_getbalance",[pqsb_addr,prop]); ev["pqsb_balance_after_grant"]=bal
        assert bal["balance"]=="5.00000000", bal
        cb2=coinbase(2)
        raw,funding_txid,_,_,_=build_funding_tx(cb2[0],cb2[1],cb2[2],bytes.fromhex(target["script_pubkey_hex"]))
        assert rec.rpc_ok(url,headers,"sendrawtransaction",[raw.hex()])==funding_txid
        mine(); ev["funding_txid"]=funding_txid; ev["funding_raw_hex"]=raw.hex()
        ftx=rec.rpc_ok(url,headers,"getrawtransaction",[funding_txid,True])
        fv,fs=find_out(ftx,pqsb_addr); assert fs==FUNDING_SATS
        info=rec.rpc_ok(url,headers,"getblockchaininfo"); tip_mtp=int(info["mediantime"])
        grind_mtp=tip_mtp-MTP_MARGIN
        ev["tip_mediantime"]=tip_mtp; ev["grind_mtp"]=grind_mtp
        spend=rec.cli([a.gate1_bin,"build-spend","--funding-txid",funding_txid,"--funding-vout",str(fv),
                       "--funding-value-sats",str(fs),"--mtp",str(grind_mtp),"--recipient",USER_ADDR,
                       "--recipient-sats",str(RECIPIENT_SATS),"--change",ISSUER_ADDR,
                       "--change-sats",str(CHANGE_SATS),"--property-id",str(prop),"--amount",str(SEND_AMOUNT)])
        ev["build_spend"]=spend
        assert spend["pqsb_address"]==pqsb_addr and spend["valid"]["script_eval"] and spend["valid"]["mirror"]
        diff={}
        for name,rawhex in [("valid",spend["spend_raw_hex"])]+[(k,v["raw_hex"]) for k,v in spend["variants"].items()]:
            res=rec.rpc_ok(url,headers,"testmempoolaccept",[[rawhex]])
            mirror=spend["valid"] if name=="valid" else spend["variants"][name]
            diff[name]={"script_eval":mirror["script_eval"],"script_eval_error":mirror["script_eval_error"],
                        "mirror":mirror["mirror"],"daemon":res[0]}
            assert bool(res[0].get("allowed"))==bool(mirror["script_eval"]), \
                f"SCRIPT DIFFERENTIAL DIVERGENCE case={name}: script_eval={mirror['script_eval']} daemon={res[0]}"
        ev["script_differential"]=diff
        spend_txid=rec.rpc_ok(url,headers,"sendrawtransaction",[spend["spend_raw_hex"]])
        assert spend_txid==spend["spend_txid"]; ev["spend_txid"]=spend_txid
        ev["mempool_entry_before_mining"]=rec.rpc_ok(url,headers,"getmempoolentry",[spend_txid])
        mine()
        rec_tx=rec.rpc_ok(url,headers,"omni_gettransaction",[spend_txid]); ev["omni_gettransaction"]=rec_tx
        assert rec_tx.get("sendingaddress")==pqsb_addr, rec_tx
        assert rec_tx.get("referenceaddress")==USER_ADDR, rec_tx
        assert rec_tx.get("valid")==True, rec_tx
        assert rec_tx.get("propertyid")==prop and rec_tx.get("amount")=="1.25000000", rec_tx
        ev["balances_after"]={"pqsb":rec.rpc_ok(url,headers,"omni_getbalance",[pqsb_addr,prop]),
                              "recipient":rec.rpc_ok(url,headers,"omni_getbalance",[USER_ADDR,prop])}
        assert ev["balances_after"]["pqsb"]["balance"]=="3.75000000"
        assert ev["balances_after"]["recipient"]["balance"]=="1.25000000"
        txs=rec.rpc_ok(url,headers,"omni_listtransactions",[pqsb_addr,10])
        assert any(t.get("txid")==spend_txid for t in txs), txs
        ev["result"]="PASS"
        print(f"GATE 1 PASS funding={funding_txid} spend={spend_txid} sender={pqsb_addr}")
        return 0
    except Exception as e:
        ev["result"]="FAIL"; ev["error"]=repr(e)
        print(f"GATE 1 FAIL: {e}", file=sys.stderr); return 1
    finally:
        # FLUSH THE RESULT FIRST (write + flush + fsync), cleanup afterwards.
        with open(a.evidence,"w",encoding="utf-8") as fh:
            json.dump(ev,fh,indent=2); fh.write("\n"); fh.flush(); os.fsync(fh.fileno())
        print(f"evidence written: {a.evidence} (result={ev['result']})")
        # Best-effort cleanup LAST; a locked temp file must never eat the outcome.
        try:
            if proc is not None:
                try: rec.rpc(url,headers,"stop")
                except Exception: pass
                try: proc.wait(timeout=15)
                except Exception: proc.terminate()
        except Exception: pass
        try:
            if log_fh is not None: log_fh.close()
        except Exception: pass
        if not a.keep_datadir:
            shutil.rmtree(tmp, ignore_errors=True)

if __name__=="__main__":
    raise SystemExit(main())
