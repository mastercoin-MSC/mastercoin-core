// Zero-dependency classifieds verification engine.
// Pure-JS SHA-256 + secp256k1 adapted from web/mastercoin-extension/crypto_secp256k1.js
// and commerce-link/QR logic adapted from contrib/mastercoin/freebay/app.js (commerce_link.rs parity).
export const MAX_ATOMIC = 9223372036854775807n;
export const MIN_ATOMIC = 1n;
export const COMMERCE_URI_CS_DOMAIN = "Mastercoin:CommerceLinkCS:v1\0";
export const LISTING_DOMAIN = "Mastercoin:ClassifiedsListing:v1\0";
export const TOMBSTONE_DOMAIN = "Mastercoin:ClassifiedsTombstone:v1\0";
export const CATEGORIES = ["vehicles","electronics","furniture","tools","bikes","books","tickets","free","other"];
export const DELIVERIES = ["pickup","same-day","shipped"];

const K = new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
const IV = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
const rotr=(x,n)=>(x>>>n)|(x<<(32-n));
export function utf8ToBytes(s){ return new TextEncoder().encode(String(s)); }
export function sha256(input){
  const bytes=input instanceof Uint8Array?input:utf8ToBytes(input);
  const paddedLen=Math.ceil((bytes.length+9)/64)*64; const padded=new Uint8Array(paddedLen);
  padded.set(bytes); padded[bytes.length]=0x80; const v=new DataView(padded.buffer);
  v.setBigUint64(paddedLen-8, BigInt(bytes.length)*8n, false);
  let [h0,h1,h2,h3,h4,h5,h6,h7]=IV; const w=new Uint32Array(64);
  for(let off=0;off<paddedLen;off+=64){
    for(let i=0;i<16;i++) w[i]=v.getUint32(off+i*4,false);
    for(let i=16;i<64;i++){ const s0=rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>>3); const s1=rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>>10); w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0; }
    let a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
    for(let i=0;i<64;i++){ const S1=rotr(e,6)^rotr(e,11)^rotr(e,25); const ch=(e&f)^(~e&g); const t1=(h+S1+ch+K[i]+w[i])>>>0; const S0=rotr(a,2)^rotr(a,13)^rotr(a,22); const maj=(a&b)^(a&c)^(b&c); const t2=(S0+maj)>>>0; h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0; }
    h0=(h0+a)>>>0;h1=(h1+b)>>>0;h2=(h2+c)>>>0;h3=(h3+d)>>>0;h4=(h4+e)>>>0;h5=(h5+f)>>>0;h6=(h6+g)>>>0;h7=(h7+h)>>>0;
  }
  const out=new Uint8Array(32); const ov=new DataView(out.buffer);
  [h0,h1,h2,h3,h4,h5,h6,h7].forEach((x,i)=>ov.setUint32(i*4,x,false)); return out;
}
export function bytesToHex(b){ let s=""; for(const x of b) s+=x.toString(16).padStart(2,"0"); return s; }
export function hexToBytes(hex){ if(typeof hex!=="string"||!hex.length||hex.length%2||!/^[0-9a-f]+$/.test(hex)) throw new Error("canonical lowercase hex required"); const o=new Uint8Array(hex.length/2); for(let i=0;i<o.length;i++) o[i]=parseInt(hex.slice(i*2,i*2+2),16); return o; }
export function sha256Hex(x){ return bytesToHex(sha256(x)); }
function concat(...arrs){ const n=arrs.reduce((a,x)=>a+x.length,0); const o=new Uint8Array(n); let p=0; for(const a of arrs){o.set(a,p);p+=a.length;} return o; }
function hmacSha256(key, data){
  let k=key.length>64?sha256(key):key; const block=new Uint8Array(64); block.set(k);
  const ipad=new Uint8Array(64), opad=new Uint8Array(64);
  for(let i=0;i<64;i++){ ipad[i]=block[i]^0x36; opad[i]=block[i]^0x5c; }
  return sha256(concat(opad, sha256(concat(ipad, data))));
}
// secp256k1
export const P=0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const N=0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export const HALF_N=N>>1n;
const GX=0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n, GY=0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const mod=(a,m)=>{const r=a%m; return r>=0n?r:r+m;};
function modPow(b,e,m){ let r=1n; b=mod(b,m); while(e>0n){ if(e&1n) r=r*b%m; b=b*b%m; e>>=1n;} return r; }
function modInv(a,m){ let t=0n,nt=1n,r=m,nr=mod(a,m); if(!nr) throw new Error("invert zero"); while(nr){ const q=r/nr; [t,nt]=[nt,t-q*nt]; [r,nr]=[nr,r-q*nr]; } if(r!==1n) throw new Error("not invertible"); return t<0n?t+m:t; }
const b2i=(b)=>{let v=0n; for(const x of b) v=(v<<8n)|BigInt(x); return v;};
const i2b=(v,len=32)=>{ const o=new Uint8Array(len); for(let i=len-1;i>=0;i--){o[i]=Number(v&255n); v>>=8n;} return o; };
const INF={x:0n,y:1n,z:0n,inf:true}, G={x:GX,y:GY,z:1n,inf:false};
function dbl(pt){ if(pt.inf||!pt.y) return INF; const y2=pt.y*pt.y%P, s=4n*pt.x*y2%P, m=3n*(pt.x*pt.x%P)%P; const x3=mod(m*m-2n*s,P), y3=mod(m*(s-x3)-8n*(y2*y2%P),P); return {x:x3,y:y3,z:2n*pt.y*pt.z%P,inf:false}; }
function add(p1,p2){ if(p1.inf) return p2; if(p2.inf) return p1; const z1=p1.z*p1.z%P,z2=p2.z*p2.z%P,u1=p1.x*z2%P,u2=p2.x*z1%P,s1=p1.y*p2.z%P*z2%P,s2=p2.y*p1.z%P*z1%P; if(u1===u2) return s1===s2?dbl(p1):INF; const h=mod(u2-u1,P),r=mod(s2-s1,P),h2=h*h%P,h3=h2*h%P,u1h2=u1*h2%P; return {x:mod(r*r-h3-2n*u1h2,P), y:mod(r*(u1h2-mod(r*r-h3-2n*u1h2,P))-s1*h3,P), z:h*p1.z%P*p2.z%P, inf:false}; }
function mul(pt,k){ let acc=INF,cur=pt; while(k>0n){ if(k&1n) acc=add(acc,cur); cur=dbl(cur); k>>=1n;} return acc; }
function affine(pt){ if(pt.inf||!pt.z) return null; const zi=modInv(pt.z,P), zi2=zi*zi%P; return {x:pt.x*zi2%P, y:pt.y*zi2%P*zi%P}; }
export function decompressPubkey(bytes){ if(!(bytes instanceof Uint8Array)||bytes.length!==33) throw new Error("pubkey 33 bytes"); if(bytes[0]!==2&&bytes[0]!==3) throw new Error("pubkey prefix"); const x=b2i(bytes.subarray(1)); if(x>=P) throw new Error("pubkey x>=p"); const rhs=mod(mod(x*x,P)*x+7n,P); let y=modPow(rhs,(P+1n)>>2n,P); if(y*y%P!==rhs) throw new Error("pubkey off curve"); if(((y&1n)===1n)!==(bytes[0]===3)) y=P-y; return {x,y,z:1n,inf:false}; }
export function validatePubkeyHex(hex){ if(typeof hex!=="string"||!/^(02|03)[0-9a-f]{64}$/.test(hex)) throw new Error("compressed pubkey hex required"); decompressPubkey(hexToBytes(hex)); return hex; }
export function privToPubHex(privBytes){ if(privBytes.length!==32) throw new Error("priv 32 bytes"); const d=b2i(privBytes); if(d<1n||d>=N) throw new Error("priv out of range"); const a=affine(mul(G,d)); const prefix=(a.y&1n)?"03":"02"; return prefix+bytesToHex(i2b(a.x)); }
export function decodeDerSig(der){ if(!(der instanceof Uint8Array)||der.length<8||der.length>72||der[0]!==0x30||der[1]+2!==der.length) throw new Error("malformed DER"); let pos=2; const read=()=>{ if(pos+2>der.length||der[pos]!==2) throw new Error("DER int tag"); const len=der[pos+1]; pos+=2; if(!len||pos+len>der.length) throw new Error("DER len"); const s=der.subarray(pos,pos+len); pos+=len; if(s[0]&0x80) throw new Error("DER negative"); if(s[0]===0&&(s.length===1||!(s[1]&0x80))) throw new Error("DER non-minimal"); const t=s[0]===0?s.subarray(1):s; if(t.length>32) throw new Error("DER int >32"); return b2i(t); }; const r=read(),s=read(); if(pos!==der.length) throw new Error("DER trailing"); return {r,s}; }
function encodeDer(r,s){ const enc=(v)=>{ let b=i2b(v); let i=0; while(i<b.length-1&&b[i]===0) i++; b=b.subarray(i); if(b[0]&0x80) b=concat(new Uint8Array([0]),b); return concat(new Uint8Array([2,b.length]),b); }; const body=concat(enc(r),enc(s)); return concat(new Uint8Array([0x30,body.length]),body); }
export function verifyEcdsaDer(pubBytes, hashBytes, derBytes){ if(hashBytes.length!==32) throw new Error("hash 32"); const {r,s}=decodeDerSig(derBytes); if(!r||!s||r>=N||s>HALF_N) return false; const q=decompressPubkey(pubBytes); const z=b2i(hashBytes)%N, w=modInv(s,N); const pt=add(mul(G,z*w%N), mul(q,r*w%N)); const a=affine(pt); return a ? a.x%N===r : false; }
// RFC6979 deterministic signing (demo/test keys only in fixtures)
export function signEcdsaDer(privBytes, hashBytes){
  const d=b2i(privBytes); if(d<1n||d>=N) throw new Error("bad priv");
  const z=b2i(hashBytes); const bx=concat(privBytes, i2b(z>=N?z-N:z));
  let v=new Uint8Array(32).fill(1), k=new Uint8Array(32).fill(0);
  k=hmacSha256(k, concat(v,new Uint8Array([0]),bx)); v=hmacSha256(k,v);
  k=hmacSha256(k, concat(v,new Uint8Array([1]),bx)); v=hmacSha256(k,v);
  for(;;){ v=hmacSha256(k,v); const cand=b2i(v); if(cand>=1n&&cand<N){ const R=affine(mul(G,cand)); const r=R.x%N; if(r){ let s=modInv(cand,N)*(z+r*d)%N; if(s){ if(s>HALF_N) s=N-s; return encodeDer(r,s); } } } k=hmacSha256(k, concat(v,new Uint8Array([0]))); v=hmacSha256(k,v); }
}

// ---- Validation ----
const isAscii=(s)=>typeof s==="string"&&/^[\x20-\x7e]*$/.test(s);
export function parsePriceAtomic(text){
  if(typeof text==="bigint"){ if(text<MIN_ATOMIC||text>MAX_ATOMIC) throw new Error("price out of 1..9223372036854775807"); return text; }
  if(typeof text!=="string"||!/^(0|[1-9][0-9]*)$/.test(text)) throw new Error("price must be canonical integer string");
  const v=BigInt(text); if(v<MIN_ATOMIC||v>MAX_ATOMIC) throw new Error("price out of 1..9223372036854775807"); return v;
}
export function formatPrice(v){ return parsePriceAtomic(typeof v==="bigint"?v:String(v)).toString(); }
export function validateZip3(s){ if(typeof s!=="string"||!/^[0-9]{3}$/.test(s)||!isAscii(s)) throw new Error("ZIP-3 must be exactly 3 ASCII digits"); return s; }
export function validateGeohash(s){ if(typeof s!=="string"||!/^[0-9bcdefghjkmnpqrstuvwxyz]{1,12}$/.test(s)) throw new Error("geohash must be 1..12 base32 chars (no a/i/l/o)"); return s; }
export function validateListingId(s){ if(typeof s!=="string"||!/^[A-Za-z0-9._:-]{1,64}$/.test(s)) throw new Error("listingId token"); return s; }
function cleanText(s, max, field){ if(typeof s!=="string"||!isAscii(s)||/[\x00-\x1f\x7f]/.test(s)) throw new Error(field+" ASCII text"); const t=s.trim(); if(!t||t.length>max) throw new Error(field+" length"); return t; }

// ---- Listing signing / verification ----
export function listingCanonical(l){
  return [l.listingId,l.title,l.category,String(l.priceAtomic),l.zip3,l.geohash||"",l.delivery,String(l.revision),String(l.expiresAt),l.photoHash,l.trustedCircle?"1":"0",l.sellerPubkey].join("\x1f");
}
export function listingDigest(l){ return sha256(concat(utf8ToBytes(LISTING_DOMAIN), utf8ToBytes(listingCanonical(l)))); }
export function tombstoneCanonical(t){ return [t.listingId,t.kind,String(t.revision),t.sellerPubkey].join("\x1f"); }
export function tombstoneDigest(t){ return sha256(concat(utf8ToBytes(TOMBSTONE_DOMAIN), utf8ToBytes(tombstoneCanonical(t)))); }
export function validateListing(l){
  if(!l||typeof l!=="object") throw new Error("listing object");
  validateListingId(l.listingId); cleanText(l.title,120,"title");
  if(!CATEGORIES.includes(l.category)) throw new Error("category");
  parsePriceAtomic(typeof l.priceAtomic==="bigint"?l.priceAtomic:String(l.priceAtomic));
  validateZip3(l.zip3); if(l.geohash) validateGeohash(l.geohash);
  if(!DELIVERIES.includes(l.delivery)) throw new Error("delivery");
  if(!Number.isInteger(l.revision)||l.revision<1) throw new Error("revision >=1");
  if(!Number.isInteger(l.expiresAt)||l.expiresAt<=0) throw new Error("expiresAt");
  if(!/^[0-9a-f]{64}$/.test(l.photoHash||"")) throw new Error("photoHash 64 hex");
  validatePubkeyHex(l.sellerPubkey);
  if(typeof l.trustedCircle!=="boolean") throw new Error("trustedCircle bool");
  return l;
}
export function signListing(l, privBytes){ validateListing(l); const sig=bytesToHex(signEcdsaDer(privBytes, listingDigest(l))); return {...l, priceAtomic:String(l.priceAtomic), sig}; }
export function verifyListing(l){
  try{ validateListing(l); if(!l.sig||typeof l.sig!=="string") return false; return verifyEcdsaDer(hexToBytes(l.sellerPubkey), listingDigest({...l,priceAtomic:String(l.priceAtomic)}), hexToBytes(l.sig)); }catch{ return false; }
}
export function signTombstone(t, privBytes){ validatePubkeyHex(t.sellerPubkey); if(!["SoldOut","Delisted"].includes(t.kind)) throw new Error("tombstone kind"); if(!Number.isInteger(t.revision)||t.revision<1) throw new Error("tombstone revision"); return {...t, sig:bytesToHex(signEcdsaDer(privBytes, tombstoneDigest(t)))}; }
export function verifyTombstone(t){ try{ if(!t||!["SoldOut","Delisted"].includes(t.kind)) return false; validatePubkeyHex(t.sellerPubkey); return verifyEcdsaDer(hexToBytes(t.sellerPubkey), tombstoneDigest(t), hexToBytes(t.sig)); }catch{ return false; } }

// ---- Federation: scatter-gather, dedupe, tombstone convergence, quarantine ----
export function mergeIndexerResults(responses, opts={}){
  if(!Array.isArray(responses)) throw new Error("responses array");
  const now = opts.now ?? Math.floor(Date.now()/1000);
  const quarantined=[]; const qmap=new Map();
  const quarantine=(id,reason)=>{ if(!qmap.has(id)) qmap.set(id,[]); if(!qmap.get(id).includes(reason)) qmap.get(id).push(reason); };
  // Verified tombstones: highest revision per listing
  const tomb=new Map();
  for(const r of responses){ for(const t of (r.tombstones||[])){ if(!verifyTombstone(t)) { quarantine(r.indexerId,"forged-tombstone"); continue; } const prev=tomb.get(t.listingId); if(!prev||t.revision>prev.revision) tomb.set(t.listingId,t); } }
  const best=new Map(); let duplicatesRemoved=0;
  for(const r of responses){
    for(const l of (r.listings||[])){
      // expired listings dropped without quarantine
      if(l && Number.isInteger(l.expiresAt) && l.expiresAt < now) continue;
      if(!verifyListing(l)){ quarantine(r.indexerId,"forged-signature-or-tampered-price"); continue; }
      const t=tomb.get(l.listingId);
      if(t && t.revision>=l.revision && t.sellerPubkey===l.sellerPubkey){ quarantine(r.indexerId,"censored-tombstone-stale-listing"); continue; }
      const prev=best.get(l.listingId);
      if(prev){ duplicatesRemoved++; if(l.revision>prev.revision) best.set(l.listingId,l); else if(l.revision===prev.revision && listingCanonical(l)!==listingCanonical(prev)) quarantine(r.indexerId,"conflicting-revision"); }
      else best.set(l.listingId,l);
    }
  }
  for(const [indexerId,reasons] of qmap) quarantined.push({indexerId,reasons});
  // Listings from quarantined indexers are not trusted if they only came from them? Keep verified listings:
  // A verified listing's signature is self-authenticating, so it stays; quarantine is visual/accountability.
  // Tombstoned listings already removed above.
  return { listings:[...best.values()], tombstonesApplied:[...tomb.values()], quarantined, duplicatesRemoved };
}
export function publicView(l, {trustedCircleUnlocked=false}={}){
  if(l.trustedCircle && !trustedCircleUnlocked) return null;
  // Never expose any TrustedCircle plaintext marker beyond a boolean badge; no member list field exists.
  return { listingId:l.listingId,title:l.title,category:l.category,priceAtomic:String(l.priceAtomic),zip3:l.zip3,geohash:l.geohash||"",delivery:l.delivery,revision:l.revision,expiresAt:l.expiresAt,endsAt:l.endsAt||l.expiresAt,photoHash:l.photoHash,sellerPubkey:l.sellerPubkey,trustedCircle:!!l.trustedCircle,trust:l.trust||{verifiedBy:0,trades:0},sig:l.sig };
}
export function filterListings(listings, f={}){
  const max = f.maxPriceAtomic!==undefined&&f.maxPriceAtomic!==""&&f.maxPriceAtomic!==null ? parsePriceAtomic(typeof f.maxPriceAtomic==="bigint"?f.maxPriceAtomic:String(f.maxPriceAtomic)) : null;
  if(f.zip3) validateZip3(f.zip3); if(f.geohash) validateGeohash(f.geohash);
  let out=[];
  for(const l of listings){ const v=publicView(l,{trustedCircleUnlocked:!!f.trustedCircleUnlocked}); if(!v) continue;
    if(f.query && !(v.title.toLowerCase().includes(String(f.query).toLowerCase())||v.category.includes(String(f.query).toLowerCase()))) continue;
    if(f.category && v.category!==f.category) continue;
    if(max!==null && BigInt(v.priceAtomic)>max) continue;
    if(f.zip3 && v.zip3!==f.zip3) continue;
    if(f.geohash && !v.geohash.startsWith(f.geohash)) continue;
    if(f.delivery && v.delivery!==f.delivery) continue;
    out.push(v);
  }
  const sort=f.sort||"trust";
  if(sort==="price") out.sort((a,b)=> BigInt(a.priceAtomic)<BigInt(b.priceAtomic)?-1:BigInt(a.priceAtomic)>BigInt(b.priceAtomic)?1:0);
  else if(sort==="ending") out.sort((a,b)=>(a.endsAt||a.expiresAt)-(b.endsAt||b.expiresAt));
  else out.sort((a,b)=> ((b.trust.verifiedBy-a.trust.verifiedBy)||(b.trust.trades-a.trust.trades)));
  return out;
}
export function trustStrip(l){ const t=l.trust||{verifiedBy:0,trades:0}; return `Verified by ${t.verifiedBy} people in your network \u00b7 ${t.trades} trades \u00b7 0% Direct Pay`; }
export function deliveryLabel(d){ return d==="pickup"?"Local Pickup \u00b7 Doorstep QR":d==="same-day"?"Same-Day 3PL":"Shipped"; }

// ---- Commerce link (commerce_link.rs parity) ----
export function commerceLinkChecksum(payload){ return bytesToHex(sha256(concat(utf8ToBytes(COMMERCE_URI_CS_DOMAIN), utf8ToBytes(payload))).subarray(0,4)); }
const isPub=(s)=>/^(02|03)[0-9a-f]{64}$/.test(s||"");
const isToken=(s,m=32)=>typeof s==="string"&&s.length>0&&s.length<=m&&/^[A-Za-z0-9._:-]+$/.test(s);
export function buildCommerceLinkUri(opts){
  const kind=opts.kind||"pay"; if(kind!=="pay"&&kind!=="escrow") throw new Error("kind pay|escrow");
  if(!isPub(opts.pk)) throw new Error("pk pubkey"); validatePubkeyHex(opts.pk);
  if(!isToken(opts.asset)) throw new Error("asset token");
  const amt=parsePriceAtomic(typeof opts.amt==="bigint"?opts.amt:String(opts.amt));
  if(!["mainnet","signet","regtest"].includes(opts.net)) throw new Error("net");
  const rails=Array.isArray(opts.rails)?opts.rails:String(opts.rails||"").split(",").map(s=>s.trim()).filter(Boolean);
  if(!rails.length||rails.length>16||rails.some(r=>!isToken(r))||new Set(rails).size!==rails.length) throw new Error("rails 1..16 unique tokens");
  const exp=BigInt(opts.exp); if(exp<=0n) throw new Error("exp");
  let body=`mastercoin://${kind}?pk=${opts.pk}&asset=${opts.asset}&amt=${amt}&net=${opts.net}&rails=${rails.join(",")}&exp=${exp}`;
  if(opts.memo){ if(!/^[0-9a-f]{64}$/.test(opts.memo)) throw new Error("memo hash"); body+=`&memo=${opts.memo}`; }
  if(kind==="escrow"){ if(!isPub(opts.arb)||opts.arb===opts.pk) throw new Error("arb distinct pubkey"); if(!Number.isInteger(opts.to)||opts.to<6||opts.to>100800) throw new Error("to 6..100800"); if(!Number.isInteger(opts.fee)||opts.fee<0||opts.fee>1000) throw new Error("fee 0..1000"); body+=`&arb=${opts.arb}&to=${opts.to}&fee=${opts.fee}`; }
  else if(opts.arb||opts.to!==undefined||opts.fee!==undefined) throw new Error("escrow terms not on pay");
  if(opts.sig){ if(!/^30[0-9a-f]{14,142}$/.test(opts.sig)||opts.sig.length%2) throw new Error("sig DER hex"); body+=`&sig=${opts.sig}`; }
  const cs=commerceLinkChecksum(body); const uri=body+`&cs=${cs}`; if(uri.length>2048) throw new Error("uri >2048"); return {uri,checksum:cs,signed:!!opts.sig};
}
export function verifyCommerceLinkChecksum(uri){
  if(typeof uri!=="string"||uri.length>2048||!/^[\x21-\x7e]+$/.test(uri)) throw new Error("uri ascii/length");
  const kind=uri.startsWith("mastercoin://pay?")?"pay":uri.startsWith("mastercoin://escrow?")?"escrow":null; if(!kind) throw new Error("scheme");
  const idx=uri.lastIndexOf("&cs="); if(idx<0) throw new Error("missing cs"); const cs=uri.slice(idx+4); if(!/^[0-9a-f]{8}$/.test(cs)) throw new Error("cs hex"); if(commerceLinkChecksum(uri.slice(0,idx))!==cs) throw new Error("checksum mismatch");
  return {ok:true,kind,signed:uri.includes("&sig="),checksum:cs};
}
// ---- Seller actions ----
export function buildMessagePreview(l, buyerPubkey, text){
  validatePubkeyHex(buyerPubkey); const clean=cleanText(text||"Hi, is this available?",500,"message");
  // MSCM1 preview: no email/phone fields exist in this object by construction.
  return {scheme:"MSCM1", listingId:l.listingId, toSellerPubkey:l.sellerPubkey, fromBuyerPubkey:buyerPubkey, ciphertextPreview:"hybrid-PQ encrypted inquiry (preview only, not sent)", plaintextLength:clean.length};
}
export function buildDoorstepPayload(l, deliverySecret){
  if(typeof deliverySecret!=="string"||deliverySecret.length<8) throw new Error("delivery_secret >=8 chars");
  const commitment=sha256Hex(utf8ToBytes(deliverySecret));
  return {payload:`mastercoin://doorstep?listing=${l.listingId}&commit=${commitment}`, commitment};
}
export function verifyDoorstepClaim(payload, deliverySecret){
  const m=/commit=([0-9a-f]{64})/.exec(payload||""); if(!m) return false; return sha256Hex(utf8ToBytes(String(deliverySecret)))===m[1];
}
// ---- ISO/IEC 18004 QR (Byte, Level M, V1..V22) adapted from freebay/app.js ----
const EC_M=[10,16,26,18,24,16,18,22,22,26,30,22,22,24,24,28,28,26,26,26,26,28];
const NB_M=[1,1,1,2,2,4,4,4,5,5,5,8,9,9,10,10,11,13,14,16,17,17];
const rawCw=(v)=>{ let r=(16*v+128)*v+64; if(v>=2){ const na=Math.floor(v/7)+2; r-=(25*na-10)*na-55; if(v>=7) r-=36; } return Math.floor(r/8); };
const alignPos=(v)=>{ if(v===1) return []; const num=Math.floor(v/7)+2; const step=v===32?26:Math.floor((v*4+num*2+1)/(num*2-2))*2; const size=17+4*v; const res=new Array(num); res[0]=6; let pos=size-7; for(let i=num-1;i>=1;i--){res[i]=pos;pos-=step;} return res; };
const specM=(v)=>{ const ec=EC_M[v-1], nb=NB_M[v-1], raw=rawCw(v), dataCw=raw-ec*nb, shortTot=Math.floor(raw/nb), nShort=nb-(raw%nb), nLong=nb-nShort; return {version:v,size:17+4*v,dataCw,ecPerBlock:ec,blocks:[nShort,shortTot-ec,nLong,nLong===0?0:shortTot+1-ec],align:alignPos(v)}; };
const capM=(s)=>Math.floor((s.dataCw*8-4-(s.version<=9?8:16))/8);
const gfMul=(a,b)=>{ let r=0,x=a&255,y=b&255; for(let i=0;i<8;i++){ if(y&1) r^=x; const hi=x&128; x=(x<<1)&255; if(hi) x^=0x1d; y>>=1; } return r; };
const rsGen=(deg)=>{ let poly=[1],root=1; for(let d=0;d<deg;d++){ const nx=new Array(poly.length+1).fill(0); for(let i=0;i<poly.length;i++){ nx[i]^=poly[i]; nx[i+1]^=gfMul(poly[i],root); } poly=nx; root=gfMul(root,2); } return poly; };
const rsEc=(data,ecLen)=>{ const gen=rsGen(ecLen); const rem=new Array(ecLen).fill(0); for(const byte of data){ const f=byte^rem[0]; rem.shift(); rem.push(0); for(let i=0;i<ecLen;i++) rem[i]^=gfMul(gen[i+1],f); } return rem; };
const fmtBits=(mask)=>{ const data=mask&7; let rem=data<<10; for(let i=4;i>=0;i--) if(rem&(1<<(i+10))) rem^=0x537<<i; return ((data<<10)|rem)^0x5412; };
const verBits=(v)=>{ let rem=v<<12; for(let i=5;i>=0;i--) if(rem&(1<<(i+12))) rem^=0x1f25<<i; return (v<<12)|rem; };
function penalty(g,n){ let pen=0; for(let y=0;y<n;y++){ let run=1; for(let x=1;x<n;x++){ if(g[y*n+x]===g[y*n+x-1]) run++; else { if(run>=5) pen+=3+run-5; run=1; } } if(run>=5) pen+=3+run-5; } for(let x=0;x<n;x++){ let run=1; for(let y=1;y<n;y++){ if(g[y*n+x]===g[(y-1)*n+x]) run++; else { if(run>=5) pen+=3+run-5; run=1; } } if(run>=5) pen+=3+run-5; } for(let y=0;y<n-1;y++) for(let x=0;x<n-1;x++){ const c=g[y*n+x]; if(c===g[y*n+x+1]&&c===g[(y+1)*n+x]&&c===g[(y+1)*n+x+1]) pen+=3; } let dark=0; for(const c of g) if(c) dark++; pen+=Math.floor(Math.abs(Math.floor(dark*100/(n*n))-50)/5)*10; return pen; }
export function encodeQrByteM(payload){
  const bytes=payload instanceof Uint8Array?payload:utf8ToBytes(payload); let spec=null;
  for(let v=1;v<=22;v++){ const c=specM(v); if(bytes.length<=capM(c)){ spec=c; break; } }
  if(!spec) throw new Error("payload exceeds QR V22-M capacity");
  const bits=[]; const push=(val,len)=>{ for(let i=len-1;i>=0;i--) bits.push(((val>>>i)&1)!==0); };
  push(4,4); push(bytes.length, spec.version<=9?8:16); for(const b of bytes) push(b,8);
  const maxBits=spec.dataCw*8; push(0,Math.min(4,maxBits-bits.length)); while(bits.length%8) bits.push(false);
  const dataBytes=[]; for(let o=0;o<bits.length;o+=8){ let val=0; for(let b=0;b<8;b++) val=(val<<1)|(bits[o+b]?1:0); dataBytes.push(val); }
  const pads=[0xec,0x11]; let pi=0; while(dataBytes.length<spec.dataCw) dataBytes.push(pads[pi++%2]);
  const [g1n,g1len,g2n,g2len]=spec.blocks; const dataBlocks=[],ecBlocks=[]; let cur=0;
  for(let i=0;i<g1n;i++){ const blk=dataBytes.slice(cur,cur+g1len); cur+=g1len; ecBlocks.push(rsEc(blk,spec.ecPerBlock)); dataBlocks.push(blk); }
  for(let i=0;i<g2n;i++){ const blk=dataBytes.slice(cur,cur+g2len); cur+=g2len; ecBlocks.push(rsEc(blk,spec.ecPerBlock)); dataBlocks.push(blk); }
  const codewords=[]; const maxD=Math.max(g1len,g2len);
  for(let i=0;i<maxD;i++) for(const blk of dataBlocks) if(i<blk.length) codewords.push(blk[i]);
  for(let i=0;i<spec.ecPerBlock;i++) for(const blk of ecBlocks) codewords.push(blk[i]);
  const n=spec.size, base=new Array(n*n).fill(false), isFn=new Array(n*n).fill(false);
  const setFn=(x,y,d)=>{ base[y*n+x]=d; isFn[y*n+x]=true; };
  for(const [fx,fy] of [[0,0],[n-7,0],[0,n-7]]) for(let dy=-1;dy<=7;dy++) for(let dx=-1;dx<=7;dx++){ const x=fx+dx,y=fy+dy; if(x<0||y<0||x>=n||y>=n) continue; const dist=Math.max(Math.abs(dx-3),Math.abs(dy-3)); setFn(x,y,dist!==2&&dist!==4); }
  for(let i=8;i<n-8;i++){ setFn(i,6,i%2===0); setFn(6,i,i%2===0); }
  for(const ay of spec.align) for(const ax of spec.align){ if((ax<=8&&ay<=8)||(ax>=n-9&&ay<=8)||(ax<=8&&ay>=n-9)) continue; for(let dy=-2;dy<=2;dy++) for(let dx=-2;dx<=2;dx++) setFn(ax+dx,ay+dy,Math.max(Math.abs(dx),Math.abs(dy))!==1); }
  for(let i=0;i<9;i++) if(i!==6){ setFn(8,i,false); setFn(i,8,false); }
  for(let i=0;i<8;i++){ setFn(n-1-i,8,false); setFn(8,n-1-i,false); }
  setFn(8,n-8,true);
  if(spec.version>=7){ const vb=verBits(spec.version); for(let i=0;i<18;i++){ const d=((vb>>>i)&1)!==0; setFn(n-11+(i%3),Math.floor(i/3),d); setFn(Math.floor(i/3),n-11+(i%3),d); } }
  const rawBits=[]; for(const cw of codewords) for(let b=7;b>=0;b--) rawBits.push(((cw>>>b)&1)!==0);
  let bitIdx=0,upward=true,col=n-1;
  while(col>0){ if(col===6) col--; for(let step=0;step<n;step++){ const row=upward?n-1-step:step; for(let dc=0;dc<2;dc++){ const cx=col-dc; if(!isFn[row*n+cx]){ base[row*n+cx]=bitIdx<rawBits.length?rawBits[bitIdx]:false; bitIdx++; } } } upward=!upward; col-=2; }
  let bestMask=0,bestPen=Infinity,bestGrid=base;
  for(let mask=0;mask<8;mask++){ const g=base.slice();
    for(let y=0;y<n;y++) for(let x=0;x<n;x++) if(!isFn[y*n+x]){ let inv=false; if(mask===0) inv=(x+y)%2===0; else if(mask===1) inv=y%2===0; else if(mask===2) inv=x%3===0; else if(mask===3) inv=(x+y)%3===0; else if(mask===4) inv=(Math.floor(y/2)+Math.floor(x/3))%2===0; else if(mask===5) inv=(x*y)%2+(x*y)%3===0; else if(mask===6) inv=((x*y)%2+(x*y)%3)%2===0; else inv=((x+y)%2+(x*y)%3)%2===0; if(inv) g[y*n+x]=!g[y*n+x]; }
    const fb=fmtBits(mask);
    for(let i=0;i<6;i++) g[i*n+8]=((fb>>>i)&1)!==0; g[7*n+8]=((fb>>>6)&1)!==0; g[8*n+8]=((fb>>>7)&1)!==0; g[8*n+7]=((fb>>>8)&1)!==0;
    for(let i=9;i<15;i++) g[8*n+(14-i)]=((fb>>>i)&1)!==0;
    for(let i=0;i<8;i++) g[8*n+(n-1-i)]=((fb>>>i)&1)!==0;
    for(let i=8;i<15;i++) g[(n-15+i)*n+8]=((fb>>>i)&1)!==0;
    const pen=penalty(g,n); if(pen<bestPen){ bestPen=pen; bestMask=mask; bestGrid=g; }
  }
  const modules=[]; for(let y=0;y<n;y++) modules.push(bestGrid.slice(y*n,(y+1)*n));
  return {version:spec.version,size:n,mask:bestMask,quietZone:4,modules};
}
export function qrSvgString(payload, modulePx=4){
  const qr=encodeQrByteM(payload); const m=Math.max(1,Number(modulePx)||4), q=qr.quietZone, dim=(qr.size+2*q)*m;
  // String is a data value for tests/callers; browser app builds QR via DOM nodes, never via this string.
  const parts=[`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" width="${dim}" height="${dim}" shape-rendering="crispEdges">`,`<rect width="100%" height="100%" fill="#ffffff"/>`];
  for(let y=0;y<qr.size;y++) for(let x=0;x<qr.size;x++) if(qr.modules[y][x]) parts.push(`<rect x="${(x+q)*m}" y="${(y+q)*m}" width="${m}" height="${m}" fill="#000000"/>`);
  parts.push("</svg>"); return parts.join("");
}

