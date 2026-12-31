/* Mastercoin home-services demo: document vault (zero-dependency).
 * Encoding matches rust mastercoin-wire ductor_anchor + doc_vault_anchor.py.
 * Works in browser (global DocVault) and Node (module.exports).
 */
(function (root) {
  "use strict";
  const PROFILE = "mastercoin-doc-vault/v1";
  const LEAF_PREFIX = "\x00sj-chain-hash-v1\n";
  const te = new TextEncoder();
  function bytesToHex(b){return Array.from(b,(x)=>x.toString(16).padStart(2,"0")).join("");}
  function hexToBytes(hex){const c=String(hex||"").trim().toLowerCase().replace(/^0x/,"");
    if(!c||c.length%2||!/^[0-9a-f]+$/.test(c)) throw new Error("invalid hex");
    const o=new Uint8Array(c.length/2);for(let i=0;i<o.length;i++)o[i]=parseInt(c.slice(i*2,i*2+2),16);return o;}
  function concat(parts){let n=0;for(const p of parts)n+=p.length;const o=new Uint8Array(n);let f=0;for(const p of parts){o.set(p,f);f+=p.length;}return o;}
  function rotr(x,n){return (x>>>n)|(x<<(32-n));}
  function sha256Bytes(data){
    const K=new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
    const bytes=data instanceof Uint8Array?data:new Uint8Array(data);
    const bitLen=bytes.length*8;
    const wp=new Uint8Array(((bytes.length+9+63)>>6)<<6); wp.set(bytes); wp[bytes.length]=0x80;
    const v=new DataView(wp.buffer); v.setUint32(wp.length-4,bitLen>>>0,false); v.setUint32(wp.length-8,Math.floor(bitLen/0x100000000),false);
    let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
    const w=new Uint32Array(64);
    for(let i=0;i<wp.length;i+=64){
      for(let t=0;t<16;t++)w[t]=v.getUint32(i+t*4,false);
      for(let t=16;t<64;t++){const s0=rotr(w[t-15],7)^rotr(w[t-15],18)^(w[t-15]>>>3);const s1=rotr(w[t-2],17)^rotr(w[t-2],19)^(w[t-2]>>>10);w[t]=(w[t-16]+s0+w[t-7]+s1)>>>0;}
      let a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
      for(let t=0;t<64;t++){const S1=rotr(e,6)^rotr(e,11)^rotr(e,25);const ch=(e&f)^(~e&g);const t1=(h+S1+ch+K[t]+w[t])>>>0;const S0=rotr(a,2)^rotr(a,13)^rotr(a,22);const maj=(a&b)^(a&c)^(b&c);const t2=(S0+maj)>>>0;h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;}
      h0=(h0+a)>>>0;h1=(h1+b)>>>0;h2=(h2+c)>>>0;h3=(h3+d)>>>0;h4=(h4+e)>>>0;h5=(h5+f)>>>0;h6=(h6+g)>>>0;h7=(h7+h)>>>0;}
    const out=new Uint8Array(32);const ov=new DataView(out.buffer);
    [h0,h1,h2,h3,h4,h5,h6,h7].forEach((x,i)=>ov.setUint32(i*4,x,false));return out;}
  function sha256Hex(data){return bytesToHex(sha256Bytes(typeof data==="string"?te.encode(data):data));}
  function profileDigest(profile){return sha256Bytes(te.encode(profile||PROFILE)).subarray(0,16);}
  function documentCommitment(fileSha256Bytes, saltBytes){
    return sha256Bytes(concat([te.encode(PROFILE),new Uint8Array([0]),fileSha256Bytes,saltBytes]));}
  function merkleRootSingle(chainHashHex){
    if(!/^[0-9a-f]{64}$/.test(chainHashHex)) throw new Error("chain_hash must be 64 lowercase hex");
    return sha256Bytes(concat([te.encode(LEAF_PREFIX),te.encode(chainHashHex)]));}
  function u64be(n){const o=new Uint8Array(8);let v=BigInt(n);for(let i=7;i>=0;i--){o[i]=Number(v&0xffn);v>>=8n;}return o;}
  function u32be(n){return new Uint8Array([(n>>>24)&255,(n>>>16)&255,(n>>>8)&255,n&255]);}
  function encodeDcan(epochSeq, entryCount, root, pdigest){
    const o=new Uint8Array(65);o.set([0x44,0x43,0x41,0x4e,0x01],0);o.set(u64be(epochSeq),5);o.set(u32be(entryCount),13);o.set(root,17);o.set(pdigest,49);return o;}
  function decodeDcan(bytes){
    if(bytes.length!==65) throw new Error("truncated DCAN payload");
    if(bytes[0]!==0x44||bytes[1]!==0x43||bytes[2]!==0x41||bytes[3]!==0x4e) throw new Error("invalid DCAN magic");
    if(bytes[4]!==1) throw new Error("unsupported DCAN version");
    const v=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
    const epochSeq=v.getBigUint64(5,false), entryCount=v.getUint32(13,false);
    if(epochSeq===0n||entryCount!==1) throw new Error("invalid DCAN header");
    const root=bytes.slice(17,49); if(root.every(b=>b===0)) throw new Error("zero merkle root");
    return {epochSeq,entryCount,merkleRoot:root,profileDigest:bytes.slice(49,65)};}
  function wrapClassC(dcan){
    const pushed=concat([te.encode("omni"),new Uint8Array([0,0,0,0xc8]),dcan]);
    const s=new Uint8Array(2+pushed.length);s[0]=0x6a;s[1]=pushed.length;s.set(pushed,2);return s;}
  function anchorFromScript(script){
    if(!script||script[0]!==0x6a) return null;
    if(script.length<2||script.length!==2+script[1]) throw new Error("truncated OP_RETURN");
    const pushed=script.subarray(2);
    if(bytesToHex(pushed.subarray(0,4))!=="6f6d6e69") return null;
    const omni=pushed.subarray(4);
    if(omni.length<4||omni[0]!==0||omni[1]!==0||omni[2]!==0||omni[3]!==0xc8) return null;
    return decodeDcan(omni.subarray(4));}
  function commitFor(fileSha256Bytes, saltBytes, epochSeq){
    const commitment=documentCommitment(fileSha256Bytes,saltBytes);
    const chainHash=bytesToHex(commitment);
    const root=merkleRootSingle(chainHash);
    const pd=profileDigest();
    const dcan=encodeDcan(epochSeq||1,1,root,pd);
    const script=wrapClassC(dcan);
    return {file_sha256:bytesToHex(fileSha256Bytes),salt_hex:bytesToHex(saltBytes),
      commitment:chainHash,chain_hash:chainHash,merkle_root:bytesToHex(root),
      profile:PROFILE,profile_digest:bytesToHex(pd),epoch_seq:epochSeq||1,entry_count:1,
      dcan_hex:bytesToHex(dcan),op_return_hex:bytesToHex(script),
      build_args:`--epoch-seq ${epochSeq||1} --entry-count 1 --merkle-root ${bytesToHex(root)} --profile ${PROFILE}`};}
  function verifyAnchor(anchor, fileSha256Bytes, saltBytes, confirmations, expectedProfile){
    if(!anchor) return "NOT AN ANCHOR";
    if(anchor.entryCount!=null && anchor.entryCount!==1) return "NOT AN ANCHOR";
    if(bytesToHex(anchor.profileDigest)!==bytesToHex(profileDigest(expectedProfile||PROFILE))) return "WRONG PROFILE";
    if(confirmations!=null && (typeof confirmations!=="number" || !Number.isFinite(confirmations) || confirmations<1)) return "NOT CONFIRMED";
    const root=merkleRootSingle(bytesToHex(documentCommitment(fileSha256Bytes,saltBytes)));
    return bytesToHex(root)===bytesToHex(anchor.merkleRoot)?"MATCH":"MISMATCH";}
  // raw tx output scripts (legacy + segwit), bounds-checked, exact length
  function txOutputScripts(tx){
    if(!tx||tx.length<10) throw new Error("tx too short");
    let pos=4; const segwit=tx[4]===0&&tx[5]===1; if(segwit)pos=6;
    function need(n){if(pos+n>tx.length) throw new Error("truncated tx");}
    function varint(){need(1);const b=tx[pos];if(b<0xfd){pos+=1;return b;}if(b===0xfd){need(3);const n=tx[pos+1]|(tx[pos+2]<<8);pos+=3;return n;}if(b===0xfe){need(5);const n=new DataView(tx.buffer,tx.byteOffset+pos+1,4).getUint32(0,true);pos+=5;return n;}need(9);const v=new DataView(tx.buffer,tx.byteOffset+pos+1,8).getBigUint64(0,true);if(v>9007199254740991n) throw new Error("varint too large");pos+=9;return Number(v);}
    const nin=varint();
    for(let i=0;i<nin;i++){need(36);pos+=36;const sl=varint();need(sl+4);pos+=sl+4;}
    const nout=varint();const scripts=[];
    for(let i=0;i<nout;i++){need(8);pos+=8;const sl=varint();need(sl);scripts.push(tx.slice(pos,pos+sl));pos+=sl;}
    if(segwit){for(let i=0;i<nin;i++){const nw=varint();for(let j=0;j<nw;j++){const l=varint();need(l);pos+=l;}}}
    need(4);pos+=4;
    if(pos!==tx.length) throw new Error("trailing tx bytes");
    return scripts;}
  function parseOpReturnPushes(script){
    if(!script||script.length<2||script[0]!==0x6a) return null;
    let pos=1;const pushes=[];
    while(pos<script.length){const op=script[pos];pos+=1;
      if(op<=75){if(pos+op>script.length)return null;pushes.push(script.subarray(pos,pos+op));pos+=op;}
      else if(op===0x4c){if(pos+1>script.length)return null;const l=script[pos];pos+=1;if(pos+l>script.length)return null;pushes.push(script.subarray(pos,pos+l));pos+=l;}
      else if(op===0x4d){if(pos+2>script.length)return null;const l=script[pos]|(script[pos+1]<<8);pos+=2;if(pos+l>script.length)return null;pushes.push(script.subarray(pos,pos+l));pos+=l;}
      else if(op===0x4e){if(pos+4>script.length)return null;const l=new DataView(script.buffer,script.byteOffset+pos,4).getUint32(0,true);pos+=4;if(pos+l>script.length)return null;pushes.push(script.subarray(pos,pos+l));pos+=l;}
      else if(op<=0x60){}
      else return null;}
    return pushes;}
  function anchorFromScripts(scripts){
    const parts=[];let found=false;
    for(const s of scripts||[]){
      const pushes=parseOpReturnPushes(s);if(!pushes||!pushes.length)continue;
      const first=pushes[0];
      if(first.length<4||bytesToHex(first.subarray(0,4))!=="6f6d6e69")continue;
      found=true;parts.push(first.subarray(4));for(let i=1;i<pushes.length;i++)parts.push(pushes[i]);}
    if(!found)return null;
    const payload=concat(parts);
    if(payload.length!==69||payload[0]!==0||payload[1]!==0||payload[2]!==0||payload[3]!==0xc8)return null;
    try{return decodeDcan(payload.subarray(4));}catch{return null;}}
  function anchorFromTxHex(txHex){
    return anchorFromScripts(txOutputScripts(hexToBytes(txHex)));}
  function omniPayloadScripts(d){
    const scripts=[];
    try{
      const mc=(d&&typeof d==="object"&&d.mastercoin&&typeof d.mastercoin==="object")?d.mastercoin:null;
      const payloads=mc&&Array.isArray(mc.omni_class_c_payloads)?mc.omni_class_c_payloads:[];
      for(const p of payloads){
        let payloadHex=null;
        if(typeof p==="string") payloadHex=p;
        else if(p&&typeof p==="object"){
          if(typeof p.payload==="string") payloadHex=p.payload;
          else if(typeof p.payload_hex==="string") payloadHex=p.payload_hex;
          else if(typeof p.hex==="string") payloadHex=p.hex;
        }
        if(typeof payloadHex!=="string"||!payloadHex.trim()) continue;
        try{
          const payload=hexToBytes(payloadHex);
          if(!payload.length) continue;
          if(p&&typeof p==="object"){if(p.tx_type!=null && p.tx_type!==200) continue;if(p.tx_version!=null && p.tx_version!==0) continue;}
          if(payload[0]===0x6a){scripts.push(payload);continue;}
          const hasOmni=payload.length>=4&&payload[0]===0x6f&&payload[1]===0x6d&&payload[2]===0x6e&&payload[3]===0x69;
          const pushed=hasOmni?payload:concat([te.encode("omni"),payload]);
          if(pushed.length!==73||pushed[4]!==0||pushed[5]!==0||pushed[6]!==0||pushed[7]!==0xc8) continue;
          const s=new Uint8Array(2+pushed.length);s[0]=0x6a;s[1]=pushed.length;s.set(pushed,2);scripts.push(s);
        }catch{/* skip malformed payload */}
      }
    }catch{/* malformed mastercoin section */}
    return scripts;}
  function scriptsFromApiTx(d){
    if(!d||typeof d!=="object") return [];
    try{
      const raw=d.raw_hex||d.raw_tx_hex||d.hex;
      if(typeof raw==="string"&&raw.trim()){
        try{return txOutputScripts(hexToBytes(raw));}catch{/* fall through */}
      }
      const scripts=[];
      const outs=Array.isArray(d.outputs)?d.outputs:(Array.isArray(d.vout)?d.vout:[]);
      for(const o of outs){
        if(!o||typeof o!=="object") continue;
        let hex=null;
        if(typeof o.script_hex==="string") hex=o.script_hex;
        else if(typeof o.scriptpubkey_hex==="string") hex=o.scriptpubkey_hex;
        else if(typeof o.scriptpubkey==="string") hex=o.scriptpubkey;
        else if(typeof o.scriptPubKey==="string") hex=o.scriptPubKey;
        else if(o.scriptPubKey&&typeof o.scriptPubKey==="object"&&typeof o.scriptPubKey.hex==="string") hex=o.scriptPubKey.hex;
        else if(typeof o.hex==="string") hex=o.hex;
        if(typeof hex==="string"&&hex.trim()){
          try{scripts.push(hexToBytes(hex));}catch{/* skip malformed output */}
        }
      }
      if(scripts.length) return scripts;
      if(outs.length) return scripts;
      return omniPayloadScripts(d);
    }catch{return [];}
  }
  function anchorFromApiTx(d){
    if(!d||typeof d!=="object") return null;
    try{
      const raw=d.raw_hex||d.raw_tx_hex||d.hex;
      const outs=Array.isArray(d.outputs)?d.outputs:(Array.isArray(d.vout)?d.vout:null);
      if(typeof raw==="string"&&raw.trim()){
        let txBytes=null;try{txBytes=hexToBytes(raw);}catch{txBytes=null;}
        if(txBytes){try{return anchorFromScripts(txOutputScripts(txBytes));}catch{return null;}}
        if(!outs||!outs.length) return null;
      }
      if(outs&&outs.length){
        const scripts=[];
        for(const o of outs){if(!o||typeof o!=="object")continue;let hex=null;
          if(typeof o.script_hex==="string")hex=o.script_hex;else if(typeof o.scriptpubkey_hex==="string")hex=o.scriptpubkey_hex;else if(typeof o.scriptpubkey==="string")hex=o.scriptpubkey;else if(typeof o.scriptPubKey==="string")hex=o.scriptPubKey;else if(o.scriptPubKey&&typeof o.scriptPubKey==="object"&&typeof o.scriptPubKey.hex==="string")hex=o.scriptPubKey.hex;else if(typeof o.hex==="string")hex=o.hex;
          if(typeof hex==="string"&&hex.trim()){try{scripts.push(hexToBytes(hex));}catch{}}}
        return anchorFromScripts(scripts);
      }
      return anchorFromScripts(omniPayloadScripts(d));
    }catch{return null;}}
  const api={PROFILE,bytesToHex,hexToBytes,sha256Bytes,sha256Hex,profileDigest,
    documentCommitment,merkleRootSingle,encodeDcan,decodeDcan,wrapClassC,
    anchorFromScript,commitFor,verifyAnchor,txOutputScripts,anchorFromTxHex,
    scriptsFromApiTx,anchorFromApiTx};
  root.DocVault=api;
  if(typeof module!=="undefined"&&module.exports) module.exports=api;
})(typeof globalThis!=="undefined"?globalThis:this);
