# Consensus-hash divergence: the B1/B2 chain scan

Date: 2026-12-19. Builder: muse-code (Muse), run on mac.
Window: mainnet blocks (562708, 980413] — 417,705 blocks.
Data source: the Mac replay node at ~/AI/mastercoin-replay
(maintained build, repo HEAD b3f96767b7e96a904d21bc1f8a1911abefd75deb,
Omni Core v0.12.0.1 rules on Bitcoin Core 24.1). READ-ONLY throughout:
raw reads of datadir/blocks/blk*.dat plus read-only RPC
(getblockhash, getblockheader, getrawtransaction, omni_getinfo).
The node was not stopped, restarted, or reindexed.

## Verdicts (summary)

- B1 (Tx 185/186 pkt_size restriction from 66dd0379dd): **DEAD** in
  the window. 17 type 185/186 transactions exist in the window and
  every one is an unaffected 37-byte Class C packet. No affected
  packet exists, so the two builds cannot have diverged by this
  mechanism regardless of which binary is right.
- B2 (17-20-key bare multisig, 01 11..14 ae): **DEAD** in the
  window. Zero Exodus-address transactions carry the pattern.

## 1. What 66dd0379dd changes for Tx 185/186 (task 1)

Commit 66dd0379dd39a91ef53bc302380abf573db34944 ("Add support for
descriptor wallet, segwit/taproot activation", Anthony Fieroni,
2023-04-26). Verified: contained in maintained (and origin/develop),
NOT contained in tag v0.12.0.1 (`git tag --contains 66dd0379dd`
does not list v0.12.0.1; `git branch --contains` lists maintained).

Payload layout for Tx 185 (Freeze) / 186 (Unfreeze), built by
CreatePayload_FreezeTokens (src/omnicore/createpayload.cpp:494) and
CreatePayload_UnfreezeTokens (:517), identical in both builds:

    bytes 0-1   version (BE u16)
    bytes 2-3   type 185/186 (BE u16)
    bytes 4-7   property (BE u32)
    bytes 8-15  amount (BE u64, unused by logic)
    byte  16    address version byte
    bytes 17..  address hash (20 bytes base58 / 32 bytes witness)

Canonical base58 payload is exactly 37 bytes (1 + 20 address bytes
from AddressToBytes); canonical witness-v0-script/taproot payload
is 49 bytes (1 + 32).

### v0.12.0.1 form (git show v0.12.0.1:src/omnicore/tx.cpp)

interpret_FreezeTokens at line 839, interpret_UnfreezeTokens at
line 878. The only size gate is `if (pkt_size < 37) return false;`
Both then unconditionally read:

    memcpy(&address_version, &pkt[16], 1);
    memcpy(&address_hash160, &pkt[17], 20);
    receiver = HashToAddress(address_version, address_hash160);

HashToAddress in v0.12.0.1 src/omnicore/parsing.cpp recognizes only
the PUBKEY_ADDRESS prefix (0x00) and SCRIPT_ADDRESS prefix (0x05);
anything else returns "". Empty receiver returns false (no log
line). Extra bytes beyond 37 are ignored.

### maintained form (src/omnicore/tx.cpp on maintained)

interpret_FreezeTokens at line 833, interpret_UnfreezeTokens at
line 899. After the same `pkt_size < 37` gate, dispatch is on
EXACT size:

- `if (pkt_size == 37)` (lines 852 / 919): read 20-byte hash,
  HashToAddress (which in maintained parsing.cpp:84 also maps
  WITNESS_V0_BYTE 0xFF (rules.h:54) to WitnessV0KeyHash) — but a
  0xFF version byte is rejected first when
  `block < WITNESS_V0_BLOCK` (lines 853-856 / 920-923, logging
  "bech32 is not activated"). On mainnet WITNESS_V0_BLOCK is
  std::numeric_limits<int>::max() (rules.cpp:243, set by 0b0eeba6a;
  999999 in the original 66dd0379dd — still above every window
  height), so 0xFF always rejects in the window.
- `else if (pkt_size == 49)` (lines 860 / 927): read 32-byte hash;
  0xFF -> WitnessV0ScriptHash gated by WITNESS_V0_BLOCK (lines
  864-868), 0xFE (WITNESS_V1_BYTE, rules.h:55) ->
  WitnessV1Taproot gated by WITNESS_V1_BLOCK = INT_MAX
  (rules.cpp:244; lines 869-876). Any other version byte leaves
  receiver empty.
- Any other pkt_size: neither branch runs, receiver stays empty,
  and the function fails at lines 878-881 / 945-948, logging
  "%s: no address in version: %d" (line 879 / 946).

### The affected class (validity differs between the builds)

pkt_size is the extracted payload length set in parseTransaction
(src/omnicore/omnicore.cpp): Class A fixes it at 19
(PACKET_SIZE_CLASS_A, parsing.h:20 — can never carry a 37-byte
185/186, so Class A is irrelevant); Class B sets
`packet_size = mdata_count * (PACKET_SIZE - 1)` = packets * 30
(omnicore.cpp line 1172 area, PACKET_SIZE 31 at parsing.h:21);
Class C sets it to the exact OP_RETURN payload length after the
4-byte "omni" marker.

Consensus-relevant differences (mainnet, window heights):

| pkt_size | addr version byte (pkt[16]) | v0.12.0.1 | maintained |
|---|---|---|---|
| 37 | 0x00 / 0x05 | accept | accept |
| 37 | 0xFF | reject (unknown version, silent) | reject ("bech32 is not activated") |
| 37 | other | reject | reject ("no address in version") |
| 49 | 0x00 / 0x05 | accept (first 20 hash bytes) | reject ("no address in version") |
| 49 | 0xFF / 0xFE | reject | reject ("... is not activated") |
| >=38 except 49 (incl. Class B 60, 90...) | 0x00 / 0x05 | accept | reject ("no address in version") |
| >=38 except 49 | other | reject | reject |
| <37 (incl. Class B 30) | any | reject | reject |

"Affected" below means rows where the verdicts differ: any
185/186 packet with pkt_size >= 37, pkt_size not in {37} for
version 0x00/0x05 (i.e. pkt_size in {49} u [38..48] u [50..])
whose byte 16 is 0x00 or 0x05. In practice:

- EVERY canonically encoded Class B Freeze/Unfreeze is affected:
  a 37-byte payload needs 2 packets (OmniCore_Encode_ClassB,
  src/omnicore/encoding.cpp: payload padded to 31-byte packets,
  30 payload bytes each after the sequence byte), so extraction
  yields pkt_size 60. v0.12.0.1 accepts it and ignores the 23
  zero pad bytes; maintained rejects it.
- Class C Freeze/Unfreeze with any trailing/padding bytes
  (pkt_size 38..48 or >=50), or padded to exactly 49 with a
  base58 version byte, is affected.
- The task brief's "Class B pkt_size=62" example does not match
  the code: extracted Class B sizes are multiples of 30
  (2 packets = 60). 62 would also be affected if it could occur,
  but no encoder/extractor path in either tree produces it.
- No packet is accepted by maintained and rejected by v0.12.0.1
  on mainnet in the window: the new witness branches are all
  gated off by INT_MAX (originally 999999) activation heights.

## 2. Method

An RPC enumeration through our own (maintained) node cannot be
the primary route: a maintained-rejected 185/186 fails
interpret_Transaction, interpretPacket returns PKT_ERROR - 2
(src/omnicore/tx.cpp:1123 area), and
parseTransaction deliberately skips recording such transactions
(src/omnicore/omnicore.cpp, "Only structurally valid
transactions get recorded in levelDB" — recordTX/RecordTransaction
are skipped when interp_ret == PKT_ERROR - 2). Our node's Omni
DB is therefore blind to exactly the packets that matter.

Primary route: build-independent raw scan of
datadir/blocks/blk*.dat with a Python scanner
(scan_b1b2.py, in the job work directory):

1. Headers pass over 5,929 blk files (seek-only; 980,879 block
   records), hash chain walked back from the 980413 tip hash
   00000000000000000000df5fbb056d433d97a2bcac526ca243cf451fb6b92f94
   (matches oracle-consensushashes.txt and RPC getblockhash
   980413) to the 562708 hash
   0000000000000000001e8a2aeca536b0ee2b97ae85f83980f00a329dd93ac557
   (RPC-verified), so every scanned height maps to a verified
   (file, offset, size). One file (blk01650.dat, heights around
   577373) fails a strict sequential walk; it was re-scanned with
   magic search where every candidate block had to parse exactly
   (header + all transactions consuming the record size, first
   transaction a coinbase). Recovered heights 577373/577374/
   577458 there were RPC-confirmed.
2. For each block in (562708, 980413]: byte prefilter for the
   Class C marker+type (the 4-byte "omni" marker followed by any
   2-byte version and type 185/186 — note type dispatch in
   interpret_TransactionType, tx.cpp:242, ignores version) or
   for the Exodus P2PKH script
   76a914946cb2e08075bcbaf157e47bcb67eb2b2339d24288ac. Matching
   blocks were fully parsed (transaction boundaries, txids via
   stripped serialization, output scripts).
3. Class C payloads were assembled exactly as parseTransaction
   does (first OP_RETURN push starting with "omni", marker
   stripped, later pushes concatenated) and typed (pkt_size =
   assembled length).
4. Class B candidates = transactions with an Exodus P2PKH output
   and bare-multisig output(s). Sender was derived as
   parseTransaction does for non-Class-C transactions (largest
   input by sum over allowed pubkeyhash/scripthash inputs,
   lexicographic std::map order for ties), fetching prevouts via
   read-only RPC getrawtransaction (928 distinct prev txs).
   Packets were deobfuscated with the PrepareObfuscatedHashes
   chain (src/omnicore/parsing.cpp:111) and pkt_size computed as
   nPackets * 30 (cap 255).
5. B2: in every parsed block, every output script was checked
   for the suffix bytes 01 11..14 ae (a 1-byte push of 17..20
   followed by OP_CHECKMULTISIG), recording whether the carrying
   transaction also pays the Exodus address.

Measured rate (no stall): main scan 1448.4 s for 417,705 blocks
= 288.4 blocks/s, 586.59 GB read; 707 candidate blocks fully
parsed (1,657,880 transactions in them). Header pass 155 s.
Class B resolution: 2,749 candidates, 0 unresolved.

Validation of the scanner against independent sources:

- Height map anchored at both ends by RPC hashes (above); sample
  block parse consumes each block record exactly.
- Known Freeze b536fefe... at 570211 decodes as Type 185,
  37 bytes, property 31, byte 16 = 0x05 — matching the node's
  getrawtransaction output and its omnicore.log recordTX line.
- Class B deobfuscation: 2,745 of 2,749 candidates decode with
  sequential sequence bytes to known Omni types (0, 50, 51, 54);
  spot checks match omnicore.log recordTX types/senders (e.g.
  4f785f43... Type 50 at 562882). The 4 remaining candidates are
  1-packet (pkt_size 30 < 37, rejected by both builds anyway);
  2 of them decode to Type 0 under the vin-0-address seed instead
  of the largest-input seed, meaning the encoder used a different
  seed than node sender selection — both builds share identical
  sender logic (v0.12.0.1 omnicore.cpp:978 vs maintained :867) and
  decode those identically (as garbage; the node indeed has no
  recordTX lines for them). No alternate seed turns any of the 4
  into type 185/186, and an alternate-seed recheck was run on all
  4 non-sequential candidates.

## 3. Enumeration — B1 (task 2)

ALL type 185/186 Omni transactions found in the window
(Class C, all pkt_size 37, all version 0). Targets are decoded
the v0.12.0.1 way (HashToAddress). None is in the affected class.

| height | type | pkt_size | class | property | addr byte | target address | txid |
|---|---|---|---|---|---|---|---|
| 570211 | 185 | 37 | C | 31 | 0x05 | 3H5JTt42K7RmZtromfTSefcMEFMMe18pMD | b536fefe902b19b61718388525f9547defb14d331e77704966a6ecddc337407e |
| 605381 | 186 | 37 | C | 31 | 0x00 | 1B4dCsH6MC9XoZ6ob2nngvJesYEfNNtMQS | 7c0750818dc6c67761d591536a452e0091fe4262e7d51821c1f453df461e6ad4 |
| 605381 | 186 | 37 | C | 31 | 0x00 | 1B6me5MvLP7Mu1yYXB8mbEVtsRsQkeYr6X | 7ad22f1cc9a43db020917c388862cee292c756b98ef208dfe57cf31afa9fd94a |
| 650077 | 185 | 37 | C | 31 | 0x00 | 1NRsEQRg5EjmJHbPUX7YADVPcPzCQBkyU7 | f0be88f3f1a30d744b95bdc3a5dfae0626b5414ad54e94eea9324c2fb88f2292 |
| 820445 | 185 | 37 | C | 31 | 0x00 | 16iWn2J1McqjToYLHSsAyS6En3QA8YQ91H | 61b77a050f66237fc7db9b0be6cd4883d91770aef66a80b2e8b4960b6333852c |
| 820445 | 185 | 37 | C | 31 | 0x00 | 1CF46Rfbp97absrs7zb7dFfZS6qBXUm9EP | ee984e3e68b4d715b2c49bb47190492ed884cb3f842566562fb205a9045fef9b |
| 820446 | 185 | 37 | C | 31 | 0x00 | 1Df883c96LVauVsx9FEgnsourD8DELwCUQ | cfbdffe11e792f32c1965cf661d0f38e011900217b072e89a21831155079176e |
| 820446 | 185 | 37 | C | 31 | 0x00 | 1KUUJPkyDhamZXgpsyXqNGc3x1QPXtdhgz | b7e81aa8ea8ef4edd6157e084ad307999241f3bce94ca3ae27d52f3dbf174787 |
| 820446 | 185 | 37 | C | 31 | 0x00 | 1LrxsRd7zNuxPJcL5rttnoeJFy1y4AffYY | f7f18b69a87b72dc48a3347b921b29f48b815958ea5ab88d149cba35786cf1dd |
| 820457 | 185 | 37 | C | 31 | 0x05 | 3LtcaPbCj87CwJHnRX3vh7c2y9RZQqeSy8 | af5a7b3290c2067684f7ccec4dec430209e032501b7cdbf7113d03faeffab30e |
| 820457 | 185 | 37 | C | 31 | 0x00 | 19D1iGzDr7FyAdiy3ZZdxMd6ttHj1kj6WW | 292991ed4f40a6b83117241164edc14b7cd80d79f1dbb355a9d21cb41543e42d |
| 820457 | 185 | 37 | C | 31 | 0x00 | 1295rkVyNfFpqZpXvKGhDqwhP1jZcNNDMV | 6e828d450b617fbb8692b1fd2924c6574e0a1c5745eb0a4388faf4f9c0c07386 |
| 820457 | 185 | 37 | C | 31 | 0x00 | 17UVSMegvrzfobKC82dHXpZLtLcqzW9stF | 3d2a9e10777309b88588b46044ddf39991d2938626290901b175b45368d170d2 |
| 820458 | 185 | 37 | C | 31 | 0x05 | 3E6ZCKRrsdPc35chA9Eftp1h3DLW18NFNV | 90826dbb86c82e426314625bc37af7f8e945482d746740ee6351ec159d979284 |
| 820463 | 185 | 37 | C | 31 | 0x00 | 1DtGgdCi9VPKz2Bpq8GQhUQEPnQ5HwaT9n | f2502d7498b7ddaa0e078fc5b9026ad3e1614e23c6c2d14711410e258c3c4201 |
| 820463 | 185 | 37 | C | 31 | 0x00 | 1AoxtfiBQ22DvbhqAN9Ctb8sULMRhrdwTr | 091b0c039397c53f74df7e30ed361e9fcef903a923f2dcc91c32c1c0c18df3cd |
| 820463 | 185 | 37 | C | 31 | 0x00 | 1ECeZBxCVJ8Wm2JSN3Cyc6rge2gnvD3W5K | 12fff7d2bef8d6a3176dda7a3d1e7017efdfa623c16de9204177152db57bbaf0 |

Affected packets (pkt_size != 37 with byte 16 in {0x00,0x05},
or Class B): **0**. Detailed split: Class C 185/186 = 17, all
pkt_size 37; Class B candidates = 2,749, of which type 185/186
= 0 (types seen: 0 x2,494, 50 x201, 54 x34, 51 x16, garbage x4).
A supplementary split-push pass (encodings where the first
OP_RETURN push holds only the marker plus 0-3 payload bytes —
the one shape the contiguous-marker prefilter cannot see;
scan_supplement.py, 875 s, all 417,705 blocks re-read, 12
split-candidate blocks fully parsed) found exactly one
185/186 — the already-listed 37-byte row at 650077 — and no
others, so no split-push 185/186 exists in the window either.
Section 6's independent omnicore.log type-line census agrees:
every 185/186 the node attempted over a window-covering parse
segment is exactly these 17.

## 4. Enumeration — B2 (task 3)

Mechanism. A bare multisig with 17-20 keys cannot encode its key
count as OP_17..OP_20 (no such opcodes; OP_1..OP_16 only), so the
count must be pushed: bytes 01 11..14 before OP_CHECKMULTISIG
(ae). In the v0.12.0.1 tree, src/script/standard.cpp
MatchMultisig requires IsSmallInteger (OP_1..OP_16) for BOTH the
required-signature and key-count positions and returns false on
a pushed count, so Solver/ExtractDestinations reject the script.
In the maintained (Bitcoin Core 24.1) tree, MatchMultisig
(src/script/standard.cpp:114) reads both numbers with
GetScriptNumber (:95, "whether it's OP_n or through a push",
range up to MAX_PUBKEYS_PER_MULTISIG = 20,
src/script/script.h:30), so ExtractDestinations accepts the same
script and the Class B extraction loop in parseTransaction
(which keys off ExtractDestinations == MULTISIG) can pull up to
19 fake keys of packet data from a single output. The Omni-layer
SafeSolver template (OP_SMALLINTEGER ... OP_SMALLINTEGER) is the
same in both Omni trees, so class detection still needs the
usual marker conditions; the enumeration below is purely about
whether the marker pattern occurs at all in the window, which is
decisive either way for an in-window divergence.

Main scan: every output script of every transaction in the 707
parsed candidate blocks (which include every block containing
the Exodus P2PKH script bytes, hence every possible
Exodus-address transaction) was checked for a trailing
01 11..14 ae. Hits: **0** (in Exodus transactions: 0; in all
parsed transactions: 0). Exodus-script transactions in window:
2,795.

Positive control (targeted re-parse of the 654 blocks holding
the 2,749 Exodus+multisig candidates, and independently the
full-window supplementary pass over all 700 Exodus-script
blocks): 3,504 bare-multisig outputs in Exodus transactions,
key-count distribution {2 keys: 2,603; 3 keys: 901} — nothing
close to the 17-20 range — and zero occurrences of
01 11..14 ae at ANY position of any output script in those
transactions (not just suffix), so the zero is not an
off-by-one in suffix handling. Both passes agree exactly.

## 5. Verdict logic (task 4)

- Task 2 (Section 3) finds zero affected 185/186 packets in
  (562708, 980413], therefore **B1 is DEAD regardless of builds**:
  66dd0379dd's restriction is real and carries a latent
  consensus split (the first Class B Freeze/Unfreeze, or the
  first padded Class C one, mined in future WILL diverge the
  maintained line from v0.12.0.1 nodes — maintained will reject
  a freeze that v0.12.0.1 applies, and the consensus hash will
  diverge at latest when the frozen target next spends), but it
  explains nothing about the current divergence vs Adam inside
  the window. There is no candidate first-divergent height from
  B1 in the window.
- Task 3 (Section 4) finds zero B2 markers, therefore **B2 is
  DEAD in the window** by the same logic (whether or not the
  17-20-key extraction direction in Section 4 is reachable in
  principle on a future block).
- Consequence for the Candidate-4 differential: the
  consensus-hash divergence vs Adam in (562708, 980413] is caused
  by neither B1 nor B2. The mechanism is elsewhere (candidates
  1-3 or a mechanism not yet identified); this job makes no fix,
  per brief. The latent B1/B2 splits are still worth fixing
  before they trigger, but not as an explanation of the
  observed divergence.

## 6. Log cross-check (task 5)

Measured on the live datadir (read-only greps):

    $ grep -c "no address in version" datadir/omnicore.log  -> 0
    $ grep -c "no address in version" datadir/debug.log     -> 0
    $ grep -c "bech32 is not activated|bech32m is not activated" \
        datadir/omnicore.log                                -> 0

Why zero lines, from the code:

1. The debug.log zero is expected on every build: PrintToLog
   writes to omnicore.log (LOG_FILENAME in
   src/omnicore/log.cpp), never to the Bitcoin debug.log. Any
   "absence in debug.log" carries no information.
2. In maintained, every 185/186 that reaches interpret_Freeze/
   UnfreezeTokens with pkt_size not in {37 with a recognized
   version byte} either logs "bech32/bech32m is not activated"
   (lines 854, 865, 871 and mirrors) or "no address in
   version: %d" (lines 879, 946) unconditionally before
   returning false. There is no silent-accept and no
   differently-worded rejection path in this function. So over
   any period the retained omnicore.log covers, zero such lines
   means zero such packets reached the interpreter.
3. Does the retained log cover the window? omnicore.log is
   shrunk at startup to its last 8 MB (ShrinkDebugLog,
   src/omnicore/log.cpp:280, called from mastercore_init,
   src/omnicore/omnicore.cpp:1482; LOG_SHRINKSIZE 50 MB,
   LOG_BUFFERSIZE 8 MB), which is why the file begins mid-line
   at a block-577359 parse record. Streaming all
   "parseTransaction(block=...)" lines in the retained file
   (19,846,684 lines) shows exactly three backward jumps
   (577370 -> 249498, 536071 -> 249498, 536072 -> 249498)
   i.e. three parse segments, the last of which runs
   monotonically from 249498 to 980703, covering the whole
   window (first in-window block 562709 present).
4. Consistency: the same log contains exactly 22 + 2
   "type: 185 (" / "type: 186 (" packet lines
   (interpret_TransactionType, tx.cpp:242). The txids they
   belong to are precisely the 24 Freeze/Unfreeze the raw
   scan finds chain-wide on node-parsed heights: 7 pre-window
   (495318, 513109 x4, 555929, 558829) plus the 17 in-window
   rows of Section 3, and each of the 17 carries a matching
   recordTX line. (One pre-window tx, 5bb13231... at 558829,
   is recordTX valid=NO — a logic-level rejection of a
   structurally valid 37-byte packet, identical in both
   builds.) The node never even attempted to interpret any
   other 185/186 in the window.

So the zero count and the raw scan agree, and the explanation
is neither "maintained logs it elsewhere" nor "maintained
accepts silently": no affected packet exists in the window to
log. (Caveat kept from Section 2: this log argument alone
would be weaker than it looks — packets rejected before
interpret_Transaction, e.g. during class detection or sender
identification, produce no such line on either build. That is
why the verdict rests on the build-independent raw scan, with
the log as corroboration.)

## Appendix: reproducibility

Artifacts in the job work directory
(~/AI/muse-jobs-mac/work/20261219-1736-muse-code-consensus-scan-b1b2/):

- scan_b1b2.py — headers pass + main scan
  (`python3 scan_b1b2.py headers && python3 scan_b1b2.py scan`;
  resumable via scan_progress.txt).
- resolve_classb.py — sender resolution (read-only RPC,
  password read from the node conf locally, never printed) +
  deobfuscation.
- scan_supplement.py — split-push / B2-control pass.
- headers.tsv (980,879 rows), classc_185_186.jsonl (17 rows),
  classb_candidates.jsonl (2,749 rows), classb_alltypes.jsonl,
  classb_185_186.jsonl (0 rows), b2_hits.jsonl (0 rows),
  b2_control.json, supplement_results.json, prevtx_cache.json,
  log_185186.txt.
- This report as consensus-scan-b1b2-report.md.

Scope notes / residual limitations:

- The Class C main-scan prefilter needs the marker and the
  version/type bytes contiguous in the block image; encodings
  that split the payload so the first OP_RETURN push holds
  only the marker plus 0-3 payload bytes are covered by the
  supplementary split-push pass of Section 3 and by the
  independent omnicore.log type-line census of Section 6,
  which counts every 185/186 the node attempted to interpret
  over a window-covering parse segment. A payload only
  recognizable under v0.12.0.1's older base-library script
  handling but under neither maintained path nor this scanner's
  faithful-assembly path would evade both; no such GetScriptPushes
  difference exists between the trees except the witness-program
  early return added at the top of GetScriptPushes in 66dd0379dd
  (src/omnicore/script.cpp), which cannot alias an OP_RETURN
  output.
- Class B sender selection replicates the node exactly for
  consensus purposes; encoder-intended payloads under a
  different seed (2 cases, Section 2) are not type 185/186
  under any input-address seed and are 30-byte packets in any
  case.
- Heights are anchored by header chain to RPC hashes at both
  window ends; the one non-sequential blk file (blk01650.dat)
  was handled by validated re-scan (Section 2) rather than
  skipped.
- No code changes in this job; report only.
