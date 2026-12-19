# Shielded Phase 2 prerequisite gate G1: how nullifiers get on-chain

Status: **DESIGN - not built, not activated.** All sizes below are
*estimates* from a scripted model, not measurements. No activation is
decided or changed by this document.

Gate question: Phase 2 puts only small nullifiers on Bitcoin. Which
carrier can a Mastercoin node read, what does each nullifier cost in vB,
and does the ~16-19 vB per transfer estimate (at batch 100-1,000, a
computed model estimate) hold?

Verdict: the 16-19 vB figure holds **only** for a carrier priced at
witness weight (1 WU per byte). No carrier a Mastercoin node can read on
mainnet today reaches it: the cheapest standard mainnet carrier at batch
scale is Class B at an estimated ~124 vB per 64-byte nullifier (~62 vB
per 32-byte nullifier). The witness-byte carrier the estimate assumes
does not exist in the parser on any network yet, so signet Phase 2 needs
new parser code (no activation needed on signet), and mainnet would need
that same code **plus** a Mastercoin activation of witness support. This
document does not decide that activation.

Follows up: Phase 0 left the carrier as an explicit open question
(`SHIELDED-CONSENSUS-POOL.md` §5, "Data carrier (open design
question)"). Builds on the shipped v3 nullifier (`derive_nullifier_v3`,
32-byte `HMAC-SHA256`, `rust/crates/mastercoin-wire/src/shielded_v3.rs:243-247`)
and the STARK relation spec (draft PR #349), which this gate does not
duplicate.

## 1. Every carrier a Mastercoin node can read on mainnet today

"Can read" means: the output/input type passes `IsAllowedOutputType` /
`IsAllowedInputType` at mainnet heights (`src/omnicore/rules.cpp:579-612`,
`src/omnicore/rules.cpp:520-544`) **and** a parse path extracts data (or
an address) from it (`src/omnicore/omnicore.cpp`, `parseTransaction`).

Mainnet script gates (`src/omnicore/rules.cpp:244-255`):
`PUBKEYHASH_BLOCK = 0`, `SCRIPTHASH_BLOCK = 322000`, `MULTISIG_BLOCK =
0`, `NULLDATA_BLOCK = 395000`, `WITNESS_V0_BLOCK =
WITNESS_V1_BLOCK = NEVER_ACTIVATED_BLOCK`, `QSB_BLOCK =
NEVER_ACTIVATED_BLOCK`.

| # | Carrier | Readable on mainnet? | Payload capacity | Evidence |
|---|---|---|---|---|
| 1 | Class C OP_RETURN (single) | Yes, standard | 76 payload bytes after the 4-byte `omni` marker | `src/script/standard.h:39` (`MAX_OP_RETURN_RELAY = 83`); `src/policy/policy.cpp:86-89` (script ≤ 83); `src/omnicore/encoding.cpp:87-99`; wallet gate `src/omnicore/wallettxbuilder.cpp:97` + `src/omnicore/omnicore.cpp:1877-1886` |
| 2 | Class C multi-OP_RETURN (concatenated) | Parsed, but **non-standard** (`multi-op-return`) | ≤ 7905 payload bytes per tx (parser cap) | Parser concatenates every marker-tagged `NULL_DATA` output, `src/omnicore/omnicore.cpp:1252-1311`; relay rejects `nDataOut > 1`, `src/policy/policy.cpp:156-160` |
| 3 | Class B bare multisig | Yes, standard | 60 payload bytes per output (2 packets x 30), ≤ 7650 payload bytes per tx (255 packets) | `src/omnicore/parsing.h:21-22` (`PACKET_SIZE 31`, `MAX_PACKETS 255`); encoder `src/omnicore/encoding.cpp:33-71`; parser `src/omnicore/omnicore.cpp:1166-1249` |
| 4 | Class A (P2PKH data address) | Yes, but **unusable for nullifiers** | 19 bytes, exactly one packet per tx, and only payloads whose bytes 1-8 are `0000000000000001/2` | `src/omnicore/parsing.h:20`; peek + single-packet rule `src/omnicore/omnicore.cpp:1046-1063`; `PACKET_SIZE_CLASS_A` copy `src/omnicore/omnicore.cpp:1116-1117` |
| 5 | P2SH outputs / inputs (incl. P2SH-wrapped segwit) | As **address only** (sender / reference), never as data | 0 data bytes: the parser never descends into redeemScript, scriptSig, or witness | Allowed since 322000 (`rules.cpp:246`, `IsAllowed*Type`); sender comes from the prevout scriptPubKey only (`omnicore.cpp:967-985`); scriptSig is read solely for a debug log line (`omnicore.cpp:965`); no `scriptWitness`/`redeemScript` read exists anywhere in the parse path |
| 6 | Native witness (P2WPKH / P2WSH / P2TR) | **No** on mainnet (parked at `NEVER_ACTIVATED_BLOCK`); address-only even where allowed | 0 data bytes: `GetScriptPushes` returns at most the 20/32-byte witness *program* for address handling (`src/omnicore/script.cpp:69-83`), and the Omni tx DB does not even store witnesses (`src/omnicore/dbtransaction.cpp:48`) | `src/omnicore/rules.cpp:249-251`; `IsAllowedOutputType` witness arms `rules.cpp:597-602` |
| 7 | Bare pubkey (`PUBKEY`), `NONSTANDARD`, unknown witness versions | **No** | — | `SafeSolver` resolves `PUBKEY` (`script.cpp:116`) but `IsAllowedOutputType` returns false for it and every unlisted type (`rules.cpp:607-608`) |
| 8 | `QSB_BARE` | **No** on mainnet (`QSB_BLOCK = NEVER_ACTIVATED_BLOCK`) | — | `src/omnicore/rules.cpp:254`, `:604-605`; relay-non-standard on mainnet (`src/policy/policy.cpp:90-95`) |

Capacity arithmetic (all relay defaults; see §4):

- Class C: script = 1 (`OP_RETURN`) + push opcodes + 4 (marker) +
  payload ≤ 83. The largest data push is 80 bytes (then the push itself
  costs 2 bytes via `PUSHDATA1`: 1 + 2 + 80 = 83). Payload after the
  marker: 80 − 4 = **76 bytes**. Two independent code paths agree: relay
  (`policy.cpp:87`, default from `src/init.cpp:577`) and the Omni wallet
  (`payload + 1 + 2 + 4 ≤ 83`, `wallettxbuilder.cpp:97`).
- Class B: each data pubkey carries a 31-byte packet (1 sequence byte +
  30 payload bytes); the encoder packs at most 2 data keys plus the
  redeeming key per 1-of-2/1-of-3 output (`encoding.cpp:33-64`), i.e.
  **60 payload bytes per output**. The parser trims at 255 packets
  (`omnicore.cpp:1199-1203`), i.e. 255 x 30 = **7650 payload bytes per
  tx**, and requires sequence numbers starting at 1 (`omnicore.cpp:1244`).
- Class A fits 19 bytes (`PACKET_SIZE_CLASS_A`), one packet per tx, and
  the peek test pins bytes 1-8 to two fixed values, so arbitrary
  nullifier bytes can never parse as Class A (`omnicore.cpp:1050`).

## 2. vB model: 1, 10, 100, 1,000 nullifiers of 64 and 32 bytes

Model: [`carrier_vbytes.py`](carrier_vbytes.py) (stdlib Python 3,
committed next to this doc; run `python
doc/mastercoin/design/carrier_vbytes.py`). Weight rules are Bitcoin's:
non-witness byte 4 WU, witness byte 1 WU
(`src/consensus/consensus.h:21`), vB = ceil(WU / 4) with the sigop floor
of 20 bytes per sigop (`src/policy/policy.h:37`).

Model assumptions (all labeled estimates, all favours documented):

- Payload = H header bytes + N x L nullifier bytes with H = 8: 4 bytes
  of version+type, which every Omni payload carries today
  (`src/omnicore/tx.cpp:272-279`), plus 4 assumed bytes of pool/batch
  context. The Phase 2 payload format is undecided (PR-3 scope); a
  larger header comes out of the same per-tx budgets. Per-nullifier
  *marginal* cost is independent of H.
- One P2PKH input (148 bytes, `src/policy/policy.cpp:33-36`), no change
  output (add 34 vB per change output), reference output always present
  (Class B/C reference selection, `omnicore.cpp:1127-1163`; the builder
  puts it at the highest vout, `wallettxbuilder.cpp:126-135`).
- Class C tx = 10 (overhead) + 148 (input) + OP_RETURN output + 34
  (P2PKH ref). Class B tx = 10 + 148 + multisig outputs (114 vB for
  1-of-3, 80 vB for a trailing 1-of-2) + 34 (Exodus marker, required for
  `OMNI_CLASS_B`, `omnicore.cpp:814-815`) + 34 (ref).
- P2WSH witness-stack row is a **design sketch, not built**: data in
  witness stack items (≤ 100 items x ≤ 80 bytes per input, the standard
  P2WSH limits, `src/policy/policy.h:41-42`), script a plain 35-byte
  `<key> CHECKSIG` (well under the 3600-byte standard script cap,
  `policy.h:47`). No Mastercoin parser reads witness data today (§1,
  row 6), so this carrier needs new consensus code on every network.

Worked arithmetic (one case per carrier, L = 64, N = 100, H = 8):

- Class C: 8 + 64 = 72 ≤ 76, so 1 nullifier per tx, 100 txs. One tx:
  OP_RETURN script = 1 + 2 (`PUSHDATA1`, data is 76 bytes) + 76 = 79;
  output = 8 + 1 + 79 = 88; tx = 10 + 148 + 88 + 34 = **280 vB**; total
  28,000 vB, **280.0 vB per nullifier**.
- Class B: payload 6,408 bytes → ceil(6408 / 30) = 214 packets → 107
  full 1-of-3 outputs, 107 x 3 = 321 sigops. Tx = 10 + 148 + 107 x 114
  + 34 + 34 = **12,424 vB**, i.e. **124.2 vB per nullifier**. Sigop
  floor (321 x 20 = 6,420 WU) is far below the tx weight (49,696 WU),
  so weight sets the fee in every row of the table.
- P2WSH design: payload 6,408 bytes in 81 stack items of one input;
  base = 10 + 41 + 43 = 94 bytes (376 WU); witness = 2 (marker/flag) +
  1 (count) + 80 x 81 + 9 (items) + 36 (script) = 6,528 WU; total 6,904
  WU = **1,726 vB**, i.e. **17.26 vB per nullifier**. The marginal byte
  costs 1 WU: a 64-byte nullifier plus its length byte is 65 WU ≈
  **16.25 vB**, which is where the 16-19 vB estimate comes from.

Full model output (estimates):

L = 64 bytes:

| N | Class C (std) | Class B (std) | Class C-multi (non-std) | P2WSH design (not built) |
|---|---|---|---|---|
| 1 | 1 tx, 280 vB (280.0/nf) | 1 tx, 420 vB (420.0/nf) | 280 vB (single, std) | 122 vB (122.00/nf) |
| 10 | 10 tx, 2,800 vB (280.0/nf) | 1 tx, 1,480 vB (148.0/nf) | 983 vB (98.3/nf) | 268 vB (26.80/nf) |
| 100 | 100 tx, 28,000 vB (280.0/nf) | 1 tx, 12,424 vB (124.2/nf) | 7,959 vB (79.6/nf) | 1,726 vB (17.26/nf) |
| 1000 | 1000 tx, 280,000 vB (280.0/nf) | 9 tx, 124,392 vB (124.4/nf) | exceeds 7905 parser cap | 16,708 vB (16.71/nf) |

L = 32 bytes:

| N | Class C (std) | Class B (std) | Class C-multi (non-std) | P2WSH design (not built) |
|---|---|---|---|---|
| 1 | 1 tx, 247 vB (247.0/nf) | 1 tx, 340 vB (340.0/nf) | 247 vB (single, std) | 114 vB (114.00/nf) |
| 10 | 5 tx, 1,400 vB (140.0/nf) | 1 tx, 876 vB (87.6/nf) | 599 vB (59.9/nf) | 187 vB (18.70/nf) |
| 100 | 50 tx, 14,000 vB (140.0/nf) | 1 tx, 6,348 vB (63.5/nf) | 4,087 vB (40.9/nf) | 916 vB (9.16/nf) |
| 1000 | 500 tx, 140,000 vB (140.0/nf) | 5 tx, 62,326 vB (62.3/nf) | exceeds 7905 parser cap | 8,407 vB (8.41/nf) |

Reading: at batch 100-1,000 the model reproduces the 16-19 vB estimate
**only** on the P2WSH witness row (17.26 / 16.71 vB per 64-byte
nullifier). Every carrier readable on mainnet today misses it by ~7x or
more at scale (Class B ≈ 124 vB) and far more for singletons (Class C =
280 vB). Class C-multi looks cheaper than Class B but is relay-invalid
(§4) and capped at 7,905 payload bytes, so it cannot serve N = 1,000.

### 32 bytes vs 64 bytes: the security cost of the smaller unit

The shipped v3 nullifier is natively 32 bytes
(`derive_nullifier_v3`, `shielded_v3.rs:243-247`), so the 64-byte unit
in this gate is an envelope (room for e.g. a nullifier plus a second
32-byte field, or future-proofing — undecided, PR-3 scope), not the v3
wire value. Two cases:

- If the 64-byte unit is one 512-bit PRF output truncated to 256 bits:
  preimage resistance falls from 2^512 to 2^256 and collision resistance
  from 2^256 to 2^128. With at most 2^20 notes in the depth-20 v3 tree,
  accidental collision probability is ≈ 2^-89 — negligible — and
  targeted forgery still requires the nullifier PRF seed. Cost:
  acceptable under standard assumptions; the truncation must be
  specified (which half) so all verifiers agree.
- If the 64-byte unit packs two independent 32-byte values (e.g.
  nullifier || commitment): "truncating" to 32 bytes deletes a field
  and is **not** a truncation at all — the 32-byte column then assumes
  the on-chain unit was redesigned to carry the v3 nullifier alone, with
  the other field moved elsewhere (undecided, PR-3 scope).

Either way, halving L roughly halves per-nullifier vB on every carrier
(table above), because all carriers are dominated by per-byte cost at
batch scale.

## 3. Relay-policy limits (with sources)

All defaults; node operators can widen them, but mempool policy is what
a broadcast transaction actually faces.

- Standard tx weight: ≤ 400,000 WU (100 kvB),
  `src/policy/policy.h:27`. The largest standard carrier tx in §2 (Class
  B, N = 100, 12,424 vB) uses ~12% of it; even nine such txs for N =
  1,000 are each standard-shaped.
- OP_RETURN policy: exactly one `NULL_DATA` output per tx
  (`src/policy/policy.cpp:156-160`, `multi-op-return`); each script ≤
  `-datacarriersize` (default 83 = `MAX_OP_RETURN_RELAY`,
  `src/init.cpp:577`, `src/node/mempool_args.cpp:87`,
  `src/policy/policy.cpp:86-89`). Oversized or multiple OP_RETURNs are
  consensus-valid and still parsed (`SafeSolver` accepts any push-only
  `OP_RETURN` regardless of size, `src/omnicore/script.cpp:100-110`,
  `...:165-169`) but need a miner that includes non-standard txs.
- Bare multisig: standard iff m-of-n with n ≤ 3
  (`src/policy/policy.cpp:78-85`) and `-permitbaremultisig` (default
  true, `src/policy/policy.h:39`). Class B emits 1-of-2/1-of-3
  (`encoding.cpp:67`), so it relays.
- Dust: an output below `GetDustThreshold` (spend cost at the dust relay
  fee, default 3000 sat/kvB, `src/policy/policy.h:55`,
  `src/policy/policy.cpp:27-64`) makes the whole tx non-standard
  (`policy.cpp:150-153`). Relay dust at defaults: P2PKH 546 sats
  (182 bytes x 3000), 1-of-3 multisig 786 sats (262 x 3000), 1-of-2 684
  sats (228 x 3000), P2WSH 330 sats (110 x 3000) — computed by
  `carrier_vbytes.py` from the formula. Omni-created outputs use 3x the
  threshold at the minimum relay fee
  (`src/omnicore/script.cpp:33-38`), which equals the relay numbers at
  defaults (3 x 1000 = 3000). Class B therefore locks dust in every
  data output: 786 sats each (redeemable only by the redeeming key),
  plus the Exodus and reference outputs. OP_RETURN outputs are
  exempt (`IsUnspendable` returns 0, `policy.cpp:43-44`).
- Witness standardness (design row only): P2WSH ≤ 100 stack items
  (`policy.h:41`), ≤ 80 bytes per item (`policy.h:42`), script ≤ 3600
  bytes (`policy.h:47`); tapscript items ≤ 80 bytes and **no annexes**
  (`policy.h:44`, `policy.h:128-133`). The taproot annex is therefore
  not a standard witness carrier; the §2 design uses P2WSH stack items
  instead.

## 4. Recommendation

**For signet Phase 2: build the P2WSH witness-stack carrier** (one new
encoding class beside A/B/C, sketched in §2). Reasons: it is the only
carrier whose estimated cost matches the 16-19 vB budget (17.26 / 16.71
vB per 64-byte nullifier at batch 100 / 1,000); its shape fits standard
P2WSH relay limits, so signet batches propagate over the P2P network
instead of needing miner cooperation; and on signet no activation is
required (`WITNESS_V0_BLOCK = 0`, `rules.cpp:366`). What it still needs
is new consensus code — a parser that reads witness stack items as
payload, plus spent-set replay — because no such reader exists on any
network today (§1, row 6). Class B stays available on signet as the
no-new-code fallback for small batches and cross-carrier test vectors.

**What mainnet would need** (stated, not decided): the same new parser
code, **plus** a Mastercoin activation of witness support (lifting
`WITNESS_V0_BLOCK` / `WITNESS_V1_BLOCK` off `NEVER_ACTIVATED_BLOCK`,
`rules.cpp:250-251`) through the normal feature-activation path with its
notice window (`MIN_ACTIVATION_BLOCKS` / `MAX_ACTIVATION_BLOCKS`,
`rules.cpp:240-241`, `ActivateFeature`, `rules.cpp:627-646`). Until both
exist, the only mainnet carriers are Class C (fine for singletons at an
estimated 280 vB per 64-byte nullifier) and Class B (the only batched
mainnet carrier, at an estimated ~124 vB per nullifier — roughly 7x the
Phase 2 budget). P2SH-wrapped witness changes nothing without the same
two steps: P2SH has been live since block 322,000 but Mastercoin cannot
see inside the wrapper. Whether to reuse zkCoins, allow outside
libraries, or activate anything is Antony's undecided call; this gate
lays out the costs and does not decide.

## 5. Data availability

Who must see the nullifiers: **every Mastercoin node replaying the
chain**. The shielded spent-set is consensus state derived from L1
history (settlement checks spent-nullifier non-membership over time),
so a nullifier any node misses is a consensus split, not a wallet
glitch. Carriers therefore must be (a) in blocks, not just in the
mempool, and (b) readable by the oldest consensus rules every node
enforces — which is why §1 is gated on mainnet activation heights, not
on what a patched node could parse.

What happens per carrier if data is pruned or non-standard:

- Class C / Class B in blocks: full nodes keep them as long as they
  keep blocks; pruned nodes drop them, but any archiver or re-sync from
  genesis replays them identically. No DA gap beyond normal Bitcoin
  pruning semantics.
- Multi-OP_RETURN or oversized OP_RETURN: parsed if mined, but
  relay-invalid, so inclusion depends on a cooperating miner and P2P
  propagation is unreliable. A Phase 2 batch that only *some* miners
  take creates confirmation uncertainty, not a safety hole — but it must
  not be the default carrier.
- Witness carrier: same block-data semantics as any segwit spend (kept
  by archival nodes, subject to pruning like all witness data), with one
  Mastercoin-specific gap to close in the build: the Omni tx DB
  currently skips `scriptWitness` on serialize
  (`src/omnicore/dbtransaction.cpp:48`), so the new parser must define
  what it stores for replays and RPCs.
- Anything off-chain (proof-carrying data kept client-side, proofs
  ferried out of band): only the nullifiers need L1 DA; the proofs
  themselves need availability only to whoever verifies the batch they
  settle in. That split is PR-3 scope, recorded here so the carrier
  choice does not accidentally promise proof DA.

## 6. Open questions

1. Phase 2 payload format (PR-3): header size H, batch framing, and
   whether the on-chain unit is the 32-byte v3 nullifier or a 64-byte
   envelope. This gate models both; PR-3 picks one.
2. New encoding-class number and marker/tag for the witness carrier, and
   its feature-gate id (note: the Phase 1-a proposal reused id 25,
   which is reserved for `FEATURE_VOTING` — the id must be re-checked).
3. Whether the witness parser reads P2WSH stack items only, or also
   P2TR script-path spends (tapscript 80-byte item limit,
   `policy.h:44`), and how spends stay standard at batch extremes.
4. DB storage for witness-carried payloads (`dbtransaction.cpp:48`
   gap noted in §5).
5. `QSB_BLOCK` / witness activation sequencing on mainnet, if and when
   Antony calls for it — explicitly out of this gate's scope.

