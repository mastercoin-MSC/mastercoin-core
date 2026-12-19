# Covenant-variant prototypes of the #306 force-exit vault

**PROTOTYPE EVIDENCE — not built for production, not activated, not
audited. Nothing in this document changes any ruling, the #306 claim
boundary (`FORCE-EXIT.md` §11.3, on PR #416 at the time of writing),
or the stock Script build. Covenant opcodes tested here are not
active on Bitcoin mainnet.**

**Status:** Evidence report for the future-roadmap comment on #306.
Job `20261217-1744-muse-mastercoin-306-covenant-prototypes`
(19 Dec 2026, Mac seat; the brief's `run_on: lenovo` header was
overridden to `mac` at dispatch). Three covenant forms of the #306
vault were built and spent against Bitcoin Inquisition consensus,
plus the stock P2WSH form as baseline, with sizes, fees, residue
effects, and operator-death drills. QA owner: Muse. Merge
authority: lead maintainer only. This file is a draft-PR deliverable;
do not merge as a design decision.

**How to read the evidence labels.** Every measured claim carries
one label. `REGTEST-MINED`: funded, spent, and mined on a local
Bitcoin Inquisition regtest chain (heretical deployments
always-active; identical Script consensus to the signet build, local
miner). `SIGNET-*`: the public default signet as validated by the
same Inquisition build (see §8 for what was and was not achieved
there and why). `EVALSCRIPT`: executed by the release
`bitcoin-util evalscript` interpreter with named flags, no chain.
`ANALYTIC`: computed from measured sizes or script structure, no
execution. Regtest txids identify transactions on the job's local
chain (preserved under `nodes/regtest0/` in the job workspace);
they are not lookup-able on any public explorer. Signet txids, where
present, are.

**Prototype parameters (test-shortened, disclosed).** All variants
use denomination 100,000 sats, payout to a fresh holder address,
a 1,000-sat CPFP anchor, and the `MCEX‖nullifier` OP_RETURN exit
marker, matching `force_exit.rs`. Timelocks are shortened so drills
complete: CLTV offsets of 10–40 blocks and a 6-block CSV claim
window stand in for production values (CLTV initial delay 26,208
blocks; claim windows of days). Timelock *values* do not change
script semantics; script sizes are also given at production heights
where the encoded height length changes them (§5). Fees inside
prototype transactions (2,000–6,000 sats) are drill choices; the
report's cost table is vsize × feerate, independent of them except
where a template *commits* the fee (§2.2, §4.2). Keys are
deterministic synthetic test keys (SHA256-labelled). No mainnet
material exists in this work.

---

## 0. Step 0 inventory: what Bitcoin Inquisition actually activates

Build measured: **Bitcoin Inquisition 29.4**, tag `v29.4-inq`
(22 Jul 2026), based on Bitcoin Core 29.4, commit
`3db09a1b5821b049af295091055c39e0f80846c7`. Binary used on this host:
`bitcoin-29.4-inq-arm64-apple-darwin-unsigned.tar.gz`, SHA256
`57a4433493a62796c9a033cef751ae35a3296b8282af1092e9ed63532caae9ca`
(matches the release `SHA256SUMS`); macOS required ad-hoc re-signing
(`codesign --force --sign -`) before the unsigned binary would run.
Source inventory from `src/binana/*.json` at that tag (the build's
machine-readable deployment registry), cross-checked against
`src/script/interpreter.cpp` and live `getdeploymentinfo`. Variants
below are built **only** from this set.

| Deployment | BIP / BINANA | Opcode / sighash | Where it executes | Signet status observed | Regtest |
|---|---|---|---|---|---|
| `ANYPREVOUT` | BIP-118 / BIN-2016-0118-000 | sighash `0x40`/`0xc0`, key prefix `0x01` | Tapscript Schnorr only | active since 106,704 | always |
| `CHECKTEMPLATEVERIFY` | BIP-119 / BIN-2016-0119-000 | `OP_CHECKTEMPLATEVERIFY` `0xb3` | Segwit v0 and Tapscript | active since 106,704 | always |
| `OP_CAT` | BIP-347 / BIN-2024-0001-000 | `OP_CAT` `0x7e` | **Tapscript only** (disabled in v0) | active since 193,536 | always |
| `CHECKSIGFROMSTACK` | BIP-348 / BIN-2024-0003-002 | `OP_CHECKSIGFROMSTACK` `0xcc` | **Tapscript only** | started 176,256; active later (see §8) | always |
| `INTERNALKEY` | BIP-349 / BIN-2024-0004-000 | `OP_INTERNALKEY` `0xcb` | **Tapscript only** | started 176,256; active later (see §8) | always |
| `CONSENSUSCLEANUP` | BIP-54 / BIN-2025-0001-000 | none (validity rules) | n/a | defined at 226,062 (not started) | always |
| `TEMPLATEHASH` | BIP-446 / BIN-2026-0001-000 | `OP_TEMPLATEHASH` `0xce` | **Tapscript only** | defined at 226,062 (not started) | always |

Evidence for the table: release notes for `v29.4-inq` list BIP-446,
BIP-54, BIP-118, BIP-119, BIP-347, BIP-348, BIP-349 as the heretical
set; the seven `src/binana/*.json` files give the opcode bytes and
signet signalling windows (period 432); `interpreter.cpp` gives the
execution domains (`OP_CHECKSIGFROMSTACK`/`OP_INTERNALKEY`/
`OP_TEMPLATEHASH` return `SCRIPT_ERR_BAD_OPCODE` outside Tapscript;
`OP_CAT` hits the disabled-opcode check in `BASE`/`WITNESS_V0`);
live `getdeploymentinfo` on the syncing signet node gave the
`since` heights above (at synced height 226,062 of 335,865 headers).
Signet-tip activation for the last four rows is settled in §8 once
sync completes; nothing below assumes it early. `EVALSCRIPT`
probes independently confirm the domains: the test script
`'a' 'b' OP_CAT 'ab' OP_EQUAL` succeeds under
`-sigversion=tapscript` and fails under `witness_v0` with
*Attempted to use a disabled opcode* even with the `OP_CAT` flag
set; an `OP_CHECKSIGFROMSTACK` script fails under `witness_v0`
with *Opcode missing or not understood* and executes under
Tapscript.

Two consequences drive everything that follows. First, **only
BIP-119 preserves the stock outer form**: CTV executes in Segwit v0,
so the §9.3 vault can stay P2WSH hash-hidden (maintainer ruling 8).
CAT, CHECKSIGFROMSTACK, INTERNALKEY, TEMPLATEHASH, and ANYPREVOUT
all force Tapscript, i.e. a P2TR output whose output key is exposed
for the vault's whole life — the exact at-rest exposure ruling 8
rejects for long-lived locks until answered in writing. Variants 2
and 3 therefore each re-open that ruling; this report measures what
they would buy for that price and does not recommend paying it.
Second, BIP-119 (`OP_CHECKTEMPLATEVERIFY`, a verify-style opcode
taking the BIP-119 hash from the stack) and BIP-446
(`OP_TEMPLATEHASH`, pushing a tagged template hash onto the stack)
commit to different hash preimages and are **not interchangeable**:
BIP-119 hashes version, locktime, optional scriptSig hash, input
count, sequences hash, output count, outputs hash, and input index
with plain SHA256; BIP-446 hashes version, locktime, sequences hash,
outputs hash, annex flag, and input index under the `TemplateHash`
tag. Variant 1 uses BIP-119; variants 2–3 use BIP-446 because a
pushed hash composes with `OP_EQUALVERIFY` next to signature checks
in the same leaf. The pins in variants 2–3 could be rebuilt on
BIP-119 with recomputed hashes (same output-pinning power, active
on signet since 106,704) if BIP-446 signet activation lags; sizes
would not materially change. That rebuild was not executed.

**What cannot be prototyped in this build.** BIP-345 `OP_VAULT`
(`OP_VAULT`/`OP_UNVAULT`/`OP_VAULT_RECOVER`) is absent (no BINANA
entry, no interpreter support; BIP-345 itself is marked Closed),
as are general introspection proposals beyond BIP-446
(`OP_TXHASH`-class field access, `OP_CHECKCONTRACTVERIFY`,
amount/script introspection opcodes). The construction the roadmap
most wants from that family — a covenant enforcing
vault→same-form-vault while the holder key varies to an unknown
future recipient (§9.2 Fact 2, residue R-A3's named closing
primitive) — therefore **cannot be prototyped on Bitcoin
Inquisition at all**. The testbed that would be needed instead is a
custom-signet fork implementing BIP-345 (its authors' reference
fork on a custom signet challenge), run as a separate job with its
own Step 0; results on the default signet would not transfer, and
no improvisation on default signet was attempted. ANYPREVOUT
(BIP-118) *is* present; it is not built as a separate variant
because the brief names three, and §6 records why it does not by
itself change the holder-key-in-script problem.

## 1. Baseline: the stock P2WSH vault (as built in #416)

The stock vault is `VaultDescriptor::witness_script` in
`rust/crates/mastercoin-shielded/src/force_exit.rs`, byte-identical
here: `OP_IF <holder> CHECKSIGVERIFY 2 <op1..op3> 3 CHECKMULTISIG
OP_ELSE <cltv> CHECKLOCKTIMEVERIFY DROP SHA256 <preimage-hash>
EQUALVERIFY <holder> CHECKSIG OP_ENDIF` under P2WSH
(`OP_0 <SHA256(script)>`, 34 bytes). The cooperative path is
holder-mandatory; there is no operator-only path. The death exit is
holder-authored at exit time (fee set live, RBF by re-signing, CPFP
from payout/anchor), spends the vault, publishes the nullifier, and
pays the holder — the (vault, nullifier) pair rule.

On Inquisition regtest (`REGTEST-MINED`) the baseline behaved
exactly as on stock Core in the earlier death drill: peg-in funded,
pre-CLTV exit refused `non-final`, operator keys deleted, chain
advanced to CLTV, holder-only exit accepted and mined with exact
payout (97,000 sats from the 100,000-sat vault at the drill fee).
Baseline txids are in §7. The new heretical script flags do not
disturb stock validation. Measured stock sizes are in §5 (witness
script 219 bytes at production heights; death-exit transaction
243 vB in the drill shape).

## 2. Variant 1 — CTV-committed rotation and exit (BIP-119, P2WSH)

### 2.1 Construction

One P2WSH witness script (325 bytes at production heights) with the
stock cooperative branch untouched and the ELSE side split by a
second selector:

```
OP_IF
  <holder> CHECKSIGVERIFY 2 <op1><op2><op3> 3 CHECKMULTISIG      ; cooperative
OP_ELSE OP_IF
  <holder> CHECKSIGVERIFY <rotationHash> CHECKTEMPLATEVERIFY     ; committed rotation
OP_ELSE
  <cltv> CHECKLOCKTIMEVERIFY DROP SHA256 <preimage-hash> EQUALVERIFY
  <holder> CHECKSIGVERIFY <exitHash> CHECKTEMPLATEVERIFY         ; committed death exit
OP_ENDIF OP_ENDIF
```

`OP_CHECKTEMPLATEVERIFY` does not pop its argument; each CTV branch
ends with the 32-byte hash as the single (true) stack element.
Witnesses are `[sig, 1, "", script]` for rotation and
`[sig, preimage, "", "", script]` for the exit (minimal `OP_IF`
encodings). Both template hashes are BIP-119 default template
hashes (empty-scriptSig form) computed over fully specified
spending transactions:

- **Exit template:** version 2, `nLockTime` = the vault CLTV height
  (the holder must use exactly that locktime; any later locktime
  passes CLTV but fails CTV), one input with sequence `0xFFFFFFFE`,
  outputs = payout, `MCEX‖nullifier` OP_RETURN, anchor. The fee is
  therefore fixed at vault creation (input minus outputs; 4,000 sats
  in the drill). Fee bumping after broadcast is CPFP-only (spend
  the anchor/payout with holder funds); the exit itself cannot be
  RBF'd, re-priced, or redirected without breaking the hash. A
  stolen holder key degrades accordingly: it can trigger the
  committed exit early-after-CLTV (griefing, funds to the committed
  payout) but cannot redirect it.
- **Rotation template:** version 2, locktime 0, **two** inputs
  (vault at index 0, a holder fee input at index 1), one output: the
  recipient's vault at the full denomination. BIP-119 does not hash
  prevouts or input amounts, so the fee input's identity and amount
  stay free at spend time and the denomination survives intact; only
  the input count, sequences, and outputs are pinned. Without the
  fee-input slot the rotation fee would have to come out of the
  vault and the denomination would shrink every hop. The recipient
  vault in the drill (Bob's) is a full Variant-1 script naming Bob
  as holder, with his own CTV exit and a deliberately dead rotation
  hash (see the chain problem next).

**The chain must be built backwards.** Alice's rotation hash
commits to Bob's exact vault script, which commits to Bob's exit
template (his payout, nullifier, CLTV). A further hop to Carol must
already be fixed inside Bob's script when Alice's vault is created.
CTV therefore commits a *pre-known* transfer graph step by step
from the terminal holder backwards; it cannot commit to "whoever
holds the note next." That is §9.2 Fact 2 unchanged: the template
commits outputs known at signing/commit time. Open-ended
circulation among unknown recipients still needs the live
holder-mandatory cooperative rotation of §9.4 (or a
vault→vault covenant this build does not contain, §0).

### 2.2 Results (`REGTEST-MINED`)

Two identical Alice vaults were funded; one exercised rotation, the
other the death exit. A mutated rotation (output redirected to a
non-vault script) was refused with *Script failed an
OP_CHECKTEMPLATEVERIFY operation*; the faithful holder-only
rotation (Alice signature + fee input, no operator signature, no
timelock wait) was mined. Operator keys were then deleted, the
chain advanced to CLTV, a mutated exit (payout −1 sat) was refused
at CTV, and the faithful holder-only template exit was mined; Bob
then death-exited the rotated vault the same way. No operator
signature appears in any CTV spend — there is nothing for operators
to withhold, revoke, or have deleted.

**Does R-A6 disappear? Yes, for every spend committed this way.**
The ephemeral-key deletion assumption exists only because a
pre-signed template graph is authorized by signatures whose keys
might survive setup (§9.2 Fact 1). A CTV branch is authorized by a
hash in the vault script itself; the spend is valid because the
transaction matches the template and the holder signs, and no
operator key is created, used, or deleted. The cost, measured in
§5 and stated here as the price of that removal, is: +106 bytes of
witness script over stock (325 vs 219), +27 vB on the exit
(270 vs 243), a creation-time committed exit fee with CPFP-only
bumping (against stock's live-priced, re-signable exit), an exact
locktime/sequence discipline, a fee-input UTXO the holder must
supply at rotation, wallet recomputation of both template hashes
at acceptance, and the backwards-built known-recipient restriction
above. Where a deployment keeps any pre-signed template-only
operator path *outside* the CTV graph, R-A6 continues to apply to
that path; the prototype's cooperative branch is live-signed and
needs no deletion with or without CTV.

## 3. Variant 2 — Introspection-assisted claim authentication (BIP-348 + BIP-347 + BIP-446, P2TR)

This variant attacks D1, the deciding blocker behind the Track B
DEFER (§10.8): authenticate an evolving spent-nullifier root to
Bitcoin Script so a claim/challenge leaf has a sound evidence
predicate. The question posed was yes-or-no with the construction
shown. **The answer is yes — mechanically, at full depth, with the
threshold and freshness qualifications in §3.3, which are part of
the answer and must not be separated from it.**

### 3.1 Construction

Outer form P2TR (34 bytes), internal key the BIP-341 NUMS point
`50929b74…ce803ac0` (key path unusable; the wallet verifies NUMS or
the vault is uncovered, per §9.3). Vault leaves (Tapscript,
`OP_CHECKSIGADD` threshold, 32-byte x-only keys, 64-byte Schnorr
signatures): **coop** (138 B: holder `CHECKSIGVERIFY` + 2-of-3
operator `CHECKSIGADD` sum), **exit** (75 B at production heights:
CLTV + preimage hashlock + holder `CHECKSIG`, the death path,
unchanged in role), **claim** (69 B: `<claimHash> OP_TEMPLATEHASH
EQUALVERIFY <holder> CHECKSIG`). The claim spend is pinned by
BIP-446 to exactly one transaction shape: vault → claim output
(denomination minus fee) + `MCEX‖nullifier` OP_RETURN. Without that
pin a holder-authorized claim could pay anywhere and the challenge
window would be theatre; with stock Script this pin is what (§10.2)
had to leave to pre-signing.

The claim output is a second P2TR/NUMS output with **release**
(72 B at a 6-block window; 74 B at 1,008: BIP-446 pin + CSV +
holder) and **challenge** (525 B) leaves. Release is pinned to the
standard exit outputs (payout, nullifier marker, anchor) after the
window; challenge is pinned to a single re-vaulting output and then
does the D1 work, in order:

1. `OP_DUP OP_TOALTSTACK` parks a copy of the witness-supplied
   32-byte root; `<root-signer-xonly> OP_CHECKSIGFROMSTACK
   OP_VERIFY` checks a BIP-340 Schnorr signature over that root
   (the message *is* the root) against a root-signing key pinned in
   the leaf script at claim creation. Forged-signer roots fail here
   with *Invalid Schnorr signature*.
2. The claimed nullifier's leaf hash,
   `SHA256(0x02‖nullifier)` (new domain byte for the nullifier tree,
   disclosed as new format work), is a constant in the leaf script —
   a challenger cannot substitute a different nullifier's proof.
   Thirty-two unrolled levels recompute the root using the pool's
   node domain `SHA256(0x01‖left‖right)` from `merkle.rs`: per level,
   the witness direction bit selects `OP_CAT` order
   (`sibling‖current` or `current‖sibling`, current held on the
   altstack), the `0x01` prefix is prepended (`OP_1 OP_SWAP
   OP_CAT`), and `OP_SHA256` folds. Depth is the production 32, not
   a toy: witness carries 32 siblings + 32 direction bits.
3. The recomputed root is compared (`OP_EQUAL`) to the parked
   CSFS-verified root. A valid signature over a root that does not
   contain the leaf fails here with a false top stack.

An implementation scar worth recording: the challenge runs into
standardness before consensus if the script pushes `0x01` as data
(`MINIMALDATA`: *Data push larger than necessary*); `OP_1` pushes
the identical stack byte minimally. The same applies to small CSV
values. Early-exit machinery that only mines by miner favour is
not an exit (§9.7's lesson applied to claims).

### 3.2 Results (`REGTEST-MINED`)

Three vaults funded. Vault A entered an honest claim and released
after the window (claim 200 vB, release 236 vB). Vault B entered
the same claim as a simulated double-exit (its nullifier present in
a 4-leaf tree at index 1, padded to depth 32 with the pool's empty
hashes): a challenge signed by an attacker key was refused
(*Invalid Schnorr signature*), a challenge with the genuine root
signature but a corrupted sibling was refused (false top stack),
and the faithful challenge — genuine signature, genuine depth-32
path — was mined to the pinned re-vaulting output (540 vB). Vault C
ignored the claim layer entirely: operators deleted, CLTV reached,
holder-only exit mined (253 vB). The claim layer at no point
carries the death case, exactly as §10.7 requires.

### 3.3 What the yes does and does not settle

CSFS authenticates *origin and membership*: this root was signed by
the pinned key(s), and this leaf is in it. Two gaps remain, both
priced rather than hidden. **Threshold:** the prototype pins one
root-signing key. Extending to `k`-of-`n` is mechanical (BIP-348
notes the `OP_TOALTSTACK…OP_ADD` pattern; each additional signer
adds a 64-byte witness signature, ~35 bytes of script, and one
sigops-budget unit) but the security statement changes with `k`: at
2-of-3 the malicious pair in the §9.1 model can sign a root
containing a victim's unspent nullifier and manufacture a winning
challenge (the §10.4 forgery, now with valid signatures); at 3-of-3
the pair cannot forge, but fresh roots need all three operators
live to sign checkpoints, so a refusing pair starves challenges and
honest claims fall back to the CLTV wait. There is no threshold at
which CSFS alone gives both unforgeability against 2-of-3 and
liveness against 2-of-3; the choice is a governance decision this
prototype exposes with sizes, not a problem it dissolves.
**Freshness:** the leaf checks that a root is signed, not that it
is recent. A stale pre-spend root simply fails to prove membership
(the fraudulent claimant benefits if watchers cannot obtain a
fresher signed root), and Script has no chain-height input with
which to bound root age beyond a minimum-height constant baked into
the claim output at claim time with the height bound into the
signed message (`domain‖root‖height` via `OP_CAT`, a sketched
extension at ~40 witness bytes, not built). True freshness against
the anchor chain still wants the in-script SPV construction of
§10.4(i) or an equivalent; CSFS removes the signature-from-stack
half of that obstacle, not the recency half. **Bonds:** the
prototype challenger pays its own (template-committed) fee and
receives nothing. Production needs the §10.6 bond outputs in both
the claim and re-vaulting templates (analytically +43 stripped
bytes per added P2TR output, i.e. +43 vB on each affected
transaction, bond value sized above the §5 challenge cost) —
unbuilt here, so no watcher-economics claim is made.

Net for D1: the missing piece as stated in §10.8 — *a specified,
costed way to authenticate an evolving root to Script* — now exists
in specified, executed, costed form (§5). Whether B-lite flips to
ADOPT still turns on D2 (the production `CLTV_T` parameters it
improves on), the threshold/freshness decisions above, watcher and
bond specification, and independent review. This prototype removes
the impossibility claim; it does not ship the leaf.

## 4. Variant 3 — Hash-based exit authorization sketch (OP_CAT class, Lamport, P2TR)

The question was whether an exit authorization revealing no ECC
material is constructible at all in this Script system, and what it
weighs. The answer splits by outer form, and both halves were
executed.

### 4.1 Construction (the form that works)

A one-time Lamport signature over a **fixed** 256-bit message
`SHA256("MCEX-LAMPORT-v1"‖amount‖payout-spk‖anchor-spk‖nullifier)`,
committed at vault creation. For each message bit the vault's
Tapscript leaf (8,995 bytes) contains the corresponding public hash
`SHA256(secret[i][bit_i])`; secrets are seed-derived per vault
(`SHA256(seed‖i‖bit)`), so the holder's stored material stays the
seed. The leaf is `<exitHash446> OP_TEMPLATEHASH EQUALVERIFY`
followed by 255 × `OP_SHA256 <pub_i> OP_EQUALVERIFY` and a final
`OP_SHA256 <pub_0> OP_EQUAL`: the BIP-446 pin binds the spend to
the committed exit outputs (payout/marker/anchor, committed fee),
the 256 hash checks authorize it with hash preimages only. A
64-byte-Schnorr fallback leaf (34 B) shares the P2TR tree in the
prototype; the Lamport spend never touches it. Notably `OP_CAT`
is **not needed** for this fixed-message form (plain
`SHA256`/`EQUALVERIFY` suffices), and compressing the leaf by
committing a hash-of-all-pubs root and rebuilding it with `OP_CAT`
saves no weight: in Tapscript (as in P2WSH) the revealed script
already travels in the discounted witness, so moving bytes from
script to witness stack only adds the rebuild hashes (~255 more
`SHA256` folds) on top of the same byte count (`ANALYTIC`).
`OP_CAT`'s value in this family is message *flexibility*, and
§4.3 shows why that flexibility is still blocked.

### 4.2 Results (`REGTEST-MINED` + `EVALSCRIPT`)

The full 256-bit Lamport exit was funded and mined with the ECC
holder key deleted from the harness before spending (seed-derived
preimages + miner only): **4,564 vB** (weight 18,253), witness
stack 17,252 bytes of element data (256 secrets + 8,995-byte leaf +
control block). A one-secret corruption and a one-satoshi output
mutation were both refused at `OP_EQUALVERIFY` (hash check and
template pin respectively share that surface). The exit
authorization in that spend reveals no ECC signature and no ECC
public key *in the authorization itself* — but the vault was a P2TR
output, so an ECC output key was exposed at rest from funding, and
the tree's other leaves name x-only keys. Hash-only *spending* is
achieved; hash-hidden *custody* is not (next paragraph).

In P2WSH the same direct Lamport script hits the Segwit-v0 opcode
count (`MAX_OPS_PER_SCRIPT` = 201; each bit costs two counted
opcodes). `EVALSCRIPT` at `witness_v0`: the 100-bit script (3,500 B,
200 counted ops) **succeeds**; the 101-bit script (3,535 B, 202 ops)
fails with *Operation limit exceeded*. The 128-bit (4,480 B) and
256-bit (8,960 B) forms are over the limit by construction. A
P2WSH vault (ECC-hidden at rest) therefore caps Lamport at 100 bits
of classical preimage security (~50 bits under Grover) — below any
defensible post-quantum target. There is no outer form in this
build that gives both 256-bit hash-only authorization and no ECC
material at rest: Tapscript lifts the opcode limit but exposes the
output key; P2WSH hides the script but caps the signature. That
conjunction is the variant's headline result, and it is a negative
result with numbers, as the brief allows.

### 4.3 Why WOTS and variable messages do not rescue it (analytic)

Winternitz (WOTS+, `w=16`) shrinks keys and signatures to
67 × 32 = 2,144 bytes each, but verification must (a) extract
base-16 digits plus checksum from the message hash and (b) hash
each chain a digit-dependent number of times. Inquisition
Tapscript has no substring/split opcode and no general arithmetic
with which to decompose hash bytes into digits or bits (`OP_CAT`
concatenates; nothing dissects), so digits must be witness-supplied
and re-bound to the message by concatenation, with a 16-way
conditional ladder per chain — a script well beyond the Lamport
leaf it was meant to shrink, for a signature saving paid back in
script bytes at the same witness discount. The same missing
decomposition blocks the flexible form — Lamport-signing the
*BIP-446 template hash of the actual spending transaction*
(holder-chosen payout/fees at exit time): selecting
`pub[i][0]` vs `pub[i][1]` per template-hash bit needs bit
extraction Script cannot do. Fixed-message Lamport (§4.1), where
the script builder already knows every bit, is the only
constructible member of the family here. Fees make the point
independently (§5): at 50 sat/vB the Lamport exit costs 228,200
sats — more than the entire 100,000-sat prototype denomination;
it stays cheaper than the vault only below ~21 sat/vB at that
denomination (~2 sat/vB at 10,000 sats). The prototype leaf also
carries no timelock (immediate exit); a production leaf must keep
the CLTV gate or it worsens supersession (§6), at +~40 script
bytes and no weight rescue.

## 5. Measurements (same table for every variant + the stock form)

Methods, so the numbers can be checked rather than trusted. Script
sizes are serialized bytes of the witness script / Tapscript leaf
(`ANALYTIC` from the builders, cross-checked in every mined
witness). Heights matter only through minimal script-number
length: stock is 217 B at CLTV 120, 218 B at 222, **219 B at
900,000**; Variant 1 is **325 B at 900,000**; Variant 2's exit leaf
is **75 B at 900,000** (74 B in the drills). The table uses
production-height script sizes and drill-measured transaction
sizes (vsize = ⌈weight/4⌉ from serialized transactions, identical
to the node's accounting). "Witness stack" is the sum of stack
element data bytes for the vault input (signatures + secrets +
revealed script/leaf + control block where present); serialized
witness field size adds one length byte per element. Exit shape is
1 vault input → payout + marker + anchor (3 outputs) everywhere
except where noted. ECDSA signatures measured 71–72 bytes
including hashtype; Schnorr signatures are 64 bytes. Cooperative
rows marked `constructed` were really signed over a dummy prevout
and measured, not broadcast (the chain rows already mined prove
those branches in the stock drill lineage; broadcasting duplicates
would have burned drill vaults for no new information).

| Form | Outer / spk | Vault script (revealed) | Exit witness stack | Exit tx vsize (weight) | Exit cost @1 / @10 / @50 sat/vB (sats) |
|---|---|---|---|---|---|
| Stock death exit | P2WSH / 34 B | 219 B witness script | 322 B | **243 vB** (969) | 243 / 2,430 / 12,150 |
| Stock cooperative (1-in/1-out, constructed) | P2WSH / 34 B | same 219 B | 434 B | 193 vB (771) | 193 / 1,930 / 9,650 |
| V1 CTV death exit | P2WSH / 34 B | 325 B witness script | 427 B | **270 vB** (1,077) | 270 / 2,700 / 13,500 (fee committed; see note a) |
| V1 CTV rotation (2-in incl. fee / 1 vault out) | P2WSH / 34 B | same 325 B | 396 B (vault input) | **264 vB** (1,053) whole tx | 264 / 2,640 / 13,200 (paid by fee input) |
| V2 death exit (CLTV leaf) | P2TR / 34 B | coop 138 B, exit 75 B, claim 69 B | 267 B | **253 vB** (1,010) | 253 / 2,530 / 12,650 |
| V2 cooperative (1-in/1-out, constructed) | P2TR / 34 B | coop leaf 138 B | 363 B | 175 vB (700) | 175 / 1,750 / 8,750 |
| V2 early exit = claim + release (2 txs) | + claim output P2TR / 34 B | release 72 B (W=6; 74 B at W=1,008) | claim 230 B, release 201 B | 200 + 236 = **436 vB** | 436 / 4,360 / 21,800 (excl. bond capital, note b) |
| V2 challenge (watcher tx) | claim output | challenge leaf 525 B | 1,711 B | **540 vB** (2,160) | 540 / 5,400 / 27,000 (bond must exceed this) |
| V3 Lamport exit (fixed-msg, BIP-446-pinned) | P2TR / 34 B | Lamport leaf 8,995 B, fallback 34 B | 17,252 B | **4,564 vB** (18,253) | 4,564 / 45,640 / **228,200** (fee committed; note c) |
| V3 Lamport in P2WSH (no template pin) | P2WSH / 34 B | 100-bit 3,500 B / 256-bit 8,960 B | 100–256 × 32 B secrets + script | not mined (evalscript) | 100-bit executes (200/201 ops); **101-bit+ exceeds opcode limit** |

Notes. **(a)** Template-committed fees (V1 exit, V2 claim/release/
revault pins, V3 exit) cannot be re-priced after vault creation:
the table cost is what confirmation *requires* at each feerate,
not what the committed transaction *pays*. Shortfalls need CPFP
children funded from the anchor (1,000 sats — insufficient alone
at high feerates) plus holder funds; over-provisioning at creation
is the only in-template hedge. Stock and V2-death exits are
holder-authored and pay exactly the table cost at any feerate.
**(b)** Production early exit additionally locks claimant/
challenger bonds (§10.6) and adds ~43 vB per bond output; the
prototype carries no bond outputs. **(c)** The V3 exit at
50 sat/vB costs more than a 100,000-sat vault contains; break-even
feerates (cost < denomination) are ~2 sat/vB (10,000 sats),
~21 sat/vB (100,000), ~219 sat/vB (1,000,000). For comparison, at
100,000 sats every ECC death exit breaks even above 370 sat/vB
(early exit at 229); at 10,000 sats the bounds are 37–41 sat/vB
for death exits and 22 for the early exit — small denominations
should not carry a claim leaf. Funding-transaction vsizes (wallet → vaults,
for completeness): stock 165, V1 (2 vaults) 208, V2 (3 vaults) 251,
V3 154 — funding cost is outer-form only; script size is paid at
spend, as with all Segwit/Taproot script paths.

## 6. Residue effects and setup assumptions (per residue, per variant)

Residues are `FORCE-EXIT.md` §11.1 verbatim in scope: **R-A1**
refusal liveness, **R-A2** forced CLTV wait, **R-A3**
intra-epoch previous-holder collusion, **R-A4** data withholding,
**R-A5** setup equivocation/mis-issuance, **R-A6** ephemeral
deletion, **R-B1** forgeable challenges without authenticated
roots, **R-B2** unwatched double-exit. (M1, operator-only theft
under the superseded §5 script, stays closed by §9.3 in every row:
no variant adds an operator-only path.) Each cell gives the effect
relative to the stock §9.3 vault **as built**, with the mechanism;
"weakens" always names the sub-case it covers.

| Residue | V1 CTV (P2WSH) | V2 claim layer (P2TR) | V3 Lamport (P2TR) |
|---|---|---|---|
| R-A1 refusal | **Weakens, committed steps only:** holder-only rotation/exit need no operator signatures. Admission and unknown-recipient transfers unchanged. | **Weakens, latency only:** refusal delays exit to window `W`, not `CLTV_T`, given a live watcher + tree data. Admission unchanged. | **Unchanged** in CLTV-gated production form. Prototype's ungated leaf trades this row against R-A3 (below). |
| R-A2 CLTV wait / mass-exit fees | **Unchanged wait; worsens fee flexibility:** death still waits for CLTV; exit +27 vB with committed fee, CPFP-only bumping vs stock re-signing. | **Weakens wait** (`W` days vs `CLTV_T` months as parameterised) at 436 vB + bonds vs 253 vB. Death path unchanged. | **Unchanged wait** if CLTV-gated; **worsens fees** in all forms (4,564 vB; uneconomical at 50 sat/vB for ≤100k denominations). |
| R-A3 intra-epoch collusion | **Weakens, honest-sender only:** pre-committed rotation confirms without operator batching, shrinking the window. A colluding sender simply withholds the holder signature; unknown-recipient case unchanged. | **Unchanged loss class, shorter fuse:** double-exit releases after `W` if unwatched (R-B2); with a watcher holding a fresh signed root it is stopped and re-vaulted (demonstrated). | **Worsens as prototyped** (ungated: retained seed exits an unrotated vault immediately, albeit only to the committed payout). CLTV-gated + rotated form: unchanged. |
| R-A4 data withholding | **Unchanged.** Templates are holder-mirrored at binding like exit packages; pool trees still federation-held. | **Unchanged.** Consumes the same availability (32 siblings + signed root from one honest source); death exit stays data-light, claim safety newly depends on challenge-time data. | **Unchanged.** Secrets are seed-derived and holder-mirrored, as stock holder keys already are. |
| R-A5 setup equivocation | **Weakens slightly:** payout/rotation targets become wallet-recomputable template hashes at acceptance. Anchored-binding equivocation itself unchanged. | **Unchanged.** Adds wallet checks (NUMS, pinned root key, leaf hash, three template pins); detects more, prevents the same set. | **Unchanged.** Wallet must additionally recompute 512 hashes (256 secret→pub + message) at acceptance. |
| R-A6 ephemeral deletion | **Closes for CTV-committed spends:** no operator keys/signatures exist for them (§2.2). Survives only on any non-CTV pre-signed paths a deployment retains. | **Unchanged; adds none.** Claim-graph pins are hashes (BIP-446), not operator signatures. | **Unchanged; adds a different assumption** instead: strict one-time use with per-vault seed domain separation (reuse across messages/vaults is catastrophic). |
| R-B1 forgeable challenges | Not applicable (no claim leaf; neither opens nor closes). | **Weakens from impossible to conditional:** origin+membership authenticated in Script at depth 32 (§3). Forgeability now equals root-signer threshold subversion (2-of-3 forgeable by the §9.1 pair; 3-of-3 not, at root-liveness cost); freshness still open (§3.3). | Not applicable. |
| R-B2 unwatched release | Not applicable. | **Unchanged (irreducible):** safety inside `W` is watcher liveness by definition; segregation still bounds loss to the attacker's own counterparty. | Not applicable. |

**Setup assumptions added / removed.**
*V1 removes* (for committed spends) ephemeral-key deletion and
operator-signature custody/withholding; *adds* known-recipient
backwards chain construction, committed-fee over-provisioning, a
holder fee UTXO at each rotation, exact locktime discipline, and
template-hash wallet verification. *V2 removes* nothing (additive;
death path retained verbatim in role); *adds* NUMS verification and
the P2TR at-rest exposure decision, root-signing governance
(threshold, checkpoint cadence, key custody — the prototype's
single key is a placeholder, not a proposal), watcher liveness
with fee funds, tree-data sourcing, bond capital and sizing, the
`0x02` nullifier-leaf format, and claim-output script
verification. *V3 removes* the need for an ECC signing operation at
Lamport-exit time; *adds* one-time-key domain separation,
512-hash acceptance verification, committed-fee provisioning at
~19× the stock exit weight, and the same P2TR exposure decision.
**ANYPREVOUT, unbuilt:** BIP-118 rebinds a Schnorr signature to a
different prevout with the same amount and scriptPubKey (`0x40`) —
useless when rotation must *change* the script to name a new
holder — or, as ANYPREVOUTANYSCRIPT (`0xc0`), commits to almost
nothing and is redirectable without extra pins. BIP-348 notes
CTV+CSFS is equivalent to the latter at +8 vB. Either form still
rests on signatures, so it cannot remove R-A6; no residue row
moves on its account and no prototype was owed.

## 7. Death drills (operators permanently absent; holder + miner only)

Procedure per variant: vaults funded and confirmed; every operator
key object deleted from the harness (cooperative branches thereby
unspendable by anyone); chain advanced past the relevant timelock;
exit constructed and signed with holder material only, broadcast,
mined, payout verified. Shortened timelocks per the preamble.
`REGTEST-MINED` unless stated; §8 gives the signet position.

| Drill | Result | Funding txid | Exit / release txid |
|---|---|---|---|
| Stock P2WSH holder-only exit | **PASS** (payout exact; pre-CLTV attempt refused `non-final`) | `d302c32adc33cf11b1d74cc96b210efe0b798d9c92af423f6f28312d173f0550` | `caf151f961b21f43ecada4a8373b60d6a09cdc3653c5ec944e7a4b24423f422f` |
| V1 holder-only rotation (pre-death control) then CTV death exits (Alice + rotated Bob vault) | **PASS** (mutated templates refused at CTV both times) | `9d8764ae6033321da1a001bac11010a32390fac49e18271781d86a5e56904588` | rotation `4888ceb4949e1604f4139f1c9d7dedceb9d47ea0a695f6cba00a077821fc3129`; exits `6b15445e6429759eac771683613173d495ba9bdf68c03f7368a45b4b9f837071`, `e4695adc99295f872b8ad77651fffe481124b109a5abe4bad516e7312e8e8209` |
| V2 death exit via CLTV leaf (claim layer unused) | **PASS** | `cb606c5d973f70ad6cf923f32eaba00e26e37a7b3e6409749fd5d931a985c3cd` (3 vaults) | `862bdd5fadf1abe768b1715fd5fe2d8c0ada823b99e1e72625ee6d7b12791453` |
| V2 early claim → CSV release, operators refusing (not death) | **PASS** | same | claim `7fbe758233a4130bf6a58838ad6955c1fe17d132ca938da2fcd6595faec7e0f4`, release `f5bf97ce67c163fa7ce65041f5d4fd9817a49774362890bd0c07589f6a752cc7` |
| V2 fraudulent claim → watcher challenge → re-vault | **PASS** (forged-signer and bad-path challenges refused first) | same | claim `a65f14035f90ffc20f44eeb9b177596d3b9e09d10d4ebcf21f0b23300b692974`, challenge `4e580fc93d3e2e210664c1b19572daf4297727d85ccb3c28e4f57a7cd9f21e7e` |
| V3 Lamport exit, ECC holder key deleted (seed only) | **PASS** (bad-secret and mutated-output attempts refused first) | `51d988fc958f2555a9921947362c44be928361ba6129a642f4739ae5cdd97eea` | `879c671e83e2c57ef858bec4fdb02b0a50cf5f7c0b9bf7f8b7842d77ccece765` |

Full txids, every negative-case reject reason, and per-transaction
sizes are in the harness output `proto/results-regtest.json` in the
job workspace (23/23 checks pass in the unified run). What the
drills do not show is listed in §9; in particular regtest mining
proves consensus validity and exact accounting, not public-mempool
relay under congestion, and the V2 challenge drill *is* the
watcher (R-B2 is assumed, not discharged, by acting as one).

## 8. Signet position: node up, chain syncing, drills blocked (substitution reported)

The brief asks for signet txids and forbids silently substituting
anything else. This section is that report: **no signet transaction
was broadcast in this job; every mined txid in §7 is from the
Inquisition regtest chain. The signet leg is BLOCKED as itemised
below; the regtest leg is complete.** The node itself stood up
without difficulty beyond two host quirks, both recorded for the
next run: the unsigned macOS binary is killed (`Killed: 9`) until
ad-hoc signed, and the session sandbox refuses `bind()`
(*Binding RPC on address 127.0.0.1 … failed / Unable to start HTTP
server*), so daemons and RPC ran as approved unsandboxed commands
(the same constraint the stock death drill hit). Datadirs and the
replay node were never touched; drill nodes used RPC/P2P ports
29001/29002 (regtest) and 29011/29012 (signet).

*Regtest (complete).* `getdeploymentinfo` shows all seven
heretical deployments active since height 0 (script flags include
`ANYPREVOUT, CHECKSIGFROMSTACK, CHECKTEMPLATEVERIFY, INTERNALKEY,
OP_CAT, TEMPLATEHASH`). All §2–§4 constructions were funded,
spent, and mined there under those flags. Regtest and signet run
the same release binary and interpreter; where a deployment is
active on both, Script validity transfers exactly. Where signet
activation is still pending (below), regtest proves the opcode
semantics and nothing about signet-chain validity — spends using a
not-yet-active Tapscript opcode on signet would hit `OP_SUCCESS`
semantics and succeed vacuously, so they must not be presented as
evidence until tip activation is confirmed.

*Signet (blocked).* The signet daemon peered immediately
(headers 335,865) and synced throughout the job, reaching block
**232,467 with `initialblockdownload: true`** when §8 was drafted
and 237,316 when stopped at job end (~99k blocks short of tip;
full sync plus drills did not fit the job's 120-minute budget
alongside the build). Deployment state
*observed on the synced prefix* — itself signet-chain evidence —
is: ANYPREVOUT and CHECKTEMPLATEVERIFY active since 106,704,
OP_CAT active since 193,536, CHECKSIGFROMSTACK and INTERNALKEY
`started` since 176,256 (not yet active at 232,467),
CONSENSUSCLEANUP `started` since 228,960, TEMPLATEHASH still
`defined`. Tip status for the last four must be re-read after sync;
secondary reporting of CHECKSIGFROMSTACK/INTERNALKEY activation at
272,592 is consistent with, but not substituted for, that check.
Coins: wallet address `tb1q28ey4mymsmqfs7ppw8acgnu4j63d9j2ejx0gqe`
was created and holds 0. The Core-contrib default faucet
(`signetfaucet.com`) returned Cloudflare **522 (origin
unreachable)** on repeated probes during the job, so no signet
funding transaction exists. No other faucet was used. Finally,
even synced and funded, signet death drills are wall-clock bound:
funding confirmation plus a 12-block test CLTV plus exit
confirmation is ~2.5 hours at signet's 10-minute cadence if all
variants fund in parallel. To finish this leg: let the preserved
signet datadir (`nodes/signet0/` in the job workspace) complete
sync, confirm tip deployments and script flags, fund the address
above (or a fresh one), then run the harness in signet mode
(`python3 proto/proto306.py signet all`; the signet context polls
for confirmations and heights — written for this purpose but
**untested on signet**, unlike every regtest path). Until then,
any public wording must say *Inquisition-regtest-proven*,
not *signet-proven*, for §§2–4.

## 9. Claim boundary, reproduction, and references

**What this establishes.** On Bitcoin Inquisition 29.4 consensus
(regtest-mined; evalscript where named): BIP-119 commits the #306
rotation/exit graph in P2WSH with R-A6 removed for committed
spends at the §2.2 cost; BIP-348+BIP-347+BIP-446 authenticate a
signed evolving nullifier root and depth-32 membership inside
Tapscript for 540 vB (D1's mechanism, §3.3's conditions attached);
a 256-bit fixed-message Lamport exit executes hash-only in
Tapscript for 4,564 vB and cannot exceed 100 bits in P2WSH;
BIP-345-class vault→vault covenants are absent from this
testbed. **What it does not establish:** mainnet deployability
(none of these opcodes is active there; every adoption statement
remains conditional on hypothetical future soft forks the
maintainer may never take); production timelock/window/bond/
threshold parameters; wallet conformance implementations for the
new verification duties; root-signer governance; watcher service
liveness or economics; public-relay behaviour under congestion,
pinning, or replacement cycling (§9.7 analysis unchanged);
batched rotation, multi-vault notes, and change denominations;
the Rust binding/nullifier ledger against these outer forms
(prototypes are Script-level; the §9.6 anchored binding proofs and
double-claim ledger from #416 must be re-pointed per variant and
re-reviewed); signet-chain validity (§8); and any privacy
quantification (segregated-vault and per-exit leakage from §5 of
`FORCE-EXIT.md` carry over, with P2TR at-rest key exposure added
for variants 2–3 and rotation-graph linkability for variant 1's
committed hops). Independent adversarial review has not happened
for any construction here.

**Reproduction.** In the job workspace: download and ad-hoc sign
the §0 binary; start `./inq-bin/bitcoin-29.4-inq/bin/bitcoind
-datadir=$PWD/nodes/regtest0 -daemonwait` (config in that
directory: regtest, RPC 29001, `acceptnonstdtxn=1`, txindex);
run `python3 proto/proto306.py regtest all` unsandboxed (uses
`inq-repo/test/functional/test_framework` at tag `v29.4-inq`;
expect 23 PASS lines and `proto/results-regtest.json`); run
`python3 proto/eval_probes.py` for the `EVALSCRIPT` domain and
opcode-count probes (`proto/eval-probes.json`) and
`python3 proto/analyze_sizes.py` for production-height script
sizes. Keys, preimages, and nullifiers are deterministic from the
labels in the harness, so scripts and template hashes reproduce
exactly at equal heights; txids vary with wallet coin selection.
Stop drill nodes with `bitcoin-cli … stop`; the harness never
touches the replay datadir.

**References.** `FORCE-EXIT.md` (PR #416 branch
`muse/20261217-306-force-exit-build` at writing: §9.2 template
facts, §9.3/§9.4 construction and rotation, §10 Track B and D1–D4,
§11.1 residues, §11.3 claim boundary);
`rust/crates/mastercoin-shielded/src/force_exit.rs` and
`merkle.rs` (stock script, parameters, hash domains);
`SHIELDED-CONSENSUS-POOL.md` (M2 proof stack context). Bitcoin
Inquisition 29.4 release and source at `v29.4-inq`
(`3db09a1b58…`): `src/binana/*.json`, `src/binana.py`,
`src/script/interpreter.cpp` (CTV hash, CSFS, CAT, TEMPLATEHASH),
`test/functional/feature_checktemplateverify.py`,
`feature_opcat.py`, `feature_templatehash.py`, `feature_taproot.py`.
BIPs 54, 65, 68/112, 118, 119, 340–342, 345 (absent; Closed), 347,
348, 349, 446. Prior stock evidence: regtest death drill on
PR #416/#439 (job `20261218-1547`, two mined holder-only exits).

---

*PROTOTYPE EVIDENCE — not built for production, not activated,
not audited. The stock #306 claim remains exactly
`FORCE-EXIT.md` §11.3; nothing here upgrades it.*
