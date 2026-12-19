# Scenario A — R1 round 2: provisional finality construction (#306)

**DESIGN — not built, not activated, not audited. No consensus
code. This document answers the maintainer's R1 round-2 test on
PR #438 §1/§6: return a construction that shrinks, prices, or
fences the 6–25 block provisional window, with quantified
bounds, or a proof-grade residue. It replaces the R1 INHERENT
adjudication in `SCENARIO-A-DRAWBACKS.md` §1.5 for engineering
purposes; the lemma it restates in §7 is not relabelled.
R3 (denomination floor ~713,000 sats, no sub-floor notes) and
R4 (hash-by-default data tier, escalate on observed
withholding) are fixed and are not re-opened. The #306 axiom
stands: a holder can always get their bitcoin back out; no
construction below appears in any vault script (drawbacks §0,
SPEC §1.1 clause U2), and the guaranteed exit never depends on
any of it (§6.4).**

Denominations are the drawbacks §5.4 example profile, the only
profile above the R3 floor: 0.01 BTC = 1,000,000 sats,
0.1 BTC = 10,000,000 sats, 1.0 BTC = 100,000,000 sats. The
anchor is ~170 vB (drawbacks §5.1, estimate): 340 sats at
2 sat/vB, 3,400 at 20, 51,000 at stress 300. Blocks are the
normative unit; minutes at the 10-minute target are estimates.
Duplicate check (job instruction): id
`20261218-1610-306-r1-provisional-finality-round2` appears once
in the Mac queue (`claimed/`), zero times in `done/`; the
sibling round-2 job `20261218-1611-...-r2-privacy-surface` is
R2, not this item. Counts: 1 claimed, 0 done, 0 duplicate.

## 0. What round 1 left open

Round 1 (§1) established four facts this construction keeps:
(1) no finality before a Bitcoin-ordered batch confirms
(ORDERING §1 lemma, SPEC §2.5); (2) the window tables at
6–25 blocks standing, 6 self-finalized, 18 self-finalized
worst case; (3) the bearer at every provisional hop is whoever
accepted the note as if final, with no protocol compensation;
(4) the wallet bound is policy — spend-final-only as a wallet
MUST NOT, plus a verifiable `provisional_depth` counter. The
gap the maintainer sent back is item (4): a wallet rule is
bypassable by the wallet that most needs bounding, it does
not shrink the window for anyone, and it prices nothing for
the point-of-sale case that will override it anyway. Round 2
therefore works on three different surfaces: validity (§2,
the fence), inclusion (§3, the shrink), and countervalue
(§4, the price), then proves the cascade accounting over the
result (§5–§6) and states the residue that survives (§7).

## 1. Window decomposition

Finality (SPEC §2.1) requires: governing batch anchored,
anchor depth at least `FINALITY_MIN_DEPTH` = 6, DA-complete
(no unevaluated earlier candidate), no authenticated L1 pair
at or below anchor height. The window decomposes as:

| Term | Standing (round 1) | Cause |
|---|---:|---|
| `T_seal` | 0–6 blocks | Fill-or-timeout sealing, `T_BATCH_BLOCKS` = 6 |
| `T_incl` | 1 block | Anchor confirmation at adequate feerate |
| `T_depth` | 5 blocks | Anchor block counts as depth 1; 5 more to 6 |
| `T_DA` | 0 or 12 blocks | Suppressed earlier candidate must expire (`DA_WAIT_BLOCKS`) |
| `T_fee` | 0, +6, or +18 blocks | Fee-band stretched timeouts (drawbacks §5.3) |

Sums reproduce round 1: prompt standing 1+5 = 6–7, worst
timeout 13, DA worst 25, stress standing up to +18 more for
a holder who waits on a band-conforming publisher. Each
construction below names the terms it moves; a construction
that moves no term is not claimed to shrink anything.

## 2. Fence: validity escrow (moves the cascade, not the clock)

### 2.1 Rule V-FINAL-SPEND

Round 1's spend-final-only default becomes a parser validity
rule, checkable from public data alone:

> A transfer record spending note `n` in epoch `e` is valid
> only if the governing epoch `g(n)` is FINAL-IN-LAYER at the
> anchor height of `e`: anchor depth of `g(n)` at that height
> is at least 6, `g(n)` is DA-complete, and every earlier
> candidate for `g(n)`'s epoch has been evaluated.

Every input to the predicate is already public: governing
anchor heights are on chain (`MSC2`), DA-completeness is the
parser's own SPEC §1.5.4 state, and the spent note's governing
epoch is in its lineage. Check cost is O(1) per record beyond
the fork-choice evaluation the parser already performs. This
is the escrow-until-final lock, implemented by validity
itself: a provisional note is held — spendable by no wallet,
honest or malicious — until its governing epoch finalizes.
No escrow agent, no escrow key, and no vault-script change
exists to compromise; the compromise-filter row is the
round-1 counter row with "wallet ignores it" deleted as a
failure mode, because there is no longer a wallet decision
to ignore.

### 2.2 Consequences, counted

1. **Provisional cascade length is 0 by validity** (proof in
   §6.2), replacing round 1's "0 for default users, unbounded
   for overriding users." A provisional receipt can still be
   *shown*, *priced*, and *delivered against* (§4); it cannot
   be *spent onward*, so no derived note ever walks through a
   non-governing spend.
2. **The `provisional_depth` counter collapses to at most 1.**
   A note's provisional suffix has exactly one hop — its own —
   because hop 2 is invalid. The counter is retained in the
   opening package for the goods-delivery decision (§4), where
   it now takes values in {0, 1} and the "weakest link over a
   chain" display of round 1 §1.3 is unnecessary.
3. **No liveness change.** Batch-of-one remains valid
   (V-FINAL-SPEND constrains the *input note's* age, never
   batch cardinality; the censorship argument of drawbacks
   §4.2 is untouched), deposits and genesis notes are
   unaffected (their first spend waits for their own admission
   epoch to finalize, exactly as a round-1 default wallet
   already waited), and records still bind no epoch (SPEC
   §1.3.3), so a record constructed early is byte-identically
   spendable after finality.
4. **Cost: zero L1 bytes, zero fees.** The only price is the
   latency round 1 already charged default users, now charged
   to everyone for onward spends. §3 prices buying that
   latency down; §4 prices delivering inside it.

## 3. Shrink: anchor inclusion acceleration (moves T_seal, T_fee)

### 3.1 Recipient self-anchoring on receipt

The provisional clock starts at the *record*, not at the
sender's batch. A recipient who receives a signed transfer
record out-of-band can assemble a batch-of-one and anchor it
immediately (SPEC §2.4), without waiting for any publisher's
seal: `T_seal` = 0 instead of 0–6. Standing window 7–13
becomes a fixed 6 (1 inclusion + 5 depth) at the recipient's
own anchor fee. This right already exists in round 1; the
round-2 addition is making it the *default provisional flow*
in wallet conformance — the opening package carries the
complete record, so receipt and self-anchorability arrive
together — rather than an escalation rung.

### 3.2 RBF ladder and sender-funded acceleration

Inclusion is bounded by a stated ladder, each rung priced:

| Rung | Action | Cost (estimate) | Bound bought |
|---|---|---:|---|
| 0 | Anchor at next-block feerate | 340 / 3,400 / 51,000 sats at 2 / 20 / 300 sat/vB | `T_incl` = 1 under SPEC §0.3 liveness |
| 1 | RBF bump after 1 unconfirmed block (BIP-125) | Increment at prevailing next-block rate | `T_incl` ≤ 2 absent miner censorship of `MSC2` |
| 2 | CPFP on the anchor change output | Child fee at prevailing rate | Same bound, funder-independent |

The sender can pre-fund the ladder without custody: at
handover the sender supplies the anchor transaction plus a
signed fee-bump input set (sender's own UTXOs, sender's own
signatures, spendable only as anchor fee inputs). A
compromised or withheld bump set degrades the recipient to
rung 0 at their own fee — delay only, no funds (§6.4 covers
why no acceleration artifact touches backing).

### 3.3 What acceleration cannot move

`T_depth` (5 blocks after inclusion) and `T_DA` (12, only
when a rival earlier candidate is suppressed) do not respond
to fees. Accelerated totals are therefore: **6 blocks
typical, 18 worst case** (6 + 12 DA), and the fee-band term
`T_fee` is 0 for a self-anchoring holder at every feerate —
the +6/+18 stress stretch of drawbacks §5.3 binds only
holders who choose to wait on a publisher. Against round 1
this is a shrink of 1–7 blocks standing (7–13 → 6), 7 blocks
at DA worst (25 → 18), and the full 18 blocks of stress
stretch for anyone who pays one anchor fee. It is stated
this way — modest in blocks, total in variance — because
§7 proves the remaining 6 cannot be fee-bought.

## 4. Price: bonded provisional acceptance (moves who bears it)

For the delivery that cannot wait 6 blocks (point of sale),
the fence leaves exactly one exposed party — the deliverer —
and §4 prices that single hop. Onward chaining being invalid
(§2), no bond ever has to cover a chain.

### 4.1 Who bonds, how much

The **sender bonds**, because the sender is the only party
who can author the principal loss (a rival spend of the same
nullifier); an acceptor-side bond is insurance and is priced
as the variant in §4.4. Bond size is the note face `V` —
1,000,000 / 10,000,000 / 100,000,000 sats by denomination —
because the deliverer's loss on orphan is exactly the value
given against the note, and §6.3 proves no larger loss exists
to cover. A bond below `V` leaves `V − B` sats unpriced and
is displayed as such; a bond above `V` buys nothing.

### 4.2 The buildable bond, and its stated trust bound

The bond is a Taproot output funded by the sender before
delivery, with three leaves: (a) cooperative 2-of-2
(sender bond key, recipient key) — settles either way by
agreement at any time; (b) recipient claim — recipient key
with absolute timelock at anchor height + 25 (the full DA
worst case of §1, so a claim can never be exercised before
orphanhood is parser-decidable); (c) sender reclaim — sender
key with absolute timelock at anchor height + 50
(anti-hostage fallback). At handover the sender also signs
the **fraud statement**: the nullifier, the recipient's
receipt hash, and the bond outpoint, under the bond key.

Two facts are stated, not smoothed over. First, **Bitcoin
script cannot verify the slash condition**: orphanhood is a
predicate over off-chain batch bytes and a Triptych
verification (SPEC §1.5.4, §5.2), and no deployed opcode
evaluates it, so no leaf can condition payment on a fraud
proof. Leaf (b) is therefore timelock-only, and an honest
recipient's non-exercise of it before finality is a trust
assumption, not a script fact. Second, the assumption is
**bounded and priced**: the recipient can take at most `B`
by early exercise, the sender chooses bonded delivery only
toward an identified recipient (the point-of-sale case that
demands it — the recipient is physically or commercially
present by construction), and the fraud statement plus the
public orphan proof (two valid candidate batches, one
nullifier — publishable by anyone as an `MSC2` fraud anchor
at 340–51,000 sats, estimate) make double-spending and
bond-theft both attributable to a named key on a public
record that chain-derived directories (drawbacks §3.2) can
score. Anonymous provisional delivery is not bonded; it
stays fenced (§2) or unbonded-priced (§4.3). A trusted
adjudicator leaf would remove the trust assumption and is
rejected: it reintroduces the enforcer the non-custodial
constraint and the no-protocol-fee ruling both exclude
(drawbacks §1.2), and its compromise row reads "funds lost."

### 4.3 Unbonded early delivery, priced

A deliverer who accepts provisionally with no bond carries
face `V` for the residual window of §3.3. The honest-sender
component of that risk is only the reorg tail, priced by the
Nakamoto catch-up bound `P ≈ (q/(1−q))^d` at depth `d`
(gambler's-ruin form, estimate; `q` = adversary hash share):

| Depth accepted | q = 10% | q = 30% | Expected loss on 1,000,000 sats (q = 10% / 30%) |
|---:|---:|---:|---:|
| 1 | 0.111 | 0.429 | 111,000 / 429,000 sats |
| 3 | 0.00137 | 0.0787 | 1,370 / 78,700 sats |
| 6 (final) | 1.9e-6 | 0.0062 | 2 / 6,200 sats |

The adversarial component (sender authors a rival batch) is
not a probability and is not expected-valued: against an
anonymous sender it is binary, which is exactly why §4.2
restricts bonding to identified senders/recipients and §2
fences everyone else. Wallets display the row, not an
average.

### 4.4 Insurance variant

An identified insurer may take the sender's place as bond
poster for a premium. Break-even premium is the §4.3
honest-tail expectation plus the insurer's sender-default
assessment; at depth-1 acceptance on the smallest
denomination under q = 10% that floor is ~111,000 sats
(11% of face, estimate), which is why insurance is priced
per-identified-sender and never quoted as a protocol rate.
Protocol charges nothing in any variant (§3.3 of round 1
stands: no fee field exists to charge with).

### 4.5 Bond overhead, counted

Funding plus settlement of the bond output is ~2
transactions (~260 vB total, estimate from the FEES.md
P2TR baseline): ~520 / 5,200 / 78,000 sats at 2 / 20 / 300
sat/vB, i.e. 0.05% / 0.5% / 7.8% of the smallest denomination
at the three feerates, falling 10× and 100× on the larger
denominations. Lockup is anchor+25 blocks worst case
(~4 hours, estimate) at `B` = face. Above stress feerates
the overhead itself argues for waiting 6 blocks; the wallet
shows that comparison instead of hiding it.

## 5. Cascade and unwind semantics

### 5.1 States and demotion events

Receipt states are SPEC §2.2's (`LOCAL-ONLY` …
`FINAL-IN-LAYER`, plus `ORPHANED` and `REBATCHABLE`).
Demotion events are round 1 §1.2's four: rival governing
batch, Bitcoin reorg, late-arriving batch bytes (hash tier),
predecessor exit after the anchor (backing axis only — the
note stays FINAL-IN-LAYER; rotation, not this document,
closes it, at ~198 vB, SPEC §6.1 estimate).

### 5.2 Theorem 1 (fence): no provisional cascade exists

*Claim.* Under V-FINAL-SPEND (§2.1), no valid note's lineage
contains a spend of a provisional note.

*Proof.* By induction on lineage length. A spend record is
valid only if its input note's governing epoch is
FINAL-IN-LAYER at the spending epoch's anchor height
(§2.1). Hence every valid spend's input was final when
spent, so every lineage edge originates at a final note;
there is no first provisional edge from which a cascade
could start. ∎ (Round 1's cascade of length = provisional
hops required each hop's wallet to override; validity now
rejects hop 1 regardless of wallet.)

### 5.3 Theorem 2 (bearer): loss is single-hop and named

*Claim.* If a provisional receipt is orphaned, total system
loss is at most the value given against that one receipt,
borne by its deliverer (or covered to `B` by the §4 bond).

*Proof.* By Theorem 1 no note derives from the receipt, so
no downstream holder exists to lose. Nullifiers are per-note
(round 1 §1.2), so orphaning touches no other note's
spendability or backing. The only value that moved against
the receipt is what its deliverer gave for it — goods, BTC,
or services — bounded by face `V` by definition of the
payment, and by `V − B` net of a §4 bond. The protocol
compensates nobody and slashes nobody on-chain (§4.2 states
why the slash is attributable but not script-enforced). ∎

### 5.4 Theorem 3 (finality stability): what can still demote a final note

*Claim.* A FINAL-IN-LAYER note is demoted only by (a) a
reorg deeper than 6 at its governing anchor, probability
bounded by §4.3's table at the anchor's depth, or (b) the
hash-tier late-bytes event: an earlier candidate suppressed
for the full `DA_WAIT_BLOCKS` = 12 against every fetch path
of the judging wallet, then surfacing valid.

*Proof.* SPEC §2.1 finality is defined by depth ≥ 6,
DA-completeness, and fork-choice over confirmed candidates
(SPEC §1.5.3). After those hold, fork-choice can change only
if the confirmed set changes (a reorg reaching the anchor —
case (a)) or the candidate set retroactively grows (a
previously unavailable candidate becoming available — case
(b); SPEC §1.5.4). No other parser input exists. ∎ Case (b)
is the R4 residue: it closes only under the full data tier
(~790–906 vB/transfer, estimate), which R4 defers until
observed withholding; until then §3.3's 18-block worst case
already waits it out for provisional receipts, and final
receipts carry it as the stated tail.

### 5.5 Theorem 4 (exit independence): the axiom is untouched

*Claim.* No construction in §2–§4 can delay, condition, or
forfeit the holder-only exit.

*Proof.* By input enumeration (SPEC §4.3, verified per
lifecycle point in round 1 §2.2): the exit consumes the vault
outpoint, script, holder key, and nullifier, all held before
any registry event. §2 adds a parser predicate over batch
data; §3 adds anchor transactions; §4 adds a bond output
under keys created for the bond. None appears in a vault
script (U2), none is an exit input, and the bond's worst
compromise (early exercise, §4.2) moves only the sender's
own bonded `B`, never vault backing. Exit cost and timelock
are unchanged (~235 vB whole-transaction, `CLTV_T`, SPEC
§6.1/FE §9.3). ∎

## 6. Residual provisional exposure (the acceptance numbers)

Per denomination, after §2–§4, counted three ways. "Window"
is blocks from record receipt to FINAL-IN-LAYER; "at risk"
is sats the holder/deliverer can lose to orphaning.

| Mode | Window | At risk: 1M / 10M / 100M sats |
|---|---:|---|
| Fenced (default, §2; accelerated §3) | 6 typical, 18 DA-worst | 0 / 0 / 0 — latency only |
| Fenced, publisher-waiting, stress fees | 6–24 (adds `T_fee` ≤ 18) | 0 / 0 / 0 |
| Bonded early delivery (§4, B = V) | 0 (deliver at receipt); bond locked ≤ 25 | 0 net if recipient honours timelock; trust bound = B (1M / 10M / 100M) against an identified recipient only |
| Unbonded early delivery (§4.3) | 6 typical, 18 DA-worst | 1,000,000 / 10,000,000 / 100,000,000 until depth 6; honest-tail expectation per §4.3 table |

Counts behind the table: cascade length 0 (Thm 1, was
single-digit estimate in round 1); hops bearing loss ≤ 1
(Thm 2, was 1 per hop over the cascade); demotion paths for
final notes = 2 (Thm 3); exit inputs touched by this
construction = 0 of 4 (Thm 4). The smallest denomination's
full lifecycle still clears the R3 floor arithmetic
unchanged (drawbacks §5.4: ~713,000 sats at the 10× margin),
and no sub-floor note is created by any mode above.

## 7. Proof-grade residue: what cannot be removed, and why

Three terms survive every construction above. Each is stated
with the exact assumption whose removal would be required,
so the maintainer can see the price of asking for more.

1. **Inclusion + depth: 6 blocks minimum to finality.**
   Before an anchor confirms, two recipients' views of
   competing spends are symmetric (ORDERING §1 lemma), so
   exclusivity before confirmation requires a trusted
   orderer; after confirmation, depth is the reorg bound,
   exponential in `d` (§4.3) under the honest-majority
   assumption (SPEC §0.3). Removing this term means ruling
   for a trusted or federated orderer (ORDERING §5.3) — a
   different product, not a parameter change. What §3 buys
   inside the term is variance removal (fixed 6, self-paid),
   not a smaller constant.
2. **DA tail: +12 blocks worst case, hash tier only.** A
   suppressed earlier candidate is indistinguishable from a
   nonexistent one until `DA_WAIT_BLOCKS` expires (SPEC
   §1.5.4). Removing it requires batch bytes on chain
   (full data tier, ~790–906 vB/transfer, ~100× the anchor
   share), which R4 explicitly defers until observed
   withholding. Under R4 as ruled, 18 blocks accelerated
   worst case (6 + 12) is the floor, and §5.4 names the
   post-finality form of the same tail.
3. **On-chain slash enforcement: impossible on current
   Bitcoin script.** The fraud predicate (two valid batches,
   one nullifier) requires Triptych and Merkle verification
   over off-chain bytes; no deployed opcode evaluates it
   (§4.2). Bonded acceptance therefore carries an identified-
   counterparty trust bound of exactly `B`, or waits for the
   fence. Any design claiming automatic slashing for
   anonymous shielded senders on today's script is claiming
   an opcode that does not exist or an adjudicator it has
   not named.

Residual in one line: **0 sats at risk in 6 blocks typical
(18 worst) fenced; face value at risk only by explicit,
single-hop, priced election; 6 blocks and the 12-block hash-
tier DA term are irreducible without leaving Scenario A or
R4 respectively.**

## 8. Implementation consequences (delta to drawbacks §7)

SPEC §8 invariants I1–I6, vectors T1–T14, and drawbacks
T15–T17 stand. Round 2 adds:

- **T18 Validity fence.** A spend record whose input's
  governing epoch is at depth 5 (DA-complete) is rejected by
  the parser; the identical record at depth 6 governs.
  A malicious-wallet build attempting hop 1 of a provisional
  chain produces a record no conforming parser accepts.
- **T19 Bonded delivery.** Bond funded, delivery at receipt,
  sender double-spends: governing batch orphans the receipt,
  fraud anchor publishes, cooperative settlement pays the
  deliverer from the bond; and the honest run: finality at
  6, sender reclaims after +25 unexercised, deliverer's
  early-exercise attempt before +25 fails on timelock.
- **T20 Acceleration bound.** Recipient self-anchors a
  batch-of-one on receipt under rung-1 RBF: FINAL-IN-LAYER
  at anchor+6 in regtest; with a suppressed rival candidate,
  at anchor+18 and not before.

Nothing here is a consensus change on `main`: V-FINAL-SPEND
is a parser validity predicate inside the registry layer,
specified for a feature branch behind the standing activation
discipline; the Rust-first, `std`-only rule applies to any
implementation.

## References

`SCENARIO-A-DRAWBACKS.md` (PR #438, `7f0d5680`) §1 (D1,
window table, four unwind causes), §2.2 (exit per lifecycle
point), §3.2–§3.3 (directory, no-toll), §5.1/§5.3/§5.4
(anchor pricing, fee bands, denomination floor), §6 (R1–R4),
§7 (T15–T17). `SCENARIO-A-R2-PRIVACY-ROUND2.md` (this
branch) for the fixed-constraint handling this document
mirrors. `REGISTRY-SPEC.md` (`6bbfe9b4a9`) §1.5.3–§1.5.4
(fork-choice, DA), §2.1–§2.6 (finality, windows), §2.4
(self-assembly), §4.3 (exit inputs), §6.1 (vault/exit sizes).
`ORDERING-CHALLENGE.md` (PR #421, `00ac186b3b`) §1 (lemma),
§5.3 (trusted-orderer alternative). `FORCE-EXIT.md` (PR
#383, `743754a0ba`) §9.3, §9.7, §11.3 (claim boundary, which
governs every sentence here). Bitcoin: BIP-65, BIP-125,
BIP-340/341/342; Nakamoto catch-up bound in the gambler's-
ruin form. Public sources and this repo only.

---

*DESIGN — not built, not activated, not audited. Draft for
Muse QA and the independent second verdict. No merge is
requested; merge is the maintainer's tap. Until an
implementation passes SPEC §8 plus T15–T20 under independent
adversarial review, FE §11.3 remains the strongest public
claim for #306.*
