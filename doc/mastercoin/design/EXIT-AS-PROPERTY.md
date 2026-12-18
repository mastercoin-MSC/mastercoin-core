# Exit as a property, not a procedure — simplification review of the #306 construction

**DESIGN REVIEW — not built, not activated, not audited. No code changes.**

**Status:** Simplification review written 18 Dec 2026, at the maintainer's
direction, in response to three requirements stated that day:

- "i don't understand why there has to be an exit to begin with.
  can't it just happen whenever people want to exit"
- "why shouldn't the shield persist"
- "figure it out"

Taken as requirements, they say: the shield persists by default and by
choice; exit is not a procedure a holder invokes through apparatus — it
is a standing property of every note, at all times, needing nothing that
is not already in the holder's hands. This document either gets the
construction there or proves exactly which parts cannot move.

**Material reviewed.** `doc/mastercoin/design/FORCE-EXIT.md` (draft PR
#383) and the build at draft PR #416, head
`79ecbb2cd00c824c5d32e2f96f46036bc985742e`
(`rust/crates/mastercoin-shielded/src/force_exit.rs`); draft PR #438
(`SCENARIO-A-DRAWBACKS.md`) and the Scenario A ruling of 18 Dec 2026
(in-layer final shielded transfers required; ordering registry survives
unbundled — no keys, no custody, batched-nullifier publication only);
the death-drill evidence of 18 Dec 2026 (passed on regtest on this
machine, with two gaps named below); and the tier-(c) QA verdict on PR
#416 (FAIL — one blocking finding Q1/F3 plus moderates F4–F6). The QA
findings are owned by a separate fix job. This review does not redo
that work and does not design around the findings as if they were
closed; §5.3 states what the simplified shape owes them.

**Counting method (used in the census and in the PR summary).** One
*holder-borne apparatus element* is one distinct thing a holder must
have, do, wait for, or rely on beyond "hold the note and broadcast a
transaction" — counted from the holder's side, not from the operator's
or the parser's. Two mechanisms that fail together, are stored
together, and are verified together count once; two that can fail
independently count twice. Ordinary Bitcoin wallet functions every
holder already has (a seed, a chain scan, paying a fee) are counted
when the construction depends on them in a #306-specific way, and are
named as ordinary where it does not.

**Claim boundary.** Nothing here upgrades the public claim for #306.
Until an implementation lands and independent review passes, the pool
has no quorum-death exit, and `FORCE-EXIT.md` §11.3 remains the
strongest wording anyone may publish. This review argues about the
*shape* of the construction — how much apparatus the holder carries —
not about whether the current build is correct. On the current build
the tier-(c) verdict is FAIL and the death drill has two open gaps
(§5.3); a simpler shape does not close either by itself.

---

## 1. Apparatus census

The table is the deliverable in miniature. §1.1–§1.14 give the evidence
behind each verdict. Verdicts:

- **FORCED** — Bitcoin's lock-time constraint (spending conditions are
  fixed when funds are locked) or another named hard limit makes it
  unavoidable. The limit is stated precisely.
- **LOAD-BEARING** — not forced by Bitcoin, but removing it breaks a
  named property; the property and the attack are named.
- **ACCRETION** — ours, cuttable. What replaces it is stated (usually:
  nothing — the note itself already carries the right).

| # | Apparatus element (holder-borne) | Verdict | Evidence in one line |
|---|---|---|---|
| E1 | Segregated vault UTXO per note, funded directly, never swept; vault script fixed at funding and carrying a holder spend path | **FORCED** (pre-positioned script path); segregation itself LOAD-BEARING | Spending conditions are fixed when funds are locked; an exit not committed at funding cannot be created after quorum death (FORCE-EXIT §1). Segregation is what makes sweep-invalidation (part-d A2) have no target (§5 item 1, §9.3) |
| E2 | Fixed denomination set as a validity rule, with a denomination floor; remainders below the smallest denomination are exit-uncovered | **ACCRETION** (as a validity rule) | PR #416 ships `[10_000, 100_000, 1_000_000, 10_000_000]` sats (`force_exit.rs:58`); PR #438 §5.4 derives a floor of ≈713,000 sats — the shipped smallest vault is ~70× below the recommended floor, so the two documents already disagree about whether the floor binds. Nothing in Bitcoin requires fixed amounts; the floor is fee economics (§2.2) |
| E3 | Operator 2-of-3 keys inside the vault script; cooperative spends need holder + 2-of-3 operators | **ACCRETION** (for exit) | The cooperative path serves circulation and peg-out while operators live (§9.3 path 1). The exit path (§9.3 path 2) never uses an operator key. A holder-signed rotation (§2.1) moves backing without any operator signature in the script |
| E4 | CLTV contest schedule: initial `funding + 26_208` (~6 months), decrement `1_008` (~1 week) per re-binding, floor `funding + 2_016` (~2 weeks) | **ACCRETION** (under rotation supersession) | `force_exit.rs:59-61`. The schedule orders a race between stale and current pre-signed exits (§5 item 2, §9.4); where supersession is UTXO consumption the race does not exist, so no block of the schedule buys anything (§2.3) |
| E5 | Exit preimage hashlock (32-byte secret) plus the `ExitPackage` stored as a secret: preimage, nullifier, note commitment, vault outpoint, vault descriptor | **ACCRETION** | `force_exit.rs:213-216, 398-419`. The hashlock defends a leaked pre-signed template; the exit in §9.3 path 2 is holder-authored at exit time, so there is no template to leak. The package is a second secret class beyond the seed (§2.5 derives everything from the seed instead) |
| E6 | Dedicated 1,000-sat CPFP anchor output in every vault exit, plus issuance-time 95th-percentile fee over-provisioning | **ACCRETION** | `force_exit.rs:62-63`. A holder-authored transaction can add its own fee inputs and be replaced by re-signing (§9.7); the anchor is a convenience for a holder who holds no other UTXO, not a safety condition |
| E7 | Transfer-time re-binding ceremony, distinct from the transfer itself: recipient verifies the re-bound exit (new key, decremented CLTV, fresh payout address) before settlement — "no package, no settlement" | **ACCRETION** (as a ceremony); the underlying revocation is E8 | FORCE-EXIT §6 item 2. The ceremony exists because the note moves off-chain while the vault does not; making the transfer *be* the vault move (§2.1) leaves nothing separate to ceremony over |
| E8 | Rotation: an L1 spend of the vault into a fresh vault naming the recipient (batched, 6-confirmation finality), without which the recipient carries disclosed previous-holder-collusion exposure | **LOAD-BEARING** | §9.4, residue R-A3. On stock Script an unspent vault cannot learn that its holder key changed hands off-chain; bearer-key knowledge cannot be revoked. UTXO consumption is the only revocation. Attack: previous holder + operator pair spend the unrotated vault with exactly the signatures its cooperative path asks for |
| E9 | Decrementing-CLTV ladder as the intra-epoch fallback: ~24 re-bindings, then the schedule is exhausted and a fresh vault is forced | **ACCRETION** | `force_exit.rs:249-271` (fails closed with `CltvScheduleExhausted`); §9.4 itself demotes the ladder to a fallback and names its mempool weakness (replacement cycling, §9.7). Two supersession mechanisms where one (E8) already decides the question is apparatus, not defence in depth |
| E10 | Anchored binding proof at acceptance: Merkle inclusion of (note commitment ↔ vault outpoint) against the `MSC1`-anchored root, plus the quorum-signed checkpoint; wallet mirrors binding data | **LOAD-BEARING** (for transfer acceptance); not part of exit | §9.6, §12 item 4. Property: mis-issuance / double assignment (part-d A9) is wallet-detectable. Exit itself is proved registry- and anchor-free (PR #438 §2.2), so this element never belonged on the exit path |
| E11 | `(vault, nullifier)` pair rule with a global spent-nullifier ledger and resumption import; note counts as exit-spent only on a confirmed pair, with `MCEX‖nullifier` published in the exit | **LOAD-BEARING** (for resumed-pool accounting); not part of exit | §5 item 3, §9.5. Properties: bare nullifier publication burns nothing (part-d A5); one nullifier spends at most once pool-wide. The holder's BTC does not depend on this ledger — only the resumed pool's bookkeeping does. Current instance is the tier-(c) blocking finding (§5.3), so nothing may rely on it as built |
| E12 | Ordering registry (Scenario A): `MSC2` batched-nullifier publication, publishers/assemblers, mirrors, retention duties, fork-choice, `FINALITY_MIN_DEPTH = 6`, `DA_WAIT_BLOCKS = 12`, per-block-when-active cadence, escalation ladder; recipient waits 6–25 blocks (30 under censorship) and defaults to spend-final-only | **LOAD-BEARING under the Scenario A ruling — see Decision Box DB-1** | PR #438 §1–§3, §5. Forced by the ruling that in-layer transfers be final, not by Bitcoin: pre-confirmation finality without a trusted orderer is impossible (PR #438 §1.5), so final in-layer transfers cost a Bitcoin-ordered wait. For exit the registry is proved unnecessary (PR #438 §2.2) |
| E13 | Pre-signed template hygiene where templates are used: `SIGHASH_ALL‖ANYONECANPAY`, holder anchor on every template, per-vault 3-of-3 ephemeral operator keys with an unverifiable deletion assumption | **ACCRETION** | §9.7, §12 item 5; residue R-A6 (deletion is unprovable). Templates are a liveness convenience for the cooperative path (§9.3); the exit must never depend on one, and in the simplified shape there is no cooperative path to convene |
| E14 | Wallet conformance burden as specified today: exact witness-script equality, structural operator-path audit, rotation-output verification against the expected recipient, uncovered-note display, payout-address rotation at every re-binding | **LOAD-BEARING** (a reduced form) | §9.3 (T4: no verified vault, no acceptance), §9.4 (blind co-signing is a conformance failure). A wallet that accepts a non-canonical vault accepts an uncovered note. The burden is load-bearing; its current size is not — §2.5 shrinks the check to one key and one amount |

**Count. Today the holder carries 14 apparatus elements** (E1–E14)
beyond holding the note. **Under the simplified construction of §2 the
holder carries 4**: the segregated vault (E1, in holder-only form), a
seed-derived holder key, a chain-scan vault locator, and ordinary fee
payment — of which only the first two are specific to #306, and the
last two are functions every Bitcoin wallet already has. Elements cut
outright: E2 (as validity), E3, E4, E5, E6, E9, E13. Elements removed
from the exit path and kept, if at all, only where a ruling requires
them for transfers: E10, E11, E12 (Decision Boxes, §4). Element kept in
reduced form: E8 (rotation *is* the transfer), E14 (verify one key, one
amount). What each cut is replaced by is stated per element below and
assembled in §2.

Two census notes before the detail. First, the claim/challenge
(BitVM-style) layer is **not** in the census: it is DEFER under the
standing ruling (FORCE-EXIT §10.8), ships no leaf in PR #416, and
therefore costs the holder nothing today. §2.6 records why the
simplified shape keeps it out — a contest window is precisely a
procedure, and this review's requirement is that exit not be one.
Second, epoch anchors (`MSC1`) are not counted separately: the holder
relies on them only through E10 and E12, and counting the anchor again
would double-count the same reliance.

### 1.1 E1 — segregated vault with a pre-positioned holder path: FORCED

Bitcoin's hard limit, stated precisely: a UTXO's spending conditions
are fixed by its `scriptPubKey` (here, the P2WSH witness script) at the
moment the funding transaction confirms. No later transaction,
signature, or protocol message can add a spend path to an existing
UTXO; the only way to change conditions is to spend the UTXO into a
new one, which requires satisfying the *old* conditions. It follows
(FORCE-EXIT §1) that after quorum death the only sources available to a
holder are data and keys already held, public chain data, time, and
computation — so the complete exit capability must be committed
on-chain or placed in the holder's hands before death. This element
cannot move, and the simplified construction keeps it.

Segregation — one vault per note, never swept, consolidated, or
recycled — is the load-bearing half of the same element. If backing
were pooled, a quorum could spend the pool elsewhere before dying and
every pre-positioned exit would point at a spent output (part-d A2).
Segregation removes the target: there is no spend that strands an
honestly created vault's holder path except a spend of that vault
itself, and every path in the simplified vault needs the holder's key
(§2.1).

### 1.2 E2 — fixed denominations and the floor: ACCRETION as a validity rule

Fixed denominations buy two real things: an anonymity partition (all
vaults of one denomination look alike) and simple decomposition. They
are not forced by Bitcoin, which locks arbitrary amounts every block.
As a *validity* rule they impose the construction's largest friction:
any amount that does not decompose exactly leaves an exit-uncovered
remainder (PR #416 reports it, `force_exit.rs:511-513`), and any note
below the smallest denomination cannot exist as a covered note at all.

The floor beneath the denominations is fee economics, not validity.
PR #438 §5.4 derives it honestly:
`D_min ≥ 10 × (stress anchor share + stress exit cost) ≈ 713,000 sats`,
dominated by the exit term (~235 vB), and notes the floor "would bind
with or without a registry." That is an argument that small notes are
*fair-weather instruments* at stress feerates — true of every Bitcoin
UTXO — not an argument that small vaults are invalid. PR #416 already
behaves as if the floor does not bind: its smallest denomination is
10,000 sats. The census therefore records the validity rule as
accretion and the floor as an advisory (§2.2). What replaces the rule:
a vault locks the deposit amount as-is; denominations survive only as
a wallet default for holders who want the anonymity partition.

### 1.3 E3 — operator keys in the vault script: ACCRETION for exit

The holder-mandatory cooperative path (holder + 2-of-3 operators) is
the current design's way to move a vault while operators live —
rotation, peg-out, splits. It earns its place only if vault movement
is an operator service. It is not forced: the vault's current holder
can sign a rotation alone (§2.1), because a transfer is initiated by
the holder who already holds the key the vault asks for (FORCE-EXIT
§9.2, Fact 3). Removing operator keys from the script also removes,
by construction, every question about what a live or dead quorum can
sign — there is nothing for them to sign. Operator misbehaviour
against an honestly created vault drops from "theft, bounded by
holder-mandatory checks" to "refusal to admit or serve," which no
script can cure in any design (residue R-A1) and which never touches
BTC already vaulted.

### 1.4 E4 — the CLTV contest schedule: ACCRETION under rotation supersession

What the schedule is *for*, in the current design, is ordering: when a
note changes hands off-chain, old and new holders both hold artefacts
that could spend the same unmoved vault, and the decrementing CLTV
makes the newest holder's exit mature first (§5 item 2). Each block
of the schedule buys exactly this and nothing else:

- The **decrement step (1,008 blocks, ~1 week)** buys race margin: it
  must exceed the worst-case fee-spike / eviction horizon so the
  current holder's time-critical exit cannot be cycled out of the
  mempool until a stale one confirms (§9.7). It buys no theft
  resistance; the holder-mandatory script already provides that.
- The **initial delay (26,208 blocks, ~6 months)** buys ladder
  headroom: at one step per re-binding it funds ~24 transfers before
  the floor. It is a transfer budget denominated in months of holder
  lockup — paid by the holder who never transfers, which is the
  persistence tax §3 addresses.
- The **floor (2,016 blocks, ~2 weeks)** buys a final, shortest race
  window for the last holder. Same purchase as the step, smaller.

Where supersession is rotation (E8) — the old vault is a spent UTXO
and every artefact against it is void, not stale — the race the
schedule orders does not exist, and each of those blocks buys zero.
The schedule is therefore reducible to zero, and §2.3 prices the one
case (unrotated, off-chain-changed hands) where a non-zero delay is
the only ordering tool stock Script has.

### 1.5 E5 — exit preimage and stored package: ACCRETION

The hashlock exists so that a leaked *pre-signed* exit cannot force
timing without a second secret. But the shipped exit is not
pre-signed: §9.3 path 2 has the holder author and sign the exit at
exit time, and PR #416's `build_unilateral_exit` does the same. A
transaction the holder signs at exit time needs no anti-leak second
factor — there is nothing to leak before it exists. What remains of
E5 is pure cost: a 32-byte secret, plus outpoint, descriptor, and
nullifier, stored with key-grade protection, whose total loss is an
uncovered note (§7). §2.5 derives the nullifier and the vault locator
from the seed and the chain, deleting this secret class entirely. A
holder then holds exactly what an ordinary Bitcoin holder holds: a
seed.

### 1.6 E6 — CPFP anchor and fee over-provisioning: ACCRETION

A dedicated 1,000-sat anchor output and a 95th-percentile issuance
parameter solve the fee-stranding of *pre-signed, fixed-fee* packages
(part-d A3). A holder-authored exit sets its fee from the live market,
can add the holder's own inputs, and can be re-signed to replace it
(§9.7). The anchor's residual value is narrow: a holder whose vault is
their only UTXO can still bump from the payout. That is a wallet
convenience (include a second output when it costs nothing), not
apparatus a holder must have positioned in advance. Cut as a
requirement; the payout remains CPFP-spendable, as in §5.

### 1.7 E7 — re-binding ceremony: ACCRETION (the ceremony, not the revocation)

"No package, no settlement" (§6 item 2) is a ceremony layered on top
of a transfer because the transfer moves the note but not the vault,
so a second act must re-bind the vault's holder key to the recipient.
If the transfer *is* the vault spend (§2.1), the recipient's key is in
the new vault by the act of transfer itself, verified from the
rotation transaction's outputs before the sender signs (§2.5). There
is no second act, no package handover, and no state in which a settled
transfer has left its recipient unbound. The revocation the ceremony
gestured at is E8, which is kept.

### 1.8 E8 — rotation: LOAD-BEARING

This is the one circulation mechanism stock Script cannot replace.
Precisely: a vault's script names a holder *key*; knowledge of a key
cannot be revoked by any message, timelock, or ladder. If the note
changes hands off-chain while the vault stands, the previous holder
retains everything the vault's paths ask for, and colluding with an
operator pair they satisfy the cooperative path exactly (residue
R-A3; §9.4). The only event that voids the previous holder's
capability is confirmation of a spend of that UTXO. Therefore:
either every holder change rotates the vault, or every unrotated
holder change carries the R-A3 exposure, disclosed. There is no third
option without a covenant that lets the script enforce
"vault → same-form vault naming a holder-supplied key" (BIP-345-class,
not active; §9.2 Fact 2). The simplified construction keeps rotation
and deletes the second supersession mechanism (E9) built to soften
it — one mechanism, honestly priced, instead of two that each pretend
the other is primary (FORCE-EXIT §9.4 vs §9.8 already lean this way).

### 1.9 E9 — decrementing ladder: ACCRETION

The ladder survives in the current design only as a fallback between
rotations (§9.4), and there it orders a race it cannot end: §9.4 and
§9.7 name replacement cycling against time-critical ladder exits, and
§9.7's own constraint (`step ≫ worst-case eviction horizon`) is why
the step is a week. A fallback that (a) needs the primary mechanism to
bound it, (b) exhausts after ~24 uses and then forces the primary
mechanism anyway (`CltvScheduleExhausted`), and (c) must be displayed
to recipients as malice-uncovered while unrotated, is not defence in
depth. It is a second, weaker supersession system carried alongside
the real one. Cut. §2.4 states the resulting transfer rule without it.

### 1.10 E10 — anchored binding proof: LOAD-BEARING for acceptance, not for exit

Aggregate solvency does not catch per-vault mis-assignment (part-d
A9): operators can show one vault to two recipients. The anchored
(note ↔ vault) inclusion proof is what makes that wallet-detectable
against a single public root (§9.6). That property is real — for
*accepting a note from the pool's bookkeeping*. The holder-only exit
consults no root, no checkpoint, and no proof (proved by input
enumeration in PR #438 §2.2, points 1–5), so the element sits on the
exit path only because the current design issues the exit package at
the same moment as acceptance. In the simplified shape the vault is
funded directly by the depositor's own wallet to a script it
constructed (§2.1), so at deposit there is no assignment to prove:
the depositor is the vault's first holder by construction. Binding
proofs become necessary only if notes later change hands against an
unmoved vault — the in-layer transfer model — and are therefore
carried by Decision Box DB-1, not by the exit.

### 1.11 E11 — (vault, nullifier) pair rule and global ledger: LOAD-BEARING for resumption, not for exit

If the pool ever resumes after exits, it must not re-credit an exited
note, and a non-holder must not be able to burn a victim's note by
publishing its nullifier bare (part-d A5). The pair rule plus a
pool-wide spent-nullifier set is the accounting that does this (§9.5).
The holder's BTC never waits on it: the exit spends a UTXO, and
Bitcoin settles that without consulting any ledger. Two cautions are
owed. First, tier-(c) finding Q1/F3 shows the shipped pair is never
actually verified as a pair — a holder can burn another note's
nullifier from their own vault (§5.3) — so as built this element must
not be relied on by anyone, and the companion fix job owns it.
Second, in the simplified shape the nullifier is derived
deterministically from the note secret and vault outpoint (§2.5), so
the pair is verified by recomputation rather than by trusting a
presented package field — the fix direction Q1 names, arrived at by
removing the free field that made the attack possible.

### 1.12 E12 — ordering registry: LOAD-BEARING only under the Scenario A ruling (DB-1)

The registry orders in-layer transfers by Bitcoin-anchored batches so
that finality needs no trusted orderer. Its holder-borne cost is the
largest single wait in the construction: 6–25 blocks to
final-in-layer (PR #438 §1.5), up to 30 under censorship (§3.4), a
spend-final-only wallet default, and public per-epoch cohort structure
(PR #438 §4, inherent drawback D4). None of that is forced by Bitcoin
for *exit* — PR #438 §2.2 proves the exit registry-free at every
lifecycle point. It is forced, if at all, by the Scenario A ruling
that final in-layer shielded transfers are required. This review does
not override that ruling; it prices it as Decision Box DB-1 (§4),
stated in holder terms, and builds the simplified exit so that the
registry — present or absent, live or dead — is never on the exit
path.

### 1.13 E13 — pre-signed templates and ephemeral-key deletion: ACCRETION

Templates convene the cooperative path (pre-signed peg-outs and
re-vaults, §9.3) and import the weakest assumption in the design:
that at least one of three operators honestly deleted an ephemeral
key share, which is unprovable (R-A6). A construction whose exit needs
no operator signature needs no templates, and one whose transfers are
holder-signed rotations needs none either. Cut with E3. Holders who
are ever offered an exit that depends on a pre-signed operator
signature must treat the note as uncovered (§9.3, T4) — the
simplified shape makes that rule structural: there is no such
signature in the vault to depend on.

### 1.14 E14 — wallet conformance burden: LOAD-BEARING, reduced

Some verification at acceptance is unavoidable in *any* design where a
wallet accepts a vault it did not construct: a script that is not
exactly the expected vault is an uncovered note wearing a vault's
clothes (the NUMS/internal-key lesson of §9.3 in Taproot form; in
P2WSH form, any extra path is a spend path). What is not unavoidable
is the current burden's size — exact equality against a
holder-plus-quorum-plus-timelock-plus-hashlock script, a structural
audit, and rotation-output checks against recipient, denomination,
CLTV delta, and form. When the vault script commits to exactly one
holder key and one amount (§2.1), conformance is: *does this UTXO pay
to the canonical holder-only script for my derived key and the
expected amount?* One comparison, fail-closed. The duty stays; the
apparatus shrinks with the script.

---

## 2. The simplified construction

Design rule, taken from the requirements: **exit is a standing
property of the note, exercisable whenever the holder wants, needing
nothing that is not already in the holder's hands; the shield
persists by default, and staying costs nothing extra (§3).** Every
mechanism below must answer to that rule or be named as a ruling's
cost in §4.

### 2.1 The vault: one path, the holder's key

A note's backing is one UTXO — the *vault* — funded directly by the
depositor's wallet at peg-in (no operator-custodied intermediate at
any stage, as §9.3 already requires), paying to the canonical vault
script. In the shipped outer form (P2WSH, standing ruling; the script
below is the witness script):

```
<holder_pubkey> OP_CHECKSIG
```

That is the whole script. There is no operator path, no timelock
path, no hashlock path, and no claim path. Consequences, each checked
against the attacks the current design hardens against:

- **Operator theft, sweep, recycling (part-d A1/A2, residue M1):**
  impossible by script. No sequence of operator signatures, at any
  time, moves the vault. Sweep-proofing stops being a signing-policy
  invariant and becomes a script fact.
- **Exit:** the holder signs a spend of the vault to their own L1
  address, at whatever moment they choose, at a fee they set from the
  live market. It confirms like any other spend or it does not, and
  the holder re-signs to replace it. There is no maturity to wait
  for, no window to lose, and no operator — live, dead, or malicious
  — anywhere in the transaction.
- **Cooperation:** none is defined, so none can be refused *against
  the BTC*. Operators retain refusal over admission and pool services
  (residue R-A1 in every design); they hold no refusal over vaulted
  funds, because the script never asks them anything.
- **Privacy of the script:** P2WSH hides the script until first spend,
  as in the current design. The script, once revealed, names one
  holder key — the same disclosure the current exit path makes, no
  earlier and no later.

Why not keep the holder-mandatory cooperative path as a second leaf?
Because every additional leaf is apparatus: it reintroduces operator
keys (E3), template questions (E13), and output-verification duties
(E14) to buy vault movements the holder can already sign alone.
Movements that genuinely need multi-party agreement (a payment *from*
the pool, a split) are services built above the vault, not paths
inside it; if a future design needs them, they are added as a
reviewed script change with their own census, not carried now on the
chance they will be wanted.

### 2.2 Denominations: the floor does not survive as a rule

**Answer: no — not as a validity rule, and yes as arithmetic a wallet
shows its holder.**

- Any deposit amount funds one vault locking exactly that amount.
  Nothing is rejected as non-expressible, and no remainder is minted
  as an uncovered note: there are no denominations to fail to express
  against. The largest single friction in the current design —
  *no small notes* — is removed as a rule.
- What remains true, and must be said in the wallet rather than in
  validity: a vault is a UTXO, and spending a UTXO costs roughly
  150–250 vB. At stress feerates (300 sat/vB, the May 2023 episode of
  §9.7) exiting a 10,000-sat vault costs more than the vault holds;
  PR #438 §5.4's floor formula
  (`D_min ≥ 10 × (stress anchor share + stress exit cost)`) remains
  the right advisory arithmetic, and a conforming wallet warns —
  before funding, in sats — when a deposit's exit would cost more
  than a holder-set fraction of its face at stress feerates. The
  holder may proceed anyway: a small note that waits out congestion
  is the holder's choice, as it is for every small UTXO on Bitcoin.
- Fixed denominations survive only as a *wallet default*: a holder
  who wants to look like other holders deposits round amounts, and
  vaults of equal amount remain indistinguishable in size. Uniqueness
  of amounts is then a disclosed privacy choice the holder makes,
  not a coverage condition the protocol imposes. (Where the Scenario
  A registry partitions anonymity by denomination, that is a cost of
  the ruling, priced in DB-1/DB-3 — not a property of the vault.)

### 2.3 The contest delay: reducible to zero; what each block was buying

**Answer: the delay is zero in the simplified construction, because
the contest it refereed no longer exists.**

§1.4 priced each block: the step bought eviction-margin in a race
between stale and current exits over one unmoved vault; the initial
delay bought ladder headroom; the floor bought a final race window.
In the simplified shape a holder change *is* a vault spend (§2.4), so
at every confirmed height exactly one key can spend the vault, and
that key's exit — whenever broadcast — races nobody. A timelock on
the holder's own path would then buy nothing at all: it would only
delay the legitimate holder, which is the one outcome the
requirements single out ("can't it just happen whenever people want
to exit"). It is removed. Exit latency becomes Bitcoin latency:
mempool propagation plus one confirmation the holder cares to wait
for, at a fee the holder sets.

The one case where a delay still buys something is a holder change
that skips rotation (§2.4's disclosed exposure). There, and only
there, a maturity gap between successive holders' capabilities is the
only ordering tool stock Script offers — but that is the ladder
returning under another name, carried by a transfer model this
construction does not use. Holders inside that model are priced in
DB-1, not accommodated here.

### 2.4 Supersession: no ceremony, because the transfer is the rotation

**Answer: supersession cannot exist without the vault moving — that
part is forced (§1.8) — but it needs no ceremony beyond the transfer
itself.**

Rule: **a note changes hands when, and only when, a rotation confirms
on L1** — the current holder signs a spend of the vault into a fresh
vault of the same amount naming the recipient's derived holder key,
and the recipient's wallet verifies the rotation transaction's
outputs in full before the sender signs (same amount, canonical
holder-only script for the recipient's key, nothing else — the §9.4
anti-blind-signing duty, kept). Batching is plain engineering: many
vault inputs, many vault outputs, all senders signing; an unbatched
one-vault rotation always exists as fallback, so batching can never
become a liveness dependency.

What this buys over the current pair of mechanisms (ladder + rotation
as separate systems): the moment a rotation confirms, every artefact
the previous holder retains is void — not ordered behind the current
holder's, not racing, void — because Bitcoin gives a spent UTXO
exactly one spend. There is no intra-epoch state to display, no
`ROTATION-PENDING` exposure window after confirmation, no ladder to
exhaust, and no second mechanism whose failure modes (replacement
cycling, step sizing) must be carried. Before confirmation the
recipient holds nothing — stated plainly, not softened: the transfer
is final at confirmation, like every other Bitcoin payment. The cost
is the one §4.1 of FORCE-EXIT named and this review does not make
smaller: an L1 transaction (batched where possible) per holder
change. That cost is a *transfer* cost, paid by people who transfer;
§3 shows it is never paid by people who merely hold.

*Can supersession exist without any rotation at all?* No, on stock
Script, and the census says why (E8): script cannot learn of an
off-chain key handover, and key knowledge cannot be revoked. The
named primitives that would change this — a vault-to-vault covenant
with holder-supplied keys (BIP-345-class), rebindable templates
(BIP-118) — are not active on mainnet. Any design claiming
ceremony-free supersession today is either carrying the R-A3 exposure
silently or assuming one of those primitives. This construction
carries neither.

### 2.5 What the wallet holds from deposit day

**Answer: a seed. Everything else is derived or scanned.**

From deposit day, the holder's wallet holds:

1. **The wallet seed** — the same secret class as any Bitcoin wallet.
   The holder key for vault *i* is derived from it at a documented
   path, so the holder key is recoverable from the seed alone.
2. **The canonical vault script template** — public, fixed, and
   verifiable from this specification; not data, any more than a
   standard address type is data.

Everything else the current design makes the holder store is derived
at need:

- **Vault locator:** the funding transaction is found by scanning the
  chain for outputs paying to the derived script — the same scan a
  Bitcoin wallet already performs. The outpoint is chain data, not
  holder data.
- **Amount:** read from the located UTXO.
- **Nullifier:** derived deterministically from the note secret
  (seed-derived) and the vault outpoint, so the (vault, nullifier)
  pair is verified by recomputation wherever it matters (§1.11),
  and no package field can be substituted — the Q1/F3 shape of bug
  has no free field to live in.
- **Exit transaction:** authored and signed at exit time. Nothing
  pre-signed exists, so nothing can be leaked, stranded at a stale
  fee, or superseded.

Deposit-day acceptance check (E14, reduced): the wallet verifies —
before paying — that the funding output is exactly the canonical
holder-only script for its derived key, at the intended amount.
A vault failing that check is not funded, rather than funded and
later discovered uncovered. Loss cases collapse to the ordinary
Bitcoin one: lose the seed, lose the funds. There is no second
secret whose loss strands a note while the seed survives (contrast
E5), and no operator fetch at exit time — anything a wallet must
fetch from operators at exit time voids the exit, and here there is
nothing to fetch (§9.6's conformance rule, satisfied by
construction).

### 2.6 What is deliberately not in the vault

- **No claim/challenge leaf.** The DEFER verdict (§10.8) stands.
  Independently of it: a challenge window is a procedure with a
  contest delay, a watcher requirement, and a bond — the exact shape
  the requirements reject — bought to shorten a wait that in this
  construction is already zero. There is nothing for it to shorten.
- **No covenant form, no Taproot form.** Parked forms stay parked
  (standing rulings); the outer-form abstraction question is
  untouched, because a one-key P2WSH vault has no script tree whose
  alternatives need abstracting.
- **No pooled backing, ever.** Backing-by-assertion (claiming against
  a pool by proving note validity to L1) is a different peg design
  (§10.7), and pooled backing reopens the sweep target E1 exists to
  remove.

### 2.7 Failure modes of the simplified shape, disclosed

- **Amount linkability.** Arbitrary-amount vaults reveal exact amounts
  on funding and on exit, and a rotation links sender vault to
  recipient vault on L1 unless batched with others. This is worse, on
  mere existence, than a pooled shield and no better than the current
  design's segregated vaults (§5 of FORCE-EXIT), mitigated only by
  round-amount wallet defaults (§2.2) and rotation batching. No
  anonymity number is claimed.
- **L1 cost per transfer.** Rotation makes circulation cost a
  transaction. Low-value, high-frequency circulation is priced out at
  congestion; that is the honest price of revocation without
  covenants (§2.4), and it is the substance of Decision Box DB-1.
- **Dust-stranding at stress feerates.** Small vaults can cost more
  to exit than they hold during fee episodes (§2.2). They are never
  stranded cryptographically — the key always spends — only
  economically, and only until feerates fall.
- **Seed loss; chain-scan dependence.** Exit needs the seed and a
  chain view sufficient to locate the vault and broadcast. A holder
  with neither a node nor any broadcast route cannot exit — the same
  assumption every Bitcoin holder already makes, named here because
  requirement R assumes "a miner" reachable (§9.1's liveness floor).

---

## 3. Persistence parity: the shield persists by default

Requirement: *"why shouldn't the shield persist"* — staying must not
be taxed to pay for leaving. In the simplified shape, persistence is
not a path at all; it is the absence of any action.

| Holder situation | Current construction (PR #416 + Scenario A) | Simplified construction |
|---|---|---|
| Hold, do nothing, operators live | Vault stands; no action needed. Position is sound | Vault stands; no action needed. Identical |
| Hold, do nothing, operators die | Exit capability persists, but only becomes exercisable after `CLTV_T` (initially ~6 months after funding); nothing to renew | Exit capability persists and is exercisable at any moment, including the moment of death. Nothing to renew |
| Hold across many transfers *by others* | Own position unaffected; anonymity set shrinks by one per exit elsewhere (§5, disclosed) | Own position unaffected; same set-shrinkage disclosure, no worse |
| Hold for years, then exit | Must still hold the `ExitPackage` (preimage, outpoint, descriptor) with key-grade protection for the whole period (E5); fee adequacy relies on holder-authored fees plus the anchor (E6) | Needs the seed held the whole period — the same duty as holding any BTC. Exit is signed fresh at exit-time fees |
| Cost of staying, per unit time | Zero fees; but the CLTV initial delay means a holder who deposited recently *cannot* exit yet even in an emergency — persistence is partly compulsory, not chosen | Zero fees, zero waits. Persistence is chosen every block it continues, because exit was available in each of them |
| Cost of leaving | One holder-authored L1 spend after maturity, plus CPFP if needed; registry-free (PR #438 §2.2) | One holder-authored L1 spend, at the holder's chosen moment and fee; registry-free by the same proof |

Three parity properties worth stating as invariants, because a
simplification that quietly taxed staying would fail the requirement
while passing every exit test:

1. **No expiry, no renewal, no sweep-to-anyone.** The holder-only
   script has no path that becomes exercisable *against* the holder
   with time — no operator expiry, no ladder decay applying to a
   non-transferring holder, no epoch participation required to keep
   a note valid. Time passing changes nothing about a held vault
   except that nothing needs to happen. (Contrast the ladder, E9:
   re-binding budgets are spent by *transfers*; a pure holder never
   spends one, in either design — but only the simplified design has
   no schedule whose maturity gates the holder's own exit.)
2. **Exit readiness does not decay.** A pre-signed package decays
   (fees drift, artefacts supersede); a key does not. A vault held
   untouched for five years exits with exactly the capability it had
   on deposit day, because the capability was never anything but the
   key plus the UTXO.
3. **Leaving is not subsidised by staying, nor the reverse.** Holders
   pay no epoch, anchor, or registry cost while idle (the Scenario A
   cadence already anchors nothing while idle, PR #438 §5.1; the
   simplified shape has no cadence at all). Transfers pay their own
   L1 cost (§2.4). Each activity pays for itself, once, at the
   moment it happens.

The honest asymmetry that remains: *entering* the shield costs a
funding transaction and *leaving* costs a spend, while *staying*
costs nothing — which is to say, the shield's default state is free
and both transitions are ordinary Bitcoin transactions. That is the
parity the requirement asks for.

---

## 4. Decision boxes

Where a Scenario A ruling itself forces apparatus, this review does
not override the ruling and does not silently comply. Each box states
the ruling, the apparatus it forces, and its cost *in holder terms*.
Everywhere else the rulings stand — including the P2WSH outer-form
ruling (the simplified vault ships in that form, §2.1), the BitVM
DEFER (§2.6), the holder-mandatory principle (strengthened to
holder-only, §2.1), the no-protocol-fee boundary (no fee rail is
introduced anywhere in §2), and the claim boundary of FORCE-EXIT
§11.3.

> ### Decision Box DB-1 — In-layer final shielded transfers (Scenario A ruling, part 1)
>
> **Ruling:** final in-layer shielded transfers are required —
> notes change hands inside the shielded layer, finally, without an
> L1 transaction per transfer.
>
> **Apparatus it forces:** the note must move while the vault stands,
> so vault holder and note holder decouple, and everything that
> re-couples them returns: the ordering registry (E12), anchored
> binding proofs (E10), a supersession story for the unmoved vault
> (ladder E9 and/or rotation-pending exposure E8/R-A3), and the pair
> ledger for resumption (E11). §1.8 proves the vault cannot follow an
> off-chain handover on stock Script; the registry is the price of
> ordering those handovers without a trusted orderer.
>
> **Cost in holder terms:** a recipient cannot safely treat a
> received note as spendable for 6–25 blocks (~1–4 hours; 30 under
> censorship, PR #438 §§1.5, 3.4) and must run a spend-final-only
> wallet or accept provisional-unwind risk (drawback D1, inherent);
> transfers publish per-epoch cohort structure, with conditioned
> anonymity sets that can approach 1 (drawback D4, inherent); an
> unrotated recipient carries the disclosed previous-holder-collusion
> exposure until rotation. Exit is *not* among the costs — the
> registry never sits on the exit path (PR #438 §2.2), and §2 keeps
> it that way.
>
> **What the maintainer is deciding:** whether in-layer finality is
> worth those recipient-side costs, against the simplified
> alternative in §2.4 — transfers that are final at one L1
> confirmation, need no registry, no binding proof, and no
> supersession machinery, and cost one (batchable) L1 transaction
> each. The exit construction in §2 is identical under either
> decision; this box prices only the transfer model. **Not decided
> here.**

> ### Decision Box DB-2 — Ordering registry survives, unbundled (Scenario A ruling, part 2)
>
> **Ruling:** the ordering registry survives, unbundled — no keys, no
> custody, batched-nullifier publication only.
>
> **Apparatus it forces:** if DB-1 retains in-layer transfers, someone
> must assemble, publish, mirror, and retain batches, and wallets must
> resolve fork-choice and finality depths (E12). The unbundled form
> is genuinely minimal for what it does — entry costs one anchor fee,
> discovery is chain-derived, and censorship caps at delay
> (PR #438 §3, resolved drawback D3) — and this review finds no
> smaller apparatus that delivers ordered in-layer finality. The
> residue is reliance, not custody: transfer *finality* judgements
> need one honest byte source among batch keepers (PR #438 §3.2),
> and a batch kept by nobody degrades its notes' onward provability
> (drawback D2's table) — their BTC stays exitable throughout.
>
> **Cost in holder terms:** none on the exit path; on the transfer
> path, the waits and dependencies priced in DB-1, plus a standing
> (if small and competitive) publication market to submit to.
>
> **What the maintainer is deciding:** nothing further if DB-1
> stands — DB-2 is its minimal implementation, and this review
> concurs in that shape. If DB-1 is revisited, the registry has no
> remaining holder-borne role and should not be carried for exit's
> sake: §2 needs none of it. **Flagged for dependency, not for
> objection.**

> ### Decision Box DB-3 — Denomination partition and floor (registry profile, via PR #438 R3)
>
> **Ruling sought by PR #438 (R3):** ratify a denomination table
> inside the §5.4 floor rule (≈713,000 sats at the recommended
> margin), recording whether sub-floor denominations exist as
> disclosed fair-weather instruments.
>
> **Apparatus it forces:** as a *validity* rule it is E2: deposits
> must decompose into table denominations, remainders are
> exit-uncovered, and notes below the smallest denomination cannot
> be covered at all. Inside the registry it also partitions every
> anonymity statement by denomination (PR #438 §4.2, C1).
>
> **Cost in holder terms:** a holder with 500,000 sats to shield
> holds, at the recommended floor, *no covered note at all* — the
> design's largest friction, paid entirely by small holders. PR #416
> already declines to pay it (smallest shipped denomination:
> 10,000 sats), so the table as built and the floor as recommended
> cannot both be the ruling.
>
> **What the maintainer is deciding:** one of — (a) the floor binds:
> small notes are out of scope as a stated product boundary; (b) the
> floor is advisory (§2.2): any amount is coverable, small holders
> are warned in sats at deposit time, and denominations become a
> privacy default rather than a gate. §2 implements (b). **Not
> decided here.**

> ### Decision Box DB-4 — Finality constants (registry profile, via PR #438 R1)
>
> **Ruling sought by PR #438 (R1):** confirm Bitcoin-speed in-layer
> finality as the product requirement and ratify
> `FINALITY_MIN_DEPTH = 6` and `DA_WAIT_BLOCKS = 12`.
>
> **Apparatus it forces:** only if DB-1 stands. The constants set the
> recipient's wait (6–25 blocks) and the late-bytes tail's width
> (PR #438 §1.4). No holder action removes them; they are genesis
> parameters of the registry profile.
>
> **Cost in holder terms:** as priced in DB-1. Recorded separately
> because it is separately amendable: depth and wait trade reorg
> safety against recipient latency, and the maintainer may ratify
> different points on that curve without disturbing DB-1/DB-2.
> **Not decided here.**

---

## 5. What cannot move, what this review does not claim, and what is owed

### 5.1 The hard limits, collected

Exactly three limits do real work in this review, and everything
marked FORCED or LOAD-BEARING traces to one of them:

1. **Spending conditions are fixed when funds are locked.** A UTXO's
   script cannot gain a path after funding (E1). Exit capability must
   therefore be committed at funding — the one apparatus element no
   simplification can remove, only minimise (here, to one key).
2. **Key knowledge cannot be revoked, and script cannot observe
   off-chain handovers.** Supersession of a previous holder requires
   spending the UTXO (E8), or an inactive covenant primitive
   (BIP-345-class / BIP-118). Any off-chain transfer model carries
   R-A3 or a ruling-priced substitute (DB-1).
3. **Pre-confirmation finality needs a trusted orderer.** Final
   in-layer transfers therefore cost a Bitcoin-ordered wait
   (PR #438 §1.5). Instant *and* trustless *and* in-layer: pick two —
   and the Scenario A ruling has picked; DB-1 prices the pick.

Everything else in the census — timelocks, hashlocks, packages,
anchors, templates, denomination validity, operator script keys — is
ours, and §2 cuts it.

### 5.2 Relation to the current documents and rulings

- FORCE-EXIT §9.3's holder-mandatory principle is kept and taken one
  step further: from "operators cannot spend *without* the holder"
  to "operators cannot spend." §9.2 Fact 3 already supplies the
  argument; §2.1 draws its conclusion.
- FORCE-EXIT §10 (Track B) DEFER stands, and §2.6 adds an independent
  reason: there is no wait left for a claim window to shorten.
- PR #438's RESOLVED drawbacks stay resolved on their own terms
  (D2/D3/D5); its INHERENT drawbacks (D1/D4) are not relitigated but
  relocated: they are costs of the transfer model in DB-1, not costs
  of exit, and no sentence in this review prices them as exit costs.
- The Scenario A ruling is overridden nowhere. DB-1–DB-4 are the
  complete list of places where this review's simplification and the
  ruling's apparatus meet.

### 5.3 Open evidence this review relies on without closing

- **Death drill (passed 18 Dec 2026, regtest):** the vault script is
  consensus-valid and the holder-only exit completes with operators
  stopped and their keys deleted, at exact satoshi accounting.
  Two gaps stand: supersession has never been exercised live (no
  rotation transaction exists in the harness), and the production
  exit wallet does not exist yet — the drill harness originally
  carried a non-minimal `OP_IF` selector (`0x00`) that real mempools
  will not relay (fixed in the harness to the empty vector;
  `MINIMALIF` is standardness, not consensus). §2.5's wallet is
  therefore a specification owed, not an artefact reviewed, and its
  witness construction must be proved against a live node before
  any claim is made from it.
- **Tier-(c) QA on PR #416: FAIL.** Blocking Q1/F3: the
  `(vault, nullifier)` pair is never verified as a pair, and the
  global spent-nullifier set amplifies a cross-vault nullifier burn
  into a pool-wide denial of the victim's exit marking. Moderates:
  F4 (rotation-output verification never checks the recipient),
  F5 (binding-registry uniqueness bypassable through public fields),
  F6 (anchored roots unauthenticated — pool tag only, epoch
  discarded). A separate fix job owns these. This review's use of
  them is narrow: §2 removes the *free fields and extra paths* the
  findings exploit (substitutable nullifier, E5/E11;
  recipient-less rotation check, §2.4 keeps the recipient check
  explicitly; multi-path script surface, §2.1) — which is evidence
  that a smaller surface carries fewer such findings, not evidence
  that the simplified shape is finding-free. It has had no
  implementation and no adversarial review, and must get both,
  including fresh attacks against the one-path vault, the
  derivation scheme of §2.5, and live-node
  rotation/supersession — the drill's open gap — before #306's
  status line moves.

### 5.4 Conformance burdens an implementation must demonstrate

Before EXIT-AS-PROPERTY may be cited as built, under the
repository's two-verdict posture:

- **S1 — Exit as property, live:** fund a holder-only vault on
  regtest; with no operator process ever run, exit at three moments
  (next block, after an arbitrary idle period, during a fee spike)
  using only seed + chain scan, and confirm exact accounting.
- **S2 — Supersession, live** (closes the death drill's gap): rotate
  a vault; attempt the previous holder's spend against the old
  outpoint and against the new vault; both must fail on a live node,
  not only in a Rust model.
- **S3 — Persistence parity:** a vault left untouched across a
  simulated operator death and a long idle period exits with no
  renewal, fetch, or package; the wallet's recovery from seed alone
  is demonstrated on a fresh install.
- **S4 — Small-note honesty:** deposit below the advisory floor;
  the wallet's stress-fee warning (in sats) is shown before funding,
  and the note still exits when feerates fall.

---

## References

In-repo and draft-PR material: FORCE-EXIT.md (draft PR #383,
§§1, 5–7, 9–12 cited by section); PR #416 head
`79ecbb2cd00c…`, `rust/crates/mastercoin-shielded/src/force_exit.rs`
(cited by line); SCENARIO-A-DRAWBACKS.md (draft PR #438, §§1–6);
the #306 death-drill evidence report (18 Dec 2026, live regtest,
work dir `20261218-1547-muse-code-306-death-drill-live-run`); the
tier-(c) QA verdict on PR #416 (FAIL; Q1/F3, F4–F6; head
`79ecbb2cd00c…`); PR #439 (regtest harness; selector-fix history as
reported in the drill evidence). On `main`:
`doc/mastercoin/PRIVACY-FOUNDATION.md` (§2.3 roots, §2.4.4 Force-Exit
Invariant), `doc/mastercoin/FEES.md`,
`doc/mastercoin/POC-MEASUREMENTS.md`,
`doc/mastercoin/design/SHIELDED-CONSENSUS-POOL.md`.
Bitcoin: BIP-65 (CLTV), BIP-68/112 (CSV), BIP-125 (RBF),
BIP-340/341/342 (Taproot), BIP-118 / BIP-119 / BIP-345 (proposed, not
active on mainnet). Public sources and first principles only.

---

*DESIGN REVIEW — not built, not activated, not audited. Until a
simplified implementation passes S1–S4 under independent adversarial
review, the pool has no quorum-death exit and FORCE-EXIT §11.3
remains the strongest public claim for #306. Draft for maintainer
decision; no merge is requested by this document.*




