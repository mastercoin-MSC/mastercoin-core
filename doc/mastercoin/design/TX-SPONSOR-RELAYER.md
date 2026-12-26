# TX Sponsor & Relayer spec — epoch-anchor sponsorship (#306)

**SPEC — not built, not activated, not audited.** This document specifies
behaviour for a future implementation; it authorises no code, changes no
consensus rule, and activates nothing. All fee and size figures marked
*estimate* are computed estimates inherited from the cited sources, not
measurements. QA owner for any later implementation: Muse. Merge
authority: lead maintainer only.

**Authorising direction:** Antony greenlight, 21 Dec 2026 23:06 ET
("ok make it happen"). The eight design inputs in the job brief are
treated here as ruled decisions, not options. Where the brief leaves a
value open (a numeric pacing parameter, a signature scheme), this spec
proposes a default, gives its rationale, and marks it **OPEN** for
maintainer ratification instead of presenting it as settled. §11 lists
every such open question by name.

**Revision (Antony's dedication ruling, 22 Dec 2026; applied
20261225-0233):** the dedication **hash goes on-ledger ONLY**. The
readable dedication text lives **off-ledger**, signed by the sponsor's
brand key, and is rendered by display layers after they verify it
against the on-ledger hash. No dedication text — and no user-readable
string payload of any kind — goes on-chain or into the anchored
record. Earlier drafts of this spec carried the signed attribution
block (display string included) inside the epoch record committed to
by the anchor; §2 is rewritten to the hash-only construction, and
every section that relied on the in-record block (§0, §1.1, §2.1–§2.6,
§3.4, §4, §6.1, §6.3, §6.4, §7.2, §8, §9) is updated to match. The rest
of the design (anyone-can-pay, custody-free, banking/pacing) is
unchanged in substance.

**Purpose and timing.** The sponsor role is designed into the ledger
*before* the ledger's daemon-wiring slice is written, so that slice
implements sponsorship instead of retrofitting it. §9 is the wiring
contract: the types, transitions, and interfaces the daemon-wiring job
must provide. Nothing in this spec requires a consensus change on
`main`; if a later ledger design wants consensus to *parse* epoch
records, that is a separate feature-gated change parked at
`NEVER_ACTIVATED_BLOCK`, and this spec does not propose it.

## 0. Short answer

A **sponsor** pays the Bitcoin fee for one ledger epoch anchor — one
small L1 transaction, 154 vB in the repository's P2TR fee model
([FEES.md](../FEES.md); ~172 vB for a P2WPKH Class C simple send, hence
the brief's "~170 vB"). A **relayer** is the software that watches
ledger epochs, decides when an anchor is due, builds and broadcasts the
anchor transaction, and spends banked sponsor funds to pay for it. One
party may be both sponsor and relayer (run your own relayer with your
own coins), or a sponsor may fund a relayer someone else operates.

In return the sponsor gets exactly one thing: **permanent,
tamper-proof, forge-proof attribution** — a dedication *hash* inside
the epoch record the anchor commits to, and the readable dedication
text (name or URL) held **off-ledger**, signed by the sponsor's brand
key, verifiable by anyone against that hash (§2). No tokens, no
returns, no governance weight. The honour is the record (§2, §4).

The load-bearing invariant, stated once here and enforced in every
section below:

> **Sponsorship is a convenience, never a dependency.** The protocol
> does not care who pays for an anchor. If every sponsor withdraws,
> holders self-relay anchors and exit on their own keys. No sponsor
> allowlist exists in consensus, and no sponsor key appears in any
> exit path (§1).

## 1. Role and invariants

### 1.1 Definitions

- **Epoch:** one batch of ledger transitions closed by the ledger,
  identified by an *epoch identifier* (§2.1) and summarised by a state
  commitment (state root). The epoch is the unit that gets anchored.
- **Epoch record:** the off-chain record describing one epoch — its
  identifier, state commitment, and dedication commitment (§2.2): a
  32-byte hash of the off-ledger dedication payload. The anchor
  commits to this record; the record is not itself on L1, and it
  carries no readable dedication text — the text lives only in the
  off-ledger payload (§2.2).
- **Anchor:** the L1 Bitcoin transaction that commits to an epoch
  record. On `main` today the anchor format is the 48-byte pool-bound
  `MSC1` payload (`"MSC1" || pool_tag_8 || epoch_u32 || state_root_32`
  in an `OP_RETURN`, within `MAX_OP_RETURN_RELAY = 83` B —
  [PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §2.3). §2.3 defines
  how the anchor commits to the fuller epoch record without growing
  the L1 transaction.
- **Sponsor:** anyone who pays the Bitcoin fee for an anchor, directly
  (their relayer spends their coins) or indirectly (they funded a
  relayer's published address, §4). Sponsorship is per-anchor: to
  sponsor an epoch is to have paid for *that epoch's* anchor.
- **Relayer:** software that observes closed epochs, applies the
  pacing policy (§3), builds, signs (with its own fee-paying keys),
  and broadcasts anchors, and reports runway (§3.4). A relayer never
  holds ledger assets and never holds holders' keys.
- **Banked run:** a prepaid span of consecutive epochs by one sponsor
  or sponsor set (§2.5).

### 1.2 Invariants (normative)

An implementation conforms to this spec only if all of the following
hold. Wording is normative (MUST / MUST NOT).

1. **Anyone can relay.** Any party holding a closed epoch record and
   enough BTC for one anchor fee MUST be able to anchor that epoch
   without permission from any sponsor, relayer operator, pool
   operator, or registry. The tooling MUST provide this as a real,
   documented, tested path (§6.1), not as a slogan.
2. **No sponsor in consensus.** Consensus validation MUST NOT consult
   a sponsor allowlist, a sponsor signature, or a sponsor identity.
   An anchor that carries a valid commitment is a valid anchor
   whoever paid for it; an anchor that carries an invalid commitment
   is invalid whoever paid for it (§6.2).
3. **No sponsor in any exit path.** Every exit, unshield, peg-out, or
   force-exit procedure MUST be executable with zero sponsor
   participation. A sponsor *may* voluntarily front an exit's fee
   through the separate per-transaction gasless relay (§7.2), but the
   exit MUST remain executable, at the holder's own fee cost, when no
   sponsor exists. This is the sponsor-side restatement of the
   Force-Exit Invariant ([PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md)
   §2.4.4, [FORCE-EXIT.md](FORCE-EXIT.md)).
4. **No custody, anywhere.** No party in this design holds another
   party's funds (§4). A relayer spends only coins sent to its own
   published addresses for the purpose of paying anchor fees; it
   holds no ledger assets, no holder keys, and no sponsor keys.
5. **Attribution never gates validity.** A missing, malformed,
   unsigned, or forged-looking dedication payload MUST NOT change
   whether an epoch, a state transition, or an exit is valid.
   Attribution affects only what a display layer may show (§2.4,
   §6.3).
6. **Anchors commit to hashes, never contents.** Neither the anchor
   nor anything a sponsor or relayer handles reveals transfer
   payloads (§5).

### 1.3 What a sponsor is not

A sponsor is not an operator, not a validator, not a sequencer, and
not a custodian. Paying for an anchor confers no power to order,
include, exclude, or reorder transfers inside the epoch — the epoch is
already closed before its anchor is built (§5, §6.1). A sponsor who
also operates ledger infrastructure holds those roles separately; this
spec governs only the paying role, and no section below may be read as
granting the paying role any other power.

## 2. Dedication: hash on-ledger, text off-ledger (Antony's mechanism)

### 2.1 Epoch identifier

Every epoch has one canonical **epoch identifier**: a 32-byte value
that uniquely names the epoch and binds everything signed or committed
about it. The ledger spec owns its exact derivation. This spec
requires only its properties, so the design survives either ledger
shape now in flight:

- It MUST be collision-resistant and MUST bind at least: the network,
  the pool or ledger instance, the epoch sequence number, the previous
  epoch's identifier (or a genesis constant for epoch 0), and the
  epoch's state commitment.
- It MUST be computable by any verifier from public epoch data, so a
  sponsor signature over it (§2.2) can be checked by anyone, forever,
  without trusting the relayer that published it.
- It MUST NOT bind the dedication payload or its commitment.
  Dedication is *about* the epoch; including it in the identifier
  would let two records for the same epoch differ only in who claims
  credit, and would make the sponsor's signature self-referential.
  The anchor commits to identifier + dedication commitment together
  (§2.3) precisely so the pairing is fixed without contaminating the
  identifier.

**OPEN (ledger dependency).** The byte layout of the epoch identifier
belongs to the ledger-core spec (`LEDGER-CORE-SPEC.md`, Slice A,
#306), which is not on `main` as this spec is written — it exists on
unmerged ledger branches. The daemon-wiring slice MUST import the
identifier definition from there verbatim; this spec deliberately does
not invent a second one. See §11, Q1.

For the incumbent `MSC1` line, the natural mapping is: epoch
identifier commits to `(pool_tag, epoch_u32, state_root)` exactly as
`PoolCheckpoint.signing_context` already does
([PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §2.3), extended with
the network and previous-identifier binding above if the ledger's
definition does not already provide them.

### 2.2 The dedication commitment and the off-ledger payload

The epoch record carries exactly one dedication artefact: a 32-byte
**dedication commitment**,

```
dedication_commitment = H(DEDICATION_DOMAIN || canonical(dedication_payload))
```

where `DEDICATION_DOMAIN` is a fixed, versioned, Mastercoin-specific
tag (proposed: `"Mastercoin:SponsorDedication:v1"`). That hash is the
**only** dedication content on-ledger or in the anchored record. The
readable dedication text is **never** in the epoch record, never in
the anchor, and never in any anchored commitment preimage beyond its
hash.

The **dedication payload** itself lives **off-ledger**: a sponsor set
(§2.4) published by the relayer alongside the epoch record (and
archivable by anyone), in which each entry is:

| Field | Meaning | Rules |
|---|---|---|
| `display` | Sponsor's chosen name and/or URL, UTF-8 | MAY be empty (anonymous, §2.4). Length-capped (§2.6). Off-ledger content only; rendering policy is a display-layer matter (§6.4) |
| `pubkey` | Sponsor's brand (attribution) public key | The key whose signature proves the claim. May be a dedicated brand key; MUST NOT be required to be a fee-paying or asset-holding key |
| `sig` | Brand-key signature over the epoch identifier **and this entry** | Domain-separated (§2.2.1). An entry without a valid `sig` is not an attribution; it is unverified text and display layers MUST NOT present it as one |
| `weight` | Share of the epoch's sponsorship (sponsor sets only) | Non-negative integer; set weights sum to the epoch's total. Used for proportional attribution (§2.4). Omitted or `1` for a sole sponsor |
| `span` | Banked span `(first_epoch, last_epoch)` this entry belongs to, if any | Present when the entry is one epoch of a banked run (§2.5). The span is cited as a span, not re-listed per epoch |

The L1 anchor stays one commitment output: the dedication commitment
is a fixed 32 bytes inside the record digest (§2.3), so dedication
adds zero vB to the anchor. A display layer renders a dedication only
after fetching the payload, recomputing its hash against the
on-ledger commitment, and verifying each entry's brand-key signature
(§2.3, §6.3).

#### 2.2.1 Signature requirement (forge-proofing)

`sponsig = Sign(brand_key, DOMAIN || epoch_id || canonical(entry))`
where `DOMAIN` is a fixed, versioned, Mastercoin-specific tag
(proposed: `"Mastercoin:SponsorAttribution:v1"`) and `canonical(entry)`
is the canonical encoding (§2.3) of the payload entry with the `sig`
field omitted. An attribution signature can therefore never be
replayed as a signature for any other purpose, and a signature made
for any other purpose can never be presented as an attribution. The
signed message deliberately **includes the entry itself** — display
string included — because the text no longer travels inside the
anchored record: the sponsor's brand key asserts "I sponsored epoch
X, and this is my dedication text", and the on-ledger dedication
commitment (§2.2) binds *which payload* that assertion belongs to. A
relayer that swaps the display string after the fact breaks both the
signature and the commitment hash, and is detected on either check.

**OPEN (scheme).** The signature scheme and key encoding are not
chosen by the brief. This spec recommends BIP-340 Schnorr over
secp256k1 (x-only 32-byte pubkey, 64-byte signature), because the tree
already verifies Schnorr for operator attestations
(`operator.rs`, cited in
[306-HOLDER-HARM-INVENTORY.md](../evidence/306-HOLDER-HARM-INVENTORY.md)
G11) and because a sponsor can then reuse an ordinary Bitcoin key.
The wiring slice MUST pin exactly one scheme for v1 and version it in
`DOMAIN`; accepting "any scheme" is forbidden, because verifier
ambiguity is where forgery bugs live (cf. inventory G11: checkpoint
"signatures" modelled as pubkey possession, never verified). See §11,
Q2.

### 2.3 How the anchor commits (tamper-proofing, anchor stays ~170 vB)

The anchor commits to the epoch record, and the epoch record contains
the dedication commitment — the payload's hash, never the payload —
in this order:

```
epoch_id              = H(network || pool || seq || prev_id || state_root)   (§2.1)
dedication_commitment = H(DEDICATION_DOMAIN || canonical(dedication_payload))  (§2.2)
record_digest         = H(RECORD_DOMAIN || epoch_id || dedication_commitment)
anchor_payload        = commitment to record_digest (and, on the MSC1 line,
                        the existing pool_tag || epoch || state_root fields)
```

`canonical(...)` is a single fixed canonical encoding (field order,
length prefixes, UTF-8 validation) of the off-ledger payload that the
wiring slice MUST pin with test vectors before any mainnet epoch is
attributed; two encodings of the "same" payload must never both hash
to a commitment a verifier accepts. On the `MSC1` line the wiring
slice has two honest options, and must pick one explicitly (§11, Q3):

- **(a) Fold into the state root's domain:** `state_root` stays the
  ledger state commitment, and `record_digest` replaces nothing on L1
  — instead the *checkpoint signing context* that operators already
  sign is extended to cover `record_digest`, so the quorum-signed
  checkpoint the anchor carries commits to the record, dedication
  commitment included. The 48-byte payload and the 154 vB anchor are
  unchanged.
- **(b) Commit beside the root:** if the ledger's anchor format has
  room (a tapret commitment, or a future wider payload), carry
  `record_digest` as a second 32-byte commitment. The anchor stays
  one transaction; its vB cost changes only if the carrier grows,
  which the fee model must then restate.

Either way: **the dedication is permanent because its hash sits under
the on-ledger commitment; it is tamper-proof because changing one
byte of the payload changes `dedication_commitment` and therefore
`record_digest`; it is forge-proof because an entry without a valid
brand-key signature over the entry itself (§2.2.1) is not an
attribution at all.** The readable text's permanence is an off-ledger
archiving property: anyone may archive payloads, and the on-ledger
hash proves forever which text was the dedication, even if a given
archive later loses its copy.

Verification, statable without trusting anyone: given the epoch
record and the confirming anchor transaction, recompute `epoch_id`
and `record_digest`, check the anchor commits to them; then fetch
the dedication payload from any source, recompute
`dedication_commitment` from it, and verify each entry's `sig` over
its entry (§2.2.1). A verifier needs no sponsor registry and no
relayer's word — and a payload that does not hash to the commitment
is simply not the dedication, whatever its source claims.

### 2.4 Sponsor sets, and the three identity modes

An epoch MAY carry a **sponsor set** — several entries, for
crowdfunded epochs, in the sense of the crowdfunding form in section 4. Attribution is then either:

- **Proportional:** each entry carries a `weight` (its share of the
  funds the relayer spent on this anchor), and display layers show
  the set with shares; or
- **Rotating:** the set funds a run of epochs collectively, and each
  epoch's block names the members in rotation (lead sponsor rotates,
  e.g. by descending remaining weight). The rotation rule MUST be
  deterministic from public data (weights + epoch sequence), so any
  verifier can check that the named lead is the owed lead; a relayer
  that favours a member out of turn produces a record whose rotation
  does not recompute, which is detectable even though (per invariant
  5) it changes nothing about validity.

**OPEN.** The brief allows either form; whether v1 implements
proportional only, rotating only, or both is a maintainer choice
(§11, Q4). The record format above carries both without change.

Every sponsor chooses one of three identity modes, per entry:

1. **Named** — `display` carries a real name and/or URL.
2. **Pseudonymous** — `display` carries a handle; the `pubkey` gives
   the handle continuity across epochs (same key, same pseudonym,
   provably) without naming a legal identity.
3. **Anonymous** — `display` is empty or a fixed phrase such as "a
   friend of the network". The entry still carries `pubkey` + `sig`:
   anonymity here means *unnamed*, not *unsigned*. An unsigned
   "anonymous" claim is indistinguishable from a relayer inventing
   sponsors, so it is not permitted as an attribution. A sponsor who
   wants no key continuity at all uses a fresh key per epoch; the
   spec neither requires nor forbids key reuse.

A sponsor set may also be **empty**: a self-relayed epoch, or an epoch
whose funder wants no record, carries the dedication commitment of
the canonical empty payload. Emptiness is a first-class state, never
an error.

### 2.5 Banking: prepaid runs cited as spans

A sponsor may prepay a run of consecutive epochs. Mechanically this
is funding a relayer (§4) plus an instruction "attribute epochs N..M
to me"; in the record it appears as the `span` field: each epoch in
N..M carries the same entry with `span = (N, M)`, and verifiers and
display layers cite it as the span — **"epochs N..M sponsored by X"**
— rather than as M−N+1 separate claims. The signature is still per
epoch (over each `epoch_id`): a span is a citation convention over
per-epoch proof, never a blanket signature over a range, because a
range signature signed in advance would attribute epochs whose
identifiers did not exist yet and could be attached to epochs the
sponsor never saw. A relayer therefore collects either per-epoch
signatures as epochs close, or a sponsor-signed *standing
instruction* (sponsor key signs `DOMAIN_INSTRUCTION || span ||
relayer_pubkey`, authorising that relayer to attach the entry to each
epoch in the span, with each epoch's entry still countersigned per
epoch by the sponsor when online, or cited as instruction-backed when
not). **OPEN:** whether v1 requires online per-epoch countersigning
or accepts standing instructions is Q5 in §11; the record MUST say
which form each entry used, so the two are never confused.

**The first sponsor of the first epoch is a historical fact of the
record.** Epoch 0's (or the first anchored epoch's) dedication
commitment, once anchored, is part of the ledger's permanent history
like any other. The spec needs no special genesis machinery beyond
saying so: nothing may rewrite, backfill, or "correct" an anchored
epoch's commitment; a later epoch may *comment* only through its own
off-ledger dedication payload (its sponsor's display string may say
anything), but the earlier commitment stands as anchored.

### 2.6 Size and encoding bounds

The dedication payload is off-ledger, and the epoch record carries
only its fixed 32-byte hash, so payload size can never bloat the
record or the anchor. Unbounded payloads are still a denial-of-service
surface for everyone who archives or indexes payloads. Proposed
bounds (**OPEN**, §11 Q6; rationale in brackets): `display` ≤ 256
bytes UTF-8 [a name + URL fits comfortably; an essay does not belong
in a dedication]; entries per epoch ≤ 64 [crowdfunding headroom
without letting one epoch's payload dwarf the state data it
describes]; whole payload ≤ 16 KiB canonical-encoded. A payload that
exceeds the bounds does not make the epoch *invalid* (invariant 5) —
verifiers and display layers treat the oversize payload as
unattributed and say so. The wiring slice MUST enforce bounds at
payload-ingest time, fail-closed, before a payload is stored,
relayed, or rendered.

## 3. Pacing policy

Banked funds are spent only on the cadence rule. A relayer that
anchors on any other trigger (a sponsor's whim, a marketing moment, a
request to "get my name in sooner") is out of spec, because
predictable cadence is what makes runway (§3.4) meaningful and what
stops a funded relayer from being quietly drained.

### 3.1 The cadence rule

An anchor becomes **due** when the first of these fires:

1. **Volume:** unanchored transfer volume since the last *confirmed*
   anchor reaches `ANCHOR_VOLUME_THRESHOLD` (§3.3); or
2. **Time:** `ANCHOR_MAX_INTERVAL_BLOCKS` Bitcoin blocks have elapsed
   since the last confirmed anchor, and at least one epoch has closed
   unanchored in that window; or
3. **Exit pending:** an exit is pending whose finality depends on an
   anchored state (§3.2). This trigger overrides fee-saving
   unconditionally.

"Volume" means whatever the ledger counts as a transfer for epoch
closing (transfer count is the recommended v1 measure; value-weighted
or fee-weighted measures leak economics the relayer does not need —
§5). The wiring slice MUST define the measure once, in the ledger,
and the relayer MUST consume it as an opaque counter. An idle ledger
(no closed epoch awaiting an anchor) anchors nothing: the time
trigger exists to bound staleness of real activity, not to burn
sponsor funds proving emptiness. Whether an implementation offers an
opt-in heartbeat anchor on an idle ledger is **OPEN** (§11, Q7); the
default is no.

### 3.2 Fee spikes and the exit override

When an anchor is due, the relayer estimates the current fee rate
(§3.3, `FEE_ESTIMATE_CONF_TARGET`). If the estimate exceeds
`FEE_SPIKE_CEILING_SAT_VB`, the relayer **waits**: it re-checks each
new block and anchors when the rate falls to or below the ceiling, or
when `FEE_SPIKE_MAX_DEFER_BLOCKS` elapse, whichever comes first. The
deferral cap exists so "waiting for cheaper space" cannot become
indefinite staleness during a long congestion regime.

**Exit liveness always overrides fee-saving.** If an exit is pending
(trigger 3), the relayer anchors at the prevailing rate up to
`EXIT_OVERRIDE_MAX_SAT_VB` without waiting for the ceiling, and if
even that bound is exceeded it MUST say so loudly through its status
interface (§3.4) rather than failing silently — a holder whose exit
anchor is being priced out must learn that from the relayer's status,
not from discovering their exit never finalised. The bound exists to
protect a banked balance from one pathological fee print, not to
reintroduce waiting through the back door; it should be set high
enough that hitting it is newsworthy.

Two clarifications the wiring slice must not blur:

- The exit override accelerates *anchoring*. It does not make the
  sponsor pay for the exit transaction itself; sponsored exits are
  the per-transaction gasless relay's domain (§7.2), and the
  un-sponsored exit path is invariant 3.
- "Exit pending" is a ledger-visible state (an exit staged against an
  unanchored epoch, or staged and awaiting the anchor depth the
  resumption rule requires — cf. [FORCE-EXIT.md](FORCE-EXIT.md) §6
  item 4, "in-pool finality is stated as final only one anchor depth
  after a spend"). The relayer learns *that* an exit is pending and
  *which epoch* it needs — never whose it is or its amount (§5).

### 3.3 Named parameters

All values below are **proposed defaults, OPEN for maintainer
ratification** (§11, Q8). They are named constants, not magic numbers:
the wiring slice MUST define them once, expose their current values
through the status interface, and version any change. Rationales are
part of the spec; an implementation that changes a value without
updating its rationale is drifting.

| Constant | Proposed default | Rationale |
|---|---|---|
| `ANCHOR_VOLUME_THRESHOLD` | 1,000 transfers | At batch 1,000 the Shape A anchor share is 0.154 vB / 1.54 sat at 10 sat/vB per transfer (*estimate*, [FEES.md](../FEES.md), [BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) §1.3) — the point where sponsorship is cheapest per transfer. Lower fills anchor sooner at worse per-transfer cost (§3.1 trigger 2 bounds the wait) |
| `ANCHOR_MAX_INTERVAL_BLOCKS` | 144 blocks (~1 day) | Bounds how stale a low-volume ledger's anchored state can get. A day matches the "compromise discovered on a daily check" horizon the tree already reasons about ([COMMERCE-PRIMITIVES.md](../COMMERCE-PRIMITIVES.md) §2.6); shorter intervals mostly buy fee spend, longer ones stretch exit finality |
| `FEE_SPIKE_CEILING_SAT_VB` | 20 sat/vB | The middle of the fee model's published columns (2/10/20/50, [FEES.md](../FEES.md)). At 20 sat/vB a 154 vB anchor costs 3,080 sat (*estimate*); above it, waiting one block is usually worth more than anchoring into a spike. A relayer MAY accept a sponsor Instruction to use a different ceiling for that sponsor's banked funds, and MUST report which ceiling is in force |
| `FEE_SPIKE_MAX_DEFER_BLOCKS` | 36 blocks (~6 h) | Long enough to ride out an ordinary spike, short enough that a congested week degrades to "anchors at prevailing rates" instead of "no anchors". Six hours keeps worst-case added staleness well under one `ANCHOR_MAX_INTERVAL_BLOCKS` |
| `EXIT_OVERRIDE_MAX_SAT_VB` | 200 sat/vB | 10× the spike ceiling: high enough that exit liveness is real in any observed fee regime, bounded enough that one bad estimate cannot vaporise a banked run. At 200 sat/vB a 154 vB anchor costs 30,800 sat (*estimate*) |
| `FEE_ESTIMATE_CONF_TARGET` | 2 blocks | An anchor is not a payment racing a counterparty; next-block-or-two estimation avoids paying the first-block premium. The existing sponsor code already treats fee quotes fail-closed (`parse_estimatesmartfee_quote_fail_closed` in `mastercoin-sponsor`); the relayer MUST do the same — no estimate, no broadcast, except that the exit override MAY fall back to `EXIT_OVERRIDE_MAX_SAT_VB` as its rate and MUST log that it did |
| `RUNWAY_WARN_EPOCHS` | 30 epochs | Warning horizon for §3.4: roughly a month of daily anchors, enough time for a sponsor or community to top up before silence. Pairs with `RUNWAY_CRITICAL_EPOCHS` |
| `RUNWAY_CRITICAL_EPOCHS` | 7 epochs | One week of daily anchors. Below this the status interface MUST present the relayer as critical, because the fallback (§6.1) needs lead time to organise |

Fee arithmetic MUST be checked (no wrapping multiplication of vsize
by rate); the `mastercoin-sponsor` policy module's checked-fee
helpers are the existing pattern to reuse, not reinvent.

### 3.4 Runway reporting (required)

The relayer MUST expose, through its status interface, at minimum:

- `banked_balance_sats` — confirmed spendable balance across its
  published funding addresses, per sponsor attribution where spans
  are banked (a relayer serving several banked sponsors accounts per
  sponsor; commingling the *coins* in one wallet is fine, commingling
  the *accounting* is not).
- `anchors_paid`, `sats_spent_on_anchors` — lifetime and per-sponsor
  totals, each spend linked to the anchor `txid` it paid for.
- `burn_rate_sats_per_epoch` — trailing average anchor cost over the
  last `min(30, anchors_paid)` anchors.
- `runway_epochs = banked_balance / burn_rate` and
  `runway_days` (runway epochs × observed epochs-per-day), with the
  `RUNWAY_WARN_EPOCHS` / `RUNWAY_CRITICAL_EPOCHS` bands applied.
- `pacing_state` — which trigger (§3.1) will fire next, current fee
  estimate vs ceiling, deferral blocks elapsed if waiting, and
  whether an exit-override anchor is outstanding.
- `last_anchor` — epoch identifier, `txid`, height, fee paid.

Every number here is publicly verifiable against the chain (§4): the
relayer's funding addresses are published, each anchor is a public
transaction, and each epoch record's dedication commitment resolves —
via the signed off-ledger payload (§2.2) — to its sponsor. Runway is
therefore not a promise the relayer makes; it is a computation anyone
can redo. A relayer whose reported runway disagrees with the chain is
simply wrong in public.

## 4. Crowdfunding form — no custody, ever

**Hard constraint: the design must never create custody. No party
holds other people's funds.**

The specified form is the only one permitted:

1. **Direct funding of published relayer addresses.** A relayer
   publishes one or more Bitcoin addresses (in its status interface,
   signed by its relayer key so the addresses are attributable to
   that relayer). Sponsors — one large, or many small — send BTC to
   those addresses directly. From that moment the coins are the
   relayer operator's in the only sense Bitcoin recognises (they
   hold the keys), and this spec is honest about what that means:
   funding a relayer is a *donation toward future anchor fees*, not a
   deposit, not an account balance, and not refundable by protocol.
   The protection a sponsor has is not custody law; it is that every
   spend is public (§3.4) and a relayer that diverts banked funds
   does so on-chain, in full view, and stops being funded.
2. **Or run your own relayer.** A sponsor who trusts no operator runs
   the relayer software with their own wallet. This is a fully
   supported configuration, not an advanced hack: the wiring slice
   MUST keep the relayer runnable by a single sponsor with no
   coordination (§9).

What is forbidden, by name: pooled treasuries held by a third party;
smart-contract-style escrow of sponsor funds (there is no such
primitive here in any case); IOUs, credits, or ledger-internal
"sponsor balances" redeemable against anyone; and any arrangement in
which party A collects funds *in order to pass them to* relayer B.
The chain itself is the accounting: every funding transaction, every
anchor, and every fee is publicly verifiable, and credit is assigned
by the epoch record's dedication commitment together with the signed
off-ledger payload it commits to (§2.2).

**Nothing is promised to sponsors: no tokens, no returns, no
governance weight. The honour is the record.** Wallet and relayer UI
copy MUST NOT imply otherwise — no yield language, no "stake", no
voting framing, no leaderboards that imply rank confers power. A
display layer may show "epochs N..M sponsored by X"; it may not show
"top sponsors govern…" anything, because they do not (§1.3).

*Attribution vs funding honesty.* The off-ledger dedication payload
records who the relayer credits for an anchor, proven by the
sponsor's brand-key signature (§2.2.1) and bound to the epoch by the
on-ledger commitment (§2.2) — it does not, and cannot, prove on-chain
that *this*
satoshi paid for *that* anchor once funds share a wallet. What a
verifier can check is aggregate honesty: total funded to the
published addresses ≥ total spent on anchors attributed to those
funders, with each anchor's fee public. A relayer attributing epochs
to a sponsor who never funded it will be contradicted by that sponsor
simply never having signed — the entry cannot exist without the
signature (§6.3). A relayer attributing *more* epochs than a sponsor
funded is detectable in aggregate and is a reputational fact, not a
validity failure (invariant 5).

## 5. Privacy

**A sponsor learns nothing about what they funded beyond public
commitments.** Anchors commit to hashes and state roots, never
contents. The relayer interface is designed so a sponsor never
handles transfer payloads, and — just as important — so the
*relayer* never needs them either:

- The relayer's inputs are: closed epoch identifiers, state roots,
  the volume counter, the exit-pending flag per epoch (§3.2), and fee
  estimates. No transfer lists, no notes, no nullifier sets, no
  encrypted envelopes, no sender/recipient/amount data of any kind.
  If the ledger's data-availability design (cf.
  [BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) §3) wants batch data
  pinned somewhere, that is a watcher/indexer duty — the anchor
  relayer MUST NOT be the component that receives batch contents.
- The sponsor's interface is narrower still: fund an address, receive
  an epoch identifier to sign, read the epoch record after the fact.
  Signing an epoch identifier reveals nothing to the sponsor and
  nothing about the sponsor beyond their chosen display string and
  key continuity (§2.4).
- What sponsorship unavoidably reveals, stated plainly: that an
  anchor happened and when (it is a public transaction), the fee
  paid, the relayer's funding-address graph (published on purpose,
  §4), epoch cadence and therefore a coarse activity signal, and the
  sponsor's chosen identity mode. Epoch *timing and size* leaking
  through batch cadence is a known residue of batched settlement
  generally ([BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) §4.2);
  sponsorship adds no new content leakage on top of it.
- A sponsor MUST NOT be able to use funding as an oracle: the
  relayer MUST NOT offer "fund only epochs containing X" selections,
  per-transfer inclusion requests, or expedite-for-a-specific-transfer
  options. The pacing triggers (§3.1) are the whole menu. (This is
  also a censorship control; see §6.1.)

Sponsors who want stronger personal privacy use pseudonymous or
anonymous mode with fresh keys (§2.4) and fund through ordinary
Bitcoin privacy practice; the protocol neither helps nor hinders
beyond not demanding identity anywhere.

## 6. Abuse cases

### 6.1 Selective-relay censorship

**Attack.** The funded relayer declines to anchor epochs it dislikes
— or, more subtly, delays them until their contents are stale —
while anchoring others promptly. In the limit, a monopolist relayer
becomes a censor with a fee budget.

**Why the design blunts it.** The relayer cannot see contents (§5),
so its censorship granularity is whole-epoch timing, and the pacing
rule (§3.1) plus public runway/pacing status (§3.4) make selective
delay visible: the epoch is closed and public, the trigger is
recomputable, and "due but unanchored" is an observable state, not a
suspicion. Censorship by a construction-level party (whoever closes
epochs) is a ledger-layer question this spec does not solve and does
not worsen; the sponsor/relayer layer adds no inclusion power
(§1.3).

**Required mitigation — anyone-can-relay as a real path.** The
brief's condition is normative here: the fallback MUST be a real,
documented fallback path in the tooling, not a slogan. Concretely,
the wiring slice MUST ship:

1. A **self-relay command** (CLI or wallet action; exact surface is
   the wiring job's, the capability is this spec's): given a closed
   epoch record — obtainable from the ledger/pool's public transcript
   interface without any relayer's cooperation — and the operator's
   own Bitcoin wallet, build, sign, and broadcast the anchor. No
   sponsor signature, no relayer API key, no allowlist check may
   gate this path (invariants 1–2).
2. **Documented procedure** in the operator docs: how a holder or
   community member notices overdue anchors (the §3.4 status fields,
   or direct transcript-vs-chain comparison), how to run the
   self-relay, what it costs (one anchor fee, §0), and how to verify
   the result (§2.3).
3. **A conformance test** (§9) that kills the sponsor relayer
   mid-cadence and completes anchoring and a subsequent exit through
   the self-relay path. An implementation whose fallback exists only
   in documentation prose has not met this section.

Duelling anchors (the funded relayer and a self-relayer both anchor
the same epoch) are benign: both commit to the same `record_digest`
only if they use the same record; if records differ in dedication
commitment, both anchors are *valid commitments to the same epoch state*
(`epoch_id` excludes attribution, §2.1), verifiers accept the epoch
from either, and display layers show the attribution of the
first-confirmed anchor (deterministic tiebreak: lowest height, then
lowest txid — the wiring slice MUST pin its rule). No §6.2 state
consequence follows.

### 6.2 Malformed-anchor griefing

**Attack.** Anyone can broadcast transactions; a griefer anchors
garbage state roots, wrong pool tags, or conflicting records for
existing epochs, hoping to corrupt state or poison an epoch slot.

**Why it cannot corrupt state.** An anchor is a commitment carrier,
not an authority. Ledger state is derived from ledger transitions
verified under ledger rules (in-pool proofs, the per-property
turnstile, checkpoint quorum signatures where the incumbent design
uses them — [BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) §2,
[SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) §3). A bad
anchor is therefore **just an invalid commitment**: its
`record_digest` does not recompute from any verified epoch, so
verifiers ignore it exactly as they ignore any unrelated `OP_RETURN`
in the chain. It moves no balances, burns no notes, and spends only
the griefer's own fee. The one real hazard in this family is known
and named in the tree: an *anchor-alone* verifier that accepts any
decodable payload lets a first forged anchor poison an epoch slot
([306-HOLDER-HARM-INVENTORY.md](../evidence/306-HOLDER-HARM-INVENTORY.md)
P41). This spec forbids that wiring: **an anchor is evidence only
together with the quorum-signed checkpoint / ledger-verified record
it commits to** (cf. [FORCE-EXIT.md](FORCE-EXIT.md) §6 item 4: "an
anchor alone … is never evidence"), and equivocation (two different
validly-signed records for one epoch sequence) is detectable and
publishable, per the incumbent `(pool_tag, epoch)`-keyed detection
([PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §2.3). The wiring
slice MUST key anchors by epoch identifier, MUST NOT let first-seen
unverified anchors occupy an epoch slot, and MUST surface conflicting
signed records as an equivocation alarm, never silently pick one.

### 6.3 Attribution forgery

**Attack.** A relayer (or anyone) publishes an epoch record crediting
a sponsor who never paid — to flatter, to frame, or to sell the same
epoch twice.

**Mitigation.** The signature requirement (§2.2.1) plus the on-ledger
commitment (§2.2): no valid brand-key signature over the entry itself,
no attribution; and no payload whose hash matches the epoch's
on-ledger dedication commitment, no attribution either. Forging
requires the sponsor's private key *and* a hash collision. Display
layers MUST fetch the payload, check its hash against the commitment,
and verify signatures before displaying, and MUST label unverifiable
entries as unverified text or drop them; the ledger itself ignores
attribution entirely (invariant 5), so a forged entry can mislead
only a display layer that skips verification — which is why "verify
before display" is normative, and why §9 requires test vectors for
wrong-key, wrong-epoch, cross-domain, and wrong-payload-hash
rejection. The
tree's cautionary tale is inventory G11 (checkpoints accepted on
listed pubkeys without signature verification); this spec's verifier
MUST do real signature verification, fail-closed, with no
"possession-modelled" shortcut at any layer, test harnesses included
beyond explicitly-labelled fixtures.

Residual, stated honestly: a sponsor can sign for an epoch they did
not in fact fund (they and a relayer collude to misrecord history).
Signatures prove *assent to the claim*, not movement of coins; the
aggregate funding check (§4) is the public check on that, and beyond
it the record is as trustworthy as its signers — which is precisely
why nothing of consequence rides on it (invariants 2, 3, 5).

### 6.4 Junk or offensive names in a permanent record

**Tension.** The dedication commitment is permanent (§2.3). A sponsor
may choose a display string that is spam, impersonation-bait, illegal
in some jurisdiction to redistribute, or simply offensive. Under the
hash-only construction the permanent on-ledger artefact is a 32-byte
hash — it redistributes no text at all — but any archive that keeps
the payload keeps the string, and the commitment cannot be edited
after anchoring; that permanence is the feature sponsors are offered.

**Resolution — hash on-ledger, display-layer policy for the text.**
The epoch record stays factual and neutral: it stores only the
payload's hash, subject to no content judgement of any kind. The
off-ledger payload stores the bytes the sponsor signed under, subject
only to the §2.6 size/encoding bounds (UTF-8 validity is an encoding
rule, not a content rule). This spec specifies **no content
allowlist, blocklist, or approval step** at the record,
relayer-protocol, or ledger layers, for three reasons: (a) any
gatekeeper at record time is a permissioned-sponsorship backdoor
that violates invariant 1's spirit; (b) content judgement varies by
jurisdiction and community in ways a ledger record cannot encode;
(c) the signature already binds the string to a key, so
accountability attaches to the signer without the protocol judging
them. **Rendering policy belongs to display layers:** wallets,
explorers, and indexers MAY filter, collapse, warn on, refuse to
render, or decline to archive display strings under their own
policies, and SHOULD make their policy visible to their users; a
display layer that filters MUST still be able to show that an
attribution exists and verifies (e.g. "sponsored by [hidden by your
display policy] — signature valid"), so filtering never silently
rewrites history into "unsponsored". A payload no archive keeps
simply does not render anywhere; the hash on-ledger still proves a
dedication was made. Sponsors are told, in relayer/wallet UI copy at
signing time, that the commitment is permanent and the text public
wherever archived — informed permanence is part of the offer.

Impersonation note: a display string is not an identity proof beyond
key continuity (§2.4). "Satoshi (real)" signed by a fresh key proves
nothing except that a fresh key signed it. Display layers SHOULD
surface key age/continuity alongside names; the protocol MUST NOT
grow a name registry to "fix" this.

### 6.5 Further griefing, briefly

- **Runway deception** (relayer overstates banked balance): checked
  against published addresses by anyone (§3.4). Unpublished-address
  funding claims are unverifiable and MUST NOT be reported as banked.
- **Fee-estimate manipulation** (a hostile estimate source makes the
  relayer overpay and drain): fail-closed quoting, hard ceilings
  (§3.3), checked arithmetic. The relayer's estimate source MUST be
  its own node's `estimatesmartfee` or equivalent local source, never
  a sponsor-supplied rate.
- **Sponsor spam epochs** (funding offered only if trivial epochs are
  anchored for the record): the cadence rule is the relayer's only
  trigger set (§3.1); a relayer MAY refuse funding with strings
  attached, and MUST NOT anchor unclosed or empty epochs to satisfy
  one (subject only to the Q7 heartbeat decision).
- **Relayer key compromise:** costs the operator their fee float and
  their funding addresses' future receipts — not ledger assets, not
  exits (invariants 3–4). Operators SHOULD use a dedicated low-float
  wallet, refilled from cold storage, sized so total loss is a bad
  week, not a catastrophe. Sponsor attribution keys are separate
  (§2.2) and unaffected.

## 7. Relationship to existing work

### 7.1 The anchor-relayer gasless-send spec (Gemini, 20261220-0233)

The brief directs this spec to build on the anchor-relayer
gasless-send specification delivered as Gemini result 20261220-0233
via the desk-bridge `from-gemini` channel. **That document is not in
this repository and could not be read from this sandbox** (no GitHub
or desk-bridge access; verified by searching `doc/` and the working
tree — see §10). What follows therefore records the relationship at
the level the brief and the in-repo record support, and marks the
rest honestly:

- **Adopted (as characterised by the brief):** the anchor-relayer
  framing itself — a relayer that anchors epoch commitments so users
  transact without holding BTC — and the sizing premise that one
  anchor is ~170 vB (reconciled with the repo fee model in §0).
  [BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) §4.2 is the in-repo
  statement of the same composition (sponsor/batch-anchor economics,
  sponsored exit requirement, non-sponsored fallback); this spec
  adopts §4.2's conclusions wholesale, notably that sponsorship
  without an exit story "quietly breaks" settle-on-demand — here
  hardened into invariant 3 and the §3.2 exit override.
- **Extended:** everything in this spec that the gasless-send framing
  does not contain — hash-committed signed dedication (§2), sponsor sets
  and banked spans (§2.4–§2.5), the pacing policy with named
  constants (§3), the no-custody crowdfunding form (§4), and the
  abuse-case requirements (§6). To the best of what can be verified
  in-repo, these are new in this document.
- **Superseded:** nothing knowingly. If the Gemini spec defines
  anchor/epoch wire formats, pacing values, or a relayer API that
  differ from §2–§3 here, the two documents conflict and the
  maintainer must reconcile them before the wiring slice codes
  against either. This is open question Q9 (§11) and is flagged as
  the single largest unverified dependency of this spec.

Recommendation: land the Gemini document (or a summary of its
normative decisions) in `doc/mastercoin/design/` alongside this spec,
so the next reader can verify the adopt/extend/supersede mapping
line by line instead of trusting this section.

### 7.2 The existing `mastercoin-sponsor` gasless relay (different mechanism, keep both)

`main` already ships a sponsor: the `mastercoin-sponsor` crate, a
zero-dependency **per-transaction** gasless relay in which a
zero-BTC user signs `vin[0]` and the sponsor leases and co-signs
`vin[1]`, paying the pure miner fee (`sponsor_cost_sats == fee_sats`)
under property whitelists, cost caps, and sender quotas
(`rust/crates/mastercoin-sponsor/src/lib.rs`). That mechanism and
this spec's mechanism share a word and almost nothing else, and the
wiring slice MUST NOT conflate them:

| | Per-transaction gasless relay (exists) | Epoch-anchor sponsorship (this spec) |
|---|---|---|
| Unit sponsored | One user's Class C transaction | One epoch anchor covering a whole batch |
| Sponsor sees | The user's transaction skeleton (it must verify it before co-signing) | An epoch identifier and state root only (§5) |
| Cost per beneficiary | One transaction fee | Anchor fee ÷ batch size (*estimate*, §3.3) |
| Failure if sponsor vanishes | That user's sends need BTC again | Anchors pause until someone self-relays (§6.1); holdings and exits unaffected |
| Attribution | None (operational service) | Hash committed on-ledger; signed text off-ledger (§2) |

The two compose: anchor sponsorship makes batch settlement cheap;
the gasless relay can front the individual shield/unshield/exit fees
that batching does not amortise
([BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) §4.2). A deployment
may run either, both, or neither. Naming: this spec's component
should be named for anchoring (e.g. `mastercoin-anchor-relayer`) in
the wiring slice, not `…-sponsor…`, to keep the collision out of the
binary and API namespace (**OPEN**, Q10 — trivial, but cheaper now
than later). Reuse from the existing crate is encouraged where the
semantics truly match (checked fee arithmetic, fail-closed fee
quotes, quota/budget tracking shapes), forbidden where they do not
(the gasless relay's transaction-inspection duties must never leak
into the anchor relayer, §5).

### 7.3 The commerce checkout sponsor-gasless pattern (20261221-1944)

Per the brief, the commerce checkout spec's sponsor-gasless pattern
(job 20261221-1944) is a **compatible consumer** of this ecosystem,
not something this spec redesigns. It is likewise not in this
repository as this spec is written (§10). The compatibility surface,
stated from this side: a commerce checkout that wants gasless
settlement consumes the *per-transaction* gasless relay (§7.2) for
its payment/escrow transactions — the existing crate already serves
the Commerce & Community Dollar desk and escrow drafts — and
*indirectly* benefits from anchor sponsorship whenever the assets it
moves settle inside sponsored epochs. Nothing in the checkout flow
needs the attribution record, the pacing policy, or the crowdfunding
form, and this spec imposes nothing on it beyond the global honesty
rules it inherits anyway (no custody claims, no "free" without
naming who pays — cf. [COMMERCE-PRIMITIVES.md](../COMMERCE-PRIMITIVES.md)
§1.5 on bonds and §2.4 on display). If the checkout spec assumes a
sponsor API shape, reconciliation is the same Q9-class exercise as
§7.1 and should happen in one pass.

### 7.4 Batched settlement, shielded pool, force-exit

- [BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) (#381) is this
  spec's settlement context: epoch = its batch unit (§1.2 there),
  anchor = its 154 vB commitment, and its Shape A/C distinction
  (§1.3 there) bounds what an anchor proves. This spec pays for
  anchors; it does not upgrade what they prove. Its §3 data duties
  and §5 honesty table apply unchanged.
- The federation pool's `MSC1` checkpoints
  ([PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §2.3) are the
  incumbent anchor; the consensus pool
  ([SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md)) would
  make unshield a direct L1 transaction and is the long-term home of
  invariant 3 for native assets. This spec is written to sit on
  either: the relayer anchors epoch identifiers and does not care
  which pool produced them.
- #306 force-exit ([FORCE-EXIT.md](FORCE-EXIT.md)) owns BTC exit
  construction; this spec's duties to it are invariant 3 (no sponsor
  in the exit path) and trigger 3 (exit-pending anchors first). The
  holder-harm inventory's open items (unwired peg-out P33, forged
  checkpoints G11, anchor-alone verification P41) are preconditions
  the wiring slice inherits, not problems sponsorship solves; §6.2
  and §6.3 are written so the sponsor layer adds no new instance of
  any of them.

## 8. Worked flows

1. **Solo sponsor, own relayer.** Ada runs the relayer with her own
   wallet, funds its address, sets display "Ada — ada.example" in her
   off-ledger dedication payload. Each due epoch, the relayer builds
   the record with the payload's hash as the dedication commitment,
   she signs the payload entry with her brand key (or her standing
   instruction covers it, Q5), the anchor confirms. Record:
   consecutive epochs attributed to Ada, cited as spans where banked.
2. **Crowdfunded relayer.** A community relayer publishes addresses;
   forty small funders send BTC; the relayer accounts per funder,
   attributes proportionally (weights = funded share consumed per
   epoch) or rotates the lead (Q4). Any funder recomputes runway
   from the chain (§3.4).
3. **Sponsor withdrawal.** The only relayer's balance hits
   `RUNWAY_CRITICAL_EPOCHS`, then zero. Anchors stop; epochs keep
   closing; exits that need anchors queue visibly. A holder runs the
   self-relay command (§6.1) with their own coins — one anchor fee —
   and the queue clears. No assets were at risk at any point; only
   settlement latency degraded. This flow is the invariant in §1,
   exercised.
4. **Fee spike with exit pending.** Fees print 80 sat/vB. A volume
   trigger fires; the relayer defers (above the 20 sat/vB ceiling).
   An exit is then staged against the unanchored epoch; trigger 3
   fires; the relayer anchors immediately at 80 sat/vB (below the
   200 override bound) and logs the override in `pacing_state`.

## 9. Contract for the daemon-wiring slice

This is the section the next job implements against. It is a
checklist, in dependency order. Nothing here is built; effort is the
wiring job's to estimate.

**Ledger side (types and transitions):**

1. `EpochId` imported from the ledger spec (Q1) — never redefined.
2. `EpochRecord { epoch_id, state_root, dedication_commitment: [u8; 32] }`
   — the record carries the payload hash only, never the payload.
   The off-ledger `DedicationPayload = Vec<SponsorEntry>` carries the
   §2.2 fields and is published/archived separately. The payload's
   canonical encoding (§2.3) is pinned with byte-exact test vectors,
   including empty-payload and 64-entry boundary cases.
3. Epoch-close exposes to relayers: closed unanchored epochs,
   volume counter since last confirmed anchor, exit-pending flag per
   epoch. Nothing else (§5).

**Relayer side (new component, Rust, `std`-only per repo rule):**

4. Pacing engine implementing §3.1–§3.3 with the named constants
   defined once and surfaced via status (§3.4). Fee quotes
   fail-closed; fee arithmetic checked.
5. Anchor builder: record → `record_digest` → anchor transaction via
   the Q3 carrier choice; broadcast via the operator's own node;
   confirmation tracking keyed by `epoch_id` with the §6.2
   no-slot-poisoning rule.
6. Sponsor accounting: published addresses (signed by the relayer
   key), per-sponsor banked balances and spans, standing-instruction
   handling per Q5, runway computation (§3.4).
7. Dedication signing/verification: sponsor-side signing helper
   (payload entry in, brand-key signature out — usable offline) and
   the §2.3 verifier (payload-hash-vs-commitment check, then
   wrong-key / wrong-epoch / cross-domain / oversize-payload
   rejection vectors required).
8. Self-relay command + operator documentation (§6.1 items 1–2).
   The funded relayer and the self-relay MUST share the anchor
   builder (item 5) so the fallback cannot drift from the primary
   path.

**Conformance tests the wiring PR must include (not follow-ups):**

9. Sponsor-death drill: kill the relayer mid-cadence; anchor and exit
   complete via self-relay (invariants 1, 3; flow §8.3).
10. Forgery suite: unsigned entry, wrong-key signature, signature
    replayed across epochs, signature without the domain tag, swapped
    display string after signing — all rejected as attributions,
    epochs remain valid (invariant 5).
11. Griefing suite: garbage anchor for a live epoch ignored;
    conflicting signed records raise equivocation, never silent
    selection (§6.2).
12. Pacing suite: each §3.1 trigger fires; spike deferral respects
    the cap; exit-pending overrides the ceiling and is status-visible
    (§3.2); runway arithmetic matches chain-visible balances (§3.4).
13. Privacy check: the relayer binary has no code path that accepts
    transfer payloads — enforced by interface construction (there is
    no field to put them in), reviewed as such in QA.

**Explicit non-requirements** (to stop scope creep in the wiring
job): no consensus change, no new transaction type, no sponsor
registry service, no content moderation (§6.4), no changes to the
per-transaction gasless relay beyond shared-helper extraction if
trivially safe (§7.2).

## 10. Sources and limits of this draft

Read in full or in relevant part from this repository for this
document: [BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) (batch unit,
anchor economics, sponsor composition §4.2), [FEES.md](../FEES.md)
(all vB/satoshi figures; splits are even-split *estimates* as marked
there), [PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §2.3
(`MSC1` checkpoints) and §2.4.4 (Force-Exit Invariant),
[FORCE-EXIT.md](FORCE-EXIT.md) (exit construction, resumption rule),
[SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) (turnstile,
unshield-as-exit), [COMMERCE-PRIMITIVES.md](../COMMERCE-PRIMITIVES.md)
(bond/display honesty precedents),
[306-HOLDER-HARM-INVENTORY.md](../evidence/306-HOLDER-HARM-INVENTORY.md)
(G11, P33, P41), and the `mastercoin-sponsor` crate documentation
(`rust/crates/mastercoin-sponsor/src/lib.rs`) for the existing
gasless mechanism.

**Could not be read or verified in this run:** the Gemini
anchor-relayer gasless-send spec (20261220-0233, desk-bridge
`from-gemini`) and the commerce checkout spec (20261221-1944) — the
sandbox cannot reach GitHub or the desk bridge, and neither document
is in this tree; §7.1 and §7.3 are written from the job brief's
characterisation plus the in-repo record, and say so. The
ledger-core spec (`LEDGER-CORE-SPEC.md`, Slice A, #306) exists on
unmerged ledger branches, not on `main`; §2.1 specifies properties,
not bytes, for exactly that reason. Issue #306's live thread was not
read (no GitHub access); the eight ruled decisions were taken from
the job brief, which quotes the authorising direction.

No code was built or tested for this document — it is a spec whose
numbers are inherited from the cited sources with their
estimate/measurement status preserved. **NOT BUILT, NOT TESTED, NOT
AUDITED** — expected and fine for a spec; the wiring slice (§9) is
where building and testing happen.

## 11. Open questions (not resolved here — maintainer decisions)

Each item names what this spec could **not** resolve from the brief
and the repository. The wiring slice should not code past any of
these by guessing.

- **Q1 — Epoch identifier bytes (§2.1).** The ledger spec owns the
  derivation and is not on `main`. Needs: the merged (or frozen)
  ledger definition, imported verbatim.
- **Q2 — Signature scheme (§2.2.1).** BIP-340 Schnorr recommended;
  not ruled. Needs: one scheme + key encoding pinned for v1.
- **Q3 — Anchor commitment carrier (§2.3).** Option (a) extend the
  signed checkpoint context vs (b) second on-chain commitment.
  Needs: the ledger's anchor format decision; (b) forces a fee-model
  restatement if the carrier grows.
- **Q4 — Sponsor-set attribution form (§2.4).** Proportional,
  rotating, or both in v1; if rotating, the exact deterministic
  rotation rule.
- **Q5 — Banking signatures (§2.5).** Online per-epoch countersigning
  vs sponsor-signed standing instructions (or both). Affects sponsor
  UX (must sponsors be online as epochs close?) and the strength of
  per-epoch assent.
- **Q6 — Record bounds (§2.6).** Display length, entries per epoch,
  block size caps proposed; not ruled.
- **Q7 — Idle-ledger heartbeat (§3.1).** Default no. Needs: a ruling
  if liveness signalling on an idle ledger is wanted.
- **Q8 — Pacing values (§3.3).** All eight constants proposed with
  rationales; none ruled. The volume measure's definition (transfer
  count recommended) is part of this question.
- **Q9 — Reconciliation with off-repo specs (§7.1, §7.3).** Gemini
  20261220-0233 and commerce checkout 20261221-1944 were unreadable
  here. Needs: both documents landed in-repo and diffed against
  §2–§3 before the wiring slice starts. **Largest unverified
  dependency in this spec.**
- **Q10 — Component naming (§7.2).** Anchor-relayer binary/crate name
  vs the existing `mastercoin-sponsor` collision. Trivial, but must
  be settled before code, not after.
- **Q11 — First-epoch sponsor process (§2.5).** The record makes the
  first sponsor of the first epoch a permanent historical fact; *how*
  that sponsor is chosen (first funder, maintainer designation,
  community call) is a human decision this spec deliberately does
  not mechanise.

---

*SPEC — not built, not activated, not audited. Estimates labelled as
estimates. No capability is claimed that the mechanisms described do
not support.*




