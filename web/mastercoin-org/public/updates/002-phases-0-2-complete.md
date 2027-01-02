# Updates — Issue 002 (CANONICAL — reconciled from this chat's draft and desk-bridge v2, 1 Jan 2027)

## 002: Phases 0–2 Complete — the signed 24.1 release, the first recorded award, and a proposal to retire the activation multisigs

*January 1, 2027 · Antony Vo*
*Key fingerprint: [1507 464E 0565 3535 9A5A B43F 3A9B F5AC 2D33 12B6](https://keys.openpgp.org/vks/v1/by-fingerprint/1507464E056535359A5AB43F3A9BF5AC2D3312B6)*

[Issue 001](https://mastercoin.org/updates/001-entering-2027.html) ended with a list of what we were doing and waiting on, and a
list of what we hoped to achieve. This Issue 002 answers to that list first.
That is the standing shape of these posts: Previously reports against
the previous post's Next, Now is what is in flight, and Next is what
the following post will answer to. Happy New Year — we are starting
it off strong.

Since Issue 001, a full replay of Bitcoin's history on Mastercoin
Core has matched the Omni Core 0.12.0.1 reference at every
checkpoint, which completes Phase 0 of the
[revival roadmap](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/REVIVAL-ROADMAP.md),
and [Mastercoin Core 24.1.0rc1](https://github.com/mastercoin-MSC/mastercoin-core/releases/tag/v24.1.0rc1) — the first signed release
candidate of the revival — is published. Phases 1 and 2 were
already complete in December: the disposition registry of the
inherited feature gates, and the non-custodial Rust commerce
rails. The first recorded contributor award — 1 MSC to Alexis,
for adversarial review findings — is signed and anchored in
Bitcoin block 982,649, and the Records builder kit that carries
it is open for public testing, free of charge. Grant applications
to OpenSats, Brink, Spiral, and Maelstrom are in preparation;
none has been submitted yet. What remains is Phase 3, gated on a
proposal to deprecate the legacy activation multisigs in favor of
height-gated activation in code — its first exercise would remove
the legacy Send-To-Owners fee — and beyond it Phases 4 and 5,
shielded privacy assurance and a real economy on the layer, both
already in progress. Shielded transfers are not live on mainnet.

**Contents:** [Where the roadmap stands](#roadmap) · [Why](#why) · [Previously](#previously) · [Now](#now) · [Next](#next)

### [Where the roadmap stands](#contents)

Against the [revival roadmap](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/REVIVAL-ROADMAP.md):

- **Phase 0 — a credible 24.1 base and consensus oracle: complete.**
  24.1.0rc1 is signed and published, and the full mainnet replay
  matched the Omni Core 0.12.0.1 record at every checkpoint.
- **Phase 1 — retiring the dead-feature overhang: complete.**
- **Phase 2 — non-custodial Rust and commerce rails: complete.**
- **Phase 3 — L1 protocol upgrades: built, and off on mainnet.** It
  waits on the activation path, which is the multisig-retirement
  proposal below. Nothing from Phase 3 is live.
- **Phase 4 — shielded federation and privacy assurance: its core
  built.** An outside audit and a pilot remain.
- **Phase 5 — a real economy on the layer, and independence for
  it: in progress.**

### [Why](#contents)

On 30 December 2026, five US agencies (ODNI, ONCD, NSA, CISA and NIST)
published a [joint statement on post-quantum
cryptography](https://www.nist.gov/news-events/news/2026/12/accelerating-cryptographic-algorithm-transition-timelines),
and NIST replaced its migration schedule. Elliptic-curve cryptography on
curves smaller than 384 bits — the family that includes the curve
Bitcoin signs with — is deprecated now, and disallowed for new
signatures after 31 December 2027. The agencies point migration toward
the post-quantum standards, among them the hash-based signature
standard SLH-DSA. They also say, and we quote the substance honestly,
that the underlying findings do not present an immediate and widespread
threat. This is a migration direction with dates on it, not a break. It
is the direction this project has been building in.

Why a layer, and why this one: Bitcoin's own signatures are of the
deprecated kind, and the base layer changes its scheme slowly, if
ever. A layer on top is where post-quantum authorization can exist
today, without asking Bitcoin to move. That is the shape of the work
here: the quantum-safe spend path authorizes with hash-based
signatures — the family SLH-DSA standardizes — and has already spent
on mainnet; the [hash-only program](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/HASH-ONLY-CRYPTO-RESILIENCE.md) removes curve dependence tier by
tier; the shielded layer's proofs are STARKs, built from hashes, not
curves. It gives Bitcoin assets a way to be authorized the way the
agencies now say authorization should work, while settlement stays
on Bitcoin.

## [Previously — what Issue 001 said we were doing, and what happened](#contents)

**The full mainnet replay, and the signature it gated. Done.**
Issue 001 said a full replay of Bitcoin's history was running, and that
if it matched, the 24.1.0rc1 tag would be signed. The replay completed
on 1 January 2027: every checkpoint matched, with no mismatches anywhere
in the run. Consensus hashes from the replay:

- Block 750,000 — `63e9e3600f148e9d327e00857c67445a57fba5cf833dd45d9fde6e9a7bf05901`
- Block 800,000 — `8cd6ef5a1b50c06114dee27795b96aac071a15365778f3c3d1565787ca896a27`
- Block 850,000 — `709fb562358484fd18bbcff2acb65adda406b7fc5eaf459e4e6ae164b82e154f`
- Block 900,000 — `adb2aa5302042266eca3138979bd9749370a8eb4b8b9d4056756084e4a502b62`
- Block 950,000 — `69e01b9d515bec52696f74233149ff8fa84ff8ede9df008017267fee2899e6b0`
- Block 980,413 — `1ce1212edc3279449a7c70488b02e6eaa5abe146ba2bef9c93f6d2f0060b925e`

Every checkpoint in the run matched the Omni Core 0.12.0.1 reference
record.

**Mastercoin Core 24.1.0rc1 is signed and released** — the first signed
release candidate of the revival. It ships the inherited Omni Core 0.12.0.1
consensus, honestly labeled, with the new machinery inert. The release
is live:
[Mastercoin Core 24.1.0rc1](https://github.com/mastercoin-MSC/mastercoin-core/releases/tag/v24.1.0rc1).

The replay ran on a build that also included two consensus fixes not
yet merged
([#1061](https://github.com/mastercoin-MSC/mastercoin-core/pull/1061),
[#1062](https://github.com/mastercoin-MSC/mastercoin-core/pull/1062)).
The rc1 release does not contain them; they are slated for rc2 once
they clear review on their own merits. #1062 passed review at an
earlier head and has been rebased since; its current head gets a
delta re-check before it merges. #1061 is being reworked with a witness
encoding fix that came out of upstream review (below).

**Upstream, both directions.** Our Class B payload decoding work is
in review upstream at Omni Core
([#1343](https://github.com/OmniLayer/omnicore/pull/1343)) — not yet merged.
In review, Antoniy Shumanov ([@bvbfan](https://github.com/bvbfan)) caught that our witness disambiguation spent
a version byte reserved for a future witness version; the rework is in
upstream, with a test pinning that the byte is never emitted, and the
same rework is being ported into #1061 here. That is the review
process working exactly as it should, and it improved both codebases.

**Security fixes for shielding and swaps. Partly landed, still cycling.**
The shielded-deposit reorganization fix
([#1045](https://github.com/mastercoin-MSC/mastercoin-core/pull/1045))
has merged. The swap authentication fix
([#1050](https://github.com/mastercoin-MSC/mastercoin-core/pull/1050))
failed review — two independent reviewers, with named defects — and
goes back for a fix round; the refund fix
([#1051](https://github.com/mastercoin-MSC/mastercoin-core/pull/1051))
is still in review. Issue 001 said they would keep going
back until they hold. They are.

**Reserve and ledger verification tooling. In progress.**
The property ledger report merged before Issue 001. The reserve-checking
tool ([#1133](https://github.com/mastercoin-MSC/mastercoin-core/pull/1133))
and the RPC-parity tests against Omni Core
([#1131](https://github.com/mastercoin-MSC/mastercoin-core/pull/1131))
remain in review and in progress respectively; neither is reported as
done until it is.

**Cheap private payments — an honest miss.** Issue 001 hoped a
private transfer would cost a fraction of an ordinary Bitcoin
transaction, and be free to the person sending it. Measured on
Signet, one unbatched shielded transfer costs about 60,000 vB of
block space, nearly all of it the proof — the hope was wrong as
stated. Batched settlement under one aggregate proof is how the
cost divides across everyone in the batch; the divided figure is
being measured now, and the next issue reports it. The goal stands
in the Next below, with the real number attached.

**Grant applications. Unblocked, targets named.**
Issue 001 said they go out once the signed release is in hand. It is in
hand. Four programs are identified — **OpenSats**, **Brink**,
**Spiral**, and **Maelstrom**. Applications are being prepared; none
has been submitted yet, and none of this is money in hand — they are
named here so the asking is as public as the receiving would be.

And the asking talks numbers. This revival is built the way the
frontier now builds: a maintainer directing swarms of AI agents,
around the clock. The public benchmark for that way of working is
Lauren Tan's at xAI — thousands of directed code changes a month,
on AI usage
[estimated at about $7,500 a day](https://x.com/ypzlslpzls/status/2138194852613443759).
That is what serious agent-directed development costs when it is
funded. Ours has run on personal subscriptions and personal
resources. The applications carry a real budget on that basis: the
AI tooling, and the stewardship time that directs it.

**The Signet [home-services demo](https://records-demo.mastercoin.org). Advanced.**
The escrow ([PR #1134](https://github.com/mastercoin-MSC/mastercoin-core/pull/1134))
has merged. The title and warranty records
([#1127](https://github.com/mastercoin-MSC/mastercoin-core/pull/1127))
— Mastercoin Records, the attestation system this issue's award
runs on, applied to a home sale — are being redesigned against an adversarial acceptance suite
([#1178](https://github.com/mastercoin-MSC/mastercoin-core/pull/1178))
written to attack them — the demo waits for the redesign to pass it.

**The first recorded award.** The most valuable contribution right now
is an attack on code that already merged; the
[attack cards](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/ATTACK-CARDS.md)
name eight areas and the manner of attack each invites. To mark the
work, the maintainer gives **1 MSC, as a personal gift, as a recorded
award**: a signed promise record is made first and anchored; when the
recipient provides an address, the coin is sent and the delivery
completes the contract, provable on chain; both parties may then leave
each other verifiable feedback, private by default. Awards are
discretionary — there is no standing bounty and no award is automatic —
and may be given for contributions including a genuine vulnerability
reported, fixed, and verified by a different lineage, or a merged fix to
merged code. The coin carries the hash of its story in a public ledger,
so anyone can check the award and why it was given. It is a token of
contribution, not compensation. And attacks are not the only work
the coin marks: a proposed feature that gets built may earn the
same MSC, its record carrying the hash of the contribution — and
may earn a reward of a different kind on top of it, up to a flagship
integration, the work becoming a featured part of the stack. Which
shape fits a contribution is the maintainer's call; all of it is
given in the open, and all of it is recorded.

The first award is to **Alexis ([@hypothesis-next](https://github.com/hypothesis-next))**: seven bypasses found
in the shielded stack before it could merge, and an eighth found while
delivering the test suite that proved them — findings that became the
acceptance bar the rebuild had to clear — and fourteen pull requests
merged. The award record is signed and timestamped, and published
on the
[contributors page](https://mastercoin.org/contributors.html#recorded-awards).
Its SHA-256 is
`7b715cca14127aabc232ac35fdf6ca57dd020a9d708a816c2af094677e47d4a9` —
anyone can recompute it from
[the record](https://mastercoin.org/contributors/awards/2027-001-alexis/)
and verify the signature against the hash. The timestamp is anchored
in Bitcoin block 982,649. The coin moves when Alexis provides an
address; the receiving instructions are posted on
[issue #299](https://github.com/mastercoin-MSC/mastercoin-core/issues/299).
Congratulations, Alexis — and thank you.

The awards run on **[Mastercoin Records](https://github.com/mastercoin-MSC/records-demo)**
— signed attestations anchored to Bitcoin — which is Records' first use
case. The Records builder kit opened for public testing on Signet this
week: [Builder Kit 1.0](https://github.com/mastercoin-MSC/records-demo/releases/tag/kit-v1.0.0).
It is free, and it is for anyone who wants to make records like this
one: an award, a credential, a receipt, a title or warranty attestation
— anything whose whole value is that a named key said it, at a time
anyone can prove, in a form anyone can check forever. The kit composes
the record and anchors it; the timestamping is free, testing on Signet
is free, and using it needs no account and no one's permission. The
worked examples include the award record above, made with the same
machinery. Testing software; mainnet recording is not live, and the
node does not speak records yet. The home-services demo above runs
on this same machinery: its title and warranty attestations are
records, issued and verified exactly as the award is — the awards
are simply the first workload that runs on it end to end. The same shape is there for commerce,
whenever it is spun up on Mastercoin: a signed promise, completion
proven on chain, and feedback held by the person's own key rather than
by any platform — reputation a seller can carry anywhere. None of that
is built yet; this award is the pattern's first use, and it completes
when the coin moves.

**Phases 0 through 2 are complete.** The revival was staged — the
[revival roadmap](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/REVIVAL-ROADMAP.md)
is the public document — and the first three stages are closed. Phase 0 — a credible 24.1 base and a
consensus oracle — is the replay and the signed release above: this
build reproduces Omni Core 0.12.0.1's state exactly, and can prove it
checkpoint by checkpoint. Phase 1 — retiring the dead-feature overhang
— closed in December: every one of the 35 feature gates in the
public registry is dispositioned (20 active, 13 planned, 2 retired,
none undecided), and the node itself refuses to activate the retired
two on mainnet. Phase 2 — non-custodial Rust and commerce rails —
closed at the same time: the commerce machinery exists as
standard-library-only Rust, hardened by independent adversarial review
and verified end to end against a live node on regtest, with zero
consensus changes. One honest note on the order: Phases 1 and 2 —
and much of the rest of the
[roadmap](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/REVIVAL-ROADMAP.md),
built and tested behind its gates — were already complete in
December, while Phase 0 was still waiting on the slowest work in the
project: a full replay of Bitcoin's history, run to the tip, then the
release bundles, then the signature. A replay takes as long as it
takes. Phase 0 closed last, this morning, and we are happy to
announce it: the inheritance is proven, and the signed release above
is that proof made public. What remains is Phase 3 —
protocol upgrades, turned on — and it has one gate in front of it:
how anything gets activated at all. That gate is the proposal in the Now below, and
its first exercise, listed in the Next, is removing the
Send-To-Owners fee. The Next section below is mostly the work
of the roadmap's last two stages, Phases 4 and 5.

## [Now — in flight](#contents)

- **The shielded exit work ([#306](https://github.com/mastercoin-MSC/mastercoin-core/issues/306)).**
  The canonical [spent-registry repair](https://github.com/mastercoin-MSC/mastercoin-core/pull/1064) is merged; the remaining gates are
  named, ordered, and deliberately shut until they clear. Shielded
  transfers are not live on mainnet.
- **The [Core 32.1 port](https://github.com/mastercoin-MSC/mastercoin-core/tree/port/core-v32.1).** Its differential run against the current code
  is under way.
- **Swaps.** Working code in adversarial review ([authentication](https://github.com/mastercoin-MSC/mastercoin-core/pull/1050), [refunds](https://github.com/mastercoin-MSC/mastercoin-core/pull/1051)). Defects are being found
  and fixed in the open, which is exactly why it is not production yet.
- **The first award, completing.** The promise recorded in
  Previously is signed and anchored; the coin itself has not moved.
  What remains is the recipient's address — the receiving
  instructions are on
  [issue #299](https://github.com/mastercoin-MSC/mastercoin-core/issues/299) —
  then the send, and a completion record chaining the promise to
  the transaction. Behind that sits the next step for Records
  itself: a Level 1 construction in which a Mastercoin send
  carries the hash of the record it completes, so completion is
  provable from chain data alone. It is specced; it is not built.
- **A proposal on the [activation mechanism](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/REVIVAL-ROADMAP.md#phase-3--l1-protocol-upgrades--whitepaper-completion-in-progress).** Feature activation today
  runs through the legacy activation multisigs — a 4-of-5, with a 3-of-3
  alternative — dating from 2013. The 4-of-5's holders are Zathras,
  Dexx, J.R. Willett, Craig Sellars, and Adam Chamely; the 3-of-3
  alternative is Dexx, Sellars, and Chamely. Thirteen years on, that arrangement
  carries an unsureness no live protocol should accept. The 4-of-5's
  full set is no longer reachable as a group (zathras where r u?);
  fortunately, the 3-of-3
  alternative is intact — all three of its holders are in contact.
  But a protocol's ability to upgrade should not rest on which of two
  aging quorums happens to survive. There is no rotation and no
  recovery: the code cannot replace a holder, and if the surviving
  quorum were lost, nothing on this protocol could ever be activated
  again — a single point of failure made of people. Bitcoin itself
  has no such switch: changes ship in code, activate at a set height
  or by node adoption, and hold because operators choose to run them.
  That is the model to migrate to. As a decentralist, I propose we
  deprecate them entirely: no successor committee, no
  rotation, no new keys. Activations should be height-gated in code,
  reviewed in public like any other consensus change, in both
  codebases. The proposal is with the people who hold the history on
  it; what is decided will be reported here. And the proposal names its
  own first exercise, listed in the Next below: if the legacy
  maintainer activation is deprecated, the first activation under the
  new way removes the Send-To-Owners fee. The mechanism earns its
  legitimacy by taking a toll away before it is used for anything else.

### [The hard parts — where help is wanted](#contents)

Three problems in this post are genuinely unsolved, and we would
rather say so and ask than gesture at them.

**The quorum-death exit.** A shielded holder must be able to leave
alone, even if the federation that runs the pool disappears. What
makes it hard is that five constraints bind at once. There is no
live quorum to sign the exit — that is the premise. Bitcoin can
store commitments, not data: the chain can hold a hash of the
holder's proofs, never the proofs themselves. The holder is an
unreliable archivist — people lose files, so an exit that depends
on perfect personal backups fails the people who need it most.
The exit must prove freshness against the last anchored epoch,
which leaves a limbo: what was spent after the anchor, and how
does the exit know? And any challenge window on Bitcoin is slow
and can be griefed by someone willing to spend fees to stall.
Every published design we have found relaxes at least one of
these, usually silently. Ours is
[published as a problem](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/QUORUM-DEATH-EXIT-PROBLEM.md),
with the constraints named, precisely so it can be attacked: a
composition that holds all five, a proof that one must be
relaxed, or a mapping of prior art against them are all results
worth having. The work lives at
[#306](https://github.com/mastercoin-MSC/mastercoin-core/issues/306).

**Shielding itself** needs an outside audit before anything
activates — that gate is deliberate — and its proofs are too
expensive unbatched, as the accounting above says plainly.

**Pegged assets** turn on the oracle: a peg is worth exactly what
its price feed is worth at the moment someone tries to break it,
and the design discussion at
[#38](https://github.com/mastercoin-MSC/mastercoin-core/issues/38)
is where that is being worked out, in the open.

If you work on problems like these — formally, in production, or
by attacking them — the doors are the links above. Help on the
hard parts is the most valuable contribution there is right now,
and it is recognized the way the award above describes.

## [Next — what we hope to achieve](#contents)

These are goals, not promises, and we are not putting dates on them.
The next issue answers to this list.

- Make the [signed 24.1](https://github.com/mastercoin-MSC/mastercoin-core/releases/tag/v24.1.0rc1) the standard — every operator on a build whose
  consensus anyone can verify against Omni Core 0.12.0.1, checkpoint by
  checkpoint — and land the [Core 32.1 port](https://github.com/mastercoin-MSC/mastercoin-core/tree/port/core-v32.1) behind it.
- Private payments on Bitcoin, live on mainnet: [shielded transfers](https://github.com/mastercoin-MSC/mastercoin-core/issues/751)
  activated behind the independent audit, with the [exit](https://github.com/mastercoin-MSC/mastercoin-core/issues/306) proven — anyone
  can leave, alone, even if everyone else disappears.
- Cheap private payments: one shielded transfer measured on Signet
  costs about 60,000 vB of block space, nearly all of it the proof.
  [Batched settlement](https://github.com/mastercoin-MSC/mastercoin-core/issues/1151) under one aggregate proof is how that cost divides
  across everyone in the batch; the divided figure is being measured
  now, and the next issue reports it. Other efforts are working the
  same problems — proof aggregation, holder-held proofs, hash-based
  signatures — and the design conversations are open: what we learn
  is published, and what others publish, we read. The [quorum-death
  exit](https://github.com/mastercoin-MSC/mastercoin-core/issues/306) in particular has no complete answer anywhere we have found;
  ours is [published](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/QUORUM-DEATH-EXIT-PROBLEM.md) to be attacked and improved, not admired.
- Any asset, [swapped](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/MULTICHAIN-XMR-SWAP-SPEC.md) with no gameable leg.
- Builder tooling worth using: documentation, examples, and a
  one-command development environment for the [Records kit](https://github.com/mastercoin-MSC/records-demo), good enough
  that a stranger's first attestation takes minutes. Developer
  experience is part of the product; ours should be the standard other
  chains are measured against.
- [Pegged assets](https://github.com/mastercoin-MSC/mastercoin-core/issues/38) live: a working mUSD and the real-economy layer on top
  of it. [Design and oracle work](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/PEG-DESIGN.md) only today; the underlying [peg machinery](https://github.com/mastercoin-MSC/mastercoin-core/pull/79) is already merged.
- Industry data, routed and settled — title, warranty and insurance
  records, real-estate listing data — with real industry partners. The
  only artifact today is a [Signet demo](https://records-demo.mastercoin.org); no partner has signed anything.
- A protocol that takes nothing from its users: the legacy
  [Send-To-Owners fee](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/REVIVAL-ROADMAP.md) in MSC comes out. This is the same item as the
  activation proposal above, seen from the other side: deprecating the
  legacy maintainer multisigs has a first act, and the first act is
  this — the protocol's own toll, removed by the new mechanism before
  that mechanism is used for anything else. No tolls is part of owing
  nothing to anyone.
- A protocol that no longer depends on any one person — a [bench of
  maintainers and reviewers](https://github.com/mastercoin-MSC/mastercoin-core/issues/299) deep enough to survive all of us. Today
  the work runs on personal resources: I am not funded by grants or
  gifts — I am the one who has funded and gifted, and who still
  gives my time and energy at personal cost. The bench, when it
  exists, is funded the same way and more —
  grants, gifts, and the personal resources of everyone who wants
  it to exist — and owing nothing to anyone.

If you want to help, there is room for you in this, and joining is
deliberately trivial: pick an [attack card](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/ATTACK-CARDS.md), point your AI at it with a
budget you set — "use up the rest of my plan before it resets
tonight, on this project" is a complete instruction — one card at a
time, the smallest test that proves the point, and stop and report
when the budget ends. Contributions sized that way get verdicts; the
shelf is stocked to exactly the rate review can clear. Start with
the [contributing page](https://mastercoin.org/contribute.html) or the [attack cards](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/ATTACK-CARDS.md).

— Antony Vo

*This post is signed. Signature: [LINK] · Key fingerprint:
[1507 464E 0565 3535 9A5A B43F 3A9B F5AC 2D33 12B6](https://keys.openpgp.org/vks/v1/by-fingerprint/1507464E056535359A5AB43F3A9BF5AC2D3312B6)*
