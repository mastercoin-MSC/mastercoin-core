# Mastercoin Revival Roadmap

> **Status note (16 Dec 2026):** the 2-of-3 federation shielded pool described here is **signet/prototype-only** and is not a mainnet path. For Mastercoin-native assets, the approved direction is a consensus-enforced pool that every Mastercoin node verifies, held by protocol rules rather than keys (design only, not built, off until an approved activation height): [design/SHIELDED-CONSENSUS-POOL.md](design/SHIELDED-CONSENSUS-POOL.md).

**Architecture:** [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md) — the v2 protocol
specification this plan sequences the delivery of.

Sequenced plan adopted 11 Dec 2026 (the maintainers), reassessed 13 Dec 2026
and synced 26 Dec 2026 and 1 Jan 2027 against the live `main` tree. Each item
names its status and its gate. The base line is `main` (Bitcoin Core 24.1,
v0.12.0.1 consensus rules); the stable v0.12.0.1 reference is
`muse/20261210-2325-se-muse-omnicore-maintained-branch-stable` @ `4c2d24bb`.

Stewardship: as of December 2026 the `mastercoin-MSC` organization is
under active stewardship again — org ownership sits with the
maintainers doing the work, the upstream Omni Core maintainer is
reviewing the new work and in discussion about consolidating the two
trees, and the org's historical owners are engaged in that discussion.

## Why: the value proposition

There is no MSC economy today: MSC sits with its original holders, the
built-in exchange is empty, and the first era's issuers have left. This
roadmap exists to change that, on one thesis.

What killed the first era was friction. Every protocol action is a
Bitcoin transaction, and when L1 fees spiked (2017, the inscription era)
moving a token here cost dollars while the same transfer elsewhere cost
cents; issuers did the arithmetic and left. The design answer is to
touch the expensive layer only where one fee is amortized over many
actions: issuance and settlement stay on L1 (rare, large events), and
everyday circulation moves to L2 rails that net back to Bitcoin
occasionally (Phase 4/5; core shielded federation built on `main`,
pending external audit and testnet pilot). On L1, Send-to-Many (type 7)
is planned for Phase 3 (gated on `FEATURE_AMOUNTBOUNDS` and authority
rotation after completed public disclosure) for modest batch payouts,
though Class C encoding still caps it at ~7 recipients per transaction
so high-volume circulation belongs on L2. The L2 leg is stated plainly,
because an earlier draft's "Lightning-class" framing misstated it: the
Phase 4 pool is 2-of-3 federated custody. Pre-signed `nLockTime` exits
protect un-admitted peg-ins only; once value circulates in-pool,
balances rely on the federation, checked by zero-knowledge solvency
proofs on every transfer and L1 anti-equivocation anchors. The fee
environment also helps: the mempool has sat near minimum relay fees for
much of the past year, so the miner fee on a plain L1 token send is
cents again — but the miner fee is not the whole cost. Every Omni
reference output locks ~1,620–1,638 sat of 3× dust, SegWit and Taproot
addresses are consensus-rejected on mainnet today, and P2SH spends
measure ~400 vB. The 3× dust multiplier is a 2014 safety margin, not a
necessity; it is on the Phase 3 fee agenda under the principle that this
protocol carries no artificial friction.

The offer, to a person or a community: issue your own asset on Bitcoin
with one transaction — no new chain, no custodian, no listing committee;
settle it on the built-in MetaDEx, which nobody can delist you from
because there is no list — L1 and the MetaDEx are the sovereign reserve
ledger and settlement court, while retail onboarding and everyday
trading happen inside L2 (a 10-minute-block order book was empty in
2015–16 at sub-cent fees too; features were part of the problem, and
this design says so); trade safely with strangers (the
convention-variant 2-of-3 escrow works on mainnet today via
`mastercoin-escrow`, with dispute rulings that can split a settlement —
partial refunds included; reversible sends and rate-limited addresses
are specified in PR #95 for Phase 3); transact privately by default in
the Phase 4 shielded layer — sender, receiver, amount, and asset graph
hidden, protected against harvest-now-decrypt-later by hybrid
post-quantum ML-KEM-768 + X25519 envelopes — while issuers and
treasurers enforce selective compliance through rule-gated, revocable,
time-boxed programmable disclosure capabilities (superseding permanent
static view keys; `PRIVACY-FOUNDATION.md` §2.4, issue #307) and anchor
solvency, Guix-backed operator attestation receipts, and bonded-redemption
reserves on Bitcoin L1. MSC itself is strictly **opt-in, like any other Mastercoin-layer asset**,
and is never a toll on any of this: nobody needs MSC to send, issue, run
a crowdsale, trade on the MetaDEx, shield, or swap Mastercoin assets, with one
legacy exception still live (the Send-To-Owners per-recipient MSC/TMSC fee,
described below), and every transaction pays ordinary Bitcoin miner fees. As an undilutable
fixed-supply asset (~619k units), MSC is not meant to be burned — if
finer denominations are ever needed, they come from decimal divisibility,
never supply changes. MSC's optional roles (and the one legacy burn
being retired) are stated plainly:

1. **An undilutable bond option for consensus pegs (opt-in).** An issuer
   of a pegged asset posts a bond in any eligible property
   (`doc/mastercoin/PEG-DESIGN.md` §4.2: "no bond asset is blessed"): a
   fixed-supply property, MSC and TMSC included, or a managed property
   whose issuer and delegate are not the peg's issuer. MSC is a natural
   choice because its supply is fixed and an issuer cannot print more
   of it, but it is strictly optional. Status: merged in PR #79 (15 Dec
   2026), built and parked at `NEVER_ACTIVATED_BLOCK` on mainnet.
2. **Opt-in operator and escrow-agent bonds.** Escrow agents, gasless
   sponsors and oracles of the commerce layer may post MSC bonds as a
   reputational signal, and wallets size a recommended maximum trade
   as a fraction of the bond. Bonds are opt-in and never a gate:
   unbonded operators may still operate. Status: verification is built
   in `mastercoin-escrow` and `mastercoin-sponsor`; there is no on-chain
   slashing yet; bonds for the Phase 4 shielded-pool operators are
   documented design only.
3. **Deprecated legacy rule — Send-To-Owners fee planned for removal.**
   Discussion #315 (18 Dec 2026) first considered replacing the legacy
   `v0` `0.00000001 MSC` per-recipient burn (live since block 342650
   solely for `v0.12.0.1` mainnet consensus compatibility) with a
   Bitcoin miner-fee floor at `STOV1` activation. The code on `main`
   does not do that: `v1` still charges a per-recipient MSC/TMSC fee,
   and no such floor exists in the code on `main`. On 30 Dec 2026 the
   maintainer decided to remove the Send-To-Owners per-recipient
   MSC/TMSC fee outright (both `v0` and `v1`), leaving only the normal
   Bitcoin transaction fee paid to miners, with no additional
   STO-specific fee floor. The live rule stays in effect until the
   removal consensus change is activated (see "Planned removal of the
   Send-To-Owners MSC fee" below). This branch builds that removal
   behind `FEATURE_STO_FEE_REMOVAL` (28), parked at
   `NEVER_ACTIVATED_BLOCK`, so the protocol never burns an
   undilutable currency. The 30 Dec 2026 decision rejected the
   Discussion #315 miner-fee-floor proposal: no STO-specific fee
   floor is implemented on this branch either, because a
   per-recipient floor would recreate a per-recipient STO fee, and
   after activation the only fee is the normal Bitcoin transaction
   fee under existing Bitcoin relay policy.
The legacy BTC-for-asset DEx (Type 20) is not an MSC use: any
Mastercoin asset can be offered for BTC on it. `FEATURE_FREEDEX` (15) was
activated on mainnet by an on-chain feature activation and has been
active since block 627250 (April 2020); the `NEVER_ACTIVATED_BLOCK`
value in the mainnet constructor in `rules.cpp` is only the
pre-activation default. The MetaDEx also trades any pair (since block
438500), and shielded Mastercoin assets are not affected.

MSC's fixed supply (~619k units, concentrated among 2013–2015 early
holders) is what makes it a natural bond asset (use 1) and gives the
operator bonds in use 2 a curated anti-Sybil bootstrap: early operators
either acquire MSC OTC from existing holders or are co-bonded /
underwritten by an existing holder who locks MSC at a dedicated (or
explicitly share-capped) `bond_address` with a cryptographic bond-key delegation
signature and a signed `WotAttestation` (`AttestationKind::Vouch`)
endorsing the operator's `AgentCard` / `IdentityCard`
(`MASTERCOIN-SPEC.md` §2, `COMMERCE-PRIMITIVES.md` §1.5). Three
limits remain explicit: (a) because MSC is a fungible bearer asset once
transferred, supply scarcity is a bootstrap filter, not an ongoing Web
of Trust — persistent reputation comes from the explicit cryptographic
WoT; (b) bond protection is bounded by realistic clearing liquidity and
conservative bond caps (current L1 has no consensus slashing, and
self-asserted `bond_address` claims without a bond-key signature are
never credited); and
(c) OG underwriting is strictly an opt-in market signal, never a
permissioned gate. Liquidity for MSC is thin. The status is stated plainly: the burn
and the legacy DEx pair run today; the peg bond option is built and
gated; operator bonds are opt-in, with no on-chain slashing yet.
Optionality is the maintainer's stated policy direction going
forward (Discussion #315; the Send-To-Owners fee's removal decided
30 Dec 2026, built on this branch behind `FEATURE_STO_FEE_REMOVAL`
(28) at `NEVER_ACTIVATED_BLOCK`): no new MSC use should be a
requirement the protocol imposes. That is a forward policy, not a
description of the live rules today — the Send-To-Owners fee (use 3)
remains a live MSC requirement until the removal consensus change
ships and activates (no activation date or block height yet). Beyond
the options the protocol offers no functional reason to buy MSC.

On distribution: the protocol takes no position on MSC's price and
promises nothing to holders. If MSC is to matter beyond provenance,
it will be because it circulated — held and used by many people for
their own reasons — the way Bitcoin itself first became real by
being spent. Any distribution by the project's stewards would be a
gift in the plain sense: no toll, no pitch, no promised return. It is the original 2013 asset with a
fixed supply; holding it is a matter of preference, not necessity,
once that change is live.
An earlier draft of this
section promised that protocol fees distribute to MSC holders pro rata;
that was wrong twice over — `FEATURE_FEES` was never activated on
mainnet, and it is permanently retired on mainnet by principle: the
maintainer has decided this protocol will not tax trades to pay
holders. No unnecessary tax, no artificial friction. Private
stablecoins are the expected leading edge (Phase 5): a community's own
dollar, settled on Bitcoin, transacting internally at near-zero
marginal cost.

An economy starts with one issuer, one real asset, one community —
then the second. No airdrops, no listing chase, no price talk. The full
argument, and the standing invitation to push back on it, lives in
issue #70.

### Planned removal of the Send-To-Owners MSC fee

On 30 Dec 2026 the maintainer decided that the Send-To-Owners (STO)
per-recipient MSC fee serves no useful function and will be removed
as soon as the maintainer has the authority to activate the change.
This section states the current rule, the plan, and what stays
unchanged until activation.

**The rule today.** STO (transaction type 3, `MSC_TYPE_SEND_TO_OWNERS`)
charges a per-recipient fee in MSC or TMSC, computed in
`logicMath_SendToOwners()` (`src/omnicore/tx.cpp:1733-1774`). The fee
property is `OMNI_PROPERTY_TMSC` (property 2,
`src/omnicore/omnicore.h:129-130`) for test-ecosystem properties,
otherwise `OMNI_PROPERTY_MSC` (property 1); the total fee is the fee
per owner times the number of receivers, and the transaction is
rejected if the sender cannot pay it. The fee constants are
`TRANSFER_FEE_PER_OWNER = 1` (willet) and
`TRANSFER_FEE_PER_OWNER_V1 = 1000` (`src/omnicore/sto.h:17-19`); the
fee is formatted with eight decimal places
(`src/omnicore/omnicore.cpp:219-230`). So:

- **STO v0** deducts 1 base unit (`0.00000001` MSC, property 1) per
  recipient — or `0.00000001` TMSC (property 2) per recipient for
  test-ecosystem properties — and burns it (credits no tally).
  Mainnet v0 has been active since block 342650
  (`src/omnicore/rules.cpp:68,262`).
- **STO v1**, where enabled (testnet and Signet by default, where
  `MSC_STOV1_BLOCK = 0`; `src/omnicore/rules.cpp:324,382`), charges
  1000 base units (`0.00001000` MSC or TMSC) per recipient into the
  fee cache. On mainnet `MSC_STOV1_BLOCK` is
  `NEVER_ACTIVATED_BLOCK` (`src/omnicore/rules.cpp:266`), with v1
  registered at `src/omnicore/rules.cpp:69`.

Historical blocks and past state are preserved: the removal would
apply only from activation onward.

**Why remove it.** The original anti-spam effect is negligible at
that amount, the Bitcoin miner fee already prices spam, and in
practice the rule only forces users to hold MSC. After removal, the
only fee will be the normal Bitcoin transaction fee paid to miners,
with no additional STO-specific fee floor.

**When.** Removal is a consensus change that requires activation.
There is no activation date or block height yet. It will be removed
as soon as the maintainer has the authority to activate the change.
Until then the current rule remains in effect. The planned removal
covers the STO per-recipient fee in both versions (`v0` and `v1`).

**Branch implementation note.** This branch implements the removal
behind `FEATURE_STO_FEE_REMOVAL` (28) at `NEVER_ACTIVATED_BLOCK`,
with no STO-specific BTC fee floor: after activation the only fee
is the normal Bitcoin transaction fee under existing Bitcoin relay
policy. The older Discussion #315 (18 Dec 2026) proposal for such
a floor was rejected by the 30 Dec 2026 decision above, because a
per-recipient floor would recreate a per-recipient STO fee.
Feature 28 is not activated by this branch.

## Phase 0 — Credible 24.1 base & consensus oracle (complete)

1. **Ship the 24.1 line properly.** Guix reproducible builds (issue #62)
   plus cross-platform release bundles (Linux, macOS, Windows — PR #119)
   publishing unsigned binaries and GPG-signed `SHA256SUMS` (key in
   `SECURITY.md`). Gate: green CI on `main` + verifiable release
   artifacts. (Status, 1 Jan 2027: **gate passed.** Mastercoin Core
   `v24.1.0rc1` is published with Linux, macOS and Windows bundles and
   a GPG-signed `SHA256SUMS` under the maintainer's release key
   (`antonyvo@mastercoin.org`, fingerprint in `SECURITY.md`). Issue
   #448 is closed.)
2. **Stage 0 mainnet replay proof.** Mainnet replay of `main`
   capturing `omni_getcurrentconsensushash` checkpoints as the authoritative
   consensus oracle against v0.12.0.1. Gate: replay reaches tip;
   consensus hashes published with the release notes. (Status,
   1 Jan 2027: **gate passed.** A clean replay of the release build
   reached the tip (block 982,194) on 1 Jan 2027 with zero mismatches,
   and the checkpoint table is published in the `v24.1.0rc1` release
   notes: the hashes at 562,708 and 982,029 match Omni Core v0.12.0.1
   exactly, and at block 980,413 the replay reproduces this tree's
   consensus hash; the differing value reported from a reference
   v0.12.0.1 node is recorded in the notes beside it. Two consensus
   fixes that rode in the replay build as candidates (PRs #1061 and
   #1062) are not in rc1; they are tracked under the `24.1 rc2`
   milestone.)

*(Note: `port/core-v32.1`, whose Stage 1 CMake baseline landed at
`de927bbe`, is tracked as a secondary C++ maintenance line rather than a
Phase 0 release gate. Once the Stage 0 consensus-hash oracle lands, the
standalone Rust L1 indexer in Phase 5 is the primary exit from the
perpetual Bitcoin Core fork tax.)*

## Phase 1 — Retire the dead-feature overhang (complete)

3. **Sentinel cleanup & formal disposition registry — DONE.** PR #13
   replaced the block-999999 placeholders with `NEVER_ACTIVATED_BLOCK`
   (`INT_MAX`) on `maintained`. PR #124 established the enforced
   disposition registry in
   `contrib/mastercoin/tools/feature_gate_inventory.py --check
   doc/mastercoin/FEATURE-GATES.md` covering all 35 gates in
   `src/omnicore/rules.{h,cpp}` (20 active, 13 planned, 2 retired,
   0 undecided/unparsed; F-1 parser fix implemented so brace-initialized
   `PEGGED_FEATURE_BLOCK` and `PRIVATE_TRANSFER_FEATURE_BLOCK` are
   parsed and any missing `FEATURE_*` gate fails closed).
   `FEATURE_SAVINGS`, `FEATURE_RATELIMIT` and `FEATURE_VOTING` are
   spec-only and carry no gate constant yet:
   - **Retired (2):** `FEATURE_BETTING` (`MSC_BET_BLOCK`, ID 3 —
     abandoned 2014 stub) and `FEATURE_FEES` (`FEES_FEATURE_BLOCK`,
     ID 9 — permanently off on mainnet by principle: no trade tax).
     Mainnet `ActivateFeature()` refusal merged in PR #125
     (13 Dec 2026; `#123` closed).
   - **Planned (12):** `AUTHORITY_ROTATION_BLOCK`, `QSB_BLOCK`,
     `QSB_ID_V2_BLOCK`, `WITNESS_V0_BLOCK`, `WITNESS_V1_BLOCK`, `FEATURE_NONFUNGIBLE` (16),
     `FEATURE_NONFUNGIBLE_ISSUER` (18), `FEATURE_NFTS` (20),
     `FEATURE_AMOUNTBOUNDS` (21), `FEATURE_SEND_TO_MANY` (19 — public
     disclosure complete; gated on `FEATURE_AMOUNTBOUNDS` and authority
     rotation), `FEATURE_STOV1` (10), and `FEATURE_FREEZENOTICE` (14).
   - **Corrected Dec 2026:** `FEATURE_FREEDEX` (15) is active on mainnet
     (on-chain feature activation, block 627250) and
     `FEATURE_DELEGATEDISSUANCE` (17) is active on mainnet (on-chain
     feature activation, block 702250); the original inventory listed
     both as planned because `rules.cpp` only holds the pre-activation
     default.
   Gate passed on the generated registry: zero unowned activation
   placeholders remain in it, with the parser gap above named rather
   than hidden.

## Phase 2 — Non-custodial Rust & commerce rails (complete)

Zero consensus changes; all components are `std`-only Rust crates under
`rust/crates/` hardened by independent adversarial QA (PR #113) and
verified end-to-end against live `omnicored -regtest` via
`contrib/mastercoin/tools/regtest_rust_e2e.py` (9/9 stages):

4. **Hardened RPC/ZMQ proxy — DONE (`mastercoin-proxy`).** Implements
   `doc/mastercoin/OMNILAB-EVAL.md` §2(a): constant-time client auth,
   exact JSON-RPC allowlist, canonical JSON-RPC re-encoding, rate
   limits, connection caps, and zero-retry broadcast validation.
5. **Offline Class C tx builder & fee sizing — DONE (`mastercoin-wire`,
   `mastercoin-tx`).** Implements `OMNILAB-EVAL.md` §2(b): payload
   codec with golden-vector parity against `create_payload_tests.cpp`
   and `script_dust_tests.cpp`, P2PKH + P2SH-SegWit (`3...`) offline
   signing, Class C vsize modeling, and `--fee-utxo` sponsored sends.
6. **Commerce, issuer & desktop UX rails — DONE (`mastercoin-escrow`,
   `mastercoin-sponsor`, `mastercoin-issuer`, `mastercoin-desktop`,
   `Mastercoin-Qt` Shielded/Commerce tabs).** Non-custodial 2-of-3
   escrow with dispute splits, 2-phase gasless fee sponsorship + live
   128-bit MetaDEx quote/swap relay, managed-property issuer CLI &
   compliance reporting, standalone desktop shell, and Qt UI tabs.
7. **Fuzzing & continuous adversarial QA — DONE (ongoing).** Omni
   libFuzzer targets (`src/test/fuzz/omni_{payload,script,parse_tx}.cpp`),
   seed corpus generator (`contrib/mastercoin/tools/gen_omni_fuzz_corpus.py`),
   and C++ parser/fuzz hardening (PR #117).

## Phase 3 — L1 protocol upgrades & whitepaper completion (in progress)

Every mainnet L1 consensus change ships behind a `NEVER_ACTIVATED_BLOCK`
gate on its own feature branch, verified against the Stage 0 consensus
oracle, and never activates on mainnet without a separate, explicit
maintainer height decision. Activation sequence:

8. **Steward authority rotation & `FEATURE_AMOUNTBOUNDS` (prerequisite).**
   Replace the placeholder steward multisigs and schedule
   `AUTHORITY_ROTATION_BLOCK` (`doc/mastercoin/authority-rotation.md`),
   then activate `FEATURE_AMOUNTBOUNDS` (ID 21) to close signed 64-bit
   range hazards in DEx sell offers and Send-to-Many prior to new L1
   feature activations. (Status, 18 Dec 2026: not yet executed — the
   rotation and the activation remain open, and Send-to-Many waits
   behind both.) (Update, 1 Jan 2027: the maintainer has proposed
   deprecating the legacy feature-activation multisig outright in
   favour of height-gated activation set in code by a maintainer
   change; the proposal is under discussion with the upstream
   maintainer and the org's historical keyholders, and this item is
   being reshaped by that discussion. The Send-To-Owners fee removal
   decided on 30 Dec 2026 (see the dedicated section above) rides on
   the same activation path once it settles.)
9. **Quantum-Safe Bitcoin (QSB) spend authorization (issues #41, #65).**
   Core QSB recognition, Bech32 addressing (`qs1`/`qst1`/`qsrt1`), and
   wallet/pregen/RPC tooling are landed on `main` (PRs #108, #110),
   full-script `QSBHash` security hardening landed in PR #97,
   Mastercoin-Qt QSB extensions (2-helper spends with fail-closed Class C
   sender handling) merged 13 Dec 2026 (PR #143), durable encrypted
   `wallet.dat` persistence for QSB key material merged in PR #150,
   the standalone `mastercoin-pqsb` crate is on `main`, and the
   pre-mainnet security & consensus audit remediation (issue #118) is
   closed; `QSB_BLOCK` remains `NEVER_ACTIVATED_BLOCK` on mainnet.
   Gate: execute the first on-chain QSB milestone (#65). A gated Class C
   sender rule is a separate open proposal (issue #162), deliberately
   not part of this gate.
10. **L1 fee friction & approved feature activations.**
    - Native SegWit (`WITNESS_V0_BLOCK`), Taproot (`WITNESS_V1_BLOCK`),
      and 3× dust multiplier review to cut L1 lockup and vsize costs.
    - Approved feature activations behind dated heights: NFTs
      (`FEATURE_NONFUNGIBLE` [16], `FEATURE_NONFUNGIBLE_ISSUER` [18],
      `FEATURE_NFTS` [20]) and Send-to-Many (`FEATURE_SEND_TO_MANY` [19],
      gated on `FEATURE_AMOUNTBOUNDS`).
11. **Whitepaper completions.** Whitepaper gap audit published in
    `doc/mastercoin/WHITEPAPER-AUDIT.md` (3 exists / 2 partial / 5
    missing). Active design & implementation tracks:
    - **Protocol-level pegged currencies (`FEATURE_PEGGED`, issue #38,
      PR #79, merged 15 Dec 2026; gated):** reserve accounting, 128-bit math, Types 57–62,
      epoch settlement, and RPCs.
    - **Reversible sends & rate-limited addresses (PR #95, specs merged
      13 Dec 2026; not yet implemented):**
      L1 guardian-reversible savings and rate-limited wallet safety.
      Implementation is currently parked.
    - **Cross-property STO v1 (`FEATURE_STOV1` [10]), freeze notice
      (`FEATURE_FREEZENOTICE` [14]).** (FreeDEx, `FEATURE_FREEDEX` [15], is
      already active on mainnet since block 627250.)

## Phase 4 — Shielded federation & privacy assurance (core built — audit & pilot remaining)

12. **Private, cheap L2 circulation (`mastercoin-shielded`).** Peg in
    via an ordinary Omni send (`shield`), circulate off-chain with hidden
    sender, receiver, amount, and asset graph (Triptych ring proofs +
    64-bit Bulletproofs + ML-KEM-768/X25519 hybrid PQ envelopes +
    programmable, revocable, time-boxed disclosure rules superseding
    static view keys), and peg out (`unshield`) while anchoring 48-byte
    pool-bound state roots and Guix-backed operator attestation receipts
    on Bitcoin L1 (`PRIVACY-FOUNDATION.md` §2.4, issue #307). Force-exit
    is a named invariant with its limit stated plainly: pre-signed
    `nLockTime` exits cover un-admitted peg-ins only and degrade after
    the first in-pool transfer (mitigated by operator deposit sweeps
    before refund maturity). `OMNILAB-EVAL.md` §1 rejected OmniBOLT
    (frozen LND v0.14.2); the shielded federation pool is the shipped
    architecture.
    - **Built on `main`:** `ShieldedPoolServer`, `ShieldedWalletServer`,
      2-of-3 operator quorum, encrypted wallet store, SOCKS5/Tor
      transport, shuffled epoch batching, recency-weighted decoy
      sampling, peg-out decorrelation, L1 bridge watcher, adversarial
      fuzz harness (PRs #101, #104, #112, #115), reorg reserve rollback
      (PR #795), Audit Wave 1B hardening (PR #815), and post-merge
      shielded/daemon/crypto security waves (PRs #855, #860, #875). For
      the approved consensus-enforced STARK pool direction,
      `mastercoin-stark`, `mastercoin-ledger-core`,
      `mastercoin-consensus-ffi`, and `mastercoin-private-sender` are
      landed on `main` (double-gated OFF via `NEVER_ACTIVATED_BLOCK` on
      mainnet), with recursive STARK batching (`P3B2`/`P3I3`/`P3U3`) and
      zero-fee sequencing (`mastercoin-batcher`) in review (PRs
      #821–#853).
    - **Remaining gate:** complete Audit Wave 2 + external/adversarial
      cryptography & operator security audit
      (`doc/mastercoin/PRIVACY-HARDENING-AUDIT.md`) and live
      testnet/signet pilot (issues #307, #751) before any real-funds use.

## Phase 5 — Real economy & L1 independence (in progress)

13. **First private stablecoin issuer pilot.** `mastercoin-issuer`
    (managed issuance, mint/revoke, freeze/unfreeze, compliance
    reporting; hardened in PRs #856, #858) and `mastercoin-proxy` are
    built and regtest-verified.
    The pilot thesis: pair Mastercoin's decade-live managed-property L1
    with the Phase 4 shielded layer so retail users get default privacy
    while the issuer's compliance desk uses programmable, time-boxed
    disclosure rules (issue #307), settled on Bitcoin. Gate: one live
    issuer pilot.
14. **DEX, trustless multi-chain atomic swaps, unified wallets & zero-tollman perps (issues #30, #779, #806, #816).**
    - **(a) MetaDEx UX, Easy Exchange & opt-in MSC badges:** live
      128-bit quote simulator, gasless Type 25 swap flow
      (`mastercoin-sponsor` + `mastercoin-desktop`), universal payment
      URIs (PRs #787, #794), the privacy-preserving Easy Exchange engine
      (PR #797), and opt-in tiered MSC ownership badges + signed private
      L2 forum primitives (`mastercoin-badge`, PR #845; blind E2EE relay
      server in PR #882) are shipped on `main`.
    - **(b) Trustless atomic swaps (`mastercoin-swap`):**
      BTC/MSC ↔ XMR cross-curve DLEQ, Taproot/P2WSH adaptor scripts,
      hardened 128-round CT proofs, and Monero RPC integration are
      shipped on `main` (issue #30 closed; audit in
      `doc/mastercoin/M8-SECURITY-AUDIT.md`), alongside Watchtower,
      Pay-by-Intent, Stealth Route, Lightning BOLT-11 submarine swaps
      (PR #801), Legacy UTXO HTLC legs (PR #802), and the multi-chain
      expansion (issue #779): `EvmAdapter` + `MastercoinXmrEvmSwap.sol`
      (PR #780), `SolanaAdapter` (PR #838), `Clearinghouse` RFQ engine
      (PR #833), and Tor E2EE `PrivateLink` (PR #847). Direct 1-hop
      BTC ↔ Arbitrum USDT swaps (PR #885), live BTC ↔ XMR CLI/Desktop
      bridge (PR #879), and Universal `UtxoAdapter` for BTC/LTC/DOGE
      (PR #890) are in review.
    - **(c) Unified wallet suite (issue #806):** shipped and hardened on
      `main`: universal wallet importer (`mastercoin-wire::wallet_import`,
      PR #843), `mastercoin-wasm` + Offline Web Wallet PWA (PRs #814,
      #852, #859), Chrome/Brave/Edge MV3 Extension (PR #870), native
      Android/iOS Keychain/Keystore Flutter bridge (`mastercoin-mobile-ffi`,
      PR #876), authenticated Desktop shell (`mastercoin-desktop`, PRs
      #814, #869, #877), `mastercoin-wire` hardening (PR #871), and
      `mastercoin-mcp` stdio server (PR #848).
    - **(d) Zero-tollman perpetuals & external venue routes (issue #816):**
      `mastercoin-hyperliquid` zero-tollman (`0` builder fee) order &
      private-funding planner (PR #817, hardened in PR #852) and
      `mastercoin-perps` Phase 2A matching engine (`protocol_fee_bps == 0`,
      PRs #850, #862) + Phase 2B BIP-340 oracle quorum & loopback HTTP
      server (PR #883) are shipped on `main`; Phase 2C Maxwell
      Merkle-Sum solvency tree + 76-byte `MCPP1` Bitcoin L1 checkpoint &
      unilateral force-exit (PR #888) and MCP Perps tools (PR #892) are
      in review. Live production external-venue routing stays gated
      behind Steps 13 and 14(b) so no bridged venue locks the
      architecture by sunk cost.
15. **Standalone Rust L1 indexer & Ductor L1 anchoring (retiring the C++ Bitcoin Core fork tax).**
    `mastercoin-indexer` is built on `main` with its differential
    verification harness (issue #449 closed), plus Ductor RFC 9162
    inclusion verification, `DCAN` Bitcoin L1 anchor codec/CLI, and
    `ductor_witness` receipt-batch v1 indexing (PRs #836, #840, #842,
    hardened in PR #852). Once the Stage 0 `omni_getcurrentconsensushash`
    mainnet oracle is published (issue #425), verify the standalone
    `std`-only Rust Omni indexer block-for-block against unmodified
    upstream `bitcoind` via RPC/ZMQ.

## Rust-first architecture policy (adopted 11 Dec 2026)

- **L1 consensus anchor stays C++ through Stage 0 & Phase 3:**
  `src/omnicore/` remains the reference L1 engine while 24.1 ships and
  Stage 0 mainnet replay completes.
- **All new Mastercoin layers are `std`-only Rust:** Zero external
  `crates.io` dependencies across the core wallet and protocol crates in
  the 21-crate workspace under `rust/crates/` (`mastercoin-badge`,
  `mastercoin-consensus-ffi`, `mastercoin-desktop`, `mastercoin-escrow`,
  `mastercoin-hyperliquid`, `mastercoin-indexer`, `mastercoin-issuer`,
  `mastercoin-ledger-core`, `mastercoin-mcp`, `mastercoin-mobile-ffi`,
  `mastercoin-perps`, `mastercoin-pqsb`, `mastercoin-private-sender`,
  `mastercoin-proxy`, `mastercoin-shielded`, `mastercoin-sponsor`,
  `mastercoin-stark` [isolated Plonky3 STARK engine], `mastercoin-swap`,
  `mastercoin-tx`, `mastercoin-wasm`, `mastercoin-wire`) plus
  `contrib/mastercoin/poc-rs/` (enforced in CI by
  `contrib/mastercoin/tools/skeptic_verify.py`).

## Standing gates

- Aligned with `AGENTS.md` and `CONTRIBUTING.md`: nothing merges to
  `main` without verification on its current head.
- `rust/`, `contrib/`, docs, and test PRs merge on green CI +
  independent fresh-context adversarial QA (rebasing onto
  `origin/main` if concurrent PRs touched the same crate).
- Any PR touching `src/`, consensus, or CI/release configuration waits
  for explicit maintainer review and approval (`@voantony`).
- Consensus-touching work lives on feature branches behind
  `NEVER_ACTIVATED_BLOCK` until a separate, explicit activation decision.
