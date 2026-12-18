# The Monero leg: XMR in and out of Bitcoin through the Mastercoin layer (design scope)

**DESIGN SCOPE — not built, not activated, not audited.** No code is
authorised by this document. It scopes what is buildable at the
XMR<->BTC boundary under the constraints below, what is not, and in
what order. It changes no existing design document and no consensus
behaviour. Any new transaction type or pool rule a later design needs
would sit behind a feature gate parked at `NEVER_ACTIVATED_BLOCK`
until a maintainer sets a height in a separate change. QA owner for
any later implementation: Muse (per `AGENTS.md`, consensus-touching
and cryptographic changes need two independent verdicts).

**Framing.** The flagship use (maintainer direction, 17 Dec 2026) is
giving Monero a way to exit into BTC and vice versa at minimal
transaction fee, through the Mastercoin layer — shielded pool plus
batched settlement (issue #381,
[BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md)). Issue #306 (the
shielded exit: quorum-death / force-exit for circulated balances) is
being solved in parallel. This document scopes the other half: the
XMR leg itself — the seam where native XMR on the Monero chain
becomes value inside the layer, and back.

**Hard constraints (not negotiable in any candidate).**

1. **Non-custodial end to end.** Nobody holds anyone else's XMR or
   BTC at any point. "Nobody" includes threshold quorums, bridge
   vaults, pool operators acting beyond their already-disclosed pool
   role, and this project. A construction where a quorum *could* move
   the coins is custody for the purposes of this document, however
   many parties share the key.
2. **No fee-charging relay or intermediary service.** Network
   (miner) fees and market spreads quoted by a counterparty trading
   its own inventory exist; a protocol toll, a relay that must be
   paid to pass, and a service that must be live and paid for other
   people's swaps to settle do not. (FinCEN boundary, stated as a
   design constraint, not legal advice: open-source, non-custodial
   protocol code and specifications only.)
3. **Public sources only.** Every construction below is from the
   public literature or from code and documents in this repository.
   No private designs, no material shared in confidence. §10 lists
   what was read and what could not be verified.
4. **Claim discipline.** Each candidate states what it *proves*
   (under named cryptographic and liveness assumptions) and what it
   *merely assumes*. No Monero-grade fungibility claim is made for
   the BTC side. No trustlessness claim is made that the
   construction does not earn. Where this repository already
   contains prototype code, "exists in the tree" is never upgraded
   to "safe on mainnet" — see §1.3.

## 0. Short answer

One candidate family survives the constraints today: **pairwise
adaptor-signature atomic swaps** between XMR and a Bitcoin-side leg,
in two forms — against plain BTC (Candidate A) and against a
shielded note inside the pool (Candidate B). Everything that pools
XMR itself behind a shared key, a vault, or an issuer — threshold
AMMs, wrapped-XMR bridges, federation-minted XMR properties — fails
constraint 1 at a custody point this document names, and is
**REFUTED** as the layer seam however useful it may be elsewhere.

The honest shape of the flagship route is therefore narrower than
"XMR flows through the pool at batched-settlement prices":

- The **seam itself is one trade at a time.** Monero has no script,
  no HTLC, and no way to net many strangers' XMR obligations
  without someone holding the float. Batching (§5, Candidate C) can
  amortise the *Bitcoin-side* anchor and can net *inside* the
  layer, but it cannot batch away the per-trade XMR lock, the
  per-trade liveness duty, or the maker's per-trade capital lock.
  Any document quoting the 0.154 vB Shape A headline from
  [BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) §1.3 as the cost of
  an XMR entry is misquoting it: that figure is the commitment
  share of an already-in-layer transfer and excludes every cost
  this document is about.
- **Fees at the seam are dominated by spread and by two chains'
  network fees, not by the layer.** A happy-path pairwise swap is
  two Bitcoin transactions plus two Monero transactions (§3.4),
  before any shield/unshield. The layer can make the *middle* of
  the journey (in-pool holding and transfer) cheap and private; it
  cannot make the border crossing itself batched-cheap without
  custody. "Minimal transaction fee" is achievable only in the
  sense of *no toll on top of network fees plus a competitive
  spread* — and the spread in year one will not be competitive,
  for the liquidity reasons in §7.
- **#306 bounds everything.** Until the shielded exit survives
  review, a position that entered from XMR into the federation pool
  inherits that pool's disclosed limit: circulated balances rely on
  the 2-of-3 quorum ([PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md)
  §2.4.4). An XMR entry that is non-custodial *at the seam* can
  still land in custody *inside the layer* if it lands in the
  federation pool. The seam design must therefore target the
  consensus pool ([SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md))
  for any mainnet claim, and treat federation-pool composition as
  signet/prototype only — the same status those documents already
  assign it.

**Verdicts in one table** (reasoning in §3–§6, build order in §9):

| Candidate | Verdict |
|---|---|
| A. Pairwise XMR<->BTC adaptor-signature atomic swap (plain BTC leg) | **ADOPT** as the seam primitive and the fallback route |
| B. Layer-mediated XMR<->shielded-note atomic swap with a non-custodial market maker | **ADOPT** as the layer design track, *conditional* on the consensus pool; on the federation pool it is prototype-only and its non-custodial claim does not hold |
| C. Batched/pooled settlement at the seam | **DEFER** true netting; **ADOPT** only the two honest sub-forms (coordination batching, in-layer netting) — pooled-XMR netting is REFUTED |
| D. Threshold-vault AMM / wrapped-XMR bridge (Serai/THORChain/wXMR class) | **REFUTE** — threshold custody of XMR and BTC |
| E. 2-of-3 multisig escrow with arbitrator (Haveno/Bisq class) as the layer seam | **REFUTE** as the layer seam (not atomic, not composable, arbitrator freeze) |
| F. Overcollateralised synthetic / oracle-priced XMR property ("ferry" class) | **DEFER** — missing piece is a collateral-and-price design that does not reintroduce custody or a trusted oracle; not the seam |
| G. Lightning-routed BTC leg against XMR (submarine class) | **DEFER** — missing piece is channel-liquidity and watchtower scope; strictly more liveness than A for no trust gain |

One sentence to quote without distortion: **the Monero leg can be
non-custodial, toll-free, and composable with the shielded pool as
a one-at-a-time adaptor-signature swap — and every attempt to make
it pooled, instant, or batched at the border either reintroduces a
custodian of XMR or stops being atomic; the layer's contribution
is a private, cheap middle and an always-open exit, not a cheaper
border.**

## 1. Ground rules for reading this scope

### 1.1 What "the layer" means here

Three different things are called "the pool" in this repository,
and the XMR leg composes differently with each. This document
keeps them separate throughout:

- **Federation pool (exists, signet/prototype-only).** 2-of-3
  operator federation; in-pool transfers are unpublished federation
  state anchored by 48-byte `MSC1` checkpoints; pre-signed
  `nLockTime` refunds cover un-admitted peg-ins only; circulated
  balances rely on the quorum
  ([PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §2.3–§2.4.4).
  Not a mainnet path.
- **Consensus pool (design only).** `SHIELD` / `SHIELDED_TRANSFER` /
  `UNSHIELD` as Mastercoin transaction types verified by every
  node, per-property turnstile, unshield as an ordinary transaction
  needing no operator — the force-exit for native assets by
  construction ([SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md)
  §2–§3). Not built, not activated.
- **Batched settlement (design only, #381).** Epoch batches of
  shielded transfers settled to Bitcoin as a commitment plus
  reconstruct-and-challenge data; Shapes A/B/C as defined in
  [BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) §1.3. Explicitly
  does *not* batch shield/unshield authorisation and does not
  batch or secure any bridge's BTC leg (ibid. §1.2). This document
  applies the same rule to the XMR leg.

"Shielded BTC" in this document means BTC represented *inside* the
pool as a property (`BTC_ASSET_ID = 0` in
`rust/crates/mastercoin-shielded/src/l1_bridge.rs`, surfacing as
`sBTC` in the swap crate). Holding shielded BTC is holding a pool
note, not holding BTC. Converting the note back to actual BTC is a
peg-out with whatever trust that peg carries
([BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) §4.3). The XMR leg
must never be described in language that collapses that
distinction.

### 1.2 What Monero does and does not offer a seam designer

Facts from the public Monero protocol that constrain every
candidate (stated once here, used throughout):

- **No script, no HTLC, no conditional spend.** A Monero output is
  spendable by whoever knows its one-time private spend key. There
  is no "release if secret revealed" output. Every non-custodial
  XMR seam therefore makes *the key itself* the condition: the
  lock output's spend key is split into shares (`s = s_a + s_b`),
  and swap progress on the other chain is arranged to reveal the
  missing share. This is the core trick of the public
  Bitcoin–Monero atomic swap literature (§3.1).
- **Different curve.** Monero spend keys live on edwards25519;
  Bitcoin (including Taproot/BIP-340) lives on secp256k1. Binding
  the same secret across both requires a cross-curve discrete-log
  equality (DLEQ) proof and careful scalar-domain discipline: the
  two group orders differ, so a naive 256-bit secret does not mean
  the same thing on both curves. Published constructions restrict
  the adaptor secret to a range valid on both (this repository's
  DLEQ uses `t in [1, 2^192)`, §1.3) and prove equality in zero
  knowledge before either side funds anything.
- **View keys are how the counterparty verifies the lock.** Because
  amounts and destinations are hidden on-chain (RingCT, stealth
  addresses), the party waiting for XMR cannot verify "the right
  amount arrived at the joint address" from the chain alone. The
  joint address's private view key is shared between the two
  parties for exactly this purpose. Consequence: your swap
  counterparty necessarily learns the lock amount and timing.
  There is no variant of the pairwise construction that hides the
  trade from the person you are trading with.
- **Outputs are locked for 10 blocks** (~20 minutes at Monero's
  2-minute target) before they can be spent, and prudent swap
  parameters wait for those confirmations before proceeding. This
  sets a floor under swap duration that no Bitcoin-side
  optimisation removes.
- **Multisig exists but is not the swap primitive.** Monero
  multisig (used by Haveno-class escrow, §6.2) coordinates
  *co-signing*; it does not provide the secret-revelation linkage
  an atomic swap needs, and its setup is interactive and
  historically fragile. The adaptor-signature construction
  deliberately avoids it, using a single joint key with split
  shares instead.
- **FCMP++ is coming and is not here.** Full-Chain Membership
  Proofs would replace 16-member rings with a proof against the
  whole chain's outputs, with the Carrot addressing upgrade
  alongside. Public status as of Dec 2026: audited components,
  stressnet, no mainnet activation; multisig and hardware-wallet
  support on the new proof system were still listed as unfinished
  in public developer updates. A seam design written today must
  (a) not depend on FCMP++ existing, and (b) name what breaks when
  it lands: the joint-key lock and sweep transactions must be
  re-expressible under the new proof system and addressing, and
  any code that constructs or verifies Monero transactions (as
  opposed to driving `monero-wallet-rpc`) inherits that migration.
  Driving the reference wallet over RPC, as this repository's
  adapter does (§1.3), confines most of the blast radius to
  "upgrade the wallet" — a concrete argument for that boundary.

### 1.3 What already exists in this repository (and what it does not prove)

The tree on `main` already contains `rust/crates/mastercoin-swap`
(issue #30, pair-agnostic atomic swap legs) and swap support in
`rust/crates/mastercoin-shielded`. A scope document that ignored
this would scope the wrong job. What is there, read for this
document:

- A pair-agnostic `SwapLeg` trait and `SwapSession` coordinator
  (`swap_leg.rs`): `lock_address` / `verify_lock` /
  `claim_with_secret` / `extract_secret_from_claim` /
  `build_refund`, with settlement ordered leg-A-claim →
  extract → leg-B-claim.
- A Bitcoin Taproot leg (`taproot_leg.rs`, `secp340.rs`): BIP-340
  Schnorr adaptor signatures (parity-aware), P2TR key-path claim,
  CSV tapscript refund.
- A Monero leg (`monero_leg.rs`): zero-dependency
  `monero-wallet-rpc` JSON-RPC client, joint-address derivation
  (`S_lock = S_a + T_ed`), spend-key combination
  `(x_a + t) mod L` with public-key verification before any sweep,
  `generate_from_keys` + `refresh` + `sweep_all` claim path.
  Correctly, `extract_secret_from_claim` on the Monero leg *fails*:
  RingCT claims reveal nothing on-chain; extraction happens on
  the adaptor leg.
- A cross-curve DLEQ module (`dleq.rs`): `Mastercoin:CrossCurveDLEQ:v2`
  proving one 192-bit secret against both `t·G_secp` and `t·G_ed`,
  with small-order edwards25519 rejection and constant-time secret
  multiplications.
- A shielded-pool leg (`shielded_leg.rs` plus `swap_lock` in
  `mastercoin-shielded`): the maker's note is locked via
  `ShieldedAdaptorLockM2` (nullifier reservation in the pool WAL,
  `AdaptorBalancePreSig` over the M2 balance proof); the taker
  independently re-verifies Triptych/Bulletproof/surjection proofs
  and decrypts its own output envelope to check `(asset_id,
  amount)` before funding the counter-leg; claim and refund occupy
  disjoint epoch windows (`epoch < refund_epoch` vs
  `epoch >= refund_epoch`). Pairings include shielded<->XMR with
  cross-curve enforcement (`expected_t_ed`).
- An in-pool shielded<->shielded atomic DEX path (single M2
  transfer, both assets, §3.3 of
  [PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md)) — relevant
  because it is the *only* fully atomic, fully private exchange in
  the system, and it works precisely because both legs are notes
  in the same pool. The XMR seam can never have this form; XMR is
  not a note.

**What this proves.** The leg-level cryptography and state
machines for Candidates A and B are implemented and unit-tested
in-tree (adaptor sign/verify/extract on both parities, DLEQ,
key-combination wraparound mod `L`, RPC parsing against realistic
`monero-wallet-rpc` payloads, coordinator ordering). The design
question is therefore *not* "can an adaptor swap be expressed
against the pool?" — it can, and has been.

**What it does not prove.** (i) Mainnet safety: default networks
in tests are stagenet/signet; nothing here is an audit. Hand-rolled
cross-curve DLEQ and hand-rolled adaptor signatures are exactly
the class of cryptography `AGENTS.md` reserves for two-verdict QA
and outside audit. (ii) Liveness under adversarial conditions:
the coordinator is a library state machine, not a deployed maker
that has survived fee spikes, reorgs, stuck Monero locks, or
griefing at scale. (iii) Non-custodial composition: the shielded
leg talks HTTP to `ShieldedPoolServer` — the federation pool —
so a shielded<->XMR swap executed today settles its shielded side
under federation custody for circulated balances, whatever the
swap cryptography proves (§4.5). (iv) Liquidity: code that *can*
quote is not a maker who *does*. §7 treats deployed liquidity as
zero until someone runs a maker with real inventory.

The scope below therefore treats the in-tree swap crate as the
*starting point to be designed around and audited*, not as a
finished leg. "ADOPT" verdicts in §9 mean "scope this as the
design track", never "ship this".

## 2. Analysis template (same for every candidate)

Each candidate in §3–§6 is analysed under the same five heads, so
verdicts compare like with like:

1. **Mechanics** — the steps, in order, including who signs what
   before anyone funds anything. A candidate whose safety depends
   on a step ordering says so here.
2. **Who must be live** — every party (including the user's own
   wallet) that must act inside a deadline, and what happens if
   it does not. Atomic swaps replace counterparty trust with
   *liveness duties*; a scope that hides this is dishonest.
3. **Steal / freeze / censor** — what can be stolen (taken against
   the owner's intent), frozen (made unspendable without being
   taken), or censored (prevented from settling), and by whom:
   counterparty, pool operator, maker, miner/validator set,
   threshold quorum, arbitrator, network observer. Griefing
   (locking the other side's capital at low cost to yourself) is
   recorded under freeze.
4. **Fee shape** — the complete list of on-chain transactions in
   happy path and abort path, on both chains, plus spread. Bitcoin
   vB figures are from this repository's model
   ([FEES.md](../FEES.md)); Monero network fees are small,
   variable, and paid in XMR — quoted here only as "one standard
   Monero transaction fee" per transaction, because picking a
   piconero number would invent precision this document does not
   have. Anything marked *estimate* is an even-split accounting
   figure, not a second miner fee.
5. **Privacy leakage at the seam** — what a chain observer, the
   counterparty, a pool operator, and a network observer each
   learn. The standing rule from
   [PRIVACY-EDGE-CORRELATION.md](../PRIVACY-EDGE-CORRELATION.md)
   applies unchanged: the border exists, buckets and windows
   shrink join keys, and nothing here claims the border away.

Two directions are always distinguished. **Entry** means the user
starts with native XMR and ends with value in the layer (ultimately
a shielded note). **Exit** means the user starts in the layer and
ends with native XMR. Because the adaptor construction is
role-asymmetric (the BTC-locker and the XMR-locker have different
obligations and timeouts), entry and exit are *different trades
against differently-inventoried makers*, not one protocol run
backwards. §7 returns to what that does to liquidity.

## 3. Candidate A — pairwise adaptor-signature atomic swap, plain BTC leg

This is the public-literature construction: Gugger's
Bitcoin–Monero cross-chain atomic swap (IACR ePrint 2020/1126),
implemented by COMIT as `xmr-btc-swap` and continued as eigenwallet
(formerly UnstoppableSwap), implemented in parallel by the
Farcaster project, and also present in BasicSwap. It is the only
XMR<->BTC construction with mainnet usage history that satisfies
constraints 1–2. The layer's role in Candidate A is *adjacent*:
the swap trades native BTC for native XMR, and shielding (entry)
or unshielding (exit) happens as a separate layer step before or
after. Candidate B (§4) is what changes when the Bitcoin-side leg
*is* a shielded note.

### 3.1 Mechanics

Roles (public implementations' terminology): the **maker** runs an
always-on automated swap backend, publishes a price with minimum
and maximum amounts via a rendezvous/discovery network, and holds
inventory on the side being bought. The **taker** accepts a quote
and initiates. The widely deployed direction is taker-pays-BTC,
maker-pays-XMR; the opposite direction requires a maker
inventoried the other way (§7.2). Steps for taker-pays-BTC
(equivalently: user exits BTC into XMR; read with roles swapped
for entry):

0. **Setup, before funding.** Both sides generate per-swap key
   shares on both curves and exchange public keys plus cross-curve
   DLEQ proofs that each party's secp256k1 and edwards25519 public
   keys correspond to the same secret. They jointly derive: the
   Bitcoin lock output (2-of-2 in the legacy script form; a Taproot
   key-path adaptor lock with a CSV refund leaf in this
   repository's form); the Monero joint address whose spend key is
   `s = s_maker + s_taker` and whose private view key both parties
   hold; and pre-signed Bitcoin cancel/refund/punish transactions
   with their timelocks. Anything not verified at this stage —
   DLEQ, adaptor pre-signature validity, refund path — cannot be
   fixed after funding.
1. **Taker locks BTC.** One Bitcoin transaction into the lock
   output. Both sides wait for confirmations.
2. **Maker locks XMR.** One Monero transaction to the joint
   address. The taker verifies amount and arrival with the shared
   view key and waits for the 10-block unlock / agreed
   confirmation depth.
3. **Maker redeems BTC, revealing its share.** The taker has
   provided an adaptor (pre-)signature on the Bitcoin redeem
   transaction, encrypted under the maker's share. The maker
   completes it with that share and broadcasts. Completion
   *publishes* the share: anyone holding the pre-signature (the
   taker) can extract it by subtraction.
4. **Taker sweeps XMR.** With both shares the taker computes the
   full Monero spend key, restores a wallet from `(spend key,
   view key)`, and sweeps to its own address. In this repository:
   `combine_monero_spend_keys` → verify derived public key equals
   `lock_spend_pk` → `generate_from_keys` → `refresh` →
   `sweep_all`. The verification-before-sweep step is mandatory:
   a taker who sweeps with a wrong derived key has a wallet bug,
   not a protocol excuse.

Abort paths (all pre-signed in step 0; block counts below are the
public eigenwallet mainnet parameters as documented by operators
in late 2026 — *parameters, not protocol constants*; any Mastercoin
profile must choose and publish its own):

- **Cancel** (~24 Bitcoin blocks after the BTC lock confirms,
  ~4 hours; some builds use ~30 confirmations, ~5 hours). If the
  maker never locks XMR or never redeems, either party publishes
  the cancel transaction, moving BTC into a second-stage contract.
- **Refund.** After cancel, the taker publishes the refund
  transaction and recovers BTC. Publishing the refund adaptor
  signature reveals the *taker's* share, which lets the maker
  recover the locked XMR. The swap unwinds on both chains.
- **Punish** (~144 blocks after cancel confirms, ~24 hours). If a
  cancelled swap is not refunded in that window, the maker may
  claim the BTC. This path exists to stop a taker from cancelling
  and then holding the maker's XMR hostage indefinitely; it also
  means a taker who cancels and then goes offline for a day can
  lose the BTC outright. Both facts must appear in any user-facing
  text, in that order of prominence reversed: the loss case first.

A swap therefore has five reachable endings — happy redeem,
cancel+refund, cancel+punish, early abort before either lock, and
stuck-requiring-manual-recovery (e.g. fee-spike-stalled Bitcoin
transactions needing fee-bumping inside a timelock window). A
design that only specifies the first two has not specified the
swap.

**What this proves.** Under the discrete-log assumptions on both
curves, correct DLEQ and adaptor-signature verification, and both
parties (or their delegates) meeting the liveness duties in §3.2:
either both sides receive the counter-asset, or both recover
their own. No third party ever holds a key that can move either
lock alone.

**What it merely assumes.** That the 192-bit (or equivalent)
secret-domain restriction and its DLEQ proof are implemented
correctly — the two group orders differ, and a secret sampled
uniformly mod one order is biased or invalid mod the other; that
pre-signed transactions remain valid and minable at abort time
(fee estimation at setup time is a guess about a fee market hours
later); that neither chain reorgs past the agreed confirmation
depths between lock and redeem; and that the rendezvous/discovery
layer, which is *outside* the atomicity proof, does not misdirect
the taker to a maker running different parameters than displayed.
Price is assumed, never proved: atomicity guarantees *the quoted
amounts or refund*, not that the quote was fair.

### 3.2 Who must be live

- **Maker backend: continuously**, from quote to settlement or
  abort — it must watch both chains, lock XMR promptly, redeem
  before the cancel timelock, and recover XMR after a refund. This
  is a server duty, and it is why makers, not occasional sellers,
  provide this market (§7).
- **Taker wallet: at four moments** — funding, verifying the XMR
  lock, sweeping after redeem (no hard deadline once both shares
  are known, but the joint output should be swept promptly: the
  maker also knows one share and the view key, and good hygiene
  does not leave value in a two-party-derived wallet), and — the
  load-bearing one — *publishing the refund inside the
  cancel→punish window if the swap aborts*. A phone that is off
  for a weekend can forfeit the trade. Watchtower-style delegation
  (handing a third party the pre-signed cancel/refund transactions
  to broadcast) is possible in principle because those
  transactions are pre-signed and reveal nothing spendable beyond
  their intended effect — but no such delegation protocol is
  specified in the public implementations read for this document,
  and scoping one is future design work, not an assumption.
- **Both chains' miners**, in the weak sense that abort
  transactions must confirm inside their windows. A fee spike that
  prices out a pre-signed refund is a liveness failure with a
  principal-loss consequence on the punish path; pre-signing with
  CPFP/RBF provisions and fee headroom is a required design
  parameter, not an optimisation.

Typical happy-path wall-clock from public operator documentation:
~30–90 minutes, dominated by one Bitcoin confirmation plus ten
Monero confirmations. Nothing in Candidate A is instant, and
nothing can make it instant without trusting an unconfirmed lock.

### 3.3 Steal / freeze / censor

| Threat | By whom | Result |
|---|---|---|
| Steal BTC or XMR outright | Counterparty | **Prevented** by the construction, *if* DLEQ/adaptor verification in step 0 was done and liveness duties are met. Neither side can move the other's lock alone. |
| Steal by liveness failure | Protocol rule (punish path), exploited by counterparty patience | **Possible.** A taker who misses the refund window loses BTC to the maker. This is the construction working as specified; user-facing copy must call it loss, not "expiry". |
| Freeze by griefing / free option | Either party, asymmetrically | **Possible and cheap.** Once both locks are in, the party who decides whether to complete holds a free American-style option for the duration of the timelock window: complete if price moved favourably, let it lapse otherwise. The other side's capital is locked meanwhile. Public maker ecosystems mitigate with short quote windows, spreads that price the option, and (in eigenwallet) anti-spam deposits; none *removes* the option, because Monero has no timelock to symmetrise the duties. §4.4 bounds this for the layer-mediated form. |
| Freeze by abort-and-vanish | Counterparty | Capital locked until cancel/refund timelocks mature (hours to ~a day). No principal loss if the honest side is live; real opportunity cost regardless. |
| Censor a specific swap | Maker (refuse quote / refuse to lock) | Possible at zero protocol cost. Recourse is a different maker, if one exists — in year one, often none (§7). |
| Censor aborts into loss | Bitcoin miners (or fee market) | A cancel/refund transaction censored or priced out past the punish deadline converts a refund into a loss. Requires sustained censorship of specific transactions, but the window is ~a day, not a block. Monero-side censorship delays the sweep, not principal, once both shares are known. |
| Steal via implementation bug | Either party exploiting DLEQ, scalar-range, small-order-point, or pre-signature flaws | **The realistic theft vector.** Cross-curve proofs and adaptor signatures over two curves with different orders are unforgiving: a DLEQ that fails to bind context, accepts a small-order edwards25519 point, or samples the secret outside the jointly-valid range can let one side claim both legs. This is why §9 puts audit and cross-implementation test vectors *before* any mainnet maker. |

No pool operator appears in Candidate A's table. That is its chief
virtue as the fallback route: its failure modes are between the two
traders and the two chains, and it keeps working — as a plain
XMR<->BTC trade — even if every Mastercoin operator halts.

### 3.4 Fee shape

Happy path, per swap (Bitcoin vB from [FEES.md](../FEES.md) plain
1-in-2-out rows; the lock/redeem scripts are swap-shaped and will
differ in detail — figures are *estimates* for scale, to be
replaced by measured sizes from the chosen profile):

| Transaction | Chain | Paid by | Scale |
|---|---|---|---|
| BTC lock | Bitcoin | Taker | ~141–154 vB class (P2WPKH/P2TR 1-in-2-out) |
| XMR lock | Monero | Maker | 1 standard Monero tx fee |
| BTC redeem | Bitcoin | Maker | ~141–154 vB class |
| XMR sweep | Monero | Taker | 1 standard Monero tx fee |

At 10 sat/vB the two Bitcoin transactions total roughly
2,800–3,100 sat (*estimate*); at 50 sat/vB, roughly 14,000–15,500
sat. The abort path replaces redeem+sweep timing with cancel +
refund (+ maker XMR recovery): up to **four** Bitcoin transactions
(lock, cancel, refund, and the maker's consolidation) for a trade
that did not happen, with the aborting side's costs largely
unrecoverable. On top sits the maker's spread — public guides in
late 2026 report atomic-swap pricing from near-market to ~1% over
on liquid sizes and 1.5–3%+ on small or illiquid ones (*reported,
not measured here*). Below some ticket size, fixed network fees
plus any viable spread exceed any reasonable definition of
"minimal fee"; §7.3 sets the year-one ticket assumption
accordingly. If the BTC obtained is then shielded (entry) or was
unshielded to fund the swap (exit), add one peg transaction
(~172 vB P2WPKH hypothesis; ~400 vB measured in the prototype with
legacy inputs — [BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md)
§1.2). Candidate B exists to remove exactly that extra hop and
its seam (§4).

There is no protocol toll anywhere in this table. Constraint 2 is
satisfied structurally: the maker is a principal trading its own
inventory, not a relay taxing third-party swaps.

### 3.5 Privacy leakage at the seam

- **Chain observer (Bitcoin):** sees the lock and redeem (or
  cancel/refund) transactions in full: amounts, timing, input
  provenance, fee rates. The lock output shape is recognisable to
  an analyst who has seen swap transactions before; public
  commentary is explicit that the Bitcoin side should be
  described as *public evidence that a swap-shaped lock occurred*.
  What the chain does **not** contain is a cross-chain identifier:
  the linking secret is a key share revealed inside a signature,
  not a hash preimage published on both chains (contrast classic
  HTLC swaps, where the same `H(x)` appears on both ledgers and
  joins them for free). This absence-of-a-join-key is Candidate
  A's genuine privacy property and must not be oversold into
  "untraceable": amount and timing correlation across the two
  chains remains available to an observer watching both, exactly
  as at the pool's own peg border
  ([PRIVACY-EDGE-CORRELATION.md](../PRIVACY-EDGE-CORRELATION.md)
  R1–R3).
- **Chain observer (Monero):** sees ordinary RingCT transactions.
  Amounts, sender ring, and the joint stealth destination are
  hidden by Monero's default mechanisms. The lock transaction is
  not marked as a swap lock on-chain.
- **Counterparty (maker):** learns both ends of its own trade —
  the Bitcoin lock txid, the amounts, the timing, the joint
  address and view key, and (unless the taker connects over Tor)
  a network address. It does not learn the taker's identity or
  other addresses *from the protocol*, but the taker's BTC inputs
  may say plenty. A maker that logs and sells trade metadata is
  indistinguishable on-chain from one that does not; privacy
  against the maker is a matter of maker choice and jurisdiction,
  not cryptography. Any design text must say: **your counterparty
  knows you swapped; nobody else is told by the protocol.**
- **Network observer:** rendezvous discovery and maker
  connections leak *intent to swap* and timing unless run over
  Tor (this repository's RPC clients already support SOCKS5;
  public implementations use libp2p rendezvous points, which are
  themselves observable infrastructure). Operator-visibility
  work (job 2252 lineage) owns this layer; the seam design must
  not claim it away.

Net: Candidate A gives Monero-side privacy in full and
Bitcoin-side privacy not at all, with the join between them held
only by the counterparty and by amount/timing heuristics. For a
user whose goal is "BTC becomes XMR with no account and no
record-keeper", that is the strongest property publicly available.
For a user whose BTC is already identity-linked, the swap hides
the Monero side and nothing about the Bitcoin side — coin control
before the swap matters more than the swap.

## 4. Candidate B — layer-mediated XMR<->shielded-note swap with a non-custodial market maker

Candidate B replaces the plain-BTC leg with a **shielded note**:
the user trades XMR directly against shielded BTC (or any shielded
property) inside the pool, with a market maker who supplies the
shielded inventory but never takes custody of the user's XMR, and
whose own note is never in the user's custody either. Atomicity
comes from the same adaptor secret `t` binding two completions:
completing the shielded claim reveals `t`, and `t` (plus the
holder's own share) derives the Monero spend key. This is the
form the in-tree `ShieldedPoolLeg` + `MoneroAdapterLeg` pairing
implements at leg level (§1.3), generalised here as a design
candidate independent of that code's current federation-pool
transport.

### 4.1 Mechanics (entry direction: user pays XMR, receives a shielded note)

0. **Quote and setup.** Maker quotes `(XMR amount, shielded asset,
   shielded amount, expiry)`. Both sides run the same cross-curve
   setup as Candidate A step 0, additionally binding the adaptor
   point on both curves (`T_secp` for the pool's Schnorr balance
   proof, `T_ed` for the Monero joint address) with DLEQ proofs
   under a swap-bound context (`swap_id`, `pool_id`, amounts,
   refund epoch / refund block heights on both chains). Context
   binding is not decoration: an adaptor point or pre-signature
   reusable across swaps is a theft vector.
1. **Maker locks the shielded note.** The maker stages an M2
   transfer spending its own note(s) to (a) a locked output
   encrypted to the user's `msc1...` address for the agreed
   `(asset_id, amount)` and (b) its own change, with the balance
   proof issued as an *adaptor pre-signature* under `T_secp`
   (`AdaptorBalancePreSig`). The pool reserves the input
   nullifiers durably (WAL / consensus state) so the maker cannot
   double-spend the locked note into a second swap or a plain
   transfer while the lock is live. Claim is valid only in
   `epoch < refund_epoch`; refund only in
   `epoch >= refund_epoch` — strictly disjoint windows, so claim
   and refund can never race in the same epoch.
2. **User verifies before funding anything.** The user fetches the
   lock, pins `pool_id`, independently verifies every proof
   (Triptych membership, Bulletproofs, asset surjection, adaptor
   pre-signature against `T_secp`), and decrypts its own output
   envelope to confirm the Pedersen commitment opens to exactly
   the agreed `(asset_id, amount)`. This step is the whole reason
   blinded amounts are safe here: M2 hides asset and amount from
   everyone *except* the recipient, and the recipient checks
   before paying. A wallet that locks XMR without completing this
   verification has reintroduced trust in the maker; the design
   must make the unfunded-until-verified ordering impossible to
   skip in the reference flow (the in-tree leg fails closed
   without a taker wallet for exactly this reason).
3. **User locks XMR** to the joint Monero address
   (`S_lock = S_user + T_ed` form, shared view key). Maker
   verifies with the view key and waits for the agreed Monero
   confirmation depth.
4. **Maker claims XMR by completing its side — or user claims the
   note, depending on who holds `t`.** Two mirror-image
   assignments are possible; the design must pick one and keep
   the secret-holder consistent with Candidate A's safety order
   (adaptor leg completes first, extraction second, Monero sweep
   third — the `SwapSession::settle_atomic` order). In the
   in-tree form, the party who knows `t` completes the adaptor
   balance signature to claim the shielded output
   (`POST /v2/swap/claim` in the federation transport; a
   consensus `SHIELDED_TRANSFER` carrying the completed proof in
   the consensus-pool form); the counterparty extracts `t` from
   `(pre-signature, completed signature)`, checks
   `t·G_ed == T_ed`, derives `(x + t) mod L`, verifies the public
   key against `lock_spend_pk`, and sweeps the XMR.
5. **Timeout refund.** If the XMR lock never arrives or the claim
   never completes, then at `refund_epoch` the maker reclaims its
   note via the pool's refund path (refund occupies the disjoint
   window; the reserved nullifiers settle to a refund transfer
   back to the maker), and the XMR side unwinds via its own
   cancel/refund pre-signatures as in Candidate A. The two refund
   clocks — pool epochs and Bitcoin/Monero block heights — must
   be ordered with explicit safety margins (§8.3): the side that
   refunds first must not thereby gain the ability to also claim
   the other side.

Exit direction (user pays a shielded note, receives XMR) is the
mirror: user locks the note, maker locks XMR, maker claims the
note revealing `t`, user sweeps XMR. The maker in the two
directions holds opposite inventories (§7.2).

**What this proves (consensus-pool form).** Under the same
discrete-log and proof-system assumptions as the pool itself
(Triptych, Bulletproofs, balance proof, surjection — zero trusted
setup, [PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §2.2),
plus DLEQ/adaptor correctness and liveness (§4.2): the XMR and
the note change hands together or both refund, no party —
including the pool, which in consensus form is protocol rules,
not key-holders — ever holds a spend key for the other's asset,
and the per-property turnstile is untouched (a swap is an in-pool
transfer; `pool_balance` does not move). The maker "never takes
custody" in the precise sense that its locked note is encumbered
by a pre-signature only the secret-holder can complete and by a
nullifier reservation it cannot unilaterally release before
`refund_epoch`; it cannot redirect the locked output, and the
user cannot take the note without revealing the secret that pays
the maker on Monero.

**What it merely assumes.** (i) That nullifier reservation is
*consensus-enforced* — in the federation transport it is enforced
by the operators' server, which is a trust assumption, not a
proof (§4.5). (ii) That pool epoch progression cannot be stalled
or skipped to strand a claim on the wrong side of
`refund_epoch`. (iii) That the user's verification in step 2 ran
against the *real* pool state (pinned `pool_id`, note list,
nullifier set) and not a maker-supplied fork of it — the
data-availability duty of [BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md)
§3 applies to lock verification exactly as to exit. (iv) Price,
as always.

### 4.2 Who must be live

Strictly more parties than Candidate A:

- **Maker:** continuously, as in §3.2, now watching three clocks
  (Bitcoin height for any peg/anchor interaction, Monero height,
  pool epoch).
- **User wallet:** at lock-verification, XMR funding, claim or
  sweep, and inside every refund window the direction assigns it.
  The punish-analogue risk persists on whichever side holds a
  timed refund duty; the disjoint-epoch design removes
  claim-vs-refund *races*, not the duty to show up.
- **The pool:** in federation form, the 2-of-3 quorum must accept
  the lock, honour the reservation, and settle claim/refund —
  a halted quorum freezes the shielded leg mid-swap (§4.3). In
  consensus form, "the pool is live" reduces to "Bitcoin miners
  include Mastercoin transactions", the same assumption as any
  unshield. This difference is the single largest liveness gap
  between the prototype transport and the design target.
- **Data availability for verification:** the user (or its wallet
  service) must obtain the note list / ring context to verify the
  lock. A maker who can starve that data can stall swaps without
  ever refusing a quote.

### 4.3 Steal / freeze / censor

Candidate A's counterparty rows carry over unchanged (no outright
theft under verification + liveness; free option; abort griefing;
implementation-bug theft as the realistic vector, now with the
larger M2 proof surface added). The layer adds three rows:

| Threat | By whom | Result |
|---|---|---|
| Freeze the shielded leg mid-swap | Federation quorum (halt or refuse lock/claim/refund) | **Possible today.** The XMR side may already be locked when the quorum stalls. Principal is recoverable only via the XMR refund path and (for the note) whenever the quorum resumes — i.e. the swap inherits #306's gap for the duration. **This row is why Candidate B's non-custodial claim is conditional on the consensus pool.** |
| Censor specific swaps | Pool operators (federation form) or batcher (batched form) | Operators see lock/claim/refund *requests* (not amounts or asset, which M2 blinds — but timing, `swap_id`, and network origin). They can refuse service selectively. In consensus form, censorship requires censoring Mastercoin transactions on Bitcoin, and the direct-submission fallback (§8) must remain open. |
| Front-run / reorder within an epoch | Pool operators / batcher | A party that controls epoch ordering controls which side of `refund_epoch` a marginal claim lands on. Shuffled epoch commit (already the prototype's in-pool rule) plus disjoint windows with a *gap epoch* between last-claim and first-refund epochs are required mitigations; the gap width is a design parameter §9 must set from adversarial testing, not from convenience. |

What the maker **cannot** do, in either transport, is spend the
user's locked XMR without completing the transfer that pays the
user, or spend its own locked note elsewhere while the
reservation holds — *provided* reservation enforcement holds.
The federation caveat is precisely that this proviso is operator
honesty today and consensus tomorrow.

### 4.4 Bounding the maker's price risk ("capital at risk only to price movement, bounded how?")

The brief asks exactly this, because an unbounded answer means no
maker. The maker's exposures between quote and settlement are:

1. **The free option** (§3.3): from shielded-lock to claim-or-
   refund, the user can abandon a swap that price movement made
   unattractive, at the cost of its own network fees. The maker's
   note and (in exit direction) XMR float are locked meanwhile.
2. **Inventory (delta) risk:** a maker who just bought XMR with
   shielded BTC is long XMR/short BTC until it rebalances. The
   protocol cannot hedge this; it can only shorten the window.
3. **Abort-cost risk:** network fees spent on locks that refund.

Bounds the *design* can impose (each is a parameter with a
trade-off, none is free):

- **Short quote TTL and short refund windows.** Option value
  grows with window length and volatility. Candidate A's public
  windows (hours + a day) are sized for human-operated wallets
  and worst-case chain congestion; a layer-mediated maker quoting
  to automated wallets can run materially shorter pool-epoch
  windows — but every shortening raises the honest-user loss rate
  from network stalls. The design must publish the window and
  the assumed worst-case confirmation times it was sized from.
- **Spread that prices the option explicitly.** The honest
  statement to users is that part of the spread *is* the option
  premium. A "zero-spread community maker" is a maker subsidising
  strangers' options until its inventory is gone (§7).
- **Per-swap and aggregate lock caps.** The maker risks only the
  inventory it has locked; caps on concurrent locks per
  counterparty (to the extent counterparties are distinguishable
  — over Tor, weakly) and in total bound griefing blast radius.
- **Anti-spam bond (optional, Careful).** Eigenwallet-lineage
  makers introduced refundable anti-spam deposits so that locking
  maker capital costs the taker something. In layer form, a small
  shielded bond note locked to the same `swap_id` and forfeited on
  user-abandon-after-maker-lock could serve the same purpose
  without a third party. It also adds a second asset movement, a
  forfeiture-dispute surface ("I was offline because *your* pool
  stalled"), and a minimum-ticket floor. This document scopes it
  as *available if griefing is observed*, not as day-one
  machinery: year-one volume (§7.3) does not justify optimising
  against attackers who have not arrived, at the cost of honest
  users who have not either.
- **Denomination ladder.** Quoting only in canonical
  denominations (the same power-of-10 ladder the bridge already
  uses, `split_canonical_denominations`) bounds the combinatorics
  of maker note selection, makes lock sizes uniform across users
  (privacy, §4.6), and lets the maker pre-stage inventory notes.
  Remainder handling follows
  [PRIVACY-EDGE-CORRELATION.md](../PRIVACY-EDGE-CORRELATION.md)
  §3: sub-ladder remainders stay in-pool as change, never emitted
  as distinctive outputs.

What cannot bound the risk: protocol-enforced "fair price" (there
is no oracle in this design, deliberately — see Candidate F for
what adding one costs), and any form of maker insurance fund,
which would be a pooled custody arrangement by another name.

### 4.5 The federation-pool caveat, stated as a claim boundary

Executed against today's `ShieldedPoolServer`, Candidate B
**does not satisfy constraint 1 end-to-end**, for a reason that
has nothing to do with Monero: the shielded note the user receives
is a claim inside a federation-custodied pool. The swap
cryptography proves the maker cannot cheat the exchange; it does
not and cannot prove the federation will honour the resulting
note's exit after circulation. That is #306's gap verbatim.

Consequences for scoping:

- Federation-form shielded<->XMR swaps are legitimate as
  **signet/prototype validation** of the leg cryptography,
  timeout ordering, and wallet flows. They are the right way to
  break this design cheaply.
- Any mainnet-facing claim of the form "trade XMR for shielded
  BTC without custody" requires the consensus pool (or a #306
  mechanism that gives circulated federation balances an
  equivalent exit — §8 states what the XMR leg needs from it,
  without designing it).
- Marketing language must carry the transport in the sentence:
  "non-custodial *swap into a federation pool*" is two claims,
  and only the first half is proved.

### 4.6 Fee shape and privacy (deltas from Candidate A)

**Fees.** The Bitcoin lock+redeem pair disappears; in its place,
the shielded lock/claim/refund are pool transitions. In
federation form they cost 0 L1 vB per transition (*assumption* of
unpublished federation state, [FEES.md](../FEES.md)) plus the
epoch anchor share. In consensus-pool Phase 1 form each published
M2 proof costs ~790–906 vB
([SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) §6) —
*more* than Candidate A's two plain Bitcoin transactions, a fact
public copy must not invert. In a future Shape C batched form the
per-transfer cost is the §1.3 formula of
[BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md), unquotable until
carrier and proof system exist. The Monero side is unchanged:
lock + sweep, two standard Monero fees, plus maker recovery on
abort. Net: Candidate B saves one peg hop and its fee versus
"A then shield", saves the *public* Bitcoin leg entirely in
federation form, and in consensus form trades Bitcoin fees for
proof-publication fees that are currently larger. Its fee
advantage is therefore **real only where the pool's own economics
are real** — federation (cheap, custodial-for-circulated) today,
Shape C (cheap, unbuilt) tomorrow. The scope must not promise
B-is-cheaper-than-A on mainnet until the pool form that makes it
true exists.

**Privacy.** This is Candidate B's actual prize. The Bitcoin
chain observer of §3.5 sees *no swap-shaped lock*: shielded
lock/claim are M2 transitions indistinguishable in asset and
amount from ordinary in-pool transfers (blinded asset tags +
surjection), settling inside shuffled epoch batches. What remains
visible: that *some* pool activity occurred (timing, batch size,
carrier metadata), the maker's knowledge of its own trade
(unchanged — the counterparty always knows), the Monero lock's
amount/timing *to the maker* via the shared view key (unchanged),
and the pool operators' view of lock requests in federation form
(timing/`swap_id`, not amount/asset). Amount/timing correlation
*between the Monero lock and a pool epoch* is weaker than between
two public chains, because the pool side is mixed into an epoch
batch — provided batches actually contain other traffic
([PRIVACY-EDGE-CORRELATION.md](../PRIVACY-EDGE-CORRELATION.md)
R3: at year-one volume, often they will not, and the wallet must
not display a fixed anonymity-set number). B does not give the
BTC side "Monero-grade" anything; it removes the BTC side from
public view by keeping it inside a pool whose own borders
(shield/unshield, and this seam) remain borders.

## 5. Candidate C — batched / pooled settlement at the seam

The #381 direction asks whether many XMR entries can be netted
against exits so the border itself amortises like an in-layer
batch. Three different ideas hide under "batching at the seam".
They have opposite verdicts, and conflating them is the easiest
way to smuggle custody into this design.

### 5.1 C1 — coordination batching (many pairwise swaps, shared timing) — honest, adoptable

**Mechanics.** A batcher (any maker, sponsor, or wallet-run
coordinator) collects swap intents for an epoch, matches them
pairwise (or against maker inventory), and runs Candidates A/B
for each pair with epoch-aligned deadlines. Bitcoin-side anchors
and, in Candidate B, pool settlement are shared per
[BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md). No obligation is
netted: every user's XMR still locks to its own joint address,
every note still locks under its own adaptor point, and one
pair's abort refunds that pair only.

**What it buys.** Amortised anchor cost (Shape A/C arithmetic on
the Bitcoin side only), timing decorrelation (locks and claims
release on an epoch grid in shuffled order — the in-pool rule of
`pool_server.rs` and the peg-out rule of
[PRIVACY-EDGE-CORRELATION.md](../PRIVACY-EDGE-CORRELATION.md) §4
applied at the seam), and a natural place to enforce the
denomination ladder and minimum-batch privacy defaults.

**What it does not buy.** Fewer Monero transactions, shorter
liveness windows, less locked maker capital, or netting of price
risk. Per-trade Monero fees and per-trade 10-block unlocks are
untouched. A batch of 1,000 intents is 1,000 pairwise swaps that
happen to share an anchor; calling it "1,000 entries settled in
154 vB" without the 2,000 Monero transactions and 1,000 liveness
duties in the same sentence is the misquotation §0 warns against.

**Trust/privacy deltas vs A/B.** The coordinator learns intent
metadata (who wants which direction, size band, timing) — new
leakage versus direct maker connection, mitigated only by running
coordination over Tor and keeping the coordinator *out* of the
key path: it must never see shares, view keys beyond what a
counterparty sees, or pre-signatures it could withhold. A
coordinator that can censor by exclusion is acceptable (recourse:
direct pairwise swap, which must always remain available); a
coordinator that can steal or freeze by withholding a message
inside a refund window is not, and the design must keep every
timed message on a path the two traders can complete without it.
Batch fill latency is the user's cost: an epoch that waits for
`K` intents needs the same hard-deadline rule as peg-out queueing
(release by `D_max` regardless of fill) or "batching" becomes an
unbounded hold.

**Verdict within C: ADOPT as an optimisation layer over A/B**,
designed after pairwise correctness, never instead of it.

### 5.2 C2 — true netting with a pooled XMR float — REFUTED

**Mechanics (as usually pitched).** Users send XMR into a pool
address; the pool credits shielded notes; exits draw XMR from the
pool; only the net imbalance ever trades. Fees per user approach
the batched-anchor share, entry is one Monero transaction, exit
is (promised) fast.

**Custody point (named).** The pool address's spend key — held by
an operator, split by Monero multisig among operators, or
threshold-shared FROST-style — *is* custody of every user's XMR
from deposit until withdrawal, and the credited note is an IOU
against that float until the float honours it. Multisig and
threshold variants change *how many* people must collude or halt;
they do not change *that* the user has surrendered the key. This
fails constraint 1 verbatim ("nobody holds anyone else's XMR at
any point"). It also fails claim discipline in a second way:
Monero's hidden amounts mean no outsider can verify the float
covers outstanding notes without the view key, and publishing the
view key destroys the float's own privacy while still proving
nothing about encumbrances. There is no turnstile for XMR:
Mastercoin consensus cannot count Monero outputs.

**What netting would do to A/B's properties if it were allowed**
(the brief asks, so state it): atomicity degrades to float
solvency; the free option disappears because the pool absorbs it
(as unpriced risk); privacy against chain observers improves
(net flows only) while privacy against the operator collapses
(it sees every entry/exit amount with the view key); censorship
becomes a single switch. Those are the properties of an exchange,
and an exchange is what constraints 1–2 exclude.

**Verdict within C: REFUTE.** Not deferred — no missing piece
fixes it, because the missing piece is "Monero gains a script
system", which is not a Mastercoin design input. If a future
Monero upgrade ever provided covenant-like conditional spends,
this verdict would need re-examination from scratch; FCMP++
(§1.2) does not provide them.

### 5.3 C3 — in-layer netting (entries and exits meet inside the pool) — honest, adoptable

**Mechanics.** The only netting that respects constraint 1:
a user who wants *out* to XMR and a user who wants *in* from XMR
never net on Monero at all. Each trades pairwise (Candidate B)
against a maker — but a maker running both directions recycles
inventory: XMR bought from entrants funds XMR owed to exiters,
shielded notes cycle the other way, and only the maker's *net
inventory change* needs rebalancing on external markets. One step
further, two users can trade directly (entrant's XMR against
exiter's note) with no maker inventory at all, discovered via the
C1 coordinator; the protocol is still pairwise Candidate B with
the "maker" being another user running maker software for one
trade.

**What it buys.** The economic substance of netting — most flow
cancels inside the layer's orbit, external rebalancing is the
residual — without a float anyone custodies. Combined with the
in-pool shielded<->shielded DEX (§1.3), value can change hands
many times privately between border crossings, so *crossings per
unit of economic activity* fall even though *cost per crossing*
does not. This, precisely stated, is the flagship's real fee
story: **amortise by crossing rarely, not by crossing cheaply.**

**Trust/privacy deltas.** None beyond B + C1: no new key-holder
appears. Direct user<->user trades remove the professional
maker's metadata advantage and replace it with a stranger's —
plus worse liveness (a one-off counterparty is likelier to miss a
refund window than an operated backend). Wallets should default
to operated makers and treat direct matching as an advanced path
with its abort rates displayed.

**Verdict within C: ADOPT as the liquidity architecture**
(two-sided makers + optional direct matching), with C2's language
— "pooled settlement at the seam" — retired from user-facing copy
because it describes C2, not this.

### 5.4 Fee shape for C as a whole

C1+C3 per completed trade: identical Monero transactions to A/B;
Bitcoin/pool side at the batched share *only for the components
[BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) actually batches*
(anchor/commitment, availability data per its §3). The honest
per-entry cost formula a later design may quote is therefore:

> entry cost ≈ 2 Monero network fees + maker's spread
> + (pool-side cost of one lock + one claim under the pool form
> in force), where the last term is ~0 vB + anchor share
> (federation, *assumption*), ~790–906 vB × 2 (consensus Phase 1,
> *computed estimate*), or the Shape C formula (unquotable today).

Any single-number "XMR entry costs X sats" claim that does not
name its pool form and its spread assumption is out of scope for
honest copy.

## 6. Further candidates the public literature supports

### 6.1 Candidate D — threshold-vault AMM / wrapped-XMR bridge — REFUTED

**Class.** Serai (Substrate validator set, FROST threshold
signatures over Bitcoin/Monero vaults, AMM on its own chain),
THORChain (validator vaults under threshold signatures; Monero
support publicly "built and tested, not live" through late 2026,
with FROST-based XMR vault work in progress), ZeroFi-style bonded-
node bridges minting `zXMR`, and operator-issued wrapped Monero
(`wXMR` class: send XMR to a reserve, receive a token 1:1).

**Mechanics in one paragraph.** The user deposits native XMR (or
BTC) to a vault address jointly controlled by a validator/
operator set; the system credits a wrapped asset or AMM position
on another ledger; redemption burns the wrapped asset and the
threshold signs a native payout. Liquidity is pooled, trades are
non-interactive, and the UX is genuinely better than pairwise
swaps — which is why this class must be refuted on the constraint,
not on quality.

**Custody point (named).** From deposit to redemption, the
threshold quorum holds the native coins and the user holds a
claim. A threshold of validators can steal (collusion or key-
extraction bugs in the signing protocol — the class's public
history includes threshold-signing exploits and bridge-operator
key compromises with near-total loss of wrapped backing), freeze
(halt signing, refuse churn, screen addresses at the observation
layer), and censor (decline to observe or sign specific payouts).
"No *single* party holds the coins" is true and irrelevant:
constraint 1 says *nobody* holds them, and a quorum is a holder.
Serai's own materials describe the model accurately as
economically-secured threshold multisig custody; the refutation
here is of its *fit to Mastercoin's constraints*, not of its
engineering.

**Fees/privacy for completeness.** AMM fee + both chains' network
fees; the fee is a protocol-level charge on other people's swaps,
which independently fails constraint 2 in pool-fee form. Privacy:
deposits/payouts to known vault addresses are linkable events on
the BTC side, and the validator set necessarily observes vault
flows on the XMR side via view keys — strictly worse seam privacy
than Candidate B.

**Verdict: REFUTE as the Mastercoin XMR leg.** Users remain free
to use such systems outside the layer; the layer must not route
its flagship flow through one, wrap one's output as "shielded
BTC" collateral without the wrapped-asset disclosures of
[BITVM-BRIDGE.md](../BITVM-BRIDGE.md) §4–§5 applied *a fortiori*,
or describe threshold custody as non-custodial in any document
carrying this project's name.

### 6.2 Candidate E — 2-of-3 multisig escrow with arbitrator (Haveno/Bisq class) — REFUTED as the layer seam

**Mechanics.** Buyer, seller, and a bonded arbitrator create a
2-of-3 Monero multisig wallet per trade; trade amount plus
security deposits from both sides lock into it; the off-Monero
leg (fiat payment, or BTC transfer) happens externally; both
traders co-sign release, or the arbitrator co-signs with the
party it finds for after reviewing trade evidence. Haveno (and
its live RetoSwap network) runs this for XMR<->fiat/crypto; Bisq
runs the Bitcoin-side analogue with XMR as the external leg.

**Analysis on the template.** *Steal:* arbitrator alone cannot
(1-of-3); arbitrator + one trader can, so safety is
honest-arbitrator-or-honest-counterparty — a real trust
assumption with a human in it. *Freeze:* either trader by
refusing to sign (until arbitration), arbitrator by refusing to
act; security deposits are locked for the duration, so capital
efficiency is worse than A (trade + both deposits vs trade
amounts only). *Live:* both traders plus potentially an
arbitrator, on human timescales (hours to days). *Fees:* Monero
multisig setup + settlement transactions, deposit opportunity
cost, arbitrator/network fees in some deployments — the latter
touches constraint 2 depending on form. *Privacy:* traders learn
each other's payment details (unavoidable for fiat; unnecessary
for XMR<->BTC), arbitrator learns trade details on dispute.

**Why refuted *as the seam* despite being non-custodial in the
narrow sense.** (i) It is not atomic with a shielded note:
nothing cryptographically binds multisig release to note
settlement, so composition with the layer needs an adaptor
binding on top — at which point the multisig and arbitrator add
trust and liveness over Candidate B while contributing nothing.
(ii) Dispute resolution by evidence review cannot adjudicate
"the shielded proof verified but the epoch race went the other
way" — the seam's actual failure modes are protocol states, not
chat logs. (iii) Arbitrator availability and neutrality become
layer infrastructure, contradicting the no-intermediary-service
constraint in spirit and, where arbitrators are paid per trade,
in letter.

**Verdict: REFUTE as the layer seam; acknowledge as a retail
on/off-ramp outside the layer.** A user who acquires XMR on
Haveno and then enters via Candidate B is composing two honest
systems at arm's length. That composition needs no design work
here beyond not breaking it.

### 6.3 Candidate F — overcollateralised synthetic / "ferry" XMR property — DEFERRED

**Class.** Mint a Mastercoin property representing XMR exposure,
backed not by custodied XMR but by overcollateralised vaults
whose operators atomically ferry value across the seam and are
liquidated if collateral value falls — the public design space
includes collateralised synthetic proposals (e.g. WrapSynth-style
XMR synthetics on Solana: >150% collateral in LP vaults, mint/burn
bound to key-reveal swaps) and, on this chain, the bonded-
redemption machinery of [PEG-DESIGN.md](../PEG-DESIGN.md) (Phases
A/B) that a synthetic XMR property would presumably reuse.

**Why it is not refuted outright.** Done carefully, no one holds
the *user's* coins: the vault operator risks its *own*
collateral, the user holds a redeemable property, and each
individual ferry crossing can be a Candidate A/B atomic swap.
It is the only pooled-liquidity shape that even *attempts*
constraint 1.

**Why it is deferred, with the missing pieces named.** (i) **A
price source.** Collateral ratios, liquidation, and Phase-B-style
parity all need an XMR price the protocol will act on. Peg
design's t-of-n attestation heartbeat (§8 of
[PEG-DESIGN.md](../PEG-DESIGN.md)) is a *trusted-oracle-set*
answer — acceptable for a disclosed pegged property, fatal to
any claim that the seam itself is trustless. Oracle silence,
staleness escalation, and wrapped-vs-native pricing traps are
already catalogued there and in
[BITVM-BRIDGE.md](../BITVM-BRIDGE.md) §5; importing them into the
flagship seam imports the whole catalogue. (ii) **Liquidation
under Monero volatility with slow settlement.** Collateral calls
settle at swap speed (tens of minutes), not AMM speed; the
overcollateralisation needed to survive that gap at XMR/BTC
volatility makes the capital efficiency *worse* than pairwise
makers, defeating the purpose. (iii) **What the user holds** is a
synthetic property whose XMR redemption still executes as… a
pairwise swap against vault inventory. The synthetic layers
credit risk on top of Candidate B without removing any of B's
costs. It may one day be a *product* (a pegged-XMR property for
users who want XMR exposure without running swaps); it is not
the *leg*.

**Verdict: DEFER.** Missing piece that decides it: a
collateral/liquidation design, with the peg work's oracle and
coverage machinery, that survives red-team review *for a volatile
cross-chain asset with 30–90-minute settlement* — plus evidence
of demand for synthetic exposure distinct from native entry.
Until then, no scope time.

### 6.4 Candidate G — Lightning-routed BTC leg (submarine class) — DEFERRED

**Mechanics.** Replace the on-chain BTC lock with a Lightning
payment bound to the same adaptor secret (PTLC-style where
available, HTLC-plus-adaptor hybrids in the literature), so the
BTC side settles in seconds over channels while the XMR side
keeps the joint-key construction. Instant-swap services in this
space (Boltz-class) publicly pair Lightning with on-chain legs
for other assets; a Monero variant still bottoms out in the
adaptor/DLEQ machinery of Candidate A.

**Analysis.** *Live:* strictly more — channel counterparties,
routing nodes, watchtowers for channel state, plus all of A's
duties. *Steal/freeze:* adds channel-specific freezes (force-
close into timelock windows interacting with swap timelocks is a
known composition hazard) without removing any Monero-side risk.
*Fees:* routing fees replace one on-chain fee, but channel
open/rebalance amortisation only favours high-frequency users —
the opposite of year-one flow (§7). *Privacy:* Lightning payment
metadata to routing nodes replaces public-chain lock evidence;
better against chain observers, worse against routed-payment
observers, and moot wherever Candidate B already hides the
Bitcoin-side leg inside the pool.

**Verdict: DEFER.** Missing piece: a PTLC/adaptor composition
with swap timelocks that survives force-close analysis, *and*
evidence that layer users hold Lightning balances they want to
enter from. Revisit only after B has real volume asking for it.

## 7. Liquidity, honestly

Atomic swaps are capital-inefficient and one-at-a-time; a route
nobody provides liquidity for does not exist in practice, however
correct its cryptography. This section states the bootstrap
problem as a design input. It contains no growth projections.

### 7.1 The bootstrap problem, in parts

1. **Inventory on both chains, locked per trade.** A maker quotes
   from its own XMR and BTC/shielded balances. Each accepted
   quote locks the full trade amount for 30–90 minutes happy-path
   and up to ~a day on abort paths. Capital velocity is therefore
   bounded by (inventory / average lock time), and every
   griefing abort directly reduces it. There is no leverage, no
   fractional float, and no way to quote size the maker does not
   actually hold — by design.
2. **Two-sidedness is two businesses.** The deployed public
   ecosystem is overwhelmingly taker-pays-BTC (makers sell XMR).
   Mastercoin *entry* needs the opposite book (makers sell
   shielded BTC for XMR). A maker from the existing ecosystem
   cannot serve entry without acquiring and holding shielded
   inventory — which requires trusting the pool it lands in
   (§4.5) and running Mastercoin infrastructure next to its
   Bitcoin/Monero nodes. The first entry-side maker is therefore
   most plausibly a Mastercoin-native operator learning Monero,
   not a Monero-native maker learning Mastercoin. Design and
   runbooks should be written for that person.
3. **Rebalancing exits the system.** A one-way flow day leaves
   the maker long one asset and short the other. Rebalancing
   happens on external markets (remaining centralised XMR/BTC
   venues post-delisting wave, Haveno/RetoSwap, OTC, or Candidate
   A in the opposite direction against another maker). Each route
   has its own fees, delays, and — for centralised venues — the
   account risk the flagship exists to avoid for *users*. Makers
   will price expected rebalancing cost into the spread;
   one-directional flow (e.g. everyone entering, nobody exiting)
   widens spreads until flow balances or the maker stops quoting.
   The protocol has no lever here and must not pretend to.
4. **Discovery is infrastructure someone runs.** Public makers
   are found via rendezvous points; layer makers need equivalent
   discovery (intent/RFQ relay per
   [PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §3.3's DEX
   note). Discovery relays see intent metadata and can censor by
   delisting. Constraint 2 forbids making any *particular* relay
   mandatory or toll-charging; the design must keep maker
   endpoints directly addressable (e.g. onion addresses in
   wallets) with relays as caches, not gatekeepers.
5. **No yield, by construction.** Constraint 2 removes pool fees
   that pay passive LPs in AMM designs. The *only* maker revenue
   is spread captured on its own principal trades, minus network
   fees, rebalancing, infrastructure, and free-option losses.
   Anyone projecting maker income from "volume × fee %" is
   describing Candidate D.

### 7.2 Plausible first liquidity providers (in order of plausibility)

1. **The project-adjacent operator / maintainer-run maker.** One
   operated backend, modest inventory, wide spread, explicit
   best-effort status. Universally how these markets start
   (public eigenwallet rendezvous listings in late 2026 show
   maker books with per-swap maxima around 0.35 BTC set by held
   XMR — *as reported by operators*). Its purpose in year one is
   proving the route end-to-end, not price competitiveness. It
   must be operated as a principal with its own funds, never as
   a "relay" holding user funds, and its downtime must degrade
   to "no quotes", never to stuck user funds beyond the pairwise
   refund paths.
2. **Existing XMR<->BTC atomic-swap makers adding a shielded
   book.** They already run Monero/Bitcoin infrastructure, price
   free-option risk, and manage XMR inventory. What they are
   asked to add is the smaller increment: Mastercoin shielded
   wallet + pool monitoring. What would make them: flow they
   cannot get elsewhere (layer users who specifically want
   shielded settlement), not ideology.
3. **Monero miners / mining-adjacent sellers with structural XMR
   flow** who need BTC (or BTC-denominated layer assets) for
   costs. Structural sellers are the healthiest entry-side
   counterparties because their flow recurs regardless of spread
   marketing. They are also the least likely to run maker
   *software* themselves; realistically they sell *to* a maker
   in category 1–2 via Candidate A, and that maker supplies the
   layer. Design should not require miners to become makers.
4. **Haveno/RetoSwap regulars and OTC desks** arbitraging between
   escrow-market prices and layer maker quotes. Useful for price
   discovery, unlikely to be first.
5. **Not plausible in year one:** passive yield-seeking LPs
   (nothing to earn), market-making firms (ticket sizes and
   volumes below their fixed costs, plus Monero compliance
   posture at regulated firms), and "the community" as an
   undifferentiated noun. If the design only works with any of
   these present, the design does not work in year one.

### 7.3 Year-one volume the design must assume

Design for the following envelope. Each figure is an *assumption
to be safe under*, not a forecast:

- **Makers: 1 online, sometimes 0.** Every wallet flow must
  handle "no quote available" as a normal result with a useful
  message, and every timeout must assume the single maker can
  die mid-swap (pairwise refunds are the answer; there is no
  failover maker who can take over a half-locked trade).
- **Trades: tens per month, not thousands.** Batch sizes for C1
  coordination and pool epochs must assume `K`-thresholds
  routinely unmet (hard-deadline release is the common path).
  Privacy copy must assume anonymity sets near 1 at the seam
  epoch level and say so.
- **Tickets: bounded below by fees, above by maker float.**
  Below roughly the size where (2 Monero fees + Bitcoin/pool fees
  + 1.5–3% spread) exceeds what a user would pay on any
  alternative route, the honest wallet message is "this amount
  is uneconomic via atomic swap today" — with public maker minima
  around 0.02 BTC (*as reported*) as the reference scale for that
  floor, and maxima set by the maker's live inventory (displayed
  per quote, never hard-coded). Large entries split across the
  denomination ladder and across time, with the correlation cost
  of splitting disclosed.
- **Spreads: 1.5–3%+ all-in over external mid as the planning
  assumption** (*reported range for public atomic swaps on
  small/illiquid sizes*), wider in one-way flow. Any flagship
  copy quoting "minimal fee" must quote network fees and spread
  separately, with the spread exemplified at this magnitude, or
  not use the phrase.
- **Abort rate: non-negligible.** First-year pairwise swaps
  against one maker, over Tor, with phone wallets, will abort at
  a rate centralised venues never show (timeouts, fee spikes,
  offline refunds). The design metric for success in year one is
  *zero principal losses among users who met their liveness
  duties*, with abort costs (network fees burned on refunds)
  published. A route with 20% aborts and 0% theft is working as
  designed; copy must prepare users for exactly that.

If real volume exceeds this envelope, C1 batching and shorter
windows (§4.4) get *easier* to justify with data. If it undershoots
— months with zero completed entries — the correct response is to
keep Candidate A working (it depends on no Mastercoin
infrastructure) and let B wait, not to subsidise a maker into
pretending a market exists. A subsidised maker's quotes are a
marketing expense with a custody-shaped temptation attached
("just hold the float centrally, it's our money anyway"), and
this document recommends against creating one.

## 8. Composition with the layer

### 8.1 Peg-in path: how an entered position becomes a shielded note

Two entry paths must both be specified, because they land in
different trust positions:

**Path B-direct (target).** Candidate B settles directly: the
user's XMR lock trades against the maker's shielded lock, and on
claim the user holds an ordinary shielded note (new output
commitment in the note list, maker's input nullifiers spent).
From the pool's perspective nothing special happened — it was an
in-pool transfer with an adaptor-completed balance proof. The
turnstile does not move; no shield operation occurs; the XMR
never becomes a "backing asset" for anything. **This is the
crucial compositional fact:** the XMR leg is an *exchange*, not a
*bridge*. There is no XMR reserve, no wrapped-XMR supply, and
nothing for a later user to redeem against. The maker's XMR cost
of supplying that note is its own business (§7).

**Path A-then-shield (fallback, available sooner).** Candidate A
produces plain BTC; the user shields wrapped/public BTC through
the normal peg-in (federation: Type-0 send to the 2-of-3 reserve
with pre-signed refund; consensus: `SHIELD`). Every border
property of the peg applies in full — public amount/timing at
shield, denomination discipline, delay windows
([PRIVACY-EDGE-CORRELATION.md](../PRIVACY-EDGE-CORRELATION.md)) —
*in addition to* the swap's own seam leakage (§3.5). Two borders
leak more than one; wallets must show both. The path's virtue is
independence: it works with the public maker ecosystem as-is and
with whatever pool form exists, and it is the only path whose
Bitcoin side keeps working if Mastercoin swap work pauses.

For assets other than BTC the same paths apply with the shielded
asset in B being any property (`asset_id` general in both the
proofs and the in-tree leg). An XMR->shielded-USDT entry is the
same design with a different maker book; this document scopes
the mechanism once and treats per-asset books as liquidity facts
(§7), not new designs. What must *never* be built is the third
apparent path — send XMR to pool operators who watch Monero and
mint a note (a "native XMR peg-in"). That is Candidate C2/D
custody with Mastercoin branding, refuted in §5.2/§6.1. There is
no XMR peg-in; there are only trades.

### 8.2 Exit composition with #306 and the ordering registry (Scenario A)

The brief names two pieces of parallel #306 work: the force-exit
mechanism itself, and an *ordering registry* under "Scenario A:
in-layer final transfers". **A statement of what this document
could verify:** no ordering-registry or Scenario-A specification
exists in this repository's documents or code as read for this
scope (§10); #306 itself is recorded in-tree only as "open, no
construction specified"
([SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) §1;
[BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) §4.3). This
section therefore specifies the *interface the XMR leg needs*
from that work, in terms a #306 design can accept or refute —
it does not design #306, and nothing here may be cited as its
specification.

Interpretation of Scenario A used here (flagged as
interpretation): transfers *inside* the layer are given a total,
Bitcoin-anchored order such that once a transfer is final in the
registry, its outputs are spendable and its nullifiers are spent
for all later state — finality as a layer-wide, checkable fact
rather than an operator's say-so. On the consensus pool this is
automatic (Bitcoin block/transaction order,
[SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) §2.2);
on any operator-sequenced design it is the registry's whole job.

What the XMR leg needs from it, per direction:

**For exit (note -> XMR), before the maker locks XMR:**

1. A *finality predicate* for the user's shielded lock: the maker
   must be able to check — from Bitcoin-anchored data, not from
   the user's or an operator's assertion — that the lock's
   nullifier reservation is final and precedes any conflicting
   spend in the total order. A lock that a reorg or a registry
   rollback can un-happen after XMR is locked converts the
   maker's position into an unsecured loan. In consensus form:
   lock transaction buried under an agreed confirmation depth.
   In registry form: lock committed in an anchored epoch whose
   root has the agreed depth, with membership/nullifier data per
   [BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) §3 available to
   the maker for independent rebuild.
2. A *refund-epoch semantics* the Monero timeouts can be ordered
   against: epochs advance monotonically in anchored order, epoch
   `N`'s anchor is timestamped by its Bitcoin block, and no party
   can insert a claim "back into" a closed epoch. Without this,
   §4.1's disjoint windows are theatre.
3. *Force-exit precedence:* if the user invokes #306 force-exit
   on a note that is simultaneously offered as a swap lock, one
   of the two must deterministically win *in the total order*,
   and the loser must fail cleanly (swap refund path / exit
   rejection), never double-spend. Concretely: a note under live
   swap reservation is not force-exitable until the reservation
   resolves (claim or refund epoch), and a note already
   force-exited cannot be reserved. The reservation must
   therefore be *visible to the exit path* as consensus/registry
   state — an off-ledger reservation (federation WAL) cannot
   compose with a unilateral exit by construction, which is one
   more precise sense in which federation-form B cannot be the
   mainnet design.

**For entry (XMR -> note), before the user locks XMR:** the
mirror-image needs: finality of the maker's lock (user-side
check, §4.1 step 2 against anchored state), plus assurance that
the note received on claim is itself final and unencumbered —
i.e. the claim output enters the total order at claim settlement
and is spendable/force-exitable from that point under exactly
the same rules as any other note. A claimed swap output that
remained specially encumbered ("provisional until epoch + Δ")
would need that encumbrance specified, displayed, and counted
against the maker's liveness duties; this scope recommends
against provisional outputs entirely: final-at-claim or the
design is not done.

**Reorg rule spanning both chains.** If Bitcoin reorgs past the
anchor that made a shielded lock final *after* XMR locked but
*before* claim, both sides must land on refund paths by the
pre-agreed height/epoch deadlines, with neither able to claim on
the reorganised-away state. This requires the swap's deadlines
to be expressed so that a reorg consuming safety margin triggers
abort behaviour in the reference wallets automatically (watch
both tips; treat loss of finality depth as a cancel condition).
Monero-side reorgs past the lock's confirmation depth are the
symmetric case with roles reversed. Depths are parameters; the
*automatic abort on finality loss* is a requirement.

### 8.3 Timeout ordering across three clocks (requirement, not parameters)

A Candidate B swap lives under three independent clocks —
Bitcoin blocks, Monero blocks (~2 min), pool epochs — none of
which ticks in wall-clock lockstep. The design must prove, for
its chosen parameters, the following orderings under worst-case
relative clock speeds within stated bounds (slow Bitcoin / fast
epochs, and vice versa):

1. `counter-leg funding deadline` expires **before**
   `first refund becomes available` on the already-funded leg,
   by a margin covering worst-case confirmation of the funding
   transaction itself.
2. `claim window` closes **before** `refund window` opens on the
   *same* leg, with a gap (§4.3) covering worst-case inclusion
   delay of a claim broadcast at the last valid moment.
3. The Monero-side refund/cancel path must remain executable
   after the pool-side refund has executed (and vice versa):
   neither refund may depend on a secret revealed only by the
   other refund having already happened in a way that creates a
   wait-cycle.
4. Punish-analogue deadlines (where they exist) must be longer
   than the sum of worst-case cross-chain reaction times they
   punish failure of. A punish window shorter than an honest
   but congested reaction is a theft feature.

Public Candidate A parameters (24-block cancel, 144-block
punish) are existence proofs that one such ordering is operable
on two clocks. Three clocks need their own proof and adversarial
tests (stalled epochs, Bitcoin fee spikes mid-window, Monero
height stalls) as part of "done" for any implementation — the
same standard [BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) §7
sets for batch adversarial tests.

### 8.4 Which #306 / layer guarantees survive the seam, and which stop at it

| Guarantee (inside the layer) | Survives the XMR seam? | Precise boundary |
|---|---|---|
| Per-property turnstile (pool cannot pay out more than was shielded) | **Unaffected** | Swaps are in-pool transfers; XMR is not a pool asset and has no turnstile. Nothing at the seam can inflate pool supply; nothing in the pool bounds Monero-side loss. |
| ZK solvency (Triptych/Bulletproof/balance/surjection soundness) | **Inside only** | Proves the note side conserved value. Says nothing about whether XMR was locked — that is DLEQ + view-key verification, a different proof with different assumptions. |
| Unilateral exit (consensus-pool unshield / #306 force-exit) | **Stops at the seam** | Force-exit returns a *Mastercoin balance or wrapped claim on Bitcoin*. It cannot return XMR: converting the exited value to XMR is a new trade needing a live maker. A user who entered from XMR and force-exits during a maker outage holds BTC-side value and an unmet intention. Copy must never state "exit to XMR unilaterally". The unilateral guarantee is *to the layer's border*, in either direction of travel. |
| Anti-equivocation anchors (`MSC1`) | **Inside only** | Anchor Monero state not at all. Monero lock verification relies on the user's own daemon/wallet view — a user verifying via a maker's supplied node has outsourced the check that matters. Reference wallets must default to the user's own `monerod` (or at minimum a user-chosen remote node with the trust delta displayed). |
| In-pool privacy (sender/receiver/amount hidden in anonymity set) | **Stops at the seam** | The maker knows the trade; the Monero lock amount/timing is known to the maker by construction (§1.2). In-pool unlinkability resumes from the claimed note onward — after the seam epoch's mixing, subject to batch-size reality (R3). |
| "Free to the user" via sponsor ([BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) §4.2) | **Does not cross** | A sponsor can front Bitcoin/pool-side fees. It cannot sponsor the Monero network fees inside the counterparty's transactions, and it cannot sponsor the spread. A "free XMR entry" claim would require a maker trading at zero spread while absorbing option risk — a subsidy, not a mechanism (§7.3). Sponsored *pool-side* legs of a swap are composable and worth designing; the claim boundary must name which legs. |
| Censorship recourse = direct L1 submission | **Partially** | Holds for the pool-side claim/refund in consensus form. On the Monero side there is no equivalent recourse against a maker who refuses to trade, and Monero transaction censorship (node/pool level) delays sweeps. The ultimate recourse for a censored *entry* is Candidate A against a different maker, then shield — more borders, more leakage, still non-custodial. |
| Data-availability / reconstructability duties | **Split** | Pool-side lock verification inherits §3 duties in full. Monero-side, the user needs only its wallet data — but swap recovery data (pre-signatures, shares' public halves, deadlines, joint view key) becomes *user-held critical data*: lose it mid-swap and refunds may be unbroadcastable. Journal/backup of swap state (the in-tree `journal.rs` direction) is a safety feature, and its threat model (backup contains everything except the spend share needed to steal — verify per-field) must be specified. |

The pattern is worth stating once generally: **every guarantee
whose enforcement is Bitcoin consensus or pool consensus stops
at the last Bitcoin-anchored state transition; everything beyond
that point is two parties, two keys, and deadlines.** The seam
design's job is to make the handover at that boundary atomic —
not to extend guarantees across it in language.

### 8.5 Client and operator composition requirements (scoped, not designed)

- **One wallet state machine across both chains.** The user must
  never manually sequence "now lock on Monero, now claim in
  pool". Reference UX is a single swap session (the
  `SwapSession` direction) with deadlines surfaced as absolute
  times + block heights, push-level urgency as refund windows
  approach, and a recovery flow that re-derives state from the
  journal + both chains after a crash. Mobile background-kill
  behaviour is a principal-loss surface (§3.2) and must be
  tested as one.
- **Own-node defaults.** Bitcoin verification via the user's
  Mastercoin node; Monero verification via user's `monerod` +
  local `monero-wallet-rpc`. Remote-node modes are explicit
  downgrades with named trust deltas (a remote Monero node can
  lie about lock arrival; a remote pool data source can fork
  lock verification — §8.4).
- **Maker operation is a published runbook**, not folklore:
  inventory sizing vs lock caps, spread policy, node redundancy,
  fee-bumping reserves on both chains, abort metrics, and the
  honourable-exit procedure (stop quoting, let live locks
  resolve, never strand a counterparty by key deletion). The
  watcher-economics lesson of
  [BITVM-WATCHER-DESIGN.md](../BITVM-WATCHER-DESIGN.md) applies:
  silence must never be readable as verification — a maker that
  stops heartbeating is "unavailable", and wallets must say so.

## 9. Verdicts and recommended build order

### 9.1 Verdicts (consolidated)

| Candidate | Verdict | Killing / deciding property |
|---|---|---|
| A. Pairwise XMR<->BTC adaptor swap | **ADOPT** (seam primitive + permanent fallback) | Only publicly-deployed construction satisfying constraints 1–2; independent of pool form. Costs: public BTC leg, extra shield hop, liveness duties. |
| B. XMR<->shielded-note via non-custodial maker | **ADOPT as the layer design track, conditional** | Proved at leg level in-tree (§1.3); end-to-end non-custodial claim *requires* consensus pool (or equivalent #306 exit). Federation form: prototype-only. |
| C1. Coordination batching | **ADOPT** (optimisation over A/B) | Buys anchor amortisation + timing privacy; buys nothing on Monero side. Never a substitute for pairwise correctness. |
| C2. Pooled-XMR netting float | **REFUTE** | Custody point: pool spend key holds user XMR; no XMR turnstile possible. |
| C3. In-layer netting via two-sided makers | **ADOPT** (liquidity architecture) | Economic netting without a float; the flagship's real fee story is crossing rarely. |
| D. Threshold-vault AMM / wrapped XMR | **REFUTE** | Custody point: threshold quorum holds native coins; pool fee also fails constraint 2. |
| E. Multisig escrow + arbitrator as seam | **REFUTE** (as seam) | Not atomic with notes; arbitrator freeze/collusion; intermediary service by construction. Fine as external ramp. |
| F. Overcollateralised synthetic ferry | **DEFER** | Missing: oracle + liquidation design for 30–90-min settlement volatility that survives red-team; layers credit risk over B. |
| G. Lightning-routed BTC leg | **DEFER** | Missing: PTLC/force-close-safe timelock composition + evidence of demand; strictly more liveness than A. |

### 9.2 Build order after #306 lands

"#306 lands" means: a force-exit mechanism specified, reviewed
under the two-verdict rule, and demonstrable on signet — whether
its form is the consensus pool, a registry-based exit
(Scenario A), or another construction this document has not
seen. Steps are in dependency order; each needs its own
maintainer go. Nothing here authorises code.

1. **Seam specification v1 (design).** Pin down, against the
   landed exit: swap context binding, lock finality predicates
   (§8.2), reservation-vs-force-exit precedence, three-clock
   timeout ordering with proved margins (§8.3), denomination
   ladder, gap epoch, and reference parameter values with their
   sizing assumptions published. Include the FCMP++ migration
   note (§1.2) as an explicit re-verification trigger. *This is
   the first thing designed after #306, because every parameter
   in it depends on #306's finality semantics and none can be
   fixed before.*
2. **Cryptography audit + cross-implementation vectors (before
   any mainnet value).** Outside audit of DLEQ, adaptor
   signatures (both legs), adaptor balance pre-signatures, and
   scalar-domain handling; published test vectors checked
   against at least one independent implementation lineage
   (public eigenwallet/Farcaster behaviour where constructions
   coincide). Two-verdict QA per `AGENTS.md`. The in-tree unit
   tests (§1.3) are the input to this step, not a substitute.
3. **Signet/stagenet end-to-end adversarial programme.**
   Federation-form B is acceptable *here* to break things
   cheaply: abort at every step boundary, kill each party
   mid-window, stall epochs, spike fees, reorg both chains,
   grief with abandon-after-lock, and measure (a) zero principal
   loss under met liveness duties, (b) real transaction sizes
   replacing §3.4/§5.4 *estimates*, (c) abort-cost distribution.
   Publish measurements in the POC-MEASUREMENTS style.
4. **Consensus-form lock reservation (consensus design, gated).**
   Specify how adaptor locks reserve nullifiers as consensus
   state composable with force-exit precedence (§8.2 item 3),
   behind `FEATURE_SHIELDED_CONSENSUS` or a successor gate at
   `NEVER_ACTIVATED_BLOCK`. Without this step B has no mainnet
   form; with only this step and no audit (step 2) it has no
   mainnet *case*.
5. **One operated maker, Candidate A first, then B.** A serves
   real (small) flow with no pool dependency and validates
   operations/runbooks; B adds the shielded book on signet, then
   mainnet only behind steps 2–4 plus activation. Publish maker
   metrics (quotes, completions, aborts, losses-by-cause) from
   day one — they are the §7.3 envelope's replacement data.
6. **C1 coordination + denomination/privacy defaults**, sized
   from step 5's measured batch reality, with hard deadlines.
   Sponsor composition for pool-side legs only, claim-bounded
   per §8.4.
7. **Only then revisit DEFERs**, each against its named missing
   piece (F: oracle/liquidation red-team; G: force-close-safe
   PTLC composition + demand evidence).

Explicit non-steps: no XMR float in any form (C2/D) at any
stage; no "temporary" custodial entry to bootstrap volume (a
temporary custodian with user funds is a custodian); no mainnet
maker quoting against federation-pool notes with non-custodial
language (§4.5).

### 9.3 Evidence that would change the order

- **#306 lands as registry-only (no consensus pool near-term).**
  Then step 4 becomes "reservation as registry state with
  Bitcoin-anchored precedence", and B's mainnet case rises or
  falls on whether that state is independently rebuildable per
  [BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) §3. If it is
  operator-asserted, B stays prototype and A remains the only
  mainnet route — order otherwise unchanged.
- **DLEQ/adaptor audit finds the in-tree construction wanting.**
  Steps 3–5 freeze; redesign against published, audited
  constructions precedes everything. (This is the most likely
  schedule risk and the cheapest to discover early — hence
  step 2's position.)
- **Monero activates FCMP++/Carrot.** Insert a migration design
  step before any mainnet maker launch that would straddle the
  fork: re-verify joint-key lock/sweep under the new proof
  system, regenerate vectors, and define swap behaviour for
  trades open across the activation height (simplest honest
  rule: makers stop quoting with settlement windows crossing
  it).
- **Step 5's measured flow is ~zero for a sustained period.**
  Stop after A. Do not build C1 batching for batches that do
  not fill, and do not proceed to F/G to "fix" demand that a
  working pairwise route did not attract.
- **A public, audited, non-custodial pooled construction for
  scriptless chains appears** (i.e. someone solves the C2
  impossibility this document asserts, without a float key).
  Re-scope from §5; this document's central negative claim is
  falsifiable and should be.

## 10. Sources and limits of this scope

**Read in full from this repository:**
[BATCHED-SETTLEMENT.md](BATCHED-SETTLEMENT.md) (#381; triad,
Shapes A–C, §3 data duties, §4.3 #306 statement),
[SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md)
(transaction types, turnstile, verification cap, carrier
question, ~790–906 vB *computed estimates*),
[PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) (pool
statement, `MSC1` checkpoints, force-exit invariant §2.4.4,
atomic multi-asset swaps §3.3),
[PRIVACY-EDGE-CORRELATION.md](../PRIVACY-EDGE-CORRELATION.md)
(edge join keys, denomination ladder, queue deadlines, residuals
R1–R6), [BITVM-BRIDGE.md](../BITVM-BRIDGE.md) (1-of-n language,
wrapped-asset conditions, denomination facts),
[PEG-DESIGN.md](../PEG-DESIGN.md) (bond/oracle machinery cited
for Candidate F), [FEES.md](../FEES.md) and
[COST-MODEL.md](../COST-MODEL.md) (all Bitcoin vB figures;
*estimates* as marked there), [LAYER-NOTE.md](../LAYER-NOTE.md)
("provable" definitions), and the swap implementation in
`rust/crates/mastercoin-swap/src/` (`lib.rs`, `swap_leg.rs`,
`monero_leg.rs`, `shielded_leg.rs`, `dleq.rs` headers and
`SwapLeg` implementations) with `mastercoin-shielded` swap-lock
surface as referenced from those files.

**Public sources consulted (Dec 2026 web):** Gugger,
*Bitcoin–Monero Cross-chain Atomic Swap* (IACR ePrint
2020/1126) as the construction of record; COMIT/eigenwallet
(UnstoppableSwap lineage) protocol documentation and operator
pages for maker/taker roles, cancel (~24–30 blocks) and punish
(~144 blocks) parameters, quote min/max practice, anti-spam
deposits, and happy-path duration (~30–90 minutes); Farcaster
and BasicSwap as parallel implementations; independent 2026
explainers and privacy analyses of BTC<->XMR atomic swaps
(MoneroTracker guide; ZETO seam-privacy analysis) for the
no-cross-chain-hash property and lock-recognisability;
free-option/griefing literature for HTLC/adaptor swaps; Serai
project materials (FROST threshold design, Tributary framework)
and THORChain Monero-status reporting (FROST XMR vault, not live
through late 2026) for Candidate D; Haveno/RetoSwap and Bisq
documentation (2-of-3 multisig, bonded arbitrators) for
Candidate E; collateralised-synthetic public designs
(WrapSynth-class) and wrapped-Monero incident reporting for
Candidates D/F custody history; Monero FCMP++/Carrot public
status (stressnet, not mainnet; multisig unfinished on the new
system) for §1.2. Spread ranges (near-market to ~1% liquid,
1.5–3%+ small/illiquid) are *as reported* by 2026 public
atomic-swap guides, not measured by this run. Where public
sources disagreed on parameter values (e.g. 24 vs 30-block
cancel), this document reports the range and treats all values
as parameters to be chosen, never as constants.

**Could not be read or verified in this run:** issue threads
#306, #381, and #30 on GitHub (sandbox has no GitHub access; the
job brief's quotations and in-tree documents were used instead —
notably, "ordering registry / Scenario A" appears *only* in the
brief, and §8.2's treatment is explicitly an interface
specification against that name, not a summary of a document);
live maker books or completed-swap telemetry (no mainnet swap
was executed; no Monero or Bitcoin node was run); the full
`swap_lock`, `taproot_leg`, `daemon`, and `live` modules beyond
their interfaces as used by files listed above; and the current
audit status (if any) of in-tree DLEQ/adaptor code beyond its
unit tests — §9 step 2 assumes none. No code was built or tested
for this document; it is a *scope* whose inherited numbers keep
their estimate/measurement labels. **NOT BUILT (as a mainnet
route), NOT ACTIVATED, NOT AUDITED.**

---

*DESIGN SCOPE — not built, not activated, not audited. Estimates
labelled as estimates. No capability is claimed that the
mechanisms described do not support, and no custodian is hidden
by a plural noun.*
