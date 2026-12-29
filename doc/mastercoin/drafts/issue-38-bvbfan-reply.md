<!--
DRAFT COMMENT FOR GITHUB ISSUE #38 (mastercoin-MSC/mastercoin-core#38) IN REPLY TO @bvbfan (2026-12-28).
Do NOT post to GitHub until Antony reviews and approves.
-->

@bvbfan Both points hit the exact boundaries we want the post-v2 peg R&D to solve rather than paper over.

### 1. "The issuer and arbiter shouldn't have the power to spend the bond"

Agreed on the goal—and you're right about the difference between holder-chosen arbiters per property vs. a protocol-blessed federation.

Where the boundary sits:
- **For layer-native bonds (`BOND_RESERVE` in `PEG-DESIGN.md` §6.2):** that guarantee already holds. Neither the issuer nor any arbiter has a spend key over `BOND_RESERVE`; only deterministic epoch settlement debits it.
- **For raw L1 BTC locked in a vault:** stock Bitcoin Script without covenants cannot verify Mastercoin burn state directly, which is why the 3-of-5 prototype still had an issuer + quorum collusion residual. Since we aren't going to sit around waiting on a Bitcoin covenant soft fork, the path to remove ongoing arbiter spend power on stock Script is an **optimistic fraud-proof lock (1-of-N challenger)**—where any single honest watcher can cancel an unbacked withdrawal claim.
- **Why we're skipping raw BitVM2 for a post-quantum hybrid:** BitVM2's ~14.9M sat (~$14k) non-standard dispute cost is too expensive for ordinary vaults, raw BitVM3 blows up off-chain storage (40 GiB–5 TB), and 2026's pairing-based witness-encryption locks (`BABE`, ~22 MiB / ~$5 disputes) rely on `BN254` pairings that aren't quantum-safe. So we've spec'd a **dual-lane `P2WSH` hybrid** (`doc/mastercoin/design/PQ-HYBRID-BITVM-VAULT.md`):
  - **`P2WSH` at rest** (no exposed `P2TR` public key) + `WOTS+-SHA256` commitments;
  - **Lane A (`BABE`, ~22 MiB)** for fast everyday watchers + **Lane B (hash-only Garbled `Plonky3` STARK, `SHA-256` only)** as the post-quantum backstop—both resolving to a ~200 vB (~$5) `OP_SHA256` preimage disproof that cancels a fraudulent claim without ever letting a challenger sweep vault principal;
  - A **pluggable covenant backend** so we can run pre-signed `P2WSH` today and swap in **`P2MR + OP_TEMPLATEHASH`** (`126 vB` keyless template hop, zero setup committee) plus opt-in **`P2MR-CCV` ("Hash-CCV", `797 vB` direct omnibus partial withdrawals without operator fronting)** as Bitcoin activates covenants.
  - **Public push for Bitcoin covenants:** We aren't waiting passively on covenants, either—we're actively pushing for them publicly (starting on Delving Bitcoin around the Jan 2027 `Waystone` / `P2MR` post-quantum spec track), backed by a reproducible benchmark harness (`contrib/mastercoin/tools/pq_covenant_bench.py`) showing that post-quantum hash signatures don't `MuSig2`-aggregate (`10-of-10` stateless `BIP-363` `SHRINCS` / `SLH-DSA` bridge hops hit `58.8k–79.4k WU`, breaking BIP-431 TRUC's `40k WU` fee-bumping limit without `OP_TEMPLATEHASH`).

### 2. ">50% of oracles to move price, dump by a fraction not a mile"

Your comment surfaced a real looseness in `PEG-DESIGN.md` §3 as currently written (`1 ≤ t ≤ n ≤ 15` technically allows an issuer to configure a minority `t`, e.g. `1-of-5`), plus a timing improvement we can adopt without breaking flash-crash solvency:

1. **Consensus `>50%` quorum + full-window collection:** We should tighten Phase B at consensus to require **`t > n / 2` (with `n ≥ 3`)** and collect **every** distinct oracle attestation across the full `attest_window_blocks` window before taking the **median** (rather than closing the round early on the `t`-th tx). That way all live oracles are counted and moving the median requires `>50%` of active oracles. (Median strictly dominates a raw mean here because 1 rogue oracle can drag a mean arbitrarily by posting `0` or `10^12`, whereas the median ignores up to half the set.)
2. **Time-damping big moves instead of price-clamping them:** There's one subtle trap with a hard per-epoch price clamp or moving average at redemption: during a *real* −30% BTC crash, a lagged/clamped price overpays early redeemers in bond units at the stale higher price and drains the reserve for everyone behind them (breaking coverage-neutrality / the Terra test in §7.5). Instead of clamping the *number*, we can damp *time* on big moves: if a round's median jumps by `>15%`, issuance and bond withdrawals tighten immediately (`min(last_price, pending_price)`), while redemption settlement escalates from 1 epoch to **3 consecutive confirmed rounds/epochs** before promoting—giving everyone a multi-hour public cancel window to defeat a flash-spoof, while still settling a real sustained crash at its true coverage-neutral price.

Logged both in the post-v2 vault & peg R&D spec (`doc/mastercoin/design/PQ-HYBRID-BITVM-VAULT.md` §4). Appreciate you keeping the bar high on this.
