# Hash-Only Transition for Escrow, DLCs and Adaptor Swaps

**Status:** Design specification only — no code, no activation, no transactions. Issue #271, companion to [HASH-ONLY-CRYPTO-RESILIENCE.md](HASH-ONLY-CRYPTO-RESILIENCE.md) §2 (the "L2 Multisig Escrow, Mode A1 DLCs & Adaptor Swaps" row: SAFE at rest in `P2SH-P2WSH`, BROKEN at Tier 2 / Tier 3).
**Scope:** `rust/crates/mastercoin-escrow` and `rust/crates/mastercoin-swap` on `main` at 9173494e5f32. Every construction below is specified against the shipped code cited by file and line; where no hash-only replacement exists, this document says so plainly instead of inventing one.

---

## 1. Inventory: where ECDSA / Schnorr / adaptor signatures are load-bearing

### 1.1 Multisig escrow (`mastercoin-escrow`)

| Site | Mechanism today | Tier-2 break lets an attacker… |
| --- | --- | --- |
| `src/multisig.rs` — BIP-67 M-of-N P2SH redeemScript (`build_multisig_redeem_script`, `sign_p2sh_multisig_input`, `assemble_p2sh_multisig_script_sig`, `verify_p2sh_multisig_script_sig`) | ECDSA partial signatures over the legacy P2SH `SIGHASH_ALL` digest (`legacy_p2sh_sighash`) | **Steal**: forge any M partial signatures once the redeemScript (and thus the pubkeys) is revealed at spend time; at rest the HASH160 script hash hides the keys, so the exposure window opens at first spend and never closes for that escrow. |
| `src/flow.rs` — pre-signed `nLockTime` buyer refund (`build_refund_tx`, §1.6.1 pattern), release / split legs (`build_release_tx`, `plan_split_legs`, `sign_escrow_input`, `finalize_escrow_spend`) | The refund is an ECDSA co-signed transaction created *before* the funding broadcast | **Steal / grief**: a forged co-signature completes a release to the attacker's chosen outputs; the pre-signed refund itself is not forgeable into a different destination (its outputs are fixed at signing), but a Tier-2 attacker who obtains the refund's revealed pubkeys can race a forged release against the refund after `refund_locktime`. |
| `src/dispute.rs`, `src/reputation.rs` | Agent / arbiter authorisation is signature-based | **Forge**: impersonate an arbiter in a dispute ruling. Reputation records themselves are hash-chained (`src/receipt_merkle.rs`, SHA-256 leaf/node hashing with RFC-9162-style domain separation) and are **not** signature-dependent for integrity. |

Already hash-protected: the P2SH script hash at rest (HASH160), the P2WSH variant (SHA-256), receipt Merkle trees, and the WoT/bond overlay's hash-only PQ binding (`src/wot_pq.rs` — `HashMerkle` / WOTS+-SHA256 roots; see HASH-ONLY-CRYPTO-RESILIENCE.md §3.4). Escrow *identity and trust* therefore already have a hash-only path; escrow *spending authorisation* does not.

### 1.2 Mode A1 DLCs and oracle quorums (`mastercoin-escrow/src/dlc.rs`)

| Site | Mechanism today | Tier-2 break lets an attacker… |
| --- | --- | --- |
| Header (line 1–2) | "Mode A1 `P2SH-P2WSH` ECDSA Adaptor DLCs" and "`t`-of-`n` Schnorr Oracle Quorums" | — |
| `OracleAnnouncement` (line 134) | Schnorr oracle pubkey `P_O` + one-time nonce commitment `R_O` per event | **Forge**: with `sk_O` recovered by Shor, attest any outcome. |
| `OracleAttestation::sign` (line 484) | Schnorr attestation scalar `s = r_O + e * sk_O`; the outcome challenge `e` itself is a tagged SHA-256 hash (`outcome_challenge`, line 193) | **Forge**: produce a valid attestation for an outcome the oracle never announced; because DLC contract execution transactions (CETs) are adaptor-signed against the anticipated outcome point (`anticipated_outcome_point`, line 215), a forged attestation completes the CET paying the attacker-favourable outcome — **steal**, not merely grief. |
| `extract_equivocated_oracle_key` (line 596) | Two conflicting attestations under one nonce extract `sk_O` | This is a *deterrent*, not a defence at Tier 2: Shor recovers `sk_O` from `P_O` alone, silently, with no equivocation evidence. |
| `OracleQuorum` (line 619) | `t`-of-`n` distinct Schnorr oracles, matching event and outcomes | **Forge**: any `t` recovered keys forge a quorum attestation. Raising `t` raises classical cost only; it does not change the Tier-2 verdict. |
| `encode_adaptor_sig` / `decode_adaptor_sig` (lines 427 / 437) | 162-byte ECDSA adaptor signatures binding CETs to outcome points | **Forge / steal**: forge the adaptor pre-signature or extract-and-rebind; the CET set is only as strong as ECDSA. |

Already hash-protected: the outcome challenge is a hash; announcements bind event id, maturity height and outcome set by hash. What is *not* hash-protected is the attestation's authenticity — it rests entirely on Schnorr.

### 1.3 Adaptor swaps (`mastercoin-swap`)

| Site | Mechanism today | Tier-2 break lets an attacker… |
| --- | --- | --- |
| `src/secp340.rs` — `bip340_adaptor_presign` (line 840), `bip340_adaptor_complete` (line 928), `bip340_adaptor_extract` (line 963); BIP-340 sign/verify (lines 768 / 801); Taproot tweaks (line 723) | Schnorr adaptor pre-signatures locked to adaptor point `T = t*G`; completing a signature reveals `t`, which is the cross-leg secret | **Steal**: forge a completed signature on either leg without revealing a genuine `t`, or recover `t` from `T` by discrete log and claim one leg while refunding the other — atomicity itself is the discrete-log assumption. |
| `src/dleq.rs` (header, lines 4–5) | Zero-knowledge proof that a 192-bit adaptor secret `t` satisfies both `T_secp = t*G_secp` (BIP-340) and the Ed25519-side point for the Monero leg | **Forge**: the proof's soundness is discrete-log based on both curves; a Tier-2/3 attacker proves a false equality and locks the counterparty into an unclaimable leg — **grief escalating to steal** via the refund asymmetry (§3.3). |
| `src/taproot_leg.rs` | P2TR lock leg; header notes there is "no hashlock preimage" — atomicity is adaptor-only | **Steal**: the raw x-only pubkey is exposed at rest in the P2TR output (Tier 1 already), and the adaptor completion is forgeable at Tier 2. This is the weakest leg in the swap stack today. |
| `src/monero_leg.rs` | Monero leg keyed to the same adaptor secret via the DLEQ equality | See §3.3: Monero has no hash-locked spend path; there is no hash-only equivalent to substitute. |
| `src/swap_leg.rs` — `SwapSession`, timelocked refunds (default leg A 144 blocks / leg B 72 blocks in tests) | Refund transactions are ordinary signed spends after timelock expiry | **Grief**: refunds remain *available* at Tier 2 (anyone can forge, so the honest party can also forge their own refund), but a forged claim can race an honest refund. Timelocks bound the loss window; they do not restore atomicity. |

Already hash-protected: swap session/journal hashing (`src/daemon.rs` binds `t_secp`, `t_ed` and the claim sighash under SHA-256 for session integrity) — integrity of the *record*, not authorisation of the *spend*.

---

## 2. Design principle

A replacement counts as hash-only here only if its authorisation security reduces to a hash preimage / second-preimage assumption (SHA-256, SHA-3/SHAKE256, HASH160) or to a hash-based signature (WOTS+ / SLH-DSA as shipped for shielded v3 and MCQR). Constructions that merely *hide* an ECC key behind a hash until spend time are Tier-1 mitigations, not Tier-2 replacements, and are labelled as such.

---

## 3. Replacement constructions, per family

### 3.1 Multisig escrow

**E1 — Hash-locked release with WOTS+/SLH-DSA agent authorisation (hash-only, ships before QSB activation).**
The escrow redeemScript keeps its P2SH-P2WSH form, but the M-of-N ECDSA branch is supplemented — and for long-lived escrows replaced — by:

- a **hashlock branch**: `OP_SHA256 <H(release_preimage)> OP_EQUALVERIFY`, where the release preimage is generated by the buyer at funding time and revealed only to the seller (and, in dispute, to the agent) over the existing shielded/PSK channel. Reveal of the preimage *is* the buyer's release authorisation — no signature is involved, so there is nothing for Shor to forge.
- a **WOTS+ agent branch**: each agent registers a HashMerkle root at funding time (the `wot_pq` machinery already shipped). An agent authorises a split or a dispute refund by revealing a WOTS+ signature at a fresh, reserve-ahead leaf (the persisted-state discipline specified for Wave 1 applies verbatim: no leaf reuse, counter persisted before signing). Script cannot verify WOTS+ today, so this branch is enforced at the Mastercoin layer: the release transaction must carry the agent's WOTS+ authorisation in its Mastercoin payload, and indexers reject releases without one. This is an L2 rule, honestly labelled — it stops honest-indexer acceptance of forged releases, it does not stop a miner including a bare script-valid spend. See E2 for the L1 form.
- the **pre-signed `nLockTime` refund stays**, unchanged: its outputs were fixed before any pubkey was revealed, so it is the one ECDSA artefact whose Tier-2 exposure is only the race noted in §1.1. New escrows SHOULD set `refund_locktime` as short as the trade allows to shrink that race.

**E2 — QSB escrow (hash-only at L1, gated on QSB activation, issue #65).**
Once QSB spends activate, the escrow funding output itself becomes a QSB output whose spend authorisation is a hash-based (HORS/WOTS+-family) signature verifiable by consensus. At that point E1's L2-only agent branch is retired: agent authorisation moves into the QSB spend itself. E2 is the only construction in this section that makes escrow *consensus-enforced* hash-only; everything before it is mitigation plus L2 enforcement.

**Residual risk accepted:** between funding and QSB activation, a Tier-2 attacker with miner cooperation can include a script-valid forged ECDSA spend that L2 rules reject — the funds move on L1 while the Mastercoin ledger refuses the release, creating a split-view dispute. Mitigation: keep long-lived escrow balances small, prefer short refund windows, and migrate to E2 at activation. There is no construction on today's script system that removes this residual; this spec does not pretend otherwise.

### 3.2 Mode A1 DLCs and oracle quorums

**D1 — Hash-commitment reveal oracles (replaces Schnorr attestation authenticity).**
Per event, each oracle publishes, *before* the outcome is knowable, a vector of commitments `C_i = SHA-256("Mastercoin:DLC:OracleReveal:v1" || event_id || outcome_i || r_i)` — one per possible outcome, `r_i` a fresh 256-bit secret per outcome. Attestation is *revelation*: the oracle publishes `r_i` for the realised outcome, and anyone verifies it against `C_i`. Properties:

- **Unforgeability** is preimage resistance (128-bit post-quantum under Grover) — no key to recover, nothing to Shor.
- **Equivocation** becomes impossible rather than merely punishable: the oracle cannot reveal two outcomes' preimages it did not commit to, and revealing two committed preimages is publicly visible in a way that maps to the existing equivocation handling (the oracle is simply dropped; there is no key to extract because there is no key).
- **What is lost:** non-interactive anticipated-outcome adaptor points. A CET can no longer be adaptor-locked to `s*G` before the outcome. CETs are therefore replaced by **hash-locked outcome branches** (D2). Also lost: compactness — an attestation is a 32-byte reveal plus the commitment list, comparable to today; and *deniability* changes — a reveal is transferable evidence, exactly as a Schnorr attestation is, so nothing is lost there.
- **What is gained:** Tier-2/Tier-3 survival, and oracle liveness is separable from oracle honesty — a silent oracle is replaced by waiting for another quorum member's reveal (see D3).

**D2 — Hash-locked CET branches.**
The DLC funding output (P2SH-P2WSH, never P2TR — the §2 audit rule becomes a hard requirement for Mode A1) carries one hashlock branch per outcome: `OP_SHA256 <C_i> OP_EQUALVERIFY <payee_i script>`, plus the existing pre-signed timelocked refund branch. Revealing `r_i` selects the outcome branch. Payout scripts per outcome are fixed at funding, so a reveal cannot redirect funds. Contract size grows linearly in outcomes; for numeric DLCs with many outcomes, outcomes MUST be bucketed so the branch count stays within the 520-byte P2SH redeemScript limit noted in `multisig.rs` — contracts needing more buckets than fit are out of scope for D2 and wait for the QSB/covenant form (D4).

**D3 — Quorum redesign.**
`t`-of-`n` Schnorr becomes `t`-of-`n` *reveal*: the funding script / L2 rule requires reveals from `t` distinct oracles for the *same* outcome index before that outcome's branch is treated as final at the Mastercoin layer (the script branch itself opens on the first reveal — the quorum rule is L2 finality, honestly labelled as in E1). Security gained: forgery needs `t` preimage breaks instead of `t` key recoveries. Security lost: none cryptographically; operationally, oracles must now safeguard per-event preimage sets instead of one key, and preimage loss = oracle silence for that event (mitigated by `n - t` spares).

**D4 — QSB/covenant form (gated).**
Post-activation, CET branches can be expressed as QSB/covenant scripts with consensus-enforced quorum reveals. D4 removes the L2-finality caveat of D3. It is gated on the same #65 activation as E2 and MUST NOT be pre-announced as available before then.

### 3.3 Adaptor swaps, including the Monero path

**Honest headline: there is no hash-only drop-in replacement for adaptor-signature atomicity, and this spec does not invent one.** Atomicity in the shipped swap is *defined by* a discrete-log equality (`t` behind `T` on two curves, proven by `dleq.rs`). Hash functions give no equivalent of "reveal the same secret by completing a signature on chain A that you cannot complete on chain B without it" — except the older construction the adaptor design replaced:

**S1 — Classic HTLC hashlock swaps (hash-only, available today, strictly weaker UX).**
Both legs lock to `OP_SHA256 <H(x)>` with staggered timelocks (the `swap_leg.rs` refund pattern, leg A longer than leg B). Revealing `x` on one leg reveals it for the other. This *is* hash-only and Tier-2/Tier-3 sound as a lock. What is lost versus adaptors, plainly:
- **Privacy**: `H(x)` links the two legs publicly; adaptor swaps are unlinkable, HTLC swaps are not.
- **Script visibility**: the hashlock branch is visible on the Taproot leg if one is used — therefore the BTC leg MUST move from `taproot_leg.rs` (P2TR) to a P2WSH hashlock for S1. There is no hash-only P2TR lock.
- **Monero leg**: Monero has no script and no hashlock spend condition. The shipped Monero leg works because the adaptor secret *is* a Monero key component. Under S1 the Monero side can only be locked by key-splitting tricks tied to `x`'s hash — no deployed, audited construction exists in this codebase, and specifying an unaudited one here would be exactly the vibes-based design this issue exists to prevent. **S1 therefore covers BTC↔Mastercoin-asset legs only; the BTC↔XMR adaptor swap has no hash-only replacement and its residual risk is accepted/mitigated operationally**: keep swap sizes and lock durations small, prefer the stagenet-proven path only while Tier 0/1 holds, and treat a credible Tier-2 break as a stop condition for opening new adaptor swaps (in-flight swaps complete or refund inside their timelocks, which bound exposure to the lock window).

**S2 — WOTS+-authorised coordinator fallback (partial, L2 only).**
For Mastercoin-asset legs, a swap leg locked on the Mastercoin layer can add a WOTS+ authorisation requirement (as in E1), so a forged ECC claim alone is not accepted by indexers. This hardens the Mastercoin leg only; it does nothing for the BTC or XMR legs, and it inherits E1's split-view caveat. It is a mitigation, not atomicity.

**S3 — QSB leg (gated, partial).**
Post-#65, the Mastercoin/BTC-side leg can be a QSB output, making that leg's authorisation hash-only at consensus. Cross-chain atomicity against XMR still rests on the adaptor/DLEQ equality for the XMR side. S3 removes the BTC leg's at-rest and forgery exposure; it does not make the swap as a whole hash-only.

---

## 4. Migration ordering

**Can ship before QSB activation (#65), in this order:**
1. Policy (immediate, no code): Mode A1 DLC and escrow funding MUST be P2SH-P2WSH; new P2TR swap locks SHOULD be discouraged in favour of P2WSH where the counterparty accepts it. (Documentation + CLI warnings.)
2. D1/D3 oracle commitment-reveal format and quorum-finality rule (new event format version; Schnorr events remain valid for existing contracts until their maturity).
3. D2 hash-locked CET branches for small-outcome contracts (within the P2SH size limit).
4. E1 hashlock release branch + WOTS+ agent authorisation for new escrows.
5. S1 HTLC path for BTC↔Mastercoin-asset swaps, P2WSH only.

**Gated on QSB activation (#65) — do not build against mainnet before it:**
6. E2 QSB escrow outputs; D4 covenant DLCs; S3 QSB swap leg.

**Never (on current evidence):** a hash-only BTC↔XMR atomic swap. Revisit only if Monero gains a hash-locked spend path or a peer-reviewed hash-only cross-curve construction appears.

---

## 5. Open questions for Antony

- Q1: Is the E1/D3 "L2-enforced, L1-split-view possible" caveat acceptable as an interim posture, or should long-lived escrow/DLC balances be capped (or paused) until E2/D4 land at QSB activation?
- Q2: D2's P2SH size limit buckets numeric DLC outcomes — what maximum branch count / bucket granularity is acceptable for Mode A1 contracts?
- Q3: For S1, is the loss of swap unlinkability (public `H(x)` linking legs) acceptable for BTC↔Mastercoin-asset swaps, or are adaptor swaps to remain the only offered path (accepting the Tier-2 stop condition in §3.3)?
- Q4: Should a credible Tier-2 break be a *protocol* stop condition for new adaptor swaps (indexers reject new swap announcements), or an operational guideline only?
- Q5: Oracle operators under D1 must safeguard per-event preimages — is the existing WoT/bond overlay the right place to bond oracle preimage custody (slash on proven double-reveal), or is that a separate design?

---

## 6. Non-goals

No code in the job that produced this spec; no changes to consensus, activation heights, or the QSB milestone (#65); no transactions; no claim that any construction above is implemented. Each numbered construction (E1, E2, D1–D4, S1–S3) is sized to be filed as its own follow-up build job verbatim from this document.
