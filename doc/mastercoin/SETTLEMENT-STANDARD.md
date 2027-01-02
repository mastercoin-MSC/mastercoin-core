# Mastercoin Settlement v0

**Draft, not implemented.** Regtest and Signet only; unaudited; no real funds. Build and test on GitHub Actions after 5 Jan 2027. This narrows MUCS v1 (#889) to one BTC deal between two parties. No consensus change, no protocol fee, no required MSC.

## 1. Deal record

Lock the money before anyone performs. Neither party can take it alone. Both parties sign this record (`<…>` marks values to fill in):

```json
{"arbiter_policy":{"keys":["<A1>","<A2>"]},"asset":"BTC","depends_on":null,"fund_by":110,"milestones":[{"amount_sats":40000000,"condition":"home-a-closed","evidence":[{"claim":"inspection-passed","kind":"anchor","publisher":"<I>"},{"claim":"deed-recorded","issuer":"<T>","kind":"attestation"}]}],"network":{"chain":"bitcoin-regtest","genesis":"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"},"nonce":"<32 random bytes>","payee":"<S>","payer":"<P>","protocol_fee_sats":0,"refund_height":400,"spend_fee_sats":1000,"start_height":100,"total_sats":40000000,"v":0}
```

- **Encoding.** `C(x)` is RFC 8785 JSON: sorted ASCII keys, UTF-8, no whitespace. Allow only non-negative integers ≤ 2^53−1, null, arrays, objects (whose keys are restricted to the schema-defined ASCII field names, which may include `_`), and string values: `asset` must be `"BTC"` in v0, and all other string values must match `^[a-z0-9.-]+$`. Hex values are lowercase without `0x`; txids and genesis hashes use RPC display order. Require every field; reject unknown or duplicate fields, other types, non-canonical bytes and records over 16 KiB.
- **Fields.** Keys are valid x-only secp256k1 public keys, fresh per deal and network; `P`, `S` and arbiters must be distinct. Milestones (1–16, indexed from 0) sum to `total_sats` ≤ 2100000000000000. Each is at least `spend_fee_sats + 3,000`; `spend_fee_sats` is 1–25,000 and `protocol_fee_sats` is 0. v0 accepts only `"BTC"`.
- **Network and time.** `chain` is `bitcoin-mainnet`, `bitcoin-testnet3`, `bitcoin-signet` or `bitcoin-regtest`. Both network fields must match the verifier's own node; mainnet remains disabled. Heights satisfy `1 ≤ start_height < fund_by < refund_height < 500000000`. Do not broadcast funding after `fund_by`, or with fewer than 24 blocks left before `refund_height`.
- **Arbiters and links.** `arbiter_policy.keys` lists zero to two arbiters, primary first. `depends_on` is null or an earlier deal's hash on the same network; limit a chain to three deals. Backward links cannot form cycles.
- **Hash and signatures.** Define `H_t(m)` as the BIP-340 tagged hash with tag `Mastercoin-Settlement-v0/` followed by `t`. `D = H_deal(C(deal))`. Each party gives a 64-byte BIP-340 signature over `D`, sent alongside the deal. Changes require a new deal signed by both.
- **Funding.** Funding is one transaction using only SegWit inputs (non-malleable txid). Vout `i` pays milestone `i` exactly to its escrow; only payer change may follow. Before broadcast, both parties sign `H_funding(C({"deal":D,"txid":…}))` and persist the deal and binding. Other payments to the same scripts are not part of this deal.

## 2. Escrow template

Fund all milestones up front, one P2TR output each. Nobody performs before confirmation on their own node: 1 confirmation on Signet/regtest, at least 6 on mainnet ([#909](SWAP-PREFLIGHT-SPEC.md), #906).

The Taproot internal key is the BIP-341 NUMS point `50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`; there is no key-path spend. Leaves use version `0xc0` and start with `<K_i> OP_DROP`, where `K_i = H_escrow(D || u8(i))` (`D` as raw bytes).

| Leaf | Remainder of script | Witness, bottom to top | Payment |
|---|---|---|---|
| 0 | `<P> OP_CHECKSIGVERIFY <S> OP_CHECKSIG` | `sigS, sigP` | S; or P for agreed cancellation; or replacement escrow |
| 1 | `<refund_height> OP_CHECKLOCKTIMEVERIFY OP_DROP <P> OP_CHECKSIG` | `sigP` | P after timeout |
| 2 + 2j | `<S> OP_CHECKSIGVERIFY <A_j> OP_CHECKSIG` | `sigA_j, sigS` | S, on evidence |
| 3 + 2j | `<P> OP_CHECKSIGVERIFY <A_j> OP_CHECKSIG` | `sigA_j, sigP` | P, on disputed refund |

Build the tree by pairing adjacent nodes left to right at each level, carrying an unpaired last node upward unchanged (BIP-341 TapBranch). Append leaf script and control block to each witness; no annex.

Each spend has one input, its pinned milestone output. Vout 0 pays `amount_sats − spend_fee_sats` to the recipient's BIP-86 P2TR key; vout 1 is the zero-value receipt (§4). Use transaction version 2 and 64-byte `SIGHASH_DEFAULT` signatures. Use `nLockTime=0`, except timeout refunds, which use `nLockTime=refund_height`. Use `nSequence=0xfffffffd` throughout. Settle milestones in index order, waiting for confirmation between spends.

| Path or rule | Purpose and failure prevented |
|---|---|
| P + S | Normal release or agreed cancellation. Prevents unilateral theft. |
| Party + arbiter | Pays the payee if the payer withholds approval, or refunds the payer early. Limits griefing and avoids waiting for timeout. |
| P after CLTV | Payer alone recovers whatever remains, starting in block `refund_height + 1`. Prevents stuck funds. The payer must broadcast the refund; it is not automatic. |
| `K_i`, network | Binds every output to all deal terms, the milestone and the network. Prevents cross-deal and cross-network replay. |
| Recipient CPFP | Recipient spends its payout to add fees without changing the signed parent. Keeps fixed-fee transactions from being stranded. |

Bitcoin scripts here cannot enforce destinations or evidence: **signers must reconstruct and check the entire transaction before signing**. A colluding pair can steal. Release signatures also remain valid after timeout in Bitcoin consensus. Stop signing releases and dispute spends at tip `refund_height − 6`; sellers should not hand over goods later than that. After timeout, any earlier signed release can race the refund; the first confirmed spend wins.

Use v2 CPFP: Mastercoin Core 24.1 lacks TRUC relay policy. The [TRUC rescue proof](../../contrib/mastercoin/truc-rescue-proof/README.md) (#1094) covers BIP-431's limit of one child, at most 1,000 vB. Defer a v3/P2A profile until the supporting nodes are available.

## 3. Evidence checks

Release requires all 1–4 evidence items for that milestone. A dependent deal also requires the earlier deal's verified final receipt to show all released. Cancellation and timeout refunds need no evidence. Unknown, missing or unconfirmed data means refuse.

A proof is `{"claim":X,"sig":…,"anchor":…}`, where `X={"v":0,"network":…,"deal":D,"i":…,"claim":…,"record":…,"issued_at":…,"expires_at":…}`. The named publisher or issuer signs `H_claim(C(X))`. `record=SHA256(salt || document)` with a random 32-byte salt; documents and salts stay off chain. Match every field to the deal. Times are Unix seconds; reject `issued_at` more than 300 seconds ahead of the verifier's clock.

- **Anchored record:** `anchor={"txid":…,"vout":…}` identifies an `MCSA` evidence anchor (§4) for `H_claim(C(X))`, confirmed at or after `start_height` on the **verifier's own full node**. The anchor proves existence; the named publisher's signature connects it to this condition. `expires_at` is null.
- **Attestation:** `anchor=null`; the named issuer signs `X` with integer `expires_at > issued_at`. Refuse if the verifier's UTC time is ≥ `expires_at`.
- Never substitute an explorer, SPV proof or peer report for the local node. If the node is unsynced, refuse. Recompute after reorgs.

**The arbiter is a trust assumption**, as in #1134: it decides whether evidence satisfies the condition and must sign only the correct payment. Both parties, or the party and arbiter, verify evidence before a release.

- **Revocation:** either party (`P` or `S`) or the revoked arbiter (`A_j`) itself publishes a revocation anchor (§4) confirmed in the active chain at height `h_rev ≥ start_height`. Every input (at least one) of that transaction must spend the same authorized revoker's (`P`, `S`, or `A_j`) BIP-86 P2TR `scriptPubKey` (key-path tweaked with no script tree) via a key-path witness containing a single 64-byte `SIGHASH_DEFAULT` signature (no annex); this prevents third-party input or sighash grafting and lets the verifier authenticate and discover revocations entirely from its own unpruned node. Fail closed: ignore any revocation anchor if any input fails these checks or its spent output cannot be verified locally. Each party and arbiter should reserve a small output on its BIP-86 key for revocation before funding. **Ordering:** a valid revocation confirmed at height `h_rev` invalidates any spend using that arbiter confirmed at a strictly greater block height (`h_spend > h_rev`); a revocation confirmed in the same block (`h_rev == h_spend`) or a later block (`h_rev > h_spend`) does not invalidate that spend. Scan from `start_height` through the local chain tip before every disputed signature, using an unpruned node. Use the first non-revoked arbiter. Either party can therefore stop an arbiter quickly, at the cost of being able to delay arbitration.
- **Replacement:** the prelisted backup takes over automatically; with none left, only mutual settlement and timeout remain. To appoint an unlisted arbiter, both parties sign a new single-milestone deal and use leaf 0 to move that milestone directly into it. The new amount equals the old amount minus the spend fee; its funding binding names this migration transaction. Do this for each remaining milestone that needs replacement. A dependent deal cannot treat a migrated predecessor as completed.
- **Limit:** Bitcoin cannot disable an old arbiter leaf. Revocation binds honest signers; moving the funds or spending through timeout removes the old authority.

## 4. Receipt

Every spend carries its receipt, so the final payment and final outcome confirm together. Both formats below are zero-value raw Bitcoin `OP_RETURN` outputs, within the 83-byte script limit of [L1 anchors](L1-ANCHOR-SPEC.md).

**Receipt script:** `6a 48 || payload` (74 bytes).

| Offset | Size | Content |
|---|---:|---|
| 0 | 4 | `4d 53 30 52` (`MS0R`) |
| 4 | 1 | `00`, version |
| 5 | 1 | `00` partial; final codes: `01` all released, `02` all refunded, `03` mixed released/refunded, `04` includes a migration |
| 6 | 1 | milestone index `i` |
| 7 | 1 | `01` mutual release, `02` payee + arbiter release, `03` payer + arbiter refund, `04` timeout refund, `05` mutual cancellation, `06` migration |
| 8 | 32 | `D` |
| 40 | 32 | commitment `Z` |

`E_i={"evidence":[…],"i":i,"path":path}` (RFC 8785 sorted keys), where `i` is the milestone index integer (`0`–`15`, matching offset 6) and `path` is a JSON integer `1`–`6` equal to the unsigned byte value at offset 7 (`1` mutual release, `2` payee + arbiter release, `3` payer + arbiter refund, `4` timeout refund, `5` mutual cancellation, `6` migration). The `evidence` array contains lowercase hex strings according to `path`:

- Releases (`1`, `2`): `H_evidence(C(proof))` for each required evidence item in milestone requirement order; if `depends_on` is non-null, append the predecessor deal's final receipt transaction id (RPC display order) as the final element.
- Refunds and mutual cancellation (`3`, `4`, `5`): empty array `[]`.
- Migration (`6`): single-element array `[D_new]`, where `D_new` is the replacement deal's `D`.

For partial spends, `Z=H_partial(C(E_i))`; for the last milestone only, use the final code and `Z=H_final(C([E_0,…,E_n]))`.

**Evidence/revocation script:** `6a 46 || 4d 43 53 41 || 00 || kind || D || subject` (72 bytes). `MCSA` is followed by version `00`; `kind=01` sets `subject=H_claim(C(X))`, and `kind=02` sets `subject` to the revoked arbiter's 32-byte key. Reject noncanonical pushes, unknown codes or versions, and extra or missing bytes.

Keep and share the signed deal, funding binding and evidence with the next party. That party checks all of them, the funding outputs, and every spend against its own node: scripts, amounts, paths, absence of a valid revocation confirmed at a strictly lower block height (`h_rev < h_spend`) for each arbiter spend (§3), and receipt commitments. An `OP_RETURN` alone proves nothing. Attestation expiry is a check made before signing. **MSC is optional, only as a receipt**, in a separate transaction if desired; nothing here requires it. Protocol fees are $0. Bitcoin miner fees still apply.

## 5. Example: two linked home sales

Public [opportunity-networks housing example](https://algibdev.github.io/record/nic/white-paper/opportunity-networks/), with fictional parties and BTC amounts. Mira buys Leon's one-story home and, conditionally, sells her three-bedroom home to Nora.

Both records use the §1 schema, regtest, `start_height=100`, `spend_fee_sats=1000`, `protocol_fee_sats=0`, and different random nonces.

| | Deal A: `D_A` | Deal B: `D_B` |
|---|---|---|
| Payer → payee; both sign | Mira → Leon | Nora → Mira |
| BTC total; milestones | 40,000,000 sats. **A0:** 4,000,000; anchor by inspector I, `inspection-passed`. **A1:** 36,000,000; attestation by title issuer T, `deed-recorded` | 30,000,000 sats. **B0:** 30,000,000; attestation by title issuer U, `deed-recorded`, plus the implicit link |
| `fund_by`, `refund_height` | 110, 400 | 120, 500 |
| Arbiters; `depends_on` | [A1, A2]; null | [A3, A4]; `D_A` |
| Condition labels | `home-a-inspected`, `home-a-closed` | `home-b-closed` |

1. **Fund:** Mira and Leon bind and fund F_A, creating A0 and A1. After confirmation, Nora and Mira bind and fund F_B, creating B0. All money is now locked; no seller has handed over a deed.
2. **Release A:** I anchors the inspection record. Mira and Leon release A0: Leon gets 3,999,000 sats; receipt `00`. If Mira then stalls despite T's valid deed attestation, Leon and A1 release A1: Leon gets 35,999,000 sats; final receipt `01`.
3. **Conditional release B:** Nora and Mira verify A's final receipt and U's attestation, then release B0: Mira gets 29,999,000 sats; final receipt `01`. Nora retains both deals' records for a later buyer.
4. **Timeout:** in another run, A0 releases but A1's deed evidence never arrives. From block 401 Mira refunds A1 to herself: 35,999,000 sats, final receipt `03`. A0 remains paid. B refuses to release. From block 501 Nora refunds B0, receiving 29,999,000 sats, final receipt `02`; Nora and Mira could instead cancel earlier together.

The deals are ordered, **not atomic**. If A completes and B times out, A stays complete; Mira accepts that risk. B's later deadline leaves time to observe A, adapting the timing margins of #909 and #906.

## 6. Non-goals and threats

No matching or price discovery, no custody, and no oracle-free truth about the real world. v0 does not transfer legal property title, atomically settle linked deals, support other assets, or hide amounts.

| Threat | Mitigation and remaining risk |
|---|---|
| Theft or arbiter collusion | Two signatures per release; colluding signers can still redirect funds. |
| Disappearance or griefing | Arbiter, backup arbiter and CLTV; money may stay locked until timeout. |
| Revoked arbiter | Honest signers refuse; migrate to remove its script path. |
| False evidence | Parties name issuers; anchors and signatures do not prove real-world truth. |
| Replay, stale data, reorgs | Bound network and deal hashes, pinned funding, expiry, local confirmation checks. |
| Censorship or high fees | CPFP and signing cutoff; no guarantee of inclusion time. |
| Privacy loss | Salt document hashes; timing, amounts and links remain public. Keep records: losing them hinders later verification. |

## 7. Regtest proof after 5 Jan 2027

Reuse #1134's checks and regtest harness, but add this template: #1134 uses P2SH 2-of-3 and does not enforce this CLTV refund in Script.

1. **Fund:** sign and fund A; mine one block. Check both outputs. Verify refusal at zero confirmations, for a wrong amount, and for an unpinned funding output. Submit one-party spends; the node must reject them.
2. **Release:** release A0 mutually and A1 with payee + A1; CPFP one release. Verify exact payouts and receipts. B must refuse before A's final receipt and release afterward. In a separate deal, test payer + arbiter refund. Reject expired attestations and mismatched anchors.
3. **Timeout refund:** run the §5 timeout case. At tip 399, the refund must be rejected. Mine block 400, then broadcast and include the refund in block 401. Verify Mira's payout and receipt `03`; refund B after its deadline and verify `02`.
4. **Wrong-network replay:** separately alter the chain name and genesis hash; signatures must fail and scripts must differ. Reject foreign-network deals, evidence, revocations and receipts on the verifier.
5. **Revoked arbiter:** anchor A1's revocation. An honest payee must refuse to co-sign with A1, and verification must reject an A1 release confirmed at a strictly greater block height (`h_spend > h_rev`) while accepting one confirmed in the same block (`h_spend == h_rev`) or earlier. A2 must still work. An unauthorized revocation anchor (including one with a non-revoker input or non-`SIGHASH_DEFAULT` signature) must have no effect. Revoke A2: arbitration must stop, while migration and timeout refund still work in separate copies.

No implementation tests have been run for this draft.

## 8. Reducing arbiter trust (v1 direction, not part of v0)

v0 keeps one trust assumption: an arbiter decides disputes. Real-world facts always need someone to attest them, so the goal is to narrow, split and price that trust, not to claim it is gone. None of this is implemented or proven yet; each item needs its own regtest proof before it becomes normative.

| Measure | Mechanism | What it removes | What remains |
|---|---|---|---|
| Arbiter only in disputes | Already in v0: P + S and CLTV refund need no arbiter | Arbiter power over agreed or abandoned deals | Arbiter decides contested milestones |
| Oracle-attested release (DLC style) | Oracle announces nonce point `R` per condition. At funding, the payer gives the payee an adaptor signature on the leaf-0 release, encrypted to `S_pass = R + H(R‖P_O‖"pass")·P_O`. The oracle's published `s` for "pass" completes it. The oracle never sees the deal. | Payer stalling after a true attestation; the oracle cannot target one deal | Oracle can attest falsely; signing two outcomes for one `R` reveals its key |
| Threshold arbiters | 2-of-3 independent arbiters per dispute leaf, either `OP_CHECKSIGADD` in Script (auditable, no setup) or one FROST key (smaller, needs distributed key setup) | Single arbiter theft or bribery | Collusion of 2 of 3 arbiters |
| Chain-checkable conditions | Title holds from on-chain anchors (#1127), hash locks for delivery (buyer reveals a preimage on receipt), payment proofs from the verifier's own node | Human judgment for facts the chain can show | Facts outside the chain |
| Bonded or insured arbiters | Arbiters post a bond or carry insurance; rulings are anchored and tied to their key (Certified & Insured Arbiters backlog item) | Free cheating | Cost of enforcement outside Bitcoin |
| Small exposure | Per-milestone escrow, already in v0 | Whole-deal loss from one bad ruling | One milestone at risk |

Recommended v1 default: oracle-attested release for every milestone whose condition has a named issuer, with a 2-of-3 arbiter leaf only when the oracle is missing or contested. The honest claim then becomes: no single party can move funds, and facts come from signed public attestations. Covenants that would let Script restrict destinations (for example `OP_CHECKTEMPLATEVERIFY`) need a Bitcoin soft fork and are not planned.

Regtest proof, after 5 Jan 2027: complete an adaptor-signed release from a test oracle's `s`; refuse the wrong-outcome `s`; recover the oracle key from two conflicting attestations; spend a 2-of-3 arbiter leaf and reject 1-of-3.

## 9. Dollar payments (v1 direction, not part of v0)

Bitcoin Script cannot hold or move bank dollars. Mastercoin never takes custody of fiat; doing so would make the operator a money transmitter. Two modes keep the deal record, evidence and receipts from §1–§4 unchanged:

| Mode | Who holds the money | What Mastercoin adds | Trust that remains |
|---|---|---|---|
| On-chain dollars | The escrow itself: Omni USDT follows the Bitcoin address that holds it, so a multisig escrow like #1134 can hold USDT per milestone | Same release paths, receipts and refunds as BTC | Stablecoin issuer; exchange for bank on- and off-ramps |
| Fiat rail (bank, ACH, wire, Venmo Business or PayPal platform tools, card processors) | A licensed escrow agent, title company or payment platform | The signed deal, evidence and a signed release instruction anchored on Bitcoin; the provider's signed payout confirmation is recorded as the receipt evidence | The provider holds and moves the money; the record is neutral, auditable and cannot be backdated |

Card payments can be charged back for months, so they are never final at capture. A card-funded milestone counts as settled only after the processor attests that the chargeback window has closed, or after the processor accepts the chargeback risk in writing. Personal Venmo has no escrow and forbids business use; it is out of scope.

A fiat-rail receipt proves only what the provider attested. Refuse if the provider's attestation is missing, expired or unsigned, following the attestation rules in §3.

## 10. Other chains and Bitcoin layer 2s (v1 direction, not part of v0)

The deal record (§1), evidence format (§3) and receipt commitments (§4) do not depend on the escrow chain. A v1 profile may name a different chain for escrow or for an extra evidence anchor, as long as every hash stays bound to that chain's network identity. Bitcoin L1 remains the reference profile and the default anchor.

| Profile | Fits | Trust and limits |
|---|---|---|
| Bitcoin L1 (v0) | Records, anchors, escrows lasting weeks or months | ~10-minute blocks; miner fees per spend |
| Lightning hold invoices | Small, fast milestone payouts | Holds last hours to days and lock channel liquidity; not for long escrows |
| Liquid | Fast settlement, hidden amounts, USDT; introspection opcodes can restrict destinations | A federation of functionaries runs it |
| Other chains, such as an Ethereum L2 | A second evidence anchor where a partner app already runs | That chain's operator and upgrade risk; never the only anchor |

Adapters are added only when a real integration needs one. Mastercoin does not bridge MSC or other tokens across chains as part of this standard; bridges add custody risk that settlement does not need.

## 11. Anchoring cost (v1 direction, not part of v0)

Evidence anchors should cost the user nothing or almost nothing. Verifiers use the first method that fits:

1. **Ride along.** When a deal spend is already being broadcast, commit the batch fingerprint in that transaction: either in the receipt's `Z` commitment (§4) or as a pay-to-contract tweak of the recipient's output key. No extra transaction; a tweak adds no bytes. A tweaked commitment is discoverable only by parties holding the tweak data.
2. **Aggregated timestamp.** For records with no deal spend, submit the fingerprint to public OpenTimestamps calendars. The calendars combine many fingerprints into one Bitcoin transaction at no cost to the user. The final proof verifies against Bitcoin headers and the verifier's own node, not against the calendar. Proofs finalize only after the calendar's transaction confirms, typically within hours; until then the record counts as unanchored.
3. **Standalone anchor.** A dedicated `MCSA` transaction (about 155 vB for a 32-byte fingerprint with one P2TR input and change), broadcast at a low fee rate when timing is not urgent.

A partner may also anchor on another chain (§10), but never as the only anchor.

## 12. Latency and longevity (design rules)

Settlement must keep working when parties are far apart in time or space: offline for weeks, on another continent with poor links, or, in principle, light-minutes to light-years away.

1. **Self-contained proofs.** Every evidence bundle carries what a verifier needs to check it offline: the record commitment, the Merkle path, the anchoring transaction, and the header chain from a checkpoint the verifier already trusts. Verification never needs a round trip to the issuer or to any server.
2. **Latency-scaled timelocks.** Every refund and claim deadline is a parameter in the deal record, not a constant. It must exceed the worst-case round trip between parties plus confirmation time, with margin. Implementations refuse a deal whose deadlines are shorter than the declared link latency.
3. **One chain per consensus domain.** Parties that cannot share one Bitcoin chain, because the latency exceeds block timing, settle through one-way proofs and atomic swaps between chains, never through a shared chain stretched across the gap.
4. **Long-lived signatures.** Attestations meant to be valid for decades must name their signature scheme and allow a post-quantum scheme alongside Schnorr. SHA-256 commitments are the long-term anchor; signatures are re-attested before their scheme is considered weak.
