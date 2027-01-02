# Adversarial Red-Team Audit: Mastercoin Atomic Swaps (Pre-Tester Hardening)

- **Date:** 2026-12-26
- **Auditor:** Gemini Red-Team Lane (vo-lenovo)
- **Target:** Pre-tester hardening before external testers hit Discussion `#916` (tracking `#873`)
- **Audited Commit (`main`):** `60c5fcec6b634569c21feb736476a368db1d2c45`
- **PRs Inspected:**
  - `#810` (MERGED — Monero lock verification & Watchtower hardening)
  - `#873` (MERGED — 17 swap crypto/leg security fixes)
  - `#879` (MERGED — Live BTC <-> XMR daemon/CLI & Watchtower CLI)
  - `#885` (MERGED — Direct 1-hop BTC Taproot <-> Arbitrum USDT atomic swaps)
  - `#891` (MERGED — Zero-trust pre-flight safety receipt verifier)
  - `#890` (**OPEN** — Universal `UtxoAdapter` for BTC/LTC P2WSH & DOGE P2SH dual-secret CLTV HTLC)
- **Executable Regression Repro Suite:** [`rust/crates/mastercoin-swap/tests/redteam_atomic_swap_20261226.rs`](../../../rust/crates/mastercoin-swap/tests/redteam_atomic_swap_20261226.rs) (non-invasive; zero production code modified in this Draft PR)

---

## Executive Summary & Pre-Tester Verdict

**Verdict: DO NOT direct external mainnet/real-value testers onto `EvmAdapter`, `SolanaAdapter`, `UtxoAdapter` (PR `#890`), `ShieldedPoolLeg`, or `mastercoin-preflight` until Critical findings C-1 through C-8 are patched.**

While recent hardening PRs (`#810`, `#873`, `#885`) closed major issues in the core 128-round `secp256k1 <-> Ed25519` DLEQ proof (`dleq.rs`), BIP-340/341 Taproot math (`secp340.rs`), and 2-of-2 MuSig2 `btc_evm_swap.rs`, adversarial red-teaming uncovered **8 Critical**, **12 High**, and **8 Medium** exploitable findings across `main` and open PR `#890` spanning all four requested attack classes:

| Severity | Count | Key Themes |
| --- | ---: | --- |
| **CRITICAL** | **8** | Dual-key Taproot refund 65-byte `SIGHASH_ALL` bypass (`live.rs`), PR `#890` instant UTXO theft & uncoupled hashlock/key XMR stranding, `EvmAdapter` skipped bytecode pin / 5-min mainnet `t1` / reverted-tx secret leak, `SolanaAdapter` missing account owner + Token-2022 traps + unsigned wire blobs, `ShieldedPoolLeg` unverified `presig` secret theft, `safety_receipt` endorsing RBF-stealable `P + T` & uncoupled BTC/Omni locks |
| **HIGH** | **12** | `daemon.rs` unauthenticated `prepare_btc_funding` UTXO-locking wallet freeze + `generate_from_keys` retry lockout + `xmr_restore_height=0` mutex DoS + post-broadcast crash amnesia, `live.rs` stale `btc_claim_txid` reorg deadlock, `monero_leg.rs` `locked=true` 1-conf & empty-address bypass, `taproot_leg.rs` fixed-fee / non-RBF pinning, `clearinghouse.rs` 2-hop shared-`t` linkability + `u64::MAX` DoS, `journal.rs` naive JSON shadowing & concurrent Watchtower clobber, `btc_rpc.rs` silent SOCKS5 isolation downgrade, `ln_leg.rs` 40-vs-144 block timelock inversion & canceled-HTLC poisoning, `pay_intent.rs` zero checksums & mainnet paymaster hijack, `btc_evm_swap.rs` CSV-vs-`t1` drift & 6-conf `t1` burn, `adapter/evm.rs` speculative `nextNonce()` race |
| **MEDIUM** | **8** | `MastercoinXmrEvmSwap.sol` permissionless `claim`/`refund` front-running `payout_override` + rebasing tokens, `PrivateLinkServer` in-memory replay cache eviction + `localhost` DNS leak, `SolanaAdapter` non-canonical scalar `>= ED_L` breaking Monero sweep, `EvmAdapter` 250k Arbitrum gas limit, `utxo_leg.rs` / `omni_leg.rs` / `dest_rule.rs` / `easy_exchange.rs` guard gaps |

---

## CRITICAL Findings

### RT-C1 — Dual-Key Taproot CSV Refund 65-Byte `SIGHASH_ALL` Witness Permanently Breaks Taker's XMR Refund Recovery
- **Attack Class:** Fund Theft / Stranding & Griefing
- **Location:** `rust/crates/mastercoin-swap/src/live.rs:987-995` (`resume_swap_from_journal`, Taker role) and `rust/crates/mastercoin-swap/src/live.rs:1141-1146` (Maker role)
- **Repro Test:** `repro_rt_c1_taproot_dual_refund_65byte_sighash_all_breaks_taker_xmr_refund`
- **Exploit Scenario:**
  1. In `build_csv_refund_tapscript_dual` (`taproot_leg.rs:94-108`), the CSV refund leaf executes `<maker_xonly> OP_CHECKSIGVERIFY <taker_xonly> OP_CHECKSIG`.
  2. Taker pre-signs `witness[0]` (`taker_completed_sig`, 64-byte `SIGHASH_DEFAULT`) under Maker's Monero spend share `S_maker_secp` so Maker's CSV refund reveals `s_maker` on-chain.
  3. After CSV maturity, a malicious Maker signs `witness[1]` (`maker_sig`) with Maker's own key using **explicit `SIGHASH_ALL` (`0x01`)**, producing a **65-byte** BIP-341 Tapscript signature (`sig64 || 0x01`). Because `taker_completed_sig` does not commit to `witness[1]`, this transaction is **100% Bitcoin consensus-valid AND standard-relayed by Bitcoin Core on mainnet**.
  4. Maker reclaims 100% of BTC on-chain. When Taker's Watchtower or `resume_swap_from_journal` inspects the confirmed refund transaction, `live.rs:987-995` enforces:
     ```rust
     if spend_input.witness.len() != 4
         || spend_input.witness[0].len() != 64
         || spend_input.witness[1].len() != 64
     ```
  5. `witness[1].len() == 65` fails the check with `SwapError::InvalidProof`, **permanently blinding Taker's automated Watchtower and recovery CLI from extracting `s_maker` and sweeping its locked XMR** (and a BIP-341 annex at `witness[4]` similarly breaks `witness.len() != 4`).
- **Why Existing Guards Fail:** The parser assumes Maker will use `build_refund_dual`'s 64-byte `SIGHASH_DEFAULT` template rather than any consensus-valid Tapscript witness.
- **Concrete Fix Spec for Muse Code:**
  - Strip an optional BIP-341 annex (last witness item starting with `0x50` when `witness.len() >= 2`) before indexing.
  - Accept `witness[1].len() == 64 || witness[1].len() == 65` (and for `witness[0]`, accept 64-byte `SIGHASH_DEFAULT` or slice `&witness[0][..64]` when `len == 65`, verifying the extracted scalar via `extract_maker_share_from_refund_sig` against `maker_share_secp` and `xmr_lock_spend_pk`).
  - Apply the same annex-tolerant, 64/65-byte witness recognition in the Maker-side `is_our_csv_refund` check (`live.rs:1141-1146`).

---

### RT-C2 — PR `#890` (`UtxoAdapter`): Instant Unconditional Theft of Alice's BTC/LTC/DOGE Lock & Cryptographically Uncoupled Hashlock/Key XMR Stranding
- **Attack Class:** Fund Theft & Counterfeit Locks (**Blocks merge of PR `#890`**)
- **Location:** PR `#890` (`rust/crates/mastercoin-swap/src/adapter/utxo.rs:514-567` `build_dual_secret_htlc_script`, `:1082-1197` `verify_lock_finalized` / `fund_counterparty_lock` / `signal_xmr_locked_ready` / `claim_with_secret_s_b` / `inspect_settlement`)
- **Exploit Scenario (Two Independent Total-Loss Exploits):**
  1. **Instant Unconditional Theft Without Locking XMR:** Under `CounterpartySettlementAdapter`, Alice locks BTC/LTC/DOGE first (`fund_counterparty_lock`), and Bob locks XMR second. However, `build_dual_secret_htlc_script` never encodes `t0_height` into the script, `signal_xmr_locked_ready` is a no-op (`Ok(None)`), and the `OP_IF` claim branch requires **only** Bob's own `(s_b, sig(s_b))` which Bob generated before Alice funded! The instant Alice broadcasts `fund_counterparty_lock`, Bob calls `claim_with_secret_s_b` and steals 100% of Alice's BTC/LTC/DOGE without locking a single piconero of XMR.
  2. **Uncoupled `OP_SHA256` Hashlock vs. `S_a` / `S_b` Allows Unilateral XMR Stranding:** Bitcoin/Litecoin/Dogecoin Script checks `SHA256(preimage) == hash` and `ECDSA_Verify(S, sig)` independently — there is **no ZK proof** proving `SHA256(s_a) == refund_hash` (where `s_a * G == S_a`). Hashing `claim_hash`/`refund_hash` into `dleq_domain_context` only feeds them into the Fiat-Shamir challenge; it does NOT bind the preimage to the discrete log. Malicious Alice picks genuine `s_a` (valid 128-round DLEQ) and unrelated `fake_r != s_a`, setting `refund_hash = SHA256(fake_r)`. `verify_lock_finalized` passes and Bob locks XMR. At `t1_height`, Alice reclaims 100% of her BTC/LTC/DOGE with `(sig(s_a), fake_r)`. Bob's `inspect_settlement` fails `verify_utxo_secret_binding(fake_r, S_a, refund_hash)` after the spend is irreversible — `s_a` is never revealed and **Bob's XMR is permanently burned**. (Symmetrically, Bob can set `claim_hash = SHA256(fake_b)`.)
- **Why Existing Guards Fail:** Off-chain `verify_utxo_secret_binding` runs only *after* on-chain settlement, and `t0_height` is unenforceable in the HTLC script.
- **Concrete Fix Spec for Muse Code:**
  - Do **not** merge PR `#890` in its current hashlock HTLC form.
  - On Taproot-capable chains (BTC, LTC), use BIP-327 2-of-2 MuSig2 Taproot adaptor signatures (matching `btc_evm_swap.rs`) so Bob cannot claim until Alice co-signs after observing confirmed XMR, and signature completion algebraically reveals `s_b`/`s_a`.
  - On non-Taproot chains (DOGE), use 2-of-2 P2SH multisig with **ECDSA adaptor signatures** (eliminating SHA-256 preimage decoupling and unilateral early claims), or require a succinct ZK proof of `SHA256(s) == hash && s * G == S` PLUS a 2-of-2 pre-signed claim/refund covenant.

---

### RT-C3 — `EvmAdapter::verify_lock_finalized` Skips Escrow Bytecode Verification AND Accepts a 5-Minute Claim Window on Arbitrum Mainnet
- **Attack Class:** Counterfeit Locks & Asymmetric Timelock Theft
- **Location:** `rust/crates/mastercoin-swap/src/adapter/evm.rs:230` (`EvmAdapter::new`), `:694-698` (`validate_params`), `:767-833` (`verify_lock_finalized`)
- **Repro Test:** `repro_rt_c2_evm_verify_lock_finalized_skips_bytecode_pin_and_mainnet_t1_window`
- **Exploit Scenario:**
  1. **Fake Escrow Contract Forgery:** Unlike `verify_lock_finalized_same_curve` (`evm.rs:610`), `EvmAdapter::verify_lock_finalized` (used for XMR <-> EVM swaps) **never calls `self.verify_escrow_bytecode(tag)`** — even when `expected_escrow_code_hash` is explicitly configured! Furthermore, `EvmAdapter::new` defaults `expected_escrow_code_hash: None`. A malicious Alice deploys a stub contract at `p.escrow` whose `swaps(bytes32)` returns `Stage::Ready` (`2`) while holding zero USDT/ETH and reverting on `claim()`. Bob verifies the lock and locks real XMR.
  2. **5-Minute Mainnet Claim Window:** `validate_params` checks only `p.t1 >= p.t0 + 300`, and `verify_lock_finalized` never enforces `MAINNET_CLAIM_WINDOW_SECS` (26h > Arbitrum's 24h L1 delayed-inbox force-inclusion delay). Alice locks USDT on Arbitrum One with `t1 = t0 + 300`, Bob locks XMR, and any 5-minute sequencer delay/congestion lets Alice refund at `t1` (and with RT-C4 steal Bob's XMR if Bob broadcasts `claim` late).
- **Concrete Fix Spec for Muse Code:**
  - Require a non-optional canonical `expected_escrow_code_hash` on mainnet (defaulting to the pinned compiled `MastercoinXmrEvmSwap.sol` runtime code hash).
  - Invoke `self.verify_escrow_bytecode(tag)?` inside `verify_lock_finalized`, `inspect_settlement`, `claim_with_secret_s_b`, `refund_with_secret_s_a`, and `signal_xmr_locked_ready`.
  - Enforce `p.t1 >= p.t0.saturating_add(MAINNET_CLAIM_WINDOW_SECS)` on mainnet (and `TESTNET_CLAIM_WINDOW_SECS` on testnet) inside `validate_params` and `verify_lock_finalized`.

---

### RT-C4 — `EvmAdapter::claim_with_secret_s_b` & `refund_with_secret_s_a` Broadcast Secrets in Plaintext Without On-Chain Stage/Timelock Pre-Checks (Reverted-Tx Secret Theft)
- **Attack Class:** Fund Theft & Timelock Race
- **Location:** `rust/crates/mastercoin-swap/src/adapter/evm.rs:857-889` (`claim_with_secret_s_b`, `refund_with_secret_s_a`)
- **Repro Test:** `repro_rt_c3_evm_claim_broadcasts_plaintext_secret_before_t0_on_pending_swap`
- **Exploit Scenario:**
  - Neither method checks on-chain `swaps(swap_id)`, `latest` block timestamp vs. `(t0, t1)`, or `eth_call` simulation before calling `eth_sendRawTransaction` with `secret` in plaintext calldata.
  - If Bob calls `claim_with_secret_s_b` while `Stage.Pending && now < t0` (Alice never called `setReady`), or after an early-abort refund, or within seconds of `t1` where block inclusion crosses `t1`, the tx **reverts on-chain (`InvalidStage`) while permanently exposing `s_b` in mempool/block calldata**. Alice extracts `s_b`, refunds USDT at `t1`, and sweeps Bob's XMR with `s_a + s_b`. The exact symmetric attack leaks `s_a` if Alice broadcasts `refund_with_secret_s_a` during `[t0, t1)` or `Stage.Ready`.
- **Concrete Fix Spec for Muse Code:**
  - Before signing/broadcasting in `claim_with_secret_s_b`, verify `eth_chainId`, `verify_escrow_bytecode("latest")`, `h.swap_id == compute_evm_swap_id(...)`, live `swaps(h.swap_id)` stage (`Ready` or `Pending && latest.ts >= t0`), remaining margin `latest.ts + CLAIM_SAFETY_MARGIN <= t1` (e.g., >= 900s), and a passing `eth_call` dry-run.
  - Enforce symmetric pre-broadcast checks in `refund_with_secret_s_a`: `(Pending && latest.ts + EARLY_REFUND_MARGIN < t0)` OR `((Pending || Ready) && latest.ts >= t1)` plus `eth_call` dry-run.

---

### RT-C5 — `SolanaAdapter`: Missing Account Owner Check, Broken PDA Derivation, Zero Lamports/SPL/Token-2022 Verification, Missing `getGenesisHash`, and Unsigned Non-Solana Wire Blobs
- **Attack Class:** Counterfeit Locks, Token-2022 Traps & Unclaimable Funds
- **Location:** `rust/crates/mastercoin-swap/src/adapter/solana.rs:221-228` (`derive_solana_escrow_pda`), `:374-381` (`get_account_data_hex`), `:464-476` (`build_instruction_envelope`), `:514-665` (`verify_lock_finalized`, `fund_counterparty_lock`, `claim_with_secret_s_b`, `refund_with_secret_s_a`)
- **Repro Test:** `repro_rt_c4_solana_verify_lock_accepts_attacker_owned_zero_lamport_account`
- **Exploit Scenario:**
  1. **Zero Account Owner / Lamports Check:** `get_account_data_hex` discards `owner`, `lamports`, and `executable` from `getAccountInfo`. An attacker creates a 0-lamport System-Program or attacker-program account containing 257 forged `SolanaEscrowAccount` bytes; `verify_lock_finalized` mints `VerifiedCounterpartyLock` with zero locked SOL/tokens!
  2. **Broken PDA Derivation:** `derive_solana_escrow_pda` hashes `SHA256("escrow" || swap_id || program_id || "ProgramDerivedAddress")` with **no bump seed and no off-curve Ed25519 check** — ~50% of outputs lie on-curve (impossible for a Solana program to sign via `invoke_signed`), and none match `Pubkey::find_program_address`.
  3. **Complete Absence of SPL & Token-2022 Extension Checks:** `verify_lock_finalized` never inspects the mint account or escrow vault ATA. Malicious Token-2022 mints with **Permanent Delegate** (drains escrow vault after Bob locks XMR), **Transfer Hook** (reverts Bob's `claim` while allowing Alice's `refund`), **Transfer Fee** (100% skim), **Freeze Authority**, **Close Authority**, or **NonTransferable/Pausable** extensions pass unchallenged.
  4. **Missing `getGenesisHash`:** Devnet/Testnet RPCs pass as `SolanaCluster::MainnetBeta`.
  5. **Non-Solana Unsigned Wire Envelopes:** `build_instruction_envelope` sends `[tag || swap_id || pda || ascii_blockhash || payload]` (no Solana Message header, no Ed25519 signature) — rejected by every real validator while leaking raw `s_b`/`s_a` over plaintext HTTP in `claim_with_secret_s_b`/`refund_with_secret_s_a`.
- **Concrete Fix Spec for Muse Code:**
  - Fail closed (`Err(SwapError::InvalidState("SolanaAdapter requires on-chain Anchor program & Ed25519 tx serializer"))`) on mainnet until:
    1. Canonical off-curve `find_program_address(&[b"escrow", &swap_id], &program_id)` is implemented.
    2. `getGenesisHash` is verified against canonical cluster genesis hashes.
    3. Full `getAccountInfo` (`owner == self.program_id`, `!executable`, `lamports >= rent_exempt + amount_atomic` for SOL, `context.slot` consistency) is enforced.
    4. SPL / Token-2022 mint & vault ATA TLV parsing rejects `PermanentDelegate`, `TransferHook`, `TransferFeeConfig`, `DefaultAccountState::Frozen`, `NonTransferable`, `MintCloseAuthority`, `Pausable`, and non-allowlisted `freeze_authority`.
    5. Real Solana wire transaction + Ed25519 signing + pre-broadcast stage checks are implemented.

---

### RT-C6 — `ShieldedPoolLeg::claim_with_secret`: Re-Fetches & Signs Unverified Top-Level `presig`, Leaking Adaptor Secret `t` Without Settling
- **Attack Class:** Fund Theft / MITM Key Extraction
- **Location:** `rust/crates/mastercoin-swap/src/shielded_leg.rs:119-185` (`fetch_pool_swap_snapshot`), `:226-335` (`verify_lock`, `claim_with_secret`)
- **Exploit Scenario:**
  - `fetch_pool_swap_snapshot` parses top-level JSON fields `r_nonce`, `r_total`, `s_hat` into `snap.presig` **separately** from `snap.lock` (`lock_hex`), and `verify_lock` only verifies `snap.lock`, never checking `snap.presig == snap.lock.claim_presig`.
  - Worse, `claim_with_secret` re-fetches `GET /v2/swap/<swap_id>` over unauthenticated HTTP and feeds the newly fetched, unverified `snap.presig` straight into `complete_adaptor_balance_sig(&snap.presig, secret, &self.t_secp)` (which computes `s = presig.s_hat + t mod N` with zero verification) and POSTs `s` to `/v2/swap/claim`.
  - A malicious pool server or HTTP MITM serves a valid `lock_hex` during `verify_lock`, then swaps top-level `s_hat = 0` when Taker calls `claim_with_secret(&t)`. Taker POSTs `s = t` directly to the attacker, who claims Taker's counterparty leg (XMR/BTC) and never settles Taker's shielded lock.
- **Concrete Fix Spec for Muse Code:**
  - Discard top-level `r_nonce`/`r_total`/`s_hat` in `fetch_pool_swap_snapshot` (use `snap.lock.claim_presig` exclusively, or fail closed on any mismatch).
  - Pin the verified `(swap_id, claim_presig, t_secp)` from `verify_lock` (or re-run full `verify_shielded_adaptor_lock` + `verify_locked_swap_output` + `verify_adaptor_balance_presig`) inside `claim_with_secret` prior to calling `complete_adaptor_balance_sig`.

---

### RT-C7 — `safety_receipt.rs`: Zero-Trust Pre-Flight Verifier Certifies `SAFE_TO_SIGN` on Mempool-RBF-Stealable `P + T` Locks AND Uncoupled BTC/Omni Hashlocks
- **Attack Class:** Fund Theft & Broken Security Gate
- **Location:** `rust/crates/mastercoin-swap/src/safety_receipt.rs:348-409` (`verify_btc_msc_preflight`), `:897-1035` (`verify_btc_usdt_arb_preflight`)
- **Repro Test:** `repro_rt_c5_safety_receipt_stamps_safe_to_sign_on_rbf_stealable_and_uncoupled_locks`
- **Exploit Scenario:**
  1. `btc_evm_swap.rs:790` explicitly refuses `agg_internal_claim` (`P_locker + T`) because the instant Alice broadcasts her BTC Taproot claim revealing `t` in the mempool, Bob computes `d_locker + t` (the full Taproot key-path private key!) and RBF double-spends Alice's BTC back to Bob while also claiming Alice's Arbitrum USDT. Yet `verify_btc_usdt_arb_preflight` (`safety_receipt.rs:1027`) still derives `agg_internal_xonly(P_locker, T)` and prints **`VERDICT: SAFE TO SIGN`** on that exact vulnerable construction!
  2. `verify_btc_msc_preflight` checks `adaptor_point_t.is_on_curve()` and `omni_preimage_hash != [0; 32]` with **zero cryptographic proof** coupling `SHA256(t) == omni_preimage_hash`. An attacker sets `omni_preimage_hash = SHA256(garbage != t)`, gets `SAFE_TO_SIGN`, and breaks cross-leg atomicity.
- **Concrete Fix Spec for Muse Code:**
  - Update `BtcUsdtArbPreflightInput` to require independent 33-byte `(btc_locker_internal_pubkey, btc_taker_claim_pubkey)` derived via `btc_evm_swap::musig2_key_agg` and reject single-key `P + T` descriptors.
  - In `verify_btc_msc_preflight`, require matching primitives (e.g. BTC P2WSH HTLC <-> Omni P2SH HTLC sharing identical `preimage_hash`) or verify a ZK proof coupling `SHA256(t) == omni_preimage_hash && t * G == T`.

---

### RT-C8 — `daemon.rs`: Unauthenticated `POST /swap/prepare_btc_funding` Locks 100% of Maker's Hot-Wallet UTXOs Permanently (Liquidity Freeze DoS)
- **Attack Class:** Griefing / Total Maker Liquidity Exhaustion
- **Location:** `rust/crates/mastercoin-swap/src/daemon.rs:2090-2266` (`POST /swap/prepare_btc_funding`), `rust/crates/mastercoin-swap/src/btc_rpc.rs` (`create_and_sign_funding_tx` using `lockUnspents: true`)
- **Exploit Scenario:**
  1. `POST /swap/propose` and `POST /swap/prepare_btc_funding` require zero authentication, zero bond, and zero rate limiting.
  2. Each `prepare_btc_funding` call invokes `fundrawtransaction` with `"lockUnspents": true` on Maker's live `bitcoind` wallet, locking real UTXOs for `btc_amount_sats`.
  3. The attacker never sends `POST /swap/refund_presig` or `POST /swap/fund_btc`. `daemon.rs` has **no TTL expiration or `lockunspent true` release sweep** for abandoned staged funding transactions.
  4. In `N = wallet_balance / btc_amount_sats` HTTP requests (< 2 seconds), an anonymous attacker locks 100% of Maker's Bitcoin wallet UTXOs, permanently halting all swaps until an operator manually restarts `bitcoind`.
- **Concrete Fix Spec for Muse Code:**
  - Track locked outpoints + creation timestamps for every staged funding tx; automatically call `lockunspent(true, outpoints)` and evict abandoned proposals after a short TTL (e.g., 120 seconds).
  - Cap concurrent in-flight uncommitted staged swaps per Maker (e.g., max 2–4) and require per-peer PoW / rate-limiting or Lightning hold-invoice anti-griefing bond before calling `fundrawtransaction`.

---

## HIGH Findings

### RT-H1 — `daemon.rs`: `POST /swap/claim_presig` Permanently Locks Out Taker on Second Retry (`generate_from_keys` Without `open_wallet` Fallback) + `xmr_restore_height=0` Mutex DoS
- **Attack Class:** Crash/Resume & Liveness Griefing
- **Location:** `rust/crates/mastercoin-swap/src/daemon.rs:2607-2625` (`POST /swap/claim_presig`), `:2841, 2931` (`POST /swap/fund`)
- **Exploit Scenario:**
  1. **Watch-Wallet Retry Lockout (`daemon.rs:2608-2622`):** When Taker polls `POST /swap/claim_presig` before XMR reaches `xmr_min_confs` (e.g. at 5 confs), Maker creates `maker-btc-watch-<swap_id_16>` via `generate_from_keys`, sees `< 10` confs, closes the wallet, and returns `400`. On the next poll (at 10 confs), Maker calls `generate_from_keys` with the **exact same filename** with **no `open_wallet` fallback** (unlike `live.rs:509`). `monero-wallet-rpc` rejects every retry with `-21: Wallet already exists`, **permanently blocking Taker from obtaining `claim_presig` after locking real XMR**!
  2. **Genesis Sync Mutex DoS (`daemon.rs:2607, 2841`):** `xmr_restore_height` comes from untrusted Taker JSON in `POST /swap/fund`. Submitting `xmr_restore_height: 0` forces Maker's `monero-wallet-rpc` to scan from Monero block 0 (3.5M+ blocks) while holding `xmr_rpc_mutex`, blocking every other swap on the Maker daemon for hours.
- **Concrete Fix Spec for Muse Code:**
  - Mirror `live.rs:509-520`: fall back to `xmr_rpc.open_wallet(&watch_wallet, "")` when `generate_from_keys` fails because the wallet file already exists.
  - Floor `restore_height` to Maker's own recorded `xmr_rpc.get_height()` at `/swap/propose` time (`maker_propose_xmr_height.saturating_sub(20)`), never trusting a Taker-supplied `0`.

---

### RT-H2 — `daemon.rs`: Post-Broadcast Crash Window in `POST /swap/fund_btc` Causes Complete Journal Amnesia of Broadcast BTC
- **Attack Class:** Crash/Resume & Journal Corruption
- **Location:** `rust/crates/mastercoin-swap/src/daemon.rs:2253-2263` (`prepare_btc_funding`), `:2397-2435` (`fund_btc`)
- **Exploit Scenario:**
  - `prepare_btc_funding` stores `btc_funding_txid` and `staged_btc_funding_raw_hex` **only in memory** (never persists to `SwapJournal`).
  - `fund_btc` calls `btc_rpc.send_raw_transaction(&staged_raw_hex)` at line 2397 **before** calling `st.persist_record(&swap_id, &rec_clone, SwapPhase::BtcFunded)` at line 2425.
  - If Maker crashes (OOM/power loss/disk error) right after `send_raw_transaction` broadcasts the BTC funding tx, on restart the journal is still in `SwapPhase::Proposed` with `btc_funding_txid: None`. Watchtower evaluates `SwapPhase::Proposed` -> `AwaitingFunding` and **never monitors Taker's claim and never executes CSV refund**, stranding Maker's BTC until manual operator intervention.
- **Concrete Fix Spec for Muse Code:**
  - Persist `btc_funding_txid`, `btc_funding_vout`, `btc_funding_height`, and `SwapPhase::BtcFunded` (or a new `SwapPhase::BtcBroadcastPending` persisted **before** `send_raw_transaction`, with idempotent rebroadcast/UTXO-check on restart) so a crash after broadcast can never lose track of funded BTC.

---

### RT-H3 — `live.rs`: Stale Persisted `btc_claim_txid` Permanently Deadlocks Both Taker XMR Refund Recovery and Maker XMR Claim Extraction After a Reorg / Race
- **Attack Class:** Timelock / Reorg Race & Watchtower Blind Spot
- **Location:** `rust/crates/mastercoin-swap/src/live.rs:915-938` (Taker role) and `:1226-1263` (Maker role)
- **Exploit Scenario:**
  - In `resume_swap_from_journal`, if `rec.btc_claim_txid` is `Some(txid)` (e.g., Taker recorded its claim txid upon broadcast near CSV expiry, or Maker recorded an unconfirmed/1-conf claim txid that was later reorged out and replaced by Maker's CSV refund), the code **unconditionally polls that recorded `txid` forever** without checking whether `funding_outpoint` was spent by a *different* confirmed transaction!
  - Taker's Watchtower times out repeatedly polling the evicted `btc_claim_txid` and **never discovers Maker's on-chain CSV refund**, failing to extract `s_maker` and stranding Taker's XMR.
  - Additionally, at `live.rs:980-985`, Taker marks `SwapPhase::BtcClaimed` for any 1-item 64-byte witness spend **without verifying `bip340_verify` or that the tx actually pays `btc_claim_dest_spk`**.
- **Concrete Fix Spec for Muse Code:**
  - Always treat the on-chain state of `funding_outpoint` (`get_tx_out` / `find_spending_txid_with_block`) as authoritative when a recorded `btc_claim_txid` has 0 confirmations or is not found in the active chain, updating `rec.btc_claim_txid` / `rec.btc_refund_txid` if a reorg replaced it.
  - In Taker mode (`live.rs:980`), verify `bip340_verify(&leg.descriptor.output_xonly, &leg.claim_sighash()?, &sig64)` before marking `BtcClaimed`.

---

### RT-H4 — `monero_leg.rs`: `MoneroIncomingTransfer::is_safe_lock` Accepts `locked: true` Outputs at `< 10` Confirmations, Empty `address`, and Fail-Open Missing JSON Fields
- **Attack Class:** Counterfeit Monero Locks / 0-Conf & Reorg Tricks
- **Location:** `rust/crates/mastercoin-swap/src/monero_leg.rs:226-258` (`is_unencumbered_lock_candidate`, `is_safe_lock`), `:624-639` (`parse_incoming_transfers`)
- **Repro Test:** `repro_rt_h1_monero_is_safe_lock_accepts_locked_1conf_and_empty_address`
- **Exploit Scenario:**
  1. Line 243 checks `if self.locked && self.confirmations >= 10 { return false; }`. If any caller configures `min_confs < 10` (e.g., 1–9), `is_safe_lock` returns **`true` even when `self.locked == true`** (e.g., a 60-block coinbase lock or unspendable output) and accepts a reorgable `< 10`-conf Monero transfer!
  2. Line 234 checks `if !self.address.is_empty() && self.address != lock_address`, **accepting transfers with an empty `address`** (e.g. if `address` is omitted or unparsed in RPC output), and never checks `subaddr_index` (`major == 0, minor == 0`) or whether the output is unspent (`get_transfers` returns historical spent transfers too!).
  3. Lines 625-637 default missing `"unlock_time"`, `"locked"`, and `"double_spend_seen"` keys to **fail-open** (`0`, `false`, `false`).
- **Concrete Fix Spec for Muse Code:**
  - Enforce a hard minimum floor `min_confs.max(10)` (or `>= 10` on mainnet) in `is_safe_lock`, reject `self.locked == true` unconditionally in `is_safe_lock`, require `!self.address.is_empty() && self.address == lock_address` (and `subaddr_index == {major:0, minor:0}`), and fail closed (`unlock_time = u64::MAX`, `locked = true`, `double_spend_seen = true`) when safety fields are absent from JSON.
  - Cross-check `get_balance()` (`unlocked_balance >= expected_amount`) on the dedicated per-swap watch wallet before crediting a lock.

---

### RT-H5 — `taproot_leg.rs`: Fixed Hardcoded Fee + Non-RBF Sequence (`0xffffffff`) Enables Fee-Spike Stranding & Mempool Pinning
- **Attack Class:** Timelock, Pinning & Griefing
- **Location:** `rust/crates/mastercoin-swap/src/taproot_leg.rs:320-366` (`claim_tx_template`, `refund_tx_template`)
- **Exploit Scenario:**
  - Both `claim_tx_template` (used for `SIGHASH_DEFAULT` key-path adaptor presig) and `refund_tx_template` (used for dual-key CSV refund adaptor presig) lock in a **single static `fee_sats` (default `500` sats = ~4.5 sat/vB claim, ~2.9 sat/vB dual-refund)**, have **no dust check** on `funding_amount_sats - fee_sats`, use `sequence: DEFAULT_SEQUENCE` (`0xffffffff`, disabling BIP-125 RBF on claim), and have **no ephemeral/P2A anchor output** or v3 TRUC policy.
  - During a Bitcoin mainnet fee spike (e.g. 50–150 sat/vB), a pre-signed 2.9 sat/vB dual-key refund or 4.5 sat/vB claim falls **below `mempoolminfee`** and is rejected by every node; neither party can RBF it because the counterparty's adaptor pre-signature commits to the exact output value.
- **Concrete Fix Spec for Muse Code:**
  - Use Bitcoin v3 TRUC transactions (`version: 3`) with a 0-sat Pay-to-Anchor (`P2A`, `OP_1 0x4e73`) output (or pre-sign a fee-ladder of 3–4 fee tiers: 1x, 4x, 16x, 64x feerate, or `SIGHASH_ANYONECANPAY | SIGHASH_ALL` where safe) so either party can unilaterally CPFP via 1P1C package relay regardless of fee market spikes.
  - Set BIP-125 RBF sequence (`0xffff_fffd`) on `claim_tx_template` and enforce `funding_amount_sats - fee_sats >= 330` (P2TR dust) / `546` (P2PKH dust).

---

### RT-H6 — `clearinghouse.rs`: 2-Hop "Privacy-Preserving" Routes Reuse Identical `(T_secp, T_ed)` Across Both Hops (100% Linkable) + Self-Attested Reputation & `u64::MAX` Orderbook DoS
- **Attack Class:** Privacy Correlation & Griefing/DoS
- **Location:** `rust/crates/mastercoin-swap/src/clearinghouse.rs:68-69, 280-335, 608-615, 674-738`
- **Repro Test:** `repro_rt_h2_clearinghouse_accepts_unbounded_expiry_and_self_attested_reputation`
- **Exploit Scenario:**
  1. **Total Privacy Break on 2-Hop Routes:** `ClearingTicket` binds **one single `(t_secp, t_ed)`** across both Hop 1 (`Chain A -> XMR`) and Hop 2 (`XMR -> Chain B`) while setting `privacy_preserving = true`! Any passive chain observer (via plaintext `SwapClaimed(id, t)` on EVM or identical `SHA256(t)` on HTLCs) or colluding Hop-1 + Hop-2 makers comparing `t` **trivially links Chain A to Chain B with 100% certainty**, completely defeating the Monero/Shielded privacy hop!
  2. **Unsafe 2-Hop Timelock Stagger:** `DEFAULT_BASE_TIMELOCK_SECS = 7_200` (2h) + `MIN_MULTI_HOP_TIMELOCK_STAGGER_SECS = 3_600` (1h) produces 3h / 2h timelocks — **violating Arbitrum One's 26h claim window and Bitcoin mainnet's 4h–12h CSV window**.
  3. **Permanent Orderbook/Ticket DoS & Sybil Hijack:** `SignedMakerQuote::verify_structural` never caps `reputation_score` (`0..=10_000` doc comment unenforced -> Maker self-signs `u32::MAX`) and never bounds `valid_until_unix` (`u64::MAX` accepted!). Publishing 4,096 quotes or issuing 1,024 tickets with `valid_until_unix = u64::MAX` permanently wedges `MAX_BOOK_QUOTES` / `MAX_CLEARING_TICKETS` because `prune_expired*` can never evict them.
- **Concrete Fix Spec for Muse Code:**
  - Use **independent, randomized per-hop adaptor points** (`T_1 = t_1 * G`, `T_2 = (t_1 + r) * G` using Point-Time-Locked Contract / scriptless blinding offset `r` known only to Taker, or independent two-stage swaps with staggered randomized amounts & timing jitter) so Hop 1 and Hop 2 share neither `t` nor exact timestamps/amounts.
  - Derive hop timelocks from rail-specific minimums (`rail.min_claim_window_secs()`, e.g., >= 26h for Arbitrum One).
  - Cap `valid_until_unix <= now_unix + MAX_QUOTE_TTL_SECS` (e.g., 3600s), cap quotes per `maker_xonly`, and source `reputation_score` from the server's verified WoT store rather than self-attested quote fields.

---

### RT-H7 — `journal.rs`: Naive `json.find` Allows String-Value Key Shadowing + Missing File Lock Allows Concurrent Daemon/Watchtower Clobber + Plaintext Windows ACLs
- **Attack Class:** Crash/Resume & Journal Corruption
- **Location:** `rust/crates/mastercoin-swap/src/journal.rs:650-700` (`save`), `:874-955` (`extract_str`, `extract_u64`, `extract_bool`)
- **Repro Test:** `repro_rt_h3_journal_naive_json_extract_shadowed_by_earlier_string_field`
- **Exploit Scenario:**
  1. `extract_str`/`extract_u64`/`extract_bool` search the entire raw JSON with `json.find("\"key\"")`. Any string field serialized earlier (e.g., `btc_p2tr_address`, `xmr_claim_dest_address`, `shielded_pool_addr`) containing `\"btc_funding_sats\":999999999` **shadows the real field value** on `from_json` (and `extract_str` fails to decode `\uXXXX` escapes emitted by `json_escape`).
  2. `SwapJournal::save` uses atomic rename without advisory file locking (`flock` / `LockFileEx`) or optimistic version/generation CAS. Running the Watchtower CLI concurrently with `mastercoin-swap` daemon causes lost-update races where a stale Watchtower load overwrites a newly saved `XmrFunded`/`BtcClaimed` phase or `refund_presig`.
  3. On Windows, `#[cfg(unix)]` compiles out `0600`/`0700` permissions — plaintext hex secrets (`secret_adaptor_be`, `secret_btc_refund_sk_be`, `secret_xmr_spend_share_le`) are written with default inherited NTFS ACLs.
- **Concrete Fix Spec for Muse Code:**
  - Replace naive `json.find` in `journal.rs` (and `monero_leg.rs`, `shielded_leg.rs`, `daemon.rs`, `clearinghouse.rs`) with the strict zero-dependency recursive-descent JSON parser already implemented in `ln_leg.rs:344-520`.
  - Add per-swap lockfiles (`<swap_id>.lock`) + monotonic `revision: u64` CAS check in `SwapJournal::save`, and restrict Windows NTFS DACLs (or DPAPI / AEAD passphrase encryption at rest).

---

### RT-H8 — `btc_rpc.rs`: `connect_tcp_or_socks5_isolated` Silently Downgrades Tor Stream Isolation on `0x00` NO-AUTH
- **Attack Class:** Privacy / Tor Leaks
- **Location:** `rust/crates/mastercoin-swap/src/btc_rpc.rs:138-156` (`connect_tcp_or_socks5_isolated`)
- **Repro Test:** `repro_rt_h4_socks5_isolation_silently_downgraded_when_proxy_picks_no_auth`
- **Exploit Scenario:**
  - When `isolation_token` is `Some(tok)`, line 138 sends SOCKS5 greeting `[0x05, 0x02, 0x00, 0x02]` — offering **`0x00` (NO-AUTH)** first alongside `0x02` (RFC 1929).
  - Under RFC 1928, any SOCKS5 proxy (or misconfigured Tor port without `IsolateSOCKSAuth`) is free to select `0x00`, and line 156 (`0x00 => {}`) **silently accepts it without error**, collapsing all BTC/EVM/Solana/LN/Clearinghouse swaps onto shared Tor circuits and enabling cross-swap IP/circuit correlation!
- **Concrete Fix Spec for Muse Code:**
  - When `isolation_token.is_some()`, offer **only** `[0x05, 0x01, 0x02]` and fail closed if the proxy responds with anything other than `[0x05, 0x02]`. Also handle IPv6 literals (`ATYP = 0x04`) explicitly and avoid OS DNS when `proxy_addr` is a hostname.

---

### RT-H9 — `ln_leg.rs` & `swap_leg.rs`: Submarine Swap Timelock Inversion Default (`40` vs `72`/`144` Blocks) + Unfiltered `CANCELED` HTLC DoS
- **Attack Class:** Timelock Asymmetry & Griefing
- **Location:** `rust/crates/mastercoin-swap/src/ln_leg.rs:841-857` (`min_htlc_expiry_height`), `:1209-1314` (`DEFAULT_MIN_HTLC_EXPIRY_MARGIN_BLOCKS`, `verify_lock`); `swap_leg.rs:146-210` (`SwapSession`)
- **Exploit Scenario:**
  1. `DEFAULT_MIN_HTLC_EXPIRY_MARGIN_BLOCKS = 40` blocks while on-chain legs default to `72`–`144` blocks, `min_htlc_expiry_margin_blocks == 0` is not rejected, and `SwapSession` never validates `leg_b_expiry > leg_a_refund + safety_delta`. If Maker holds an incoming LN HTLC expiring at `tip + 40` and locks on-chain BTC/Omni expiring at `tip + 144`, Taker waits for LN auto-refund at `tip + 40` and claims BTC at `tip + 41`, keeping both legs.
  2. `min_htlc_expiry_height` scans all LND `htlcs` without filtering `state == "ACCEPTED"`; a 1-sat low-CLTV probe that cancels permanently poisons `min_htlc_expiry_height` and DoSes legitimate settlement.
- **Concrete Fix Spec for Muse Code:**
  - Filter LND `htlcs` strictly to `state == "ACCEPTED"`, verify `sum(accepted.amt_msat) >= expected_amount_sats * 1000`, reject `min_htlc_expiry_margin_blocks == 0`, and enforce cross-leg timelock ordering in `SwapSession`.

---

### RT-H10 — `btc_evm_swap.rs` & `adapter/evm.rs`: Relative CSV vs. Absolute `t1` Drift, Missing Bundle Binding in MuSig2 Round 2, Speculative `nextNonce()` Race, and Forced 6-Conf `t1` Burn
- **Attack Class:** Timelock Race & Fund Loss
- **Location:** `rust/crates/mastercoin-swap/src/btc_evm_swap.rs:625-780, 857-887`; `rust/crates/mastercoin-swap/src/adapter/evm.rs:462-502, 553-570`
- **Exploit Scenario:**
  1. `btc_locker_verify_and_presign_claim` neither verifies `adaptor_point_t == bundle.adaptor_point_compressed` / `leg.descriptor == bundle.taproot_descriptor` nor re-checks `now_unix + remaining_csv * 900s + margin <= t1` **after** Bob's BTC funding tx confirms. Slow BTC funding confirmation allows `t1` to expire before BTC CSV, letting Alice refund Arbitrum USDT AND still claim BTC!
  2. `extract_secp_secret_from_confirmed_btc_claim` enforces `>= 6` BTC confirmations before Bob claims Arbitrum USDT — which on testnet (`TESTNET_POST_BTC_EVM_MARGIN_SECS = 600s`) guarantees `t1` expires before 6 blocks arrive, and on mainnet burns 60–180 min of `t1` margin for zero security gain (MuSig2 already prevents double-spend).
  3. `EvmAdapter::fund_counterparty_lock_with_nonce` computes `swap_id` from speculative pre-mine `nextNonce()` and journals it without calling `resolve_locked_swap_from_receipt`; any concurrent `lock()` corrupts Alice's journaled `nonce`/`swap_id`.
- **Concrete Fix Spec for Muse Code:**
  - Verify `adaptor_point_t` and `descriptor` parity against `bundle` in MuSig2 Round 2, require BTC funding confirmation + post-conf conservative `t1` check (`900s/block`), drop the 6-conf wait for BTC -> EVM claim extraction (keep `>= 1` conf), and resolve authoritative `(swap_id, nonce, lock_block)` from the finalized `SwapLocked` receipt before persisting `EvmLockHandle`.

---

### RT-H11 — `EvmRpcClient` & `SolanaRpcClient` Allow Plaintext Non-Loopback HTTP Clearnet RPC + `SolanaRpcClient` Lacks CRLF/Chunked Guards
- **Attack Class:** Privacy / MITM Secret Theft
- **Location:** `rust/crates/mastercoin-swap/src/adapter/evm_rpc.rs:480-550`; `rust/crates/mastercoin-swap/src/adapter/solana.rs:312-360`
- **Exploit Scenario:**
  - Both clients reject `https://` and transmit raw JSON-RPC over plaintext HTTP/1.1 without restricting clearnet targets to loopback (`127.0.0.1`/`[::1]`) or `.onion`. Any on-path MITM or Tor exit node intercepts `s_b`/`s_a` from `eth_sendRawTransaction`/`sendTransaction` and spoofs `eth_call`/`getAccountInfo`.
  - `SolanaRpcClient::call_raw` additionally lacks `EvmRpcClient`'s CR/LF URL/method sanitization and `Transfer-Encoding: chunked` rejection.
- **Concrete Fix Spec for Muse Code:**
  - Fail closed on non-loopback `http://` endpoints unless routed to `.onion` over SOCKS5 (or add TLS with certificate pinning for remote HTTPS RPCs). Port CR/LF + chunked-encoding rejection and `context.slot` consistency into `SolanaRpcClient`.

---

### RT-H12 — PR `#890` (`UtxoAdapter`) & `pay_intent.rs`: Non-Canonical `OP_IF`/Overfunded BIP-143/Missing Genesis Checks in PR `#890` + Zero-Checksum & Mainnet Paymaster Hijack in `pay_intent.rs`
- **Attack Class:** Counterfeit Locks & Wrong-Chain Fund Loss
- **Location:** PR `#890` (`adapter/utxo.rs:647-705, 1100-1105, 1186-1266`); `rust/crates/mastercoin-swap/src/pay_intent.rs:146-455, 606-615`
- **Exploit Scenario:**
  1. **PR `#890`:** `extract_secret_from_spending_tx` rejects consensus-valid Dogecoin non-canonical `OP_IF` selectors (`OP_2`, `OP_1NEGATE`, `[0x80]`) and non-`CLEANSTACK` extra pushes; overfunding a BTC/LTC P2WSH UTXO by +1 sat makes `build_and_sign_spend_tx` produce a consensus-invalid BIP-143 sighash; missing `getblockhash(0)` lets Testnet/Signet/LTC UTXOs pass as Bitcoin Mainnet locks; and `inspect_settlement` returns 0-conf mempool spends as finalized.
  2. **`pay_intent.rs`:** `classify_destination` performs zero checksum validation (Bech32/Base58Check/Keccak/CashAddr), hardcodes bare `0x...`/Solana addresses to `Mainnet` (bypassing `dest.network != req.source_network`), misclassifies `dogecoin:` URIs as `BitcoinL1`, and sets `EvmGaslessPaymaster { chain_id: dest.evm_chain_id.unwrap_or(42_161) }`, allowing a destination URI to hijack the source paymaster's chain or default EVM Testnet to Arbitrum Mainnet.
- **Concrete Fix Spec for Muse Code:**
  - Port `utxo_htlc_leg.rs`'s `CastToBool` + `OP_PUSHDATA4`/`OP_1NEGATE` + tail-indexed stack parser, record actual UTXO value for BIP-143 sighash, verify `getblockhash(0)` genesis hashes, and require confirmation checks before finalizing `inspect_settlement`.
  - Add cryptographic checksum validation, strict scheme-to-rail matching, and explicit `source_evm_chain_id` in `pay_intent.rs`.

---

## MEDIUM Findings

1. **RT-M1 — `contracts/evm/MastercoinXmrEvmSwap.sol:153-216`:**
   - Permissionless `claim(s, secret, address(0))` / `refund(s, secret, address(0))` lets any mempool MEV bot front-run a victim's `payout_override` rescue call and force payout to the compromised original address (only actively-reverting token blacklists stop the front-run).
   - Rebasing ERC-20 tokens (e.g., negative rebase or 1-wei stETH rounding) can brick `_payout(s.asset, payout, s.amount)` or draw from another user's escrowed balance.
   - `_lock` sets `swaps[id] = Stage.Pending` before `safeTransferFrom` (minor CEI ordering hazard with ERC-777 callbacks; `received == amount` blocks net balance theft) and omits `claimCommitment != refundCommitment` / `msg.sender != recipient`.
   - **Fix:** Add `nonReentrant`, reject `claimCommitment == refundCommitment` and `msg.sender == recipient` in `_lock`, require EIP-712 signed relay authorization (or `msg.sender == recipient`) if compromised-key rescue is intended, and enforce a non-rebasing ERC-20 allowlist.
2. **RT-M2 — `rust/crates/mastercoin-swap/src/private_link.rs:408, 825-835, 1185-1197`:**
   - `is_loopback_host("localhost")` triggers OS DNS resolution when `allow_loopback = true`; `ReplayCache` is strictly in-memory (`MAX_REPLAY_CACHE = 4096`) with no timestamp/expiry field, allowing replay after 4,096 valid cheap requests or across server restarts.
   - **Fix:** Treat only literal `127.0.0.1` / `[::1]` as loopback (never OS-resolved `"localhost"`), and embed a signed client timestamp/epoch window in the encrypted payload so stale envelopes cannot be replayed after eviction or restart.
3. **RT-M3 — `rust/crates/mastercoin-swap/src/adapter/solana.rs:252-265, 406-462, 679-725`:**
   - `verify_ed25519_secret_matches_pk` accepts non-canonical scalars `>= ED_L`, which breaks `map_secp_adaptor_secret_to_ed_scalar` during Monero sweep combination; `validate_params` allows `program_id == [0; 32]`, `claim_pk_ed == refund_pk_ed`, `depositor == recipient`, and small-order torsion Ed25519 points; `inspect_settlement` reports `confirmations: 1` when `finalized_slot < lock_slot` (same off-by-one in `adapter/evm.rs:900`).
4. **RT-M4 — `rust/crates/mastercoin-swap/src/adapter/evm.rs:234, 332-343`:**
   - Hardcoded `gas_limit = 250_000` can fail (`intrinsic gas too low`) during Ethereum L1 base-fee spikes on Arbitrum One (where L1 calldata gas often exceeds 500k–2M Arbitrum gas units), and `min_priority = 1 gwei` underprices Polygon PoS's ~30 gwei floor. Query `eth_estimateGas` (1.4x safety multiplier) and `eth_maxPriorityFeePerGas`.
5. **RT-M5 — `rust/crates/mastercoin-swap/src/shielded_leg.rs:242-247, 647-719`:**
   - `verify_lock` checks only `current_epoch >= refund_epoch` with zero safety margin (`current_epoch == refund_epoch - 1` passes seconds before epoch rollover) and relies on naive substring JSON parsing. Add `min_remaining_epochs` and switch to strict JSON parsing.
6. **RT-M6 — `rust/crates/mastercoin-swap/src/utxo_leg.rs:285-394`:**
   - `UtxoTaprootLeg::verify_lock` allows `min_confs == 0`, skips descriptor integrity / dust / destination validation, and emits reversed internal-order `LockReceipt.txid` instead of `display_txid()`.
7. **RT-M7 — `rust/crates/mastercoin-swap/src/omni_leg.rs:230-418` & `dest_rule.rs:74-96`:**
   - `OmniPropertyLeg::verify_lock` omits confirmation checking and Exodus/property bounds; `dest_rule::validate_omni_dest_script` accepts empty anyone-can-spend and `OP_RETURN` scripts on non-mainnet networks and permits the mainnet Exodus P2PKH address.
8. **RT-M8 — `rust/crates/mastercoin-swap/src/easy_exchange.rs:212-277` & `safety_receipt.rs:423-466`:**
   - `select_best_candidate` aborts on the first invalid quote (single malicious quote DoSes the orderbook) and ranks `LowestCostPrivate` by gross `output_atomic` before `network_fee_sats` (high-fee hijack).
   - `safety_receipt.rs` omits `btc_funding_height` when checking `BtcLocksFirst` remaining CSV blocks and allows unbounded upper locktimes (`t1_unix = u64::MAX`, `omni_refund_locktime = 499_999_999`).

---

## Executable Regression Test Results

Run against `main` (`60c5fcec6b634569c21feb736476a368db1d2c45`):

```bash
cargo test --manifest-path rust/Cargo.toml -p mastercoin-swap --test redteam_atomic_swap_20261226
```

**Observed result (`0 passed; 9 failed; finished in 0.90s` — all 9 exploit repros fire RED as expected until patched by Muse Code):**

| Test Name | Finding | Observed Failure Proof on Unpatched `main` |
| --- | --- | --- |
| `repro_rt_c1_taproot_dual_refund_65byte_sighash_all_breaks_taker_xmr_refund` | RT-C1 | `InvalidProof("...witness is neither a valid Taproot claim nor the expected dual-key CSV refund")` on 65-byte `SIGHASH_ALL` `maker_sig` |
| `repro_rt_c2_evm_verify_lock_finalized_skips_bytecode_pin_and_mainnet_t1_window` | RT-C3 | Returned `Ok(VerifiedCounterpartyLock)` on `eth_getCode="0x"` despite pinned code hash and `t1 = t0 + 300` on Arbitrum One (`42161`) |
| `repro_rt_c3_evm_claim_broadcasts_plaintext_secret_before_t0_on_pending_swap` | RT-C4 | Executed `eth_sendRawTransaction` (`broadcasts=1`) carrying plaintext `s_b` while swap is `Pending` before `t0` |
| `repro_rt_c4_solana_verify_lock_accepts_attacker_owned_zero_lamport_account` | RT-C5 | Returned `Ok(VerifiedCounterpartyLock)` on System-Program-owned, `0`-lamport forged account |
| `repro_rt_c5_safety_receipt_stamps_safe_to_sign_on_rbf_stealable_and_uncoupled_locks` | RT-C7 | Printed `SAFE_TO_SIGN` on BOTH `P+T` Arbitrum lock (`arb=true`) and uncoupled BTC/Omni hashlock (`msc=true`) |
| `repro_rt_h1_monero_is_safe_lock_accepts_locked_1conf_and_empty_address` | RT-H4 | `is_safe_lock` returned `true` for `locked: true`, `confirmations: 1`, `address: ""` |
| `repro_rt_h2_clearinghouse_accepts_unbounded_expiry_and_self_attested_reputation` | RT-H6 | `insert_quote` accepted `reputation_score = u32::MAX` and `valid_until_unix = u64::MAX` |
| `repro_rt_h3_journal_naive_json_extract_shadowed_by_earlier_string_field` | RT-H7 | `from_json` silently dropped `btc_funding_sats` (`None` instead of `Some(100000)`) |
| `repro_rt_h4_socks5_isolation_silently_downgraded_when_proxy_picks_no_auth` | RT-H8 | `connect_tcp_or_socks5_isolated` returned `Ok(TcpStream)` when proxy chose `0x00` NO-AUTH despite `isolation_token = Some(...)` |

> **Note for Muse Code:** Zero production code was modified in this Draft PR. Each finding above includes an exact patch specification; once patched, all 9 tests in `rust/crates/mastercoin-swap/tests/redteam_atomic_swap_20261226.rs` should turn GREEN alongside the existing `mastercoin-swap` test suite.

