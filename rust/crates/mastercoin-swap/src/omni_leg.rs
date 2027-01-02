//! Pair-agnostic [`SwapLeg`] adapter for **Omni / Mastercoin Properties** (`OmniPropertyLeg`).
//!
//! Per Issue #30 (pair-generality design note, 12 Dec 2026):
//! *"An Omni property can be a leg. A swap does not need raw BTC on our side: MSC, an issued
//! property, or eventually a pegged currency can be one leg, against BTC, XMR, or another
//! external asset."*
//!
//! How it works on standard L1 Omni (zero consensus changes):
//! 1. Maker locks the Omni property (`property_id`, `property_amount`) at a Taproot P2TR
//!    address `Q` (`TaprootLockDescriptor`) funded with enough BTC to cover Omni reference
//!    dust (`546` sats) + tx fee.
//! 2. The key-path claim transaction spends the P2TR lock UTXO (making `Q` the Omni sender)
//!    with:
//!    - Output 0: Class C `OP_RETURN` Omni SimpleSend (`mastercoin_wire::omni_class_c_script`)
//!    - Output 1 (optional): BTC change back to maker if `>= 546` sats, placed **before** the
//!      taker output so `omnicored`'s highest-vout `strReference` rule always selects the taker
//!      (consistent with `mastercoin-tx/src/builder.rs`).
//!    - Final output (highest non-`OP_RETURN` vout): Taker's destination `scriptPubKey` at
//!      `OMNI_REFERENCE_DUST_SATS` (`546` sats).
//! 3. Completing the BIP-340 adaptor pre-signature with secret `t` produces a standard
//!    64-byte Taproot key-path signature that atomically transfers the Omni property to
//!    the taker AND reveals `t` on-chain so the counterparty claims the other leg.
//! 4. If the swap aborts, the maker executes the BIP-68 CSV Tapscript refund path (sending
//!    the property back to `refund_dest_script_pubkey` via an Omni SimpleSend or reclaiming
//!    the UTXO).

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::payload::OmniPayload;
use mastercoin_wire::script::omni_class_c_script;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};

use crate::secp340::{
    bip340_adaptor_complete, bip340_adaptor_complete_agg_internal, bip340_adaptor_extract,
    bip340_adaptor_extract_agg_internal, bip340_adaptor_preverify,
    bip340_adaptor_preverify_agg_internal, bip340_sign, bip340_verify, mul_g_ct, AffinePoint,
    Bip340AdaptorPreSig, Scalar,
};
use crate::dest_rule::{validate_omni_dest_script, validate_omni_refund_dest};
use crate::swap_leg::{ClaimArtifact, LockReceipt, RefundArtifact, SwapError, SwapLeg};
use crate::taproot_leg::{taproot_sighash_default, TaprootLockDescriptor};

/// Standard Omni Class C reference output dust value (546 satoshis).
pub const OMNI_REFERENCE_DUST_SATS: u64 = 546;

/// Monero outputs become spendable after this many confirmations (the
/// unlock rule `sweep_monero_lock_with_secret` already waits on).
pub const XMR_UNLOCK_CONFIRMATIONS: u64 = 10;

/// Maximum tolerated probability that the Bitcoin CSV refund matures
/// before the Monero refund window opens (742-F1). One in a million.
pub const MAX_BTC_REFUND_RACE_PROBABILITY: f64 = 1e-6;

/// Exact probability, under independent Poisson block arrivals (Bitcoin
/// ~10 min, Monero ~2 min), that `csv_refund_blocks` Bitcoin blocks arrive
/// before `xmr_min_confs + XMR_UNLOCK_CONFIRMATIONS` Monero blocks.
///
/// Each next block is Bitcoin with probability
/// `p = (1/10) / (1/10 + 1/2) = 1/6`, so the race is negative-binomial:
/// `sum_{i=0}^{n-1} C(k+i-1, i) p^k (1-p)^i`.
///
/// The sum is evaluated in log space (log-recurrence with online
/// log-sum-exp accumulation). Seeding the recurrence in linear space
/// with `p.powi(k)` underflows f64 to 0.0 for `k >= ~430`
/// (`(1/6)^430 < 1e-334`), which pinned every term at zero and let
/// [`validate_timeout_ordering`] accept configurations whose true
/// race probability is far above the tolerated bound (QA B1 on
/// PR #747). In log space no term is materialised until the final
/// scaled exponentiation, so the computation is exact (to f64
/// rounding) for the whole BIP-68 CSV range `1..=65535`: there the
/// mean is `5k <= 327675`, so every central case has
/// `n <= EXACT_TERM_LIMIT` and takes the exact path, and any
/// `n > EXACT_TERM_LIMIT` lies hundreds of sigma above the mean,
/// where the probability is 1.
///
/// Only parameters beyond any on-chain CSV (`n` above the exact term
/// limit with `k` correspondingly huge) fall back to the pre-existing
/// conservative normal-approximation step: 0.0 only below -6 sigma,
/// 1.0 otherwise. That step never underestimates a probability the
/// exact sum would place above [`MAX_BTC_REFUND_RACE_PROBABILITY`],
/// so the guard stays as strict as or stricter than the exact bound.
pub fn btc_refund_race_probability(csv_refund_blocks: u32, xmr_min_confs: u64) -> f64 {
    // Upper bound on exact summation terms. Covers the whole BIP-68
    // range (see above) while keeping the loop bounded.
    const EXACT_TERM_LIMIT: u64 = 1_000_000;

    let k = csv_refund_blocks as u64;
    if k == 0 {
        return 1.0;
    }
    let n = xmr_min_confs.saturating_add(XMR_UNLOCK_CONFIRMATIONS);
    if n == 0 {
        return 0.0;
    }
    if n > EXACT_TERM_LIMIT {
        // Mean / standard deviation of Monero blocks seen before the
        // k-th Bitcoin block. Conservative normal-approximation step
        // (unchanged semantics): evaluated only through sigma
        // thresholds so no error-function implementation is needed.
        // `z < -6` here forces `5k > n > EXACT_TERM_LIMIT`, i.e. a
        // huge `k` whose distribution is normal to far better than
        // the gap between Phi(-6) ~ 1e-9 and the 1e-6 bound.
        let mu = 5.0 * k as f64;
        let sigma = (30.0 * k as f64).sqrt();
        let z = (n as f64 - mu) / sigma;
        return if z < -6.0 { 0.0 } else { 1.0 };
    }
    // log term_i = log C(k+i-1, i) + k log p + i log q, updated by the
    // log of the linear recurrence ratio. `max_log` / `scaled_sum`
    // accumulate sum_i exp(log term_i) in log-sum-exp form, so terms
    // far below f64 range in linear space (e.g. `(1/6)^65535`) still
    // contribute exactly once the recurrence ratio lifts them.
    let log_p = (1.0f64 / 6.0).ln();
    let log_q = (5.0f64 / 6.0).ln();
    let mut log_term = k as f64 * log_p;
    let mut max_log = log_term;
    let mut scaled_sum = 1.0f64;
    for i in 0..(n - 1) {
        log_term += ((k + i) as f64).ln() - ((i + 1) as f64).ln() + log_q;
        if log_term > max_log {
            scaled_sum = scaled_sum * (max_log - log_term).exp() + 1.0;
            max_log = log_term;
        } else {
            scaled_sum += (log_term - max_log).exp();
        }
        // Terms are probabilities, so the exact sum never exceeds 1;
        // once the accumulated log-sum reaches 0 the remaining terms
        // cannot change the clamped result.
        if max_log + scaled_sum.ln() >= 0.0 {
            return 1.0;
        }
    }
    // A log-sum below ~-745 exponentiates to 0.0; that is the exact
    // f64 result for a probability far under the tolerated bound,
    // not an underflow of an intermediate term.
    (max_log + scaled_sum.ln()).exp().clamp(0.0, 1.0)
}

/// Order the Bitcoin-side CSV refund clock against the Monero clocks
/// (712-F3, 742-F1). A bare mean comparison is gameable: block arrivals
/// are Poisson, so 6 Bitcoin blocks arrive within the ~40-minute mean
/// Monero window for `xmr_min_confs=10` about 21.5% of the time (5 blocks
/// 37.1%), letting the maker refund Bitcoin before the taker's XMR is
/// even spendable. Refuse unless both the mean ordering holds and the
/// exact Poisson race probability (see [`btc_refund_race_probability`])
/// is at most [`MAX_BTC_REFUND_RACE_PROBABILITY`]. Fails closed.
pub fn validate_timeout_ordering(
    csv_refund_blocks: u32,
    xmr_min_confs: u64,
) -> Result<(), SwapError> {
    let btc_minutes = (csv_refund_blocks as u64).saturating_mul(10);
    let xmr_minutes = xmr_min_confs
        .saturating_add(XMR_UNLOCK_CONFIRMATIONS)
        .saturating_mul(2);
    if btc_minutes <= xmr_minutes {
        return Err(SwapError::InvalidProof(format!(
            "swap timeout ordering refused: csv_refund_blocks={csv_refund_blocks} (~{btc_minutes} min) must expire strictly after the XMR refund window (~{xmr_minutes} min at xmr_min_confs={xmr_min_confs})"
        )));
    }
    let race = btc_refund_race_probability(csv_refund_blocks, xmr_min_confs);
    if !(race <= MAX_BTC_REFUND_RACE_PROBABILITY) {
        return Err(SwapError::InvalidProof(format!(
            "swap timeout ordering refused (Poisson safety margin): csv_refund_blocks={csv_refund_blocks} at xmr_min_confs={xmr_min_confs} lets the BTC CSV refund mature before the XMR refund window with probability {race:.3e} > {MAX_BTC_REFUND_RACE_PROBABILITY:.0e}; increase csv_refund_blocks"
        )));
    }
    Ok(())
}

/// Production lock-form gate for the Omni leg (712-F3). The decided
/// mainnet production form is the P2SH HTLC leg proven by #711: mainnet
/// `omnicored` ignores witness reference outputs, and a relative-CSV
/// Tapscript leaf under Omni address-balance semantics can be satisfied
/// by aged dust at the lock address, so this branch's P2TR + `OP_CSV`
/// [`OmniPropertyLeg`] must never be offered on mainnet. Test networks
/// (where Omni activates witness outputs) keep the development form.
pub fn validate_omni_lock_form(
    network: crate::taproot_leg::TaprootNetwork,
) -> Result<(), SwapError> {
    if network == crate::taproot_leg::TaprootNetwork::Mainnet {
        return Err(SwapError::InvalidProof(
            "Omni P2TR+CSV lock form refused on mainnet: production Omni swaps use the P2SH HTLC leg (#711); mainnet Omni ignores witness reference outputs and relative CSV is gameable under address-balance semantics"
                .to_string(),
        ));
    }
    Ok(())
}

/// Pair-agnostic [`SwapLeg`] implementation for Omni / Mastercoin properties
/// (e.g. Property #1 MSC, Property #31 USDT, or any issued smart property).
#[derive(Clone, Debug)]
pub struct OmniPropertyLeg {
    pub property_id: u32,
    pub property_amount: u64,
    pub descriptor: TaprootLockDescriptor,
    pub funding_outpoint: OutPoint,
    pub funding_btc_sats: u64,
    pub funding_confirmations: u64,
    pub min_confs: u64,
    pub claim_dest_script_pubkey: Vec<u8>,
    pub refund_dest_script_pubkey: Vec<u8>,
    pub fee_sats: u64,
    pub adaptor_point: AffinePoint,
    pub adaptor_presig: Bip340AdaptorPreSig,
    pub maker_refund_sk: Option<Scalar>,
    /// See `BitcoinTaprootLeg::agg_internal_claim`.
    pub agg_internal_claim: bool,
}

impl OmniPropertyLeg {
    /// Build the Class C `OP_RETURN` Omni SimpleSend script for `(property_id, property_amount)`.
    pub fn omni_send_script(&self) -> Vec<u8> {
        let payload = OmniPayload::SimpleSend {
            property_id: self.property_id,
            amount: self.property_amount,
        };
        omni_class_c_script(&payload.encode(), true)
            .expect("16-byte Omni SimpleSend payload always fits relay limit")
    }

    /// Unsigned Taproot key-path Omni SimpleSend claim transaction template.
    ///
    /// Output order matches `mastercoin-tx/src/builder.rs` and `omnicored`'s
    /// highest-vout `strReference` rule (`src/omnicore/omnicore.cpp`):
    /// - Output 0: Class C `OP_RETURN` Omni SimpleSend payload (`0` sats)
    /// - Output 1 (optional): Maker BTC change (`>= 546` sats)
    /// - Final output (highest non-`OP_RETURN` vout): Taker recipient (`546` sats)
    pub fn claim_tx_template(&self) -> Result<Transaction, SwapError> {
        // 742-F1: fail closed on the gameable mainnet lock form in every
        // builder path, not only at daemon propose time.
        validate_omni_lock_form(self.descriptor.network)?;
        // The taker output has to receive the Omni tokens, so the mainnet
        // P2PKH/P2SH rule applies to it (#353). The maker change output below
        // reuses `refund_dest_script_pubkey` but carries only BTC, so it is
        // deliberately not checked here: a witness change address must not
        // block the taker's claim.
        validate_omni_dest_script(
            self.descriptor.network,
            "taker claim",
            &self.claim_dest_script_pubkey,
        )?;
        let min_needed = OMNI_REFERENCE_DUST_SATS
            .checked_add(self.fee_sats)
            .ok_or_else(|| SwapError::InvalidProof("Omni fee_sats overflow".to_string()))?;
        if self.funding_btc_sats < min_needed {
            return Err(SwapError::InvalidProof(format!(
                "Omni lock funding {} sats < dust+fee {} sats",
                self.funding_btc_sats, min_needed
            )));
        }
        let mut outputs = vec![
            // Output 0: Omni Class C OP_RETURN SimpleSend payload
            TxOut {
                value: 0,
                script_pubkey: self.omni_send_script(),
            },
        ];
        let change = self.funding_btc_sats - min_needed;
        if change >= OMNI_REFERENCE_DUST_SATS {
            // Place Maker BTC change BEFORE the Taker output so that Taker is always
            // the highest non-OP_RETURN vout (`omnicored` selects the last non-sender
            // output as `strReference`; because Maker_change != P2TR lock `Q`, placing
            // change last would misroute Omni tokens back to Maker).
            outputs.push(TxOut {
                value: change,
                script_pubkey: self.refund_dest_script_pubkey.clone(),
            });
        }
        // Final output (highest non-OP_RETURN vout): Taker reference output
        outputs.push(TxOut {
            value: OMNI_REFERENCE_DUST_SATS,
            script_pubkey: self.claim_dest_script_pubkey.clone(),
        });
        Ok(Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: self.funding_outpoint.clone(),
                script_sig: Vec::new(),
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            }],
            outputs,
            lock_time: 0,
        })
    }

    /// BIP-341 key-path sighash for the Omni SimpleSend claim transaction.
    pub fn claim_sighash(&self) -> Result<[u8; 32], SwapError> {
        let tx = self.claim_tx_template()?;
        let prev = TxOut {
            value: self.funding_btc_sats,
            script_pubkey: self.descriptor.script_pubkey.to_vec(),
        };
        taproot_sighash_default(&tx, 0, &[prev], None)
    }

    /// Unsigned BIP-68 CSV script-path refund transaction template sending the Omni property
    /// back to `refund_dest_script_pubkey`.
    pub fn refund_tx_template(&self) -> Result<Transaction, SwapError> {
        validate_omni_lock_form(self.descriptor.network)?;
        // #382: the refund output has to receive the Omni tokens, so it is
        // held to the same mainnet P2PKH/P2SH rule as the claim destination.
        // Without this check a mainnet witness/Taproot refund script left the
        // tokens at the lock address while the BTC reached the maker.
        validate_omni_refund_dest(
            self.descriptor.network,
            &self.refund_dest_script_pubkey,
        )?;
        let min_needed = OMNI_REFERENCE_DUST_SATS
            .checked_add(self.fee_sats)
            .ok_or_else(|| SwapError::InvalidProof("Omni fee_sats overflow".to_string()))?;
        if self.funding_btc_sats < min_needed {
            return Err(SwapError::InvalidProof(format!(
                "Omni lock funding {} sats < dust+fee {} sats",
                self.funding_btc_sats, min_needed
            )));
        }
        let refund_val = self.funding_btc_sats - self.fee_sats;
        Ok(Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: self.funding_outpoint.clone(),
                script_sig: Vec::new(),
                sequence: self.descriptor.refund_blocks,
                witness: Vec::new(),
            }],
            outputs: vec![
                TxOut {
                    value: 0,
                    script_pubkey: self.omni_send_script(),
                },
                TxOut {
                    value: refund_val,
                    script_pubkey: self.refund_dest_script_pubkey.clone(),
                },
            ],
            lock_time: 0,
        })
    }

    /// Build the dual-key CSV refund for a descriptor created with
    /// `TaprootLockDescriptor::derive_dual_refund`, mirroring
    /// `BitcoinTaprootLeg::build_refund_dual` over the Omni refund template.
    pub fn build_refund_dual(
        &self,
        taker_refund_xonly: &[u8; 32],
        taker_completed_sig: &[u8; 64],
    ) -> Result<RefundArtifact, SwapError> {
        validate_omni_lock_form(self.descriptor.network)?;
        let expected_script = crate::taproot_leg::build_csv_refund_tapscript_dual(
            self.descriptor.refund_blocks,
            &self.descriptor.maker_refund_xonly,
            taker_refund_xonly,
        );
        if self.descriptor.refund_script != expected_script {
            return Err(SwapError::InvalidProof(
                "descriptor refund leaf is not the dual-key leaf for this taker key".to_string(),
            ));
        }
        let sk = self.maker_refund_sk.ok_or_else(|| {
            SwapError::InvalidState("maker_refund_sk required to sign Omni CSV refund".to_string())
        })?;
        let sighash = self.refund_sighash()?;
        if !bip340_verify(taker_refund_xonly, &sighash, taker_completed_sig) {
            return Err(SwapError::InvalidProof(
                "taker refund signature failed BIP-340 verification".to_string(),
            ));
        }
        let aux = sha256(&sighash);
        let maker_sig = bip340_sign(sk, &sighash, &aux).map_err(SwapError::Crypto)?;
        if !bip340_verify(&self.descriptor.maker_refund_xonly, &sighash, &maker_sig) {
            return Err(SwapError::Crypto(
                "Omni CSV refund BIP-340 signature failed verification".to_string(),
            ));
        }
        let mut tx = self.refund_tx_template()?;
        tx.inputs[0].witness = vec![
            taker_completed_sig.to_vec(),
            maker_sig.to_vec(),
            self.descriptor.refund_script.clone(),
            self.descriptor.control_block.to_vec(),
        ];
        Ok(RefundArtifact {
            txid_or_hex: hex::encode(&tx.serialize()),
        })
    }

    /// BIP-341 script-path sighash for the CSV Omni refund transaction.
    pub fn refund_sighash(&self) -> Result<[u8; 32], SwapError> {
        let tx = self.refund_tx_template()?;
        let prev = TxOut {
            value: self.funding_btc_sats,
            script_pubkey: self.descriptor.script_pubkey.to_vec(),
        };
        taproot_sighash_default(&tx, 0, &[prev], Some(&self.descriptor.merkle_root))
    }
}

impl SwapLeg for OmniPropertyLeg {
    fn leg_id(&self) -> &'static str {
        "omni-taproot-adaptor"
    }

    fn asset_symbol(&self) -> &'static str {
        "OMNI"
    }

    fn min_confirmations(&self) -> u64 {
        self.min_confs
    }

    fn lock_address(&self) -> Result<String, SwapError> {
        Ok(self.descriptor.address.clone())
    }

    fn verify_lock(&self, expected_amount: u64) -> Result<LockReceipt, SwapError> {
        if self.property_id == 0 {
            return Err(SwapError::InvalidProof(
                "Omni property_id must be > 0".to_string(),
            ));
        }
        if self.min_confs == 0 {
            return Err(SwapError::InvalidState(
                "0-conf Omni lock is forbidden".to_string(),
            ));
        }
        if self.property_amount < expected_amount {
            return Err(SwapError::InvalidProof(format!(
                "Omni property #{} underfunded: have {}, expected {}",
                self.property_id, self.property_amount, expected_amount
            )));
        }
        if self.funding_confirmations < self.min_confs {
            return Err(SwapError::InsufficientConfirmations {
                have: self.funding_confirmations,
                need: self.min_confs,
            });
        }
        crate::dest_rule::validate_omni_dest_script(
            self.descriptor.network,
            "taker claim",
            &self.claim_dest_script_pubkey,
        )?;
        crate::dest_rule::validate_omni_refund_dest(
            self.descriptor.network,
            &self.refund_dest_script_pubkey,
        )?;
        let sighash = self.claim_sighash()?;
        let presig_ok = if self.agg_internal_claim {
            bip340_adaptor_preverify_agg_internal(
                &self.descriptor.output_xonly,
                self.adaptor_point,
                &sighash,
                &self.adaptor_presig,
            )
        } else {
            bip340_adaptor_preverify(
                &self.descriptor.output_xonly,
                self.adaptor_point,
                &sighash,
                &self.adaptor_presig,
            )
        };
        if !presig_ok {
            return Err(SwapError::InvalidProof(
                "Omni Taproot adaptor pre-signature failed verification".to_string(),
            ));
        }
        Ok(LockReceipt {
            txid: self.funding_outpoint.display_txid(),
            amount_atomic: self.property_amount,
            confirmations: self.funding_confirmations,
            lock_address: self.descriptor.address.clone(),
        })
    }

    fn claim_with_secret(&self, secret: &[u8; 32]) -> Result<ClaimArtifact, SwapError> {
        let t = Scalar::from_be_bytes_exact(secret)
            .ok_or_else(|| SwapError::Crypto("adaptor secret out of secp256k1 range".to_string()))?;
        if mul_g_ct(t) != self.adaptor_point {
            return Err(SwapError::InvalidProof(
                "adaptor secret does not match adaptor_point T".to_string(),
            ));
        }
        let sighash = self.claim_sighash()?;
        let sig = if self.agg_internal_claim {
            bip340_adaptor_complete_agg_internal(
                &self.adaptor_presig,
                t,
                self.adaptor_point,
                &self.descriptor.output_xonly,
                &sighash,
            )
            .map_err(SwapError::Crypto)?
        } else {
            bip340_adaptor_complete(&self.adaptor_presig, t, self.adaptor_point)
                .map_err(SwapError::Crypto)?
        };
        if !bip340_verify(&self.descriptor.output_xonly, &sighash, &sig) {
            return Err(SwapError::Crypto(
                "completed Omni Taproot BIP-340 signature failed verification".to_string(),
            ));
        }
        let mut tx = self.claim_tx_template()?;
        tx.inputs[0].witness = vec![sig.to_vec()];
        Ok(ClaimArtifact {
            txid_or_hex: hex::encode(&tx.serialize()),
            revealed_secret: None,
        })
    }

    fn extract_secret_from_claim(&self, claim: &ClaimArtifact) -> Result<[u8; 32], SwapError> {
        let raw = hex::decode(&claim.txid_or_hex)
            .map_err(|e| SwapError::InvalidProof(format!("invalid Omni claim tx hex: {e}")))?;
        let tx = Transaction::deserialize(&raw)
            .map_err(|e| SwapError::InvalidProof(format!("invalid Omni claim tx: {e}")))?;
        let sig_vec = tx
            .inputs
            .first()
            .and_then(|i| i.witness.first())
            .ok_or_else(|| SwapError::InvalidProof("missing Taproot witness".to_string()))?;
        if sig_vec.len() != 64 {
            return Err(SwapError::InvalidProof(format!(
                "expected 64-byte BIP-340 witness signature, got {}",
                sig_vec.len()
            )));
        }
        let mut sig64 = [0u8; 64];
        sig64.copy_from_slice(sig_vec);
        let t = if self.agg_internal_claim {
            let sighash = self.claim_sighash()?;
            bip340_adaptor_extract_agg_internal(
                &self.adaptor_presig,
                &sig64,
                &self.descriptor.output_xonly,
                &sighash,
            )
            .map_err(SwapError::Crypto)?
        } else {
            bip340_adaptor_extract(&self.adaptor_presig, &sig64).map_err(SwapError::Crypto)?
        };
        if mul_g_ct(t) != self.adaptor_point {
            return Err(SwapError::InvalidProof(
                "extracted scalar does not match adaptor_point T".to_string(),
            ));
        }
        Ok(t.to_be_bytes())
    }

    fn build_refund(&self) -> Result<RefundArtifact, SwapError> {
        validate_omni_lock_form(self.descriptor.network)?;
        // Fail closed on dual-key descriptors (CP-10c, same guard as
        // `BitcoinTaprootLeg::build_refund` from #544): the single-signature
        // witness built here can never satisfy the dual-key leaf, so
        // returning it would hand the caller an unbroadcastable transaction
        // presented as a refund.
        let expected_single = crate::taproot_leg::build_csv_refund_tapscript(
            self.descriptor.refund_blocks,
            &self.descriptor.maker_refund_xonly,
        );
        if self.descriptor.refund_script != expected_single {
            return Err(SwapError::InvalidProof(
                "descriptor refund leaf is not the single-key leaf; use build_refund_dual"
                    .to_string(),
            ));
        }
        let sk = self.maker_refund_sk.ok_or_else(|| {
            SwapError::InvalidState("maker_refund_sk required to sign Omni CSV refund".to_string())
        })?;
        let sighash = self.refund_sighash()?;
        let aux = sha256(&sighash);
        let sig = bip340_sign(sk, &sighash, &aux).map_err(SwapError::Crypto)?;
        if !bip340_verify(&self.descriptor.maker_refund_xonly, &sighash, &sig) {
            return Err(SwapError::Crypto(
                "Omni CSV refund BIP-340 signature failed verification".to_string(),
            ));
        }
        let mut tx = self.refund_tx_template()?;
        tx.inputs[0].witness = vec![
            sig.to_vec(),
            self.descriptor.refund_script.clone(),
            self.descriptor.control_block.to_vec(),
        ];
        Ok(RefundArtifact {
            txid_or_hex: hex::encode(&tx.serialize()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secp340::{bip340_adaptor_presign, taproot_tweak_seckey};
    use crate::taproot_leg::TaprootNetwork;
    use mastercoin_wire::script::parse_omni_class_c_script;

    /// Mirror of `omnicored`'s Class C `strReference` selection (`src/omnicore/omnicore.cpp`):
    /// skips `OP_RETURN`, ignores the first output equal to `sender_spk` when multiple candidates
    /// exist, and selects the highest remaining vout.
    fn resolve_omni_class_c_reference<'a>(
        outputs: &'a [TxOut],
        sender_spk: &[u8],
    ) -> Option<&'a [u8]> {
        let candidates: Vec<&[u8]> = outputs
            .iter()
            .filter(|o| o.script_pubkey.first().copied() != Some(0x6a))
            .map(|o| o.script_pubkey.as_slice())
            .collect();
        if candidates.len() == 1 {
            return Some(candidates[0]);
        }
        let mut change_removed = false;
        let mut reference = None;
        for spk in candidates {
            if spk == sender_spk && !change_removed {
                change_removed = true;
            } else {
                reference = Some(spk);
            }
        }
        reference
    }

    fn build_omni_leg(funding_btc_sats: u64, fee_sats: u64) -> (OmniPropertyLeg, Scalar) {
        let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"omni-vout-test-internal"));
        let internal_x = mul_g_ct(internal_sk).x_only_bytes();
        let maker_sk = Scalar::from_be_bytes_mod_n(&sha256(b"omni-vout-test-maker"));
        let maker_x = mul_g_ct(maker_sk).x_only_bytes();
        let descriptor =
            TaprootLockDescriptor::derive(TaprootNetwork::Signet, internal_x, maker_x, 144)
                .unwrap();
        let (tweaked_sk, _) =
            taproot_tweak_seckey(internal_sk, Some(&descriptor.merkle_root)).unwrap();
        let secret = Scalar::from_be_bytes_mod_n(&sha256(b"omni-vout-test-secret"));
        let adaptor_point = mul_g_ct(secret);
        let dummy_presig = bip340_adaptor_presign(
            tweaked_sk,
            adaptor_point,
            &[0u8; 32],
            &sha256(b"omni-vout-dummy"),
        )
        .unwrap();

        let mut leg = OmniPropertyLeg {
            property_id: 1,
            property_amount: 100_000_000,
            descriptor,
            funding_outpoint: OutPoint::from_display_hex(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                0,
            )
            .unwrap(),
            funding_btc_sats,
            funding_confirmations: 2,
            min_confs: 1,
            claim_dest_script_pubkey: [vec![0x51, 0x20], sha256(b"taker-recipient").to_vec()]
                .concat(),
            refund_dest_script_pubkey: [vec![0x51, 0x20], sha256(b"maker-btc-change").to_vec()]
                .concat(),
            fee_sats,
            adaptor_point,
            adaptor_presig: dummy_presig,
            maker_refund_sk: Some(maker_sk),
            agg_internal_claim: false,
        };
        let sighash = leg.claim_sighash().unwrap();
        leg.adaptor_presig = bip340_adaptor_presign(
            tweaked_sk,
            adaptor_point,
            &sighash,
            &sha256(b"omni-vout-real-nonce"),
        )
        .unwrap();
        (leg, secret)
    }

    #[test]
    fn test_omni_claim_tx_taker_is_highest_non_op_return_vout_with_change() {
        let (leg, secret) = build_omni_leg(10_000, 500);
        let expected_change = 10_000 - 500 - OMNI_REFERENCE_DUST_SATS;
        assert!(expected_change >= OMNI_REFERENCE_DUST_SATS);

        let tx = leg.claim_tx_template().expect("claim_tx_template");
        assert_eq!(tx.outputs.len(), 3);

        // vout 0: Class C OP_RETURN SimpleSend
        assert_eq!(tx.outputs[0].value, 0);
        let payload = parse_omni_class_c_script(&tx.outputs[0].script_pubkey)
            .expect("valid Class C OP_RETURN");
        assert_eq!(
            OmniPayload::decode(&payload).unwrap(),
            OmniPayload::SimpleSend {
                property_id: 1,
                amount: 100_000_000
            }
        );

        // vout 1: Maker BTC change (must precede Taker so Taker is highest vout)
        assert_eq!(tx.outputs[1].value, expected_change);
        assert_eq!(tx.outputs[1].script_pubkey, leg.refund_dest_script_pubkey);

        // vout 2 (highest non-OP_RETURN vout): Taker recipient
        let highest_non_op_return = tx
            .outputs
            .iter()
            .rev()
            .find(|o| o.script_pubkey.first().copied() != Some(0x6a))
            .expect("non-OP_RETURN output");
        assert_eq!(highest_non_op_return.value, OMNI_REFERENCE_DUST_SATS);
        assert_eq!(
            highest_non_op_return.script_pubkey,
            leg.claim_dest_script_pubkey
        );
        assert_eq!(tx.outputs[2].script_pubkey, leg.claim_dest_script_pubkey);

        // Under omnicored's Class C strReference rule (where Maker_change != P2TR lock Q),
        // strReference must resolve to Taker, never Maker's change output.
        let resolved = resolve_omni_class_c_reference(&tx.outputs, &leg.descriptor.script_pubkey);
        assert_eq!(resolved, Some(leg.claim_dest_script_pubkey.as_slice()));

        // Verify completed signed claim tx preserves the exact output ordering and signature.
        let claim = leg.claim_with_secret(&secret.to_be_bytes()).unwrap();
        let signed_tx = Transaction::deserialize(&hex::decode(&claim.txid_or_hex).unwrap()).unwrap();
        assert_eq!(signed_tx.outputs, tx.outputs);
        assert_eq!(
            leg.extract_secret_from_claim(&claim).unwrap(),
            secret.to_be_bytes()
        );
    }

    fn spk_p2pkh() -> Vec<u8> {
        let mut v = vec![0x76, 0xa9, 0x14];
        v.extend_from_slice(&[0x11; 20]);
        v.extend_from_slice(&[0x88, 0xac]);
        v
    }
    fn spk_p2sh() -> Vec<u8> {
        let mut v = vec![0xa9, 0x14];
        v.extend_from_slice(&[0x22; 20]);
        v.push(0x87);
        v
    }
    fn spk_p2wpkh() -> Vec<u8> {
        let mut v = vec![0x00, 0x14];
        v.extend_from_slice(&[0x33; 20]);
        v
    }
    fn spk_p2wsh() -> Vec<u8> {
        let mut v = vec![0x00, 0x20];
        v.extend_from_slice(&[0x44; 32]);
        v
    }
    fn spk_p2tr() -> Vec<u8> {
        let mut v = vec![0x51, 0x20];
        v.extend_from_slice(&[0x55; 32]);
        v
    }

    /// Build a leg on `network` with explicit destinations. The adaptor
    /// pre-signature is a dummy (template tests never complete it), so
    /// constructing a leg with a mainnet witness claim destination does not
    /// fail before the template check under test can run.
    fn build_leg_on_network(
        network: TaprootNetwork,
        claim_spk: Vec<u8>,
        refund_spk: Vec<u8>,
    ) -> OmniPropertyLeg {
        let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"omni-dest-test-internal"));
        let internal_x = mul_g_ct(internal_sk).x_only_bytes();
        let maker_sk = Scalar::from_be_bytes_mod_n(&sha256(b"omni-dest-test-maker"));
        let maker_x = mul_g_ct(maker_sk).x_only_bytes();
        let descriptor = TaprootLockDescriptor::derive(network, internal_x, maker_x, 144).unwrap();
        let (tweaked_sk, _) =
            taproot_tweak_seckey(internal_sk, Some(&descriptor.merkle_root)).unwrap();
        let secret = Scalar::from_be_bytes_mod_n(&sha256(b"omni-dest-test-secret"));
        let adaptor_point = mul_g_ct(secret);
        let presig = bip340_adaptor_presign(
            tweaked_sk,
            adaptor_point,
            &[0u8; 32],
            &sha256(b"omni-dest-dummy"),
        )
        .unwrap();
        OmniPropertyLeg {
            property_id: 1,
            property_amount: 100_000_000,
            descriptor,
            funding_outpoint: OutPoint::from_display_hex(
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                0,
            )
            .unwrap(),
            funding_btc_sats: 10_000,
            funding_confirmations: 2,
            min_confs: 1,
            claim_dest_script_pubkey: claim_spk,
            refund_dest_script_pubkey: refund_spk,
            fee_sats: 500,
            adaptor_point,
            adaptor_presig: presig,
            maker_refund_sk: Some(maker_sk),
            agg_internal_claim: false,
        }
    }

    #[test]
    fn test_mainnet_refund_destination_rule() {
        // 742-F1: every mainnet Omni P2TR+CSV builder path now fails
        // closed on the lock form itself, before destination rules or
        // signing can run. The P2PKH/P2SH destination rule remains
        // tested directly in `dest_rule` for the production mainnet form.
        for spk in [spk_p2pkh(), spk_p2sh(), spk_p2wpkh(), spk_p2wsh(), spk_p2tr()] {
            let leg = build_leg_on_network(TaprootNetwork::Mainnet, spk_p2pkh(), spk);
            let err = leg.refund_tx_template().expect_err("mainnet lock form refused");
            assert!(err.to_string().contains("refused on mainnet"), "{err}");
            assert!(
                leg.build_refund().is_err(),
                "mainnet refund must be refused before signing"
            );
        }
    }

    #[test]
    fn test_mainnet_claim_destination_rule_and_witness_change() {
        // 742-F1: mainnet claim templates are refused on lock form for
        // every destination, witness change included.
        for spk in [spk_p2pkh(), spk_p2wpkh(), spk_p2wsh(), spk_p2tr()] {
            let leg = build_leg_on_network(TaprootNetwork::Mainnet, spk, spk_p2pkh());
            assert!(leg.claim_tx_template().is_err());
        }
        let leg = build_leg_on_network(TaprootNetwork::Mainnet, spk_p2pkh(), spk_p2tr());
        assert!(leg.claim_tx_template().is_err());
    }

    #[test]
    fn test_non_mainnet_refund_allows_witness_destinations() {
        for network in [
            TaprootNetwork::Testnet,
            TaprootNetwork::Signet,
            TaprootNetwork::Regtest,
        ] {
            for spk in [spk_p2pkh(), spk_p2sh(), spk_p2wpkh(), spk_p2wsh(), spk_p2tr()] {
                let leg = build_leg_on_network(network, spk_p2pkh(), spk);
                leg.refund_tx_template()
                    .expect("non-mainnet refund destinations stay unrestricted");
            }
        }
    }

    #[test]
    fn test_omni_claim_tx_without_change_omits_dust_and_targets_taker() {
        // change = 1591 - 500 - 546 = 545 < OMNI_REFERENCE_DUST_SATS -> omitted
        let (leg, _) = build_omni_leg(1_591, 500);
        let tx = leg.claim_tx_template().expect("claim_tx_template");
        assert_eq!(tx.outputs.len(), 2);
        assert_eq!(tx.outputs[0].value, 0);
        assert_eq!(tx.outputs[1].value, OMNI_REFERENCE_DUST_SATS);
        assert_eq!(tx.outputs[1].script_pubkey, leg.claim_dest_script_pubkey);
        assert_eq!(
            resolve_omni_class_c_reference(&tx.outputs, &leg.descriptor.script_pubkey),
            Some(leg.claim_dest_script_pubkey.as_slice())
        );
    }
}
