//! Plain-BTC 2-of-3 home-service escrow (Mastercoin home-services demo).
//!
//! Experimental, Signet/regtest only, not audited, no real funds.
//! Locks plain Bitcoin (no Omni payload, no OP_RETURN) in a BIP-67
//! 2-of-3 P2SH multisig among homeowner, contractor and arbiter.
//! MSC is not required. Reuses [`crate::multisig`] for the redeem
//! script, P2SH address, sighash, partial signing and verification,
//! and the `mastercoin-channel-escrow` surety gate for the arbiter.
//! Does not change `flow.rs` (Omni SimpleSend escrow) behaviour.

use mastercoin_channel_escrow::{verify_arbiter_eligible, ArbiterRegistry, ArbiterSuretyProfile};
use mastercoin_tx::builder::{SpendingKind, UtxoInput};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_tx::sighash::{sign_p2pkh_input, sign_p2sh_p2wpkh_input, sign_p2tr_keypath_input, PrevOut};
use mastercoin_wire::address::{Address, Network};
use mastercoin_wire::dust::{get_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE, MAX_MONEY_SATS};
use mastercoin_wire::vsize::{estimate_vsize, fee_sats, output_size_for_script, InputType};

use crate::flow::{txid_of, LOCKTIME_ENABLED_SEQUENCE};
use crate::multisig::{
    assemble_p2sh_multisig_script_sig, estimate_p2sh_multisig_input_bytes,
    sign_p2sh_multisig_input, verify_p2sh_multisig_script_sig, EscrowScript, EscrowTopology,
    PartialSig,
};

pub const BTC_ESCROW_VERSION: u8 = 1;

/// Refuse mainnet; accept signet/testnet (both `Network::Testnet`) and regtest only.
pub fn ensure_btc_escrow_network(network: Network) -> Result<(), String> {
    match network {
        Network::Mainnet => Err(
            "mainnet is refused for the home-services BTC escrow demo (Signet/regtest only)"
                .to_string(),
        ),
        Network::Testnet | Network::Regtest => Ok(()),
    }
}

fn ensure_address_network(addr: &Address, network: Network) -> Result<(), String> {
    ensure_btc_escrow_network(network)?;
    if addr.network == Network::Mainnet {
        return Err("mainnet address is refused for the home-services BTC escrow demo".to_string());
    }
    if addr.network != network {
        return Err(format!(
            "address network {:?} does not match escrow network {:?}",
            addr.network, network
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtcEscrowState {
    Created,
    Funded,
    Released,
    Refunded,
    Disputed,
    Ruled,
}

impl BtcEscrowState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Funded => "funded",
            Self::Released => "released",
            Self::Refunded => "refunded",
            Self::Disputed => "disputed",
            Self::Ruled => "ruled",
        }
    }
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "created" => Ok(Self::Created),
            "funded" => Ok(Self::Funded),
            "released" => Ok(Self::Released),
            "refunded" => Ok(Self::Refunded),
            "disputed" => Ok(Self::Disputed),
            "ruled" => Ok(Self::Ruled),
            other => Err(format!("unknown escrow state '{other}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtcSpendKind {
    Release,
    Refund,
}

impl BtcSpendKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::Refund => "refund",
        }
    }
}

/// Agreed plain-BTC escrow terms. `homeowner` is the multisig buyer
/// slot, `contractor` the seller slot, `arbiter` the agent slot.
#[derive(Debug, Clone)]
pub struct BtcEscrowTerms {
    pub network: Network,
    pub homeowner_pubkey: [u8; 33],
    pub contractor_pubkey: [u8; 33],
    pub arbiter_pubkey: [u8; 33],
    pub homeowner_address: Address,
    pub contractor_address: Address,
    pub amount_sats: u64,
    pub refund_locktime: u32,
    pub job_digest: [u8; 32],
}

impl BtcEscrowTerms {
    pub fn topology(&self) -> EscrowTopology {
        EscrowTopology::Standard2Of3 {
            buyer: self.homeowner_pubkey,
            seller: self.contractor_pubkey,
            agent: self.arbiter_pubkey,
        }
    }

    pub fn validate_and_script(&self) -> Result<EscrowScript, String> {
        ensure_btc_escrow_network(self.network)?;
        if self.amount_sats == 0 || self.amount_sats > MAX_MONEY_SATS {
            return Err("amount_sats must be in 1..=MAX_MONEY_SATS".to_string());
        }
        if self.refund_locktime == 0 {
            return Err("refund_locktime must be non-zero".to_string());
        }
        if self.job_digest == [0u8; 32] {
            return Err("job_digest must be non-zero".to_string());
        }
        ensure_address_network(&self.homeowner_address, self.network)?;
        ensure_address_network(&self.contractor_address, self.network)?;
        let escrow_script = self.topology().to_escrow_script(self.network)?;
        if self.homeowner_address.script_pubkey() == escrow_script.script_pubkey
            || self.contractor_address.script_pubkey() == escrow_script.script_pubkey
        {
            return Err("payout address must not be the escrow address itself".to_string());
        }
        Ok(escrow_script)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtcFundingRef {
    pub outpoint: OutPoint,
    pub value_sats: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtcSettlement {
    /// Display (big-endian) txid hex.
    pub txid: String,
    /// `release` or `refund`.
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtcSuretyRef {
    pub attestation_ref: [u8; 32],
    pub valid_until_unix: u64,
    pub bond_ceiling_sats: u64,
}

/// A created plain-BTC escrow descriptor.
#[derive(Debug, Clone)]
pub struct BtcEscrow {
    pub terms: BtcEscrowTerms,
    pub escrow_script: EscrowScript,
    pub escrow_id: [u8; 32],
    pub state: BtcEscrowState,
    pub funding: Option<BtcFundingRef>,
    pub settlement: Option<BtcSettlement>,
    pub arbiter_surety: Option<BtcSuretyRef>,
}

impl BtcEscrow {
    pub fn escrow_id_hex(&self) -> String {
        hex::encode(&self.escrow_id)
    }
    pub fn p2sh_address(&self) -> String {
        self.escrow_script.address.encode()
    }
    pub fn redeem_script_hex(&self) -> String {
        hex::encode(&self.escrow_script.redeem_script)
    }

    /// Public JSON with the exact field set of the demo contract.
    pub fn to_public_json(&self) -> String {
        let net = match self.terms.network {
            Network::Mainnet => "mainnet",
            Network::Testnet => "signet",
            Network::Regtest => "regtest",
        };
        let funding = match &self.funding {
            None => "null".to_string(),
            Some(f) => format!(
                "{{\"txid\":\"{}\",\"vout\":{},\"value_sats\":{}}}",
                f.outpoint.display_txid(),
                f.outpoint.vout,
                f.value_sats
            ),
        };
        let settlement = match &self.settlement {
            None => "null".to_string(),
            Some(s) => format!("{{\"txid\":\"{}\",\"kind\":\"{}\"}}", s.txid, s.kind),
        };
        let surety = match &self.arbiter_surety {
            None => "null".to_string(),
            Some(s) => format!(
                "{{\"attestation_ref\":\"{}\",\"valid_until_unix\":{},\"bond_ceiling_sats\":{}}}",
                hex::encode(&s.attestation_ref),
                s.valid_until_unix,
                s.bond_ceiling_sats
            ),
        };
        format!(
            "{{\"v\":{},\"network\":\"{}\",\"escrow_id\":\"{}\",\"homeowner_pubkey\":\"{}\",\"contractor_pubkey\":\"{}\",\"arbiter_pubkey\":\"{}\",\"homeowner_address\":\"{}\",\"contractor_address\":\"{}\",\"redeem_script_hex\":\"{}\",\"p2sh_address\":\"{}\",\"amount_sats\":{},\"refund_locktime\":{},\"funding\":{},\"state\":\"{}\",\"settlement\":{},\"job_digest\":\"{}\",\"arbiter_surety\":{}}}",
            BTC_ESCROW_VERSION,
            net,
            self.escrow_id_hex(),
            hex::encode(&self.terms.homeowner_pubkey),
            hex::encode(&self.terms.contractor_pubkey),
            hex::encode(&self.terms.arbiter_pubkey),
            self.terms.homeowner_address.encode(),
            self.terms.contractor_address.encode(),
            self.redeem_script_hex(),
            self.p2sh_address(),
            self.terms.amount_sats,
            self.terms.refund_locktime,
            funding,
            self.state.as_str(),
            settlement,
            hex::encode(&self.terms.job_digest),
            surety,
        )
    }
}

fn derive_escrow_id(escrow_script: &EscrowScript, terms: &BtcEscrowTerms) -> [u8; 32] {
    // Payout addresses are bound by the escrow ID so a signer can detect
    // any post-agreement substitution of homeowner/contractor payouts.
    let homeowner_spk = terms.homeowner_address.script_pubkey();
    let contractor_spk = terms.contractor_address.script_pubkey();
    let mut data = Vec::with_capacity(
        escrow_script.redeem_script.len() + homeowner_spk.len() + contractor_spk.len() + 48,
    );
    data.extend_from_slice(&escrow_script.redeem_script);
    data.extend_from_slice(&terms.amount_sats.to_be_bytes());
    data.extend_from_slice(&terms.refund_locktime.to_be_bytes());
    data.extend_from_slice(&terms.job_digest);
    data.extend_from_slice(&(homeowner_spk.len() as u32).to_be_bytes());
    data.extend_from_slice(&homeowner_spk);
    data.extend_from_slice(&(contractor_spk.len() as u32).to_be_bytes());
    data.extend_from_slice(&contractor_spk);
    sha256(&data)
}

/// Create: derive the 2-of-3 P2SH address from the three pubkeys.
pub fn create_btc_escrow(terms: BtcEscrowTerms) -> Result<BtcEscrow, String> {
    let escrow_script = terms.validate_and_script()?;
    let escrow_id = derive_escrow_id(&escrow_script, &terms);
    Ok(BtcEscrow {
        terms,
        escrow_script,
        escrow_id,
        state: BtcEscrowState::Created,
        funding: None,
        settlement: None,
        arbiter_surety: None,
    })
}

// ---------------------------------------------------------------- surety gate

/// Fail-closed surety gate for one escrow: signatures valid, `now`
/// inside the validity window, bond ceiling >= escrow amount,
/// aggregate (already-reserved + this) exposure within ceiling,
/// not revoked. Delegates signature/window/ceiling/revocation checks
/// to `verify_arbiter_eligible` and adds the aggregate-exposure check.
pub fn verify_arbiter_surety(
    profile: &ArbiterSuretyProfile,
    escrow_amount_sats: u64,
    now_unix: u64,
    already_reserved_sats: u64,
) -> Result<BtcSuretyRef, String> {
    if profile.arbiter_pubkey == [0u8; 33] {
        return Err("arbiter pubkey must be non-zero".to_string());
    }
    verify_arbiter_eligible(profile, escrow_amount_sats, now_unix).map_err(|e| e.to_string())?;
    let next = already_reserved_sats
        .checked_add(escrow_amount_sats)
        .ok_or_else(|| "aggregate exposure overflow".to_string())?;
    if next > profile.bond_ceiling_atomic {
        return Err(format!(
            "aggregate exposure {next} exceeds bond ceiling {} (already reserved {already_reserved_sats})",
            profile.bond_ceiling_atomic
        ));
    }
    Ok(BtcSuretyRef {
        attestation_ref: profile.attestation.attestation_ref,
        valid_until_unix: profile.attestation.valid_until_unix,
        bond_ceiling_sats: profile.bond_ceiling_atomic,
    })
}

/// Registry-backed gate: also honours registry revocation and the
/// registry's reserved exposure for this arbiter.
pub fn verify_arbiter_surety_registry(
    registry: &ArbiterRegistry,
    arbiter_pubkey: &[u8; 33],
    escrow_amount_sats: u64,
    now_unix: u64,
) -> Result<BtcSuretyRef, String> {
    registry
        .verify_registered_eligible(arbiter_pubkey, escrow_amount_sats, now_unix)
        .map_err(|e| e.to_string())?;
    registry
        .check_remaining_capacity(arbiter_pubkey, escrow_amount_sats, now_unix)
        .map_err(|e| e.to_string())?;
    let profile = registry
        .get(arbiter_pubkey)
        .ok_or_else(|| "arbiter is not registered".to_string())?;
    Ok(BtcSuretyRef {
        attestation_ref: profile.attestation.attestation_ref,
        valid_until_unix: profile.attestation.valid_until_unix,
        bond_ceiling_sats: profile.bond_ceiling_atomic,
    })
}

// ---------------------------------------------------------------- funding

#[derive(Debug, Clone)]
pub struct BtcFundingResult {
    pub tx: Transaction,
    pub escrow_outpoint: OutPoint,
    pub escrow_value_sats: u64,
    pub fee_sats: u64,
    pub change_sats: u64,
    pub signed: bool,
    pub modeled_vsize: usize,
}

fn sign_plain_input(
    tx: &mut Transaction,
    idx: usize,
    input: &UtxoInput,
    all: &[UtxoInput],
) -> Result<(), String> {
    let Some(sk) = &input.secret_key else {
        return Ok(());
    };
    match input.kind {
        SpendingKind::P2pkh => sign_p2pkh_input(tx, idx, sk)?,
        SpendingKind::P2shP2wpkh => sign_p2sh_p2wpkh_input(tx, idx, input.value_sats, sk)?,
        SpendingKind::P2wpkh => mastercoin_tx::sign_p2wpkh_input(tx, idx, input.value_sats, sk)?,
        SpendingKind::P2tr => {
            // BIP-341 needs every prevout; derive from keys when available.
            let mut prevouts = Vec::with_capacity(all.len());
            for u in all {
                let k = u.secret_key.as_ref().ok_or_else(|| {
                    "P2TR funding requires secret keys for all inputs".to_string()
                })?;
                let spk = match u.kind {
                    SpendingKind::P2pkh => mastercoin_wire::script::p2pkh_script_pubkey(
                        &mastercoin_wire::hash::hash160(&k.sec1_pubkey_bytes()),
                    ),
                    SpendingKind::P2shP2wpkh => mastercoin_wire::script::p2sh_script_pubkey(
                        &mastercoin_wire::hash::hash160(
                            &mastercoin_wire::script::p2sh_p2wpkh_redeem_script(
                                &mastercoin_wire::hash::hash160(&k.compressed_pubkey()),
                            ),
                        ),
                    ),
                    SpendingKind::P2wpkh => mastercoin_wire::script::p2wpkh_script_pubkey(
                        &mastercoin_wire::hash::hash160(&k.compressed_pubkey()),
                    ),
                    SpendingKind::P2tr => {
                        mastercoin_wire::script::p2tr_script_pubkey(&k.taproot_output_xonly())
                    }
                };
                prevouts.push(PrevOut {
                    value_sats: u.value_sats,
                    script_pubkey: spk,
                });
            }
            sign_p2tr_keypath_input(tx, idx, &prevouts, sk)?;
        }
    }
    Ok(())
}

/// Fund: plain BTC payment from homeowner inputs to the escrow P2SH
/// output plus change. No OP_RETURN, no Omni payload.
pub fn build_btc_funding_tx(
    escrow: &BtcEscrow,
    homeowner_inputs: Vec<UtxoInput>,
    change_address: Address,
    fee_rate_sat_vb: u64,
) -> Result<BtcFundingResult, String> {
    if homeowner_inputs.is_empty() {
        return Err("at least one homeowner input is required".to_string());
    }
    if fee_rate_sat_vb == 0 {
        return Err("fee_rate_sat_vb must be >= 1".to_string());
    }
    ensure_btc_escrow_network(escrow.terms.network)?;
    ensure_address_network(&change_address, escrow.terms.network)?;
    // Funding inputs must belong to the homeowner when keys are present.
    for u in &homeowner_inputs {
        if let Some(sk) = &u.secret_key {
            if sk.compressed_pubkey() != escrow.terms.homeowner_pubkey
                && u.kind != SpendingKind::P2tr
            {
                // P2TR keys differ by tweak; only enforce for legacy/segwit
                // keys whose pubkey must be the homeowner's. To stay
                // fail-closed for the common P2PKH/P2WPKH case, reject
                // a clearly different key.
                return Err(
                    "funding input key does not match homeowner_pubkey".to_string(),
                );
            }
        }
    }
    let total_in: u64 = homeowner_inputs
        .iter()
        .map(|u| u.value_sats)
        .sum::<u64>();
    if total_in > MAX_MONEY_SATS {
        return Err("total input value exceeds MAX_MONEY".to_string());
    }
    let escrow_spk = escrow.escrow_script.script_pubkey.clone();
    let change_spk = change_address.script_pubkey();
    let input_types: Vec<InputType> = homeowner_inputs
        .iter()
        .map(|u| u.kind.to_vsize_input_type())
        .collect();
    let escrow_out_size = output_size_for_script(escrow_spk.len());
    let change_out_size = output_size_for_script(change_spk.len());
    let dust_change = get_dust_threshold(&change_spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);

    // Try with change first, then without.
    let (outputs, change_sats, fee_sats, modeled_vsize) = {
        let v_with = estimate_vsize(&input_types, &[escrow_out_size, change_out_size])
            .map_err(|e| e.to_string())?;
        let fee_with = fee_sats(v_with, fee_rate_sat_vb);
        let need_with = escrow
            .terms
            .amount_sats
            .saturating_add(fee_with)
            .saturating_add(dust_change);
        if total_in >= need_with {
            let change = total_in - escrow.terms.amount_sats - fee_with;
            (
                vec![
                    TxOut { value: escrow.terms.amount_sats, script_pubkey: escrow_spk.clone() },
                    TxOut { value: change, script_pubkey: change_spk.clone() },
                ],
                change,
                fee_with,
                v_with,
            )
        } else {
            let v_without = estimate_vsize(&input_types, &[escrow_out_size])
                .map_err(|e| e.to_string())?;
            let fee_min = fee_sats(v_without, fee_rate_sat_vb);
            let need = escrow.terms.amount_sats.saturating_add(fee_min);
            if total_in < need {
                return Err(format!(
                    "insufficient funds for BTC funding: total_in={} sat, required={} sat (escrow={} + fee={})",
                    total_in, need, escrow.terms.amount_sats, fee_min
                ));
            }
            let fee = total_in - escrow.terms.amount_sats;
            (
                vec![TxOut { value: escrow.terms.amount_sats, script_pubkey: escrow_spk.clone() }],
                0,
                fee,
                v_without,
            )
        }
    };

    let mut tx = Transaction {
        version: 2,
        inputs: homeowner_inputs
            .iter()
            .map(|u| TxIn {
                previous_output: u.outpoint.clone(),
                script_sig: Vec::new(),
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            })
            .collect(),
        outputs,
        lock_time: 0,
    };
    let mut signed_count = 0usize;
    for idx in 0..homeowner_inputs.len() {
        if homeowner_inputs[idx].secret_key.is_some() {
            sign_plain_input(&mut tx, idx, &homeowner_inputs[idx].clone(), &homeowner_inputs)?;
            signed_count += 1;
        }
    }
    let signed = signed_count == homeowner_inputs.len();
    // Locate escrow output (vout 0 by construction).
    let escrow_outpoint = OutPoint {
        txid: txid_of(&tx),
        vout: 0,
    };
    Ok(BtcFundingResult {
        tx,
        escrow_outpoint,
        escrow_value_sats: escrow.terms.amount_sats,
        fee_sats,
        change_sats,
        signed,
        modeled_vsize,
    })
}

/// Validate a funding tx: exactly the escrow P2SH output present,
/// no OP_RETURN, and its value is at least the escrow amount.
pub fn validate_btc_funding_tx(tx: &Transaction, escrow: &BtcEscrow) -> Result<BtcFundingRef, String> {
    for out in &tx.outputs {
        if !out.script_pubkey.is_empty() && out.script_pubkey[0] == 0x6a {
            return Err("funding tx must not contain an OP_RETURN output (plain BTC only)".to_string());
        }
    }
    let mut found: Option<BtcFundingRef> = None;
    for (i, out) in tx.outputs.iter().enumerate() {
        if out.script_pubkey == escrow.escrow_script.script_pubkey {
            if out.value < escrow.terms.amount_sats {
                return Err(format!(
                    "funding output below amount: {} < {} sats",
                    out.value, escrow.terms.amount_sats
                ));
            }
            if found.is_some() {
                return Err("funding tx has duplicate escrow outputs".to_string());
            }
            found = Some(BtcFundingRef {
                outpoint: OutPoint { txid: txid_of(tx), vout: i as u32 },
                value_sats: out.value,
            });
        }
    }
    found.ok_or_else(|| "funding tx has no output to the escrow P2SH address".to_string())
}

// ---------------------------------------------------------------- spends

#[derive(Debug, Clone)]
pub struct BtcSpendDraft {
    pub escrow_script: EscrowScript,
    pub escrow_id: [u8; 32],
    pub kind: BtcSpendKind,
    pub destination: Address,
    pub tx: Transaction,
    pub fee_utxo: Option<UtxoInput>,
    pub fee_sats: u64,
    pub modeled_vsize: usize,
}

fn build_btc_spend(
    escrow: &BtcEscrow,
    kind: BtcSpendKind,
    escrow_outpoint: OutPoint,
    escrow_value_sats: u64,
    fee_utxo: Option<UtxoInput>,
    fee_rate_sat_vb: u64,
) -> Result<BtcSpendDraft, String> {
    if fee_rate_sat_vb == 0 {
        return Err("fee_rate_sat_vb must be >= 1".to_string());
    }
    if escrow_value_sats < escrow.terms.amount_sats {
        return Err(format!(
            "funding output below amount: {} < {} sats",
            escrow_value_sats, escrow.terms.amount_sats
        ));
    }
    ensure_btc_escrow_network(escrow.terms.network)?;
    let destination = match kind {
        BtcSpendKind::Release => escrow.terms.contractor_address.clone(),
        BtcSpendKind::Refund => escrow.terms.homeowner_address.clone(),
    };
    ensure_address_network(&destination, escrow.terms.network)?;
    let dest_spk = destination.script_pubkey();
    let mut total_in = escrow_value_sats;
    if let Some(fu) = &fee_utxo {
        total_in = total_in
            .checked_add(fu.value_sats)
            .ok_or_else(|| "input value overflow".to_string())?;
    }
    if total_in > MAX_MONEY_SATS {
        return Err("total input value exceeds MAX_MONEY".to_string());
    }
    // vsize: 2-of-3 P2SH input (+ optional fee input) + 1 output.
    let multisig_bytes = estimate_p2sh_multisig_input_bytes(2, 3);
    let fee_in_bytes = match &fee_utxo {
        None => 0,
        Some(u) => match u.kind {
            SpendingKind::P2pkh => 148,
            _ => 110, // conservative segwit/taproot allowance
        },
    };
    let out_size = output_size_for_script(dest_spk.len());
    let modeled_vsize = 10 + multisig_bytes + fee_in_bytes + out_size;
    let fee = fee_sats(modeled_vsize, fee_rate_sat_vb);
    if total_in <= fee {
        return Err(format!(
            "insufficient funds for BTC spend: total_in={} sat, fee={} sat",
            total_in, fee
        ));
    }
    let payout = total_in - fee;
    let dust = get_dust_threshold(&dest_spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);
    if payout < dust {
        return Err(format!("payout {payout} below dust threshold {dust}"));
    }
    let (lock_time, sequence) = match kind {
        BtcSpendKind::Release => (0, DEFAULT_SEQUENCE),
        BtcSpendKind::Refund => (escrow.terms.refund_locktime, LOCKTIME_ENABLED_SEQUENCE),
    };
    let mut inputs = vec![TxIn {
        previous_output: escrow_outpoint,
        script_sig: Vec::new(),
        sequence,
        witness: Vec::new(),
    }];
    if let Some(fu) = &fee_utxo {
        inputs.push(TxIn {
            previous_output: fu.outpoint.clone(),
            script_sig: Vec::new(),
            sequence,
            witness: Vec::new(),
        });
    }
    let tx = Transaction {
        version: 2,
        inputs,
        outputs: vec![TxOut { value: payout, script_pubkey: dest_spk }],
        lock_time,
    };
    Ok(BtcSpendDraft {
        escrow_script: escrow.escrow_script.clone(),
        escrow_id: escrow.escrow_id,
        kind,
        destination,
        tx,
        fee_utxo,
        fee_sats: fee,
        modeled_vsize,
    })
}

/// Release: escrow -> contractor.
pub fn build_btc_release_tx(
    escrow: &BtcEscrow,
    escrow_outpoint: OutPoint,
    escrow_value_sats: u64,
    fee_utxo: Option<UtxoInput>,
    fee_rate_sat_vb: u64,
) -> Result<BtcSpendDraft, String> {
    build_btc_spend(escrow, BtcSpendKind::Release, escrow_outpoint, escrow_value_sats, fee_utxo, fee_rate_sat_vb)
}

/// Refund: escrow -> homeowner, `nLockTime = refund_locktime`,
/// sequence `0xFFFFFFFE` so consensus rejects it before locktime.
pub fn build_btc_refund_tx(
    escrow: &BtcEscrow,
    escrow_outpoint: OutPoint,
    escrow_value_sats: u64,
    fee_utxo: Option<UtxoInput>,
    fee_rate_sat_vb: u64,
) -> Result<BtcSpendDraft, String> {
    build_btc_spend(escrow, BtcSpendKind::Refund, escrow_outpoint, escrow_value_sats, fee_utxo, fee_rate_sat_vb)
}

pub fn sign_btc_escrow_input(draft: &BtcSpendDraft, sk: &SecretKey) -> Result<PartialSig, String> {
    sign_p2sh_multisig_input(&draft.tx, 0, &draft.escrow_script, sk)
}

fn finalize_btc_spend_inner(
    escrow: &BtcEscrow,
    draft: &BtcSpendDraft,
    partial_sigs: &[PartialSig],
    fee_signer: Option<&SecretKey>,
) -> Result<Transaction, String> {
    // Destination guard (tool-side check for pre-signed refunds and releases).
    let expected_spk = draft.destination.script_pubkey();
    if draft.tx.outputs.len() != 1 || draft.tx.outputs[0].script_pubkey != expected_spk {
        return Err("spend must pay exactly the expected destination".to_string());
    }
    match draft.kind {
        BtcSpendKind::Release => {
            if draft.tx.outputs[0].script_pubkey != escrow.terms.contractor_address.script_pubkey() {
                return Err("release must pay the contractor address".to_string());
            }
            if draft.tx.lock_time != 0 {
                return Err("release must have nLockTime 0".to_string());
            }
        }
        BtcSpendKind::Refund => {
            if draft.tx.outputs[0].script_pubkey != escrow.terms.homeowner_address.script_pubkey() {
                return Err("refund must pay the homeowner address".to_string());
            }
            if draft.tx.lock_time != escrow.terms.refund_locktime {
                return Err("refund nLockTime must equal refund_locktime".to_string());
            }
            if draft.tx.inputs[0].sequence != LOCKTIME_ENABLED_SEQUENCE {
                return Err("refund input sequence must be 0xFFFFFFFE".to_string());
            }
        }
    }
    let mut tx = draft.tx.clone();
    let script_sig = assemble_p2sh_multisig_script_sig(&tx, 0, &draft.escrow_script, partial_sigs)?;
    tx.inputs[0].script_sig = script_sig;
    if let Some(fu) = &draft.fee_utxo {
        if fee_signer.is_none() && fu.secret_key.is_none() {
            return Err("fee_utxo present but no signing key provided".to_string());
        }
        let mut fu = fu.clone();
        if fu.secret_key.is_none() {
            fu.secret_key = fee_signer.cloned();
        }
        let single = vec![fu.clone()];
        // sign_plain_input handles P2PKH/P2SH-P2WPKH/P2WPKH; P2TR fee
        // inputs are rejected there unless all keys are present.
        let mut tmp = tx.clone();
        // Reuse helper with the fee input as the sole context input at idx 1.
        // For P2TR this needs all prevouts, so reject P2TR fee inputs here.
        if fu.kind == SpendingKind::P2tr {
            return Err("P2TR fee inputs are not supported for BTC escrow spends".to_string());
        }
        sign_plain_input(&mut tmp, 1, &fu, &single)?;
        tx = tmp;
    }
    // Every spend is verified before it is returned.
    let signers = verify_p2sh_multisig_script_sig(&tx, 0, &draft.escrow_script.script_pubkey)?;
    // Signer-set policy.
    let has = |pk: [u8; 33]| signers.contains(&pk);
    match draft.kind {
        BtcSpendKind::Release => {
            let ok = has(escrow.terms.contractor_pubkey)
                && (has(escrow.terms.homeowner_pubkey) || has(escrow.terms.arbiter_pubkey))
                && signers.len() == 2;
            if !ok {
                return Err(
                    "release requires contractor plus homeowner (or arbiter in a dispute)".to_string(),
                );
            }
        }
        BtcSpendKind::Refund => {
            let ok = has(escrow.terms.homeowner_pubkey)
                && (has(escrow.terms.arbiter_pubkey) || has(escrow.terms.contractor_pubkey))
                && signers.len() == 2;
            if !ok {
                return Err(
                    "refund requires homeowner plus arbiter (or contractor)".to_string(),
                );
            }
        }
    }
    Ok(tx)
}

/// Finalize a release: homeowner+contractor, or arbiter+contractor.
pub fn finalize_btc_release(
    escrow: &BtcEscrow,
    draft: &BtcSpendDraft,
    partial_sigs: &[PartialSig],
    fee_signer: Option<&SecretKey>,
) -> Result<Transaction, String> {
    if draft.kind != BtcSpendKind::Release {
        return Err("draft is not a release".to_string());
    }
    finalize_btc_spend_inner(escrow, draft, partial_sigs, fee_signer)
}

/// Finalize a refund: homeowner+arbiter, or homeowner+contractor.
pub fn finalize_btc_refund(
    escrow: &BtcEscrow,
    draft: &BtcSpendDraft,
    partial_sigs: &[PartialSig],
    fee_signer: Option<&SecretKey>,
) -> Result<Transaction, String> {
    if draft.kind != BtcSpendKind::Refund {
        return Err("draft is not a refund".to_string());
    }
    finalize_btc_spend_inner(escrow, draft, partial_sigs, fee_signer)
}

/// Verify a finalized spend and return its signers.
pub fn verify_btc_spend(
    escrow: &BtcEscrow,
    tx: &Transaction,
    kind: BtcSpendKind,
) -> Result<Vec<[u8; 33]>, String> {
    let signers = verify_p2sh_multisig_script_sig(tx, 0, &escrow.escrow_script.script_pubkey)?;
    match kind {
        BtcSpendKind::Release => {
            if tx.outputs.len() != 1
                || tx.outputs[0].script_pubkey != escrow.terms.contractor_address.script_pubkey()
            {
                return Err("release must pay the contractor address".to_string());
            }
        }
        BtcSpendKind::Refund => {
            if tx.outputs.len() != 1
                || tx.outputs[0].script_pubkey != escrow.terms.homeowner_address.script_pubkey()
            {
                return Err("refund must pay the homeowner address".to_string());
            }
            if tx.lock_time != escrow.terms.refund_locktime
                || tx.inputs[0].sequence != LOCKTIME_ENABLED_SEQUENCE
            {
                return Err("refund must carry refund_locktime and sequence 0xFFFFFFFE".to_string());
            }
        }
    }
    Ok(signers)
}

/// Check a pre-signed refund pays the homeowner (tool-side guard).
pub fn check_refund_pays_homeowner(tx: &Transaction, escrow: &BtcEscrow) -> Result<(), String> {
    verify_btc_spend(escrow, tx, BtcSpendKind::Refund).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_channel_escrow::issue_profile;

    fn key(seed: u8, net: Network) -> SecretKey {
        let mut b = [0u8; 32];
        b[31] = seed;
        SecretKey::from_bytes(b, net).expect("key")
    }

    struct Fixture {
        escrow: BtcEscrow,
        homeowner: SecretKey,
        contractor: SecretKey,
        arbiter: SecretKey,
        insurer: SecretKey,
    }

    fn fixture(net: Network) -> Fixture {
        let homeowner = key(11, net);
        let contractor = key(22, net);
        let arbiter = key(33, net);
        let insurer = key(44, net);
        let terms = BtcEscrowTerms {
            network: net,
            homeowner_pubkey: homeowner.compressed_pubkey(),
            contractor_pubkey: contractor.compressed_pubkey(),
            arbiter_pubkey: arbiter.compressed_pubkey(),
            homeowner_address: Address::p2pkh_from_pubkey(&homeowner.compressed_pubkey(), net),
            contractor_address: Address::p2pkh_from_pubkey(&contractor.compressed_pubkey(), net),
            amount_sats: 100_000,
            refund_locktime: 500_000,
            job_digest: [7u8; 32],
        };
        let escrow = create_btc_escrow(terms).expect("create");
        Fixture { escrow, homeowner, contractor, arbiter, insurer }
    }

    fn surety(f: &Fixture, ceiling: u64, from: u64, until: u64) -> ArbiterSuretyProfile {
        issue_profile(&f.arbiter, &f.insurer, 0, ceiling, None, [9u8; 32], from, until)
            .expect("profile")
    }

    fn funded_op() -> OutPoint {
        OutPoint { txid: [0xaa; 32], vout: 0 }
    }

    #[test]
    fn create_derives_p2sh_and_public_json() {
        let f = fixture(Network::Regtest);
        assert_eq!(f.escrow.escrow_script.m, 2);
        assert_eq!(f.escrow.escrow_script.redeem_script.len(), 105);
        let j = f.escrow.to_public_json();
        assert!(j.contains("\"v\":1"));
        assert!(j.contains("\"state\":\"created\""));
        assert!(j.contains("\"funding\":null"));
        assert!(j.contains("\"network\":\"regtest\""));
    }

    #[test]
    fn mainnet_refused() {
        // Keys/addresses on mainnet must be refused at create time.
        let net = Network::Mainnet;
        let h = key(11, net);
        let c = key(22, net);
        let a = key(33, net);
        let terms = BtcEscrowTerms {
            network: net,
            homeowner_pubkey: h.compressed_pubkey(),
            contractor_pubkey: c.compressed_pubkey(),
            arbiter_pubkey: a.compressed_pubkey(),
            homeowner_address: Address::p2pkh_from_pubkey(&h.compressed_pubkey(), net),
            contractor_address: Address::p2pkh_from_pubkey(&c.compressed_pubkey(), net),
            amount_sats: 100_000,
            refund_locktime: 500_000,
            job_digest: [7u8; 32],
        };
        assert!(create_btc_escrow(terms).is_err());
        assert!(ensure_btc_escrow_network(Network::Mainnet).is_err());
        assert!(ensure_btc_escrow_network(Network::Testnet).is_ok());
        assert!(ensure_btc_escrow_network(Network::Regtest).is_ok());
    }

    #[test]
    fn fund_plain_btc_no_op_return_and_validate() {
        let f = fixture(Network::Regtest);
        let utxo = UtxoInput {
            outpoint: OutPoint { txid: [0xbb; 32], vout: 1 },
            value_sats: 200_000,
            kind: SpendingKind::P2pkh,
            secret_key: Some(f.homeowner.clone()),
        };
        let change = f.escrow.terms.homeowner_address.clone();
        let res = build_btc_funding_tx(&f.escrow, vec![utxo], change, 5).expect("fund");
        assert!(res.signed);
        assert_eq!(res.escrow_value_sats, 100_000);
        assert!(res.tx.outputs.iter().all(|o| o.script_pubkey.first() != Some(&0x6a)));
        assert_eq!(res.tx.outputs[0].script_pubkey, f.escrow.escrow_script.script_pubkey);
        let validated = validate_btc_funding_tx(&res.tx, &f.escrow).expect("validate");
        assert_eq!(validated.value_sats, 100_000);

        // Funding output below amount is rejected.
        let mut low = res.tx.clone();
        low.outputs[0].value = 50_000;
        assert!(validate_btc_funding_tx(&low, &f.escrow).is_err());
    }

    #[test]
    fn release_happy_and_dispute_paths_verify() {
        let f = fixture(Network::Regtest);
        let draft = build_btc_release_tx(&f.escrow, funded_op(), 100_000, None, 5).expect("draft");
        let s1 = sign_btc_escrow_input(&draft, &f.homeowner).unwrap();
        let s2 = sign_btc_escrow_input(&draft, &f.contractor).unwrap();
        let tx = finalize_btc_release(&f.escrow, &draft, &[s1, s2], None).expect("finalize");
        let signers = verify_btc_spend(&f.escrow, &tx, BtcSpendKind::Release).unwrap();
        assert_eq!(signers.len(), 2);
        assert_eq!(tx.outputs[0].script_pubkey, f.escrow.terms.contractor_address.script_pubkey());

        // Dispute path: arbiter + contractor.
        let draft2 = build_btc_release_tx(&f.escrow, funded_op(), 100_000, None, 5).unwrap();
        let a = sign_btc_escrow_input(&draft2, &f.arbiter).unwrap();
        let c = sign_btc_escrow_input(&draft2, &f.contractor).unwrap();
        assert!(finalize_btc_release(&f.escrow, &draft2, &[a, c], None).is_ok());
    }

    #[test]
    fn release_one_sig_rejected() {
        let f = fixture(Network::Regtest);
        let draft = build_btc_release_tx(&f.escrow, funded_op(), 100_000, None, 5).unwrap();
        let s1 = sign_btc_escrow_input(&draft, &f.contractor).unwrap();
        assert!(finalize_btc_release(&f.escrow, &draft, &[s1], None).is_err());
    }

    #[test]
    fn release_outsider_key_rejected() {
        let f = fixture(Network::Regtest);
        let outsider = key(99, Network::Regtest);
        let draft = build_btc_release_tx(&f.escrow, funded_op(), 100_000, None, 5).unwrap();
        // Outsider cannot even produce a member PartialSig.
        assert!(sign_btc_escrow_input(&draft, &outsider).is_err());
        // Forged PartialSig carrying the outsider pubkey is rejected at assembly.
        let good = sign_btc_escrow_input(&draft, &f.contractor).unwrap();
        let forged = PartialSig { pubkey: outsider.compressed_pubkey(), sig_with_hashtype: good.sig_with_hashtype.clone() };
        assert!(finalize_btc_release(&f.escrow, &draft, &[good, forged], None).is_err());
    }

    #[test]
    fn release_wrong_signer_combo_rejected() {
        // Homeowner+arbiter (no contractor) must not release.
        let f = fixture(Network::Regtest);
        let draft = build_btc_release_tx(&f.escrow, funded_op(), 100_000, None, 5).unwrap();
        let h = sign_btc_escrow_input(&draft, &f.homeowner).unwrap();
        let a = sign_btc_escrow_input(&draft, &f.arbiter).unwrap();
        assert!(finalize_btc_release(&f.escrow, &draft, &[h, a], None).is_err());
    }

    #[test]
    fn refund_locktime_sequence_and_destination() {
        let f = fixture(Network::Regtest);
        let draft = build_btc_refund_tx(&f.escrow, funded_op(), 100_000, None, 5).unwrap();
        assert_eq!(draft.tx.lock_time, 500_000);
        assert_eq!(draft.tx.inputs[0].sequence, LOCKTIME_ENABLED_SEQUENCE);
        let h = sign_btc_escrow_input(&draft, &f.homeowner).unwrap();
        let a = sign_btc_escrow_input(&draft, &f.arbiter).unwrap();
        let tx = finalize_btc_refund(&f.escrow, &draft, &[h, a], None).unwrap();
        assert_eq!(tx.outputs[0].script_pubkey, f.escrow.terms.homeowner_address.script_pubkey());
        assert!(check_refund_pays_homeowner(&tx, &f.escrow).is_ok());

        // Tampered destination (pay contractor instead) is rejected.
        let mut bad = tx.clone();
        bad.outputs[0].script_pubkey = f.escrow.terms.contractor_address.script_pubkey();
        assert!(check_refund_pays_homeowner(&bad, &f.escrow).is_err());
        assert!(verify_btc_spend(&f.escrow, &bad, BtcSpendKind::Refund).is_err());
    }

    #[test]
    fn surety_valid_and_negatives() {
        let f = fixture(Network::Regtest);
        let now = 1_700_000_000u64;
        let good = surety(&f, 1_000_000, now - 10, now + 10_000);
        assert!(verify_arbiter_surety(&good, 100_000, now, 0).is_ok());
        // Expired.
        let expired = surety(&f, 1_000_000, now - 10_000, now - 1);
        assert!(verify_arbiter_surety(&expired, 100_000, now, 0).is_err());
        // Not yet valid.
        let future = surety(&f, 1_000_000, now + 100, now + 10_000);
        assert!(verify_arbiter_surety(&future, 100_000, now, 0).is_err());
        // Ceiling below amount.
        let low = surety(&f, 50_000, now - 10, now + 10_000);
        assert!(verify_arbiter_surety(&low, 100_000, now, 0).is_err());
        // Aggregate exposure exceeds ceiling.
        assert!(verify_arbiter_surety(&good, 100_000, now, 950_000).is_err());
        assert!(verify_arbiter_surety(&good, 100_000, now, 900_000).is_ok());
        // Revoked.
        let mut revoked = surety(&f, 1_000_000, now - 10, now + 10_000);
        revoked.revoked = true;
        // Re-signing is not needed: verify checks revoked after profile sig.
        assert!(verify_arbiter_surety(&revoked, 100_000, now, 0).is_err());
        // Forged insurer signature.
        let mut forged = surety(&f, 1_000_000, now - 10, now + 10_000);
        forged.attestation.insurer_signature = vec![0x30, 0x00];
        assert!(verify_arbiter_surety(&forged, 100_000, now, 0).is_err());
    }

    #[test]
    fn surety_registry_gate() {
        let f = fixture(Network::Regtest);
        let now = 1_700_000_000u64;
        let profile = surety(&f, 1_000_000, now - 10, now + 10_000);
        let mut reg = ArbiterRegistry::new();
        reg.trust_insurer(f.insurer.compressed_pubkey()).unwrap();
        reg.register(profile, now).unwrap();
        let arb = f.arbiter.compressed_pubkey();
        assert!(verify_arbiter_surety_registry(&reg, &arb, 100_000, now).is_ok());
        assert!(verify_arbiter_surety_registry(&reg, &arb, 2_000_000, now).is_err());
        // Reserve most of the ceiling, then another escrow must fail capacity.
        reg.reserve_exposure(&arb, [1u8; 32], 950_000, now).unwrap();
        assert!(verify_arbiter_surety_registry(&reg, &arb, 100_000, now).is_err());
    }

    #[test]
    fn payout_network_must_match_escrow_network_exactly() {
        let f = fixture(Network::Regtest);
        let mut terms = f.escrow.terms.clone();
        terms.contractor_address =
            Address::p2pkh_from_pubkey(&f.contractor.compressed_pubkey(), Network::Testnet);
        assert!(create_btc_escrow(terms).is_err());
        let mut terms = f.escrow.terms.clone();
        terms.homeowner_address =
            Address::p2wpkh_from_pubkey(&f.homeowner.compressed_pubkey(), Network::Testnet);
        assert!(create_btc_escrow(terms).is_err());
    }

    #[test]
    fn payout_equal_to_escrow_address_rejected() {
        let f = fixture(Network::Regtest);
        let mut terms = f.escrow.terms.clone();
        terms.contractor_address = f.escrow.escrow_script.address.clone();
        assert!(create_btc_escrow(terms).is_err());
        let mut terms = f.escrow.terms.clone();
        terms.homeowner_address = f.escrow.escrow_script.address.clone();
        assert!(create_btc_escrow(terms).is_err());
    }

    #[test]
    fn separate_payout_address_allowed_and_bound_by_escrow_id() {
        // Design allows payout addresses that do not derive from the
        // participant pubkeys; they must still be bound by escrow_id
        // and displayed in the public JSON.
        let f = fixture(Network::Regtest);
        let outsider = key(77, Network::Regtest);
        let mut terms = f.escrow.terms.clone();
        terms.contractor_address =
            Address::p2pkh_from_pubkey(&outsider.compressed_pubkey(), Network::Regtest);
        let other = create_btc_escrow(terms).expect("separate payout is allowed");
        assert_ne!(other.escrow_id, f.escrow.escrow_id);
        let j = other.to_public_json();
        assert!(j.contains(&format!(
            "\"contractor_address\":\"{}\"",
            other.terms.contractor_address.encode()
        )));
        assert!(j.contains(&format!(
            "\"homeowner_address\":\"{}\"",
            other.terms.homeowner_address.encode()
        )));
    }

    #[test]
    fn signet_network_accepted() {
        // Network::Testnet is the wire representation of Signet.
        let f = fixture(Network::Testnet);
        assert_eq!(f.escrow.terms.network, Network::Testnet);
        let j = f.escrow.to_public_json();
        assert!(j.contains("\"network\":\"signet\""));
    }
}
