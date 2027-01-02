//! Plain-BTC 2-of-3 home-service escrow (Mastercoin home-services demo).
//!
//! Experimental, Signet/regtest only, not audited, no real funds.
//! Locks plain Bitcoin (no Omni payload, no OP_RETURN) in a BIP-67
//! 2-of-3 P2SH multisig among homeowner, contractor and arbiter.
//! MSC is not required. Reuses [`crate::multisig`] for the redeem
//! script, P2SH address, sighash, partial signing and verification,
//! and the `mastercoin-channel-escrow` surety gate for the arbiter.
//! Does not change `flow.rs` (Omni SimpleSend escrow) behaviour.

use mastercoin_channel_escrow::{
    verify_arbiter_eligible, ArbiterRegistry, ArbiterRevocation, ArbiterRevocationStatus, ArbiterSuretyProfile,
};
use mastercoin_tx::builder::{SpendingKind, UtxoInput};
use mastercoin_tx::crypto::{verify_bip340_schnorr, verify_ecdsa_der, verify_ecdsa_der_sec1, SecretKey};
use mastercoin_tx::sighash::{
    bip341_keypath_sighash, sign_p2pkh_input, sign_p2sh_p2wpkh_input, sign_p2tr_keypath_input,
    try_bip143_p2wpkh_sighash, try_legacy_p2pkh_sighash, PrevOut,
};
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
/// Bounded fee a verified spend may deduct from the recorded funding value.
pub const MAX_SPEND_FEE_SATS: u64 = 25_000;
/// Maximum fee rate accepted when building spends/funding (sat/vB).
pub const MAX_FEE_RATE_SAT_VB: u64 = 1_000;

pub fn ensure_state_transition(from: BtcEscrowState, to: BtcEscrowState) -> Result<(), String> {
    let ok = matches!(
        (from, to),
        (BtcEscrowState::Created, BtcEscrowState::Funded)
            | (BtcEscrowState::Funded, BtcEscrowState::Released)
            | (BtcEscrowState::Funded, BtcEscrowState::Refunded)
    );
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid escrow state transition {} -> {} (funding only from created; released/refunded are terminal; disputed/ruled are unreachable)",
            from.as_str(),
            to.as_str()
        ))
    }
}

/// Superficial non-emptiness check only. It does NOT verify any
/// signature and must never be used to persist funding; use
/// [`verify_btc_funding_tx_inputs`] for that.
pub fn tx_inputs_fully_signed(tx: &Transaction) -> Result<(), String> {
    if tx.inputs.is_empty() {
        return Err("transaction has no inputs".to_string());
    }
    for (i, inp) in tx.inputs.iter().enumerate() {
        if inp.script_sig.is_empty() && inp.witness.is_empty() {
            return Err(format!("transaction input {i} is not signed"));
        }
    }
    Ok(())
}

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
    // Witness HRPs distinguish testnet/signet (`tb`) from regtest (`bcrt`),
    // so witness addresses must match exactly. Base58 P2PKH/P2SH share
    // the non-mainnet prefixes 0x6f/0xc4 across testnet, signet and
    // regtest (see subscriptions::networks_compatible_for_address), so
    // any non-mainnet Base58 address is compatible with any non-mainnet
    // escrow network. Mainnet is already rejected above.
    if addr.is_witness() && addr.network != network {
        return Err(format!(
            "address network {:?} does not match escrow network {:?}",
            addr.network, network
        ));
    }
    Ok(())
}

/// Validate an optional surety `bond_address`: when present it must be
/// a canonical, non-mainnet Bitcoin address. Free-form strings (which
/// could break JSON round-trips or smuggle control characters) are
/// rejected.
pub fn validate_bond_address(bond_address: &Option<String>) -> Result<(), String> {
    let Some(addr) = bond_address else { return Ok(()) };
    if addr.is_empty() || addr.len() > 128 {
        return Err("bond_address must be 1..=128 bytes".to_string());
    }
    let parsed = Address::parse(addr)
        .map_err(|e| format!("bond_address is not a valid Bitcoin address: {e}"))?;
    if parsed.network == Network::Mainnet {
        return Err("bond_address must not be a mainnet address".to_string());
    }
    if parsed.encode() != *addr {
        return Err("bond_address is not in canonical encoded form".to_string());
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

/// Full signed surety evidence as JSON (never a bare "valid" flag).
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn surety_profile_json(p: &ArbiterSuretyProfile) -> String {
    let bond = match &p.bond_address {
        None => "null".to_string(),
        Some(a) => format!("\"{}\"", json_escape(a)),
    };
    format!(
        "{{\"version\":{},\"arbiter_pubkey\":\"{}\",\"insurer_pubkey\":\"{}\",\"fee_bps\":{},\"bond_ceiling_sats\":{},\"bond_address\":{},\"attestation_ref\":\"{}\",\"valid_from_unix\":{},\"valid_until_unix\":{},\"insurer_signature_hex\":\"{}\",\"arbiter_signature_hex\":\"{}\",\"revoked\":{},\"profile_signature_hex\":\"{}\"}}",
        p.version,
        hex::encode(&p.arbiter_pubkey),
        hex::encode(&p.attestation.insurer_pubkey),
        p.fee_bps,
        p.bond_ceiling_atomic,
        bond,
        hex::encode(&p.attestation.attestation_ref),
        p.attestation.valid_from_unix,
        p.attestation.valid_until_unix,
        hex::encode(&p.attestation.insurer_signature),
        hex::encode(&p.attestation.arbiter_signature),
        p.revoked,
        hex::encode(&p.profile_signature),
    )
}

pub fn revocation_json(r: &ArbiterRevocation) -> String {
    format!(
        "{{\"arbiter_pubkey\":\"{}\",\"revoked_at_unix\":{},\"reason_code\":{},\"signer_pubkey\":\"{}\",\"signature_hex\":\"{}\"}}",
        hex::encode(&r.arbiter_pubkey),
        r.revoked_at_unix,
        r.reason_code,
        hex::encode(&r.signer_pubkey),
        hex::encode(&r.signature),
    )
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
    /// Full signed surety evidence; re-verified, never trusted as a flag.
    pub arbiter_surety_profile: Option<ArbiterSuretyProfile>,
    pub arbiter_revocations: Vec<ArbiterRevocation>,
}

impl BtcEscrow {
    pub fn mark_funded(&mut self, funding: BtcFundingRef) -> Result<(), String> {
        if self.funding.is_some() {
            return Err("funding already recorded; never overwrite funding".to_string());
        }
        ensure_state_transition(self.state, BtcEscrowState::Funded)?;
        self.funding = Some(funding);
        self.state = BtcEscrowState::Funded;
        Ok(())
    }
    pub fn mark_settled(&mut self, settlement: BtcSettlement) -> Result<(), String> {
        let to = match settlement.kind.as_str() {
            "release" => BtcEscrowState::Released,
            "refund" => BtcEscrowState::Refunded,
            other => return Err(format!("unknown settlement kind '{other}'")),
        };
        ensure_state_transition(self.state, to)?;
        self.settlement = Some(settlement);
        self.state = to;
        Ok(())
    }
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
        let profile = match &self.arbiter_surety_profile {
            None => "null".to_string(),
            Some(p) => surety_profile_json(p),
        };
        let revocations = self
            .arbiter_revocations
            .iter()
            .map(revocation_json)
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"v\":{},\"network\":\"{}\",\"escrow_id\":\"{}\",\"homeowner_pubkey\":\"{}\",\"contractor_pubkey\":\"{}\",\"arbiter_pubkey\":\"{}\",\"homeowner_address\":\"{}\",\"contractor_address\":\"{}\",\"redeem_script_hex\":\"{}\",\"p2sh_address\":\"{}\",\"amount_sats\":{},\"refund_locktime\":{},\"funding\":{},\"state\":\"{}\",\"settlement\":{},\"job_digest\":\"{}\",\"arbiter_surety\":{},\"arbiter_surety_profile\":{},\"arbiter_revocations\":[{}]}}",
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
            profile,
            revocations,
        )
    }
}

fn derive_escrow_id(escrow_script: &EscrowScript, terms: &BtcEscrowTerms) -> [u8; 32] {
    derive_escrow_id_with_surety(escrow_script, terms, None, &[])
}

/// Canonical (order-independent) commitment to a revocation set.
pub fn canonical_revocation_digests(revocations: &[ArbiterRevocation]) -> Vec<[u8; 32]> {
    let mut d: Vec<[u8; 32]> = revocations.iter().map(|r| r.canonical_digest()).collect();
    d.sort();
    d.dedup();
    d
}

fn derive_escrow_id_with_surety(
    escrow_script: &EscrowScript,
    terms: &BtcEscrowTerms,
    profile: Option<&ArbiterSuretyProfile>,
    revocations: &[ArbiterRevocation],
) -> [u8; 32] {
    // Payout addresses (and, when present, surety evidence) are bound by
    // the escrow ID so a signer can detect post-agreement substitution.
    let homeowner_spk = terms.homeowner_address.script_pubkey();
    let contractor_spk = terms.contractor_address.script_pubkey();
    let mut data = Vec::with_capacity(
        escrow_script.redeem_script.len() + homeowner_spk.len() + contractor_spk.len() + 128,
    );
    data.extend_from_slice(&escrow_script.redeem_script);
    data.extend_from_slice(&terms.amount_sats.to_be_bytes());
    data.extend_from_slice(&terms.refund_locktime.to_be_bytes());
    data.extend_from_slice(&terms.job_digest);
    data.extend_from_slice(&(homeowner_spk.len() as u32).to_be_bytes());
    data.extend_from_slice(&homeowner_spk);
    data.extend_from_slice(&(contractor_spk.len() as u32).to_be_bytes());
    data.extend_from_slice(&contractor_spk);
    if let Some(p) = profile {
        // Bind the full signed profile, not a summary: every field the
        // profile carries (bond address, fee, signatures, revoked flag)
        // must change the escrow ID when substituted.
        fn push_bytes(data: &mut Vec<u8>, bytes: &[u8]) {
            data.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            data.extend_from_slice(bytes);
        }
        data.push(p.version);
        data.extend_from_slice(&p.arbiter_pubkey);
        data.extend_from_slice(&p.fee_bps.to_be_bytes());
        data.extend_from_slice(&p.bond_ceiling_atomic.to_be_bytes());
        match &p.bond_address {
            None => data.push(0x00),
            Some(a) => {
                data.push(0x01);
                push_bytes(&mut data, a.as_bytes());
            }
        }
        data.push(p.revoked as u8);
        push_bytes(&mut data, &p.profile_signature);
        data.push(p.attestation.version);
        data.extend_from_slice(&p.attestation.arbiter_pubkey);
        data.extend_from_slice(&p.attestation.insurer_pubkey);
        data.extend_from_slice(&p.attestation.bond_ceiling_atomic.to_be_bytes());
        data.extend_from_slice(&p.attestation.attestation_ref);
        data.extend_from_slice(&p.attestation.valid_from_unix.to_be_bytes());
        data.extend_from_slice(&p.attestation.valid_until_unix.to_be_bytes());
        push_bytes(&mut data, &p.attestation.insurer_signature);
        push_bytes(&mut data, &p.attestation.arbiter_signature);
        // Domain-separate the surety section from the terms section.
        data.extend_from_slice(b"mastercoin-home-escrow-surety-v2");
    }
    // Commit to the canonical arbiter_revocations set.
    let digests = canonical_revocation_digests(revocations);
    data.extend_from_slice(b"mastercoin-home-escrow-revocations-v1");
    data.extend_from_slice(&(digests.len() as u32).to_be_bytes());
    for d in &digests {
        data.extend_from_slice(d);
    }
    sha256(&data)
}

/// Create: derive the 2-of-3 P2SH address from the three pubkeys.
/// This is the uninsured draft constructor used to rebuild an escrow
/// from a file; new escrows in the demo must use
/// [`create_btc_escrow_with_surety`] (the CLI enforces that path).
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
        arbiter_surety_profile: None,
        arbiter_revocations: Vec::new(),
    })
}

pub fn recompute_escrow_id(escrow: &BtcEscrow) -> [u8; 32] {
    derive_escrow_id_with_surety(
        &escrow.escrow_script,
        &escrow.terms,
        escrow.arbiter_surety_profile.as_ref(),
        &escrow.arbiter_revocations,
    )
}

/// Create a new escrow whose committed terms include verified arbiter
/// surety. Fails closed without caller-supplied trusted insurers.
#[allow(clippy::too_many_arguments)]
pub fn create_btc_escrow_with_surety(
    terms: BtcEscrowTerms,
    profile: ArbiterSuretyProfile,
    trusted_insurers: &[[u8; 33]],
    revocations: &[ArbiterRevocation],
    now_unix: u64,
    already_reserved_sats: u64,
) -> Result<BtcEscrow, String> {
    if profile.arbiter_pubkey != terms.arbiter_pubkey {
        return Err("surety profile arbiter_pubkey does not match escrow arbiter".to_string());
    }
    let surety = verify_arbiter_surety(
        &profile,
        terms.amount_sats,
        now_unix,
        already_reserved_sats,
        trusted_insurers,
        revocations,
    )?;
    if let Some(bond) = &profile.bond_address {
        let parsed = Address::parse(bond).map_err(|e| e.to_string())?;
        ensure_address_network(&parsed, terms.network)?;
    }
    let escrow_script = terms.validate_and_script()?;
    let escrow_id = derive_escrow_id_with_surety(&escrow_script, &terms, Some(&profile), revocations);
    Ok(BtcEscrow {
        terms,
        escrow_script,
        escrow_id,
        state: BtcEscrowState::Created,
        funding: None,
        settlement: None,
        arbiter_surety: Some(surety),
        arbiter_surety_profile: Some(profile),
        arbiter_revocations: revocations.to_vec(),
    })
}

// ---------------------------------------------------------------- surety gate

/// Fail-closed surety gate for one escrow: signatures valid, `now`
/// inside the validity window, bond ceiling >= escrow amount,
/// aggregate (already-reserved + this) exposure within ceiling,
/// not revoked. Delegates signature/window/ceiling/revocation checks
/// to `verify_arbiter_eligible` and adds the aggregate-exposure check.
fn ensure_trusted_insurer(
    profile: &ArbiterSuretyProfile,
    trusted_insurers: &[[u8; 33]],
) -> Result<(), String> {
    if trusted_insurers.is_empty() {
        return Err("trusted insurer set is empty; surety requires explicit trusted insurer public keys supplied by the caller".to_string());
    }
    if profile.attestation.insurer_pubkey == profile.arbiter_pubkey {
        return Err("self-minted insurer rejected: insurer_pubkey must differ from arbiter_pubkey".to_string());
    }
    if !trusted_insurers.contains(&profile.attestation.insurer_pubkey) {
        return Err("insurer is not in the caller-supplied trusted insurer set (self-minted insurers are rejected)".to_string());
    }
    Ok(())
}

fn enforce_revocations(
    profile: &ArbiterSuretyProfile,
    revocations: &[ArbiterRevocation],
) -> Result<(), String> {
    for rev in revocations {
        if rev.arbiter_pubkey != profile.arbiter_pubkey {
            return Err(
                "revocation arbiter_pubkey does not match the surety profile arbiter; revocation source is invalid for this escrow"
                    .to_string(),
            );
        }
        rev.verify(profile).map_err(|e| e.to_string())?;
        return Err("arbiter is revoked by signed ArbiterRevocation data".to_string());
    }
    Ok(())
}

/// Verify every signature on the surety evidence stored in an escrow
/// file: the profile signature, both attestation signatures (via
/// `verify_profile_signature`), the bond-address form, consistency of
/// the stored summary, and every stored revocation signature. This
/// checks authenticity only — expiry and revocation status are
/// eligibility questions handled by [`reverify_stored_surety`], so a
/// cooperative spend after expiry still passes this check while a
/// forged or malformed profile/revocation never does.
pub fn verify_stored_surety_signatures(escrow: &BtcEscrow) -> Result<(), String> {
    let Some(profile) = &escrow.arbiter_surety_profile else {
        if escrow.arbiter_surety.is_some() {
            return Err("escrow has a surety summary without stored surety profile evidence".to_string());
        }
        if !escrow.arbiter_revocations.is_empty() {
            return Err("escrow stores revocations without stored surety profile evidence".to_string());
        }
        return Ok(());
    };
    if profile.arbiter_pubkey != escrow.terms.arbiter_pubkey {
        return Err("stored surety arbiter_pubkey does not match escrow arbiter".to_string());
    }
    profile.verify_profile_signature().map_err(|e| e.to_string())?;
    validate_bond_address(&profile.bond_address)?;
    let summary = escrow
        .arbiter_surety
        .as_ref()
        .ok_or_else(|| "escrow stores a surety profile without its surety summary".to_string())?;
    if summary.attestation_ref != profile.attestation.attestation_ref
        || summary.valid_until_unix != profile.attestation.valid_until_unix
        || summary.bond_ceiling_sats != profile.bond_ceiling_atomic
    {
        return Err("stored surety summary does not match the stored surety profile".to_string());
    }
    for rev in &escrow.arbiter_revocations {
        if rev.arbiter_pubkey != profile.arbiter_pubkey {
            return Err("stored revocation arbiter_pubkey does not match escrow arbiter".to_string());
        }
        rev.verify(profile).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Fail-closed surety verification. The caller must supply explicit
/// trusted insurer public keys; an empty trust set and self-minted
/// (untrusted) insurers are rejected. Signed revocations are enforced.
/// There is no alternate path that reports surety as valid without
/// trusted insurers.
pub fn verify_arbiter_surety(
    profile: &ArbiterSuretyProfile,
    escrow_amount_sats: u64,
    now_unix: u64,
    already_reserved_sats: u64,
    trusted_insurers: &[[u8; 33]],
    revocations: &[ArbiterRevocation],
) -> Result<BtcSuretyRef, String> {
    if profile.arbiter_pubkey == [0u8; 33] {
        return Err("arbiter pubkey must be non-zero".to_string());
    }
    ensure_trusted_insurer(profile, trusted_insurers)?;
    validate_bond_address(&profile.bond_address)?;
    enforce_revocations(profile, revocations)?;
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

/// Re-verify the full surety evidence stored on an escrow from
/// caller-supplied trusted insurers and revocation data. A stored
/// summary or "valid" flag is never trusted on its own.
pub fn reverify_stored_surety(
    escrow: &BtcEscrow,
    trusted_insurers: &[[u8; 33]],
    revocations: &[ArbiterRevocation],
    now_unix: u64,
    already_reserved_sats: u64,
) -> Result<BtcSuretyRef, String> {
    let profile = escrow
        .arbiter_surety_profile
        .as_ref()
        .ok_or_else(|| "escrow has no stored arbiter surety evidence; arbiter surety is required".to_string())?;
    if profile.arbiter_pubkey != escrow.terms.arbiter_pubkey {
        return Err("stored surety arbiter_pubkey does not match escrow arbiter".to_string());
    }
    let mut all_revocations = escrow.arbiter_revocations.clone();
    all_revocations.extend_from_slice(revocations);
    verify_arbiter_surety(
        profile,
        escrow.terms.amount_sats,
        now_unix,
        already_reserved_sats,
        trusted_insurers,
        &all_revocations,
    )
}

/// Verify insurer-signed current revocation evidence: signed by the
/// profile's trusted insurer, current, and committing to exactly the
/// supplied authenticated revocation set.
pub fn verify_trusted_revocation_evidence(
    profile: &ArbiterSuretyProfile,
    trusted_insurers: &[[u8; 33]],
    status: &ArbiterRevocationStatus,
    revocations: &[ArbiterRevocation],
    now_unix: u64,
) -> Result<(), String> {
    ensure_trusted_insurer(profile, trusted_insurers)?;
    if !trusted_insurers.contains(&status.insurer_pubkey) {
        return Err("revocation status insurer is not in the trusted insurer set".to_string());
    }
    status.verify(profile, now_unix).map_err(|e| e.to_string())?;
    for rev in revocations {
        rev.verify(profile).map_err(|e| e.to_string())?;
    }
    if !status.matches_revocations(revocations) {
        return Err("revocation evidence does not match insurer-signed revocation status (missing, deleted or unauthenticated revocation evidence)".to_string());
    }
    Ok(())
}

pub fn verify_arbiter_surety_with_trusted_evidence(
    profile: &ArbiterSuretyProfile,
    escrow_amount_sats: u64,
    now_unix: u64,
    already_reserved_sats: u64,
    trusted_insurers: &[[u8; 33]],
    status: &ArbiterRevocationStatus,
    revocations: &[ArbiterRevocation],
) -> Result<BtcSuretyRef, String> {
    verify_trusted_revocation_evidence(profile, trusted_insurers, status, revocations, now_unix)?;
    verify_arbiter_surety(profile, escrow_amount_sats, now_unix, already_reserved_sats, trusted_insurers, revocations)
}

/// Re-verify stored surety against insurer-signed status. Stored and
/// supplied revocations are unioned (later revocations are preserved)
/// and the union must exactly match the status commitment.
pub fn reverify_stored_surety_with_trusted_evidence(
    escrow: &BtcEscrow,
    trusted_insurers: &[[u8; 33]],
    status: &ArbiterRevocationStatus,
    revocations: &[ArbiterRevocation],
    now_unix: u64,
    already_reserved_sats: u64,
) -> Result<BtcSuretyRef, String> {
    let profile = escrow
        .arbiter_surety_profile
        .as_ref()
        .ok_or_else(|| "escrow has no stored arbiter surety evidence; arbiter surety is required".to_string())?;
    let mut all = escrow.arbiter_revocations.clone();
    for r in revocations {
        if !all.iter().any(|x| x.canonical_digest() == r.canonical_digest()) {
            all.push(r.clone());
        }
    }
    verify_trusted_revocation_evidence(profile, trusted_insurers, status, &all, now_unix)?;
    verify_arbiter_surety(profile, escrow.terms.amount_sats, now_unix, already_reserved_sats, trusted_insurers, &all)
}

pub fn ensure_surety_for_signers_with_trusted_evidence(
    escrow: &BtcEscrow,
    signers: &[[u8; 33]],
    trusted_insurers: &[[u8; 33]],
    status: Option<&ArbiterRevocationStatus>,
    revocations: &[ArbiterRevocation],
    now_unix: u64,
) -> Result<(), String> {
    verify_stored_surety_signatures(escrow)?;
    if signers.contains(&escrow.terms.arbiter_pubkey) {
        let status = status.ok_or_else(|| "arbiter-signed spend requires insurer-signed revocation status evidence".to_string())?;
        reverify_stored_surety_with_trusted_evidence(escrow, trusted_insurers, status, revocations, now_unix, 0)?;
    }
    Ok(())
}

/// If the arbiter is among `signers`, surety must re-verify; otherwise
/// (cooperative homeowner+contractor paths) the spend stays available
/// even if the arbiter's surety has expired, so funds cannot be locked.
pub fn ensure_surety_for_signers(
    escrow: &BtcEscrow,
    signers: &[[u8; 33]],
    trusted_insurers: &[[u8; 33]],
    revocations: &[ArbiterRevocation],
    now_unix: u64,
) -> Result<(), String> {
    // Cooperative paths skip eligibility (expiry/trust), but never
    // skip authenticity: forged stored surety data is always rejected.
    verify_stored_surety_signatures(escrow)?;
    if signers.contains(&escrow.terms.arbiter_pubkey) {
        reverify_stored_surety(escrow, trusted_insurers, revocations, now_unix, 0)?;
    }
    Ok(())
}

/// Registry-backed gate: also honours registry revocation and the
/// registry's reserved exposure for this arbiter.
pub fn verify_arbiter_surety_registry(
    registry: &ArbiterRegistry,
    arbiter_pubkey: &[u8; 33],
    escrow_amount_sats: u64,
    now_unix: u64,
) -> Result<BtcSuretyRef, String> {
    // Registry only registers profiles from its trusted insurer set, so
    // an unregistered/untrusted insurer cannot reach this point.
    let known = registry
        .get(arbiter_pubkey)
        .ok_or_else(|| "arbiter is not registered".to_string())?;
    if !registry.is_trusted_insurer(&known.attestation.insurer_pubkey) {
        return Err("insurer is not in the registry trusted insurer set".to_string());
    }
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
    if fee_rate_sat_vb == 0 || fee_rate_sat_vb > MAX_FEE_RATE_SAT_VB {
        return Err("fee_rate_sat_vb must be in 1..=MAX_FEE_RATE_SAT_VB".to_string());
    }
    if escrow.state != BtcEscrowState::Created {
        return Err(format!(
            "funding is only allowed from created state (current: {})",
            escrow.state.as_str()
        ));
    }
    if escrow.funding.is_some() {
        return Err("funding already recorded; never overwrite funding".to_string());
    }
    if escrow.terms.amount_sats == 0 || escrow.terms.amount_sats > MAX_MONEY_SATS {
        return Err("amount_sats must be in 1..=MAX_MONEY_SATS".to_string());
    }
    for (i, u) in homeowner_inputs.iter().enumerate() {
        if u.value_sats == 0 || u.value_sats > MAX_MONEY_SATS {
            return Err(format!("input {i} value out of range 1..=MAX_MONEY_SATS"));
        }
        if homeowner_inputs[..i].iter().any(|p| p.outpoint == u.outpoint) {
            return Err("duplicate input outpoint in funding inputs".to_string());
        }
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
    let mut total_in: u64 = 0;
    for u in &homeowner_inputs {
        total_in = total_in
            .checked_add(u.value_sats)
            .ok_or_else(|| "total input value overflow".to_string())?;
    }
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
            .checked_add(fee_with)
            .and_then(|v| v.checked_add(dust_change))
            .ok_or_else(|| "funding requirement overflow".to_string())?;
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
            let need = escrow
                .terms
                .amount_sats
                .checked_add(fee_min)
                .ok_or_else(|| "funding requirement overflow".to_string())?;
            if total_in < need {
                return Err(format!(
                    "insufficient funds for BTC funding: total_in={} sat, required={} sat (escrow={} + fee={})",
                    total_in, need, escrow.terms.amount_sats, fee_min
                ));
            }
            let fee = total_in - escrow.terms.amount_sats;
            if fee < fee_min {
                return Err(format!(
                    "no-change funding fee {fee} is below the minimum {fee_min} for the requested fee rate"
                ));
            }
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
    let input_values: Vec<u64> = homeowner_inputs.iter().map(|u| u.value_sats).collect();
    let verified_fee = verify_funding_value_conservation(&input_values, &tx.outputs)?;
    if verified_fee != fee_sats {
        return Err("funding fee mismatch after conservation check".to_string());
    }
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

fn verify_funding_output_values(outputs: &[TxOut]) -> Result<u64, String> {
    if outputs.is_empty() {
        return Err("funding transaction has no outputs".to_string());
    }
    let mut total_out: u64 = 0;
    for (i, out) in outputs.iter().enumerate() {
        if out.value == 0 || out.value > MAX_MONEY_SATS {
            return Err(format!(
                "funding output {i} value out of range 1..=MAX_MONEY_SATS"
            ));
        }
        total_out = total_out
            .checked_add(out.value)
            .ok_or_else(|| "funding total output value overflow".to_string())?;
        if total_out > MAX_MONEY_SATS {
            return Err("funding total output value exceeds MAX_MONEY_SATS".to_string());
        }
    }
    Ok(total_out)
}

fn verify_funding_value_conservation(
    prevout_values: &[u64],
    outputs: &[TxOut],
) -> Result<u64, String> {
    if prevout_values.is_empty() {
        return Err("transaction has no inputs".to_string());
    }
    let mut total_in: u64 = 0;
    for (i, &val) in prevout_values.iter().enumerate() {
        if val == 0 || val > MAX_MONEY_SATS {
            return Err(format!(
                "previous output value out of range 1..=MAX_MONEY_SATS at input {i}"
            ));
        }
        total_in = total_in
            .checked_add(val)
            .ok_or_else(|| "funding total input value overflow".to_string())?;
        if total_in > MAX_MONEY_SATS {
            return Err("funding total input value exceeds MAX_MONEY_SATS".to_string());
        }
    }
    let total_out = verify_funding_output_values(outputs)?;
    if total_in < total_out {
        return Err(format!(
            "funding transaction outputs ({total_out} sats) exceed inputs ({total_in} sats)"
        ));
    }
    let fee = total_in - total_out;
    if fee == 0 {
        return Err(
            "funding transaction must pay a strictly positive fee (total_in == total_out)"
                .to_string(),
        );
    }
    Ok(fee)
}

/// Validate a funding tx: exactly the escrow P2SH output present,
/// no OP_RETURN, every output value in `1..=MAX_MONEY_SATS` with
/// checked total output value `<= MAX_MONEY_SATS`, and the escrow
/// output value is at least the escrow amount.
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
    let funding = found.ok_or_else(|| "funding tx has no output to the escrow P2SH address".to_string())?;
    verify_funding_output_values(&tx.outputs)?;
    Ok(funding)
}

/// Previous-output data for one funding input, obtained from the
/// previous transaction (or derived from the signing key for locally
/// built funding). This is the anchor signature verification needs:
/// without the real previous scriptPubKey and value, a signature
/// cannot be checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FundingPrevOut {
    pub outpoint: OutPoint,
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
}

/// Derive the previous-output record for a locally known UTXO input.
/// Requires the signing key so the scriptPubKey can be reconstructed.
pub fn funding_prevout_for_input(input: &UtxoInput) -> Result<FundingPrevOut, String> {
    let sk = input
        .secret_key
        .as_ref()
        .ok_or_else(|| "funding input has no secret key to derive its previous scriptPubKey".to_string())?;
    let spk = match input.kind {
        SpendingKind::P2pkh => mastercoin_wire::script::p2pkh_script_pubkey(
            &mastercoin_wire::hash::hash160(&sk.sec1_pubkey_bytes()),
        ),
        SpendingKind::P2shP2wpkh => mastercoin_wire::script::p2sh_script_pubkey(
            &mastercoin_wire::hash::hash160(&mastercoin_wire::script::p2sh_p2wpkh_redeem_script(
                &mastercoin_wire::hash::hash160(&sk.compressed_pubkey()),
            )),
        ),
        SpendingKind::P2wpkh => mastercoin_wire::script::p2wpkh_script_pubkey(
            &mastercoin_wire::hash::hash160(&sk.compressed_pubkey()),
        ),
        SpendingKind::P2tr => {
            mastercoin_wire::script::p2tr_script_pubkey(&sk.taproot_output_xonly())
        }
    };
    Ok(FundingPrevOut {
        outpoint: input.outpoint.clone(),
        value_sats: input.value_sats,
        script_pubkey: spk,
    })
}

fn parse_script_pushes(script: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < script.len() {
        let op = script[i];
        i += 1;
        let (len, hdr) = match op {
            0x00 => (0usize, 0usize),
            0x01..=0x4b => (op as usize, 0usize),
            0x4c => {
                if i >= script.len() {
                    return Err("truncated PUSHDATA1 in script_sig".to_string());
                }
                (script[i] as usize, 1usize)
            }
            0x4d => {
                if i + 1 >= script.len() {
                    return Err("truncated PUSHDATA2 in script_sig".to_string());
                }
                (u16::from_le_bytes([script[i], script[i + 1]]) as usize, 2usize)
            }
            _ => return Err(format!("unsupported opcode 0x{op:02x} in script_sig (pushes only)")),
        };
        i += hdr;
        if i + len > script.len() {
            return Err("truncated push in script_sig".to_string());
        }
        out.push(script[i..i + len].to_vec());
        i += len;
    }
    Ok(out)
}

fn check_ecdsa_sig_with_hashtype(sig_push: &[u8]) -> Result<&[u8], String> {
    let Some((last, der)) = sig_push.split_last() else {
        return Err("empty signature".to_string());
    };
    if *last != 0x01 {
        return Err("only SIGHASH_ALL (0x01) funding signatures are accepted".to_string());
    }
    if der.is_empty() {
        return Err("empty DER signature".to_string());
    }
    Ok(der)
}

/// Cryptographically verify every funding input against its previous
/// output. The transaction must reference exactly the supplied
/// previous outpoints (no extra, missing or duplicate inputs), and
/// each input must carry a valid signature for the previous
/// scriptPubKey: legacy P2PKH, native P2WPKH, P2SH-P2WPKH (a bare
/// redeem script without a witness signature is rejected), or P2TR
/// key-path. Dummy scripts, partial signatures and wrong signatures
/// are all rejected.
pub fn verify_btc_funding_tx_inputs(
    tx: &Transaction,
    prevouts: &[FundingPrevOut],
) -> Result<(), String> {
    if tx.inputs.is_empty() {
        return Err("transaction has no inputs".to_string());
    }
    if prevouts.len() != tx.inputs.len() {
        return Err(format!(
            "funding transaction has {} inputs but {} previous outputs were supplied; previous-transaction/UTXO information for every funding input is required",
            tx.inputs.len(),
            prevouts.len()
        ));
    }
    // Align prevouts to transaction input order; reject duplicates.
    let mut aligned: Vec<&FundingPrevOut> = Vec::with_capacity(tx.inputs.len());
    for (i, inp) in tx.inputs.iter().enumerate() {
        if tx.inputs[..i].iter().any(|p| p.previous_output == inp.previous_output) {
            return Err(format!("duplicate funding input outpoint at input {i}"));
        }
        let prev = prevouts
            .iter()
            .find(|p| p.outpoint == inp.previous_output)
            .ok_or_else(|| {
                format!(
                    "funding input {i} does not reference a supplied funding UTXO ({}:{})",
                    inp.previous_output.display_txid(),
                    inp.previous_output.vout
                )
            })?;
        if prev.value_sats == 0 || prev.value_sats > MAX_MONEY_SATS {
            return Err(format!("previous output value out of range at input {i}"));
        }
        aligned.push(prev);
    }
    let aligned_values: Vec<u64> = aligned.iter().map(|p| p.value_sats).collect();
    verify_funding_value_conservation(&aligned_values, &tx.outputs)?;
    let bip341_prevouts: Vec<PrevOut> = aligned
        .iter()
        .map(|p| PrevOut { value_sats: p.value_sats, script_pubkey: p.script_pubkey.clone() })
        .collect();

    for (i, inp) in tx.inputs.iter().enumerate() {
        let prev = aligned[i];
        let spk = prev.script_pubkey.as_slice();
        let is_p2pkh = spk.len() == 25 && spk[0] == 0x76 && spk[1] == 0xa9 && spk[2] == 0x14 && spk[23] == 0x88 && spk[24] == 0xac;
        let is_p2sh = spk.len() == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87;
        let is_p2wpkh = spk.len() == 22 && spk[0] == 0x00 && spk[1] == 0x14;
        let is_p2tr = spk.len() == 34 && spk[0] == 0x51 && spk[1] == 0x20;
        if is_p2pkh {
            if !inp.witness.is_empty() {
                return Err(format!("P2PKH funding input {i} must not carry a witness"));
            }
            let pushes = parse_script_pushes(&inp.script_sig)
                .map_err(|e| format!("funding input {i}: {e}"))?;
            if pushes.len() != 2 {
                return Err(format!("P2PKH funding input {i} must have exactly <sig> <pubkey> in script_sig"));
            }
            let der = check_ecdsa_sig_with_hashtype(&pushes[0])?;
            let pubkey = &pushes[1];
            if pubkey.len() != 33 && pubkey.len() != 65 {
                return Err(format!("P2PKH funding input {i} pubkey must be 33 or 65 bytes"));
            }
            let mut pkh = [0u8; 20];
            pkh.copy_from_slice(&spk[3..23]);
            if mastercoin_wire::hash::hash160(pubkey) != pkh {
                return Err(format!("P2PKH funding input {i} pubkey does not match the previous output"));
            }
            let sighash = try_legacy_p2pkh_sighash(tx, i, &pkh)?;
            let ok = verify_ecdsa_der_sec1(pubkey, &sighash, der)
                .map_err(|e| format!("funding input {i}: {e}"))?;
            if !ok {
                return Err(format!("P2PKH funding input {i} signature verification failed"));
            }
        } else if is_p2wpkh || is_p2sh {
            // Shared BIP-143 verification; P2SH must be P2SH-P2WPKH.
            let pkh = if is_p2wpkh {
                let mut h = [0u8; 20];
                h.copy_from_slice(&spk[2..22]);
                h
            } else {
                if inp.witness.is_empty() {
                    return Err(format!(
                        "P2SH-P2WPKH funding input {i} has no witness signature (a redeem script alone is not a signature)"
                    ));
                }
                let pushes = parse_script_pushes(&inp.script_sig)
                    .map_err(|e| format!("funding input {i}: {e}"))?;
                if pushes.len() != 1 || pushes[0].len() != 22 || pushes[0][0] != 0x00 || pushes[0][1] != 0x14 {
                    return Err(format!("P2SH funding input {i} script_sig must be exactly the 22-byte P2WPKH redeem script"));
                }
                let redeem = &pushes[0];
                if mastercoin_wire::hash::hash160(redeem) != <[u8; 20]>::try_from(&spk[2..22]).unwrap() {
                    return Err(format!("P2SH funding input {i} redeem script does not match the previous output"));
                }
                let mut h = [0u8; 20];
                h.copy_from_slice(&redeem[2..22]);
                h
            };
            if is_p2wpkh && !inp.script_sig.is_empty() {
                return Err(format!("P2WPKH funding input {i} must have an empty script_sig"));
            }
            if inp.witness.len() != 2 {
                return Err(format!("SegWit funding input {i} must have exactly <sig> <pubkey> in its witness (partial signatures are rejected)"));
            }
            let der = check_ecdsa_sig_with_hashtype(&inp.witness[0])?;
            if inp.witness[1].len() != 33 {
                return Err(format!("SegWit funding input {i} pubkey must be a 33-byte compressed key"));
            }
            let mut pubkey = [0u8; 33];
            pubkey.copy_from_slice(&inp.witness[1]);
            if mastercoin_wire::hash::hash160(&pubkey) != pkh {
                return Err(format!("SegWit funding input {i} pubkey does not match the previous output"));
            }
            let sighash = try_bip143_p2wpkh_sighash(tx, i, &pkh, prev.value_sats)?;
            let ok = verify_ecdsa_der(&pubkey, &sighash, der)
                .map_err(|e| format!("funding input {i}: {e}"))?;
            if !ok {
                return Err(format!("SegWit funding input {i} signature verification failed"));
            }
        } else if is_p2tr {
            if !inp.script_sig.is_empty() {
                return Err(format!("P2TR funding input {i} must have an empty script_sig"));
            }
            if inp.witness.len() != 1 {
                return Err(format!("P2TR funding input {i} must have exactly one key-path Schnorr signature in its witness"));
            }
            let sig = &inp.witness[0];
            let sig64: &[u8] = if sig.len() == 64 {
                &sig[..]
            } else if sig.len() == 65 && sig[64] == 0x00 {
                &sig[..64]
            } else {
                return Err(format!("P2TR funding input {i} signature must be 64 bytes (or 65 with SIGHASH_DEFAULT)"));
            };
            let mut sig_arr = [0u8; 64];
            sig_arr.copy_from_slice(sig64);
            let mut xonly = [0u8; 32];
            xonly.copy_from_slice(&spk[2..34]);
            let sighash = bip341_keypath_sighash(tx, i, &bip341_prevouts)?;
            let ok = verify_bip340_schnorr(&xonly, &sighash, &sig_arr)
                .map_err(|e| format!("funding input {i}: {e}"))?;
            if !ok {
                return Err(format!("P2TR funding input {i} signature verification failed"));
            }
        } else {
            return Err(format!(
                "funding input {i} previous output script type is not supported (only P2PKH, P2WPKH, P2SH-P2WPKH and P2TR key-path)"
            ));
        }
    }
    Ok(())
}

/// Validate a funding transaction and cryptographically verify its
/// inputs before its outpoint may be persisted as `Funded`.
pub fn verify_btc_funding_tx(
    tx: &Transaction,
    escrow: &BtcEscrow,
    prevouts: &[FundingPrevOut],
) -> Result<BtcFundingRef, String> {
    let funding = validate_btc_funding_tx(tx, escrow)?;
    verify_btc_funding_tx_inputs(tx, prevouts)?;
    Ok(funding)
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
    if fee_rate_sat_vb == 0 || fee_rate_sat_vb > MAX_FEE_RATE_SAT_VB {
        return Err("fee_rate_sat_vb must be in 1..=MAX_FEE_RATE_SAT_VB".to_string());
    }
    if escrow_value_sats == 0 || escrow_value_sats > MAX_MONEY_SATS {
        return Err("escrow_value_sats out of range 1..=MAX_MONEY_SATS".to_string());
    }
    if let Some(fu) = &fee_utxo {
        // Reject unsupported fee inputs before producing a co-signing draft.
        if fu.kind == SpendingKind::P2tr {
            return Err("P2TR fee inputs are not supported for BTC escrow spends".to_string());
        }
        if fu.value_sats == 0 || fu.value_sats > MAX_MONEY_SATS {
            return Err("fee input value out of range 1..=MAX_MONEY_SATS".to_string());
        }
        if fu.outpoint == escrow_outpoint {
            return Err("duplicate input outpoint: fee input repeats the escrow input".to_string());
        }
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

/// Single signer policy shared by finalize and verify paths.
/// Release: contractor plus homeowner-or-arbiter.
/// Refund: homeowner plus arbiter-or-contractor.
pub fn check_spend_signer_policy(
    escrow: &BtcEscrow,
    kind: BtcSpendKind,
    signers: &[[u8; 33]],
) -> Result<(), String> {
    let has = |pk: [u8; 33]| signers.contains(&pk);
    if signers.len() != 2 {
        return Err("spend requires exactly 2 signers".to_string());
    }
    match kind {
        BtcSpendKind::Release => {
            if !(has(escrow.terms.contractor_pubkey)
                && (has(escrow.terms.homeowner_pubkey) || has(escrow.terms.arbiter_pubkey)))
            {
                return Err(
                    "release requires contractor plus homeowner (or arbiter in a dispute)"
                        .to_string(),
                );
            }
        }
        BtcSpendKind::Refund => {
            if !(has(escrow.terms.homeowner_pubkey)
                && (has(escrow.terms.arbiter_pubkey) || has(escrow.terms.contractor_pubkey)))
            {
                return Err("refund requires homeowner plus arbiter (or contractor)".to_string());
            }
        }
    }
    Ok(())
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
    check_spend_signer_policy(escrow, draft.kind, &signers)?;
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

/// Verify a finalized spend and return its signers. Requires exactly
/// the recorded funding outpoint as the sole input, a single payout of
/// funding value minus a bounded fee, the kind's locktime, and the
/// shared signer policy.
pub fn verify_btc_spend(
    escrow: &BtcEscrow,
    tx: &Transaction,
    kind: BtcSpendKind,
) -> Result<Vec<[u8; 33]>, String> {
    let funding = escrow
        .funding
        .as_ref()
        .ok_or_else(|| "escrow has no recorded funding outpoint".to_string())?;
    if tx.inputs.len() != 1 {
        return Err("spend must have exactly the expected escrow input".to_string());
    }
    if tx.inputs[0].previous_output != funding.outpoint {
        return Err("spend input does not match the recorded funding outpoint".to_string());
    }
    if tx.outputs.len() != 1 {
        return Err("spend must have exactly one payout output".to_string());
    }
    let payout = tx.outputs[0].value;
    if payout == 0 || payout > MAX_MONEY_SATS || funding.value_sats > MAX_MONEY_SATS {
        return Err("payout/funding value out of range 1..=MAX_MONEY_SATS".to_string());
    }
    if payout > funding.value_sats {
        return Err("payout exceeds recorded funding value".to_string());
    }
    let fee = funding.value_sats - payout;
    if fee == 0 || fee > MAX_SPEND_FEE_SATS {
        return Err(format!(
            "spend fee {fee} is outside the bounded range 1..={MAX_SPEND_FEE_SATS} (payout must equal escrow amount minus a bounded fee)"
        ));
    }
    let dest_spk = tx.outputs[0].script_pubkey.clone();
    match kind {
        BtcSpendKind::Release => {
            if dest_spk != escrow.terms.contractor_address.script_pubkey() {
                return Err("release must pay the contractor address".to_string());
            }
            if tx.lock_time != 0 {
                return Err("release must have nLockTime 0".to_string());
            }
        }
        BtcSpendKind::Refund => {
            if dest_spk != escrow.terms.homeowner_address.script_pubkey() {
                return Err("refund must pay the homeowner address".to_string());
            }
            if tx.lock_time != escrow.terms.refund_locktime
                || tx.inputs[0].sequence != LOCKTIME_ENABLED_SEQUENCE
            {
                return Err("refund must carry refund_locktime and sequence 0xFFFFFFFE".to_string());
            }
        }
    }
    let signers = verify_p2sh_multisig_script_sig(tx, 0, &escrow.escrow_script.script_pubkey)?;
    check_spend_signer_policy(escrow, kind, &signers)?;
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

    fn funded_escrow(f: &Fixture) -> BtcEscrow {
        let mut e = f.escrow.clone();
        e.funding = Some(BtcFundingRef { outpoint: funded_op(), value_sats: 100_000 });
        e.state = BtcEscrowState::Funded;
        e
    }

    #[test]
    fn release_happy_and_dispute_paths_verify() {
        let f = fixture(Network::Regtest);
        let escrow = funded_escrow(&f);
        let draft = build_btc_release_tx(&f.escrow, funded_op(), 100_000, None, 5).expect("draft");
        let s1 = sign_btc_escrow_input(&draft, &f.homeowner).unwrap();
        let s2 = sign_btc_escrow_input(&draft, &f.contractor).unwrap();
        let tx = finalize_btc_release(&f.escrow, &draft, &[s1, s2], None).expect("finalize");
        let signers = verify_btc_spend(&escrow, &tx, BtcSpendKind::Release).unwrap();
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
        let escrow = funded_escrow(&f);
        let draft = build_btc_refund_tx(&f.escrow, funded_op(), 100_000, None, 5).unwrap();
        assert_eq!(draft.tx.lock_time, 500_000);
        assert_eq!(draft.tx.inputs[0].sequence, LOCKTIME_ENABLED_SEQUENCE);
        let h = sign_btc_escrow_input(&draft, &f.homeowner).unwrap();
        let a = sign_btc_escrow_input(&draft, &f.arbiter).unwrap();
        let tx = finalize_btc_refund(&f.escrow, &draft, &[h, a], None).unwrap();
        assert_eq!(tx.outputs[0].script_pubkey, f.escrow.terms.homeowner_address.script_pubkey());
        assert!(check_refund_pays_homeowner(&tx, &escrow).is_ok());

        // Tampered destination (pay contractor instead) is rejected.
        let mut bad = tx.clone();
        bad.outputs[0].script_pubkey = f.escrow.terms.contractor_address.script_pubkey();
        assert!(check_refund_pays_homeowner(&bad, &escrow).is_err());
        assert!(verify_btc_spend(&escrow, &bad, BtcSpendKind::Refund).is_err());
        // Wrong outpoint, excessive fee / short payout, extra input, wrong locktime.
        let mut wrong_op = tx.clone();
        wrong_op.inputs[0].previous_output = OutPoint { txid: [0xcc; 32], vout: 0 };
        assert!(verify_btc_spend(&escrow, &wrong_op, BtcSpendKind::Refund).is_err());
        let mut short = tx.clone();
        short.outputs[0].value = 10_000;
        assert!(verify_btc_spend(&escrow, &short, BtcSpendKind::Refund).is_err());
        let mut extra = tx.clone();
        extra.inputs.push(extra.inputs[0].clone());
        assert!(verify_btc_spend(&escrow, &extra, BtcSpendKind::Refund).is_err());
        let mut bad_lock = tx.clone();
        bad_lock.lock_time = 0;
        assert!(verify_btc_spend(&escrow, &bad_lock, BtcSpendKind::Refund).is_err());
    }

    #[test]
    fn surety_valid_and_negatives() {
        let f = fixture(Network::Regtest);
        let now = 1_700_000_000u64;
        let trusted = vec![f.insurer.compressed_pubkey()];
        let good = surety(&f, 1_000_000, now - 10, now + 10_000);
        assert!(verify_arbiter_surety(&good, 100_000, now, 0, &trusted, &[]).is_ok());
        // Empty trust set and untrusted (self-minted) insurer fail closed.
        assert!(verify_arbiter_surety(&good, 100_000, now, 0, &[], &[]).is_err());
        let outsider = key(99, Network::Regtest);
        assert!(verify_arbiter_surety(&good, 100_000, now, 0, &[outsider.compressed_pubkey()], &[]).is_err());
        // Expired.
        let expired = surety(&f, 1_000_000, now - 10_000, now - 1);
        assert!(verify_arbiter_surety(&expired, 100_000, now, 0, &trusted, &[]).is_err());
        // Not yet valid.
        let future = surety(&f, 1_000_000, now + 100, now + 10_000);
        assert!(verify_arbiter_surety(&future, 100_000, now, 0, &trusted, &[]).is_err());
        // Ceiling below amount.
        let low = surety(&f, 50_000, now - 10, now + 10_000);
        assert!(verify_arbiter_surety(&low, 100_000, now, 0, &trusted, &[]).is_err());
        // Aggregate exposure exceeds ceiling.
        assert!(verify_arbiter_surety(&good, 100_000, now, 950_000, &trusted, &[]).is_err());
        assert!(verify_arbiter_surety(&good, 100_000, now, 900_000, &trusted, &[]).is_ok());
        // Revoked flag.
        let mut revoked = surety(&f, 1_000_000, now - 10, now + 10_000);
        revoked.revoked = true;
        assert!(verify_arbiter_surety(&revoked, 100_000, now, 0, &trusted, &[]).is_err());
        // Signed ArbiterRevocation data is enforced.
        let mut rev = ArbiterRevocation {
            arbiter_pubkey: f.arbiter.compressed_pubkey(),
            revoked_at_unix: now,
            reason_code: 1,
            signer_pubkey: f.insurer.compressed_pubkey(),
            signature: Vec::new(),
        };
        rev.sign(&f.insurer).unwrap();
        assert!(verify_arbiter_surety(&good, 100_000, now, 0, &trusted, &[rev]).is_err());
        // Forged insurer signature.
        let mut forged = surety(&f, 1_000_000, now - 10, now + 10_000);
        forged.attestation.insurer_signature = vec![0x30, 0x00];
        assert!(verify_arbiter_surety(&forged, 100_000, now, 0, &trusted, &[]).is_err());
    }

    #[test]
    fn surety_required_create_and_cooperative_refund_after_expiry() {
        let f = fixture(Network::Regtest);
        let now = 1_700_000_000u64;
        let trusted = vec![f.insurer.compressed_pubkey()];
        let profile = surety(&f, 1_000_000, now - 10, now + 10_000);
        // Empty trust set cannot create.
        assert!(create_btc_escrow_with_surety(f.escrow.terms.clone(), profile.clone(), &[], &[], now, 0).is_err());
        let mut escrow = create_btc_escrow_with_surety(f.escrow.terms.clone(), profile, &trusted, &[], now, 0).expect("create with surety");
        assert!(escrow.arbiter_surety_profile.is_some());
        let j = escrow.to_public_json();
        assert!(j.contains("insurer_signature_hex"));
        assert!(j.contains("profile_signature_hex"));
        // After expiry, arbiter-signed settlement fails but cooperative
        // homeowner+contractor refund check (no arbiter signer) passes.
        escrow.funding = Some(BtcFundingRef { outpoint: funded_op(), value_sats: 100_000 });
        let arb = vec![f.arbiter.compressed_pubkey()];
        assert!(ensure_surety_for_signers(&escrow, &arb, &trusted, &[], now + 20_000).is_err());
        let coop = vec![f.homeowner.compressed_pubkey(), f.contractor.compressed_pubkey()];
        assert!(ensure_surety_for_signers(&escrow, &coop, &[], &[], now + 20_000).is_ok());
        // Release signer policy negatives via verify path are covered elsewhere.
        assert!(check_spend_signer_policy(&escrow, BtcSpendKind::Release, &coop).is_ok());
        assert!(check_spend_signer_policy(&escrow, BtcSpendKind::Release, &[f.homeowner.compressed_pubkey(), f.arbiter.compressed_pubkey()]).is_err());
    }

    #[test]
    fn state_transitions_and_input_guards() {
        let f = fixture(Network::Regtest);
        assert!(ensure_state_transition(BtcEscrowState::Created, BtcEscrowState::Funded).is_ok());
        assert!(ensure_state_transition(BtcEscrowState::Funded, BtcEscrowState::Released).is_ok());
        assert!(ensure_state_transition(BtcEscrowState::Released, BtcEscrowState::Funded).is_err());
        assert!(ensure_state_transition(BtcEscrowState::Refunded, BtcEscrowState::Released).is_err());
        assert!(ensure_state_transition(BtcEscrowState::Created, BtcEscrowState::Released).is_err());
        assert!(ensure_state_transition(BtcEscrowState::Funded, BtcEscrowState::Disputed).is_err());
        // Duplicate funding inputs and duplicate overwrite.
        let utxo = |v: u64| UtxoInput { outpoint: funded_op(), value_sats: v, kind: SpendingKind::P2pkh, secret_key: Some(f.homeowner.clone()) };
        let change = f.escrow.terms.homeowner_address.clone();
        assert!(build_btc_funding_tx(&f.escrow, vec![utxo(200_000), utxo(10_000)], change.clone(), 5).is_err());
        // Oversized input (checked sum / MAX_MONEY).
        assert!(build_btc_funding_tx(&f.escrow, vec![utxo(MAX_MONEY_SATS + 1)], change.clone(), 5).is_err());
        // P2TR fee input rejected at build time.
        let fee = UtxoInput { outpoint: OutPoint { txid: [0xdd; 32], vout: 0 }, value_sats: 10_000, kind: SpendingKind::P2tr, secret_key: None };
        assert!(build_btc_release_tx(&f.escrow, funded_op(), 100_000, Some(fee), 5).is_err());
        // Duplicate fee/escrow outpoint rejected at build time.
        let fee2 = UtxoInput { outpoint: funded_op(), value_sats: 10_000, kind: SpendingKind::P2pkh, secret_key: None };
        assert!(build_btc_release_tx(&f.escrow, funded_op(), 100_000, Some(fee2), 5).is_err());
        // mark_funded never overwrites.
        let mut e = f.escrow.clone();
        e.mark_funded(BtcFundingRef { outpoint: funded_op(), value_sats: 100_000 }).unwrap();
        assert!(e.mark_funded(BtcFundingRef { outpoint: funded_op(), value_sats: 100_000 }).is_err());
        assert!(e.mark_settled(BtcSettlement { txid: "aa".into(), kind: "release".into() }).is_ok());
        assert!(e.mark_settled(BtcSettlement { txid: "bb".into(), kind: "refund".into() }).is_err());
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
    fn payout_network_base58_shared_witness_exact() {
        let f = fixture(Network::Regtest);
        // Base58 P2PKH/P2SH share 0x6f/0xc4 across testnet/signet/regtest:
        // a testnet-encoded Base58 payout is accepted on regtest (and the
        // regtest-encoded address parses back as testnet yet still works).
        let mut terms = f.escrow.terms.clone();
        terms.contractor_address =
            Address::p2pkh_from_pubkey(&f.contractor.compressed_pubkey(), Network::Testnet);
        assert!(create_btc_escrow(terms).is_ok());
        let regtest_p2sh = Address {
            network: Network::Regtest,
            kind: mastercoin_wire::address::AddressKind::P2sh([3u8; 20]),
        };
        let parsed = Address::parse(&regtest_p2sh.encode()).unwrap();
        assert!(ensure_address_network(&parsed, Network::Regtest).is_ok());
        assert!(ensure_address_network(&parsed, Network::Testnet).is_ok());
        // Witness HRPs are exact: tb1 on a regtest escrow is rejected.
        let mut terms = f.escrow.terms.clone();
        terms.homeowner_address =
            Address::p2wpkh_from_pubkey(&f.homeowner.compressed_pubkey(), Network::Testnet);
        assert!(create_btc_escrow(terms).is_err());
        let mut terms = f.escrow.terms.clone();
        terms.homeowner_address =
            Address::p2wpkh_from_pubkey(&f.homeowner.compressed_pubkey(), Network::Regtest);
        assert!(create_btc_escrow(terms).is_ok());
        // Mainnet (Base58 and witness) is always rejected.
        let mut terms = f.escrow.terms.clone();
        terms.contractor_address =
            Address::p2pkh_from_pubkey(&f.contractor.compressed_pubkey(), Network::Mainnet);
        assert!(create_btc_escrow(terms).is_err());
        let mut terms = f.escrow.terms.clone();
        terms.homeowner_address =
            Address::p2wpkh_from_pubkey(&f.homeowner.compressed_pubkey(), Network::Mainnet);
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
    fn escrow_id_binds_full_surety_profile() {
        let f = fixture(Network::Regtest);
        let now = 1_700_000_000u64;
        let trusted = vec![f.insurer.compressed_pubkey()];
        let bond = Address::p2pkh_from_pubkey(&f.arbiter.compressed_pubkey(), Network::Regtest).encode();
        let base = issue_profile(&f.arbiter, &f.insurer, 0, 1_000_000, None, [9u8; 32], now - 10, now + 10_000).unwrap();
        let base_escrow =
            create_btc_escrow_with_surety(f.escrow.terms.clone(), base.clone(), &trusted, &[], now, 0).unwrap();
        // bond_address, fee_bps, revoked and every signature must bind.
        let with_bond = issue_profile(
            &f.arbiter, &f.insurer, 0, 1_000_000, Some(bond), [9u8; 32], now - 10, now + 10_000,
        )
        .unwrap();
        let e = create_btc_escrow_with_surety(f.escrow.terms.clone(), with_bond, &trusted, &[], now, 0).unwrap();
        assert_ne!(e.escrow_id, base_escrow.escrow_id);
        let with_fee = issue_profile(&f.arbiter, &f.insurer, 25, 1_000_000, None, [9u8; 32], now - 10, now + 10_000).unwrap();
        let e = create_btc_escrow_with_surety(f.escrow.terms.clone(), with_fee, &trusted, &[], now, 0).unwrap();
        assert_ne!(e.escrow_id, base_escrow.escrow_id);
        let mut revoked = base_escrow.clone();
        revoked.arbiter_surety_profile.as_mut().unwrap().revoked = true;
        assert_ne!(recompute_escrow_id(&revoked), base_escrow.escrow_id);
        let mut sig_changed = base_escrow.clone();
        sig_changed.arbiter_surety_profile.as_mut().unwrap().profile_signature = vec![0x30, 0x00];
        assert_ne!(recompute_escrow_id(&sig_changed), base_escrow.escrow_id);
        let mut att_sig_changed = base_escrow.clone();
        att_sig_changed
            .arbiter_surety_profile
            .as_mut()
            .unwrap()
            .attestation
            .insurer_signature = vec![0x30, 0x01];
        assert_ne!(recompute_escrow_id(&att_sig_changed), base_escrow.escrow_id);
        // Invalid bond_address forms are rejected even when signed.
        let bad_bond = issue_profile(
            &f.arbiter, &f.insurer, 0, 1_000_000, Some("not an address!!".into()), [9u8; 32], now - 10,
            now + 10_000,
        )
        .unwrap();
        assert!(verify_arbiter_surety(&bad_bond, 100_000, now, 0, &trusted, &[]).is_err());
        let mainnet_bond = issue_profile(
            &f.arbiter,
            &f.insurer,
            0,
            1_000_000,
            Some(Address::p2pkh_from_pubkey(&f.arbiter.compressed_pubkey(), Network::Mainnet).encode()),
            [9u8; 32],
            now - 10,
            now + 10_000,
        )
        .unwrap();
        assert!(verify_arbiter_surety(&mainnet_bond, 100_000, now, 0, &trusted, &[]).is_err());
    }

    #[test]
    fn clearing_revocation_without_authorization_rejected_even_after_escrow_id_recompute() {
        let f = fixture(Network::Regtest);
        let now = 1_700_000_000u64;
        let trusted = vec![f.insurer.compressed_pubkey()];
        // Arbiter-signed profile that itself records revoked=true.
        let mut revoked_profile = surety(&f, 1_000_000, now - 10, now + 10_000);
        revoked_profile.revoked = true;
        revoked_profile.sign(&f.arbiter).unwrap();
        assert!(verify_arbiter_surety(&revoked_profile, 100_000, now, 0, &trusted, &[]).is_err());
        // Attack: clear the flag without re-signing, then recompute the
        // local escrow_id so it matches the tampered profile.
        let good = surety(&f, 1_000_000, now - 10, now + 10_000);
        let mut escrow =
            create_btc_escrow_with_surety(f.escrow.terms.clone(), good, &trusted, &[], now, 0).unwrap();
        let mut cleared = revoked_profile;
        cleared.revoked = false;
        escrow.arbiter_surety_profile = Some(cleared);
        escrow.escrow_id = recompute_escrow_id(&escrow);
        assert_eq!(escrow.escrow_id, recompute_escrow_id(&escrow));
        assert!(verify_stored_surety_signatures(&escrow).is_err());
        assert!(reverify_stored_surety(&escrow, &trusted, &[], now, 0).is_err());
        let arb = vec![f.arbiter.compressed_pubkey()];
        assert!(ensure_surety_for_signers(&escrow, &arb, &trusted, &[], now).is_err());
    }

    #[test]
    fn stored_surety_signatures_verified_and_external_revocation_catches_deletion() {
        let f = fixture(Network::Regtest);
        let now = 1_700_000_000u64;
        let trusted = vec![f.insurer.compressed_pubkey()];
        let profile = surety(&f, 1_000_000, now - 10, now + 10_000);
        let mut escrow =
            create_btc_escrow_with_surety(f.escrow.terms.clone(), profile, &trusted, &[], now, 0).unwrap();
        assert!(verify_stored_surety_signatures(&escrow).is_ok());
        // Forged profile signature.
        let mut forged = escrow.clone();
        let sig = &mut forged.arbiter_surety_profile.as_mut().unwrap().profile_signature;
        sig[5] ^= 0x01;
        assert!(verify_stored_surety_signatures(&forged).is_err());
        let coop = vec![f.homeowner.compressed_pubkey(), f.contractor.compressed_pubkey()];
        assert!(ensure_surety_for_signers(&forged, &coop, &[], &[], now).is_err());
        // Forged stored revocation signature.
        let mut rev = ArbiterRevocation {
            arbiter_pubkey: f.arbiter.compressed_pubkey(),
            revoked_at_unix: now,
            reason_code: 1,
            signer_pubkey: f.insurer.compressed_pubkey(),
            signature: Vec::new(),
        };
        rev.sign(&f.insurer).unwrap();
        let mut bad_rev = rev.clone();
        bad_rev.signature[5] ^= 0x01;
        escrow.arbiter_revocations = vec![bad_rev];
        assert!(verify_stored_surety_signatures(&escrow).is_err());
        // Authentic stored revocation verifies as evidence...
        escrow.arbiter_revocations = vec![rev.clone()];
        assert!(verify_stored_surety_signatures(&escrow).is_ok());
        // ...but deleting it from escrow.json is caught when the
        // operator supplies the same revocation from the external source.
        let mut deleted = escrow.clone();
        deleted.arbiter_revocations.clear();
        assert!(verify_stored_surety_signatures(&deleted).is_ok());
        assert!(reverify_stored_surety(&deleted, &trusted, &[rev], now, 0).is_err());
        // A foreign revocation in the external source is invalid, not ignored.
        let outsider = key(99, Network::Regtest);
        let mut foreign = ArbiterRevocation {
            arbiter_pubkey: outsider.compressed_pubkey(),
            revoked_at_unix: now,
            reason_code: 1,
            signer_pubkey: f.insurer.compressed_pubkey(),
            signature: Vec::new(),
        };
        foreign.sign(&f.insurer).unwrap();
        assert!(reverify_stored_surety(&deleted, &trusted, &[foreign], now, 0).is_err());
    }

    #[test]
    fn deleting_revocations_and_recomputing_escrow_id_is_rejected_by_trusted_evidence() {
        use mastercoin_channel_escrow::ArbiterRevocationStatus;
        let f = fixture(Network::Regtest);
        let now = 1_700_000_000u64;
        let trusted = vec![f.insurer.compressed_pubkey()];
        let profile = surety(&f, 1_000_000, now - 10, now + 10_000);
        let mut rev = ArbiterRevocation {
            arbiter_pubkey: f.arbiter.compressed_pubkey(),
            revoked_at_unix: now,
            reason_code: 1,
            signer_pubkey: f.insurer.compressed_pubkey(),
            signature: Vec::new(),
        };
        rev.sign(&f.insurer).unwrap();
        // escrow_id commits to the canonical revocation set.
        let with_rev = create_btc_escrow_with_surety(f.escrow.terms.clone(), profile.clone(), &trusted, &[rev.clone()], now, 0);
        assert!(with_rev.is_err());
        let mut escrow = create_btc_escrow_with_surety(f.escrow.terms.clone(), profile.clone(), &trusted, &[], now, 0).unwrap();
        let empty_status = {
            let mut s = ArbiterRevocationStatus::for_revocations(f.arbiter.compressed_pubkey(), f.insurer.compressed_pubkey(), now, &[]);
            s.sign(&f.insurer).unwrap();
            s
        };
        assert!(reverify_stored_surety_with_trusted_evidence(&escrow, &trusted, &empty_status, &[], now, 0).is_ok());
        // Attack: store the revocation, then delete it and recompute
        // the local escrow_id to match the (now empty) stored set.
        escrow.arbiter_revocations = vec![rev.clone()];
        let revoked_id = recompute_escrow_id(&escrow);
        assert_ne!(revoked_id, escrow.escrow_id);
        escrow.arbiter_revocations.clear();
        escrow.escrow_id = recompute_escrow_id(&escrow);
        // Insurer-signed status listing the revocation catches it:
        // supplied revocation file is missing/deleted evidence.
        let revoked_status = {
            let mut s = ArbiterRevocationStatus::for_revocations(f.arbiter.compressed_pubkey(), f.insurer.compressed_pubkey(), now, &[rev.clone()]);
            s.sign(&f.insurer).unwrap();
            s
        };
        assert!(reverify_stored_surety_with_trusted_evidence(&escrow, &trusted, &revoked_status, &[], now, 0).is_err());
        assert!(reverify_stored_surety_with_trusted_evidence(&escrow, &trusted, &revoked_status, &[rev.clone()], now, 0).is_err());
        // Forged (unauthenticated) status from an outsider is rejected.
        let outsider = key(99, Network::Regtest);
        let mut forged_status = ArbiterRevocationStatus::for_revocations(f.arbiter.compressed_pubkey(), outsider.compressed_pubkey(), now, &[]);
        forged_status.insurer_signature = vec![0x30, 0x00];
        assert!(verify_trusted_revocation_evidence(&profile, &trusted, &forged_status, &[], now).is_err());
        // Stale status is not current evidence.
        let mut stale_status = ArbiterRevocationStatus::for_revocations(f.arbiter.compressed_pubkey(), f.insurer.compressed_pubkey(), now - 200_000, &[]);
        stale_status.sign(&f.insurer).unwrap();
        assert!(reverify_stored_surety_with_trusted_evidence(&escrow, &trusted, &stale_status, &[], now, 0).is_err());
    }

    #[test]
    fn funding_inputs_cryptographically_verified() {
        let f = fixture(Network::Regtest);
        let mk = |kind: SpendingKind| UtxoInput {
            outpoint: OutPoint { txid: [0xbb; 32], vout: 1 },
            value_sats: 200_000,
            kind,
            secret_key: Some(f.homeowner.clone()),
        };
        for kind in [SpendingKind::P2pkh, SpendingKind::P2wpkh, SpendingKind::P2shP2wpkh, SpendingKind::P2tr] {
            let utxo = mk(kind);
            let prev = funding_prevout_for_input(&utxo).unwrap();
            let change = f.escrow.terms.homeowner_address.clone();
            let res = build_btc_funding_tx(&f.escrow, vec![utxo], change, 5).expect("fund");
            assert!(res.signed, "{kind:?}");
            assert!(verify_btc_funding_tx(&res.tx, &f.escrow, &[prev.clone()]).is_ok(), "{kind:?}");
            // Wrong previous outpoint reference.
            let wrong = FundingPrevOut { outpoint: OutPoint { txid: [0xcc; 32], vout: 0 }, ..prev.clone() };
            assert!(verify_btc_funding_tx_inputs(&res.tx, &[wrong]).is_err(), "{kind:?}");
            // Tampered signature bytes.
            let mut bad = res.tx.clone();
            match kind {
                SpendingKind::P2pkh => bad.inputs[0].script_sig[4] ^= 0x01,
                _ => bad.inputs[0].witness[0][4] ^= 0x01,
            }
            assert!(verify_btc_funding_tx_inputs(&bad, &[prev.clone()]).is_err(), "{kind:?} tampered");
            // Dummy / empty authorization data.
            let mut dummy = res.tx.clone();
            dummy.inputs[0].script_sig = vec![0x01, 0x00];
            dummy.inputs[0].witness.clear();
            assert!(verify_btc_funding_tx_inputs(&dummy, &[prev.clone()]).is_err(), "{kind:?} dummy");
            // Partial witness (signature without pubkey; for P2TR, an
            // emptied witness).
            if kind != SpendingKind::P2pkh {
                let mut partial = res.tx.clone();
                if kind == SpendingKind::P2tr {
                    partial.inputs[0].witness.clear();
                } else {
                    partial.inputs[0].witness.truncate(1);
                }
                assert!(verify_btc_funding_tx_inputs(&partial, &[prev.clone()]).is_err(), "{kind:?} partial");
            }
        }
        // P2SH-P2WPKH carrying only the redeem script (no witness) and a
        // tx signed by the wrong key against the homeowner prevout.
        let utxo = mk(SpendingKind::P2shP2wpkh);
        let prev = funding_prevout_for_input(&utxo).unwrap();
        let change = f.escrow.terms.homeowner_address.clone();
        let res = build_btc_funding_tx(&f.escrow, vec![utxo], change, 5).unwrap();
        let mut redeem_only = res.tx.clone();
        redeem_only.inputs[0].witness.clear();
        assert!(verify_btc_funding_tx_inputs(&redeem_only, &[prev.clone()]).is_err());
        let outsider_utxo = UtxoInput { secret_key: Some(key(99, Network::Regtest)), ..mk(SpendingKind::P2pkh) };
        // Build with the outsider key directly against the homeowner prevout
        // by signing a copy of the genuine tx with the outsider key.
        let mut wrong_key_tx = res.tx.clone();
        wrong_key_tx.inputs[0].witness.clear();
        wrong_key_tx.inputs[0].script_sig.clear();
        mastercoin_tx::sighash::sign_p2sh_p2wpkh_input(
            &mut wrong_key_tx,
            0,
            200_000,
            &outsider_utxo.secret_key.clone().unwrap(),
        )
        .unwrap();
        assert!(verify_btc_funding_tx_inputs(&wrong_key_tx, &[prev]).is_err());
    }

    #[test]
    fn mb157_p1_verify_btc_funding_tx_rejects_inputs_below_outputs_inflation() {
        let f = fixture(Network::Regtest);
        let tiny_utxo = UtxoInput {
            outpoint: OutPoint { txid: [0xee; 32], vout: 0 },
            value_sats: 1_000, // 1,000 sats in vs 100,000 sats escrow output
            kind: SpendingKind::P2wpkh,
            secret_key: Some(f.homeowner.clone()),
        };
        let prev = funding_prevout_for_input(&tiny_utxo).unwrap();
        let mut bogus_tx = Transaction {
            version: 2,
            inputs: vec![TxIn { previous_output: tiny_utxo.outpoint.clone(), script_sig: Vec::new(), sequence: DEFAULT_SEQUENCE, witness: Vec::new() }],
            outputs: vec![TxOut { value: f.escrow.terms.amount_sats, script_pubkey: f.escrow.escrow_script.script_pubkey.clone() }],
            lock_time: 0,
        };
        mastercoin_tx::sighash::sign_p2wpkh_input(&mut bogus_tx, 0, 1_000, &f.homeowner).unwrap();
        assert!(verify_btc_funding_tx(&bogus_tx, &f.escrow, &[prev]).is_err(), "inflation tx (total_in < total_out) must fail funding verification");
    }

    #[test]
    fn funding_conservation_checks_bounds_sums_and_positive_fee() {
        let f = fixture(Network::Regtest);
        let mk_utxo = |tag: u8, vout: u32, value_sats: u64| UtxoInput {
            outpoint: OutPoint { txid: [tag; 32], vout },
            value_sats,
            kind: SpendingKind::P2wpkh,
            secret_key: Some(f.homeowner.clone()),
        };
        let change_spk = f.escrow.terms.homeowner_address.script_pubkey();
        let escrow_spk = f.escrow.escrow_script.script_pubkey.clone();

        // Zero-fee funding tx (total_in == total_out) is rejected.
        let exact_utxo = mk_utxo(0xe1, 0, 100_000);
        let exact_prev = funding_prevout_for_input(&exact_utxo).unwrap();
        let mut zero_fee_tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: exact_utxo.outpoint.clone(),
                script_sig: Vec::new(),
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut { value: 100_000, script_pubkey: escrow_spk.clone() }],
            lock_time: 0,
        };
        mastercoin_tx::sighash::sign_p2wpkh_input(&mut zero_fee_tx, 0, 100_000, &f.homeowner).unwrap();
        assert!(verify_btc_funding_tx(&zero_fee_tx, &f.escrow, &[exact_prev]).is_err());

        // Multi-input / multi-output conservation: 120,000 in vs 120,001 out rejected;
        // 120,000 in vs 119,000 out (1,000 sat fee) accepted.
        let u1 = mk_utxo(0xe2, 0, 60_000);
        let u2 = mk_utxo(0xe3, 1, 60_000);
        let p1 = funding_prevout_for_input(&u1).unwrap();
        let p2 = funding_prevout_for_input(&u2).unwrap();
        let mut multi_bad = Transaction {
            version: 2,
            inputs: vec![
                TxIn { previous_output: u1.outpoint.clone(), script_sig: Vec::new(), sequence: DEFAULT_SEQUENCE, witness: Vec::new() },
                TxIn { previous_output: u2.outpoint.clone(), script_sig: Vec::new(), sequence: DEFAULT_SEQUENCE, witness: Vec::new() },
            ],
            outputs: vec![
                TxOut { value: 100_000, script_pubkey: escrow_spk.clone() },
                TxOut { value: 20_001, script_pubkey: change_spk.clone() },
            ],
            lock_time: 0,
        };
        mastercoin_tx::sighash::sign_p2wpkh_input(&mut multi_bad, 0, 60_000, &f.homeowner).unwrap();
        mastercoin_tx::sighash::sign_p2wpkh_input(&mut multi_bad, 1, 60_000, &f.homeowner).unwrap();
        assert!(verify_btc_funding_tx(&multi_bad, &f.escrow, &[p1.clone(), p2.clone()]).is_err());

        let mut multi_ok = multi_bad.clone();
        multi_ok.outputs[1].value = 19_000;
        multi_ok.inputs[0].witness.clear();
        multi_ok.inputs[1].witness.clear();
        mastercoin_tx::sighash::sign_p2wpkh_input(&mut multi_ok, 0, 60_000, &f.homeowner).unwrap();
        mastercoin_tx::sighash::sign_p2wpkh_input(&mut multi_ok, 1, 60_000, &f.homeowner).unwrap();
        assert!(verify_btc_funding_tx(&multi_ok, &f.escrow, &[p1, p2]).is_ok());

        // Zero-value output and output sum exceeding MAX_MONEY_SATS are rejected.
        let good_utxo = mk_utxo(0xe4, 0, 200_000);
        let good_prev = funding_prevout_for_input(&good_utxo).unwrap();
        let mut zero_out_tx = Transaction {
            version: 2,
            inputs: vec![TxIn { previous_output: good_utxo.outpoint.clone(), script_sig: Vec::new(), sequence: DEFAULT_SEQUENCE, witness: Vec::new() }],
            outputs: vec![
                TxOut { value: 100_000, script_pubkey: escrow_spk.clone() },
                TxOut { value: 0, script_pubkey: change_spk.clone() },
            ],
            lock_time: 0,
        };
        mastercoin_tx::sighash::sign_p2wpkh_input(&mut zero_out_tx, 0, 200_000, &f.homeowner).unwrap();
        assert!(verify_btc_funding_tx(&zero_out_tx, &f.escrow, std::slice::from_ref(&good_prev)).is_err());

        let mut over_max_out_tx = zero_out_tx.clone();
        over_max_out_tx.outputs[1].value = MAX_MONEY_SATS;
        assert!(validate_btc_funding_tx(&over_max_out_tx, &f.escrow).is_err());
        assert!(verify_btc_funding_tx(&over_max_out_tx, &f.escrow, &[good_prev]).is_err());

        // Checked input sum exceeding MAX_MONEY_SATS is rejected even if each input <= MAX_MONEY_SATS.
        let big1 = mk_utxo(0xe5, 0, MAX_MONEY_SATS);
        let big2 = mk_utxo(0xe6, 0, 1_000);
        let bp1 = funding_prevout_for_input(&big1).unwrap();
        let bp2 = funding_prevout_for_input(&big2).unwrap();
        let mut big_in_tx = Transaction {
            version: 2,
            inputs: vec![
                TxIn { previous_output: big1.outpoint.clone(), script_sig: Vec::new(), sequence: DEFAULT_SEQUENCE, witness: Vec::new() },
                TxIn { previous_output: big2.outpoint.clone(), script_sig: Vec::new(), sequence: DEFAULT_SEQUENCE, witness: Vec::new() },
            ],
            outputs: vec![TxOut { value: 100_000, script_pubkey: escrow_spk }],
            lock_time: 0,
        };
        mastercoin_tx::sighash::sign_p2wpkh_input(&mut big_in_tx, 0, MAX_MONEY_SATS, &f.homeowner).unwrap();
        mastercoin_tx::sighash::sign_p2wpkh_input(&mut big_in_tx, 1, 1_000, &f.homeowner).unwrap();
        assert!(verify_btc_funding_tx(&big_in_tx, &f.escrow, &[bp1, bp2]).is_err());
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
