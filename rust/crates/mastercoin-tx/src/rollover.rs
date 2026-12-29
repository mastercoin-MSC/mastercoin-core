//! Wallet rollover / key-migration planner (`roll_wallet`).
//!
//! Read-only inspect + deterministic unsigned sweep plan. Mastercoin **Send All**
//! (tx type 4) is always scheduled before the BTC remainder sweep so tokens are
//! never stranded without fee UTXOs. No private keys, WIFs, or seeds are
//! accepted, logged, or persisted. See `doc/mastercoin/WALLET-KEY-ROLLOVER-SPEC.md`.

use std::collections::BTreeSet;
use std::sync::atomic::{compiler_fence, Ordering};

use mastercoin_wire::dust::{
    get_dust_threshold, omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
};
use mastercoin_wire::hash::hash160;
use mastercoin_wire::hex;
use mastercoin_wire::script::omni_class_c_script;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE, MAX_MONEY_SATS};
use mastercoin_wire::unified_addr::{UnifiedAddress, UnifiedNetwork};
use mastercoin_wire::vsize::{estimate_vsize, fee_sats, output_size_for_script};
use mastercoin_wire::wallet_import::inspect_wallet_import;
use mastercoin_wire::{Address, AddressKind, Network, OmniPayload};

use crate::builder::{
    build_class_c_tx, BuildClassCRequest, BuiltTransaction, SpendingKind, UtxoInput,
};
use crate::quantum_hygiene::{classify_address_quantum_posture, ScriptQuantumPosture};

const EXODUS_MAINNET: &str = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
const EXODUS_TESTNET: &str = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";
const PSBT_MAGIC: &[u8; 5] = b"psbt\xff";
const MAX_UTXOS: usize = 256;
const MAX_PROPERTIES: usize = 256;
const MAX_JSON_BYTES: usize = 256 * 1024;
const MAX_JSON_DEPTH: usize = 32;
const SECRET_FIELD_MARKERS: &[&str] = &[
    "wif",
    "secret",
    "private",
    "privkey",
    "seed",
    "mnemonic",
    "xprv",
    "yprv",
    "zprv",
    "tprv",
    "uprv",
    "vprv",
    "entropy",
    "passphrase",
    "password",
    "recovery",
    "bip39",
    "dumpwallet",
    "hdseed",
    "priv",
    "phrase",
    "words",
];

const EXPOSURE_JSON_KEYS: &[&str] = &[
    "address",
    "watch_only_xpub",
    "xpub",
    "spent_from",
    "first_reveal_txid",
    "utxos",
    "properties",
];
const PLAN_JSON_KEYS: &[&str] = &[
    "address",
    "watch_only_xpub",
    "xpub",
    "spent_from",
    "first_reveal_txid",
    "utxos",
    "properties",
    "l1_destination",
    "destination",
    "shield_destination",
    "fee_rate_sat_vb",
    "order",
    "confirmed_change",
    "confirmed_changes",
    "anchor_record",
];
const UTXO_JSON_KEYS: &[&str] = &[
    "txid",
    "vout",
    "sats",
    "script_hex",
    "redeem_script_hex",
    "prev_tx_hex",
];
const PROPERTY_JSON_KEYS: &[&str] = &["property_id", "balance", "ecosystem", "frozen"];

/// Volatile-zero a secret buffer and keep the wipe from being optimized away.
pub fn wipe_secret_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an initialized `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// One spendable BTC output sitting on the source address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RolloverUtxo {
    pub txid: String,
    pub vout: u32,
    pub sats: u64,
    pub script_hex: Option<String>,
    /// Required to sign a genuine P2SH (non-nested) source input.
    pub redeem_script_hex: Option<String>,
    /// Full previous transaction hex. Required for non-witness P2PKH inputs.
    pub prev_tx_hex: Option<String>,
}

impl RolloverUtxo {
    /// Fail-closed constructor. Every inspect/plan entry point validates UTXOs
    /// through this path so secret material and non-strict hex cannot slip in.
    pub fn checked(self) -> Result<Self, String> {
        validate_utxo_fields(&self)?;
        Ok(self)
    }
}

/// One Mastercoin property balance on the source address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RolloverProperty {
    pub property_id: u32,
    pub balance: u64,
    pub ecosystem: u8,
    pub frozen: bool,
}

/// Read-only inspect request. Secrets are rejected fail-closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExposureRequest {
    pub address: String,
    pub watch_only_xpub: Option<String>,
    pub spent_from: bool,
    pub first_reveal_txid: Option<String>,
    pub utxos: Vec<RolloverUtxo>,
    pub properties: Vec<RolloverProperty>,
}

/// Risk report for a source address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExposureReport {
    pub address: String,
    pub script_kind: String,
    pub network: String,
    pub posture: String,
    pub pubkey_exposed: bool,
    pub legacy_p2pkh: bool,
    pub legacy_p2sh: bool,
    pub non_pq_script: bool,
    pub dust_utxo: bool,
    pub frozen_balance: bool,
    pub watch_only_xpub: bool,
    pub total_sats: u64,
    pub msc_balance: u64,
    pub property_count: usize,
    pub flags: Vec<String>,
}

/// Destination + fee parameters for `build_rollover_plan`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RolloverPlanRequest {
    pub inspect: ExposureRequest,
    pub l1_destination: String,
    pub shield_destination: Option<String>,
    pub fee_rate_sat_vb: u64,
    pub requested_order: SweepOrder,
    pub confirmed_change: Option<RolloverUtxo>,
    /// Change outpoints after each confirmed Send All, in order.
    /// Index 0 is the change from the first Send All. A later BTC sweep
    /// spends only the change from the last Send All, never the same
    /// outpoint a prior step already consumed.
    pub confirmed_changes: Vec<RolloverUtxo>,
    pub anchor_record: Option<String>,
}

/// Caller-requested sweep order. Only `SendAllThenBtc` is accepted when tokens remain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SweepOrder {
    SendAllThenBtc,
    BtcFirst,
}

/// One unsigned planned transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedTx {
    pub step: u32,
    pub kind: String,
    pub ecosystem: Option<u8>,
    pub unsigned_tx_hex: String,
    pub psbt_hex: String,
    pub psbt_base64: String,
    pub fee_sats: u64,
    pub vsize: usize,
    pub reserved_sats: u64,
}

/// Full unsigned rollover plan plus local receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RolloverPlan {
    pub source: String,
    pub l1_destination: String,
    pub shield_destination: Option<String>,
    pub order: Vec<String>,
    pub steps: Vec<PlannedTx>,
    pub reserved_btc_sweep_sats: u64,
    pub receipt_json: String,
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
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

fn is_secret_field(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "sk" || SECRET_FIELD_MARKERS.iter().any(|m| n.contains(m))
}

fn alias_field<'a>(
    obj: &'a [(String, Json)],
    primary: &str,
    alias: &str,
) -> Result<Option<&'a Json>, String> {
    match (obj_get(obj, primary), obj_get(obj, alias)) {
        (Some(_), Some(_)) => Err(format!(
            "ambiguous alias pair '{primary}' and '{alias}': supply only one"
        )),
        (Some(v), None) => Ok(Some(v)),
        (None, Some(v)) => Ok(Some(v)),
        (None, None) => Ok(None),
    }
}

fn refuse_spendable_secret(label: &str, value: &str) -> Result<(), String> {
    if let Ok(inspection) = inspect_wallet_import(value) {
        if inspection.can_spend {
            return Err(format!(
                "refusing secret material in '{label}': rollover inspect/plan never accepts keys, WIFs, or seeds"
            ));
        }
    }
    Ok(())
}

fn reject_unknown_keys(obj: &[(String, Json)], allowed: &[&str], label: &str) -> Result<(), String> {
    for (k, _) in obj {
        if !allowed.iter().any(|a| a == k) {
            return Err(format!("unknown {label} field '{k}'"));
        }
    }
    Ok(())
}

fn ecosystem_for_property_id(property_id: u32) -> Result<u8, String> {
    if property_id == 1 || (3..=0x7fff_ffff).contains(&property_id) {
        Ok(1)
    } else if property_id == 2 || property_id >= 0x8000_0003 {
        Ok(2)
    } else {
        Err(format!(
            "property_id {property_id} is not a valid main or test ecosystem id"
        ))
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_hex_bytes(label: &str, value: &str) -> Result<Vec<u8>, String> {
    if value.is_empty() || value.len() % 2 != 0 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must be even-length hex"));
    }
    hex::decode(value).map_err(|e| format!("bad {label}: {e}"))
}

fn parse_prev_tx(value: &str) -> Result<Transaction, String> {
    let bytes = parse_hex_bytes("prev_tx_hex", value)?;
    Transaction::deserialize(&bytes).map_err(|e| format!("prev_tx_hex must be a transaction: {e}"))
}

fn validate_optional_hex_script(label: &str, value: &Option<String>) -> Result<(), String> {
    if let Some(raw) = value {
        let _ = parse_hex_bytes(label, raw)?;
    }
    Ok(())
}

fn validate_optional_prev_tx(u: &RolloverUtxo, source: &Address) -> Result<(), String> {
    let Some(raw) = u.prev_tx_hex.as_ref() else {
        return Ok(());
    };
    let prev = parse_prev_tx(raw)?;
    if prev.txid_hex() != u.txid.to_ascii_lowercase() {
        return Err("prev_tx_hex txid does not match the UTXO txid".to_string());
    }
    let out = prev
        .outputs
        .get(u.vout as usize)
        .ok_or_else(|| "prev_tx_hex has no output at the UTXO vout".to_string())?;
    if out.value != u.sats || out.script_pubkey != source.script_pubkey() {
        return Err("prev_tx_hex output does not match the UTXO value and source script".to_string());
    }
    Ok(())
}

fn is_nested_p2wpkh_redeem(redeem: &[u8]) -> bool {
    redeem.len() == 22 && redeem[0] == 0x00 && redeem[1] == 0x14
}

fn network_name(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet_or_signet",
        Network::Regtest => "regtest",
    }
}

fn script_kind_name(kind: &AddressKind) -> &'static str {
    match kind {
        AddressKind::P2pkh(_) => "p2pkh",
        AddressKind::P2sh(_) => "p2sh",
        AddressKind::P2wpkh(_) => "p2wpkh",
        AddressKind::P2wsh(_) => "p2wsh",
        AddressKind::P2tr(_) => "p2tr",
    }
}

fn spending_kind_for(addr: &Address) -> Result<SpendingKind, String> {
    match addr.kind {
        AddressKind::P2pkh(_) => Ok(SpendingKind::P2pkh),
        AddressKind::P2sh(_) => Ok(SpendingKind::P2shP2wpkh),
        AddressKind::P2wpkh(_) => Ok(SpendingKind::P2wpkh),
        AddressKind::P2tr(_) => Ok(SpendingKind::P2tr),
        AddressKind::P2wsh(_) => Err(
            "P2WSH sources are not supported by this rollover planner slice".to_string(),
        ),
    }
}

fn spending_kind_for_source(addr: &Address, utxos: &[RolloverUtxo]) -> Result<SpendingKind, String> {
    if !matches!(addr.kind, AddressKind::P2sh(_)) {
        return spending_kind_for(addr);
    }
    let AddressKind::P2sh(expected) = addr.kind else {
        unreachable!();
    };
    if utxos.is_empty() {
        return Err("P2SH source requires at least one UTXO with redeem_script_hex".to_string());
    }
    for u in utxos {
        let redeem = u.redeem_script_hex.as_ref().ok_or_else(|| {
            "P2SH source UTXO is missing redeem_script_hex; unsigned PSBT would not be signable"
                .to_string()
        })?;
        let redeem_bytes = parse_hex_bytes("redeem_script_hex", redeem)?;
        if hash160(&redeem_bytes) != expected {
            return Err("redeem_script_hex does not hash to the P2SH source address".to_string());
        }
        if !is_nested_p2wpkh_redeem(&redeem_bytes) {
            return Err(
                "unsupported P2SH redeem script; only nested P2WPKH redeem scripts are supported"
                    .to_string(),
            );
        }
    }
    Ok(SpendingKind::P2shP2wpkh)
}

fn is_exodus(addr: &Address) -> bool {
    let enc = addr.encode();
    enc == EXODUS_MAINNET || enc == EXODUS_TESTNET
}

fn hashed_at_rest(addr: &Address) -> bool {
    matches!(
        classify_address_quantum_posture(addr),
        ScriptQuantumPosture::HashedAtRest160 | ScriptQuantumPosture::ScriptHashedAtRest256
    )
}

fn class_c_recipient_ok(addr: &Address) -> Result<(), String> {
    if is_exodus(addr) {
        return Err(
            "ExodusAddress cannot be a Class C recipient (tokens would misroute to change)"
                .to_string(),
        );
    }
    if addr.network == Network::Mainnet && addr.is_witness() {
        return Err(
            "mainnet Class C recipient must be P2PKH or P2SH (witness outputs are ignored by Omni Core v0.12.0.1)"
                .to_string(),
        );
    }
    if !hashed_at_rest(addr) {
        return Err(format!(
            "destination '{}' is not hashed-at-rest; sweeping to an exposed-key script defeats rollover",
            addr.encode()
        ));
    }
    Ok(())
}

fn parse_source_address(s: &str) -> Result<Address, String> {
    Address::parse(s.trim()).map_err(|e| format!("invalid source address '{s}': {e}"))
}

fn validate_watch_only_xpub(xpub: &str) -> Result<(), String> {
    let trimmed = xpub.trim();
    if trimmed.is_empty() {
        return Err("watch-only xpub must not be empty".to_string());
    }
    let inspection = inspect_wallet_import(trimmed)
        .map_err(|e| format!("invalid watch-only xpub: {e}"))?;
    if !inspection.watch_only {
        return Err(
            "watch-only inspect refuses spendable key material (xprv/WIF/seed); export an xpub"
                .to_string(),
        );
    }
    Ok(())
}

fn utxo_is_dust(addr: &Address, sats: u64) -> bool {
    let spk = addr.script_pubkey();
    sats < get_dust_threshold(&spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB)
}

fn unlocked_properties(props: &[RolloverProperty]) -> Vec<&RolloverProperty> {
    props
        .iter()
        .filter(|p| !p.frozen && p.balance > 0)
        .collect()
}

fn validate_property(p: &RolloverProperty) -> Result<(), String> {
    if p.property_id == 0 {
        return Err("property_id must be >= 1 (1 = MSC)".to_string());
    }
    if p.ecosystem != 1 && p.ecosystem != 2 {
        return Err(format!(
            "ecosystem must be 1 (main) or 2 (test), got {}",
            p.ecosystem
        ));
    }
    let expected = ecosystem_for_property_id(p.property_id)?;
    if p.ecosystem != expected {
        return Err(format!(
            "property_id {} belongs to ecosystem {}, not {}",
            p.property_id, expected, p.ecosystem
        ));
    }
    Ok(())
}

fn ecosystems_with_balance(props: &[RolloverProperty]) -> Vec<u8> {
    let mut set = BTreeSet::new();
    for p in unlocked_properties(props) {
        set.insert(p.ecosystem);
    }
    set.into_iter().collect()
}

fn frozen_balances_remain(props: &[RolloverProperty]) -> bool {
    props.iter().any(|p| p.frozen && p.balance > 0)
}

fn outpoint_key(u: &RolloverUtxo) -> String {
    format!("{}:{}", u.txid.to_ascii_lowercase(), u.vout)
}

fn confirmed_change_chain(req: &RolloverPlanRequest) -> Result<Vec<RolloverUtxo>, String> {
    let mut chain = req.confirmed_changes.clone();
    if chain.is_empty() {
        if let Some(ref one) = req.confirmed_change {
            chain.push(one.clone());
        }
    } else if let Some(ref one) = req.confirmed_change {
        if one != &chain[0] {
            return Err(
                "confirmed_change must match confirmed_changes[0] when both are supplied"
                    .to_string(),
            );
        }
    }
    let mut seen = BTreeSet::new();
    for u in &chain {
        let _ = u.clone().checked()?;
        if !seen.insert(outpoint_key(u)) {
            return Err(format!(
                "duplicate confirmed change outpoint {}:{} would be double-spent",
                u.txid, u.vout
            ));
        }
    }
    Ok(chain)
}

fn validate_utxo_shape(u: &RolloverUtxo) -> Result<(), String> {
    if u.sats == 0 || u.sats > MAX_MONEY_SATS {
        return Err(format!("UTXO {}:{} has invalid sats {}", u.txid, u.vout, u.sats));
    }
    if !is_hex64(&u.txid) {
        return Err(format!("UTXO txid '{}' must be 64 hex chars", u.txid));
    }
    Ok(())
}

/// Single typed check for every UTXO, including confirmed changes.
/// Hex fields are parsed strictly here so JSON, typed, and PSBT paths agree.
fn validate_utxo_fields(u: &RolloverUtxo) -> Result<(), String> {
    validate_utxo_shape(u)?;
    refuse_optional_secret("script_hex", &u.script_hex)?;
    refuse_optional_secret("redeem_script_hex", &u.redeem_script_hex)?;
    refuse_optional_secret("prev_tx_hex", &u.prev_tx_hex)?;
    validate_optional_hex_script("script_hex", &u.script_hex)?;
    validate_optional_hex_script("redeem_script_hex", &u.redeem_script_hex)?;
    if let Some(ref raw) = u.prev_tx_hex {
        let _ = parse_prev_tx(raw)?;
    }
    Ok(())
}

fn refuse_optional_secret(label: &str, value: &Option<String>) -> Result<(), String> {
    if let Some(raw) = value {
        refuse_spendable_secret(label, raw)?;
    }
    Ok(())
}

fn validate_utxo_against_source(
    u: &RolloverUtxo,
    source: &Address,
    kind: SpendingKind,
    require_prev_tx: bool,
) -> Result<(), String> {
    validate_utxo_fields(u)?;
    let expected_spk = source.script_pubkey();
    if let Some(ref h) = u.script_hex {
        let spk = parse_hex_bytes("script_hex", h)?;
        if spk != expected_spk {
            return Err("script_hex does not match the source address".to_string());
        }
    }
    if matches!(source.kind, AddressKind::P2sh(_)) {
        if require_prev_tx || u.redeem_script_hex.is_some() {
            let _ = spending_kind_for_source(source, std::slice::from_ref(u))?;
        }
    } else if u.redeem_script_hex.as_ref().is_some_and(|s| !s.is_empty()) {
        return Err("redeem_script_hex is only valid for a P2SH source".to_string());
    }
    if u.prev_tx_hex.is_some() {
        validate_optional_prev_tx(u, source)?;
    } else if require_prev_tx && matches!(kind, SpendingKind::P2pkh) {
        return Err(
            "P2PKH source UTXO is missing prev_tx_hex; non-witness PSBTs need the previous transaction"
                .to_string(),
        );
    }
    Ok(())
}

/// Classify a source address and its supplied UTXO / property set.
pub fn assess_address_exposure(req: &ExposureRequest) -> Result<ExposureReport, String> {
    if req.utxos.len() > MAX_UTXOS {
        return Err(format!("too many UTXOs (max {MAX_UTXOS})"));
    }
    if req.properties.len() > MAX_PROPERTIES {
        return Err(format!("too many properties (max {MAX_PROPERTIES})"));
    }
    if let Some(ref xpub) = req.watch_only_xpub {
        validate_watch_only_xpub(xpub)?;
    }
    let addr = parse_source_address(&req.address)?;
    if is_exodus(&addr) {
        return Err("refusing to inspect ExodusAddress as a holder wallet".to_string());
    }
    let kind = script_kind_name(&addr.kind);
    let posture = classify_address_quantum_posture(&addr);
    if let Some(ref txid) = req.first_reveal_txid {
        if !is_hex64(txid) {
            return Err("first_reveal_txid must be 64 hex chars".to_string());
        }
    }
    let revealed = req.spent_from || req.first_reveal_txid.is_some();
    let hashed = matches!(
        posture,
        ScriptQuantumPosture::HashedAtRest160 | ScriptQuantumPosture::ScriptHashedAtRest256
    );
    let pubkey_exposed = posture == ScriptQuantumPosture::ExposedKeyAtRest || (revealed && hashed);
    let legacy_p2pkh = matches!(addr.kind, AddressKind::P2pkh(_));
    let legacy_p2sh = matches!(addr.kind, AddressKind::P2sh(_));
    let non_pq_script = posture != ScriptQuantumPosture::HashOnlyPostQuantum
        && posture != ScriptQuantumPosture::NonSpendableData;
    let mut total_sats = 0u64;
    let mut dust_utxo = false;
    let mut seen = BTreeSet::new();
    for u in &req.utxos {
        let _ = u.clone().checked()?;
        let kind = spending_kind_for(&addr).unwrap_or(SpendingKind::P2wpkh);
        validate_utxo_against_source(u, &addr, kind, false)?;
        let key = format!("{}:{}", u.txid.to_ascii_lowercase(), u.vout);
        if !seen.insert(key) {
            return Err(format!("duplicate UTXO {}:{}", u.txid, u.vout));
        }
        total_sats = total_sats
            .checked_add(u.sats)
            .ok_or_else(|| "UTXO total overflow".to_string())?;
        if utxo_is_dust(&addr, u.sats) {
            dust_utxo = true;
        }
    }
    if total_sats > MAX_MONEY_SATS {
        return Err("UTXO total exceeds MAX_MONEY".to_string());
    }
    let mut msc_balance = 0u64;
    let mut seen_props = BTreeSet::new();
    for p in &req.properties {
        validate_property(p)?;
        if !seen_props.insert(p.property_id) {
            return Err(format!("duplicate property_id {}", p.property_id));
        }
        if p.property_id == 1 {
            msc_balance = p.balance;
        }
    }
    let mut flags = Vec::new();
    if pubkey_exposed {
        flags.push("pubkey_exposed".to_string());
    }
    if legacy_p2pkh {
        flags.push("legacy_p2pkh".to_string());
    }
    if legacy_p2sh {
        flags.push("legacy_p2sh".to_string());
    }
    if non_pq_script {
        flags.push("non_pq_script".to_string());
    }
    if dust_utxo {
        flags.push("dust_utxo".to_string());
    }
    if frozen_balances_remain(&req.properties) {
        flags.push("frozen_balance".to_string());
    }
    Ok(ExposureReport {
        address: addr.encode(),
        script_kind: kind.to_string(),
        network: network_name(addr.network).to_string(),
        posture: if pubkey_exposed {
            ScriptQuantumPosture::ExposedKeyAtRest.as_str().to_string()
        } else {
            posture.as_str().to_string()
        },
        pubkey_exposed,
        legacy_p2pkh,
        legacy_p2sh,
        non_pq_script,
        dust_utxo,
        frozen_balance: frozen_balances_remain(&req.properties),
        watch_only_xpub: req.watch_only_xpub.is_some(),
        total_sats,
        msc_balance,
        property_count: req.properties.len(),
        flags,
    })
}

fn write_compact_size(out: &mut Vec<u8>, n: usize) {
    if n < 253 {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(253);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else {
        out.push(254);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    }
}

fn write_psbt_kv(out: &mut Vec<u8>, key: &[u8], val: &[u8]) {
    write_compact_size(out, key.len());
    out.extend_from_slice(key);
    write_compact_size(out, val.len());
    out.extend_from_slice(val);
}

fn encode_b64_standard(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | (data[i + 2] as u32);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
        out.push(T[(n & 63) as usize] as char);
        i += 3;
    }
    match data.len() - i {
        1 => {
            let n = (data[i] as u32) << 16;
            out.push(T[((n >> 18) & 63) as usize] as char);
            out.push(T[((n >> 12) & 63) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
            out.push(T[((n >> 18) & 63) as usize] as char);
            out.push(T[((n >> 12) & 63) as usize] as char);
            out.push(T[((n >> 6) & 63) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn unsigned_psbt(tx: &Transaction, utxos: &[RolloverUtxo], source: &Address) -> Result<Vec<u8>, String> {
    if tx.inputs.len() != utxos.len() {
        return Err("PSBT input count must match UTXO count".to_string());
    }
    let unsigned = tx.serialize_legacy();
    let default_spk = source.script_pubkey();
    let mut psbt = Vec::with_capacity(unsigned.len() + 128);
    psbt.extend_from_slice(PSBT_MAGIC);
    write_psbt_kv(&mut psbt, &[0x00], &unsigned);
    psbt.push(0x00);
    for u in utxos {
        let kind = spending_kind_for_source(source, std::slice::from_ref(u))?;
        validate_utxo_against_source(u, source, kind, true)?;
        if matches!(kind, SpendingKind::P2pkh) {
            let prev_hex = u.prev_tx_hex.as_ref().expect("prev_tx_hex checked");
            let prev_bytes = parse_hex_bytes("prev_tx_hex", prev_hex)?;
            write_psbt_kv(&mut psbt, &[0x00], &prev_bytes);
        }
        let spk = match &u.script_hex {
            Some(h) => parse_hex_bytes("script_hex", h)?,
            None => default_spk.clone(),
        };
        if spk != default_spk {
            return Err("script_hex does not match the source address".to_string());
        }
        let mut witness_utxo = Vec::with_capacity(8 + 5 + spk.len());
        witness_utxo.extend_from_slice(&u.sats.to_le_bytes());
        write_compact_size(&mut witness_utxo, spk.len());
        witness_utxo.extend_from_slice(&spk);
        write_psbt_kv(&mut psbt, &[0x01], &witness_utxo);
        if matches!(source.kind, AddressKind::P2sh(_)) {
            let redeem = u.redeem_script_hex.as_ref().ok_or_else(|| {
                "P2SH source UTXO is missing redeem_script_hex; unsigned PSBT would not be signable"
                    .to_string()
            })?;
            let redeem_bytes = parse_hex_bytes("redeem_script_hex", redeem)?;
            write_psbt_kv(&mut psbt, &[0x04], &redeem_bytes);
        }
        psbt.push(0x00);
    }
    for _ in 0..tx.outputs.len() {
        psbt.push(0x00);
    }
    Ok(psbt)
}

fn utxos_to_inputs(utxos: &[RolloverUtxo], kind: SpendingKind) -> Result<Vec<UtxoInput>, String> {
    let mut inputs = Vec::with_capacity(utxos.len());
    for u in utxos {
        let outpoint = OutPoint::from_display_hex(&u.txid, u.vout)
            .map_err(|e| format!("invalid UTXO txid: {e}"))?;
        inputs.push(UtxoInput {
            outpoint,
            value_sats: u.sats,
            kind,
            secret_key: None,
        });
    }
    Ok(inputs)
}

fn planned_from_built(
    step: u32,
    kind: &str,
    ecosystem: Option<u8>,
    built: &BuiltTransaction,
    utxos: &[RolloverUtxo],
    source: &Address,
    reserved_sats: u64,
) -> Result<PlannedTx, String> {
    let psbt = unsigned_psbt(&built.tx, utxos, source)?;
    Ok(PlannedTx {
        step,
        kind: kind.to_string(),
        ecosystem,
        unsigned_tx_hex: hex::encode(&built.tx.serialize_legacy()),
        psbt_hex: hex::encode(&psbt),
        psbt_base64: encode_b64_standard(&psbt),
        fee_sats: built.fee_sats,
        vsize: built.actual_vsize.max(built.modeled_vsize),
        reserved_sats,
    })
}

fn estimate_btc_sweep_fee(
    source: &Address,
    dest: &Address,
    fee_rate: u64,
    kind: SpendingKind,
) -> Result<(u64, usize, u64), String> {
    let _ = source;
    let dest_spk = dest.script_pubkey();
    let dest_dust = get_dust_threshold(&dest_spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);
    let vsize = estimate_vsize(
        &[kind.to_vsize_input_type()],
        &[output_size_for_script(dest_spk.len())],
    )
    .map_err(|e| e.to_string())?;
    Ok((fee_sats(vsize, fee_rate), vsize, dest_dust))
}

fn build_btc_sweep_tx(
    source: &Address,
    dest: &Address,
    inputs_utxo: &[RolloverUtxo],
    fee_rate: u64,
    kind: SpendingKind,
) -> Result<(Transaction, u64, usize, u64), String> {
    if inputs_utxo.is_empty() {
        return Err("BTC sweep requires at least one input".to_string());
    }
    let _ = source;
    let dest_spk = dest.script_pubkey();
    let dest_dust = get_dust_threshold(&dest_spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);
    let mut total = 0u64;
    let mut tx_ins = Vec::with_capacity(inputs_utxo.len());
    let mut input_types = Vec::with_capacity(inputs_utxo.len());
    for u in inputs_utxo {
        total = total
            .checked_add(u.sats)
            .ok_or_else(|| "BTC sweep input overflow".to_string())?;
        tx_ins.push(TxIn {
            previous_output: OutPoint::from_display_hex(&u.txid, u.vout)
                .map_err(|e| format!("invalid sweep txid: {e}"))?,
            script_sig: Vec::new(),
            sequence: DEFAULT_SEQUENCE,
            witness: Vec::new(),
        });
        input_types.push(kind.to_vsize_input_type());
    }
    let vsize = estimate_vsize(&input_types, &[output_size_for_script(dest_spk.len())])
        .map_err(|e| e.to_string())?;
    let fee = fee_sats(vsize, fee_rate);
    if total < fee.saturating_add(dest_dust) {
        return Err(format!(
            "insufficient BTC for remainder sweep: have {total} sat, need fee {fee} + dust {dest_dust} (dust-stranding refused)"
        ));
    }
    let send = total - fee;
    if send < dest_dust {
        return Err(format!(
            "BTC sweep output {send} sat is below destination dust {dest_dust} (dust-stranding refused)"
        ));
    }
    let tx = Transaction {
        version: 2,
        inputs: tx_ins,
        outputs: vec![TxOut {
            value: send,
            script_pubkey: dest_spk,
        }],
        lock_time: 0,
    };
    Ok((tx, fee, vsize, send))
}

fn resolve_destinations(
    source: &Address,
    l1_destination: &str,
    shield_destination: Option<&str>,
) -> Result<(Address, Option<String>), String> {
    let l1_trim = l1_destination.trim();
    if l1_trim.is_empty() {
        return Err("l1_destination is required".to_string());
    }
    if UnifiedAddress::decode(l1_trim).is_ok() {
        return Err(
            "l1_destination cannot be msc1...; Class C Send All requires a Bitcoin address. Pass msc1 as shield_destination"
                .to_string(),
        );
    }
    let dest = Address::parse(l1_trim)
        .map_err(|e| format!("invalid l1_destination '{l1_trim}': {e}"))?;
    if dest.script_pubkey() == source.script_pubkey() {
        return Err("destination must not equal the source address".to_string());
    }
    if dest.network != source.network {
        return Err("destination network does not match source".to_string());
    }
    if is_exodus(&dest) {
        return Err(
            "ExodusAddress cannot be a rollover destination (tokens would misroute to change)"
                .to_string(),
        );
    }
    if !hashed_at_rest(&dest) {
        return Err(format!(
            "destination '{}' is not hashed-at-rest; sweeping to an exposed-key script defeats rollover",
            dest.encode()
        ));
    }
    let mut shield = None;
    if let Some(s) = shield_destination {
        let t = s.trim();
        if !t.is_empty() {
            let decoded = UnifiedAddress::decode(t)
                .map_err(|e| format!("invalid shield_destination msc1 address: {e}"))?;
            let shield_ok = match (source.network, decoded.network) {
                (Network::Mainnet, UnifiedNetwork::Mainnet) => true,
                (Network::Regtest, UnifiedNetwork::Regtest) => true,
                (Network::Testnet, UnifiedNetwork::Testnet | UnifiedNetwork::Signet) => true,
                _ => false,
            };
            if !shield_ok {
                return Err("shield_destination network does not match source".to_string());
            }
            shield = Some(t.to_string());
        }
    }
    Ok((dest, shield))
}

fn dry_run_utxo(sats: u64) -> RolloverUtxo {
    RolloverUtxo {
        txid: "00".repeat(32),
        vout: 1,
        sats,
        script_hex: None,
        redeem_script_hex: None,
        prev_tx_hex: None,
    }
}

/// Rebuild every later step with the same builders Stage 2 will use.
/// Stage 1 must not emit a PSBT unless those later steps can finish.
fn dry_run_remaining_steps(
    source: &Address,
    dest: &Address,
    kind: SpendingKind,
    fee_rate: u64,
    mut change_sats: u64,
    later_ecosystems: &[u8],
) -> Result<(), String> {
    for eco in later_ecosystems {
        if change_sats == 0 {
            return Err(
                "insufficient BTC for fees: later Send All has no change output to spend (dust-stranding refused)"
                    .to_string(),
            );
        }
        let change = dry_run_utxo(change_sats);
        let built = build_class_c_tx(&BuildClassCRequest {
            payload: OmniPayload::SendAll { ecosystem: *eco },
            recipient: Some(dest.clone()),
            sender_inputs: utxos_to_inputs(std::slice::from_ref(&change), kind)?,
            fee_inputs: Vec::new(),
            change_address: source.clone(),
            fee_rate_sat_vb: fee_rate,
            min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
            reference_amount_sats: None,
        })?;
        if built.change_sats == 0 {
            return Err(format!(
                "insufficient BTC for fees: ecosystem {eco} Send All cannot leave change for the BTC sweep (dust-stranding refused)"
            ));
        }
        change_sats = built.change_sats;
    }
    if change_sats == 0 {
        return Err(
            "insufficient BTC for remainder sweep: no change left after Send All (dust-stranding refused)"
                .to_string(),
        );
    }
    let change = dry_run_utxo(change_sats);
    build_btc_sweep_tx(source, dest, std::slice::from_ref(&change), fee_rate, kind)?;
    Ok(())
}

fn estimate_send_all_cost(
    source: &Address,
    dest: &Address,
    fee_rate: u64,
    kind: SpendingKind,
) -> Result<u64, String> {
    let payload = OmniPayload::SendAll { ecosystem: 1 }.encode();
    let opreturn = omni_class_c_script(&payload, true).map_err(|e| e.to_string())?;
    let vsize = estimate_vsize(
        &[kind.to_vsize_input_type()],
        &[
            output_size_for_script(opreturn.len()),
            output_size_for_script(source.script_pubkey().len()),
            output_size_for_script(dest.script_pubkey().len()),
        ],
    )
    .map_err(|e| e.to_string())?;
    let fee = fee_sats(vsize, fee_rate);
    let ref_dust = omni_dust_threshold(&dest.script_pubkey(), DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);
    fee.checked_add(ref_dust)
        .ok_or_else(|| "send all cost overflow".to_string())
}

/// Build the deterministic unsigned rollover plan.
pub fn build_rollover_plan(req: &RolloverPlanRequest) -> Result<RolloverPlan, String> {
    if req.fee_rate_sat_vb == 0 || req.fee_rate_sat_vb > 5_000 {
        return Err("fee_rate_sat_vb must be in 1..=5000".to_string());
    }
    let report = assess_address_exposure(&req.inspect)?;
    let source = parse_source_address(&req.inspect.address)?;
    let (dest, shield) = resolve_destinations(
        &source,
        &req.l1_destination,
        req.shield_destination.as_deref(),
    )?;
    if req.inspect.utxos.is_empty() {
        return Err("at least one BTC UTXO is required to pay rollover fees".to_string());
    }
    let ecosystems = ecosystems_with_balance(&req.inspect.properties);
    let has_tokens = !ecosystems.is_empty();
    if has_tokens {
        class_c_recipient_ok(&dest)?;
    }
    if has_tokens && req.requested_order == SweepOrder::BtcFirst {
        return Err(
            "BTC-before-MSC stranding trap: sweeping BTC first leaves MSC and other properties without fee UTXOs; Send All (type 4) must run first"
                .to_string(),
        );
    }
    if frozen_balances_remain(&req.inspect.properties) {
        return Err(
            "frozen property balances remain on the source; unfreeze them before rollover so tokens are not left behind"
                .to_string(),
        );
    }
    let change_chain = confirmed_change_chain(req)?;
    for change in &change_chain {
        let key = outpoint_key(change);
        if req.inspect.utxos.iter().any(|u| outpoint_key(u) == key) {
            return Err(format!(
                "confirmed change {}:{} is still an unspent source UTXO",
                change.txid, change.vout
            ));
        }
    }
    if let Some(ref hook) = req.anchor_record {
        let h = hook.trim();
        if !h.is_empty() && (h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit())) {
            return Err("anchor_record must be 32-byte hex when supplied".to_string());
        }
    }

    let kind = if has_tokens || !req.inspect.utxos.is_empty() {
        if matches!(source.kind, AddressKind::P2sh(_)) {
            spending_kind_for_source(&source, &req.inspect.utxos)?
        } else {
            spending_kind_for(&source)?
        }
    } else {
        spending_kind_for(&source)?
    };
    for u in &req.inspect.utxos {
        let _ = u.clone().checked()?;
        validate_utxo_against_source(u, &source, kind, true)?;
    }
    for u in &change_chain {
        let _ = u.clone().checked()?;
        validate_utxo_against_source(u, &source, kind, true)?;
    }
    let needed_changes = if ecosystems.is_empty() {
        0
    } else {
        ecosystems.len()
    };
    if change_chain.len() > needed_changes {
        return Err(format!(
            "too many confirmed_changes entries: need at most {needed_changes}"
        ));
    }
    let (sweep_fee_est, _, dest_dust) =
        estimate_btc_sweep_fee(&source, &dest, req.fee_rate_sat_vb, kind)?;
    let sweep_reserve = sweep_fee_est
        .checked_add(dest_dust)
        .ok_or_else(|| "reserve overflow".to_string())?;
    let mut reserve = sweep_reserve;
    if ecosystems.len() > 1 {
        let extra = estimate_send_all_cost(&source, &dest, req.fee_rate_sat_vb, kind)?;
        reserve = reserve
            .checked_add(extra)
            .ok_or_else(|| "reserve overflow".to_string())?;
    }

    let mut steps = Vec::new();
    let mut order = Vec::new();
    let mut step_no = 1u32;

    if has_tokens {
        // First Send All spends every current UTXO and returns change to the source.
        let inputs = utxos_to_inputs(&req.inspect.utxos, kind)?;
        let first_eco = ecosystems[0];
        let built = build_class_c_tx(&BuildClassCRequest {
            payload: OmniPayload::SendAll {
                ecosystem: first_eco,
            },
            recipient: Some(dest.clone()),
            sender_inputs: inputs,
            fee_inputs: Vec::new(),
            change_address: source.clone(),
            fee_rate_sat_vb: req.fee_rate_sat_vb,
            min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
            reference_amount_sats: None,
        })?;
        if change_chain.is_empty() {
            dry_run_remaining_steps(
                &source,
                &dest,
                kind,
                req.fee_rate_sat_vb,
                built.change_sats,
                &ecosystems[1..],
            )?;
        } else if built.change_sats < reserve {
            return Err(format!(
                "insufficient BTC for fees: Send All change {} sat cannot reserve {} sat for the final BTC sweep (dust-stranding refused)",
                built.change_sats, reserve
            ));
        }
        // Confirm the builder kept the Class C recipient at the highest vout.
        let last = built
            .tx
            .outputs
            .last()
            .ok_or_else(|| "Send All produced no outputs".to_string())?;
        if last.script_pubkey != dest.script_pubkey() {
            return Err("internal: Class C recipient is not the highest vout".to_string());
        }
        let _ = omni_class_c_script(
            &OmniPayload::SendAll {
                ecosystem: first_eco,
            }
            .encode(),
            true,
        )
        .map_err(|e| e.to_string())?;
        let _ = omni_dust_threshold(&dest.script_pubkey(), DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);

        order.push(format!("send_all_ecosystem_{first_eco}"));
        steps.push(planned_from_built(
            step_no,
            "send_all",
            Some(first_eco),
            &built,
            &req.inspect.utxos,
            &source,
            built.change_sats,
        )?);
        step_no += 1;

        let mut next_change_idx = 0usize;
        for eco in ecosystems.iter().skip(1) {
            order.push(format!("send_all_ecosystem_{eco}"));
            // Subsequent ecosystems spend the change from the previous Send All,
            // never the same outpoint the later BTC sweep will consume.
            if let Some(change) = change_chain.get(next_change_idx) {
                let built_n = build_class_c_tx(&BuildClassCRequest {
                    payload: OmniPayload::SendAll { ecosystem: *eco },
                    recipient: Some(dest.clone()),
                    sender_inputs: utxos_to_inputs(std::slice::from_ref(change), kind)?,
                    fee_inputs: Vec::new(),
                    change_address: source.clone(),
                    fee_rate_sat_vb: req.fee_rate_sat_vb,
                    min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
                    reference_amount_sats: None,
                })?;
                if built_n.change_sats < sweep_reserve {
                    return Err(format!(
                        "insufficient BTC for fees after ecosystem {eco} Send All (dust-stranding refused)"
                    ));
                }
                steps.push(planned_from_built(
                    step_no,
                    "send_all",
                    Some(*eco),
                    &built_n,
                    std::slice::from_ref(change),
                    &source,
                    built_n.change_sats,
                )?);
                next_change_idx += 1;
            } else {
                steps.push(PlannedTx {
                    step: step_no,
                    kind: "send_all".to_string(),
                    ecosystem: Some(*eco),
                    unsigned_tx_hex: String::new(),
                    psbt_hex: String::new(),
                    psbt_base64: String::new(),
                    fee_sats: 0,
                    vsize: 0,
                    reserved_sats: reserve,
                });
            }
            step_no += 1;
        }

        order.push("btc_sweep".to_string());
        let prior_send_alls_ready = ecosystems.len() == 1 || next_change_idx + 1 >= ecosystems.len();
        if prior_send_alls_ready {
            if let Some(change) = change_chain.get(next_change_idx) {
                let (tx, fee, vsize, _send) = build_btc_sweep_tx(
                    &source,
                    &dest,
                    std::slice::from_ref(change),
                    req.fee_rate_sat_vb,
                    kind,
                )?;
                let psbt = unsigned_psbt(&tx, std::slice::from_ref(change), &source)?;
                steps.push(PlannedTx {
                    step: step_no,
                    kind: "btc_sweep".to_string(),
                    ecosystem: None,
                    unsigned_tx_hex: hex::encode(&tx.serialize_legacy()),
                    psbt_hex: hex::encode(&psbt),
                    psbt_base64: encode_b64_standard(&psbt),
                    fee_sats: fee,
                    vsize,
                    reserved_sats: change.sats,
                });
            } else {
                steps.push(PlannedTx {
                    step: step_no,
                    kind: "btc_sweep".to_string(),
                    ecosystem: None,
                    unsigned_tx_hex: String::new(),
                    psbt_hex: String::new(),
                    psbt_base64: String::new(),
                    fee_sats: sweep_fee_est,
                    vsize: 0,
                    reserved_sats: reserve,
                });
            }
        } else {
            steps.push(PlannedTx {
                step: step_no,
                kind: "btc_sweep".to_string(),
                ecosystem: None,
                unsigned_tx_hex: String::new(),
                psbt_hex: String::new(),
                psbt_base64: String::new(),
                fee_sats: sweep_fee_est,
                vsize: 0,
                reserved_sats: reserve,
            });
        }
    } else {
        order.push("btc_sweep".to_string());
        let (tx, fee, vsize, _send) =
            build_btc_sweep_tx(&source, &dest, &req.inspect.utxos, req.fee_rate_sat_vb, kind)?;
        let psbt = unsigned_psbt(&tx, &req.inspect.utxos, &source)?;
        steps.push(PlannedTx {
            step: 1,
            kind: "btc_sweep".to_string(),
            ecosystem: None,
            unsigned_tx_hex: hex::encode(&tx.serialize_legacy()),
            psbt_hex: hex::encode(&psbt),
            psbt_base64: encode_b64_standard(&psbt),
            fee_sats: fee,
            vsize,
            reserved_sats: 0,
        });
    }

    let receipt_json = format!(
        "{{\"source\":\"{}\",\"l1_destination\":\"{}\",\"shield_destination\":{},\"order\":[{}],\"risk_flags\":[{}],\"total_sats\":{},\"msc_balance\":\"{}\",\"anchor_record\":{},\"unsigned\":true}}",
        json_escape(&report.address),
        json_escape(&dest.encode()),
        match &shield {
            Some(s) => format!("\"{}\"", json_escape(s)),
            None => "null".to_string(),
        },
        order
            .iter()
            .map(|s| format!("\"{}\"", json_escape(s)))
            .collect::<Vec<_>>()
            .join(","),
        report
            .flags
            .iter()
            .map(|s| format!("\"{}\"", json_escape(s)))
            .collect::<Vec<_>>()
            .join(","),
        report.total_sats,
        report.msc_balance,
        match &req.anchor_record {
            Some(h) if !h.trim().is_empty() => format!("\"{}\"", json_escape(h.trim())),
            _ => "null".to_string(),
        }
    );

    Ok(RolloverPlan {
        source: report.address,
        l1_destination: dest.encode(),
        shield_destination: shield,
        order,
        steps,
        reserved_btc_sweep_sats: if has_tokens { reserve } else { 0 },
        receipt_json,
    })
}

impl ExposureReport {
    pub fn to_json(&self) -> String {
        let flags = self
            .flags
            .iter()
            .map(|f| format!("\"{}\"", json_escape(f)))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"ok\":true,\"address\":\"{}\",\"script_kind\":\"{}\",\"network\":\"{}\",\"posture\":\"{}\",\"pubkey_exposed\":{},\"legacy_p2pkh\":{},\"legacy_p2sh\":{},\"non_pq_script\":{},\"dust_utxo\":{},\"frozen_balance\":{},\"watch_only_xpub\":{},\"total_sats\":\"{}\",\"msc_balance\":\"{}\",\"property_count\":{},\"flags\":[{}]}}",
            json_escape(&self.address),
            json_escape(&self.script_kind),
            json_escape(&self.network),
            json_escape(&self.posture),
            self.pubkey_exposed,
            self.legacy_p2pkh,
            self.legacy_p2sh,
            self.non_pq_script,
            self.dust_utxo,
            self.frozen_balance,
            self.watch_only_xpub,
            self.total_sats,
            self.msc_balance,
            self.property_count,
            flags
        )
    }
}

impl RolloverPlan {
    pub fn to_json(&self) -> String {
        let order = self
            .order
            .iter()
            .map(|s| format!("\"{}\"", json_escape(s)))
            .collect::<Vec<_>>()
            .join(",");
        let steps = self
            .steps
            .iter()
            .map(|s| {
                format!(
                    "{{\"step\":{},\"kind\":\"{}\",\"ecosystem\":{},\"unsigned_tx_hex\":\"{}\",\"psbt_hex\":\"{}\",\"psbt_base64\":\"{}\",\"fee_sats\":\"{}\",\"vsize\":{},\"reserved_sats\":\"{}\",\"unsigned\":true}}",
                    s.step,
                    json_escape(&s.kind),
                    match s.ecosystem {
                        Some(e) => e.to_string(),
                        None => "null".to_string(),
                    },
                    json_escape(&s.unsigned_tx_hex),
                    json_escape(&s.psbt_hex),
                    json_escape(&s.psbt_base64),
                    s.fee_sats,
                    s.vsize,
                    s.reserved_sats
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"ok\":true,\"source\":\"{}\",\"l1_destination\":\"{}\",\"shield_destination\":{},\"order\":[{}],\"steps\":[{}],\"reserved_btc_sweep_sats\":\"{}\",\"receipt\":{},\"unsigned\":true}}",
            json_escape(&self.source),
            json_escape(&self.l1_destination),
            match &self.shield_destination {
                Some(s) => format!("\"{}\"", json_escape(s)),
                None => "null".to_string(),
            },
            order,
            steps,
            self.reserved_btc_sweep_sats,
            self.receipt_json
        )
    }
}

// ---------- bounded JSON (fail-closed, no serde) ----------

#[derive(Clone, Debug)]
enum Json {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            s: s.as_bytes(),
            i: 0,
            depth: 0,
        }
    }
    fn enter(&mut self) -> Result<(), String> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > MAX_JSON_DEPTH {
            return Err(format!(
                "JSON nesting exceeds maximum depth {MAX_JSON_DEPTH}"
            ));
        }
        Ok(())
    }
    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn bump(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.i += 1;
        Some(c)
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.i += 1;
        }
    }
    fn parse(&mut self) -> Result<Json, String> {
        self.skip_ws();
        let v = self.parse_value()?;
        self.skip_ws();
        if self.i != self.s.len() {
            return Err("trailing JSON data".to_string());
        }
        Ok(v)
    }
    fn parse_value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.parse_lit(b"null", Json::Null),
            Some(b't') => self.parse_lit(b"true", Json::Bool(true)),
            Some(b'f') => self.parse_lit(b"false", Json::Bool(false)),
            Some(b'"') => Ok(Json::Str(self.parse_string()?)),
            Some(b'[') => self.parse_arr(),
            Some(b'{') => self.parse_obj(),
            Some(b'-') => Err("negative JSON numbers are refused".to_string()),
            Some(c) if c.is_ascii_digit() => self.parse_num(),
            _ => Err("invalid JSON value".to_string()),
        }
    }
    fn parse_lit(&mut self, lit: &[u8], v: Json) -> Result<Json, String> {
        if self.s.get(self.i..self.i + lit.len()) == Some(lit) {
            self.i += lit.len();
            Ok(v)
        } else {
            Err("invalid JSON literal".to_string())
        }
    }
    fn parse_num(&mut self) -> Result<Json, String> {
        let start = self.i;
        if self.peek() == Some(b'0') {
            self.i += 1;
            if matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                return Err("leading-zero JSON number".to_string());
            }
        } else {
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err("JSON numbers must be unsigned integers".to_string());
        }
        let txt = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| "bad number")?;
        let n: u64 = txt
            .parse()
            .map_err(|_| format!("JSON integer '{txt}' is out of range"))?;
        Ok(Json::Num(n))
    }
    fn parse_string(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'"') {
            return Err("expected JSON string".to_string());
        }
        let mut out = String::new();
        loop {
            match self.bump() {
                Some(b'"') => return Ok(out),
                Some(b'\\') => match self.bump() {
                    Some(b'"') => out.push('"'),
                    Some(b'\\') => out.push('\\'),
                    Some(b'/') => out.push('/'),
                    Some(b'n') => out.push('\n'),
                    Some(b'r') => out.push('\r'),
                    Some(b't') => out.push('\t'),
                    Some(b'u') => {
                        let mut code = 0u32;
                        for _ in 0..4 {
                            let c = self.bump().ok_or("truncated \\u escape")?;
                            let v = match c {
                                b'0'..=b'9' => c - b'0',
                                b'a'..=b'f' => c - b'a' + 10,
                                b'A'..=b'F' => c - b'A' + 10,
                                _ => return Err("invalid \\u escape".to_string()),
                            };
                            code = (code << 4) | u32::from(v);
                        }
                        out.push(char::from_u32(code).ok_or("invalid unicode escape")?);
                    }
                    _ => return Err("invalid JSON escape".to_string()),
                },
                Some(c) if c < 0x20 => return Err("raw control character in JSON string".to_string()),
                Some(c) if c < 0x80 => out.push(c as char),
                Some(c) => {
                    // Re-decode UTF-8 from the original slice.
                    self.i -= 1;
                    let rest = std::str::from_utf8(&self.s[self.i..])
                        .map_err(|_| "JSON string is not UTF-8")?;
                    let ch = rest.chars().next().ok_or("truncated UTF-8")?;
                    out.push(ch);
                    self.i += ch.len_utf8();
                    let _ = c;
                }
                None => return Err("unterminated JSON string".to_string()),
            }
        }
    }
    fn parse_arr(&mut self) -> Result<Json, String> {
        self.enter()?;
        self.bump();
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.bump();
            self.leave();
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            if items.len() > 512 {
                return Err("JSON array too large".to_string());
            }
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => {
                    self.leave();
                    return Ok(Json::Arr(items));
                }
                _ => return Err("expected ',' or ']'".to_string()),
            }
        }
    }
    fn parse_obj(&mut self) -> Result<Json, String> {
        self.enter()?;
        self.bump();
        let mut items = Vec::new();
        let mut keys = BTreeSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.bump();
            self.leave();
            return Ok(Json::Obj(items));
        }
        loop {
            self.skip_ws();
            let k = self.parse_string()?;
            if is_secret_field(&k) {
                return Err(format!(
                    "refusing secret field '{k}': rollover inspect/plan never accepts keys, WIFs, or seeds"
                ));
            }
            if !keys.insert(k.clone()) {
                return Err(format!("duplicate JSON key '{k}'"));
            }
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err("expected ':'".to_string());
            }
            let v = self.parse_value()?;
            items.push((k, v));
            if items.len() > 64 {
                return Err("JSON object has too many keys".to_string());
            }
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => {
                    self.leave();
                    return Ok(Json::Obj(items));
                }
                _ => return Err("expected ',' or '}'".to_string()),
            }
        }
    }
}

fn parse_json(text: &str) -> Result<Json, String> {
    if text.len() > MAX_JSON_BYTES {
        return Err(format!("JSON input exceeds {MAX_JSON_BYTES} bytes"));
    }
    Parser::new(text).parse()
}

fn obj_get<'a>(obj: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    obj.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn as_obj<'a>(v: &'a Json, label: &str) -> Result<&'a [(String, Json)], String> {
    match v {
        Json::Obj(o) => Ok(o),
        _ => Err(format!("{label} must be a JSON object")),
    }
}

fn as_str<'a>(v: &'a Json, label: &str) -> Result<&'a str, String> {
    match v {
        Json::Str(s) => Ok(s),
        _ => Err(format!("{label} must be a JSON string")),
    }
}

fn as_u64(v: &Json, label: &str) -> Result<u64, String> {
    match v {
        Json::Num(n) => Ok(*n),
        Json::Str(s) => s
            .parse()
            .map_err(|_| format!("{label} must be an unsigned integer")),
        _ => Err(format!("{label} must be an unsigned integer")),
    }
}

fn as_bool(v: &Json, label: &str) -> Result<bool, String> {
    match v {
        Json::Bool(b) => Ok(*b),
        _ => Err(format!("{label} must be a boolean")),
    }
}

fn parse_utxo(v: &Json) -> Result<RolloverUtxo, String> {
    let o = as_obj(v, "utxo")?;
    reject_unknown_keys(o, UTXO_JSON_KEYS, "utxo")?;
    let txid = as_str(
        obj_get(o, "txid").ok_or("utxo missing txid")?,
        "txid",
    )?
    .to_string();
    let vout = as_u64(obj_get(o, "vout").ok_or("utxo missing vout")?, "vout")?;
    if vout > u32::MAX as u64 {
        return Err("vout exceeds u32".to_string());
    }
    let sats = as_u64(obj_get(o, "sats").ok_or("utxo missing sats")?, "sats")?;
    let script_hex = match obj_get(o, "script_hex") {
        Some(Json::Null) | None => None,
        Some(v) => Some(as_str(v, "script_hex")?.to_string()),
    };
    let redeem_script_hex = match obj_get(o, "redeem_script_hex") {
        Some(Json::Null) | None => None,
        Some(v) => Some(as_str(v, "redeem_script_hex")?.to_string()),
    };
    let prev_tx_hex = match obj_get(o, "prev_tx_hex") {
        Some(Json::Null) | None => None,
        Some(v) => Some(as_str(v, "prev_tx_hex")?.to_string()),
    };
    RolloverUtxo {
        txid,
        vout: vout as u32,
        sats,
        script_hex,
        redeem_script_hex,
        prev_tx_hex,
    }
    .checked()
}

fn parse_property(v: &Json) -> Result<RolloverProperty, String> {
    let o = as_obj(v, "property")?;
    reject_unknown_keys(o, PROPERTY_JSON_KEYS, "property")?;
    let property_id = as_u64(
        obj_get(o, "property_id").ok_or("property missing property_id")?,
        "property_id",
    )?;
    if property_id == 0 || property_id > u32::MAX as u64 {
        return Err("property_id out of range".to_string());
    }
    let balance = as_u64(
        obj_get(o, "balance").ok_or("property missing balance")?,
        "balance",
    )?;
    let derived = ecosystem_for_property_id(property_id as u32)?;
    let ecosystem = match obj_get(o, "ecosystem") {
        None | Some(Json::Null) => derived,
        Some(v) => {
            let e = as_u64(v, "ecosystem")?;
            if e != 1 && e != 2 {
                return Err("ecosystem must be 1 (main) or 2 (test)".to_string());
            }
            e as u8
        }
    };
    let frozen = match obj_get(o, "frozen") {
        None | Some(Json::Null) => false,
        Some(v) => as_bool(v, "frozen")?,
    };
    Ok(RolloverProperty {
        property_id: property_id as u32,
        balance,
        ecosystem,
        frozen,
    })
}

fn parse_exposure_obj(o: &[(String, Json)]) -> Result<ExposureRequest, String> {
    let address = as_str(
        obj_get(o, "address").ok_or("missing address")?,
        "address",
    )?
    .to_string();
    refuse_spendable_secret("address", &address)?;
    let watch_only_xpub = match alias_field(o, "watch_only_xpub", "xpub")? {
        None | Some(Json::Null) => None,
        Some(v) => {
            let xpub = as_str(v, "watch_only_xpub")?.to_string();
            refuse_spendable_secret("watch_only_xpub", &xpub)?;
            validate_watch_only_xpub(&xpub)?;
            Some(xpub)
        }
    };
    let spent_from = match obj_get(o, "spent_from") {
        None | Some(Json::Null) => false,
        Some(v) => as_bool(v, "spent_from")?,
    };
    let first_reveal_txid = match obj_get(o, "first_reveal_txid") {
        None | Some(Json::Null) => None,
        Some(v) => Some(as_str(v, "first_reveal_txid")?.to_string()),
    };
    let mut utxos = Vec::new();
    if let Some(Json::Arr(arr)) = obj_get(o, "utxos") {
        for item in arr {
            utxos.push(parse_utxo(item)?);
        }
    } else if obj_get(o, "utxos").is_some() {
        return Err("utxos must be an array".to_string());
    }
    let mut properties = Vec::new();
    if let Some(Json::Arr(arr)) = obj_get(o, "properties") {
        for item in arr {
            properties.push(parse_property(item)?);
        }
    } else if obj_get(o, "properties").is_some() {
        return Err("properties must be an array".to_string());
    }
    Ok(ExposureRequest {
        address,
        watch_only_xpub,
        spent_from,
        first_reveal_txid,
        utxos,
        properties,
    })
}

/// JSON ABI for WASM / CLI hosts.
pub fn assess_address_exposure_json(input: &str) -> Result<String, String> {
    let v = parse_json(input)?;
    let o = as_obj(&v, "inspect request")?;
    reject_unknown_keys(o, EXPOSURE_JSON_KEYS, "inspect")?;
    let req = parse_exposure_obj(o)?;
    Ok(assess_address_exposure(&req)?.to_json())
}

/// JSON ABI for WASM / CLI hosts.
pub fn build_rollover_plan_json(input: &str) -> Result<String, String> {
    let v = parse_json(input)?;
    let o = as_obj(&v, "plan request")?;
    reject_unknown_keys(o, PLAN_JSON_KEYS, "plan")?;
    let inspect = parse_exposure_obj(o)?;
    let l1_destination = as_str(
        alias_field(o, "l1_destination", "destination")?.ok_or("missing l1_destination")?,
        "l1_destination",
    )?
    .to_string();
    refuse_spendable_secret("l1_destination", &l1_destination)?;
    let shield_destination = match obj_get(o, "shield_destination") {
        None | Some(Json::Null) => None,
        Some(v) => {
            let shield = as_str(v, "shield_destination")?.to_string();
            refuse_spendable_secret("shield_destination", &shield)?;
            Some(shield)
        }
    };
    let fee_rate_sat_vb = match obj_get(o, "fee_rate_sat_vb") {
        None | Some(Json::Null) => 5,
        Some(v) => as_u64(v, "fee_rate_sat_vb")?,
    };
    let requested_order = match obj_get(o, "order") {
        None | Some(Json::Null) => SweepOrder::SendAllThenBtc,
        Some(v) => match as_str(v, "order")? {
            "send_all_then_btc" | "safe" => SweepOrder::SendAllThenBtc,
            "btc_first" | "btc_before_msc" => SweepOrder::BtcFirst,
            other => return Err(format!("unsupported order '{other}'")),
        },
    };
    let confirmed_change = match obj_get(o, "confirmed_change") {
        None | Some(Json::Null) => None,
        Some(v) => Some(parse_utxo(v)?),
    };
    let mut confirmed_changes = Vec::new();
    if let Some(Json::Arr(arr)) = obj_get(o, "confirmed_changes") {
        for item in arr {
            confirmed_changes.push(parse_utxo(item)?);
        }
    } else if obj_get(o, "confirmed_changes").is_some() {
        return Err("confirmed_changes must be an array".to_string());
    }
    let anchor_record = match obj_get(o, "anchor_record") {
        None | Some(Json::Null) => None,
        Some(v) => Some(as_str(v, "anchor_record")?.to_string()),
    };
    let plan = build_rollover_plan(&RolloverPlanRequest {
        inspect,
        l1_destination,
        shield_destination,
        fee_rate_sat_vb,
        requested_order,
        confirmed_change,
        confirmed_changes,
        anchor_record,
    })?;
    Ok(plan.to_json())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SecretKey;

    fn p2pkh(seed: u8) -> String {
        let sk = SecretKey::from_bytes([seed; 32], Network::Mainnet).unwrap();
        Address::p2pkh_from_pubkey(&sk.compressed_pubkey(), Network::Mainnet).encode()
    }

    fn p2wpkh(seed: u8) -> String {
        let sk = SecretKey::from_bytes([seed; 32], Network::Mainnet).unwrap();
        Address::p2wpkh_from_pubkey(&sk.compressed_pubkey(), Network::Mainnet).encode()
    }

    fn p2sh_dest() -> String {
        Address {
            network: Network::Mainnet,
            kind: AddressKind::P2sh([0x33; 20]),
        }
        .encode()
    }

    fn prev_tx_paying(addr: &str, sats: u64, tag: u8) -> (String, String) {
        let source = Address::parse(addr).unwrap();
        let tx = Transaction {
            version: 1,
            inputs: vec![TxIn {
                previous_output: OutPoint {
                    txid: [tag; 32],
                    vout: 0xffff_ffff,
                },
                script_sig: vec![tag],
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: sats,
                script_pubkey: source.script_pubkey(),
            }],
            lock_time: 0,
        };
        (tx.txid_hex(), hex::encode(&tx.serialize_legacy()))
    }

    fn utxo_for(addr: &str, tag: u8, sats: u64) -> RolloverUtxo {
        let (txid, prev_tx_hex) = prev_tx_paying(addr, sats, tag);
        RolloverUtxo {
            txid,
            vout: 0,
            sats,
            script_hex: None,
            redeem_script_hex: None,
            prev_tx_hex: Some(prev_tx_hex),
        }
    }

    fn inspect_req(addr: &str, spent: bool, sats: u64, props: Vec<RolloverProperty>) -> ExposureRequest {
        ExposureRequest {
            address: addr.to_string(),
            watch_only_xpub: None,
            spent_from: spent,
            first_reveal_txid: None,
            utxos: vec![utxo_for(addr, 0x11, sats)],
            properties: props,
        }
    }

    #[test]
    fn exposed_pubkey_detection_from_prior_spend() {
        let addr = p2pkh(0x42);
        let unspent = assess_address_exposure(&inspect_req(&addr, false, 100_000, vec![])).unwrap();
        assert!(!unspent.pubkey_exposed);
        assert!(unspent.legacy_p2pkh);
        assert!(unspent.non_pq_script);
        let spent = assess_address_exposure(&inspect_req(&addr, true, 100_000, vec![])).unwrap();
        assert!(spent.pubkey_exposed);
        assert!(spent.flags.iter().any(|f| f == "pubkey_exposed"));
        assert_eq!(spent.posture, "exposed_key_at_rest");
    }

    #[test]
    fn legacy_p2pkh_vs_segwit_flagging() {
        let legacy = assess_address_exposure(&inspect_req(&p2pkh(0x42), false, 50_000, vec![])).unwrap();
        assert!(legacy.legacy_p2pkh);
        assert!(!legacy.legacy_p2sh);
        assert!(legacy.non_pq_script);
        let wit = assess_address_exposure(&inspect_req(&p2wpkh(0x42), false, 50_000, vec![])).unwrap();
        assert!(!wit.legacy_p2pkh);
        assert!(wit.non_pq_script);
        assert_eq!(wit.script_kind, "p2wpkh");
        let p2sh = Address {
            network: Network::Mainnet,
            kind: AddressKind::P2sh([0x44; 20]),
        }
        .encode();
        let sh = assess_address_exposure(&inspect_req(&p2sh, false, 50_000, vec![])).unwrap();
        assert!(sh.legacy_p2sh);
        assert!(sh.flags.iter().any(|f| f == "legacy_p2sh"));
    }

    #[test]
    fn dust_utxo_flagged() {
        let report = assess_address_exposure(&inspect_req(&p2pkh(0x42), false, 200, vec![])).unwrap();
        assert!(report.dust_utxo);
    }

    #[test]
    fn btc_before_msc_trap_rejected() {
        let err = build_rollover_plan(&RolloverPlanRequest {
            inspect: inspect_req(
                &p2pkh(0x42),
                true,
                200_000,
                vec![RolloverProperty {
                    property_id: 1,
                    balance: 100,
                    ecosystem: 1,
                    frozen: false,
                }],
            ),
            l1_destination: p2pkh(0x43),
            shield_destination: None,
            fee_rate_sat_vb: 5,
            requested_order: SweepOrder::BtcFirst,
            confirmed_change: None,
            confirmed_changes: Vec::new(),
            anchor_record: None,
        })
        .unwrap_err();
        assert!(err.contains("BTC-before-MSC"), "{err}");
    }

    #[test]
    fn insufficient_fee_dust_stranding_rejected() {
        let err = build_rollover_plan(&RolloverPlanRequest {
            inspect: inspect_req(
                &p2pkh(0x42),
                true,
                2_000,
                vec![RolloverProperty {
                    property_id: 1,
                    balance: 100,
                    ecosystem: 1,
                    frozen: false,
                }],
            ),
            l1_destination: p2pkh(0x43),
            shield_destination: None,
            fee_rate_sat_vb: 50,
            requested_order: SweepOrder::SendAllThenBtc,
            confirmed_change: None,
            confirmed_changes: Vec::new(),
            anchor_record: None,
        })
        .unwrap_err();
        assert!(
            err.contains("insufficient") || err.contains("dust-stranding") || err.contains("required"),
            "{err}"
        );
    }

    #[test]
    fn multi_property_send_all_before_btc() {
        let plan = build_rollover_plan(&RolloverPlanRequest {
            inspect: inspect_req(
                &p2pkh(0x42),
                true,
                500_000,
                vec![
                    RolloverProperty {
                        property_id: 1,
                        balance: 1_000,
                        ecosystem: 1,
                        frozen: false,
                    },
                    RolloverProperty {
                        property_id: 31,
                        balance: 2_000,
                        ecosystem: 1,
                        frozen: false,
                    },
                ],
            ),
            l1_destination: p2sh_dest(),
            shield_destination: None,
            fee_rate_sat_vb: 5,
            requested_order: SweepOrder::SendAllThenBtc,
            confirmed_change: None,
            confirmed_changes: Vec::new(),
            anchor_record: None,
        })
        .unwrap();
        assert_eq!(plan.order, vec!["send_all_ecosystem_1", "btc_sweep"]);
        assert_eq!(plan.steps[0].kind, "send_all");
        assert_eq!(plan.steps[1].kind, "btc_sweep");
        assert!(plan.steps[0].psbt_base64.starts_with("cHNidP8"));
        assert!(plan.steps[0].unsigned_tx_hex.contains("0000000401") || {
            // payload is inside OP_RETURN; check raw tx hex contains type 4 ecosystem 1
            plan.steps[0].unsigned_tx_hex.to_ascii_lowercase().contains("0000000401")
        });
    }

    #[test]
    fn deterministic_psbt_generation() {
        let req = RolloverPlanRequest {
            inspect: inspect_req(
                &p2pkh(0x42),
                true,
                500_000,
                vec![RolloverProperty {
                    property_id: 1,
                    balance: 50,
                    ecosystem: 1,
                    frozen: false,
                }],
            ),
            l1_destination: p2pkh(0x43),
            shield_destination: None,
            fee_rate_sat_vb: 5,
            requested_order: SweepOrder::SendAllThenBtc,
            confirmed_change: None,
            confirmed_changes: Vec::new(),
            anchor_record: None,
        };
        let a = build_rollover_plan(&req).unwrap();
        let b = build_rollover_plan(&req).unwrap();
        assert_eq!(a.steps[0].psbt_hex, b.steps[0].psbt_hex);
        assert_eq!(a.steps[0].psbt_base64, b.steps[0].psbt_base64);
        assert_eq!(a.to_json(), b.to_json());
    }

    #[test]
    fn zero_retention_key_wipe() {
        let mut buf = [0xABu8; 32];
        wipe_secret_bytes(&mut buf);
        assert_eq!(buf, [0u8; 32]);
        let mut again = [0x11u8; 8];
        wipe_secret_bytes(&mut again);
        assert!(again.iter().all(|&b| b == 0));
    }

    #[test]
    fn json_rejects_secret_fields_and_builds_plan() {
        let src = p2pkh(0x42);
        let dst = p2pkh(0x43);
        let bad = format!(
            r#"{{"address":"{src}","wif":"KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn","utxos":[]}}"#
        );
        let err = assess_address_exposure_json(&bad).unwrap_err();
        assert!(err.contains("secret field"), "{err}");

        let funded = utxo_for(&src, 0x11, 500_000);
        let inspect = format!(
            r#"{{"address":"{src}","spent_from":true,"utxos":[{{"txid":"{}","vout":0,"sats":500000,"prev_tx_hex":"{}"}}],"properties":[{{"property_id":1,"balance":"1000"}}]}}"#,
            funded.txid,
            funded.prev_tx_hex.as_deref().unwrap()
        );
        let report = assess_address_exposure_json(&inspect).unwrap();
        assert!(report.contains("\"pubkey_exposed\":true"));

        let plan_req = format!(
            r#"{{"address":"{src}","spent_from":true,"utxos":[{{"txid":"{}","vout":0,"sats":500000,"prev_tx_hex":"{}"}}],"properties":[{{"property_id":1,"balance":1000}},{{"property_id":31,"balance":5}}],"l1_destination":"{dst}","fee_rate_sat_vb":5}}"#,
            funded.txid,
            funded.prev_tx_hex.as_deref().unwrap()
        );
        let plan = build_rollover_plan_json(&plan_req).unwrap();
        assert!(plan.contains("\"ok\":true"));
        assert!(plan.contains("send_all_ecosystem_1"));
        assert!(plan.contains("btc_sweep"));
        assert!(plan.contains("cHNidP8"));
    }

    #[test]
    fn refuses_msc1_as_l1_destination_and_exodus() {
        let src = p2pkh(0x42);
        let err = build_rollover_plan(&RolloverPlanRequest {
            inspect: inspect_req(&src, false, 200_000, vec![]),
            l1_destination: EXODUS_MAINNET.to_string(),
            shield_destination: None,
            fee_rate_sat_vb: 5,
            requested_order: SweepOrder::SendAllThenBtc,
            confirmed_change: None,
            confirmed_changes: Vec::new(),
            anchor_record: None,
        })
        .unwrap_err();
        assert!(err.contains("Exodus") || err.contains("destination"), "{err}");
    }

    #[test]
    fn btc_only_sweep_allowed_without_send_all() {
        let plan = build_rollover_plan(&RolloverPlanRequest {
            inspect: inspect_req(&p2pkh(0x42), false, 200_000, vec![]),
            l1_destination: p2pkh(0x43),
            shield_destination: None,
            fee_rate_sat_vb: 5,
            requested_order: SweepOrder::BtcFirst,
            confirmed_change: None,
            confirmed_changes: Vec::new(),
            anchor_record: None,
        })
        .unwrap();
        assert_eq!(plan.order, vec!["btc_sweep"]);
        assert!(plan.steps[0].psbt_base64.starts_with("cHNidP8"));
    }

    #[test]
    fn two_ecosystem_plan_does_not_double_spend_confirmed_change() {
        let change_after_eco1 = utxo_for(&p2pkh(0x42), 0x21, 400_000);
        let change_after_eco2 = utxo_for(&p2pkh(0x42), 0x22, 380_000);
        let plan = build_rollover_plan(&RolloverPlanRequest {
            inspect: inspect_req(
                &p2pkh(0x42),
                true,
                500_000,
                vec![
                    RolloverProperty {
                        property_id: 1,
                        balance: 1_000,
                        ecosystem: 1,
                        frozen: false,
                    },
                    RolloverProperty {
                        property_id: 2,
                        balance: 50,
                        ecosystem: 2,
                        frozen: false,
                    },
                ],
            ),
            l1_destination: p2pkh(0x43),
            shield_destination: None,
            fee_rate_sat_vb: 5,
            requested_order: SweepOrder::SendAllThenBtc,
            confirmed_change: None,
            confirmed_changes: vec![change_after_eco1.clone(), change_after_eco2.clone()],
            anchor_record: None,
        })
        .unwrap();
        assert_eq!(
            plan.order,
            vec!["send_all_ecosystem_1", "send_all_ecosystem_2", "btc_sweep"]
        );
        assert!(plan.steps[1].unsigned_tx_hex.contains(&change_after_eco1.txid) || {
            // display txid is reversed in the raw tx; compare the PSBT/unsigned presence via reserved path
            !plan.steps[1].psbt_base64.is_empty()
        });
        assert!(!plan.steps[1].psbt_base64.is_empty());
        assert!(!plan.steps[2].psbt_base64.is_empty());
        // The BTC sweep must spend the second confirmed change, not the first.
        let sweep_hex = plan.steps[2].unsigned_tx_hex.to_ascii_lowercase();
        let eco2_hex = plan.steps[1].unsigned_tx_hex.to_ascii_lowercase();
        let mut c1 = hex::decode(&change_after_eco1.txid).unwrap();
        c1.reverse();
        let mut c2 = hex::decode(&change_after_eco2.txid).unwrap();
        c2.reverse();
        assert!(eco2_hex.contains(&hex::encode(&c1)));
        assert!(sweep_hex.contains(&hex::encode(&c2)));
        assert!(!sweep_hex.contains(&hex::encode(&c1)));

        let dup = build_rollover_plan(&RolloverPlanRequest {
            inspect: inspect_req(
                &p2pkh(0x42),
                true,
                500_000,
                vec![
                    RolloverProperty {
                        property_id: 1,
                        balance: 1_000,
                        ecosystem: 1,
                        frozen: false,
                    },
                    RolloverProperty {
                        property_id: 2,
                        balance: 50,
                        ecosystem: 2,
                        frozen: false,
                    },
                ],
            ),
            l1_destination: p2pkh(0x43),
            shield_destination: None,
            fee_rate_sat_vb: 5,
            requested_order: SweepOrder::SendAllThenBtc,
            confirmed_change: Some(change_after_eco1.clone()),
            confirmed_changes: vec![change_after_eco1.clone(), change_after_eco1.clone()],
            anchor_record: None,
        })
        .unwrap_err();
        assert!(dup.contains("double-spent") || dup.contains("duplicate"), "{dup}");

        // A single confirmed_change may fund ecosystem-2 Send All, but must not
        // also be spent by the later BTC sweep.
        let partial = build_rollover_plan(&RolloverPlanRequest {
            inspect: inspect_req(
                &p2pkh(0x42),
                true,
                500_000,
                vec![
                    RolloverProperty {
                        property_id: 1,
                        balance: 1_000,
                        ecosystem: 1,
                        frozen: false,
                    },
                    RolloverProperty {
                        property_id: 2,
                        balance: 50,
                        ecosystem: 2,
                        frozen: false,
                    },
                ],
            ),
            l1_destination: p2pkh(0x43),
            shield_destination: None,
            fee_rate_sat_vb: 5,
            requested_order: SweepOrder::SendAllThenBtc,
            confirmed_change: Some(change_after_eco1),
            confirmed_changes: Vec::new(),
            anchor_record: None,
        })
        .unwrap();
        assert!(!partial.steps[1].psbt_base64.is_empty());
        assert!(
            partial.steps[2].psbt_base64.is_empty(),
            "BTC sweep must stay pending until the ecosystem-2 change is confirmed"
        );
    }

    #[test]
    fn json_nesting_depth_is_capped() {
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(deep.len() < MAX_JSON_BYTES);
        let err = parse_json(&deep).unwrap_err();
        assert!(err.contains("depth"), "{err}");
        let ok = parse_json(&format!("{}1{}", "[".repeat(8), "]".repeat(8)));
        assert!(ok.is_ok(), "{ok:?}");
    }

    #[test]
    fn native_api_rejects_ecosystem_99() {
        let err = assess_address_exposure(&inspect_req(
            &p2pkh(0x42),
            false,
            50_000,
            vec![RolloverProperty {
                property_id: 1,
                balance: 10,
                ecosystem: 99,
                frozen: false,
            }],
        ))
        .unwrap_err();
        assert!(err.contains("ecosystem"), "{err}");
        let plan_err = build_rollover_plan(&RolloverPlanRequest {
            inspect: inspect_req(
                &p2pkh(0x42),
                false,
                200_000,
                vec![RolloverProperty {
                    property_id: 1,
                    balance: 10,
                    ecosystem: 99,
                    frozen: false,
                }],
            ),
            l1_destination: p2pkh(0x43),
            shield_destination: None,
            fee_rate_sat_vb: 5,
            requested_order: SweepOrder::SendAllThenBtc,
            confirmed_change: None,
            confirmed_changes: Vec::new(),
            anchor_record: None,
        })
        .unwrap_err();
        assert!(plan_err.contains("ecosystem"), "{plan_err}");
    }

    #[test]
    fn frozen_only_balances_are_not_silently_left_behind() {
        let inspect = inspect_req(
            &p2pkh(0x42),
            false,
            200_000,
            vec![RolloverProperty {
                property_id: 1,
                balance: 1_000,
                ecosystem: 1,
                frozen: true,
            }],
        );
        let report = assess_address_exposure(&inspect).unwrap();
        assert!(report.frozen_balance);
        assert!(report.flags.iter().any(|f| f == "frozen_balance"));
        let err = build_rollover_plan(&RolloverPlanRequest {
            inspect,
            l1_destination: p2pkh(0x43),
            shield_destination: None,
            fee_rate_sat_vb: 5,
            requested_order: SweepOrder::SendAllThenBtc,
            confirmed_change: None,
            confirmed_changes: Vec::new(),
            anchor_record: None,
        })
        .unwrap_err();
        assert!(err.contains("frozen"), "{err}");
    }

    #[test]
    fn p2sh_source_psbt_requires_redeem_script() {
        let p2sh = Address {
            network: Network::Mainnet,
            kind: AddressKind::P2sh([0x44; 20]),
        }
        .encode();
        let err = build_rollover_plan(&RolloverPlanRequest {
            inspect: inspect_req(&p2sh, false, 200_000, vec![]),
            l1_destination: p2pkh(0x43),
            shield_destination: None,
            fee_rate_sat_vb: 5,
            requested_order: SweepOrder::SendAllThenBtc,
            confirmed_change: None,
            confirmed_changes: Vec::new(),
            anchor_record: None,
        })
        .unwrap_err();
        assert!(err.contains("redeem_script_hex"), "{err}");
    }

    #[test]
    fn secret_screening_rejects_passphrase_and_xprv_aliases() {
        let src = p2pkh(0x42);
        for field in ["passphrase", "yprv", "dumpwallet"] {
            let bad = format!(r#"{{"address":"{src}","{field}":"nope","utxos":[]}}"#);
            let err = assess_address_exposure_json(&bad).unwrap_err();
            assert!(err.contains("secret field"), "{field}: {err}");
        }
    }

    #[test]
    fn omitted_ecosystem_follows_property_id_and_rejects_mismatch() {
        let src = p2pkh(0x42);
        let funded = utxo_for(&src, 0x11, 500_000);
        let plan = build_rollover_plan_json(&format!(
            r#"{{"address":"{src}","utxos":[{{"txid":"{}","vout":0,"sats":500000,"prev_tx_hex":"{}"}}],"properties":[{{"property_id":1,"balance":1000}},{{"property_id":2,"balance":50}}],"l1_destination":"{}"}}"#,
            funded.txid,
            funded.prev_tx_hex.as_deref().unwrap(),
            p2pkh(0x43)
        ))
        .unwrap();
        assert!(plan.contains("send_all_ecosystem_1"), "{plan}");
        assert!(plan.contains("send_all_ecosystem_2"), "{plan}");

        let err = assess_address_exposure(&ExposureRequest {
            address: src,
            watch_only_xpub: None,
            spent_from: false,
            first_reveal_txid: None,
            utxos: vec![utxo_for(&p2pkh(0x42), 0x11, 500_000)],
            properties: vec![RolloverProperty {
                property_id: 2,
                balance: 50,
                ecosystem: 1,
                frozen: false,
            }],
        })
        .unwrap_err();
        assert!(err.contains("ecosystem"), "{err}");
    }

    #[test]
    fn two_ecosystem_stage1_reserves_second_send_all() {
        let err = build_rollover_plan(&RolloverPlanRequest {
            inspect: inspect_req(
                &p2pkh(0x42),
                true,
                7_000,
                vec![
                    RolloverProperty {
                        property_id: 1,
                        balance: 1_000,
                        ecosystem: 1,
                        frozen: false,
                    },
                    RolloverProperty {
                        property_id: 2,
                        balance: 50,
                        ecosystem: 2,
                        frozen: false,
                    },
                ],
            ),
            l1_destination: p2pkh(0x43),
            shield_destination: None,
            fee_rate_sat_vb: 10,
            requested_order: SweepOrder::SendAllThenBtc,
            confirmed_change: None,
            confirmed_changes: Vec::new(),
            anchor_record: None,
        })
        .unwrap_err();
        assert!(
            err.contains("insufficient BTC") || err.contains("insufficient funds"),
            "{err}"
        );
    }

    #[test]
    fn json_rejects_miscased_and_unknown_fields() {
        let src = p2pkh(0x42);
        for bad in [
            format!(r#"{{"address":"{src}","Spent_From":true,"utxos":[]}}"#),
            format!(r#"{{"address":"{src}","sk":"opaque","utxos":[]}}"#),
            format!(
                r#"{{"address":"{src}","utxos":[],"properties":[{{"property_id":1,"balance":1,"Frozen":true}}]}}"#
            ),
        ] {
            let err = assess_address_exposure_json(&bad).unwrap_err();
            assert!(
                err.contains("unknown") || err.contains("secret field"),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn rejects_bad_scripts_prev_tx_and_over_max_money_change() {
        let src = p2pkh(0x42);
        let mut req = inspect_req(&src, false, 200_000, vec![]);
        req.utxos[0].script_hex = Some("6a00".to_string());
        let err = assess_address_exposure(&req).unwrap_err();
        assert!(err.contains("script_hex"), "{err}");

        let mut missing = inspect_req(&src, false, 200_000, vec![]);
        missing.utxos[0].prev_tx_hex = None;
        let err = build_rollover_plan(&RolloverPlanRequest {
            inspect: missing,
            l1_destination: p2pkh(0x43),
            shield_destination: None,
            fee_rate_sat_vb: 5,
            requested_order: SweepOrder::SendAllThenBtc,
            confirmed_change: None,
            confirmed_changes: Vec::new(),
            anchor_record: None,
        })
        .unwrap_err();
        assert!(err.contains("prev_tx_hex"), "{err}");

        let mut change = utxo_for(&src, 0x21, 200_000);
        change.sats = MAX_MONEY_SATS + 1;
        let err = build_rollover_plan(&RolloverPlanRequest {
            inspect: inspect_req(&src, false, 200_000, vec![]),
            l1_destination: p2pkh(0x43),
            shield_destination: None,
            fee_rate_sat_vb: 5,
            requested_order: SweepOrder::BtcFirst,
            confirmed_change: Some(change),
            confirmed_changes: Vec::new(),
            anchor_record: None,
        })
        .unwrap_err();
        assert!(err.contains("invalid sats") || err.contains("MAX_MONEY"), "{err}");
    }

    #[test]
    fn rejects_cross_network_destinations() {
        let src = p2pkh(0x42);
        let err = build_rollover_plan(&RolloverPlanRequest {
            inspect: inspect_req(&src, false, 200_000, vec![]),
            l1_destination: p2pkh(0x43),
            shield_destination: Some("rmsc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq8c6h0".to_string()),
            fee_rate_sat_vb: 5,
            requested_order: SweepOrder::BtcFirst,
            confirmed_change: None,
            confirmed_changes: Vec::new(),
            anchor_record: None,
        })
        .unwrap_err();
        assert!(
            err.contains("shield_destination") || err.contains("network"),
            "{err}"
        );
    }

    fn testnet_p2pkh(seed: u8) -> String {
        let sk = SecretKey::from_bytes([seed; 32], Network::Testnet).unwrap();
        Address::p2pkh_from_pubkey(&sk.compressed_pubkey(), Network::Testnet).encode()
    }

    fn testnet_p2wpkh(seed: u8) -> String {
        let sk = SecretKey::from_bytes([seed; 32], Network::Testnet).unwrap();
        Address::p2wpkh_from_pubkey(&sk.compressed_pubkey(), Network::Testnet).encode()
    }

    fn testnet_p2wsh(tag: u8) -> String {
        Address {
            network: Network::Testnet,
            kind: AddressKind::P2wsh([tag; 32]),
        }
        .encode()
    }

    fn testnet_p2sh(tag: u8) -> String {
        Address {
            network: Network::Testnet,
            kind: AddressKind::P2sh([tag; 20]),
        }
        .encode()
    }

    fn nested_p2sh_source(seed: u8) -> (String, String) {
        let sk = SecretKey::from_bytes([seed; 32], Network::Testnet).unwrap();
        let pkh = hash160(&sk.compressed_pubkey());
        let mut redeem = vec![0x00, 0x14];
        redeem.extend_from_slice(&pkh);
        let addr = Address {
            network: Network::Testnet,
            kind: AddressKind::P2sh(hash160(&redeem)),
        }
        .encode();
        (addr, hex::encode(&redeem))
    }

    fn both_ecosystems() -> Vec<RolloverProperty> {
        vec![
            RolloverProperty {
                property_id: 1,
                balance: 100_000_000,
                ecosystem: 1,
                frozen: false,
            },
            RolloverProperty {
                property_id: 2,
                balance: 50_000_000,
                ecosystem: 2,
                frozen: false,
            },
        ]
    }

    fn plan_with(
        source: &str,
        dest: &str,
        sats: u64,
        fee: u64,
        props: Vec<RolloverProperty>,
        redeem: Option<&str>,
        change: Option<RolloverUtxo>,
    ) -> Result<RolloverPlan, String> {
        let mut inspect = inspect_req(source, true, sats, props);
        if let Some(r) = redeem {
            inspect.utxos[0].redeem_script_hex = Some(r.to_string());
            inspect.utxos[0].prev_tx_hex = None;
        }
        let mut confirmed_change = change;
        if let (Some(c), Some(r)) = (confirmed_change.as_mut(), redeem) {
            c.redeem_script_hex = Some(r.to_string());
            c.prev_tx_hex = None;
        }
        build_rollover_plan(&RolloverPlanRequest {
            inspect,
            l1_destination: dest.to_string(),
            shield_destination: None,
            fee_rate_sat_vb: fee,
            requested_order: SweepOrder::SendAllThenBtc,
            confirmed_change,
            confirmed_changes: Vec::new(),
            anchor_record: None,
        })
    }

    fn assert_stage1_can_finish(
        source: &str,
        dest: &str,
        sats: u64,
        fee: u64,
        redeem: Option<&str>,
    ) {
        let stage1 = plan_with(source, dest, sats, fee, both_ecosystems(), redeem, None);
        let Ok(plan) = stage1 else {
            return;
        };
        assert!(
            !plan.steps[0].psbt_base64.is_empty(),
            "accepted stage 1 must emit the first PSBT"
        );
        let change1 = plan.steps[0].reserved_sats;
        let stage2 = plan_with(
            source,
            dest,
            change1,
            fee,
            vec![RolloverProperty {
                property_id: 2,
                balance: 50_000_000,
                ecosystem: 2,
                frozen: false,
            }],
            redeem,
            None,
        )
        .unwrap_or_else(|e| {
            panic!("stage 1 accepted {sats} sat at {fee} sat/vB but stage 2 failed: {e}")
        });
        let change2 = stage2.steps[0].reserved_sats;
        let stage3 = plan_with(source, dest, change2, fee, vec![], redeem, None).unwrap_or_else(|e| {
            panic!("stage 2 completed but BTC sweep failed: {e}")
        });
        assert_eq!(stage3.order, vec!["btc_sweep"]);
        assert!(!stage3.steps[0].psbt_base64.is_empty());
    }

    #[test]
    fn stage1_never_emits_a_plan_a_later_step_will_refuse() {
        let p2pkh_src = testnet_p2pkh(0x42);
        let (p2sh_src, redeem) = nested_p2sh_source(0x42);
        let dests = [
            testnet_p2pkh(0x43),
            testnet_p2sh(0x33),
            testnet_p2wpkh(0x43),
            testnet_p2wsh(0x44),
        ];
        // Exact repro from the QA failure: stage 1 must refuse, not emit a PSBT.
        let repro = plan_with(
            &p2pkh_src,
            &testnet_p2wpkh(0x43),
            2_750,
            1,
            both_ecosystems(),
            None,
            None,
        );
        assert!(repro.is_err(), "underfunded two-ecosystem stage 1 must fail closed");

        for fee in [1u64, 2] {
            for dest in &dests {
                for sats in 1_800..=4_200 {
                    assert_stage1_can_finish(&p2pkh_src, dest, sats, fee, None);
                    assert_stage1_can_finish(&p2sh_src, dest, sats, fee, Some(&redeem));
                }
            }
        }
    }

    #[test]
    fn json_alias_pairs_and_secret_values_fail_closed() {
        let src = p2pkh(0x42);
        let dst = p2pkh(0x43);
        let funded = utxo_for(&src, 0x11, 500_000);
        let wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
        let smuggle = format!(
            r#"{{"address":"{src}","watch_only_xpub":null,"xpub":"{wif}","utxos":[]}}"#
        );
        let err = assess_address_exposure_json(&smuggle).unwrap_err();
        assert!(
            err.contains("alias") || err.contains("secret") || err.contains("watch-only"),
            "{err}"
        );

        let both = format!(
            r#"{{"address":"{src}","watch_only_xpub":"xpub-one","xpub":"xpub-two","utxos":[]}}"#
        );
        let err = assess_address_exposure_json(&both).unwrap_err();
        assert!(err.contains("alias"), "{err}");

        let secret_alone = format!(r#"{{"address":"{src}","xpub":"{wif}","utxos":[]}}"#);
        let err = assess_address_exposure_json(&secret_alone).unwrap_err();
        assert!(
            err.contains("secret") || err.contains("watch-only") || err.contains("spendable"),
            "{err}"
        );

        let conflict = format!(
            r#"{{"address":"{src}","utxos":[{{"txid":"{}","vout":0,"sats":500000,"prev_tx_hex":"{}"}}],"l1_destination":"{dst}","destination":"{EXODUS_MAINNET}"}}"#,
            funded.txid,
            funded.prev_tx_hex.as_deref().unwrap()
        );
        let err = build_rollover_plan_json(&conflict).unwrap_err();
        assert!(err.contains("alias") || err.contains("conflict"), "{err}");
    }

    #[test]
    fn utxo_hex_fields_must_parse_as_their_own_types() {
        let src = p2pkh(0x42);
        let wit = p2wpkh(0x42);
        let secrets = [
            "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "1111111111111111111111111111111111111111111111111111111111111111",
        ];
        for secret in secrets {
            for field in ["redeem_script_hex", "prev_tx_hex", "script_hex"] {
                let inspect = format!(
                    r#"{{"address":"{src}","utxos":[{{"txid":"{}","vout":0,"sats":500000,"{field}":"{secret}"}}]}}"#,
                    "11".repeat(32)
                );
                let err = assess_address_exposure_json(&inspect).unwrap_err();
                assert!(
                    err.contains("hex")
                        || err.contains("transaction")
                        || err.contains("redeem")
                        || err.contains("script")
                        || err.contains("secret"),
                    "{field} accepted {secret}: {err}"
                );
            }
            let plan = format!(
                r#"{{"address":"{wit}","utxos":[{{"txid":"{}","vout":0,"sats":500000,"prev_tx_hex":"{secret}"}}],"l1_destination":"{}"}}"#,
                "11".repeat(32),
                p2pkh(0x43)
            );
            let err = build_rollover_plan_json(&plan).unwrap_err();
            assert!(
                err.contains("hex")
                    || err.contains("transaction")
                    || err.contains("prev_tx")
                    || err.contains("secret"),
                "p2wpkh plan accepted secret in prev_tx_hex: {err}"
            );
        }
    }

    #[test]
    fn table_driven_hex_and_secret_refusal_across_entry_points() {
        let src_kh = p2pkh(0x42);
        let src_wit = p2wpkh(0x42);
        let dest = p2pkh(0x43);
        let funded_kh = utxo_for(&src_kh, 0x11, 500_000);
        let funded_wit = utxo_for(&src_wit, 0x11, 500_000);
        let valid_script = hex::encode(&Address::parse(&src_kh).unwrap().script_pubkey());
        let valid_prev = funded_kh.prev_tx_hex.clone().unwrap();

        let wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
        let xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
        let mnem = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let hex64 = "1111111111111111111111111111111111111111111111111111111111111111";
        let padded_script = format!("  {valid_script}  ");
        let padded_prev = format!(" {valid_prev} ");
        let padded_wif = format!(" {wif} ");

        let bads: &[(&str, &str)] = &[
            ("wif", wif),
            ("xprv", xprv),
            ("mnemonic", mnem),
            ("hex64-seed", hex64),
            ("odd-len", "abc"),
            ("non-hex", "zz"),
            ("0x-prefix", "0x12"),
            ("inner-space", "ab cd"),
            ("empty", ""),
            ("padded-wif", &padded_wif),
            ("padded-script", &padded_script),
            ("padded-prev", &padded_prev),
        ];
        let fields = ["script_hex", "redeem_script_hex", "prev_tx_hex"];

        fn set_field(u: &mut RolloverUtxo, field: &str, value: &str) {
            match field {
                "script_hex" => u.script_hex = Some(value.to_string()),
                "redeem_script_hex" => u.redeem_script_hex = Some(value.to_string()),
                "prev_tx_hex" => u.prev_tx_hex = Some(value.to_string()),
                _ => unreachable!(),
            }
        }

        fn inspect_typed(addr: &str, u: RolloverUtxo) -> Result<ExposureReport, String> {
            assess_address_exposure(&ExposureRequest {
                address: addr.to_string(),
                watch_only_xpub: None,
                spent_from: false,
                first_reveal_txid: None,
                utxos: vec![u],
                properties: vec![],
            })
        }

        fn plan_typed(
            addr: &str,
            dest: &str,
            inspect_utxo: RolloverUtxo,
            confirmed: Option<RolloverUtxo>,
            two_eco: bool,
        ) -> Result<RolloverPlan, String> {
            let properties = if two_eco {
                vec![
                    RolloverProperty {
                        property_id: 1,
                        balance: 1_000,
                        ecosystem: 1,
                        frozen: false,
                    },
                    RolloverProperty {
                        property_id: 2,
                        balance: 50,
                        ecosystem: 2,
                        frozen: false,
                    },
                ]
            } else {
                vec![]
            };
            let (confirmed_change, confirmed_changes) = match confirmed {
                Some(c) if two_eco => (None, vec![c, utxo_placeholder()]),
                Some(c) => (Some(c), vec![]),
                None => (None, vec![]),
            };
            build_rollover_plan(&RolloverPlanRequest {
                inspect: ExposureRequest {
                    address: addr.to_string(),
                    watch_only_xpub: None,
                    spent_from: true,
                    first_reveal_txid: None,
                    utxos: vec![inspect_utxo],
                    properties,
                },
                l1_destination: dest.to_string(),
                shield_destination: None,
                fee_rate_sat_vb: 5,
                requested_order: SweepOrder::SendAllThenBtc,
                confirmed_change,
                confirmed_changes,
                anchor_record: None,
            })
        }

        fn utxo_placeholder() -> RolloverUtxo {
            RolloverUtxo {
                txid: "22".repeat(32),
                vout: 0,
                sats: 380_000,
                script_hex: None,
                redeem_script_hex: None,
                prev_tx_hex: None,
            }
        }

        // Positive controls: strict hex still accepts public script / prev tx.
        let mut ok_script = funded_kh.clone();
        ok_script.script_hex = Some(valid_script.clone());
        inspect_typed(&src_kh, ok_script.clone()).expect("valid script_hex");
        ok_script.script_hex = Some(valid_script.to_ascii_uppercase());
        inspect_typed(&src_kh, ok_script).expect("uppercase script_hex");
        inspect_typed(&src_kh, funded_kh.clone()).expect("valid prev_tx_hex");

        for (src_label, src, funded) in [
            ("p2pkh", src_kh.as_str(), &funded_kh),
            ("p2wpkh", src_wit.as_str(), &funded_wit),
        ] {
            for field in fields {
                for (bad_label, bad) in bads {
                    let mut inspect_u = funded.clone();
                    set_field(&mut inspect_u, field, bad);

                    let checked = inspect_u.clone().checked();
                    assert!(
                        checked.is_err(),
                        "constructor accepted {src_label}.{field}={bad_label}"
                    );

                    assert!(
                        inspect_typed(src, inspect_u.clone()).is_err(),
                        "typed inspect accepted {src_label}.{field}={bad_label}"
                    );

                    let json = format!(
                        r#"{{"address":"{src}","utxos":[{{"txid":"{}","vout":0,"sats":500000,"{field}":"{bad}"}}]}}"#,
                        funded.txid
                    );
                    assert!(
                        assess_address_exposure_json(&json).is_err(),
                        "json inspect accepted {src_label}.{field}={bad_label}"
                    );

                    assert!(
                        plan_typed(src, &dest, inspect_u.clone(), None, false).is_err(),
                        "typed plan accepted inspect {src_label}.{field}={bad_label}"
                    );

                    let plan_json = if field == "prev_tx_hex" {
                        format!(
                            r#"{{"address":"{src}","utxos":[{{"txid":"{}","vout":0,"sats":500000,"prev_tx_hex":"{bad}"}}],"l1_destination":"{dest}"}}"#,
                            funded.txid
                        )
                    } else {
                        format!(
                            r#"{{"address":"{src}","utxos":[{{"txid":"{}","vout":0,"sats":500000,"prev_tx_hex":"{}","{field}":"{bad}"}}],"l1_destination":"{dest}"}}"#,
                            funded.txid,
                            funded.prev_tx_hex.as_deref().unwrap()
                        )
                    };
                    assert!(
                        build_rollover_plan_json(&plan_json).is_err(),
                        "json plan accepted inspect {src_label}.{field}={bad_label}"
                    );

                    let mut change = utxo_for(src, 0x21, 400_000);
                    set_field(&mut change, field, bad);
                    assert!(
                        plan_typed(src, &dest, funded.clone(), Some(change.clone()), true).is_err(),
                        "typed plan accepted confirmed_change {src_label}.{field}={bad_label}"
                    );

                    let change_json = format!(
                        r#"{{"address":"{src}","spent_from":true,"utxos":[{{"txid":"{}","vout":0,"sats":500000,"prev_tx_hex":"{}"}}],"properties":[{{"property_id":1,"balance":1000}},{{"property_id":2,"balance":50}}],"confirmed_changes":[{{"txid":"{}","vout":0,"sats":400000,"{field}":"{bad}"}}],"l1_destination":"{dest}"}}"#,
                        funded.txid,
                        funded.prev_tx_hex.as_deref().unwrap(),
                        change.txid
                    );
                    assert!(
                        build_rollover_plan_json(&change_json).is_err(),
                        "json plan accepted confirmed_changes {src_label}.{field}={bad_label}"
                    );
                }
            }
        }
    }
}
