//! Signet/regtest-only send for the Mastercoin home-services demo.
//! Experimental, not audited, no real funds. Never mainnet.

use crate::{find_json_key_value_checked, is_json_null, json_escape, json_opt_bool, json_opt_str, json_opt_u64, parse_json_string_token, sessions};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::zeroize::zeroize_bytes;
use mastercoin_tx::{
    build_simple_send, BuildSimpleSendRequest, SecretKey, SpendingKind, UtxoInput,
};
use mastercoin_wire::dust::{get_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB};
use mastercoin_wire::hex;
use mastercoin_wire::script::{p2pkh_script_pubkey, p2sh_p2wpkh_redeem_script, p2sh_script_pubkey, p2tr_script_pubkey, p2wpkh_script_pubkey};
use mastercoin_wire::hash::hash160;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};
use mastercoin_wire::vsize::{estimate_vsize, fee_sats, output_size_for_script, InputType};
use mastercoin_wire::{Address, AddressKind, Network};

pub const MAX_FEE_SATS: u64 = 100_000;
const DUST: u64 = 546;

#[derive(Clone)]
struct Utxo {
    outpoint: OutPoint,
    value: u64,
    spk: Vec<u8>,
}
impl std::fmt::Debug for Utxo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Utxo").field("vout", &self.outpoint.vout).field("value", &self.value).finish()
    }
}

struct Params {
    network_name: String,
    network: Network,
    kind: String,
    handle: u32,
    to: Address,
    change: Address,
    amount_sats: u64,
    property_id: u32,
    omni_amount: u64,
    fee_rate: u64,
    confirm_high_fee: bool,
    utxos: Vec<Utxo>,
}

fn parse_network(s: &str) -> Result<(String, Network), String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "signet" => Ok(("signet".into(), Network::Testnet)),
        "regtest" => Ok(("regtest".into(), Network::Regtest)),
        "main" | "mainnet" => Err("mainnet is refused: Signet-only experimental send, no real funds".into()),
        other => Err(format!("unsupported network '{other}': only 'signet' and 'regtest' are accepted")),
    }
}

fn check_addr(addr: &Address, net: Network, label: &str) -> Result<(), String> {
    if addr.network == Network::Mainnet {
        return Err(format!("{label} is a mainnet address: refused (Signet-only)"));
    }
    // Bech32 HRP distinguishes signet (tb) from regtest (bcrt) in both
    // directions; base58 (m/n/2) shares testnet versions and cannot.
    let bech32 = matches!(addr.kind, AddressKind::P2wpkh(_) | AddressKind::P2wsh(_) | AddressKind::P2tr(_));
    match net {
        Network::Testnet if addr.network != Network::Testnet => {
            return Err(format!("{label} address network does not match signet (testnet tb1/bech32 required, regtest bcrt1 refused)"))
        }
        Network::Regtest if bech32 && addr.network != Network::Regtest => {
            return Err(format!("{label} address network does not match regtest (bcrt1 bech32 required, signet tb1 refused)"))
        }
        Network::Regtest if !bech32 && addr.network == Network::Mainnet => {
            return Err(format!("{label} is a mainnet address: refused"))
        }
        _ => {}
    }
    Ok(())
}

// Exodus HASH160s (src/omnicore/omnicore.cpp; cf. mastercoin-tx builder).
// omnicored skips Exodus outputs in Class C reference selection
// (omnicore.cpp address_data loop), so tokens sent there misroute.
const EXODUS_MAINNET_PKH: [u8; 20] = [0x94,0x6c,0xb2,0xe0,0x80,0x75,0xbc,0xba,0xf1,0x57,0xe4,0x7b,0xcb,0x67,0xeb,0x2b,0x23,0x39,0xd2,0x42];
const EXODUS_TESTNET_PKH: [u8; 20] = [0x64,0x3c,0xe1,0x2b,0x15,0x90,0x63,0x30,0x77,0xb8,0x62,0x03,0x16,0xf4,0x3a,0x93,0x62,0xef,0x18,0xe5];
fn is_exodus(addr: &Address) -> bool {
    matches!(addr.kind, AddressKind::P2pkh(h) if h == EXODUS_MAINNET_PKH || h == EXODUS_TESTNET_PKH)
}
fn is_exodus_spk(spk: &[u8]) -> bool {
    spk.len() == 25 && spk[0] == 0x76 && spk[1] == 0xa9 && spk[2] == 0x14 && spk[23] == 0x88 && spk[24] == 0xac
        && (spk[3..23] == EXODUS_MAINNET_PKH || spk[3..23] == EXODUS_TESTNET_PKH)
}
/// Omni Simple Send: the wallet refuses witness recipients/change/inputs
/// and Exodus. Node Class C reference id (omnicore.cpp) only guarantees
/// the intended recipient for the P2PKH/P2SH outputs this wallet builds;
/// witness/Exodus references can be skipped and misroute to change.
fn check_omni_addr(addr: &Address, label: &str) -> Result<(), String> {
    if is_exodus(addr) { return Err(format!("{label} is the Exodus address: refused for Omni (node skips Exodus in reference selection)")); }
    if addr.is_witness() { return Err(format!("{label} is a witness address: refused for Omni Simple Send (use P2PKH/P2SH)")); }
    match addr.kind { AddressKind::P2pkh(_) | AddressKind::P2sh(_) => Ok(()), _ => Err(format!("{label} kind not recognized for Omni Simple Send")) }
}
fn check_omni_inputs(p: &Params) -> Result<(), String> {
    for u in &p.utxos {
        match kind_of(&u.spk)? {
            SpendingKind::P2pkh | SpendingKind::P2shP2wpkh => {}
            _ => return Err("Omni Simple Send inputs must be P2PKH or P2SH-P2WPKH (witness inputs refused)".into()),
        }
        if is_exodus_spk(&u.spk) { return Err("Omni input is the Exodus address: refused".into()); }
    }
    Ok(())
}
/// Mirror omnicore.cpp Class C reference fishing: candidates are
/// non-OP_RETURN, non-Exodus outputs; the reference is the last one
/// (highest vout). It must be exactly the intended recipient.
fn verify_omni_reference(tx: &Transaction, recipient: &Address) -> Result<(), String> {
    let want = recipient.script_pubkey();
    let mut last: Option<&Vec<u8>> = None;
    for o in &tx.outputs {
        if o.script_pubkey.first() == Some(&0x6a) { continue; }
        if is_exodus_spk(&o.script_pubkey) { continue; }
        last = Some(&o.script_pubkey);
    }
    if last.map(|s| s.as_slice()) != Some(want.as_slice()) {
        return Err("Omni reference verification failed: final reference output is not the intended recipient".into());
    }
    Ok(())
}

fn kind_of(spk: &[u8]) -> Result<SpendingKind, String> {
    if spk.len() == 25 && spk[0] == 0x76 && spk[1] == 0xa9 && spk[2] == 0x14 && spk[23] == 0x88 && spk[24] == 0xac {
        Ok(SpendingKind::P2pkh)
    } else if spk.len() == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87 {
        Ok(SpendingKind::P2shP2wpkh) // assumed P2SH-P2WPKH (wallet's own UTXOs)
    } else if spk.len() == 22 && spk[0] == 0x00 && spk[1] == 0x14 {
        Ok(SpendingKind::P2wpkh)
    } else if spk.len() == 34 && spk[0] == 0x51 && spk[1] == 0x20 {
        Ok(SpendingKind::P2tr)
    } else {
        Err("unsupported UTXO script_pubkey (expected P2PKH, P2SH-P2WPKH, P2WPKH or P2TR)".into())
    }
}

fn input_type(k: SpendingKind) -> InputType {
    match k { SpendingKind::P2pkh => InputType::P2pkh, SpendingKind::P2shP2wpkh => InputType::P2shP2wpkh, SpendingKind::P2wpkh => InputType::P2wpkh, SpendingKind::P2tr => InputType::P2tr }
}

fn parse_utxos(json: &str) -> Result<Vec<Utxo>, String> {
    let val = find_json_key_value_checked(json, "utxos")?.ok_or("missing required 'utxos'")?;
    if is_json_null(val) { return Err("'utxos' must be a JSON array".into()); }
    let val = val.trim_start();
    if !val.starts_with('[') { return Err("'utxos' must be a JSON array".into()); }
    // Matching ']' with string-aware skipping (checked helpers, no naive find).
    let bytes = val.as_bytes(); let mut depth = 0i32; let mut end = None; let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => { let (_, e) = parse_json_string_token(val, i).ok_or("malformed JSON string in 'utxos'")?; i = e; continue; }
            b'[' | b'{' => depth += 1,
            b']' => { depth -= 1; if depth == 0 { end = Some(i); break; } if depth < 0 { return Err("malformed 'utxos' array".into()); } }
            b'}' => { depth -= 1; if depth < 0 { return Err("malformed 'utxos' array".into()); } }
            _ => {}
        }
        i += 1;
    }
    let arr = &val[..=end.ok_or("unterminated 'utxos' array")?];
    let inner = &arr[1..arr.len() - 1];
    let mut out = Vec::new();
    if !inner.trim().is_empty() {
        // Split top-level objects, string-aware.
        let ib = inner.as_bytes(); let mut j = 0usize;
        while j < ib.len() {
            while j < ib.len() && (ib[j].is_ascii_whitespace() || ib[j] == b',') { j += 1; }
            if j >= ib.len() { break; }
            if ib[j] != b'{' { return Err("utxo entries must be JSON objects".into()); }
            let mut d = 0i32; let mut k = j;
            while k < ib.len() {
                match ib[k] {
                    b'"' => { let (_, e) = parse_json_string_token(inner, k).ok_or("malformed JSON string in utxo")?; k = e; continue; }
                    b'{' => d += 1,
                    b'}' => { d -= 1; if d == 0 { break; } }
                    _ => {}
                }
                k += 1;
            }
            if d != 0 { return Err("malformed utxo object".into()); }
            let obj = &inner[j..=k];
            let txid = json_opt_str(obj, "txid")?.ok_or("utxo missing 'txid'")?;
            let vout = json_opt_u64(obj, "vout")?.ok_or("utxo missing 'vout'")?;
            let value = json_opt_u64(obj, "value_sats")?.ok_or("utxo missing 'value_sats'")?;
            let spk_hex = json_opt_str(obj, "script_pubkey")?.ok_or("utxo missing 'script_pubkey'")?;
            if value == 0 { return Err("utxo value_sats must be > 0".into()); }
            let spk = hex::decode(spk_hex.trim()).map_err(|_| "utxo script_pubkey must be hex".to_string())?;
            let outpoint = OutPoint::from_display_hex(txid.trim(), u32::try_from(vout).map_err(|_| "vout too large")?).map_err(|e| e.to_string())?;
            out.push(Utxo { outpoint, value, spk });
            j = k + 1;
        }
    }
    if out.is_empty() { return Err("at least one UTXO is required".into()); }
    if out.len() > 100 { return Err("too many UTXOs (max 100)".into()); }
    for a in 0..out.len() { for b in 0..a { if out[a].outpoint == out[b].outpoint { return Err("duplicate UTXO outpoint".into()); } } }
    Ok(out)
}

fn parse_params(json: &str) -> Result<Params, String> {
    let net_raw = json_opt_str(json, "network")?.ok_or("missing required 'network'")?;
    let (network_name, network) = parse_network(&net_raw)?;
    let kind = json_opt_str(json, "kind")?.ok_or("missing required 'kind'")?.to_ascii_lowercase();
    if kind != "btc" && kind != "omni-simple-send" { return Err(format!("unsupported kind '{kind}' (use 'btc' or 'omni-simple-send')")); }
    let handle = u32::try_from(json_opt_u64(json, "handle")?.ok_or("missing required 'handle' (unlocked wallet session)")?).map_err(|_| "handle exceeds u32 range")?;
    let to_s = json_opt_str(json, "to")?.ok_or("missing required 'to'")?;
    let to = Address::parse(to_s.trim()).map_err(|e| format!("invalid recipient address: {e}"))?;
    check_addr(&to, network, "recipient")?;
    let change_s = json_opt_str(json, "change_address")?.or(json_opt_str(json, "change")?).ok_or("missing required 'change_address'")?;
    let change = Address::parse(change_s.trim()).map_err(|e| format!("invalid change address: {e}"))?;
    check_addr(&change, network, "change")?;
    let fee_rate = json_opt_u64(json, "fee_rate_sat_vb")?.ok_or("missing required 'fee_rate_sat_vb'")?;
    if fee_rate == 0 || fee_rate > 1000 { return Err("fee_rate_sat_vb must be in 1..=1000".into()); }
    let amount_sats = json_opt_u64(json, "amount_sats")?.unwrap_or(0);
    let property_id = u32::try_from(json_opt_u64(json, "property_id")?.unwrap_or(0)).map_err(|_| "property_id exceeds u32 range")?;
    let omni_amount = json_opt_u64(json, "amount")?.unwrap_or(0);
    if kind == "omni-simple-send" { check_omni_addr(&to, "recipient")?; check_omni_addr(&change, "change")?; }
    if kind == "btc" {
        if amount_sats == 0 { return Err("amount_sats must be > 0 for BTC send".into()); }
        let dust = get_dust_threshold(&to.script_pubkey(), DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);
        if amount_sats < dust { return Err(format!("amount {amount_sats} sat is dust (below {dust} sat): refused")); }
    } else {
        if property_id == 0 { return Err("property_id must be >= 1 for Omni Simple Send".into()); }
        if omni_amount == 0 { return Err("amount must be > 0 for Omni Simple Send".into()); }
    }
    Ok(Params { network_name, network, kind, handle, to, change, amount_sats, property_id, omni_amount, fee_rate, confirm_high_fee: json_opt_bool(json, "confirm_high_fee")?.unwrap_or(false), utxos: parse_utxos(json)? })
}

fn derive_secret(seed: &[u8; 32], network: Network) -> Result<SecretKey, String> {
    let mut pre = Vec::with_capacity(32 + 32);
    pre.extend_from_slice(b"Mastercoin:SignetSendKey:v1:");
    pre.extend_from_slice(seed);
    let mut key = sha256(&pre);
    zeroize_bytes(&mut pre);
    let sk = SecretKey::from_bytes(key, network);
    zeroize_bytes(&mut key);
    sk
}

fn derived_spk(sk: &SecretKey, kind: SpendingKind) -> Vec<u8> {
    match kind {
        SpendingKind::P2pkh => p2pkh_script_pubkey(&hash160(&sk.sec1_pubkey_bytes())),
        SpendingKind::P2shP2wpkh => { let r = p2sh_p2wpkh_redeem_script(&hash160(&sk.compressed_pubkey())); p2sh_script_pubkey(&hash160(&r)) }
        SpendingKind::P2wpkh => p2wpkh_script_pubkey(&hash160(&sk.compressed_pubkey())),
        SpendingKind::P2tr => p2tr_script_pubkey(&sk.taproot_output_xonly()),
    }
}

fn session_seed(handle: u32) -> Result<[u8; 32], String> {
    let guard = sessions().lock().map_err(|_| "session lock poisoned".to_string())?;
    let sess = guard.get(&handle).ok_or("invalid or locked wallet handle: unlock the wallet first")?;
    Ok(*sess.root_seed.as_bytes())
}

fn check_fee(fee: u64, p: &Params) -> Result<(), String> {
    if fee > MAX_FEE_SATS && !p.confirm_high_fee {
        return Err(format!("fee {fee} sats exceeds {MAX_FEE_SATS} sats: refused unless confirm_high_fee=true"));
    }
    Ok(())
}

fn build_btc(p: &Params, secret: Option<&SecretKey>) -> Result<(Transaction, u64, u64, usize), String> {
    let total: u64 = p.utxos.iter().try_fold(0u64, |a, u| a.checked_add(u.value)).ok_or("input overflow")?;
    let mut types = Vec::new();
    for u in &p.utxos { types.push(input_type(kind_of(&u.spk)?)); }
    let out_sizes = vec![output_size_for_script(p.to.script_pubkey().len()), output_size_for_script(p.change.script_pubkey().len())];
    let vsize = estimate_vsize(&types, &out_sizes).map_err(|e| e.to_string())?;
    let fee = fee_sats(vsize, p.fee_rate);
    check_fee(fee, p)?;
    if total < p.amount_sats.saturating_add(fee) { return Err(format!("insufficient funds: have {total} sats, need {} + fee {fee}", p.amount_sats)); }
    let mut change = total - p.amount_sats - fee;
    let mut outputs = vec![TxOut { value: p.amount_sats, script_pubkey: p.to.script_pubkey() }];
    let mut actual_fee = fee;
    if change >= DUST { outputs.push(TxOut { value: change, script_pubkey: p.change.script_pubkey() }); }
    else { actual_fee = total - p.amount_sats; change = 0; check_fee(actual_fee, p)?; }
    let mut tx = Transaction { version: 2, inputs: p.utxos.iter().map(|u| TxIn { previous_output: u.outpoint.clone(), script_sig: vec![], sequence: DEFAULT_SEQUENCE, witness: vec![] }).collect(), outputs, lock_time: 0 };
    if let Some(sk) = secret {
        let prevouts: Vec<mastercoin_tx::PrevOut> = p.utxos.iter().map(|u| mastercoin_tx::PrevOut { value_sats: u.value, script_pubkey: u.spk.clone() }).collect();
        for (i, u) in p.utxos.iter().enumerate() {
            match kind_of(&u.spk)? {
                SpendingKind::P2pkh => mastercoin_tx::sign_p2pkh_input(&mut tx, i, sk)?,
                SpendingKind::P2shP2wpkh => mastercoin_tx::sign_p2sh_p2wpkh_input(&mut tx, i, u.value, sk)?,
                SpendingKind::P2wpkh => mastercoin_tx::sign_p2wpkh_input(&mut tx, i, u.value, sk)?,
                SpendingKind::P2tr => mastercoin_tx::sign_p2tr_keypath_input(&mut tx, i, &prevouts, sk)?,
            }
        }
    }
    Ok((tx, actual_fee, change, vsize))
}

fn to_inputs(p: &Params, secret: Option<SecretKey>) -> Result<Vec<UtxoInput>, String> {
    p.utxos.iter().map(|u| Ok(UtxoInput { outpoint: u.outpoint.clone(), value_sats: u.value, kind: kind_of(&u.spk)?, secret_key: secret.clone() })).collect()
}

fn summary(p: &Params, fee: u64, change: u64) -> String {
    if p.kind == "btc" { format!("Send {} sats BTC to {} on {} (fee {} sats, change {} sats)", p.amount_sats, p.to.encode(), p.network_name, fee, change) }
    else { format!("Omni Simple Send property {} amount {} to {} on {} (fee {} sats, change {} sats)", p.property_id, p.omni_amount, p.to.encode(), p.network_name, fee, change) }
}

pub fn signet_build_send_impl(params_json: &str) -> Result<String, String> {
    let p = parse_params(params_json)?;
    let _ = session_seed(p.handle)?; // must be unlocked, but build stays unsigned
    if p.kind == "btc" {
        let (tx, fee, change, vsize) = build_btc(&p, None)?;
        Ok(format!(r#"{{"ok":true,"network":"{}","kind":"btc","unsigned_tx_hex":"{}","txid":"{}","fee_sats":{},"change_sats":{},"vsize":{},"summary":"{}","experimental":true,"warning":"Signet/regtest only, experimental, not audited, no real funds"}}"#, p.network_name, hex::encode(&tx.serialize()), tx.txid_hex(), fee, change, vsize, json_escape(&summary(&p, fee, change))))
    } else {
        check_omni_inputs(&p)?;
        let built = build_simple_send(&BuildSimpleSendRequest { property_id: p.property_id, amount: p.omni_amount, recipient: p.to.clone(), sender_inputs: to_inputs(&p, None)?, fee_inputs: vec![], change_address: p.change.clone(), fee_rate_sat_vb: p.fee_rate, min_relay_fee_sat_kvb: BuildSimpleSendRequest::default_min_relay_fee(), reference_amount_sats: None })?;
        check_fee(built.fee_sats, &p)?;
        verify_omni_reference(&built.tx, &p.to)?;
        Ok(format!(r#"{{"ok":true,"network":"{}","kind":"omni-simple-send","unsigned_tx_hex":"{}","txid":"{}","fee_sats":{},"change_sats":{},"reference_sats":{},"summary":"{}","experimental":true,"warning":"Signet/regtest only, experimental, not audited, no real funds"}}"#, p.network_name, hex::encode(&built.tx.serialize()), built.tx.txid_hex(), built.fee_sats, built.change_sats, built.reference_sats, json_escape(&summary(&p, built.fee_sats, built.change_sats))))
    }
}

pub fn signet_sign_send_impl(params_json: &str) -> Result<String, String> {
    let p = parse_params(params_json)?;
    let mut seed = session_seed(p.handle)?;
    let sk = derive_secret(&seed, p.network)?;
    zeroize_bytes(&mut seed);
    // Every UTXO must belong to the wallet key, otherwise refuse to sign.
    for u in &p.utxos {
        let k = kind_of(&u.spk)?;
        if derived_spk(&sk, k) != u.spk { return Err("UTXO script_pubkey does not match the unlocked wallet key: refused to sign foreign UTXO".into()); }
    }
    if p.kind == "btc" {
        let (tx, fee, change, _) = build_btc(&p, Some(&sk))?;
        if tx.inputs.iter().any(|i| i.script_sig.is_empty() && i.witness.is_empty()) { return Err("signature verification failed: unsigned input remains".into()); }
        let raw = tx.serialize();
        let parsed = Transaction::deserialize(&raw).map_err(|e| e.to_string())?;
        Ok(format!(r#"{{"ok":true,"network":"{}","kind":"btc","signed_tx_hex":"{}","txid":"{}","fee_sats":{},"change_sats":{},"signed":true,"summary":"{}","experimental":true,"warning":"Signet/regtest only, experimental, not audited, no real funds. Never auto-broadcast."}}"#, p.network_name, hex::encode(&raw), parsed.txid_hex(), fee, change, json_escape(&summary(&p, fee, change))))
    } else {
        check_omni_inputs(&p)?;
        let built = build_simple_send(&BuildSimpleSendRequest { property_id: p.property_id, amount: p.omni_amount, recipient: p.to.clone(), sender_inputs: to_inputs(&p, Some(sk))?, fee_inputs: vec![], change_address: p.change.clone(), fee_rate_sat_vb: p.fee_rate, min_relay_fee_sat_kvb: BuildSimpleSendRequest::default_min_relay_fee(), reference_amount_sats: None })?;
        check_fee(built.fee_sats, &p)?;
        verify_omni_reference(&built.tx, &p.to)?;
        if !built.signed { return Err("signature verification failed: transaction not fully signed".into()); }
        Ok(format!(r#"{{"ok":true,"network":"{}","kind":"omni-simple-send","signed_tx_hex":"{}","txid":"{}","fee_sats":{},"change_sats":{},"signed":true,"summary":"{}","experimental":true,"warning":"Signet/regtest only, experimental, not audited, no real funds. Never auto-broadcast."}}"#, p.network_name, hex::encode(&built.tx.serialize()), built.tx.txid_hex(), built.fee_sats, built.change_sats, json_escape(&summary(&p, built.fee_sats, built.change_sats))))
    }
}

/// Test helper: wallet P2WPKH address + UTXO json for a session seed.
#[cfg(test)]
fn test_params(handle: u32, network: &str, kind: &str, extra: &str, value: u64) -> String {
    // Re-derive the wallet's P2WPKH script so the UTXO belongs to the key.
    let seed = session_seed(handle).unwrap();
    let net = if network == "regtest" { Network::Regtest } else { Network::Testnet };
    let sk = derive_secret(&seed, net).unwrap();
    let addr = if kind == "omni-simple-send" { Address::p2pkh_from_pubkey(&sk.compressed_pubkey(), net) } else { Address::p2wpkh_from_pubkey(&sk.compressed_pubkey(), net) };
    let spk = hex::encode(&addr.script_pubkey());
    let to = addr.encode();
    format!(r#"{{"network":"{network}","kind":"{kind}","handle":{handle},"to":"{to}","change_address":"{to}","fee_rate_sat_vb":1,"utxos":[{{"txid":"{}","vout":0,"value_sats":{value},"script_pubkey":"{spk}"}}]{extra}}}"#, "11".repeat(32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{wallet_create_impl, wallet_lock_impl};

    fn make_wallet() -> u32 {
        let req = format!(r#"{{"passphrase":"strong-browser-pass","entropy_hex":"{}","salt_hex":"{}","kdf_rounds":1000}}"#, "42".repeat(32), "11".repeat(16));
        let out = wallet_create_impl(&req).unwrap();
        crate::json_u64(&out, "handle").unwrap() as u32
    }

    #[test]
    fn build_sign_btc_and_omni_ok() {
        let h = make_wallet();
        let b = signet_build_send_impl(&test_params(h, "signet", "btc", r#","amount_sats":5000"#, 100_000)).unwrap();
        assert!(b.contains("\"unsigned_tx_hex\""), "{b}");
        let s = signet_sign_send_impl(&test_params(h, "signet", "btc", r#","amount_sats":5000"#, 100_000)).unwrap();
        assert!(s.contains("\"signed\":true") && !s.contains("\"verified\":true"), "{s}");
        let o = signet_sign_send_impl(&test_params(h, "regtest", "omni-simple-send", r#","property_id":2,"amount":1000"#, 100_000)).unwrap();
        assert!(o.contains("\"signed\":true") && !o.contains("\"verified\":true"), "{o}");
        let _ = wallet_lock_impl(h);
    }

    #[test]
    fn refusals() {
        let h = make_wallet();
        // mainnet network
        assert!(signet_build_send_impl(&test_params(h, "signet", "btc", r#","amount_sats":5000"#, 100_000).replace("\"signet\"", "\"mainnet\"")).is_err());
        // mainnet address (bc1 BIP-173 vector)
        let p = test_params(h, "signet", "btc", r#","amount_sats":5000"#, 100_000);
        // replace recipient with mainnet address via direct param check
        let bad = p.replacen(&crate::json_str(&p, "to").unwrap(), "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", 1);
        assert!(signet_build_send_impl(&bad).is_err(), "mainnet addr must refuse");
        // insufficient funds
        assert!(signet_build_send_impl(&test_params(h, "signet", "btc", r#","amount_sats":99999999"#, 100_000)).is_err());
        // dust
        assert!(signet_build_send_impl(&test_params(h, "signet", "btc", r#","amount_sats":100"#, 100_000)).is_err());
        // bad fee rate
        let badfee = test_params(h, "signet", "btc", r#","amount_sats":5000"#, 100_000).replace("\"fee_rate_sat_vb\":1", "\"fee_rate_sat_vb\":0");
        assert!(signet_build_send_impl(&badfee).is_err());
        // high fee without confirm: huge fee_rate within cap but fee>100k needs many inputs; use fee_rate 1000 on 100k utxo -> insufficient/high-fee path errs
        let high = test_params(h, "signet", "btc", r#","amount_sats":5000"#, 100_000).replace("\"fee_rate_sat_vb\":1", "\"fee_rate_sat_vb\":1000");
        assert!(signet_build_send_impl(&high).is_err());
        // locked handle (params captured before lock, since test_params needs the seed)
        let locked_params = test_params(h, "signet", "btc", r#","amount_sats":5000"#, 100_000);
        let _ = wallet_lock_impl(h);
        assert!(signet_sign_send_impl(&locked_params).is_err());
    }

    #[test]
    fn omni_witness_exodus_and_network_negatives() {
        let h = make_wallet();
        // witness recipient for Omni refused (BTC keeps witness support)
        let omni = test_params(h, "regtest", "omni-simple-send", r#","property_id":2,"amount":1000"#, 100_000);
        let seed = session_seed(h).unwrap();
        let sk = derive_secret(&seed, Network::Regtest).unwrap();
        let wit = Address::p2wpkh_from_pubkey(&sk.compressed_pubkey(), Network::Regtest).encode();
        let bad_wit = omni.replacen(&crate::json_str(&omni, "to").unwrap(), &wit, 1);
        assert!(signet_build_send_impl(&bad_wit).is_err(), "witness Omni recipient must refuse");
        // Exodus (testnet) recipient refused
        let bad_exo = omni.replacen(&crate::json_str(&omni, "to").unwrap(), "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv", 1);
        assert!(signet_build_send_impl(&bad_exo).is_err(), "Exodus Omni recipient must refuse");
        // regtest bcrt vs signet tb bech32 mismatch, both directions
        let btc_rt = test_params(h, "regtest", "btc", r#","amount_sats":5000"#, 100_000);
        let tb = Address::p2wpkh_from_pubkey(&sk.compressed_pubkey(), Network::Testnet).encode();
        assert!(signet_build_send_impl(&btc_rt.replacen(&crate::json_str(&btc_rt, "to").unwrap(), &tb, 1)).is_err(), "tb1 on regtest must refuse");
        let btc_tb = test_params(h, "signet", "btc", r#","amount_sats":5000"#, 100_000);
        let bcrt = Address::p2wpkh_from_pubkey(&sk.compressed_pubkey(), Network::Regtest).encode();
        assert!(signet_build_send_impl(&btc_tb.replacen(&crate::json_str(&btc_tb, "to").unwrap(), &bcrt, 1)).is_err(), "bcrt1 on signet must refuse");
        // checked u32 overflow + malformed utxos shape
        assert!(signet_build_send_impl(&btc_tb.replace(&format!("\"handle\":{h}"), "\"handle\":4294967296")).is_err(), "handle overflow must refuse");
        assert!(signet_build_send_impl(&btc_tb.replace("\"utxos\":[", "\"utxos\":{\"x\":[")).is_err(), "non-array utxos must refuse");
        let _ = wallet_lock_impl(h);
    }
}
