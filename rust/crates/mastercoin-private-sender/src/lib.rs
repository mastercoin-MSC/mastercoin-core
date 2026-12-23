//! Offline private-transfer sender for Mastercoin (issue 751).
//!
//! Builds Shield / Transfer / Unshield `PrivateTransfer`s with the
//! frozen Plonky3 prover (`mastercoin-stark`, AIR untouched), encodes
//! them with the consensus wire format (`mastercoin-consensus-ffi`),
//! and carries the wire in 520-byte chunks as the second-to-last
//! witness item of consecutive P2WSH inputs whose witnessScript is
//! `OP_DROP <pk> OP_CHECKSIG` — exactly the carrier
//! `src/omnicore/privatetransfer.cpp` extracts. Output is a raw
//! transaction hex; this crate has no networking and never broadcasts.
//! Mainnet is refused (PRIVATE_TRANSFER stays off there).
#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use mastercoin_ledger_core::{
    shield_signing_bytes, LedgerNetwork, PrivateDeltaMode, PrivateTransfer, ShieldAuth,
};
use mastercoin_stark::digest::StarkDigest;
use mastercoin_stark::poseidon2::derive_secret_key;
use mastercoin_stark::{
    decode_private_address_for, encode_private_address, keypair_from_seed,
    prove_private_transfer, InputNoteWitness, NoteTree, OutputNoteWitness, TransferWitness,
};
use mastercoin_tx::{bip143_p2wsh_sighash, SecretKey};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::script::p2wsh_script_pubkey;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut};
use mastercoin_wire::{hex, Address, Network};

pub const CHUNK_BYTES: usize = 520; // MAX_SCRIPT_ELEMENT_SIZE (consensus)
pub const ASSET_MSC: u32 = 1; // Property ID 1 is MSC (Mastercoin)

pub type SResult<T> = Result<T, String>;

// --- OS randomness (same std-only idiom as mastercoin-shielded) ---
#[cfg(windows)]
pub fn fill_os_random(buf: &mut [u8]) {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(h: *mut core::ffi::c_void, p: *mut u8, n: u32, f: u32) -> i32;
    }
    if buf.is_empty() { return; }
    let status = unsafe { BCryptGenRandom(core::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32, 0x2) };
    assert!(status >= 0, "BCryptGenRandom failed");
}
#[cfg(not(windows))]
pub fn fill_os_random(buf: &mut [u8]) {
    use std::io::Read;
    if buf.is_empty() { return; }
    fs::File::open("/dev/urandom").expect("/dev/urandom").read_exact(buf).expect("read /dev/urandom");
}

fn random_digest(network: LedgerNetwork) -> StarkDigest {
    let mut seed = [0u8; 32];
    fill_os_random(&mut seed);
    derive_secret_key(network, &seed)
}

pub fn parse_network(s: &str) -> SResult<LedgerNetwork> {
    match s.to_ascii_lowercase().as_str() {
        "signet" => Ok(LedgerNetwork::Signet),
        "regtest" => Ok(LedgerNetwork::Regtest),
        "test" | "testnet" => Ok(LedgerNetwork::Testnet),
        "main" | "mainnet" => Err("mainnet refused: PRIVATE_TRANSFER is off on mainnet".into()),
        other => Err(format!("unknown network {other}")),
    }
}
pub fn network_name(n: LedgerNetwork) -> &'static str {
    match n { LedgerNetwork::Mainnet => "mainnet", LedgerNetwork::Testnet => "testnet",
              LedgerNetwork::Signet => "signet", LedgerNetwork::Regtest => "regtest" }
}
fn wire_network(n: LedgerNetwork) -> Network {
    // mastercoin-wire folds signet onto testnet params (tb HRP, 0x6f).
    match n { LedgerNetwork::Regtest => Network::Regtest,
              LedgerNetwork::Mainnet => Network::Mainnet, _ => Network::Testnet }
}

// Minimal BIP-173 bech32 encoder for the carrier P2WSH address.
fn bech32_p2wsh_address(network: LedgerNetwork, program: &[u8; 32]) -> String {
    const CS: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let hrp = wire_network(network).bech32_hrp();
    let mut data: Vec<u32> = vec![0];
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in program { acc = (acc << 8) | u32::from(*b); bits += 8;
        while bits >= 5 { bits -= 5; data.push((acc >> bits) & 31); } }
    if bits > 0 { data.push((acc << (5 - bits)) & 31); }
    let mut values: Vec<u32> = hrp.bytes().map(|b| u32::from(b >> 5)).collect();
    values.push(0); values.extend(hrp.bytes().map(|b| u32::from(b & 31)));
    values.extend_from_slice(&data); values.extend_from_slice(&[0; 6]);
    let pm = values.iter().fold(1u32, |chk, v| {
        let top = chk >> 25; let mut c = ((chk & 0x1ff_ffff) << 5) ^ v;
        for (i, g) in [0x3b6a_57b2u32, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3].iter().enumerate() {
            if (top >> i) & 1 == 1 { c ^= g; } } c }) ^ 1;
    let mut out = format!("{hrp}1");
    for d in data.iter() { out.push(CS[*d as usize] as char); }
    for i in 0..6 { out.push(CS[((pm >> (5 * (5 - i))) & 31) as usize] as char); }
    out
}

#[derive(Clone, Debug)]
pub struct Note { pub asset: u32, pub amount: u64, pub salt: StarkDigest, pub leaf: usize, pub spent: bool }

#[derive(Clone)]
pub struct Wallet {
    pub network: LedgerNetwork,
    seed: [u8; 32],
    pub shield_nonce: u64,
    pub leaves: Vec<[u8; 32]>,
    pub notes: Vec<Note>,
}

impl Wallet {
    pub fn generate(network: LedgerNetwork) -> Wallet {
        let mut seed = [0u8; 32]; fill_os_random(&mut seed);
        Wallet { network, seed, shield_nonce: 0, leaves: Vec::new(), notes: Vec::new() }
    }
    pub fn stark_keypair(&self) -> (StarkDigest, StarkDigest) { keypair_from_seed(self.network, &self.seed) }
    pub fn private_address(&self) -> String { encode_private_address(self.network, &self.stark_keypair().1) }
    /// BTC key authorizing Shield (its P2PKH address holds the MSC
    /// tally) and signing every carrier input. Derived from the seed.
    pub fn btc_key(&self) -> SResult<SecretKey> {
        for counter in 0u8..=255 {
            let mut pre = Vec::with_capacity(53);
            pre.extend_from_slice(b"MCPT-SENDER-v1/btc"); pre.extend_from_slice(&self.seed); pre.push(counter);
            if let Ok(k) = SecretKey::from_bytes(sha256(&pre), wire_network(self.network)) { return Ok(k); }
        }
        Err("could not derive a valid BTC key".into())
    }
    pub fn shield_address(&self) -> SResult<String> {
        Ok(Address::p2pkh_from_pubkey(&self.btc_key()?.compressed_pubkey(), wire_network(self.network)).encode())
    }
    pub fn carrier_script(&self) -> SResult<Vec<u8>> { Ok(carrier_witness_script(&self.btc_key()?.compressed_pubkey())) }
    pub fn carrier_address(&self) -> SResult<String> {
        Ok(bech32_p2wsh_address(self.network, &sha256(&self.carrier_script()?)))
    }
    pub fn tree(&self) -> NoteTree {
        let mut t = NoteTree::new(self.network);
        for l in &self.leaves { if let Ok(d) = StarkDigest::from_bytes(l) { t.push(d); } }
        t
    }
    pub fn save(&self, path: &Path) -> SResult<()> {
        let mut s = String::new();
        s.push_str("version=1\n");
        s.push_str(&format!("network={}\nseed={}\nshield_nonce={}\n", self.network.tag_byte(), hex::encode(&self.seed), self.shield_nonce));
        for l in &self.leaves { s.push_str(&format!("leaf={}\n", hex::encode(l))); }
        for n in &self.notes {
            s.push_str(&format!("note={},{},{},{},{}\n", n.asset, n.amount, hex::encode(&n.salt.to_bytes()), n.leaf, n.spent as u8));
        }
        write_secret_file(path, s.as_bytes())
    }
    pub fn load(path: &Path) -> SResult<Wallet> {
        let text = fs::read_to_string(path).map_err(|e| format!("read wallet: {e}"))?;
        let (mut network, mut seed, mut nonce) = (None, None, 0u64);
        let (mut leaves, mut notes) = (Vec::new(), Vec::new());
        for line in text.lines() {
            let (k, v) = line.split_once('=').ok_or("corrupt wallet line")?;
            match k {
                "version" => if v != "1" { return Err("unsupported wallet version".into()); },
                "network" => network = LedgerNetwork::from_tag_byte(v.parse().map_err(|_| "bad network")?),
                "seed" => { let b = hex::decode(v).map_err(|_| "bad seed")?; seed = Some(<[u8; 32]>::try_from(&b[..]).map_err(|_| "bad seed")?); }
                "shield_nonce" => nonce = v.parse().map_err(|_| "bad nonce")?,
                "leaf" => { let b = hex::decode(v).map_err(|_| "bad leaf")?; leaves.push(<[u8; 32]>::try_from(&b[..]).map_err(|_| "bad leaf")?); }
                "note" => { let p: Vec<&str> = v.split(',').collect();
                    if p.len() != 5 { return Err("bad note".into()); }
                    let sb = hex::decode(p[2]).map_err(|_| "bad salt")?;
                    notes.push(Note { asset: p[0].parse().map_err(|_| "bad note")?,
                        amount: p[1].parse().map_err(|_| "bad note")?,
                        salt: StarkDigest::from_bytes(&<[u8; 32]>::try_from(&sb[..]).map_err(|_| "bad salt")?).map_err(|_| "non-canonical salt")?,
                        leaf: p[3].parse().map_err(|_| "bad note")?, spent: p[4] == "1" }); }
                _ => return Err(format!("unknown wallet key {k}")),
            }
        }
        Ok(Wallet { network: network.ok_or("wallet missing network")?, seed: seed.ok_or("wallet missing seed")?,
                    shield_nonce: nonce, leaves, notes })
    }
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> SResult<()> {
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600)
            .open(path).map_err(|e| format!("write {}: {e}", path.display()))?;
        use std::io::Write; f.write_all(bytes).map_err(|e| e.to_string())?; return Ok(()); }
    #[cfg(not(unix))] { fs::write(path, bytes).map_err(|e| format!("write {}: {e}", path.display())) }
}

pub fn carrier_witness_script(pubkey33: &[u8; 33]) -> Vec<u8> {
    let mut s = vec![0x75, 33]; s.extend_from_slice(pubkey33); s.push(0xac); s
}

pub struct Prepared {
    pub pt: PrivateTransfer,
    spent: Vec<usize>,
    own_notes: Vec<(u64, StarkDigest)>, // (amount, salt) in output order subset owned by wallet
    pub recipient_amount: u64,
    pub recipient_salt: Option<StarkDigest>,
    shield: bool,
}

impl Wallet {
    fn select(&self, asset: u32, need: u64) -> SResult<Vec<usize>> {
        let mut picked = Vec::new(); let mut total = 0u64;
        for (i, n) in self.notes.iter().enumerate() {
            if !n.spent && n.asset == asset && n.amount > 0 { picked.push(i); total += n.amount; if total >= need { break; } }
            if picked.len() == 2 { break; }
        }
        if total < need { return Err(format!("insufficient private balance for asset {asset}: have {total}, need {need}")); }
        Ok(picked)
    }
    fn prepare(&self, mode: PrivateDeltaMode, asset: u32, amount: u64,
               to_pk: Option<StarkDigest>, unshield_to: Option<[u8; 33]>) -> SResult<Prepared> {
        if self.network == LedgerNetwork::Mainnet { return Err("mainnet refused".into()); }
        if amount == 0 { return Err("amount must be positive".into()); }
        let net = self.network;
        let (sk, my_pk) = self.stark_keypair();
        let tree = self.tree();
        let root = tree.root().to_bytes();
        let dummy = |w: &Wallet| InputNoteWitness::dummy(random_digest(w.network), random_digest(w.network));
        let (inputs, spent, in_total): ([InputNoteWitness; 2], Vec<usize>, u64) = match mode {
            PrivateDeltaMode::Shield => ([dummy(self), dummy(self)], Vec::new(), 0),
            _ => { let idx = self.select(asset, amount)?;
                let mut ins = Vec::new(); let mut tot = 0u64;
                for &i in &idx { let n = &self.notes[i]; tot += n.amount;
                    let (bits, sibs) = tree.path(n.leaf);
                    ins.push(InputNoteWitness { is_dummy: false, amount: n.amount, secret_key: sk, salt: n.salt, path_bits: bits, siblings: sibs }); }
                while ins.len() < 2 { ins.push(dummy(self)); }
                ([ins[0].clone(), ins[1].clone()], idx, tot) }
        };
        let salt0 = random_digest(net); let salt1 = random_digest(net);
        let (outputs, own, recipient_salt, bound, delta): ([OutputNoteWitness; 2], Vec<(u64, StarkDigest)>, Option<StarkDigest>, Option<[u8; 33]>, u64) = match mode {
            PrivateDeltaMode::Shield => {
                let pk = to_pk.unwrap_or(my_pk); let mine = pk == my_pk;
                ([OutputNoteWitness { amount, pk_hash: pk, salt: salt0 },
                  OutputNoteWitness { amount: 0, pk_hash: my_pk, salt: salt1 }],
                 if mine { vec![(amount, salt0), (0, salt1)] } else { vec![(0, salt1)] },
                 if mine { None } else { Some(salt0) },
                 Some(self.btc_key()?.compressed_pubkey()), amount) }
            PrivateDeltaMode::Transfer => {
                let pk = to_pk.ok_or("transfer needs a recipient")?; let mine = pk == my_pk;
                let change = in_total - amount;
                ([OutputNoteWitness { amount, pk_hash: pk, salt: salt0 },
                  OutputNoteWitness { amount: change, pk_hash: my_pk, salt: salt1 }],
                 if mine { vec![(amount, salt0), (change, salt1)] } else { vec![(change, salt1)] },
                 if mine { None } else { Some(salt0) }, None, 0) }
            PrivateDeltaMode::Unshield => {
                let change = in_total - amount;
                ([OutputNoteWitness { amount: change, pk_hash: my_pk, salt: salt0 },
                  OutputNoteWitness { amount: 0, pk_hash: my_pk, salt: salt1 }],
                 vec![(change, salt0), (0, salt1)], None,
                 Some(unshield_to.ok_or("unshield needs a bound account pubkey")?), amount) }
        };
        let witness = TransferWitness { inputs, outputs };
        let (stmt, proof) = prove_private_transfer(net, asset, mode, delta, bound, root, &witness)
            .map_err(|e| format!("proving failed: {e:?}"))?;
        let shield_auth = if mode == PrivateDeltaMode::Shield {
            let key = self.btc_key()?; let from = key.compressed_pubkey();
            let msg = shield_signing_bytes(net, &from, asset, delta, self.shield_nonce, &stmt.new_commitments);
            let der = key.sign_ecdsa_der(&sha256(&msg));
            Some(ShieldAuth { from, nonce: self.shield_nonce, signature: der_to_compact(&der)? })
        } else { None };
        Ok(Prepared { pt: PrivateTransfer { statement: stmt, shield_auth, stark_proof: proof, encrypted_memos: Vec::new() },
                      spent, own_notes: own, recipient_amount: amount, recipient_salt, shield: mode == PrivateDeltaMode::Shield })
    }
    pub fn prepare_shield(&self, asset: u32, amount: u64, to: Option<StarkDigest>) -> SResult<Prepared> {
        self.prepare(PrivateDeltaMode::Shield, asset, amount, to, None)
    }
    pub fn prepare_transfer(&self, asset: u32, amount: u64, to: StarkDigest) -> SResult<Prepared> {
        self.prepare(PrivateDeltaMode::Transfer, asset, amount, Some(to), None)
    }
    pub fn prepare_unshield(&self, asset: u32, amount: u64, to: [u8; 33]) -> SResult<Prepared> {
        self.prepare(PrivateDeltaMode::Unshield, asset, amount, None, Some(to))
    }
    /// Advance wallet state for a prepared transfer. Call only when
    /// the built transaction will be submitted; there is no reorg
    /// tracking in this first sender.
    pub fn apply_prepared(&mut self, p: &Prepared) {
        for &i in &p.spent { self.notes[i].spent = true; }
        let first_leaf = self.leaves.len();
        for cm in &p.pt.statement.new_commitments { self.leaves.push(*cm); }
        // own_notes are in output order, but only for outputs owned by
        // this wallet; recover their leaf indices from output position.
        let cms = p.pt.statement.new_commitments;
        let mut own_iter = p.own_notes.iter();
        let tree_note = |w: &Wallet, cm: &[u8; 32]| p.own_notes.iter().any(|(amt, salt)| {
            OutputNoteWitness { amount: *amt, pk_hash: w.stark_keypair().1, salt: *salt }.commitment(w.network, p.pt.statement.asset).to_bytes() == *cm
        });
        for (j, cm) in cms.iter().enumerate() {
            if tree_note(self, cm) { if let Some((amt, salt)) = own_iter.next() {
                let asset = p.pt.statement.asset;
                // Amount/salt order follows own_notes construction above.
                self.notes.push(Note { asset, amount: *amt, salt: *salt, leaf: first_leaf + j, spent: false });
            } }
        }
        if p.shield { self.shield_nonce += 1; }
    }
    pub fn packet(&self, p: &Prepared) -> SResult<String> {
        let salt = p.recipient_salt.ok_or("no recipient note to export")?;
        let mut s = String::new();
        s.push_str("version=1\n");
        s.push_str(&format!("network={}\nasset={}\namount={}\nsalt={}\ncommitment={}\n",
            self.network.tag_byte(), p.pt.statement.asset, p.recipient_amount,
            hex::encode(&salt.to_bytes()), hex::encode(&p.pt.statement.new_commitments[0])));
        for l in &self.leaves { s.push_str(&format!("leaf={}\n", hex::encode(l))); }
        for cm in &p.pt.statement.new_commitments { s.push_str(&format!("leaf={}\n", hex::encode(cm))); }
        Ok(s)
    }
    pub fn import_packet(&mut self, text: &str) -> SResult<()> {
        let (mut asset, mut amount, mut salt_cm) = (None, None, None);
        let mut leaves: Vec<[u8; 32]> = Vec::new(); let mut salt = None;
        for line in text.lines() {
            let (k, v) = line.split_once('=').ok_or("corrupt packet")?;
            match k {
                "network" => if v.parse::<u8>().map_err(|_| "bad packet")? != self.network.tag_byte() { return Err("packet is for another network".into()); },
                "asset" => asset = Some(v.parse().map_err(|_| "bad packet")?),
                "amount" => amount = Some(v.parse().map_err(|_| "bad packet")?),
                "salt" => { let b = hex::decode(v).map_err(|_| "bad packet")?;
                    salt = Some(StarkDigest::from_bytes(&<[u8; 32]>::try_from(&b[..]).map_err(|_| "bad packet")?).map_err(|_| "non-canonical salt")?); }
                "commitment" => { let b = hex::decode(v).map_err(|_| "bad packet")?; salt_cm = Some(<[u8; 32]>::try_from(&b[..]).map_err(|_| "bad packet")?); }
                "leaf" => { let b = hex::decode(v).map_err(|_| "bad packet")?; leaves.push(<[u8; 32]>::try_from(&b[..]).map_err(|_| "bad packet")?); }
                "version" => {}
                _ => return Err("unknown packet key".into()),
            }
        }
        let (asset, amount, salt, cm) = (asset.ok_or("packet")?, amount.ok_or("packet")?, salt.ok_or("packet")?, salt_cm.ok_or("packet")?);
        let check = OutputNoteWitness { amount, pk_hash: self.stark_keypair().1, salt }.commitment(self.network, asset).to_bytes();
        if check != cm { return Err("packet does not open to this wallet's key".into()); }
        if leaves.len() < self.leaves.len() || leaves[..self.leaves.len()] != self.leaves[..] {
            return Err("packet note tree does not extend this wallet's tree".into());
        }
        let leaf = leaves.iter().position(|l| l == &cm).ok_or("commitment not in packet tree")?;
        self.leaves = leaves;
        self.notes.push(Note { asset, amount, salt, leaf, spent: false });
        Ok(())
    }
}

fn der_to_compact(der: &[u8]) -> SResult<[u8; 64]> {
    let mut out = [0u8; 64];
    if der.len() < 8 || der[0] != 0x30 { return Err("bad DER".into()); }
    let mut pos = 2usize;
    for i in 0..2 {
        if der.get(pos) != Some(&0x02) { return Err("bad DER".into()); }
        let len = *der.get(pos + 1).ok_or("bad DER")? as usize;
        let body = der.get(pos + 2..pos + 2 + len).ok_or("bad DER")?;
        let body = if body.len() == 33 && body[0] == 0 { &body[1..] } else { body };
        if body.len() > 32 { return Err("bad DER".into()); }
        out[i * 32 + (32 - body.len())..i * 32 + 32].copy_from_slice(body);
        pos += 2 + len;
    }
    Ok(out)
}

pub fn wire_of(network: LedgerNetwork, pt: &PrivateTransfer) -> Vec<u8> {
    mastercoin_consensus_ffi::wire::encode(network, pt)
}
pub fn chunks_needed(wire_len: usize) -> usize { wire_len.div_ceil(CHUNK_BYTES) }

#[derive(Clone, Debug)]
pub struct CarrierUtxo { pub outpoint: OutPoint, pub sats: u64 }
pub fn parse_utxo(s: &str) -> SResult<CarrierUtxo> {
    let p: Vec<&str> = s.trim().split(':').collect();
    if p.len() != 3 { return Err(format!("utxo must be txid:vout:satoshis, got {s}")); }
    Ok(CarrierUtxo { outpoint: OutPoint::from_display_hex(p[0], p[1].parse().map_err(|_| "bad vout")?)
        .map_err(|e| e.to_string())?, sats: p[2].parse().map_err(|_| "bad satoshis")? })
}

/// Build and sign the carrier transaction. Uses exactly as many of
/// `utxos` (in order) as the wire needs chunks; returns the count used.
pub fn build_carrier_tx(wire: &[u8], utxos: &[CarrierUtxo], key: &SecretKey,
                        change_script: Vec<u8>, fee_rate_sat_vb: u64) -> SResult<(Transaction, usize)> {
    let need = chunks_needed(wire.len());
    if utxos.len() < need {
        return Err(format!("carrier needs {need} funded P2WSH inputs for {} wire bytes, only {} supplied", wire.len(), utxos.len()));
    }
    let used = &utxos[..need];
    let script = carrier_witness_script(&key.compressed_pubkey());
    let total: u64 = used.iter().map(|u| u.sats).sum();
    let mut tx = Transaction { version: 2, lock_time: 0, outputs: vec![TxOut { value: 0, script_pubkey: change_script }],
        inputs: used.iter().enumerate().map(|(i, u)| {
            let start = i * CHUNK_BYTES; let end = ((i + 1) * CHUNK_BYTES).min(wire.len());
            TxIn { previous_output: u.outpoint.clone(), script_sig: Vec::new(), sequence: 0xffff_fffe,
                   witness: vec![vec![0u8; 72], wire[start..end].to_vec(), script.clone()] }
        }).collect() };
    let fee = fee_rate_sat_vb.saturating_mul(tx.vsize() as u64);
    if total < fee + 546 { return Err(format!("carrier inputs {total} sats cannot cover fee {fee} sats plus dust change")); }
    tx.outputs[0].value = total - fee;
    for i in 0..need {
        let sighash = bip143_p2wsh_sighash(&tx, i, &script, used[i].sats)?;
        let mut sig = key.sign_ecdsa_der(&sighash); sig.push(0x01);
        tx.inputs[i].witness[0] = sig;
    }
    Ok((tx, need))
}

/// Local consensus check: apply a wire to a fresh in-process pool
/// (the same code the node links). Returns MCPT_OK (0) on accept.
pub fn verify_with_pool(network: LedgerNetwork, wires: &[Vec<u8>], funding: Option<[u8; 36]>) -> i32 {
    let mut pool = mastercoin_consensus_ffi::Pool::new(network);
    let mut rc = 0;
    for (i, w) in wires.iter().enumerate() {
        rc = pool.apply_wire(w, if i == 0 { funding } else { None });
        if rc != 0 { break; }
    }
    rc
}

pub fn decode_recipient(network: LedgerNetwork, addr: &str) -> SResult<StarkDigest> {
    decode_private_address_for(network, addr).map_err(|e| format!("bad private address: {e}"))
}
pub fn parse_pubkey33(s: &str) -> SResult<[u8; 33]> {
    let b = hex::decode(s).map_err(|_| "expected compressed pubkey hex")?;
    let pk = <[u8; 33]>::try_from(&b[..]).map_err(|_| "pubkey must be 33 bytes")?;
    mastercoin_tx::validate_compressed_pubkey(&pk)?;
    Ok(pk)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shield_transfer_unshield_accepted_by_consensus_pool() {
        let net = LedgerNetwork::Regtest;
        let mut w = Wallet::generate(net);
        let funding = Some([7u8; 36]);
        let shield = w.prepare_shield(ASSET_MSC, 100, None).expect("shield");
        let w1 = wire_of(net, &shield.pt); w.apply_prepared(&shield);
        let xfer = w.prepare_transfer(ASSET_MSC, 40, w.stark_keypair().1).expect("transfer");
        let w2 = wire_of(net, &xfer.pt); w.apply_prepared(&xfer);
        let un = w.prepare_unshield(ASSET_MSC, 10, w.btc_key().unwrap().compressed_pubkey()).expect("unshield");
        let w3 = wire_of(net, &un.pt); w.apply_prepared(&un);
        assert_eq!(verify_with_pool(net, &[w1.clone(), w2, w3], funding), 0, "consensus pool must accept all three");
        // Flipped proof byte refuses.
        let mut bad = w1; let n = bad.len(); bad[n - 1] ^= 1;
        assert_ne!(verify_with_pool(net, &[bad], funding), 0);
    }
    #[test]
    fn carrier_chunks_reassemble_and_sign() {
        let w = Wallet::generate(LedgerNetwork::Regtest);
        let key = w.btc_key().unwrap();
        let wire = vec![9u8; CHUNK_BYTES * 2 + 5];
        let utxos: Vec<CarrierUtxo> = (0..3).map(|i| CarrierUtxo {
            outpoint: OutPoint::from_display_hex(&format!("{:064x}", i + 1), 0).unwrap(), sats: 100_000 }).collect();
        let change = p2wsh_script_pubkey(sha256(&w.carrier_script().unwrap()));
        let (tx, used) = build_carrier_tx(&wire, &utxos, &key, change, 1).expect("carrier");
        assert_eq!(used, 3);
        let mut joined = Vec::new();
        for inp in &tx.inputs { joined.extend_from_slice(&inp.witness[inp.witness.len() - 2]); }
        assert_eq!(joined, wire);
        assert!(build_carrier_tx(&wire, &utxos[..2], &key, tx.outputs[0].script_pubkey.clone(), 1).is_err());
    }
}
