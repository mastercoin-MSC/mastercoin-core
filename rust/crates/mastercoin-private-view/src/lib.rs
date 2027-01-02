//! Shared private-note view used by `mastercoin-private-sender` and the
//! browser WASM wallet. Key, address, commitment, packet, and WAL logic
//! are the same functions the CLI uses; this crate does not prove or
//! verify STARKs.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use mastercoin_ledger_core::{extract_private_pool_sync_from_wal, LedgerNetwork};
use mastercoin_shielded::zeroize::{ct_eq_bytes, zeroize_bytes};
use mastercoin_stark::poseidon2::hash_nullifier;
use mastercoin_stark::sha256::sha256;
use mastercoin_stark::{
    decode_private_address, encode_private_address, keypair_from_seed, OutputNoteWitness,
    StarkDigest,
};
use mastercoin_wire::hex;
use mastercoin_wire::unified_addr::{decode_unified_address, UnifiedReceiver};

pub type VResult<T> = Result<T, String>;

/// Property ID 1 is MSC.
pub const ASSET_MSC: u32 = 1;

#[derive(Clone)]
pub struct PrivateNote {
    pub asset: u32,
    pub amount: u64,
    pub salt: StarkDigest,
    pub leaf: usize,
    pub spent: bool,
    pub confirmed: bool,
}

impl std::fmt::Debug for PrivateNote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateNote")
            .field("asset", &self.asset)
            .field("amount", &self.amount)
            .field("salt", &"[redacted]")
            .field("leaf", &self.leaf)
            .field("spent", &self.spent)
            .field("confirmed", &self.confirmed)
            .finish()
    }
}

impl Drop for PrivateNote {
    fn drop(&mut self) {
        self.salt.0.fill(0);
        std::hint::black_box(&self.salt.0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalSyncSummary {
    pub leaf_count: usize,
    pub unspent_notes: usize,
    pub newly_marked_spent: usize,
    pub exit_only_mode: bool,
    pub terminal_drain_mode: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportOutcome {
    pub imported: bool,
    pub asset: u32,
    pub amount: u64,
    pub leaf: usize,
}

pub struct PrivateViewState {
    pub network: LedgerNetwork,
    seed: [u8; 32],
    pub leaves: Vec<[u8; 32]>,
    pub notes: Vec<PrivateNote>,
    pub terminal_drain_mode: bool,
    pub wal_checked: bool,
}

impl Drop for PrivateViewState {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
        for n in &mut self.notes {
            n.salt.0.fill(0);
        }
    }
}

impl PrivateViewState {
    pub fn from_seed(network: LedgerNetwork, mut seed: [u8; 32]) -> VResult<Self> {
        if matches!(network, LedgerNetwork::Mainnet) {
            zeroize_bytes(&mut seed);
            return Err("mainnet refused: PRIVATE_TRANSFER is off on mainnet".into());
        }
        if !matches!(
            network,
            LedgerNetwork::Signet | LedgerNetwork::Regtest | LedgerNetwork::Testnet
        ) {
            zeroize_bytes(&mut seed);
            return Err("unsupported private-view network".into());
        }
        let state = Self {
            network,
            seed,
            leaves: Vec::new(),
            notes: Vec::new(),
            terminal_drain_mode: false,
            wal_checked: false,
        };
        zeroize_bytes(&mut seed);
        Ok(state)
    }

    pub fn seed_bytes(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn stark_keypair(&self) -> (StarkDigest, StarkDigest) {
        keypair_from_seed(self.network, &self.seed)
    }

    pub fn private_address(&self) -> String {
        encode_private_address(self.network, &self.stark_keypair().1)
    }

    pub fn unspent_balance(&self, asset: u32) -> u64 {
        self.notes
            .iter()
            .filter(|n| !n.spent && n.asset == asset)
            .fold(0u64, |acc, n| acc.saturating_add(n.amount))
    }

    pub fn unspent_by_asset(&self) -> BTreeMap<u32, u64> {
        let mut out = BTreeMap::new();
        for n in &self.notes {
            if !n.spent && n.amount > 0 {
                let entry = out.entry(n.asset).or_insert(0u64);
                *entry = entry.saturating_add(n.amount);
            }
        }
        out
    }

    /// Import a `mastercoin-private-sender` note packet. When
    /// `reject_duplicate` is true (browser wallet), a packet already in
    /// this view is refused. The CLI keeps the historical idempotent path.
    pub fn import_packet(&mut self, text: &str, reject_duplicate: bool) -> VResult<ImportOutcome> {
        import_note_packet(self, text, reject_duplicate)
    }

    pub fn sync_from_wal_file(&mut self, raw: &[u8]) -> VResult<WalSyncSummary> {
        let wal_bytes = parse_private_pool_wal_input(raw)?;
        let summary = sync_view_from_wal(self, &wal_bytes, None, None)?;
        self.wal_checked = true;
        Ok(summary)
    }

    pub fn serialize_notes(&self) -> String {
        let mut s = String::new();
        s.push_str("version=1\n");
        s.push_str(&format!(
            "network={}\nwal_checked={}\nterminal_drain_mode={}\n",
            self.network.tag_byte(),
            self.wal_checked as u8,
            self.terminal_drain_mode as u8
        ));
        for l in &self.leaves {
            s.push_str(&format!("leaf={}\n", hex::encode(l)));
        }
        for n in &self.notes {
            let mut sb = n.salt.to_bytes();
            s.push_str(&format!(
                "note={},{},{},{},{},{}\n",
                n.asset,
                n.amount,
                hex::encode(&sb),
                n.leaf,
                n.spent as u8,
                n.confirmed as u8
            ));
            zeroize_bytes(&mut sb);
        }
        s
    }

    pub fn restore_notes(&mut self, text: &str) -> VResult<()> {
        let mut leaves = Vec::new();
        let mut notes = Vec::new();
        let mut saw_version = false;
        let mut saw_network = false;
        let mut saw_wal_checked = false;
        let mut saw_terminal = false;
        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            let (k, v) = line.split_once('=').ok_or("corrupt notes record")?;
            match k {
                "version" => {
                    if saw_version {
                        return Err("duplicate notes key version".into());
                    }
                    if v != "1" {
                        return Err("unsupported notes version".into());
                    }
                    saw_version = true;
                }
                "network" => {
                    if saw_network {
                        return Err("duplicate notes key network".into());
                    }
                    let tag: u8 = v.parse().map_err(|_| "bad notes network")?;
                    let net = LedgerNetwork::from_tag_byte(tag).ok_or("bad notes network")?;
                    if net != self.network {
                        return Err("saved notes are for another network".into());
                    }
                    saw_network = true;
                }
                "wal_checked" => {
                    if saw_wal_checked {
                        return Err("duplicate notes key wal_checked".into());
                    }
                    // Parse strictly, then discard. A saved claim is not a
                    // live WAL check and must be re-earned in this session.
                    let _ = parse_flag01(v, "wal_checked")?;
                    saw_wal_checked = true;
                }
                "terminal_drain_mode" => {
                    if saw_terminal {
                        return Err("duplicate notes key terminal_drain_mode".into());
                    }
                    let _ = parse_flag01(v, "terminal_drain_mode")?;
                    saw_terminal = true;
                }
                "leaf" => {
                    let b = hex::decode(v).map_err(|_| "bad leaf")?;
                    let leaf = <[u8; 32]>::try_from(&b[..]).map_err(|_| "bad leaf")?;
                    if leaves.iter().any(|existing| existing == &leaf) {
                        return Err("duplicate saved leaf".into());
                    }
                    leaves.push(leaf);
                }
                "note" => {
                    let p: Vec<&str> = v.split(',').collect();
                    if p.len() != 6 {
                        return Err("bad note".into());
                    }
                    let mut sb = hex::decode(p[2]).map_err(|_| "bad salt")?;
                    let arr = <[u8; 32]>::try_from(&sb[..]).map_err(|_| "bad salt");
                    zeroize_bytes(&mut sb);
                    let mut salt_arr = arr?;
                    let salt = StarkDigest::from_bytes(&salt_arr).map_err(|_| "non-canonical salt");
                    zeroize_bytes(&mut salt_arr);
                    let spent = parse_flag01(p[4], "note spent")?;
                    // A present confirmed field must be exactly 0 or 1, then
                    // discarded. Confirmation is re-earned only by WAL sync.
                    let _confirmed = parse_flag01(p[5], "note confirmed")?;
                    let asset: u32 = p[0].parse().map_err(|_| "bad note")?;
                    let amount: u64 = p[1].parse().map_err(|_| "bad note")?;
                    if asset == 0 {
                        return Err("invalid saved note asset 0".into());
                    }
                    if amount > i64::MAX as u64 {
                        return Err("saved note amount exceeds MAX_INT_8_BYTES".into());
                    }
                    notes.push(PrivateNote {
                        asset,
                        amount,
                        salt: salt?,
                        leaf: p[3].parse().map_err(|_| "bad note")?,
                        spent,
                        confirmed: false,
                    });
                }
                _ => return Err(format!("unknown notes key {k}")),
            }
        }
        if !saw_version {
            return Err("saved notes missing version".into());
        }
        if !saw_network {
            return Err("saved notes missing network".into());
        }
        if !saw_wal_checked {
            return Err("saved notes missing wal_checked".into());
        }
        if !saw_terminal {
            return Err("saved notes missing terminal_drain_mode".into());
        }
        validate_notes_against_tree(self.network, self.stark_keypair().1, &leaves, &notes).map_err(
            |e| match e.as_str() {
                "duplicate leaf" => "duplicate saved leaf".into(),
                "duplicate note" => "duplicate saved note".into(),
                "note leaf is outside the tree" => "saved note leaf is outside the saved tree".into(),
                "note does not open to this wallet's key" => {
                    "saved note does not open to this wallet's key".into()
                }
                other => other.to_string(),
            },
        )?;
        self.leaves = leaves;
        self.notes = notes;
        // Saved records never restore a WAL check or drain mode. Those
        // flags are set again only by sync_from_wal_file in this session.
        self.wal_checked = false;
        self.terminal_drain_mode = false;
        Ok(())
    }
}

fn parse_flag01(v: &str, what: &str) -> VResult<bool> {
    match v {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(format!("bad {what} flag")),
    }
}

fn note_commitment(
    network: LedgerNetwork,
    pk_hash: StarkDigest,
    note: &PrivateNote,
) -> [u8; 32] {
    OutputNoteWitness {
        amount: note.amount,
        pk_hash,
        salt: note.salt,
    }
    .commitment(network, note.asset)
    .to_bytes()
}

/// Shared intake, sync, and restore checks. Unspent positive notes must
/// sit at their claimed leaf and open to this wallet. Spent notes may be
/// absent after a pre-landing sync or reorg. Zero-amount notes are the
/// sender's dummy outputs: sync leaves them unchanged, and serialize plus
/// restore keep them without requiring tree membership.
fn validate_notes_against_tree(
    network: LedgerNetwork,
    pk_hash: StarkDigest,
    leaves: &[[u8; 32]],
    notes: &[PrivateNote],
) -> VResult<()> {
    for (i, leaf) in leaves.iter().enumerate() {
        if leaves[..i].iter().any(|prev| prev == leaf) {
            return Err("duplicate leaf".into());
        }
    }
    for (i, note) in notes.iter().enumerate() {
        if note.asset == 0 {
            return Err("invalid asset 0".into());
        }
        if note.amount > i64::MAX as u64 {
            return Err("note amount exceeds MAX_INT_8_BYTES".into());
        }
        if notes[..i].iter().any(|prev| {
            prev.asset == note.asset && prev.amount == note.amount && prev.salt == note.salt
        }) {
            return Err("duplicate note".into());
        }
        if note.amount == 0 || note.spent {
            continue;
        }
        if note.leaf >= leaves.len() {
            return Err("note leaf is outside the tree".into());
        }
        if leaves[note.leaf] != note_commitment(network, pk_hash, note) {
            return Err("note does not open to this wallet's key".into());
        }
    }
    Ok(())
}

pub fn parse_network_for_view(s: &str) -> VResult<LedgerNetwork> {
    match s.to_ascii_lowercase().as_str() {
        "signet" => Ok(LedgerNetwork::Signet),
        "regtest" => Ok(LedgerNetwork::Regtest),
        "main" | "mainnet" => Err("mainnet refused: PRIVATE_TRANSFER is off on mainnet".into()),
        "test" | "testnet" => {
            Err("private view is Signet-only (regtest allowed in tests)".into())
        }
        other => Err(format!("unknown network {other}")),
    }
}

pub fn classify_unified_address(addr: &str) -> Option<(LedgerNetwork, bool)> {
    let decoded = decode_unified_address(addr).ok()?;
    let network = match decoded.network {
        mastercoin_wire::unified_addr::UnifiedNetwork::Mainnet => LedgerNetwork::Mainnet,
        mastercoin_wire::unified_addr::UnifiedNetwork::Signet => LedgerNetwork::Signet,
        mastercoin_wire::unified_addr::UnifiedNetwork::Testnet => LedgerNetwork::Testnet,
        mastercoin_wire::unified_addr::UnifiedNetwork::Regtest => LedgerNetwork::Regtest,
    };
    let v1 = matches!(decoded.receiver, UnifiedReceiver::ShieldedMcqrV1 { .. });
    Some((network, v1))
}

pub fn decode_view_address(addr: &str) -> VResult<(LedgerNetwork, StarkDigest)> {
    decode_private_address(addr).map_err(|e| format!("bad private address: {e}"))
}

/// Parse a private-pool WAL input file from any supported source:
/// 1. `omnicored` `privatepool-<blockhash>.dat`
/// 2. Plain hex-encoded WAL line or `"-"` marker
/// 3. Raw binary WAL bytes (`Pool::snapshot()`)
pub fn parse_private_pool_wal_input(raw: &[u8]) -> VResult<Vec<u8>> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if !raw.contains(&0u8) {
        if let Ok(text) = std::str::from_utf8(raw) {
            let mut data_lines: Vec<&str> = Vec::new();
            let mut hash_lines: Vec<&str> = Vec::new();
            let mut saw_comment = false;
            for raw_line in text.split('\n') {
                let line = raw_line.trim_end_matches('\r');
                if line.is_empty() {
                    continue;
                }
                if line.starts_with('#') {
                    saw_comment = true;
                    continue;
                }
                if let Some(h) = line.strip_prefix('!') {
                    hash_lines.push(h);
                    continue;
                }
                data_lines.push(line);
            }
            if !hash_lines.is_empty() || saw_comment {
                if hash_lines.len() != 1 {
                    return Err(format!(
                        "privatepool.dat must contain exactly 1 checksum line, found {}",
                        hash_lines.len()
                    ));
                }
                if data_lines.len() != 1 {
                    return Err(format!(
                        "privatepool.dat must contain exactly 1 data line, found {}",
                        data_lines.len()
                    ));
                }
                let data_line = data_lines[0];
                let expected_hex = hash_lines[0];
                if expected_hex.len() != 64 || !expected_hex.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err("privatepool.dat checksum line is not 64 hex chars".into());
                }
                let expected_bytes =
                    hex::decode(expected_hex).map_err(|_| "bad privatepool.dat checksum hex")?;
                let mut computed = sha256(&sha256(data_line.as_bytes()));
                computed.reverse();
                if !ct_eq_bytes(&computed, &expected_bytes) {
                    return Err("privatepool.dat checksum mismatch".into());
                }
                if data_line == "-" {
                    return Ok(Vec::new());
                }
                if data_line.len() % 2 != 0 || !data_line.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("privatepool.dat payload is not valid hex".into());
                }
                return hex::decode(data_line).map_err(|_| "bad WAL hex".into());
            }
            if data_lines.is_empty() {
                return Ok(Vec::new());
            }
            if data_lines.len() == 1 {
                let trimmed = data_lines[0].trim();
                if trimmed == "-" || trimmed.is_empty() {
                    return Ok(Vec::new());
                }
                if trimmed.len() % 2 == 0 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return hex::decode(trimmed).map_err(|_| "bad WAL hex".into());
                }
            }
        }
    }
    Ok(raw.to_vec())
}

pub fn note_nullifier(network: LedgerNetwork, seed: &[u8; 32], note: &PrivateNote) -> [u8; 32] {
    let (sk, pk_hash) = keypair_from_seed(network, seed);
    let cm = OutputNoteWitness {
        amount: note.amount,
        pk_hash,
        salt: note.salt,
    }
    .commitment(network, note.asset);
    hash_nullifier(network, &sk, &cm).to_bytes()
}

fn existing_commitment_tree_consistent(
    state_leaves: &[[u8; 32]],
    pkt_leaves: &[[u8; 32]],
    pkt_leaf: usize,
    existing_leaf: usize,
) -> bool {
    if existing_leaf % 2 != pkt_leaf % 2 {
        return false;
    }
    let pair_base = pkt_leaf & !1;
    if pair_base > state_leaves.len() || state_leaves[..pair_base] != pkt_leaves[..pair_base] {
        return false;
    }
    let pkt_sibling = pkt_leaf ^ 1;
    if pkt_sibling < pkt_leaves.len()
        && state_leaves.get(existing_leaf ^ 1) != Some(&pkt_leaves[pkt_sibling])
    {
        return false;
    }
    if existing_leaf == pkt_leaf {
        let common = pkt_leaves.len().min(state_leaves.len());
        if state_leaves[..common] != pkt_leaves[..common] {
            return false;
        }
    }
    true
}

pub fn import_note_packet(
    state: &mut PrivateViewState,
    text: &str,
    reject_duplicate: bool,
) -> VResult<ImportOutcome> {
    let (mut network, mut asset, mut amount, mut salt_cm) = (None, None, None, None);
    let mut leaves: Vec<[u8; 32]> = Vec::new();
    let mut salt = None;
    let mut saw_version = false;
    let mut saw_network = false;
    let mut saw_asset = false;
    let mut saw_amount = false;
    let mut saw_salt = false;
    let mut saw_commitment = false;
    for line in text.lines() {
        let (k, v) = line.split_once('=').ok_or("corrupt packet")?;
        match k {
            "network" => {
                if saw_network {
                    return Err("duplicate packet key network".into());
                }
                let net = v.parse::<u8>().map_err(|_| "packet has invalid network")?;
                if net != state.network.tag_byte() {
                    return Err("packet is for another network".into());
                }
                network = Some(net);
                saw_network = true;
            }
            "asset" => {
                if saw_asset {
                    return Err("duplicate packet key asset".into());
                }
                asset = Some(v.parse().map_err(|_| "packet has invalid asset")?);
                saw_asset = true;
            }
            "amount" => {
                if saw_amount {
                    return Err("duplicate packet key amount".into());
                }
                amount = Some(v.parse().map_err(|_| "packet has invalid amount")?);
                saw_amount = true;
            }
            "salt" => {
                if saw_salt {
                    return Err("duplicate packet key salt".into());
                }
                let b = hex::decode(v).map_err(|_| "packet has invalid salt")?;
                let arr = <[u8; 32]>::try_from(&b[..]).map_err(|_| "packet has invalid salt")?;
                salt = Some(StarkDigest::from_bytes(&arr).map_err(|_| "non-canonical salt")?);
                saw_salt = true;
            }
            "commitment" => {
                if saw_commitment {
                    return Err("duplicate packet key commitment".into());
                }
                let b = hex::decode(v).map_err(|_| "packet has invalid commitment")?;
                salt_cm = Some(
                    <[u8; 32]>::try_from(&b[..]).map_err(|_| "packet has invalid commitment")?,
                );
                saw_commitment = true;
            }
            "leaf" => {
                let b = hex::decode(v).map_err(|_| "packet has invalid leaf")?;
                let leaf = <[u8; 32]>::try_from(&b[..]).map_err(|_| "packet has invalid leaf")?;
                if leaves.iter().any(|existing| existing == &leaf) {
                    return Err("duplicate packet leaf".into());
                }
                leaves.push(leaf);
            }
            "version" => {
                if saw_version {
                    return Err("duplicate packet key version".into());
                }
                saw_version = true;
            }
            _ => return Err(format!("unknown packet key: {k}")),
        }
    }
    let _network = network.ok_or("packet missing required field: network")?;
    let asset = asset.ok_or("packet missing required field: asset")?;
    let amount = amount.ok_or("packet missing required field: amount")?;
    let salt = salt.ok_or("packet missing required field: salt")?;
    let cm = salt_cm.ok_or("packet missing required field: commitment")?;
    if asset == 0 {
        return Err("invalid asset 0".into());
    }
    if amount == 0 {
        return Err("zero-amount note".into());
    }
    if amount > i64::MAX as u64 {
        return Err("note amount exceeds MAX_INT_8_BYTES".into());
    }
    if leaves.is_empty() {
        return Err("packet missing required field: leaf".into());
    }
    let check = OutputNoteWitness {
        amount,
        pk_hash: state.stark_keypair().1,
        salt,
    }
    .commitment(state.network, asset)
    .to_bytes();
    if check != cm {
        return Err("packet does not open to this wallet's key".into());
    }
    let leaf = leaves
        .iter()
        .position(|l| l == &cm)
        .ok_or("commitment not in packet tree")?;
    let existing_leaf = state
        .leaves
        .iter()
        .position(|l| l == &cm)
        .filter(|&found| existing_commitment_tree_consistent(&state.leaves, &leaves, leaf, found));
    if state.leaves.iter().any(|l| l == &cm) && existing_leaf.is_none() {
        return Err("packet note tree does not extend this wallet's tree".into());
    }
    let already_imported = state.notes.iter().any(|n| {
        n.salt == salt && n.asset == asset && n.amount == amount
    });
    let pk = state.stark_keypair().1;
    if already_imported {
        if reject_duplicate {
            return Err("duplicate note packet".into());
        }
        if leaves.len() > state.leaves.len() && leaves[..state.leaves.len()] == state.leaves[..] {
            validate_notes_against_tree(state.network, pk, &leaves, &state.notes)?;
            state.leaves = leaves;
            return Ok(ImportOutcome {
                imported: false,
                asset,
                amount,
                leaf,
            });
        }
        if let Some(found_leaf) = existing_leaf {
            validate_notes_against_tree(state.network, pk, &state.leaves, &state.notes)?;
            return Ok(ImportOutcome {
                imported: false,
                asset,
                amount,
                leaf: found_leaf,
            });
        }
        if leaves.len() >= state.leaves.len() && leaves[..state.leaves.len()] == state.leaves[..] {
            validate_notes_against_tree(state.network, pk, &leaves, &state.notes)?;
            state.leaves = leaves;
            return Ok(ImportOutcome {
                imported: false,
                asset,
                amount,
                leaf,
            });
        }
        return Err("packet note tree does not extend this wallet's tree".into());
    }
    let (candidate_leaves, recorded_leaf, confirmed) = if let Some(found_leaf) = existing_leaf {
        (state.leaves.clone(), found_leaf, state.wal_checked)
    } else {
        if leaves.len() < state.leaves.len() || leaves[..state.leaves.len()] != state.leaves[..] {
            return Err("packet note tree does not extend this wallet's tree".into());
        }
        (leaves, leaf, false)
    };
    let mut candidate_notes = state.notes.clone();
    // Packets are built from the sender's predicted tree before the
    // transfer lands, unless `cm` is already present in a WAL-synced tree.
    candidate_notes.push(PrivateNote {
        asset,
        amount,
        salt,
        leaf: recorded_leaf,
        spent: false,
        confirmed,
    });
    validate_notes_against_tree(state.network, pk, &candidate_leaves, &candidate_notes)?;
    state.leaves = candidate_leaves;
    state.notes = candidate_notes;
    // A newly imported note's nullifier has not been checked against a later WAL.
    state.wal_checked = false;
    Ok(ImportOutcome {
        imported: true,
        asset,
        amount,
        leaf: recorded_leaf,
    })
}

pub fn sync_view_from_wal(
    state: &mut PrivateViewState,
    wal_bytes: &[u8],
    shield_account: Option<[u8; 33]>,
    shield_nonce: Option<&mut u64>,
) -> VResult<WalSyncSummary> {
    let sync = extract_private_pool_sync_from_wal(wal_bytes)
        .map_err(|e| format!("invalid private-pool WAL: {e:?}"))?;
    validate_notes_against_tree(
        state.network,
        state.stark_keypair().1,
        &sync.leaves,
        &[],
    )
    .map_err(|e| {
        if e == "duplicate leaf" {
            "duplicate WAL leaf".into()
        } else {
            e
        }
    })?;

    let (_, my_pk) = state.stark_keypair();
    let mut candidate_notes = state.notes.clone();
    let mut relocated_leaves: Vec<(usize, usize)> = Vec::new();
    let mut newly_confirmed: Vec<usize> = Vec::new();
    let mut absent_spent_notes: Vec<usize> = Vec::new();
    for (idx, n) in candidate_notes.iter().enumerate() {
        if n.amount == 0 {
            continue;
        }
        let expected_cm = note_commitment(state.network, my_pk, n);
        let nf = note_nullifier(state.network, &state.seed, n);
        let canonical_spent = sync.spent_nullifiers.contains(&nf);
        if let Some(new_leaf) = sync.leaves.iter().position(|cm| *cm == expected_cm) {
            if n.leaf != new_leaf {
                relocated_leaves.push((idx, new_leaf));
            }
            if !n.confirmed {
                newly_confirmed.push(idx);
            }
        } else if canonical_spent {
            return Err(format!(
                "WAL reorg/divergence: spent nullifier for note at leaf {} is missing its canonical commitment",
                n.leaf
            ));
        } else if !n.confirmed || n.spent {
            absent_spent_notes.push(idx);
        } else {
            return Err(format!(
                "WAL reorg/divergence: confirmed unspent note at leaf {} is missing from canonical WAL",
                n.leaf
            ));
        }
    }

    for (idx, new_leaf) in relocated_leaves {
        candidate_notes[idx].leaf = new_leaf;
    }
    for idx in newly_confirmed {
        candidate_notes[idx].confirmed = true;
    }

    let mut newly_marked_spent = 0usize;
    let mut unspent_notes = 0usize;
    let mut spent_flags = Vec::with_capacity(candidate_notes.len());
    for (idx, n) in candidate_notes.iter().enumerate() {
        let nf = note_nullifier(state.network, &state.seed, n);
        let is_spent = absent_spent_notes.contains(&idx) || sync.spent_nullifiers.contains(&nf);
        if is_spent && !n.spent {
            newly_marked_spent += 1;
        }
        if !is_spent && n.amount > 0 {
            unspent_notes += 1;
        }
        spent_flags.push(is_spent);
    }
    for (n, flag) in candidate_notes.iter_mut().zip(spent_flags) {
        n.spent = flag;
    }
    validate_notes_against_tree(state.network, my_pk, &sync.leaves, &candidate_notes)?;

    state.notes = candidate_notes;
    state.leaves = sync.leaves;
    state.terminal_drain_mode = sync.terminal_drain_mode;
    if let (Some(acct), Some(nonce_slot)) = (shield_account, shield_nonce) {
        if let Some(&wal_nonce) = sync.next_nonces.get(&acct) {
            if wal_nonce > *nonce_slot {
                *nonce_slot = wal_nonce;
            }
        }
    }

    Ok(WalSyncSummary {
        leaf_count: state.leaves.len(),
        unspent_notes,
        newly_marked_spent,
        exit_only_mode: sync.exit_only_mode,
        terminal_drain_mode: sync.terminal_drain_mode,
    })
}

/// Build a packet for tests using the real commitment function.
pub fn packet_for_note(
    network: LedgerNetwork,
    pk_hash: StarkDigest,
    asset: u32,
    amount: u64,
    salt: StarkDigest,
    prior_leaves: &[[u8; 32]],
) -> String {
    let cm = OutputNoteWitness {
        amount,
        pk_hash,
        salt,
    }
    .commitment(network, asset)
    .to_bytes();
    let mut s = String::new();
    s.push_str("version=1\n");
    s.push_str(&format!(
        "network={}\nasset={}\namount={}\nsalt={}\ncommitment={}\n",
        network.tag_byte(),
        asset,
        amount,
        hex::encode(&salt.to_bytes()),
        hex::encode(&cm)
    ));
    for l in prior_leaves {
        s.push_str(&format!("leaf={}\n", hex::encode(l)));
    }
    s.push_str(&format!("leaf={}\n", hex::encode(&cm)));
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_stark::poseidon2::derive_secret_key;

    fn salt_from(tag: u8) -> StarkDigest {
        derive_secret_key(LedgerNetwork::Signet, &[tag; 32])
    }

    #[test]
    fn signet_address_matches_stark_encoder() {
        let seed = [0x42u8; 32];
        let view = PrivateViewState::from_seed(LedgerNetwork::Signet, seed).unwrap();
        let (_sk, pk) = keypair_from_seed(LedgerNetwork::Signet, &seed);
        let addr = view.private_address();
        assert!(addr.starts_with("smsc1"), "{addr}");
        assert_eq!(addr.len(), 64);
        assert_eq!(addr, encode_private_address(LedgerNetwork::Signet, &pk));
    }

    #[test]
    fn import_accepts_own_note_and_rejects_negatives() {
        let seed = [0x11u8; 32];
        let mut view = PrivateViewState::from_seed(LedgerNetwork::Signet, seed).unwrap();
        let pk = view.stark_keypair().1;
        let salt = salt_from(7);
        let packet = packet_for_note(LedgerNetwork::Signet, pk, ASSET_MSC, 50_000_000, salt, &[]);
        let out = view.import_packet(&packet, true).unwrap();
        assert!(out.imported);
        assert_eq!(view.unspent_balance(ASSET_MSC), 50_000_000);
        assert!(!view.notes[0].confirmed);
        assert!(!view.wal_checked);

        assert_eq!(
            view.import_packet(&packet, true).unwrap_err(),
            "duplicate note packet"
        );

        let mut other = PrivateViewState::from_seed(LedgerNetwork::Signet, [0x22u8; 32]).unwrap();
        assert_eq!(
            other.import_packet(&packet, true).unwrap_err(),
            "packet does not open to this wallet's key"
        );

        let mut regen =
            PrivateViewState::from_seed(LedgerNetwork::Regtest, seed).unwrap();
        assert_eq!(
            regen.import_packet(&packet, true).unwrap_err(),
            "packet is for another network"
        );

        let mut tampered = packet.clone();
        tampered = tampered.replace("amount=50000000", "amount=50000001");
        let mut fresh = PrivateViewState::from_seed(LedgerNetwork::Signet, seed).unwrap();
        assert_eq!(
            fresh.import_packet(&tampered, true).unwrap_err(),
            "packet does not open to this wallet's key"
        );
    }

    #[test]
    fn mainnet_view_is_refused() {
        assert!(PrivateViewState::from_seed(LedgerNetwork::Mainnet, [1u8; 32]).is_err());
        assert!(parse_network_for_view("mainnet").is_err());
        assert!(parse_network_for_view("testnet").is_err());
        assert_eq!(
            parse_network_for_view("signet").unwrap(),
            LedgerNetwork::Signet
        );
        assert_eq!(
            parse_network_for_view("regtest").unwrap(),
            LedgerNetwork::Regtest
        );
    }

    fn view_with_imported_note() -> PrivateViewState {
        let seed = [0x11u8; 32];
        let mut view = PrivateViewState::from_seed(LedgerNetwork::Signet, seed).unwrap();
        let pk = view.stark_keypair().1;
        let salt = salt_from(7);
        let packet = packet_for_note(LedgerNetwork::Signet, pk, ASSET_MSC, 50_000_000, salt, &[]);
        view.import_packet(&packet, true).unwrap();
        view
    }

    #[test]
    fn restore_round_trip_keeps_the_note_and_drops_saved_check_claims() {
        let mut view = view_with_imported_note();
        view.wal_checked = true;
        view.terminal_drain_mode = true;
        view.notes[0].confirmed = true;
        let saved = view.serialize_notes();
        assert!(saved.contains("wal_checked=1"));
        assert!(saved.contains(",0,1\n"));

        let mut fresh = PrivateViewState::from_seed(LedgerNetwork::Signet, [0x11u8; 32]).unwrap();
        fresh.restore_notes(&saved).unwrap();
        assert_eq!(fresh.unspent_balance(ASSET_MSC), 50_000_000);
        assert!(!fresh.wal_checked);
        assert!(!fresh.terminal_drain_mode);
        assert!(!fresh.notes[0].confirmed);
        assert!(!fresh.notes[0].spent);
    }

    #[test]
    fn restore_rejects_garbage_flags() {
        let view = view_with_imported_note();
        let saved = view.serialize_notes();
        for tampered in [
            saved.replace(",0,0\n", ",0,2\n"),
            saved.replace(",0,0\n", ",x,0\n"),
            saved.replace("wal_checked=0", "wal_checked=9"),
            saved.replace("terminal_drain_mode=0", "terminal_drain_mode=yes"),
        ] {
            assert_ne!(tampered, saved);
            let mut fresh = PrivateViewState::from_seed(LedgerNetwork::Signet, [0x11u8; 32]).unwrap();
            assert!(
                fresh.restore_notes(&tampered).is_err(),
                "garbage 0/1 flag must be refused: {tampered}"
            );
            assert!(fresh.notes.is_empty());
            assert!(!fresh.wal_checked);
        }
    }

    #[test]
    fn restore_cannot_fabricate_wal_checked_or_confirmed_balance() {
        let view = view_with_imported_note();
        let tampered = view
            .serialize_notes()
            .replace("wal_checked=0", "wal_checked=1")
            .replace(",0,0\n", ",0,1\n");
        let mut fresh = PrivateViewState::from_seed(LedgerNetwork::Signet, [0x11u8; 32]).unwrap();
        fresh.restore_notes(&tampered).unwrap();
        assert!(!fresh.wal_checked);
        assert!(!fresh.notes[0].confirmed);
        assert_eq!(fresh.unspent_balance(ASSET_MSC), 50_000_000);
    }

    #[test]
    fn restore_rejects_duplicate_note_lines() {
        let view = view_with_imported_note();
        let saved = view.serialize_notes();
        let note_line = saved
            .lines()
            .find(|l| l.starts_with("note="))
            .unwrap()
            .to_string();
        let tampered = format!("{saved}{note_line}\n");
        let mut fresh = PrivateViewState::from_seed(LedgerNetwork::Signet, [0x11u8; 32]).unwrap();
        assert_eq!(
            fresh.restore_notes(&tampered).unwrap_err(),
            "duplicate saved note"
        );
        assert_eq!(fresh.unspent_balance(ASSET_MSC), 0);
    }

    #[test]
    fn restore_rejects_notes_that_do_not_open_to_this_wallet() {
        let view = view_with_imported_note();
        let saved = view.serialize_notes();
        let tampered = saved.replace("note=1,50000000,", "note=1,50000001,");
        assert_ne!(tampered, saved);

        let mut fresh = PrivateViewState::from_seed(LedgerNetwork::Signet, [0x11u8; 32]).unwrap();
        assert_eq!(
            fresh.restore_notes(&tampered).unwrap_err(),
            "saved note does not open to this wallet's key"
        );

        let mut other = PrivateViewState::from_seed(LedgerNetwork::Signet, [0x22u8; 32]).unwrap();
        assert_eq!(
            other.restore_notes(&saved).unwrap_err(),
            "saved note does not open to this wallet's key"
        );
    }

    #[test]
    fn restore_rejects_note_leaf_outside_saved_tree() {
        let view = view_with_imported_note();
        let saved = view.serialize_notes();
        let note_line = saved.lines().find(|l| l.starts_with("note=")).unwrap();
        let parts: Vec<&str> = note_line.trim_start_matches("note=").split(',').collect();
        let bad_note = format!(
            "note={},{},{},9,{},{}",
            parts[0], parts[1], parts[2], parts[4], parts[5]
        );
        let tampered = saved.replace(note_line, &bad_note);
        let mut fresh = PrivateViewState::from_seed(LedgerNetwork::Signet, [0x11u8; 32]).unwrap();
        assert_eq!(
            fresh.restore_notes(&tampered).unwrap_err(),
            "saved note leaf is outside the saved tree"
        );
    }

    fn canonical_digest(tag: u8) -> [u8; 32] {
        derive_secret_key(LedgerNetwork::Signet, &[tag; 32]).to_bytes()
    }

    fn wal_shield(cm0: [u8; 32], cm1: [u8; 32]) -> Vec<u8> {
        mastercoin_ledger_core::WalRecord::PrivateTransferApplied {
            asset: ASSET_MSC,
            mode: mastercoin_ledger_core::PrivateDeltaMode::Shield,
            delta_amount: 50_000_000,
            bound_account: Some([0x02u8; 33]),
            merkle_root: canonical_digest(0x90),
            nullifiers: [canonical_digest(0x91), canonical_digest(0x92)],
            new_commitments: [cm0, cm1],
            shield_nonce: Some(0),
            new_merkle_root: canonical_digest(0x93),
            proof_sha256: [0xAAu8; 32],
        }
        .encode()
        .expect("encode WAL record")
    }

    fn commitment_of(view: &PrivateViewState, amount: u64, salt: StarkDigest) -> [u8; 32] {
        OutputNoteWitness {
            amount,
            pk_hash: view.stark_keypair().1,
            salt,
        }
        .commitment(view.network, ASSET_MSC)
        .to_bytes()
    }

    fn assert_round_trip(view: &PrivateViewState) {
        let saved = view.serialize_notes();
        let mut restored =
            PrivateViewState::from_seed(view.network, *view.seed_bytes()).unwrap();
        restored
            .restore_notes(&saved)
            .expect("reachable import/sync state must restore");
        assert_eq!(restored.notes.len(), view.notes.len());
        assert_eq!(restored.leaves, view.leaves);
        assert!(!restored.wal_checked);
        assert!(restored.notes.iter().all(|n| !n.confirmed));
    }

    #[test]
    fn import_and_sync_states_round_trip_through_restore() {
        let seed = [0x11u8; 32];
        let mut view = PrivateViewState::from_seed(LedgerNetwork::Signet, seed).unwrap();
        let salt = salt_from(1);
        let packet = packet_for_note(
            LedgerNetwork::Signet,
            view.stark_keypair().1,
            ASSET_MSC,
            50_000_000,
            salt,
            &[],
        );
        view.import_packet(&packet, true).unwrap();
        assert_round_trip(&view);

        let cm = commitment_of(&view, 50_000_000, salt);
        view.sync_from_wal_file(&wal_shield(cm, canonical_digest(0x41)))
            .unwrap();
        assert!(view.notes[0].confirmed);
        assert_round_trip(&view);
    }

    #[test]
    fn pre_land_sync_absent_note_survives_restore_and_recovers() {
        let seed = [0x11u8; 32];
        let mut view = PrivateViewState::from_seed(LedgerNetwork::Signet, seed).unwrap();
        let pk = view.stark_keypair().1;
        let salt1 = salt_from(1);
        let salt2 = salt_from(2);
        let cm1 = commitment_of(&view, 50_000_000, salt1);
        let dummy1 = canonical_digest(0x41);
        view.import_packet(
            &packet_for_note(LedgerNetwork::Signet, pk, ASSET_MSC, 50_000_000, salt1, &[]),
            true,
        )
        .unwrap();
        view.import_packet(
            &packet_for_note(
                LedgerNetwork::Signet,
                pk,
                ASSET_MSC,
                25_000_000,
                salt2,
                &[cm1, dummy1],
            ),
            true,
        )
        .unwrap();

        let wal1 = wal_shield(cm1, dummy1);
        view.sync_from_wal_file(&wal1).unwrap();
        assert!(view.notes[1].spent);
        assert_eq!(view.unspent_balance(ASSET_MSC), 50_000_000);
        assert_round_trip(&view);

        let mut reopened = PrivateViewState::from_seed(LedgerNetwork::Signet, seed).unwrap();
        reopened.restore_notes(&view.serialize_notes()).unwrap();
        assert!(reopened.notes[1].spent);
        assert!(!reopened.notes[1].confirmed);

        let cm2 = commitment_of(&view, 25_000_000, salt2);
        let mut wal2 = wal1;
        wal2.extend(wal_shield(cm2, canonical_digest(0x42)));
        reopened.sync_from_wal_file(&wal2).unwrap();
        assert!(!reopened.notes[1].spent);
        assert!(reopened.notes[1].confirmed);
        assert_eq!(reopened.unspent_balance(ASSET_MSC), 75_000_000);
        assert_round_trip(&reopened);
    }

    #[test]
    fn intake_and_sync_reject_duplicates_zero_amount_and_leave_state_unchanged() {
        let seed = [0x11u8; 32];
        let mut view = PrivateViewState::from_seed(LedgerNetwork::Signet, seed).unwrap();
        let pk = view.stark_keypair().1;
        let salt = salt_from(1);
        let packet = packet_for_note(LedgerNetwork::Signet, pk, ASSET_MSC, 50_000_000, salt, &[]);
        view.import_packet(&packet, true).unwrap();
        let before_leaves = view.leaves.clone();
        let before_notes = view.notes.len();

        let zero = packet_for_note(LedgerNetwork::Signet, pk, ASSET_MSC, 0, salt_from(3), &[]);
        assert_eq!(view.import_packet(&zero, true).unwrap_err(), "zero-amount note");

        let dup_key = format!("{packet}amount=1\n");
        assert_eq!(
            view.import_packet(&dup_key, true).unwrap_err(),
            "duplicate packet key amount"
        );

        let cm = commitment_of(&view, 50_000_000, salt);
        let salt_atk = salt_from(9);
        let atk = packet_for_note(LedgerNetwork::Signet, pk, ASSET_MSC, 1, salt_atk, &[cm]);
        let dup_leaf = format!("{atk}leaf={}\n", hex::encode(&cm));
        assert_eq!(
            view.import_packet(&dup_leaf, true).unwrap_err(),
            "duplicate packet leaf"
        );

        assert_eq!(
            view.sync_from_wal_file(&wal_shield(cm, cm)).unwrap_err(),
            "duplicate WAL leaf"
        );

        assert_eq!(view.leaves, before_leaves);
        assert_eq!(view.notes.len(), before_notes);
        assert_eq!(view.unspent_balance(ASSET_MSC), 50_000_000);
        assert_round_trip(&view);
    }

    #[test]
    fn zero_amount_notes_survive_sync_serialize_and_restore() {
        let seed = [0x11u8; 32];
        let mut view = PrivateViewState::from_seed(LedgerNetwork::Signet, seed).unwrap();
        let pk = view.stark_keypair().1;
        let salt = salt_from(1);
        let packet = packet_for_note(LedgerNetwork::Signet, pk, ASSET_MSC, 50_000_000, salt, &[]);
        view.import_packet(&packet, true).unwrap();
        view.notes.push(PrivateNote {
            asset: ASSET_MSC,
            amount: 0,
            salt: salt_from(4),
            leaf: 1,
            spent: false,
            confirmed: false,
        });

        let cm = commitment_of(&view, 50_000_000, salt);
        view.sync_from_wal_file(&wal_shield(cm, canonical_digest(0x41)))
            .expect("sync must keep the sender's zero-amount dummy notes");
        assert_eq!(view.notes.len(), 2);
        assert_eq!(view.notes[1].amount, 0);
        assert_eq!(view.unspent_balance(ASSET_MSC), 50_000_000);

        let saved = view.serialize_notes();
        assert!(saved.contains("note=1,0,"));
        let mut restored = PrivateViewState::from_seed(LedgerNetwork::Signet, seed).unwrap();
        restored
            .restore_notes(&saved)
            .expect("zero-amount notes must restore with the rest of the record");
        assert_eq!(restored.notes.len(), 2);
        assert_eq!(restored.notes[1].amount, 0);
        assert_eq!(restored.unspent_balance(ASSET_MSC), 50_000_000);
    }

    #[test]
    fn restore_still_rejects_unspent_note_missing_from_tree() {
        let mut view = view_with_imported_note();
        view.notes[0].spent = true;
        let saved_spent = view.serialize_notes().replace(
            &format!("leaf={}\n", hex::encode(&view.leaves[0])),
            "",
        );
        let mut spent_restore =
            PrivateViewState::from_seed(LedgerNetwork::Signet, [0x11u8; 32]).unwrap();
        spent_restore.restore_notes(&saved_spent).unwrap();
        assert!(spent_restore.notes[0].spent);

        view.notes[0].spent = false;
        let saved_unspent = view.serialize_notes().replace(
            &format!("leaf={}\n", hex::encode(&view.leaves[0])),
            "",
        );
        let mut unspent_restore =
            PrivateViewState::from_seed(LedgerNetwork::Signet, [0x11u8; 32]).unwrap();
        assert_eq!(
            unspent_restore.restore_notes(&saved_unspent).unwrap_err(),
            "saved note leaf is outside the saved tree"
        );
    }

    #[test]
    fn import_after_wal_sync_and_concurrent_multi_asset_msc_musd_succeeds() {
        const ASSET_MUSD: u32 = 5;
        let seed = [0x33u8; 32];
        let mut view = PrivateViewState::from_seed(LedgerNetwork::Signet, seed).unwrap();
        let pk = view.stark_keypair().1;

        let salt_msc = salt_from(11);
        let salt_musd = salt_from(12);
        let cm_msc = OutputNoteWitness {
            amount: 100_000_000,
            pk_hash: pk,
            salt: salt_msc,
        }
        .commitment(LedgerNetwork::Signet, ASSET_MSC)
        .to_bytes();
        let cm_musd = OutputNoteWitness {
            amount: 250_000_000_000,
            pk_hash: pk,
            salt: salt_musd,
        }
        .commitment(LedgerNetwork::Signet, ASSET_MUSD)
        .to_bytes();
        let dummy_a = canonical_digest(0x51);
        let dummy_b = canonical_digest(0x52);

        // Two senders built packets concurrently against the same empty historical root!
        // Packet A only knows [cm_msc, dummy_a]; Packet B only knows [cm_musd, dummy_b].
        let pkt_msc = format!(
            "{}leaf={}\n",
            packet_for_note(LedgerNetwork::Signet, pk, ASSET_MSC, 100_000_000, salt_msc, &[]),
            hex::encode(&dummy_a)
        );
        let pkt_musd = format!(
            "{}leaf={}\n",
            packet_for_note(LedgerNetwork::Signet, pk, ASSET_MUSD, 250_000_000_000, salt_musd, &[]),
            hex::encode(&dummy_b)
        );

        // Recipient syncs WAL first (which sequenced A at leaves 0..2 and B at leaves 2..4,
        // plus a third unrelated tx at leaves 4..6 so state.leaves.len() > packet leaves.len()).
        let mut wal = wal_shield(cm_msc, dummy_a);
        wal.extend(
            mastercoin_ledger_core::WalRecord::PrivateTransferApplied {
                asset: ASSET_MUSD,
                mode: mastercoin_ledger_core::PrivateDeltaMode::Shield,
                delta_amount: 250_000_000_000,
                bound_account: Some([0x03u8; 33]),
                merkle_root: canonical_digest(0x94),
                nullifiers: [canonical_digest(0x95), canonical_digest(0x96)],
                new_commitments: [cm_musd, dummy_b],
                shield_nonce: Some(0),
                new_merkle_root: canonical_digest(0x97),
                proof_sha256: [0xBBu8; 32],
            }
            .encode()
            .unwrap(),
        );
        wal.extend(wal_shield(canonical_digest(0x61), canonical_digest(0x62)));
        view.sync_from_wal_file(&wal).unwrap();
        assert_eq!(view.leaves.len(), 6);
        assert!(view.wal_checked);

        // Import mUSD first (out-of-order, relocated from packet leaf 0 -> canonical leaf 2).
        let out_musd = view.import_packet(&pkt_musd, false).unwrap();
        assert!(out_musd.imported);
        assert_eq!(out_musd.asset, ASSET_MUSD);
        assert_eq!(out_musd.leaf, 2);
        assert!(view.notes[0].confirmed, "first post-WAL import is confirmed");
        assert_eq!(view.leaves.len(), 6);

        // Import MSC second (packet has 2 leaves < wallet's 6 leaves).
        let out_msc = view.import_packet(&pkt_msc, false).unwrap();
        assert!(out_msc.imported);
        assert_eq!(out_msc.asset, ASSET_MSC);
        assert_eq!(out_msc.leaf, 0);
        assert_eq!(view.leaves.len(), 6);
        assert_eq!(view.unspent_balance(ASSET_MSC), 100_000_000);
        assert_eq!(view.unspent_balance(ASSET_MUSD), 250_000_000_000);

        // Idempotent CLI re-import of relocated packet B must succeed without corrupting leaves.
        let again = view.import_packet(&pkt_musd, false).unwrap();
        assert!(!again.imported);
        assert_eq!(again.leaf, 2);
        assert_eq!(view.notes.len(), 2);

        // Re-syncing WAL marks all notes confirmed and wal_checked = true.
        view.sync_from_wal_file(&wal).unwrap();
        assert!(view.wal_checked);
        assert!(view.notes.iter().all(|n| n.confirmed && !n.spent));

        // Forged packet whose commitment is NOT in state.leaves and whose tree diverges must still fail closed!
        let rogue_salt = salt_from(99);
        let rogue_pkt = packet_for_note(
            LedgerNetwork::Signet,
            pk,
            ASSET_MSC,
            123,
            rogue_salt,
            &[canonical_digest(0x77)],
        );
        assert_eq!(
            view.import_packet(&rogue_pkt, true).unwrap_err(),
            "packet note tree does not extend this wallet's tree"
        );
    }

    #[test]
    fn rejects_asset_zero_and_amount_above_i64_max_in_import_and_restore() {
        let seed = [0x44u8; 32];
        let mut view = PrivateViewState::from_seed(LedgerNetwork::Signet, seed).unwrap();
        let pk = view.stark_keypair().1;

        let bad_asset = packet_for_note(LedgerNetwork::Signet, pk, 0, 1_000, salt_from(21), &[]);
        assert_eq!(view.import_packet(&bad_asset, true).unwrap_err(), "invalid asset 0");

        let over_max = (i64::MAX as u64) + 1;
        let bad_amt = packet_for_note(
            LedgerNetwork::Signet,
            pk,
            ASSET_MSC,
            over_max,
            salt_from(22),
            &[],
        );
        assert_eq!(
            view.import_packet(&bad_amt, true).unwrap_err(),
            "note amount exceeds MAX_INT_8_BYTES"
        );

        // Max valid consensus amount i64::MAX is accepted.
        let max_valid = packet_for_note(
            LedgerNetwork::Signet,
            pk,
            ASSET_MSC,
            i64::MAX as u64,
            salt_from(23),
            &[],
        );
        assert!(view.import_packet(&max_valid, true).is_ok());

        // Restore must also reject asset == 0 and amount > i64::MAX.
        let valid_saved = view.serialize_notes();
        let saved_asset0 = valid_saved.replace(&format!("note=1,{},", i64::MAX), &format!("note=0,{},", i64::MAX));
        let mut r1 = PrivateViewState::from_seed(LedgerNetwork::Signet, seed).unwrap();
        assert!(r1.restore_notes(&saved_asset0).is_err());

        let saved_over = valid_saved.replace(&format!("note=1,{},", i64::MAX), &format!("note=1,{over_max},"));
        let mut r2 = PrivateViewState::from_seed(LedgerNetwork::Signet, seed).unwrap();
        assert!(r2.restore_notes(&saved_over).is_err());
    }
}
