//! Public supply check for vaulted shielded BTC notes (design:
//! `doc/mastercoin/design/SUPPLY-CHECK.md`).
//!
//! Read-only verifier over PUBLIC data only: Bitcoin chain extracts
//! (vault UTXOs, confirmed exits) plus published epoch anchors (MSC1
//! checkpoint payloads with their quorum attestations and the binding
//! leaves committed under the anchored root). It never sees note
//! secrets, wallet keys, operator state, or the federation transcript.
//!
//! What it proves (and does not) is specified in SUPPLY-CHECK.md. In
//! short: exact total-outstanding vs total-locked for the shielded pool
//! is NOT publicly computable (M2 amounts are Pedersen-hidden and the
//! note/nullifier sets exist off-chain committed by a 32-byte root), so
//! this module checks the strongest honest replacement. Per epoch,
//! the published binding set must recompute to the anchored root, bind
//! each note to exactly one vault and each vault to exactly one note,
//! and every live binding's denomination must equal the value of a
//! real unspent vault UTXO on chain. Per exit, every confirmed exit
//! must spend its bound vault exactly once, under the canonical v2
//! vault script, with payout plus anchor plus fee equal to the vault
//! denomination and the (vault, nullifier) pair correctly derived.
//!
//! Residual trust (named in the spec, not hidden here): completeness
//! of the anchored binding set rests on the 2-of-3 quorum attestation
//! plus wallet-side T4 verification (`accept_note`); an unspent
//! vault's script is hash-hidden under P2WSH and is verified by the
//! holder's wallet at acceptance, not by this tool.

use std::collections::{BTreeMap, BTreeSet};

use mastercoin_wire::hex;

use crate::force_exit::{
    binding_leaf, derive_nullifier, detect_equivocation, wallet_verify_vault, BindingRegistry,
    ForceExitError, Outpoint, VaultDescriptor, VaultOuterForm, CLTV_INITIAL_DELAY,
    DENOMINATIONS_SATS,
};
use crate::sha256::sha256;
use crate::wal::{checkpoint_pool_tag, decode_checkpoint_opreturn};

// ---------------------------------------------------------------------------
// Public view: the ONLY input. Everything here is publishable data.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublicView {
    pub pool_id: Option<[u8; 32]>,
    pub operators: Vec<[u8; 33]>,
    pub checkpoints: Vec<PublicCheckpoint>,
    pub bindings: Vec<PublicBinding>,
    pub utxos: Vec<PublicUtxo>,
    pub exits: Vec<PublicExit>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicCheckpoint {
    pub epoch: u32,
    /// 48-byte MSC1 payload exactly as extracted from the L1 OP_RETURN.
    pub payload: Vec<u8>,
    /// Operator pubkeys attesting to this checkpoint (quorum-signed
    /// checkpoint published alongside the anchor; see spec section 4).
    pub signer_pubkeys: Vec<[u8; 33]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicBinding {
    pub epoch: u32,
    pub note_commitment: [u8; 33],
    pub vault_outpoint: Outpoint,
    pub denomination_sats: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicUtxo {
    pub outpoint: Outpoint,
    pub value_sats: u64,
    pub unspent: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicExit {
    pub vault_outpoint: Outpoint,
    pub nullifier: [u8; 32],
    pub note_commitment: [u8; 33],
    pub payout_sats: u64,
    pub anchor_sats: u64,
    pub fee_sats: u64,
    pub locktime: u32,
    pub preimage: [u8; 32],
    pub witness_script: Vec<u8>,
    pub script_pubkey: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Text wire format (v1). One record per line, '#' comments, hex lowercase.
// Documented in SUPPLY-CHECK.md section 5; this parser is the tool's only
// input path, so the checker can never be fed private state by accident.
// ---------------------------------------------------------------------------

fn hex_exact<const N: usize>(s: &str, what: &str) -> Result<[u8; N], String> {
    let v = hex::decode(s).map_err(|e| format!("{what}: bad hex: {e}"))?;
    let got = v.len();
    v.try_into()
        .map_err(|_| format!("{what}: expected {N} bytes, got {got}"))
}

fn parse_u<T: std::str::FromStr>(s: &str, what: &str) -> Result<T, String> {
    s.parse::<T>()
        .map_err(|_| format!("{what}: invalid number '{s}'"))
}

pub fn parse_public_view(text: &str) -> Result<PublicView, String> {
    let mut view = PublicView::default();
    for (ln, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = |e: String| format!("line {}: {}", ln + 1, e);
        let f: Vec<&str> = line.split_whitespace().collect();
        match f[0] {
            "pool" => {
                if f.len() != 2 || view.pool_id.is_some() {
                    return Err(at("expected exactly one 'pool <64hex>'".into()));
                }
                view.pool_id = Some(hex_exact::<32>(f[1], "pool").map_err(at)?);
            }
            "operators" => {
                if f.len() != 4 || !view.operators.is_empty() {
                    return Err(at("expected one 'operators <66hex> <66hex> <66hex>'".into()));
                }
                for s in &f[1..] {
                    view.operators.push(hex_exact::<33>(s, "operator").map_err(at)?);
                }
            }
            "checkpoint" => {
                if f.len() < 4 {
                    return Err(at("expected 'checkpoint <epoch> <96hex payload> <66hex signer>...'".into()));
                }
                let epoch = parse_u::<u32>(f[1], "checkpoint epoch").map_err(at)?;
                let payload = hex::decode(f[2]).map_err(|e| at(format!("checkpoint payload: {e}")))?;
                if payload.len() != 48 {
                    return Err(at(format!("checkpoint payload must be 48 bytes, got {}", payload.len())));
                }
                let mut signer_pubkeys = Vec::new();
                for s in &f[3..] {
                    signer_pubkeys.push(hex_exact::<33>(s, "checkpoint signer").map_err(at)?);
                }
                view.checkpoints.push(PublicCheckpoint { epoch, payload, signer_pubkeys });
            }
            "binding" => {
                if f.len() != 6 {
                    return Err(at("expected 'binding <epoch> <66hex note> <64hex tx> <vout> <denomination>'".into()));
                }
                view.bindings.push(PublicBinding {
                    epoch: parse_u::<u32>(f[1], "binding epoch").map_err(at)?,
                    note_commitment: hex_exact::<33>(f[2], "binding note").map_err(at)?,
                    vault_outpoint: Outpoint {
                        tx_hash: hex_exact::<32>(f[3], "binding vault tx").map_err(at)?,
                        vout: parse_u::<u32>(f[4], "binding vout").map_err(at)?,
                    },
                    denomination_sats: parse_u::<u64>(f[5], "binding denomination").map_err(at)?,
                });
            }
            "utxo" => {
                if f.len() != 5 {
                    return Err(at("expected 'utxo <64hex tx> <vout> <value> <unspent|spent>'".into()));
                }
                let unspent = match f[4] {
                    "unspent" => true,
                    "spent" => false,
                    other => return Err(at(format!("utxo state must be unspent|spent, got '{other}'"))),
                };
                view.utxos.push(PublicUtxo {
                    outpoint: Outpoint {
                        tx_hash: hex_exact::<32>(f[1], "utxo tx").map_err(at)?,
                        vout: parse_u::<u32>(f[2], "utxo vout").map_err(at)?,
                    },
                    value_sats: parse_u::<u64>(f[3], "utxo value").map_err(at)?,
                    unspent,
                });
            }
            "exit" => {
                if f.len() != 12 {
                    return Err(at("expected 'exit <64hex tx> <vout> <64hex nullifier> <66hex note> <payout> <anchor> <fee> <locktime> <64hex preimage> <witness hex> <spk hex>'".into()));
                }
                view.exits.push(PublicExit {
                    vault_outpoint: Outpoint {
                        tx_hash: hex_exact::<32>(f[1], "exit vault tx").map_err(at)?,
                        vout: parse_u::<u32>(f[2], "exit vout").map_err(at)?,
                    },
                    nullifier: hex_exact::<32>(f[3], "exit nullifier").map_err(at)?,
                    note_commitment: hex_exact::<33>(f[4], "exit note").map_err(at)?,
                    payout_sats: parse_u::<u64>(f[5], "exit payout").map_err(at)?,
                    anchor_sats: parse_u::<u64>(f[6], "exit anchor").map_err(at)?,
                    fee_sats: parse_u::<u64>(f[7], "exit fee").map_err(at)?,
                    locktime: parse_u::<u32>(f[8], "exit locktime").map_err(at)?,
                    preimage: hex_exact::<32>(f[9], "exit preimage").map_err(at)?,
                    witness_script: hex::decode(f[10]).map_err(|e| at(format!("exit witness: {e}")))?,
                    script_pubkey: hex::decode(f[11]).map_err(|e| at(format!("exit spk: {e}")))?,
                });
            }
            other => return Err(at(format!("unknown record '{other}'"))),
        }
    }
    if view.pool_id.is_none() {
        return Err("missing 'pool' record".into());
    }
    if view.operators.len() != 3 {
        return Err("missing or incomplete 'operators' record (need exactly 3)".into());
    }
    Ok(view)
}

pub fn render_public_view(view: &PublicView) -> String {
    let mut s = String::new();
    s.push_str("# mastercoin supply-check public view v1\n");
    if let Some(p) = &view.pool_id {
        s.push_str(&format!("pool {}\n", hex::encode(p)));
    }
    if view.operators.len() == 3 {
        s.push_str(&format!(
            "operators {} {} {}\n",
            hex::encode(&view.operators[0]),
            hex::encode(&view.operators[1]),
            hex::encode(&view.operators[2])
        ));
    }
    for c in &view.checkpoints {
        let signers: Vec<String> = c.signer_pubkeys.iter().map(|k| hex::encode(k)).collect();
        s.push_str(&format!("checkpoint {} {} {}\n", c.epoch, hex::encode(&c.payload), signers.join(" ")));
    }
    for b in &view.bindings {
        s.push_str(&format!(
            "binding {} {} {} {} {}\n",
            b.epoch,
            hex::encode(&b.note_commitment),
            hex::encode(&b.vault_outpoint.tx_hash),
            b.vault_outpoint.vout,
            b.denomination_sats
        ));
    }
    for u in &view.utxos {
        s.push_str(&format!(
            "utxo {} {} {} {}\n",
            hex::encode(&u.outpoint.tx_hash),
            u.outpoint.vout,
            u.value_sats,
            if u.unspent { "unspent" } else { "spent" }
        ));
    }
    for e in &view.exits {
        s.push_str(&format!(
            "exit {} {} {} {} {} {} {} {} {} {} {}\n",
            hex::encode(&e.vault_outpoint.tx_hash),
            e.vault_outpoint.vout,
            hex::encode(&e.nullifier),
            hex::encode(&e.note_commitment),
            e.payout_sats,
            e.anchor_sats,
            e.fee_sats,
            e.locktime,
            hex::encode(&e.preimage),
            hex::encode(&e.witness_script),
            hex::encode(&e.script_pubkey)
        ));
    }
    s
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct EpochReport {
    pub epoch: u32,
    pub anchored_bindings: usize,
    pub live_bindings: usize,
    pub bound_live_sats: u64,
    pub locked_live_sats: u64,
    pub failures: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ExitReport {
    pub vault_outpoint: Outpoint,
    pub denomination_sats: u64,
    pub payout_sats: u64,
    pub failures: Vec<String>,
}

impl Default for ExitReport {
    fn default() -> Self {
        Self {
            vault_outpoint: Outpoint { tx_hash: [0u8; 32], vout: 0 },
            denomination_sats: 0,
            payout_sats: 0,
            failures: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SupplyReport {
    pub epoch_reports: Vec<EpochReport>,
    pub exit_reports: Vec<ExitReport>,
    pub global_failures: Vec<String>,
    /// Live (unspent, unexited) anchored backing vs obligation.
    pub total_locked_live_sats: u64,
    pub total_bound_live_sats: u64,
    /// Confirmed exits whose backing checked out, in sats of denomination.
    pub total_exited_backed_sats: u64,
}

impl SupplyReport {
    pub fn passed(&self) -> bool {
        self.global_failures.is_empty()
            && self.epoch_reports.iter().all(|e| e.failures.is_empty())
            && self.exit_reports.iter().all(|e| e.failures.is_empty())
    }
    pub fn render(&self) -> String {
        let mut s = String::new();
        for e in &self.epoch_reports {
            s.push_str(&format!(
                "epoch {}: bindings={} live={} bound_live={} locked_live={} {}\n",
                e.epoch,
                e.anchored_bindings,
                e.live_bindings,
                e.bound_live_sats,
                e.locked_live_sats,
                if e.failures.is_empty() { "PASS" } else { "FAIL" }
            ));
            for f in &e.failures {
                s.push_str(&format!("  FAIL epoch {}: {}\n", e.epoch, f));
            }
        }
        for x in &self.exit_reports {
            s.push_str(&format!(
                "exit {}:{} denomination={} payout={} {}\n",
                hex::encode(&x.vault_outpoint.tx_hash),
                x.vault_outpoint.vout,
                x.denomination_sats,
                x.payout_sats,
                if x.failures.is_empty() { "PASS" } else { "FAIL" }
            ));
            for f in &x.failures {
                s.push_str(&format!("  FAIL exit: {}\n", f));
            }
        }
        for f in &self.global_failures {
            s.push_str(&format!("FAIL global: {}\n", f));
        }
        s.push_str(&format!(
            "summary: locked_live={} bound_live={} exited_backed={}\n",
            self.total_locked_live_sats, self.total_bound_live_sats, self.total_exited_backed_sats
        ));
        s.push_str(if self.passed() { "SUPPLY CHECK: PASS\n" } else { "SUPPLY CHECK: FAIL\n" });
        s
    }
}

// ---------------------------------------------------------------------------
// Canonical v2 witness-script parser (inverse of VaultDescriptor::witness_script)
// ---------------------------------------------------------------------------

struct ParsedWitness {
    holder_pubkey: [u8; 33],
    operator_pubkeys: [[u8; 33]; 3],
    cltv_height: u32,
    exit_preimage_hash: [u8; 32],
}

struct WitnessCursor<'a> {
    ws: &'a [u8],
    pos: usize,
}

impl<'a> WitnessCursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or("witness overflow")?;
        let out = self.ws.get(self.pos..end).ok_or("witness truncated")?;
        self.pos = end;
        Ok(out)
    }
    fn expect(&mut self, b: u8, what: &str) -> Result<(), String> {
        let got = self.take(1)?[0];
        if got != b {
            return Err(format!("witness: expected {what} (0x{b:02x}), got 0x{got:02x}"));
        }
        Ok(())
    }
    fn push33(&mut self, what: &str) -> Result<[u8; 33], String> {
        self.expect(0x21, what)?;
        self.take(33)?.try_into().map_err(|_| "witness key".to_string())
    }
}

fn parse_canonical_witness(ws: &[u8]) -> Result<ParsedWitness, String> {
    let mut c = WitnessCursor { ws, pos: 0 };
    c.expect(0x63, "OP_IF")?;
    let holder = c.push33("holder push")?;
    c.expect(0xad, "OP_CHECKSIGVERIFY")?;
    c.expect(0x52, "OP_2")?;
    let mut ops = [[0u8; 33]; 3];
    for op in &mut ops {
        *op = c.push33("operator push")?;
    }
    c.expect(0x53, "OP_3")?;
    c.expect(0xae, "OP_CHECKMULTISIG")?;
    c.expect(0x67, "OP_ELSE")?;
    // CLTV script number: one length byte then little-endian bytes.
    let nlen = c.take(1)?[0] as usize;
    if nlen == 0 || nlen > 4 {
        return Err(format!("witness: bad CLTV push length {nlen}"));
    }
    let nbytes = c.take(nlen)?.to_vec();
    if nbytes[nlen - 1] & 0x80 != 0 && nlen == 4 {
        // Negative or overflowing heights are not canonical here.
        return Err("witness: CLTV height out of range".into());
    }
    let mut cltv: u32 = 0;
    for (i, b) in nbytes.iter().enumerate() {
        cltv |= (*b as u32) << (8 * i);
    }
    c.expect(0xb1, "OP_CHECKLOCKTIMEVERIFY")?;
    c.expect(0x75, "OP_DROP")?;
    c.expect(0xa8, "OP_SHA256")?;
    c.expect(0x20, "preimage hash push")?;
    let preimage_hash: [u8; 32] = c.take(32)?.try_into().map_err(|_| "witness hash".to_string())?;
    c.expect(0x88, "OP_EQUALVERIFY")?;
    let holder2 = c.push33("exit holder push")?;
    if holder2 != holder {
        return Err("witness: cooperative and exit holder keys differ".into());
    }
    c.expect(0xac, "OP_CHECKSIG")?;
    c.expect(0x68, "OP_ENDIF")?;
    if c.pos != ws.len() {
        return Err(format!("witness: {} trailing bytes", ws.len() - c.pos));
    }
    Ok(ParsedWitness {
        holder_pubkey: holder,
        operator_pubkeys: ops,
        cltv_height: cltv,
        exit_preimage_hash: preimage_hash,
    })
}

// ---------------------------------------------------------------------------
// The check
// ---------------------------------------------------------------------------

pub fn check_supply(view: &PublicView, network_tag: u8) -> SupplyReport {
    let mut report = SupplyReport::default();
    let pool_id = view.pool_id.unwrap_or([0u8; 32]);
    let expected_tag = checkpoint_pool_tag(&pool_id);

    let utxo_by_outpoint: BTreeMap<( [u8; 32], u32), &PublicUtxo> =
        view.utxos.iter().map(|u| ((u.outpoint.tx_hash, u.outpoint.vout), u)).collect();
    if utxo_by_outpoint.len() != view.utxos.len() {
        report.global_failures.push("duplicate utxo outpoint in public view".into());
    }

    let binding_by_vault: BTreeMap<( [u8; 32], u32), &PublicBinding> =
        view.bindings.iter().map(|b| ((b.vault_outpoint.tx_hash, b.vault_outpoint.vout), b)).collect();

    // --- Equivocation across all published checkpoints (anyone can check).
    for i in 0..view.checkpoints.len() {
        for j in (i + 1)..view.checkpoints.len() {
            if let Some(ev) = detect_equivocation(&view.checkpoints[i].payload, &view.checkpoints[j].payload) {
                report.global_failures.push(format!(
                    "equivocation at epoch {}: two anchored roots {} vs {}",
                    ev.epoch,
                    hex::encode(&ev.root_a),
                    hex::encode(&ev.root_b)
                ));
            }
        }
    }

    // --- Per-epoch checks. The binding registry is cumulative: leaves are
    // appended in publication order and never removed (a rotated/exited
    // vault's leaf stays in the tree; liveness is a UTXO question).
    let mut registry = BindingRegistry::new(network_tag);
    let epochs: BTreeSet<u32> = view
        .checkpoints
        .iter()
        .map(|c| c.epoch)
        .chain(view.bindings.iter().map(|b| b.epoch))
        .collect();
    let exited_vaults: BTreeSet<( [u8; 32], u32)> =
        view.exits.iter().map(|e| (e.vault_outpoint.tx_hash, e.vault_outpoint.vout)).collect();

    for epoch in &epochs {
        let mut er = EpochReport { epoch: *epoch, ..Default::default() };
        // Checkpoint authenticity + anchored root for this epoch.
        let cps: Vec<&PublicCheckpoint> = view.checkpoints.iter().filter(|c| c.epoch == *epoch).collect();
        if cps.is_empty() {
            er.failures.push("no published checkpoint for epoch".into());
        }
        for b in view.bindings.iter().filter(|b| b.epoch == *epoch) {
            match registry.bind(&b.note_commitment, &b.vault_outpoint, b.denomination_sats) {
                Ok(_) => {}
                Err(ForceExitError::DoubleClaim) => er.failures.push(format!(
                    "binding {}:{} reuses a vault or a note (one note one vault)",
                    hex::encode(&b.vault_outpoint.tx_hash),
                    b.vault_outpoint.vout
                )),
                Err(e) => er.failures.push(format!("binding rejected: {e}")),
            }
            // Cross-check the leaf the registry committed against a direct
            // recomputation, so a future registry change cannot silently
            // commit to something else.
            let leaf = binding_leaf(&b.note_commitment, &b.vault_outpoint, b.denomination_sats, network_tag);
            if registry.leaves().last() != Some(&leaf) {
                // Only meaningful when bind() appended; duplicates already failed above.
                if registry.binding_index_for_vault(&b.vault_outpoint).is_some()
                    && !er.failures.iter().any(|f| f.contains("reuses"))
                {
                    er.failures.push("binding leaf does not match committed leaf".into());
                }
            }
            if !DENOMINATIONS_SATS.contains(&b.denomination_sats) {
                er.failures.push(format!(
                    "binding denomination {} is not a vault denomination",
                    b.denomination_sats
                ));
            }
            match utxo_by_outpoint.get(&(b.vault_outpoint.tx_hash, b.vault_outpoint.vout)) {
                None => er.failures.push(format!(
                    "bound vault {}:{} not found in chain UTXO view (no lock)",
                    hex::encode(&b.vault_outpoint.tx_hash),
                    b.vault_outpoint.vout
                )),
                Some(u) => {
                    if u.value_sats != b.denomination_sats {
                        er.failures.push(format!(
                            "under-backed binding: note bound at {} sats but vault {}:{} holds {} sats",
                            b.denomination_sats,
                            hex::encode(&b.vault_outpoint.tx_hash),
                            b.vault_outpoint.vout,
                            u.value_sats
                        ));
                    }
                }
            }
        }
        if let Err(e) = registry.audit() {
            er.failures.push(format!("binding registry audit failed: {e}"));
        }
        for cp in &cps {
            match decode_checkpoint_opreturn(&cp.payload) {
                Ok((tag, ep, root)) => {
                    if tag != Some(expected_tag) {
                        er.failures
                            .push("checkpoint pool tag does not match pool_id".into());
                    }
                    if ep != *epoch {
                        er.failures.push(format!("checkpoint epoch {ep} != view epoch {epoch}"));
                    }
                    if root != registry.root() {
                        er.failures.push(format!(
                            "anchored root {} != recomputed binding root {} (published set is not the anchored set)",
                            hex::encode(&root),
                            hex::encode(&registry.root())
                        ));
                    }
                }
                Err(e) => er.failures.push(format!("checkpoint payload undecodable: {e}")),
            }
            let distinct: BTreeSet<&[u8; 33]> = cp
                .signer_pubkeys
                .iter()
                .filter(|k| view.operators.contains(*k))
                .collect();
            if distinct.len() < 2 {
                er.failures.push(format!(
                    "checkpoint has {} distinct expected-operator attestations (need >= 2)",
                    distinct.len()
                ));
            }
        }
        // Liveness accounting at this epoch: bindings whose vault is still
        // unspent and not exited are live obligations backed by live locks.
        let mut live = 0usize;
        let mut bound_live = 0u64;
        let mut locked_live = 0u64;
        for b in view.bindings.iter().filter(|b| b.epoch <= *epoch) {
            let key = (b.vault_outpoint.tx_hash, b.vault_outpoint.vout);
            let is_live = utxo_by_outpoint
                .get(&key)
                .map(|u| u.unspent)
                .unwrap_or(false)
                && !exited_vaults.contains(&key);
            if is_live {
                live += 1;
                bound_live = bound_live.saturating_add(b.denomination_sats);
                if let Some(u) = utxo_by_outpoint.get(&key) {
                    locked_live = locked_live.saturating_add(u.value_sats);
                }
            }
        }
        er.anchored_bindings = registry.leaf_count();
        er.live_bindings = live;
        er.bound_live_sats = bound_live;
        er.locked_live_sats = locked_live;
        if bound_live != locked_live {
            er.failures.push(format!(
                "live bound {} sats != live locked {} sats",
                bound_live, locked_live
            ));
        }
        report.epoch_reports.push(er);
    }
    if let Some(last) = report.epoch_reports.last() {
        report.total_bound_live_sats = last.bound_live_sats;
        report.total_locked_live_sats = last.locked_live_sats;
    }

    // Spent bound vaults must be explained: an exit, or rotation cover
    // by a distinct successor binding. Unexplained spent backing means
    // a lock vanished without a public exit. A successor must (a) bind
    // a different vault outpoint, (b) be anchored in a strictly later
    // epoch than the spent binding (a rotation is published after the
    // vault it replaces was bound), (c) point at a vault that exists on
    // chain and is itself live or exited (not another vanished lock),
    // and (d) match the denomination. Each successor covers one vault.
    let spent_bindings: Vec<&PublicBinding> = view
        .bindings
        .iter()
        .filter(|b| {
            let key = (b.vault_outpoint.tx_hash, b.vault_outpoint.vout);
            matches!(utxo_by_outpoint.get(&key), Some(u) if !u.unspent)
                && !exited_vaults.contains(&key)
        })
        .collect();
    let mut successors: Vec<&PublicBinding> = view
        .bindings
        .iter()
        .filter(|b| {
            let key = (b.vault_outpoint.tx_hash, b.vault_outpoint.vout);
            match utxo_by_outpoint.get(&key) {
                Some(u) => u.unspent || exited_vaults.contains(&key),
                None => false,
            }
        })
        .collect();
    for spent in &spent_bindings {
        let pos = successors.iter().position(|s| {
            s.vault_outpoint != spent.vault_outpoint
                && s.epoch > spent.epoch
                && s.denomination_sats == spent.denomination_sats
        });
        if let Some(i) = pos {
            successors.remove(i);
        } else {
            report.global_failures.push(format!(
                "bound vault of {} sats is spent with no confirmed exit and no successor binding (backing vanished)",
                spent.denomination_sats
            ));
        }
    }

    // --- Per-exit checks.
    let mut seen_nullifiers: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut seen_exit_vaults: BTreeSet<( [u8; 32], u32)> = BTreeSet::new();
    for e in &view.exits {
        let mut xr = ExitReport {
            vault_outpoint: e.vault_outpoint,
            denomination_sats: 0,
            payout_sats: e.payout_sats,
            ..Default::default()
        };
        let key = (e.vault_outpoint.tx_hash, e.vault_outpoint.vout);
        if !seen_exit_vaults.insert(key) {
            xr.failures.push("vault exited twice".into());
        }
        if !seen_nullifiers.insert(e.nullifier) {
            xr.failures.push("nullifier published by two exits (double claim)".into());
        }
        match binding_by_vault.get(&key) {
            None => xr.failures.push("exit spends a vault with no anchored binding".into()),
            Some(b) => {
                xr.denomination_sats = b.denomination_sats;
                if b.note_commitment != e.note_commitment {
                    xr.failures.push("exit note does not match bound note".into());
                }
            }
        }
        if e.nullifier != derive_nullifier(&e.note_commitment, &e.vault_outpoint) {
            xr.failures.push("(vault, nullifier) pair does not verify".into());
        }
        match utxo_by_outpoint.get(&key) {
            None => xr.failures.push("exited vault not in chain UTXO view".into()),
            Some(u) => {
                if u.unspent {
                    xr.failures.push("exit claims a vault that is still unspent".into());
                }
                if xr.denomination_sats != 0 && u.value_sats != xr.denomination_sats {
                    xr.failures.push(format!(
                        "vault value {} != bound denomination {}",
                        u.value_sats, xr.denomination_sats
                    ));
                }
            }
        }
        match parse_canonical_witness(&e.witness_script) {
            Err(m) => xr.failures.push(format!("non-canonical vault script: {m}")),
            Ok(p) => {
                if p.operator_pubkeys != view.operators.as_slice() {
                    xr.failures
                        .push("vault script operators differ from pool operators".into());
                }
                if e.locktime < p.cltv_height {
                    xr.failures.push(format!(
                        "exit locktime {} before CLTV {}",
                        e.locktime, p.cltv_height
                    ));
                }
                if sha256(&e.preimage) != p.exit_preimage_hash {
                    xr.failures.push("exit preimage does not match vault hashlock".into());
                }
                // Rebuild a descriptor through the public constructor and
                // run the wallet's own canonical-script gate. The witness
                // script does not commit to funding height or rebind count
                // (only to the CLTV height), so derive the rebind-0 funding
                // height that yields exactly the parsed CLTV; any
                // ladder-consistent pair produces the identical script.
                if xr.denomination_sats != 0 {
                    match p.cltv_height.checked_sub(CLTV_INITIAL_DELAY) {
                        Some(funding) => match VaultDescriptor::new(
                            VaultOuterForm::P2wsh,
                            xr.denomination_sats,
                            p.holder_pubkey,
                            p.operator_pubkeys,
                            funding,
                            p.exit_preimage_hash,
                        ) {
                            Ok(desc) => {
                                if let Err(err) =
                                    wallet_verify_vault(&desc, &e.script_pubkey, &e.witness_script)
                                {
                                    xr.failures
                                        .push(format!("wallet script verification failed: {err}"));
                                }
                            }
                            Err(err) => xr
                                .failures
                                .push(format!("wallet script verification failed: {err}")),
                        },
                        None => xr.failures.push(
                            "vault CLTV below initial delay (no valid descriptor)".into(),
                        ),
                    }
                }
            }
        }
        if xr.denomination_sats != 0 {
            let total = e
                .payout_sats
                .checked_add(e.anchor_sats)
                .and_then(|v| v.checked_add(e.fee_sats));
            match total {
                Some(t) if t == xr.denomination_sats => {}
                _ => xr.failures.push(format!(
                    "exit value leak: payout {} + anchor {} + fee {} != denomination {}",
                    e.payout_sats, e.anchor_sats, e.fee_sats, xr.denomination_sats
                )),
            }
            if e.payout_sats == 0 {
                xr.failures.push("zero-payout exit".into());
            }
            if xr.failures.is_empty() {
                report.total_exited_backed_sats =
                    report.total_exited_backed_sats.saturating_add(xr.denomination_sats);
            }
        }
        report.exit_reports.push(xr);
    }

    report
}

// ---------------------------------------------------------------------------
// Regtest-style scenario harness (mirrors force_exit::L1Harness usage).
// Builds a peg-in -> transfer (rotation) -> exit public view from PUBLIC
// data only, using synthetic keys. Used by the example generator and the
// integration tests; never touches a live system.
// ---------------------------------------------------------------------------

pub mod harness {
    use super::*;
    use crate::force_exit::{
        plan_direct_pegin, plan_rotation, quorum_checkpoint, synthetic_pubkey, ExitPackage,
        L1Harness,
    };

    pub struct Scenario {
        pub view: PublicView,
        pub description: String,
    }

    fn note_commitment(label: &[u8]) -> [u8; 33] {
        let mut n = [0u8; 33];
        n[0] = 0x02;
        n[1..].copy_from_slice(&sha256(label));
        n
    }

    /// Positive scenario: peg in 210_000 sats (vaults 100k + 100k + 10k),
    /// rotate the first 100k vault to a second holder (the transfer),
    /// then exit the rotated vault with operators dead, after CLTV.
    pub fn build_positive_scenario() -> Scenario {
        let ops: [[u8; 33]; 3] = [
            synthetic_pubkey(b"op1"),
            synthetic_pubkey(b"op2"),
            synthetic_pubkey(b"op3"),
        ];
        let holder_a = synthetic_pubkey(b"holder-A");
        let holder_b = synthetic_pubkey(b"holder-B");
        let pool_id = [42u8; 32];
        let seed = [7u8; 32];
        let plan = plan_direct_pegin(210_000, holder_a, ops, 800_000, &seed).unwrap();
        assert_eq!(plan.vaults.len(), 3);

        let mut registry = BindingRegistry::new(0);
        let mut view = PublicView {
            pool_id: Some(pool_id),
            operators: ops.to_vec(),
            ..Default::default()
        };
        let mut l1 = L1Harness::new(800_000);
        for (op, v) in &plan.vaults {
            l1.fund_vault(*op, v.clone());
        }
        for pkg in &plan.exit_packages {
            registry
                .bind(&pkg.note_commitment, &pkg.vault_outpoint, pkg.vault.denomination_sats())
                .unwrap();
            view.bindings.push(PublicBinding {
                epoch: 1,
                note_commitment: pkg.note_commitment,
                vault_outpoint: pkg.vault_outpoint,
                denomination_sats: pkg.vault.denomination_sats(),
            });
        }
        let cp1 = quorum_checkpoint(&pool_id, 1, &registry, vec![ops[0], ops[1]]);
        view.checkpoints.push(PublicCheckpoint {
            epoch: 1,
            payload: cp1.payload.clone(),
            signer_pubkeys: cp1.signer_pubkeys.clone(),
        });

        // Transfer: rotate vault 0 (100k) from holder A to holder B.
        let new_op = Outpoint { tx_hash: sha256(b"rotated-vault-tx"), vout: 0 };
        let new_preimage = [5u8; 32];
        let rot = plan_rotation(&plan.vaults[0], new_op, holder_b, sha256(&new_preimage)).unwrap();
        // Rotation confirms on L1: old vault spent, new vault funded.
        l1.utxos.remove(&(plan.vaults[0].0.tx_hash, plan.vaults[0].0.vout));
        l1.fund_vault(new_op, rot.new_vault.clone());
        let note_b = note_commitment(b"note-holder-B");
        registry.bind(&note_b, &new_op, rot.new_vault.denomination_sats()).unwrap();
        view.bindings.push(PublicBinding {
            epoch: 2,
            note_commitment: note_b,
            vault_outpoint: new_op,
            denomination_sats: rot.new_vault.denomination_sats(),
        });
        let cp2 = quorum_checkpoint(&pool_id, 2, &registry, vec![ops[0], ops[2]]);
        view.checkpoints.push(PublicCheckpoint {
            epoch: 2,
            payload: cp2.payload.clone(),
            signer_pubkeys: cp2.signer_pubkeys.clone(),
        });

        // Exit: operators die; holder B exits the rotated vault alone.
        let pkg_b = ExitPackage::new(
            new_op,
            rot.new_vault.clone(),
            new_preimage,
            derive_nullifier(&note_b, &new_op),
            note_b,
        )
        .unwrap();
        l1.kill_all_operators();
        l1.advance_to(rot.new_vault.cltv_height());
        let exit_tx = l1.mine_unilateral_exit(&pkg_b, 2).unwrap();
        view.exits.push(PublicExit {
            vault_outpoint: new_op,
            nullifier: exit_tx.nullifier,
            note_commitment: note_b,
            payout_sats: exit_tx.payout_sats,
            anchor_sats: exit_tx.anchor_sats,
            fee_sats: exit_tx.fee_sats,
            locktime: exit_tx.locktime,
            preimage: new_preimage,
            witness_script: rot.new_vault.witness_script(),
            script_pubkey: rot.new_vault.script_pubkey().unwrap(),
        });

        // Chain UTXO extract: every vault ever bound, with spent flags.
        let mut all_vaults: Vec<(Outpoint, u64)> = plan
            .vaults
            .iter()
            .map(|(op, v)| (*op, v.denomination_sats()))
            .collect();
        all_vaults.push((new_op, rot.new_vault.denomination_sats()));
        for (op, value) in all_vaults {
            view.utxos.push(PublicUtxo {
                outpoint: op,
                value_sats: value,
                unspent: l1.is_unspent(&op),
            });
        }
        Scenario {
            view,
            description: "peg-in 210000 (100k+100k+10k), rotate 100k A->B, exit rotated vault after CLTV with operators dead".into(),
        }
    }

    /// Negative scenario: identical honest history, but the epoch-2
    /// anchored set additionally binds a note at 1_000_000 sats to a
    /// real on-chain output holding only 10_000 sats (operators anchor
    /// an under-backed note). The checker must FAIL.
    pub fn build_negative_scenario() -> Scenario {
        let mut sc = build_positive_scenario();
        let pool_id = sc.view.pool_id.unwrap();
        let ops = sc.view.operators.clone();
        // Rebuild the anchored registry including the fraudulent binding
        // so the root still verifies: the fraud is in the chain values,
        // which is exactly what a third party can check.
        let mut registry = BindingRegistry::new(0);
        for b in sc.view.bindings.iter().filter(|b| b.epoch == 1) {
            registry.bind(&b.note_commitment, &b.vault_outpoint, b.denomination_sats).unwrap();
        }
        let fake_note = note_commitment(b"note-unbacked");
        let fake_op = Outpoint { tx_hash: sha256(b"small-payment-tx"), vout: 1 };
        // Keep epoch-2 honest binding, then add the fraudulent one.
        for b in sc.view.bindings.iter().filter(|b| b.epoch == 2) {
            registry.bind(&b.note_commitment, &b.vault_outpoint, b.denomination_sats).unwrap();
        }
        registry.bind(&fake_note, &fake_op, 1_000_000).unwrap();
        sc.view.bindings.push(PublicBinding {
            epoch: 2,
            note_commitment: fake_note,
            vault_outpoint: fake_op,
            denomination_sats: 1_000_000,
        });
        sc.view.utxos.push(PublicUtxo {
            outpoint: fake_op,
            value_sats: 10_000,
            unspent: true,
        });
        // Re-anchor epoch 2 over the fraudulent set (2-of-3 colluding).
        let payload = crate::force_exit::anchor_binding_root(&pool_id, 2, &registry).to_vec();
        for cp in sc.view.checkpoints.iter_mut().filter(|c| c.epoch == 2) {
            cp.payload = payload.clone();
            cp.signer_pubkeys = vec![ops[0], ops[1]];
        }
        sc.description =
            "under-backed: epoch 2 anchors a 1000000-sat note against a 10000-sat output".into();
        sc
    }
}

#[cfg(test)]
mod tests {
    use super::harness::{build_negative_scenario, build_positive_scenario};
    use super::*;

    #[test]
    fn positive_scenario_passes() {
        let sc = build_positive_scenario();
        let report = check_supply(&sc.view, 0);
        assert!(report.passed(), "{}", report.render());
        assert_eq!(report.total_locked_live_sats, 110_000);
        assert_eq!(report.total_bound_live_sats, 110_000);
        assert_eq!(report.total_exited_backed_sats, 100_000);
    }

    #[test]
    fn negative_scenario_fails() {
        let sc = build_negative_scenario();
        let report = check_supply(&sc.view, 0);
        assert!(!report.passed(), "under-backed view must FAIL:\n{}", report.render());
        assert!(
            report
                .epoch_reports
                .iter()
                .flat_map(|e| &e.failures)
                .any(|f| f.contains("under-backed")),
            "{}",
            report.render()
        );
    }

    #[test]
    fn vanished_backing_fails_e6() {
        // Attack: a bound vault is spent with no confirmed exit and no
        // later-epoch successor binding. Its own denomination must not
        // cover itself; E6 must refuse it by name.
        let mut sc = build_positive_scenario();
        let target = sc
            .view
            .bindings
            .iter()
            .find(|b| b.denomination_sats == 10_000)
            .unwrap()
            .vault_outpoint;
        for u in sc.view.utxos.iter_mut().filter(|u| u.outpoint == target) {
            u.unspent = false;
        }
        let report = check_supply(&sc.view, 0);
        assert!(!report.passed(), "vanished backing must FAIL:\n{}", report.render());
        assert!(
            report.global_failures.iter().any(|f| f.contains("backing vanished")),
            "{}",
            report.render()
        );
    }

    #[test]
    fn view_roundtrips_through_text() {
        let sc = build_positive_scenario();
        let text = render_public_view(&sc.view);
        let parsed = parse_public_view(&text).unwrap();
        assert_eq!(parsed, sc.view);
        assert!(check_supply(&parsed, 0).passed());
    }
}
