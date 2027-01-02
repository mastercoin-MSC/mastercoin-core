//! Adversarial tests for confirmed-exit import: once a note's exit
//! nullifier is spent, a later L1 reorg must not restore it.
//!
//! Existing coverage already asserts:
//! - an L1-exited note cannot be spent in-pool
//!   (`vault_guaranteed_exit_e2e`)
//! - a duplicate exit import is refused
//!   (`exit_l1::producer_happy_path_and_double_import_refused`,
//!   `qa_round2_fix`, `redteam_trio`)
//! - a reorged-out exit is not importable into a fresh ledger
//!   (`exit_l1::producer_reorged_out_exit_not_importable`)
//!
//! The gap these tests close is the post-import case: after the
//! nullifier is spent, reorging the confirming block away — or
//! re-mining the same exit on the replacement chain — must leave
//! the spent fact in place.

use std::collections::BTreeMap;

use mastercoin_shielded::exit_l1::*;
use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::sha256::sha256;
use mastercoin_tx::SecretKey;
use mastercoin_wire::hash::hash160;
use mastercoin_wire::tx::{write_compact_size, OutPoint as WireOutPoint, Transaction, TxIn, TxOut};
use mastercoin_wire::Network;

const FUNDING_HEIGHT: u32 = 800_000;
const MIN_CONFS: u32 = 6;

fn holder_secret() -> [u8; 32] {
    sha256(b"exit-import-nullifier-release holder secret (regtest only)")
}
fn holder_pubkey() -> [u8; 33] {
    SecretKey::from_bytes(holder_secret(), Network::Regtest)
        .unwrap()
        .compressed_pubkey()
}
fn ops() -> [[u8; 33]; 3] {
    [
        synthetic_pubkey(b"op1"),
        synthetic_pubkey(b"op2"),
        synthetic_pubkey(b"op3"),
    ]
}
fn p2wpkh(pubkey: &[u8; 33]) -> Vec<u8> {
    let mut s = vec![0x00, 0x14];
    s.extend_from_slice(&hash160(pubkey));
    s
}
fn payout_spk() -> Vec<u8> {
    p2wpkh(&holder_pubkey())
}

fn make_pkg(label: &[u8], denomination: u64) -> ExitPackage {
    let preimage = sha256(label);
    let vault = VaultDescriptor::new(
        VaultOuterForm::default_form(),
        denomination,
        holder_pubkey(),
        ops(),
        FUNDING_HEIGHT,
        sha256(&preimage),
    )
    .unwrap();
    let mut seed = label.to_vec();
    seed.extend_from_slice(b"/outpoint");
    let op = Outpoint {
        tx_hash: sha256(&seed),
        vout: 0,
    };
    let mut note = [0u8; 33];
    note[0] = 0x02;
    seed.extend_from_slice(b"/note");
    note[1..].copy_from_slice(&sha256(&seed));
    let nullifier = derive_nullifier(&note, &op);
    ExitPackage::new(op, vault, preimage, nullifier, note).unwrap()
}

fn signed_exit_tx(pkg: &ExitPackage) -> Transaction {
    build_and_serialize_exit(
        pkg,
        &holder_secret(),
        2,
        pkg.vault.cltv_height(),
        &payout_spk(),
        &payout_spk(),
    )
    .unwrap()
    .tx
}

fn coinbase_tx(height: u32) -> Transaction {
    let mut ss = vec![0x03];
    ss.extend_from_slice(&height.to_le_bytes()[..3]);
    Transaction {
        version: 1,
        inputs: vec![TxIn {
            previous_output: WireOutPoint {
                txid: [0u8; 32],
                vout: 0xFFFF_FFFF,
            },
            script_sig: ss,
            sequence: 0xFFFF_FFFF,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: 5_000_000_000,
            script_pubkey: payout_spk(),
        }],
        lock_time: 0,
    }
}

fn make_raw_block(prev: [u8; 32], txs: &[Transaction], nonce: u32) -> Vec<u8> {
    let txids: Vec<[u8; 32]> = txs.iter().map(|t| t.txid_bytes()).collect();
    let header = BlockHeader {
        version: 1,
        prev_block_hash: prev,
        merkle_root: merkle_root(&txids),
        time: 1_700_000_000,
        bits: 0x207f_ffff,
        nonce,
    };
    let mut raw = header.serialize().to_vec();
    write_compact_size(&mut raw, txs.len());
    for t in txs {
        raw.extend_from_slice(&t.serialize());
    }
    raw
}

#[derive(Default)]
struct FakeChain {
    blocks: BTreeMap<u32, ([u8; 32], Vec<u8>)>,
}

impl FakeChain {
    fn append(&mut self, txs: &[Transaction], nonce: u32) -> [u8; 32] {
        let height = self.blocks.keys().max().map(|h| h + 1).unwrap_or(0);
        let prev = if height == 0 {
            [0u8; 32]
        } else {
            self.blocks[&(height - 1)].0
        };
        let mut all = vec![coinbase_tx(height)];
        all.extend_from_slice(txs);
        let raw = make_raw_block(prev, &all, nonce);
        let hash = parse_block(&raw).unwrap().block_hash;
        self.blocks.insert(height, (hash, raw));
        hash
    }
    fn reorg_replace(&mut self, height: u32, txs: &[Transaction], nonce: u32) {
        let prev = self.blocks[&(height - 1)].0;
        self.blocks.retain(|h, _| *h < height);
        let mut all = vec![coinbase_tx(height)];
        all.extend_from_slice(txs);
        let raw = make_raw_block(prev, &all, nonce);
        let hash = parse_block(&raw).unwrap().block_hash;
        self.blocks.insert(height, (hash, raw));
    }
}

impl ConfirmedChainView for FakeChain {
    fn tip_height(&self) -> Result<u32, String> {
        Ok(*self.blocks.keys().max().unwrap_or(&0))
    }
    fn block_hash_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, String> {
        Ok(self.blocks.get(&height).map(|(h, _)| *h))
    }
    fn raw_block(&self, block_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        Ok(self
            .blocks
            .values()
            .find(|(h, _)| h == block_hash)
            .map(|(_, r)| r.clone()))
    }
}

fn registry_with(pkg: &ExitPackage) -> BindingRegistry {
    let mut r = BindingRegistry::new(0);
    r.bind(
        &pkg.note_commitment,
        &pkg.vault_outpoint,
        pkg.vault.denomination_sats(),
    )
    .unwrap();
    r
}

/// Chain: 0..=1 filler, exit at 2, tip extended so the exit has 6 confs.
fn chain_with_exit(pkg: &ExitPackage) -> (FakeChain, u32) {
    let mut chain = FakeChain::default();
    chain.append(&[], 1);
    chain.append(&[], 2);
    chain.append(&[signed_exit_tx(pkg)], 3);
    for n in 4..=8 {
        chain.append(&[], n);
    }
    (chain, 2)
}

fn assert_exit_still_spent(ledger: &ExitLedger, pkg: &ExitPackage) {
    assert!(
        ledger.is_nullifier_spent(&pkg.nullifier),
        "spent exit nullifier must stay spent"
    );
    assert!(
        ledger.is_note_spent(&pkg.note_commitment),
        "exited note must stay spent"
    );
    assert!(ledger.is_exit_spent(&pkg.vault_outpoint, &pkg.nullifier));
}

/// After a confirmed exit is imported, reorging the confirming block
/// out of the best chain must not restore the spent nullifier, and a
/// later import of the orphaned evidence must spend nothing further.
#[test]
fn reorg_cannot_restore_spent_exit_nullifier() {
    let pkg = make_pkg(b"vault-reorg-spent", 100_000);
    let registry = registry_with(&pkg);
    let (mut chain, exit_height) = chain_with_exit(&pkg);
    let scanned = scan_block_at_height(&chain, exit_height, &registry, MIN_CONFS)
        .unwrap()
        .exits[0]
        .clone();

    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &scanned, MIN_CONFS),
        Ok(true)
    );
    assert_exit_still_spent(&ledger, &pkg);
    let spent_nullifiers = ledger.spent_nullifiers().clone();
    let spent_notes = ledger.spent_notes().clone();

    // Reorg: the confirming block is replaced by a block with no exit.
    chain.reorg_replace(exit_height, &[], 99);
    for n in 100..=104 {
        chain.append(&[], n);
    }

    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &scanned, MIN_CONFS),
        Err(ExitL1Error::ReorgedOut),
        "orphaned evidence must not re-enter the ledger"
    );
    assert_exit_still_spent(&ledger, &pkg);
    assert_eq!(ledger.spent_nullifiers(), &spent_nullifiers);
    assert_eq!(ledger.spent_notes(), &spent_notes);

    // Direct ledger import of the same evidence is still a double claim:
    // the reorg did not release the nullifier.
    assert_eq!(
        ledger.import_confirmed_exit(&registry, Some(&scanned.evidence)),
        Err(ForceExitError::DoubleClaim)
    );
    assert_exit_still_spent(&ledger, &pkg);
}

/// If the same exit is re-mined on the replacement chain after a reorg,
/// importing it again must still be refused and the original spent
/// nullifier must remain spent.
#[test]
fn reconfirmed_exit_after_reorg_cannot_respend_nullifier() {
    let pkg = make_pkg(b"vault-reorg-remine", 100_000);
    let registry = registry_with(&pkg);
    let (mut chain, exit_height) = chain_with_exit(&pkg);
    let scanned = scan_block_at_height(&chain, exit_height, &registry, MIN_CONFS)
        .unwrap()
        .exits[0]
        .clone();

    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &scanned, MIN_CONFS),
        Ok(true)
    );
    assert_exit_still_spent(&ledger, &pkg);

    // Reorg the original confirmation away, then re-mine the same exit
    // on the replacement chain and bury it to the same confirmation depth.
    chain.reorg_replace(exit_height, &[], 77);
    chain.append(&[signed_exit_tx(&pkg)], 78);
    for n in 79..=83 {
        chain.append(&[], n);
    }

    let rescanned = scan_block_at_height(&chain, exit_height + 1, &registry, MIN_CONFS)
        .unwrap()
        .exits[0]
        .clone();
    assert_eq!(rescanned.evidence.nullifier, pkg.nullifier);
    assert_ne!(
        rescanned.block_hash, scanned.block_hash,
        "replacement confirmation must be a different block"
    );

    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &rescanned, MIN_CONFS),
        Err(ExitL1Error::ForceExit(ForceExitError::DoubleClaim)),
        "re-mined exit must not spend the already-released nullifier again"
    );
    assert_exit_still_spent(&ledger, &pkg);

    // The original scanned evidence is still orphaned.
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &scanned, MIN_CONFS),
        Err(ExitL1Error::ReorgedOut)
    );
    assert_exit_still_spent(&ledger, &pkg);
}
