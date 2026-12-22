//! Unit/integration tests for the #306 L1 wiring (`exit_l1`):
//! serializer round-trip + malformed-descriptor refusals, and the
//! confirmed-block evidence producer's wrong-block / unconfirmed /
//! reorged-out refusals against an in-memory fake chain. The live
//! regtest end-to-end (real node, real blocks) is
//! `tests/exit_l1_regtest_e2e.rs`.

use std::collections::BTreeMap;

use mastercoin_shielded::exit_l1::*;
use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::pool_server::{LineageState, ShieldedPoolState, SpentHow};
use mastercoin_shielded::secp256k1::Scalar;
use mastercoin_shielded::triptych::compute_triptych_nullifier;

/// Register a lineage for `commitment` under a synthetic note
/// secret, at REGISTRY level: these exit fixtures have no pool
/// note (the commitment is synthetic bytes, never pegged in),
/// and production `register_bound_note` now rightly requires
/// the stored pool note's `note_pk` (Gemini round 3 B-1 — the
/// DLEQ-bound production path is attacked in
/// `tests/canonical_spent_registry.rs`). What these tests need
/// from the setup is only the lineage itself. Returns the key
/// image bytes for pool-spend marking.
fn register_synthetic_lineage(
    pool: &mut ShieldedPoolState,
    commitment: &[u8; 33],
) -> [u8; 33] {
    let sk = Scalar::from_u64(4242);
    let key_image = compute_triptych_nullifier(sk).to_bytes();
    pool.spent_registry
        .register_lineage_for_key_image(commitment, &key_image)
        .unwrap();
    key_image
}
use mastercoin_shielded::sha256::sha256;
use mastercoin_tx::SecretKey;
use mastercoin_wire::hash::hash160;
use mastercoin_wire::tx::{write_compact_size, OutPoint as WireOutPoint, Transaction, TxIn, TxOut};
use mastercoin_wire::Network;

const FUNDING_HEIGHT: u32 = 800_000;

fn holder_secret() -> [u8; 32] {
    sha256(b"exit-l1 test holder secret (regtest only)")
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

fn make_exit(pkg: &ExitPackage) -> ExitTx {
    build_unilateral_exit(pkg, 2, pkg.vault.cltv_height()).unwrap()
}

// --- Serializer ---

#[test]
fn serializer_round_trip_and_accounting() {
    let pkg = make_pkg(b"vault-a", 100_000);
    let exit = make_exit(&pkg);
    let ser =
        serialize_exit_tx(&exit, &pkg, &holder_secret(), &payout_spk(), &payout_spk()).unwrap();
    // Exact accounting: fee is paid from the vault.
    assert_eq!(ser.payout_sats + ser.anchor_sats + ser.fee_sats, 100_000);
    assert_eq!(ser.fee_sats, EXIT_TX_MAX_VSIZE_VB * 2); // true-vsize bound * 2 (540-F4)
    assert_eq!(ser.payout_sats, 100_000 - EXIT_TX_MAX_VSIZE_VB * 2 - CPFP_ANCHOR_SATS);
    // Parse the raw bytes back: identical descriptor + witness.
    let tx = Transaction::deserialize(&ser.raw).unwrap();
    assert_eq!(tx, ser.tx);
    assert_eq!(tx.txid_hex(), ser.txid_hex);
    let parsed = parse_exit_transaction(&tx).unwrap();
    assert_eq!(parsed.to_exit_tx(100_000).unwrap(), exit);
    assert_eq!(parsed.preimage, pkg.preimage);
    assert_eq!(parsed.witness_script, pkg.vault.witness_script());
    assert_eq!(parsed.locktime, pkg.vault.cltv_height());
    // Production witness rules, checked on the wire bytes.
    let w = &tx.inputs[0].witness;
    assert_eq!(w.len(), 4);
    assert!(
        w[2].is_empty(),
        "OP_IF selector must be the empty vector (MINIMALIF)"
    );
    assert_eq!(tx.inputs[0].sequence, EXIT_SEQUENCE);
    assert_eq!(tx.version, 2);
    assert_eq!(tx.outputs[1].value, 0);
    assert_eq!(
        parse_mcex_opreturn(&tx.outputs[1].script_pubkey),
        Some(exit.nullifier)
    );
    // build_and_serialize_exit is the same path end to end.
    let via_wallet = build_and_serialize_exit(
        &pkg,
        &holder_secret(),
        2,
        pkg.vault.cltv_height(),
        &payout_spk(),
        &payout_spk(),
    )
    .unwrap();
    assert_eq!(via_wallet.raw, ser.raw);
}

#[test]
fn serializer_refuses_mutated_descriptors() {
    let pkg = make_pkg(b"vault-mut", 100_000);
    let good = make_exit(&pkg);
    let run = |exit: &ExitTx| {
        serialize_exit_tx(exit, &pkg, &holder_secret(), &payout_spk(), &payout_spk())
    };
    assert!(run(&good).is_ok());

    let mut e = good.clone();
    e.sequence = 0xFFFF_FFFF; // would disable the CLTV locktime
    assert_eq!(run(&e), Err(ExitL1Error::SequenceMismatch));

    let mut e = good.clone();
    e.sequence = 0;
    assert_eq!(run(&e), Err(ExitL1Error::SequenceMismatch));

    let mut e = good.clone();
    e.locktime -= 1;
    assert_eq!(run(&e), Err(ExitL1Error::LocktimeMismatch));

    let mut e = good.clone();
    e.vault_outpoint.vout = 9;
    assert_eq!(run(&e), Err(ExitL1Error::VaultOutpointMismatch));

    let mut e = good.clone();
    e.nullifier[0] ^= 1;
    assert_eq!(run(&e), Err(ExitL1Error::NullifierMismatch));

    let mut e = good.clone();
    e.nullifier_opreturn.truncate(10);
    assert_eq!(run(&e), Err(ExitL1Error::OpReturnMismatch));

    let mut e = good.clone();
    e.nullifier_opreturn = b"XXXX".to_vec();
    e.nullifier_opreturn.extend_from_slice(&e.nullifier);
    assert_eq!(run(&e), Err(ExitL1Error::OpReturnMismatch));

    let mut e = good.clone();
    e.anchor_sats = 999;
    assert_eq!(run(&e), Err(ExitL1Error::AnchorMismatch));

    let mut e = good.clone();
    e.payout_sats += 1; // now overpays: sum != denomination
    assert_eq!(run(&e), Err(ExitL1Error::AmountMismatch));

    let mut e = good.clone();
    e.fee_sats = 0;
    e.payout_sats += good.fee_sats;
    assert_eq!(run(&e), Err(ExitL1Error::ZeroFee));

    let mut e = good.clone();
    e.payout_sats = 545;
    e.fee_sats = 100_000 - 545 - e.anchor_sats;
    assert_eq!(run(&e), Err(ExitL1Error::DustPayout));
}

#[test]
fn serializer_refuses_bad_key_material_and_scripts() {
    let pkg = make_pkg(b"vault-key", 100_000);
    let exit = make_exit(&pkg);
    // Wrong holder secret.
    let other = sha256(b"not the holder");
    assert_eq!(
        serialize_exit_tx(&exit, &pkg, &other, &payout_spk(), &payout_spk()),
        Err(ExitL1Error::BadHolderKey)
    );
    // Zero secret.
    assert_eq!(
        serialize_exit_tx(&exit, &pkg, &[0u8; 32], &payout_spk(), &payout_spk()),
        Err(ExitL1Error::BadHolderKey)
    );
    // Non-standard payout script.
    assert_eq!(
        serialize_exit_tx(&exit, &pkg, &holder_secret(), &[0x51, 0xac], &payout_spk()),
        Err(ExitL1Error::NonStandardScript("payout scriptPubKey"))
    );
    // Package with a mutated preimage fails the package re-check.
    let mut bad_pkg = pkg.clone();
    bad_pkg.preimage[0] ^= 1;
    assert_eq!(
        serialize_exit_tx(
            &exit,
            &bad_pkg,
            &holder_secret(),
            &payout_spk(),
            &payout_spk()
        ),
        Err(ExitL1Error::ForceExit(ForceExitError::BadPreimage))
    );
    // Package with a swapped nullifier fails pair re-derivation.
    let mut bad_pkg = pkg.clone();
    bad_pkg.nullifier[0] ^= 1;
    assert!(matches!(
        serialize_exit_tx(
            &exit,
            &bad_pkg,
            &holder_secret(),
            &payout_spk(),
            &payout_spk()
        ),
        Err(ExitL1Error::ForceExit(ForceExitError::BindingMismatch))
    ));
    // Exit built pre-CLTV is refused by the wallet-path helper.
    assert!(matches!(
        build_and_serialize_exit(
            &pkg,
            &holder_secret(),
            2,
            FUNDING_HEIGHT,
            &payout_spk(),
            &payout_spk()
        ),
        Err(ExitL1Error::ForceExit(ForceExitError::CltvNotMature))
    ));
}

#[test]
fn strict_parser_rejects_non_exit_shapes() {
    let pkg = make_pkg(b"vault-parse", 100_000);
    let ser = build_and_serialize_exit(
        &pkg,
        &holder_secret(),
        2,
        pkg.vault.cltv_height(),
        &payout_spk(),
        &payout_spk(),
    )
    .unwrap();
    // Death-drill defect class: 0x00 OP_IF selector.
    let mut tx = ser.tx.clone();
    tx.inputs[0].witness[2] = vec![0x00];
    assert!(matches!(
        parse_exit_transaction(&tx),
        Err(ExitL1Error::NotAnExitTx(_))
    ));
    // Missing witnessScript.
    let mut tx = ser.tx.clone();
    tx.inputs[0].witness.truncate(3);
    assert!(matches!(
        parse_exit_transaction(&tx),
        Err(ExitL1Error::NotAnExitTx(_))
    ));
    // Final sequence.
    let mut tx = ser.tx.clone();
    tx.inputs[0].sequence = 0xFFFF_FFFF;
    assert!(matches!(
        parse_exit_transaction(&tx),
        Err(ExitL1Error::NotAnExitTx(_))
    ));
    // Valued OP_RETURN.
    let mut tx = ser.tx.clone();
    tx.outputs[1].value = 1;
    assert!(matches!(
        parse_exit_transaction(&tx),
        Err(ExitL1Error::NotAnExitTx(_))
    ));
    // Wrong sighash type.
    let mut tx = ser.tx.clone();
    let n = tx.inputs[0].witness[0].len();
    tx.inputs[0].witness[0][n - 1] = 0x81;
    assert!(matches!(
        parse_exit_transaction(&tx),
        Err(ExitL1Error::NotAnExitTx(_))
    ));
}

// --- Evidence producer over a fake chain ---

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
    /// height -> (hash, raw block)
    blocks: BTreeMap<u32, ([u8; 32], Vec<u8>)>,
}

impl FakeChain {
    /// Append a block of `txs` on top of the current tip; returns its hash.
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
    fn raw_at(&self, height: u32) -> Vec<u8> {
        self.blocks[&height].1.clone()
    }
    /// Reorg: replace the block at `height` (and drop above) with a
    /// different block, as if the original forked away.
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

/// Chain: 0..=1 filler, exit at 2, tip extended to 7 (6 confs).
fn chain_with_exit(pkg: &ExitPackage) -> (FakeChain, u32) {
    let mut chain = FakeChain::default();
    chain.append(&[], 1);
    chain.append(&[], 2);
    chain.append(&[signed_exit_tx(pkg)], 3); // height 2
    for n in 4..=8 {
        chain.append(&[], n);
    }
    (chain, 2)
}

#[test]
fn producer_happy_path_and_double_import_refused() {
    let pkg = make_pkg(b"vault-evid", 100_000);
    let registry = registry_with(&pkg);
    let (chain, exit_height) = chain_with_exit(&pkg);
    let scan = scan_block_at_height(&chain, exit_height, &registry, 6).unwrap();
    assert_eq!(scan.exits.len(), 1);
    assert!(scan.ignored.is_empty());
    let scanned = &scan.exits[0];
    assert_eq!(scanned.evidence.vault_outpoint, pkg.vault_outpoint);
    assert_eq!(scanned.evidence.nullifier, pkg.nullifier);
    assert_eq!(scanned.confirmations_at_scan, 6);

    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, scanned, 6),
        Ok(true)
    );
    assert!(ledger.is_note_spent(&pkg.note_commitment));
    assert!(ledger.is_nullifier_spent(&pkg.nullifier));
    // No double-import of the same evidence.
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, scanned, 6),
        Err(ExitL1Error::ForceExit(ForceExitError::DoubleClaim))
    );
    // Blocks without the exit produce nothing.
    let empty = scan_block_at_height(&chain, 1, &registry, 6).unwrap();
    assert!(empty.exits.is_empty());
}

#[test]
fn producer_refuses_wrong_block_unconfirmed_and_shallow() {
    let pkg = make_pkg(b"vault-wrongblk", 100_000);
    let registry = registry_with(&pkg);
    let (chain, exit_height) = chain_with_exit(&pkg);
    let raw_exit_block = chain.raw_at(exit_height);

    // The exit block's BYTES presented at a different height.
    assert_eq!(
        scan_confirmed_block(&chain, exit_height - 1, &raw_exit_block, &registry, 1),
        Err(ExitL1Error::WrongBlock)
    );
    assert_eq!(
        scan_confirmed_block(&chain, exit_height + 1, &raw_exit_block, &registry, 1),
        Err(ExitL1Error::WrongBlock)
    );
    // Height beyond the tip: not confirmed at all.
    let tip = chain.tip_height().unwrap();
    assert_eq!(
        scan_block_at_height(&chain, tip + 1, &registry, 1),
        Err(ExitL1Error::UnconfirmedHeight)
    );
    assert_eq!(
        scan_confirmed_block(&chain, tip + 5, &raw_exit_block, &registry, 1),
        Err(ExitL1Error::UnconfirmedHeight)
    );
    // Too shallow for the stated policy (exit block has 6 confs here).
    assert_eq!(
        scan_block_at_height(&chain, exit_height, &registry, 7),
        Err(ExitL1Error::InsufficientConfirmations { have: 6, need: 7 })
    );
    // min_confirmations must be stated.
    assert_eq!(
        scan_block_at_height(&chain, exit_height, &registry, 0),
        Err(ExitL1Error::InvalidMinConfirmations)
    );
    // Tampered tx set under the real header: merkle root catches it.
    let mut tampered = raw_exit_block.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    assert!(matches!(
        scan_confirmed_block(&chain, exit_height, &tampered, &registry, 1),
        Err(ExitL1Error::MerkleMismatch) | Err(ExitL1Error::MalformedBlock(_))
    ));
}

#[test]
fn producer_reorged_out_exit_not_importable() {
    let pkg = make_pkg(b"vault-reorg", 100_000);
    let registry = registry_with(&pkg);
    let (mut chain, exit_height) = chain_with_exit(&pkg);
    let scanned = scan_block_at_height(&chain, exit_height, &registry, 6)
        .unwrap()
        .exits[0]
        .clone();
    let orphaned_raw = chain.raw_at(exit_height);

    // Reorg: the exit block is replaced by a block without the exit.
    chain.reorg_replace(exit_height, &[], 99);
    for n in 100..=104 {
        chain.append(&[], n);
    }
    // Import of the previously scanned evidence is refused...
    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &scanned, 6),
        Err(ExitL1Error::ReorgedOut)
    );
    assert!(!ledger.is_note_spent(&pkg.note_commitment));
    // ...and re-scanning the orphaned bytes no longer verifies.
    assert_eq!(
        scan_confirmed_block(&chain, exit_height, &orphaned_raw, &registry, 1),
        Err(ExitL1Error::WrongBlock)
    );
    // The replacement block scans clean with no exits.
    let scan = scan_block_at_height(&chain, exit_height, &registry, 6).unwrap();
    assert!(scan.exits.is_empty());
}

/// Slice 3 (#306): the CANONICAL scanned import writes the pool's
/// `SpentRegistry` — not just the `ExitLedger` — so the in-pool
/// spend paths (which consult only the registry) refuse the exited
/// note. Before this wiring, `import_scanned_exit` was the only
/// scanned entry point and it wrote the ledger alone: a scanned L1
/// exit did not block the same note in-pool. The reorg inverse
/// un-writes BOTH sides once the confirming block leaves the chain.
#[test]
fn canonical_import_writes_pool_registry_and_reorg_rollback_unwrites_it() {
    let pkg = make_pkg(b"vault-canonical", 100_000);
    let registry = registry_with(&pkg);
    let (mut chain, exit_height) = chain_with_exit(&pkg);
    let scanned = scan_block_at_height(&chain, exit_height, &registry, 6)
        .unwrap()
        .exits[0]
        .clone();

    let mut pool = ShieldedPoolState::new([0x30; 32], vec![3], 4, None).unwrap();
    register_synthetic_lineage(&mut pool, &pkg.note_commitment);
    let mut ledger = ExitLedger::new();

    assert_eq!(
        import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 6),
        Ok(true)
    );
    assert!(ledger.is_note_spent(&pkg.note_commitment));
    assert!(
        pool.spent_registry.is_note_spent(&pkg.note_commitment),
        "canonical import must write the registry the pool spend paths consult"
    );
    assert!(pool.spent_registry.is_pair_nullifier_spent(&pkg.nullifier));
    assert_eq!(
        pool.spent_registry.lineage(&pkg.note_commitment).unwrap().state,
        LineageState::Spent { how: SpentHow::L1Exit, height: exit_height }
    );
    // No double-import through the canonical path either.
    assert!(matches!(
        import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 6),
        Err(ExitL1Error::CanonicalRegistry(_))
    ));

    // While the exit block is still best-chain, rollback is a no-op.
    assert_eq!(
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &chain, &scanned),
        Ok(false)
    );
    assert!(pool.spent_registry.is_note_spent(&pkg.note_commitment));
    assert!(ledger.is_note_spent(&pkg.note_commitment));

    // Reorg: the exit block is replaced by a block without the exit.
    chain.reorg_replace(exit_height, &[], 99);
    for n in 100..=104 {
        chain.append(&[], n);
    }
    // The orphaned scan no longer imports...
    assert_eq!(
        import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 6),
        Err(ExitL1Error::ReorgedOut)
    );
    // ...and the imported spent marks roll back on BOTH sides.
    assert_eq!(
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &chain, &scanned),
        Ok(true)
    );
    assert!(!ledger.is_note_spent(&pkg.note_commitment));
    assert!(!pool.spent_registry.is_note_spent(&pkg.note_commitment));
    assert!(!pool.spent_registry.is_pair_nullifier_spent(&pkg.nullifier));
    assert_eq!(
        pool.spent_registry.lineage(&pkg.note_commitment).unwrap().state,
        LineageState::Unspent
    );
    // A second rollback has no rollable mark left: refused, no-op.
    assert!(matches!(
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &chain, &scanned),
        Err(ExitL1Error::CanonicalRegistry(_))
    ));
}

/// Slice 3 mirror attack at the scanned entry point: a note whose
/// lineage already spent IN-POOL (registry-level `mark_pool_spent`,
/// the same mutation the verified transfer path performs) cannot
/// then exit through a scanned canonical import, and a later reorg
/// rollback cannot resurrect it.
#[test]
fn canonical_import_refused_when_note_already_pool_spent() {
    let pkg = make_pkg(b"vault-canonical-b", 100_000);
    let registry = registry_with(&pkg);
    let (mut chain, exit_height) = chain_with_exit(&pkg);
    let scanned = scan_block_at_height(&chain, exit_height, &registry, 6)
        .unwrap()
        .exits[0]
        .clone();

    let mut pool = ShieldedPoolState::new([0x30; 32], vec![3], 4, None).unwrap();
    let key_image = register_synthetic_lineage(&mut pool, &pkg.note_commitment);
    pool.spent_registry.mark_pool_spent(&key_image);
    assert_eq!(
        pool.spent_registry.lineage(&pkg.note_commitment).unwrap().state,
        LineageState::Spent { how: SpentHow::PoolSpend, height: 0 }
    );

    // ATTACK: exit the pool-spent note via the scanned L1 path.
    let mut ledger = ExitLedger::new();
    let refused =
        import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 6);
    assert!(
        matches!(&refused, Err(ExitL1Error::CanonicalRegistry(_))),
        "ATTACK SUCCEEDED: pool-spent note exited via scanned import: {refused:?}"
    );
    assert!(
        !ledger.is_note_spent(&pkg.note_commitment),
        "refused canonical import must not write the exit ledger"
    );
    assert!(!pool.spent_registry.is_pair_nullifier_spent(&pkg.nullifier));

    // ATTACK: after the exit block reorgs out, "roll back" the exit
    // that never imported, hoping to un-spend the pool spend.
    chain.reorg_replace(exit_height, &[], 99);
    for n in 100..=104 {
        chain.append(&[], n);
    }
    assert!(matches!(
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &chain, &scanned),
        Err(ExitL1Error::CanonicalRegistry(_))
    ));
    assert_eq!(
        pool.spent_registry.lineage(&pkg.note_commitment).unwrap().state,
        LineageState::Spent { how: SpentHow::PoolSpend, height: 0 },
        "a pool spend must never be resurrected by an exit-side rollback"
    );
}

/// 529-F1 update: (a), (b) and (d) below are all OP_ELSE
/// unilateral spends of the bound vault, so each MUST produce
/// derived exit evidence — the uncovenanted marker cannot gate
/// retirement. Only (c), which spends no bound vault, is ignored.
#[test]
fn producer_unilateral_marker_variants_all_retire() {
    let pkg = make_pkg(b"vault-ignored", 100_000);
    let other = make_pkg(b"vault-other", 100_000);
    let mut registry = registry_with(&pkg);
    registry
        .bind(
            &other.note_commitment,
            &other.vault_outpoint,
            other.vault.denomination_sats(),
        )
        .unwrap();

    // (a) Unilateral vault spend with NO MCEX marker.
    let mut no_marker = signed_exit_tx(&pkg);
    no_marker.outputs[1].script_pubkey = vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef];
    // (b) Unilateral vault spend publishing ANOTHER vault's nullifier.
    let mut wrong_nullifier = signed_exit_tx(&pkg);
    wrong_nullifier.outputs[1].script_pubkey = nullifier_opreturn_script(&other.nullifier);
    // (c) MCEX with the right nullifier, but no bound-vault input at all.
    let mut bare_marker = signed_exit_tx(&other);
    bare_marker.inputs[0].previous_output = WireOutPoint {
        txid: sha256(b"unbound"),
        vout: 0,
    };
    // (d) Two MCEX markers in one unilateral tx spending the bound vault.
    let mut two_markers = signed_exit_tx(&pkg);
    two_markers.outputs.push(TxOut {
        value: 0,
        script_pubkey: nullifier_opreturn_script(&pkg.nullifier),
    });

    let mut chain = FakeChain::default();
    chain.append(&[], 1);
    chain.append(&[no_marker, wrong_nullifier, bare_marker, two_markers], 2);
    for n in 3..=7 {
        chain.append(&[], n);
    }
    let scan = scan_block_at_height(&chain, 1, &registry, 6).unwrap();
    assert_eq!(
        scan.exits.len(),
        3,
        "every unilateral marker variant retires the note: {:?}",
        scan.exits
    );
    assert!(scan.ignored.is_empty(), "{:?}", scan.ignored);
    for s in &scan.exits {
        assert_eq!(s.evidence.vault_outpoint, pkg.vault_outpoint);
        assert_eq!(s.evidence.nullifier, pkg.nullifier);
    }
    // The first import retires the note; the rest are double claims.
    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &scan.exits[0], 6),
        Ok(true)
    );
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &scan.exits[1], 6),
        Err(ExitL1Error::ForceExit(ForceExitError::DoubleClaim))
    );
    assert!(ledger.is_note_spent(&pkg.note_commitment));
    assert!(!ledger.is_note_spent(&other.note_commitment));
    assert!(!ledger.is_nullifier_spent(&other.nullifier));
}

#[test]
fn producer_two_exits_one_block() {
    let a = make_pkg(b"vault-two-a", 100_000);
    let b = make_pkg(b"vault-two-b", 1_000_000);
    let mut registry = registry_with(&a);
    registry
        .bind(
            &b.note_commitment,
            &b.vault_outpoint,
            b.vault.denomination_sats(),
        )
        .unwrap();
    let mut chain = FakeChain::default();
    chain.append(&[], 1);
    chain.append(&[signed_exit_tx(&a), signed_exit_tx(&b)], 2);
    for n in 3..=7 {
        chain.append(&[], n);
    }
    let scan = scan_block_at_height(&chain, 1, &registry, 6).unwrap();
    assert_eq!(scan.exits.len(), 2);
    let mut ledger = ExitLedger::new();
    for s in &scan.exits {
        assert_eq!(
            import_scanned_exit(&mut ledger, &registry, &chain, s, 6),
            Ok(true)
        );
    }
    assert!(ledger.is_note_spent(&a.note_commitment));
    assert!(ledger.is_note_spent(&b.note_commitment));
}

#[test]
fn block_parser_never_panics_on_malformed_bytes() {
    let pkg = make_pkg(b"vault-fuzz", 100_000);
    let (chain, exit_height) = chain_with_exit(&pkg);
    let raw = chain.raw_at(exit_height);
    // Every truncation must be a clean error (never Ok, never panic).
    for len in 0..raw.len() {
        assert!(
            parse_block(&raw[..len]).is_err(),
            "truncation at {len} must be refused"
        );
    }
    assert!(parse_block(&raw).is_ok());
    // Trailing garbage.
    let mut padded = raw.clone();
    padded.push(0x00);
    assert!(parse_block(&padded).is_err());
    // Single-byte flips in the header change the hash / merkle root.
    for i in (0..BLOCK_HEADER_LEN).step_by(7) {
        let mut flipped = raw.clone();
        flipped[i] ^= 0x01;
        let _ = parse_block(&flipped); // must not panic; Ok only for nonce/time flips
        if i >= 36 && i < 68 {
            assert_eq!(parse_block(&flipped), Err(ExitL1Error::MerkleMismatch));
        }
    }
    // Absurd tx count.
    let mut absurd = raw.clone();
    absurd[BLOCK_HEADER_LEN] = 0xfe;
    assert!(parse_block(&absurd).is_err());
}

// --- Importer must verify caller-built evidence itself (P3) ---

fn evidence_for(vault: Outpoint, nullifier: [u8; 32]) -> ConfirmedExitEvidence {
    let mut payload = EXIT_MARKER.to_vec();
    payload.extend_from_slice(&nullifier);
    ConfirmedExitEvidence::from_l1_observation(vault, payload).unwrap()
}

/// P3 regression: a lying caller fabricates a `ScannedExit` from
/// registry-public data (bound vault, pair-derived nullifier, a
/// real block hash/height) with NO exit transaction on chain.
/// The importer must refuse and burn nothing; the genuine exit
/// for the same note must still import afterwards.
#[test]
fn importer_refuses_forged_scanned_evidence() {
    let pkg = make_pkg(b"vault-forge", 100_000);
    let other = make_pkg(b"vault-forge-other", 100_000);
    let mut registry = registry_with(&pkg);
    registry
        .bind(
            &other.note_commitment,
            &other.vault_outpoint,
            other.vault.denomination_sats(),
        )
        .unwrap();
    // Genuine exits for BOTH vaults in one block at height 2.
    let mut chain = FakeChain::default();
    chain.append(&[], 1);
    chain.append(&[], 2);
    chain.append(&[signed_exit_tx(&pkg), signed_exit_tx(&other)], 3);
    for n in 4..=8 {
        chain.append(&[], n);
    }
    let exit_height = 2;
    let scan = scan_block_at_height(&chain, exit_height, &registry, 6).unwrap();
    assert_eq!(scan.exits.len(), 2);
    let genuine = scan
        .exits
        .iter()
        .find(|s| s.evidence.vault_outpoint == pkg.vault_outpoint)
        .unwrap()
        .clone();
    let other_exit = scan
        .exits
        .iter()
        .find(|s| s.evidence.vault_outpoint == other.vault_outpoint)
        .unwrap()
        .clone();
    let mut ledger = ExitLedger::new();
    let refused = |ledger: &mut ExitLedger, forged: &ScannedExit| {
        import_scanned_exit(ledger, &registry, &chain, forged, 6)
    };

    // (a) Forged txid: no transaction with this txid is in the block.
    let mut forged = genuine.clone();
    forged.txid = [0xAB; 32];
    assert!(matches!(
        refused(&mut ledger, &forged),
        Err(ExitL1Error::NotAnExitTx(_))
    ));

    // (b) Real txid in the block, but not an exit for this vault:
    // the block's coinbase.
    let coinbase_txid = parse_block(&chain.raw_at(exit_height)).unwrap().txs[0].txid_bytes();
    let mut forged = genuine.clone();
    forged.txid = coinbase_txid;
    assert_eq!(
        refused(&mut ledger, &forged),
        Err(ExitL1Error::VaultOutpointMismatch)
    );

    // (c) Real txid, but it is the OTHER vault's exit, claimed
    // against this vault's evidence.
    let mut forged = genuine.clone();
    forged.txid = other_exit.txid;
    assert_eq!(
        refused(&mut ledger, &forged),
        Err(ExitL1Error::VaultOutpointMismatch)
    );

    // (d) Wrong height, right hash: the genuine block hash
    // presented one height too low.
    let mut forged = genuine.clone();
    forged.block_height = exit_height - 1;
    assert_eq!(refused(&mut ledger, &forged), Err(ExitL1Error::ReorgedOut));

    // (e) Right height, wrong hash: another real block's hash.
    let mut forged = genuine.clone();
    forged.block_hash = chain.blocks[&(exit_height - 1)].0;
    assert_eq!(refused(&mut ledger, &forged), Err(ExitL1Error::ReorgedOut));

    // (f) The original P3 shape: evidence built purely from
    // registry-public data against an EMPTY (exit-free) block.
    let empty_height = 1;
    let forged = ScannedExit {
        evidence: evidence_for(pkg.vault_outpoint, pkg.nullifier),
        block_hash: chain.blocks[&empty_height].0,
        block_height: empty_height,
        txid: [0xAB; 32],
        confirmations_at_scan: 6,
    };
    assert!(matches!(
        refused(&mut ledger, &forged),
        Err(ExitL1Error::NotAnExitTx(_))
    ));

    // No refusal above consumed anything, and the honest path is
    // unchanged: the genuine scanned exit imports exactly once.
    assert!(!ledger.is_note_spent(&pkg.note_commitment));
    assert!(!ledger.is_nullifier_spent(&pkg.nullifier));
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &genuine, 6),
        Ok(true)
    );
    assert!(ledger.is_note_spent(&pkg.note_commitment));
}

/// 529-F1 update: a real OP_ELSE unilateral spend retires the
/// note under the importer-derived nullifier even when its
/// (uncovenanted) marker carries a different note's nullifier
/// or no marker at all — but evidence asserting any nullifier
/// other than the derived one is still refused.
#[test]
fn importer_unilateral_wrong_or_missing_marker_uses_derived() {
    let pkg = make_pkg(b"vault-wrongnull", 100_000);
    let other = make_pkg(b"vault-wrongnull-other", 100_000);
    let registry = registry_with(&pkg);
    let mut wrong_nullifier = signed_exit_tx(&pkg);
    wrong_nullifier.outputs[1].script_pubkey = nullifier_opreturn_script(&other.nullifier);
    let bad_txid = wrong_nullifier.txid_bytes();
    let mut no_marker = signed_exit_tx(&pkg);
    no_marker.outputs[1].script_pubkey = vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef];
    let no_marker_txid = no_marker.txid_bytes();

    let mut chain = FakeChain::default();
    chain.append(&[], 1);
    chain.append(&[wrong_nullifier, no_marker], 2); // height 1
    for n in 3..=7 {
        chain.append(&[], n);
    }
    let height = 1;
    let hash = chain.blocks[&height].0;
    let mut ledger = ExitLedger::new();
    let claim = |txid: [u8; 32], nullifier: [u8; 32]| ScannedExit {
        evidence: evidence_for(pkg.vault_outpoint, nullifier),
        block_hash: hash,
        block_height: height,
        txid,
        confirmations_at_scan: 6,
    };
    // Evidence repeats the tx's wrong nullifier; the importer's
    // own pair derivation still refuses it and spends nothing.
    assert_eq!(
        import_scanned_exit(
            &mut ledger,
            &registry,
            &chain,
            &claim(bad_txid, other.nullifier),
            6
        ),
        Err(ExitL1Error::NullifierMismatch)
    );
    assert!(!ledger.is_note_spent(&pkg.note_commitment));
    // Evidence asserts the derived pair nullifier: imports,
    // even though the tx published a different note's marker.
    // The wrong marker's nullifier is never spent.
    assert_eq!(
        import_scanned_exit(
            &mut ledger,
            &registry,
            &chain,
            &claim(bad_txid, pkg.nullifier),
            6
        ),
        Ok(true)
    );
    assert!(ledger.is_note_spent(&pkg.note_commitment));
    assert!(ledger.is_nullifier_spent(&pkg.nullifier));
    assert!(!ledger.is_nullifier_spent(&other.nullifier));
    // A unilateral spend publishing no MCEX marker at all also
    // imports under the derived nullifier (fresh ledger).
    let mut ledger2 = ExitLedger::new();
    assert_eq!(
        import_scanned_exit(
            &mut ledger2,
            &registry,
            &chain,
            &claim(no_marker_txid, pkg.nullifier),
            6
        ),
        Ok(true)
    );
    assert!(ledger2.is_note_spent(&pkg.note_commitment));
}

// --- #529 follow-up: witness-branch blindness (529-F1 / 529-F2) ---

fn fake_sig() -> Vec<u8> {
    let mut s = vec![0x30u8; 71];
    *s.last_mut().unwrap() = 0x01; // SIGHASH_ALL suffix (shape only)
    s
}

/// A cooperative (OP_IF) spend of the vault carrying the correct,
/// publicly derivable MCEX marker: holder sig + 2-of-3 operators,
/// selector `[0x01]`, canonical witnessScript last.
fn cooperative_tx_with_mcex(pkg: &ExitPackage) -> Transaction {
    let mut tx = signed_exit_tx(pkg);
    tx.inputs[0].witness = vec![
        Vec::new(), // CHECKMULTISIG dummy
        fake_sig(),
        fake_sig(),
        fake_sig(),
        vec![0x01], // OP_IF selector: true (cooperative branch)
        pkg.vault.witness_script(),
    ];
    tx
}

/// 529-F1: the holder spends the vault through the OP_ELSE
/// unilateral branch but OMITS the (uncovenanted) MCEX output.
/// The scan must still retire the note, or the holder exits twice:
/// once on L1 without a marker, once in the pool.
#[test]
fn attack_uncovenanted_exit_without_mcex_still_retires_note() {
    let pkg = make_pkg(b"vault-uncovenanted", 100_000);
    let registry = registry_with(&pkg);
    let mut no_mcex = signed_exit_tx(&pkg);
    no_mcex.outputs.remove(1); // drop the MCEX OP_RETURN entirely
    let mut chain = FakeChain::default();
    chain.append(&[], 1);
    chain.append(&[no_mcex], 2); // height 1
    for n in 3..=7 {
        chain.append(&[], n);
    }
    let scan = scan_block_at_height(&chain, 1, &registry, 6).unwrap();
    assert_eq!(
        scan.exits.len(),
        1,
        "unilateral vault spend without MCEX must produce exit evidence"
    );
    assert_eq!(scan.exits[0].evidence.nullifier, pkg.nullifier);
    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &scan.exits[0], 6),
        Ok(true)
    );
    assert!(ledger.is_note_spent(&pkg.note_commitment));
    assert!(ledger.is_nullifier_spent(&pkg.nullifier));
}

/// 529-F2: a cooperative (OP_IF) spend publishing the correct
/// public MCEX must NOT burn the recipient note: the marker alone
/// never proves a unilateral exit happened.
#[test]
fn attack_cooperative_spend_with_public_mcex_does_not_burn_note() {
    let pkg = make_pkg(b"vault-coop-burn", 100_000);
    let registry = registry_with(&pkg);
    let coop = cooperative_tx_with_mcex(&pkg);
    let coop_txid = coop.txid_bytes();
    let mut chain = FakeChain::default();
    chain.append(&[], 1);
    chain.append(&[coop], 2); // height 1
    for n in 3..=7 {
        chain.append(&[], n);
    }
    let scan = scan_block_at_height(&chain, 1, &registry, 6).unwrap();
    assert!(
        scan.exits.is_empty(),
        "cooperative spend + public MCEX must produce no exit evidence: {:?}",
        scan.exits
    );
    // Even a hand-built ScannedExit naming that real cooperative
    // tx must be refused at import and spend nothing.
    let forged = ScannedExit {
        evidence: evidence_for(pkg.vault_outpoint, pkg.nullifier),
        block_hash: chain.blocks[&1].0,
        block_height: 1,
        txid: coop_txid,
        confirmations_at_scan: 6,
    };
    let mut ledger = ExitLedger::new();
    assert!(matches!(
        import_scanned_exit(&mut ledger, &registry, &chain, &forged, 6),
        Err(ExitL1Error::NotAnExitTx(_))
    ));
    assert!(!ledger.is_note_spent(&pkg.note_commitment));
    assert!(!ledger.is_nullifier_spent(&pkg.nullifier));
}

#[test]
fn classifier_distinguishes_branches_and_ambiguity() {
    let pkg = make_pkg(b"vault-classify", 100_000);
    let uni = signed_exit_tx(&pkg);
    assert_eq!(
        classify_vault_spend(&uni.inputs[0]),
        VaultSpendBranch::UnilateralExit
    );
    let coop = cooperative_tx_with_mcex(&pkg);
    assert_eq!(
        classify_vault_spend(&coop.inputs[0]),
        VaultSpendBranch::Cooperative
    );
    // Minable but nonstandard false selector [0x00] is still ELSE.
    let mut drill = signed_exit_tx(&pkg);
    drill.inputs[0].witness[2] = vec![0x00];
    assert_eq!(
        classify_vault_spend(&drill.inputs[0]),
        VaultSpendBranch::UnilateralExit
    );
    // Wrong preimage: ELSE shape without the hashlock opening.
    let mut bad_pre = signed_exit_tx(&pkg);
    bad_pre.inputs[0].witness[1] = vec![7u8; 32];
    assert_eq!(
        classify_vault_spend(&bad_pre.inputs[0]),
        VaultSpendBranch::Ambiguous
    );
    // Truncated witness (no witnessScript item).
    let mut trunc = signed_exit_tx(&pkg);
    trunc.inputs[0].witness.truncate(3);
    assert_eq!(
        classify_vault_spend(&trunc.inputs[0]),
        VaultSpendBranch::Ambiguous
    );
    // Non-canonical witnessScript (first opcode not OP_IF).
    let mut bad_script = signed_exit_tx(&pkg);
    bad_script.inputs[0].witness[3][0] = 0x64;
    assert_eq!(
        classify_vault_spend(&bad_script.inputs[0]),
        VaultSpendBranch::Ambiguous
    );
    // Cooperative selector with unilateral item count.
    let mut mixed = signed_exit_tx(&pkg);
    mixed.inputs[0].witness[2] = vec![0x01];
    assert_eq!(
        classify_vault_spend(&mixed.inputs[0]),
        VaultSpendBranch::Ambiguous
    );
    // No witness at all.
    let mut bare = signed_exit_tx(&pkg);
    bare.inputs[0].witness.clear();
    assert_eq!(
        classify_vault_spend(&bare.inputs[0]),
        VaultSpendBranch::Ambiguous
    );
}

/// An ambiguous-witness vault spend carrying the correct public
/// MCEX must be refused by both scan and import, burning nothing,
/// and the scan must say why (coop vs ambiguous).
#[test]
fn attack_ambiguous_witness_with_mcex_refused() {
    let pkg = make_pkg(b"vault-ambiguous", 100_000);
    let registry = registry_with(&pkg);
    let mut amb = signed_exit_tx(&pkg);
    amb.inputs[0].witness[1] = vec![7u8; 32]; // preimage no longer opens
    let amb_txid = amb.txid_bytes();
    let mut chain = FakeChain::default();
    chain.append(&[], 1);
    chain.append(&[amb, cooperative_tx_with_mcex(&pkg)], 2); // height 1
    for n in 3..=7 {
        chain.append(&[], n);
    }
    let scan = scan_block_at_height(&chain, 1, &registry, 6).unwrap();
    assert!(scan.exits.is_empty(), "{:?}", scan.exits);
    let reasons: Vec<IgnoredReason> = scan.ignored.iter().map(|i| i.reason).collect();
    assert_eq!(
        reasons,
        vec![
            IgnoredReason::AmbiguousWitness,
            IgnoredReason::CooperativeSpend
        ]
    );
    let forged = ScannedExit {
        evidence: evidence_for(pkg.vault_outpoint, pkg.nullifier),
        block_hash: chain.blocks[&1].0,
        block_height: 1,
        txid: amb_txid,
        confirmations_at_scan: 6,
    };
    let mut ledger = ExitLedger::new();
    assert!(matches!(
        import_scanned_exit(&mut ledger, &registry, &chain, &forged, 6),
        Err(ExitL1Error::NotAnExitTx(_))
    ));
    assert!(!ledger.is_note_spent(&pkg.note_commitment));
}

/// A chain view that lies about raw block bytes, to cover the
/// importer's UnknownBlock / WrongBlock refusal branches.
struct RawOverride<'a> {
    inner: &'a FakeChain,
    raw: Option<Vec<u8>>,
    serve_raw: bool,
}

impl ConfirmedChainView for RawOverride<'_> {
    fn tip_height(&self) -> Result<u32, String> {
        self.inner.tip_height()
    }
    fn block_hash_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, String> {
        self.inner.block_hash_at_height(height)
    }
    fn raw_block(&self, _block_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        Ok(if self.serve_raw {
            self.raw.clone()
        } else {
            None
        })
    }
}

/// Refusal branches of `import_scanned_exit` not exercised by the
/// happy-path tests: unstated/shallow confirmations, tampered
/// evidence payload, unbound vault, missing raw block, and raw
/// bytes that hash to a different block. None may spend.
#[test]
fn importer_refusal_branches() {
    let pkg = make_pkg(b"vault-refusals", 100_000);
    let registry = registry_with(&pkg);
    let (chain, exit_height) = chain_with_exit(&pkg);
    let genuine = scan_block_at_height(&chain, exit_height, &registry, 6)
        .unwrap()
        .exits[0]
        .clone();
    let mut ledger = ExitLedger::new();

    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &genuine, 0),
        Err(ExitL1Error::InvalidMinConfirmations)
    );
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &genuine, 7),
        Err(ExitL1Error::InsufficientConfirmations { have: 6, need: 7 })
    );
    // Tampered OP_RETURN payload bytes in the presented evidence.
    let mut tampered = genuine.clone();
    tampered.evidence.nullifier_opreturn.truncate(10);
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &tampered, 6),
        Err(ExitL1Error::OpReturnMismatch)
    );
    // Registry that never bound this vault.
    let empty_registry = BindingRegistry::new(0);
    assert_eq!(
        import_scanned_exit(&mut ledger, &empty_registry, &chain, &genuine, 6),
        Err(ExitL1Error::ForceExit(ForceExitError::BindingMismatch))
    );
    // Claimed block hash has no raw bytes behind it.
    let no_raw = RawOverride {
        inner: &chain,
        raw: None,
        serve_raw: false,
    };
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &no_raw, &genuine, 6),
        Err(ExitL1Error::UnknownBlock)
    );
    // Raw bytes served are a different (real) block.
    let wrong_raw = RawOverride {
        inner: &chain,
        raw: Some(chain.raw_at(exit_height - 1)),
        serve_raw: true,
    };
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &wrong_raw, &genuine, 6),
        Err(ExitL1Error::WrongBlock)
    );
    // Every refusal above spent nothing; the genuine import works.
    assert!(!ledger.is_note_spent(&pkg.note_commitment));
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &genuine, 6),
        Ok(true)
    );
}

/// B-2 (#759 round 2 + Gemini round 3), re-confirmation case:
/// a 1-block reorg whose replacement block re-includes the
/// SAME exit tx must NOT un-spend the exit, and neither must a
/// stale/forged scan naming a block that was never best-chain.
/// Before the round-2 fix, `rollback_reorged_scanned_exit`
/// un-spent both sides whenever the hash at the height merely
/// differed; Gemini round 3 additionally requires the recorded
/// tuple to REBIND to the replacement block (and the
/// height-shifted / different-txid cases in the next test).
/// Mutation: deleting the best-chain re-confirmation search in
/// `rollback_reorged_scanned_exit` (or the exact-tuple check in
/// `rollback_confirmed_l1_exit_at`) fails this test.
#[test]
fn b2_reorg_with_reconfirmation_keeps_exit_spent() {
    let pkg = make_pkg(b"vault-b2-reconfirm", 100_000);
    let registry = registry_with(&pkg);
    let (mut chain, exit_height) = chain_with_exit(&pkg);
    let scanned = scan_block_at_height(&chain, exit_height, &registry, 6)
        .unwrap()
        .exits[0]
        .clone();

    let mut pool = ShieldedPoolState::new([0x30; 32], vec![3], 4, None).unwrap();
    register_synthetic_lineage(&mut pool, &pkg.note_commitment);
    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 6),
        Ok(true)
    );
    assert!(pool.spent_registry.is_note_spent(&pkg.note_commitment));

    // ATTACK 1: forged scan (never-best-chain hash) while the
    // genuine block is still best-chain.
    let mut forged = scanned.clone();
    forged.block_hash = [0xFF; 32];
    assert_eq!(
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &chain, &forged),
        Ok(false),
        "B-2: forged scan un-spent a confirmed exit"
    );
    assert!(pool.spent_registry.is_note_spent(&pkg.note_commitment));
    assert!(ledger.is_note_spent(&pkg.note_commitment));

    // ATTACK 2: 1-block reorg, replacement block re-includes
    // the same exit tx (same txid, different block hash).
    chain.reorg_replace(exit_height, &[signed_exit_tx(&pkg)], 99);
    for n in 100..=104 {
        chain.append(&[], n);
    }
    assert_eq!(
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &chain, &scanned),
        Ok(false),
        "B-2: re-confirmed exit was un-spent by the stale scan"
    );
    assert!(pool.spent_registry.is_note_spent(&pkg.note_commitment));
    assert!(pool.spent_registry.is_pair_nullifier_spent(&pkg.nullifier));
    assert!(ledger.is_note_spent(&pkg.note_commitment));

    // Genuine reorg-OUT still rolls back (regression guard):
    // replace with an empty block and roll back the scan of
    // the block that actually confirmed it in this chain view.
    let rescanned = scan_block_at_height(&chain, exit_height, &registry, 6)
        .unwrap()
        .exits[0]
        .clone();
    // Gemini round 3 B-2: the ATTACK 2 rollback call above found
    // the re-confirmed exit and REBOUND the recorded tuple to the
    // replacement block (previously it stayed stuck on the
    // orphaned block, so only the dead scan could ever roll back).
    assert_eq!(
        pool.spent_registry.l1_exit_record(&pkg.nullifier),
        Some((pkg.note_commitment, rescanned.block_hash, exit_height))
    );
    chain.reorg_replace(exit_height, &[], 77);
    for n in 200..=204 {
        chain.append(&[], n);
    }
    // The CURRENT scan — whose tuple matches the rebound record
    // and whose block is now truly gone — rolls back.
    assert_eq!(
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &chain, &rescanned),
        Ok(true)
    );
    assert!(!pool.spent_registry.is_note_spent(&pkg.note_commitment));
    assert!(!ledger.is_note_spent(&pkg.note_commitment));
    // The stale original scan has no rollable mark left.
    assert!(matches!(
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &chain, &scanned),
        Err(ExitL1Error::CanonicalRegistry(_))
    ));
}

/// Gemini round 3 B-2: a still-confirmed exit must never be
/// un-spent just because the ORIGINAL scan's (block, txid) moved:
/// (A) the same tx re-confirms one height LATER, (B) one height
/// EARLIER, (C) a DIFFERENT valid unilateral exit tx for the
/// same vault confirms at the same height. In each case the
/// rollback attempt on the stale scan returns `Ok(false)`, the
/// note stays spent on both sides, and the recorded tuple
/// rebinds to the block that actually confirms the exit now —
/// so a later genuine reorg-out rolls back via the CURRENT
/// scan. Before the fix all three rolled back (`Ok(true)`) and
/// the note could spend in-pool (RT-01). Mutation: narrowing
/// the re-confirmation search in `rollback_reorged_scanned_exit`
/// to the original height/txid fails this test.
#[test]
fn gemini_b2_height_shift_and_replacement_txid_keep_exit_spent() {
    // (A) H -> H+1: replacement block at H is empty, the exit
    // tx confirms in the NEXT block.
    {
        let pkg = make_pkg(b"vault-gemini-b2-up", 100_000);
        let registry = registry_with(&pkg);
        let (mut chain, exit_height) = chain_with_exit(&pkg);
        let scanned = scan_block_at_height(&chain, exit_height, &registry, 1)
            .unwrap()
            .exits[0]
            .clone();
        let mut pool = ShieldedPoolState::new([0x30; 32], vec![3], 4, None).unwrap();
        register_synthetic_lineage(&mut pool, &pkg.note_commitment);
        let mut ledger = ExitLedger::new();
        assert_eq!(
            import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 1),
            Ok(true)
        );

        chain.reorg_replace(exit_height, &[], 99);
        chain.append(&[signed_exit_tx(&pkg)], 100); // exit now at H+1
        for n in 101..=104 {
            chain.append(&[], n);
        }
        let rescanned = scan_block_at_height(&chain, exit_height + 1, &registry, 1)
            .unwrap()
            .exits[0]
            .clone();
        assert_eq!(
            rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &chain, &scanned),
            Ok(false),
            "ATTACK SUCCEEDED (B-2): exit re-confirmed at H+1 was un-spent"
        );
        assert!(pool.spent_registry.is_note_spent(&pkg.note_commitment));
        assert!(ledger.is_note_spent(&pkg.note_commitment));
        assert_eq!(
            pool.spent_registry.l1_exit_record(&pkg.nullifier),
            Some((pkg.note_commitment, rescanned.block_hash, exit_height + 1)),
            "recorded tuple must rebind to the H+1 block"
        );
        assert_eq!(
            pool.spent_registry.lineage(&pkg.note_commitment).unwrap().state,
            LineageState::Spent { how: SpentHow::L1Exit, height: exit_height + 1 }
        );

        // Genuine reorg-out of the H+1 block rolls back via the
        // CURRENT scan.
        chain.reorg_replace(exit_height + 1, &[], 77);
        for n in 200..=204 {
            chain.append(&[], n);
        }
        assert_eq!(
            rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &chain, &rescanned),
            Ok(true)
        );
        assert!(!pool.spent_registry.is_note_spent(&pkg.note_commitment));
        assert!(!ledger.is_note_spent(&pkg.note_commitment));
    }

    // (B) H -> H-1: a two-block reorg mines the exit one
    // height EARLIER than the imported scan.
    {
        let pkg = make_pkg(b"vault-gemini-b2-down", 100_000);
        let registry = registry_with(&pkg);
        let mut chain = FakeChain::default();
        chain.append(&[], 1);
        chain.append(&[], 2);
        chain.append(&[], 3);
        chain.append(&[signed_exit_tx(&pkg)], 4); // exit at height 3
        for n in 5..=8 {
            chain.append(&[], n);
        }
        let scanned = scan_block_at_height(&chain, 3, &registry, 1)
            .unwrap()
            .exits[0]
            .clone();
        let mut pool = ShieldedPoolState::new([0x30; 32], vec![3], 4, None).unwrap();
        register_synthetic_lineage(&mut pool, &pkg.note_commitment);
        let mut ledger = ExitLedger::new();
        assert_eq!(
            import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 1),
            Ok(true)
        );

        chain.reorg_replace(2, &[signed_exit_tx(&pkg)], 55); // exit now at height 2
        for n in 56..=60 {
            chain.append(&[], n);
        }
        let rescanned = scan_block_at_height(&chain, 2, &registry, 1)
            .unwrap()
            .exits[0]
            .clone();
        assert_eq!(
            rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &chain, &scanned),
            Ok(false),
            "ATTACK SUCCEEDED (B-2): exit re-confirmed at H-1 was un-spent"
        );
        assert!(pool.spent_registry.is_note_spent(&pkg.note_commitment));
        assert_eq!(
            pool.spent_registry.l1_exit_record(&pkg.nullifier),
            Some((pkg.note_commitment, rescanned.block_hash, 2)),
            "recorded tuple must rebind to the H-1 block"
        );
    }
}

/// Gemini round 3 B-2, case (C): the holder signs TWO valid
/// unilateral exits for the same vault (different fee => 
/// different txid). `T1` confirms and is imported; a 1-block
/// reorg mines `T2` at the SAME height. Matching rollback
/// presence by `scanned.txid` (the old behavior) misses `T2`
/// and un-spends a vault that has already exited on L1.
#[test]
fn gemini_b2_same_height_replacement_exit_txid_keeps_spent() {
    let pkg = make_pkg(b"vault-gemini-b2-t2", 100_000);
    let registry = registry_with(&pkg);
    let (mut chain, exit_height) = chain_with_exit(&pkg);
    let scanned = scan_block_at_height(&chain, exit_height, &registry, 1)
        .unwrap()
        .exits[0]
        .clone();

    // T2: same package/vault, higher fee rate => different
    // payout and signature => different txid, same vault input.
    let t2 = build_and_serialize_exit(
        &pkg,
        &holder_secret(),
        3,
        pkg.vault.cltv_height(),
        &payout_spk(),
        &payout_spk(),
    )
    .unwrap()
    .tx;
    assert_ne!(t2.txid_bytes(), scanned.txid, "fixture drift: T2 must differ from T1");

    let mut pool = ShieldedPoolState::new([0x30; 32], vec![3], 4, None).unwrap();
    register_synthetic_lineage(&mut pool, &pkg.note_commitment);
    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 1),
        Ok(true)
    );

    chain.reorg_replace(exit_height, &[t2], 99);
    for n in 100..=104 {
        chain.append(&[], n);
    }
    let rescanned = scan_block_at_height(&chain, exit_height, &registry, 1)
        .unwrap()
        .exits[0]
        .clone();
    assert_ne!(rescanned.txid, scanned.txid);
    assert_eq!(rescanned.evidence, scanned.evidence, "same vault, same derived evidence");

    assert_eq!(
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &chain, &scanned),
        Ok(false),
        "ATTACK SUCCEEDED (B-2): replacement exit T2 at same height was un-spent"
    );
    assert!(pool.spent_registry.is_note_spent(&pkg.note_commitment));
    assert!(ledger.is_note_spent(&pkg.note_commitment));
    assert_eq!(
        pool.spent_registry.l1_exit_record(&pkg.nullifier),
        Some((pkg.note_commitment, rescanned.block_hash, exit_height)),
        "recorded tuple must rebind to T2's block"
    );

    // Genuine reorg-out of T2's block rolls back via T2's scan.
    chain.reorg_replace(exit_height, &[], 77);
    for n in 200..=204 {
        chain.append(&[], n);
    }
    assert_eq!(
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &chain, &rescanned),
        Ok(true)
    );
    assert!(!pool.spent_registry.is_note_spent(&pkg.note_commitment));
    assert!(!ledger.is_note_spent(&pkg.note_commitment));
}

/// Gemini round 4 B-1: a heavier SHORTER fork (tip below the
/// imported scan's height by 2+) that still confirms the exit
/// must not un-spend it. Before the fix the re-confirmation
/// search visited zero blocks whenever
/// `scanned.block_height >= tip + 2` and rolled back a
/// still-confirmed exit (RT-01 double-spend). Mutation:
/// restoring the unclamped search anchor fails this test.
#[test]
fn gemini_r4_b1_shorter_fork_still_confirming_exit_keeps_spent() {
    let pkg = make_pkg(b"vault-gemini-r4-b1", 100_000);
    let registry = registry_with(&pkg);
    // Exit at height 10, tip 12.
    let mut chain = FakeChain::default();
    for n in 1..=10 {
        chain.append(&[], n);
    }
    chain.append(&[signed_exit_tx(&pkg)], 11); // height 10
    chain.append(&[], 12);
    chain.append(&[], 13); // tip 12
    let scanned = scan_block_at_height(&chain, 10, &registry, 1)
        .unwrap()
        .exits[0]
        .clone();
    assert_eq!(scanned.block_height, 10);

    let mut pool = ShieldedPoolState::new([0x30; 32], vec![3], 4, None).unwrap();
    register_synthetic_lineage(&mut pool, &pkg.note_commitment);
    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 1),
        Ok(true)
    );

    // ATTACK: shorter heavier fork — the exit re-confirms at
    // height 8 and that block is the tip (origin 10 >= tip 8 + 2).
    chain.reorg_replace(8, &[signed_exit_tx(&pkg)], 99);
    assert_eq!(chain.tip_height().unwrap(), 8);
    let rescanned = scan_block_at_height(&chain, 8, &registry, 1).unwrap().exits[0].clone();
    assert_eq!(
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &chain, &scanned),
        Ok(false),
        "ATTACK SUCCEEDED (B-1): exit still confirmed on shorter fork was un-spent"
    );
    assert!(pool.spent_registry.is_note_spent(&pkg.note_commitment));
    assert!(pool.spent_registry.is_pair_nullifier_spent(&pkg.nullifier));
    assert!(ledger.is_note_spent(&pkg.note_commitment));
    assert_eq!(
        pool.spent_registry.l1_exit_record(&pkg.nullifier),
        Some((pkg.note_commitment, rescanned.block_hash, 8)),
        "recorded tuple must rebind to the shorter fork's confirming block"
    );

    // Genuine reorg-out on the shorter fork still rolls back.
    chain.reorg_replace(8, &[], 77);
    for n in 200..=202 {
        chain.append(&[], n);
    }
    assert_eq!(
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &chain, &rescanned),
        Ok(true)
    );
    assert!(!pool.spent_registry.is_note_spent(&pkg.note_commitment));
    assert!(!ledger.is_note_spent(&pkg.note_commitment));
}

/// Counting chain view for the B-2 bound test: records every
/// raw-block fetch so the test can assert the re-confirmation
/// scan is bounded and never fetches one block twice.
struct CountingChain<'a> {
    inner: &'a FakeChain,
    raw_calls: std::cell::Cell<usize>,
    fetched: std::cell::RefCell<Vec<[u8; 32]>>,
}

impl ConfirmedChainView for CountingChain<'_> {
    fn tip_height(&self) -> Result<u32, String> {
        self.inner.tip_height()
    }
    fn block_hash_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, String> {
        self.inner.block_hash_at_height(height)
    }
    fn raw_block(&self, block_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        self.raw_calls.set(self.raw_calls.get() + 1);
        self.fetched.borrow_mut().push(*block_hash);
        self.inner.raw_block(block_hash)
    }
}

/// Gemini round 4 B-2: on a chain longer than the scan bound, a
/// genuine reorg-out must NOT scan back to genesis (unbounded
/// RPC/parse work, permanent failure on pruned nodes) and must
/// NOT roll back on unproven absence either. With no vault-UTXO
/// proof available from this view, the only sound outcomes are
/// a bounded search that finds the exit or a fail-closed error
/// that keeps the note spent. Boundary is asserted with the
/// literal 144, not the constant under test (checklist B.10).
/// Mutation: restoring the unbounded genesis scan fails the
/// fetch-bound and duplicate-fetch assertions (and rolls back).
#[test]
fn gemini_r4_b2_long_chain_rollback_is_bounded_and_fails_closed() {
    let pkg = make_pkg(b"vault-gemini-r4-b2", 100_000);
    let registry = registry_with(&pkg);
    // Exit at height 190 on a 200-block chain (tip 199).
    let mut chain = FakeChain::default();
    for n in 1..=190u32 {
        chain.append(&[], n);
    }
    chain.append(&[signed_exit_tx(&pkg)], 191); // height 190
    for n in 192..=200u32 {
        chain.append(&[], n);
    }
    assert_eq!(chain.tip_height().unwrap(), 199);
    let scanned = scan_block_at_height(&chain, 190, &registry, 1)
        .unwrap()
        .exits[0]
        .clone();

    let mut pool = ShieldedPoolState::new([0x30; 32], vec![3], 4, None).unwrap();
    register_synthetic_lineage(&mut pool, &pkg.note_commitment);
    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 1),
        Ok(true)
    );

    // Genuine reorg-out: the exit block is replaced, tip rebuilt.
    chain.reorg_replace(190, &[], 99);
    for n in 300..=308u32 {
        chain.append(&[], n);
    }
    assert_eq!(chain.tip_height().unwrap(), 199);

    let counting = CountingChain {
        inner: &chain,
        raw_calls: std::cell::Cell::new(0),
        fetched: std::cell::RefCell::new(Vec::new()),
    };
    let result =
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &counting, &scanned);
    assert!(
        result.is_err(),
        "ATTACK/DoS SUCCEEDED (B-2): unbounded scan rolled back on a long chain: {result:?}"
    );
    assert!(
        pool.spent_registry.is_note_spent(&pkg.note_commitment),
        "fail-closed rollback refusal must keep the note spent"
    );
    assert!(ledger.is_note_spent(&pkg.note_commitment));
    assert!(
        counting.raw_calls.get() <= 144,
        "re-confirmation scan fetched {} raw blocks, bound is 144",
        counting.raw_calls.get()
    );
    let fetched = counting.fetched.borrow();
    let unique: std::collections::BTreeSet<_> = fetched.iter().collect();
    assert_eq!(
        unique.len(),
        fetched.len(),
        "re-confirmation scan fetched the same block more than once"
    );
}

/// Chain view whose tip ADVANCES mid-scan: the first raw-block
/// fetch appends a new tip block containing the exit tx, as if
/// the orphaned exit re-confirmed while the rollback scan ran.
struct AdvancingChain {
    inner: std::cell::RefCell<FakeChain>,
    exit_tx: Transaction,
    armed: std::cell::Cell<bool>,
}

impl ConfirmedChainView for AdvancingChain {
    fn tip_height(&self) -> Result<u32, String> {
        self.inner.borrow().tip_height()
    }
    fn block_hash_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, String> {
        self.inner.borrow().block_hash_at_height(height)
    }
    fn raw_block(&self, block_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        if self.armed.get() {
            self.armed.set(false);
            self.inner.borrow_mut().append(&[self.exit_tx.clone()], 555);
        }
        self.inner.borrow().raw_block(block_hash)
    }
}

/// Gemini round 4 B-2 stale-tip race: the exit re-confirms in a
/// new block mined WHILE the rollback scan is running. Reading
/// the tip once and scanning only up to that stale tip un-spends
/// a now-confirmed exit. Mutation: deleting the pre-commit tip
/// re-check fails this test.
#[test]
fn gemini_r4_b2_reconfirmation_above_stale_tip_keeps_spent() {
    let pkg = make_pkg(b"vault-gemini-r4-race", 100_000);
    let registry = registry_with(&pkg);
    let (mut chain, exit_height) = chain_with_exit(&pkg);
    let scanned = scan_block_at_height(&chain, exit_height, &registry, 1)
        .unwrap()
        .exits[0]
        .clone();

    let mut pool = ShieldedPoolState::new([0x30; 32], vec![3], 4, None).unwrap();
    register_synthetic_lineage(&mut pool, &pkg.note_commitment);
    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 1),
        Ok(true)
    );

    // Exit block reorgs out; the view will mine it back in at
    // the new tip during the rollback scan.
    chain.reorg_replace(exit_height, &[], 99);
    for n in 100..=104 {
        chain.append(&[], n);
    }
    let advancing = AdvancingChain {
        inner: std::cell::RefCell::new(chain),
        exit_tx: signed_exit_tx(&pkg),
        armed: std::cell::Cell::new(true),
    };
    assert_eq!(
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &advancing, &scanned),
        Ok(false),
        "ATTACK SUCCEEDED (B-2 race): exit re-confirmed above the stale tip was un-spent"
    );
    assert!(pool.spent_registry.is_note_spent(&pkg.note_commitment));
    assert!(ledger.is_note_spent(&pkg.note_commitment));
    // Rebound to the newly mined tip block (old tip 7 + 1).
    let record = pool.spent_registry.l1_exit_record(&pkg.nullifier).unwrap();
    assert_eq!(
        record.2, 8,
        "recorded tuple must rebind to the new tip block"
    );
}

/// Chain view with a vault-UTXO proof (the `gettxout` answer a
/// production `RpcChainView` gives), counting raw fetches so the
/// pruned-node test can prove rollback needs no raw blocks.
struct UtxoChain<'a> {
    inner: &'a FakeChain,
    unspent: Option<bool>,
    raw_calls: std::cell::Cell<usize>,
}

impl ConfirmedChainView for UtxoChain<'_> {
    fn tip_height(&self) -> Result<u32, String> {
        self.inner.tip_height()
    }
    fn block_hash_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, String> {
        self.inner.block_hash_at_height(height)
    }
    fn raw_block(&self, block_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        self.raw_calls.set(self.raw_calls.get() + 1);
        self.inner.raw_block(block_hash)
    }
    fn vault_outpoint_unspent(&self, _vault: &Outpoint) -> Result<Option<bool>, String> {
        Ok(self.unspent)
    }
}

fn long_chain_with_exit(pkg: &ExitPackage, registry: &BindingRegistry) -> (FakeChain, ScannedExit) {
    let mut chain = FakeChain::default();
    for n in 1..=190u32 {
        chain.append(&[], n);
    }
    chain.append(&[signed_exit_tx(pkg)], 191); // height 190
    for n in 192..=200u32 {
        chain.append(&[], n);
    }
    let scanned = scan_block_at_height(&chain, 190, registry, 1)
        .unwrap()
        .exits[0]
        .clone();
    (chain, scanned)
}

/// Gemini round 4 B-2, pruned-node half: on a chain far longer
/// than the scan bound, a genuine reorg-out still rolls back
/// when the view proves the vault output unspent (the
/// production `gettxout` path — no historical raw blocks, so
/// pruning cannot strand the note); with the vault provably
/// SPENT and no exit inside the bounded window, rollback
/// fails closed instead. Mutation: treating a spent/unknown
/// UTXO answer as proof of absence fails the second half.
#[test]
fn gemini_r4_b2_utxo_proof_rolls_back_long_chain_without_raw_scan() {
    // (a) Vault unspent -> rollback succeeds, zero raw fetches.
    {
        let pkg = make_pkg(b"vault-gemini-r4-utxo", 100_000);
        let registry = registry_with(&pkg);
        let (mut chain, scanned) = long_chain_with_exit(&pkg, &registry);
        let mut pool = ShieldedPoolState::new([0x30; 32], vec![3], 4, None).unwrap();
        register_synthetic_lineage(&mut pool, &pkg.note_commitment);
        let mut ledger = ExitLedger::new();
        assert_eq!(
            import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 1),
            Ok(true)
        );
        chain.reorg_replace(190, &[], 99);
        for n in 300..=308u32 {
            chain.append(&[], n);
        }
        let view = UtxoChain {
            inner: &chain,
            unspent: Some(true),
            raw_calls: std::cell::Cell::new(0),
        };
        assert_eq!(
            rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &view, &scanned),
            Ok(true),
            "pruned-node rollback via vault-UTXO proof must succeed on a long chain"
        );
        assert!(!pool.spent_registry.is_note_spent(&pkg.note_commitment));
        assert!(!ledger.is_note_spent(&pkg.note_commitment));
        assert_eq!(
            view.raw_calls.get(),
            0,
            "UTXO-proven rollback must not fetch any raw block (pruned-node safe)"
        );
    }
    // (b) Vault spent, no exit in the bounded window -> Err,
    //     note stays spent.
    {
        let pkg = make_pkg(b"vault-gemini-r4-utxo-b", 100_000);
        let registry = registry_with(&pkg);
        let (mut chain, scanned) = long_chain_with_exit(&pkg, &registry);
        let mut pool = ShieldedPoolState::new([0x30; 32], vec![3], 4, None).unwrap();
        register_synthetic_lineage(&mut pool, &pkg.note_commitment);
        let mut ledger = ExitLedger::new();
        assert_eq!(
            import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 1),
            Ok(true)
        );
        chain.reorg_replace(190, &[], 99);
        for n in 300..=308u32 {
            chain.append(&[], n);
        }
        let view = UtxoChain {
            inner: &chain,
            unspent: Some(false),
            raw_calls: std::cell::Cell::new(0),
        };
        let result =
            rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &view, &scanned);
        assert!(
            result.is_err(),
            "ATTACK SUCCEEDED (B-2): rollback un-spent a vault provably spent on L1: {result:?}"
        );
        assert!(pool.spent_registry.is_note_spent(&pkg.note_commitment));
        assert!(ledger.is_note_spent(&pkg.note_commitment));
        assert!(view.raw_calls.get() <= 144);
    }
    // (c) Even with a vault-unspent proof, a FORGED scan whose
    //     tuple does not match the recorded exit cannot roll
    //     back: the pool's exact-tuple check still gates it.
    {
        let pkg = make_pkg(b"vault-gemini-r4-utxo-c", 100_000);
        let registry = registry_with(&pkg);
        let (mut chain, exit_height) = chain_with_exit(&pkg);
        let scanned = scan_block_at_height(&chain, exit_height, &registry, 1)
            .unwrap()
            .exits[0]
            .clone();
        let mut pool = ShieldedPoolState::new([0x30; 32], vec![3], 4, None).unwrap();
        register_synthetic_lineage(&mut pool, &pkg.note_commitment);
        let mut ledger = ExitLedger::new();
        assert_eq!(
            import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 1),
            Ok(true)
        );
        chain.reorg_replace(exit_height, &[], 99);
        for n in 100..=104 {
            chain.append(&[], n);
        }
        let mut forged = scanned.clone();
        forged.block_hash = [0xEE; 32];
        let view = UtxoChain {
            inner: &chain,
            unspent: Some(true),
            raw_calls: std::cell::Cell::new(0),
        };
        assert!(
            matches!(
                rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &view, &forged),
                Err(ExitL1Error::CanonicalRegistry(_))
            ),
            "ATTACK SUCCEEDED: forged scan rolled back via the UTXO path"
        );
        assert!(pool.spent_registry.is_note_spent(&pkg.note_commitment));
        // The genuine scan still rolls back.
        assert_eq!(
            rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &view, &scanned),
            Ok(true)
        );
        assert!(!pool.spent_registry.is_note_spent(&pkg.note_commitment));
    }
}

/// Approved bounded-window spec 5(a): the imported scan sits at
/// `tip + 5` after a heavier shorter fork, and the exit
/// re-confirms at `tip - 1`. Rollback must scan the bounded
/// window, FIND the exit and rebind — never un-spend it.
/// Mutation: an unclamped search center above the tip (the
/// pre-fix B-1 shape, which visited zero blocks whenever
/// `scanned.block_height >= tip + 2`) fails this test.
#[test]
fn bounded_window_shorter_fork_tip_plus_five_rebinds_not_unspends() {
    let pkg = make_pkg(b"vault-bounded-tip5", 100_000);
    let registry = registry_with(&pkg);
    // Exit at height 20, tip 22.
    let mut chain = FakeChain::default();
    for n in 1..=20u32 {
        chain.append(&[], n);
    }
    chain.append(&[signed_exit_tx(&pkg)], 21); // height 20
    chain.append(&[], 22);
    chain.append(&[], 23); // tip 22
    let scanned = scan_block_at_height(&chain, 20, &registry, 1)
        .unwrap()
        .exits[0]
        .clone();
    assert_eq!(scanned.block_height, 20);

    let mut pool = ShieldedPoolState::new([0x30; 32], vec![3], 4, None).unwrap();
    register_synthetic_lineage(&mut pool, &pkg.note_commitment);
    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 1),
        Ok(true)
    );

    // ATTACK: shorter heavier fork — the exit re-confirms at
    // height 14 with tip 15, so the imported scan is at tip + 5
    // and the live exit is at tip - 1.
    chain.reorg_replace(14, &[signed_exit_tx(&pkg)], 99);
    chain.append(&[], 100); // tip 15
    assert_eq!(chain.tip_height().unwrap(), 15);
    assert_eq!(scanned.block_height, 15 + 5);
    let rescanned = scan_block_at_height(&chain, 14, &registry, 1)
        .unwrap()
        .exits[0]
        .clone();
    assert_eq!(
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &chain, &scanned),
        Ok(false),
        "ATTACK SUCCEEDED (spec 5a): exit confirmed at tip-1 was un-spent \
         without scanning the bounded window"
    );
    assert!(pool.spent_registry.is_note_spent(&pkg.note_commitment));
    assert!(pool.spent_registry.is_pair_nullifier_spent(&pkg.nullifier));
    assert!(ledger.is_note_spent(&pkg.note_commitment));
    assert_eq!(
        pool.spent_registry.l1_exit_record(&pkg.nullifier),
        Some((pkg.note_commitment, rescanned.block_hash, 14)),
        "recorded tuple must rebind to the tip-1 confirming block"
    );
}

/// Chain view recording every height handed to
/// `block_hash_at_height` (and every raw fetch), so the
/// bounded-window floor test can assert the scan never queries
/// below `window_start`.
struct RecordingChain<'a> {
    inner: &'a FakeChain,
    queried: std::cell::RefCell<Vec<u32>>,
    fetched: std::cell::RefCell<Vec<[u8; 32]>>,
}

impl ConfirmedChainView for RecordingChain<'_> {
    fn tip_height(&self) -> Result<u32, String> {
        self.inner.tip_height()
    }
    fn block_hash_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, String> {
        self.queried.borrow_mut().push(height);
        self.inner.block_hash_at_height(height)
    }
    fn raw_block(&self, block_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        self.fetched.borrow_mut().push(*block_hash);
        self.inner.raw_block(block_hash)
    }
}

/// Approved bounded-window spec 5(b): the re-confirmation scan
/// never queries any height below
/// `tip.saturating_sub(MAX_REORG_SCAN_DEPTH)`. The exit sits
/// near the window floor (height 160, tip 299, literal floor
/// 155 = 299 - 144, checklist B.10), so an expansion around the
/// origin that ignores the floor — the pre-spec walk, which
/// descended toward genesis while its fetch budget lasted —
/// queries far below 155 and fails. The genuine reorg-out on
/// this long chain still fails closed (no UTXO proof, window
/// above genesis), spends at most the 144-block budget, and
/// fetches no block twice.
#[test]
fn bounded_window_scan_never_queries_below_window_start() {
    let pkg = make_pkg(b"vault-bounded-floor", 100_000);
    let registry = registry_with(&pkg);
    // Exit at height 160 on a 300-block chain (tip 299).
    let mut chain = FakeChain::default();
    for n in 1..=160u32 {
        chain.append(&[], n);
    }
    chain.append(&[signed_exit_tx(&pkg)], 161); // height 160
    for n in 162..=300u32 {
        chain.append(&[], n);
    }
    assert_eq!(chain.tip_height().unwrap(), 299);
    let scanned = scan_block_at_height(&chain, 160, &registry, 1)
        .unwrap()
        .exits[0]
        .clone();

    let mut pool = ShieldedPoolState::new([0x30; 32], vec![3], 4, None).unwrap();
    register_synthetic_lineage(&mut pool, &pkg.note_commitment);
    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 1),
        Ok(true)
    );

    // Genuine reorg-out at the same heights, tip rebuilt to 299.
    chain.reorg_replace(160, &[], 999);
    for n in 1000..=1138u32 {
        chain.append(&[], n);
    }
    assert_eq!(chain.tip_height().unwrap(), 299);

    let recording = RecordingChain {
        inner: &chain,
        queried: std::cell::RefCell::new(Vec::new()),
        fetched: std::cell::RefCell::new(Vec::new()),
    };
    let result =
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &recording, &scanned);
    assert!(
        result.is_err(),
        "long-chain rollback without a UTXO proof must fail closed: {result:?}"
    );
    assert!(pool.spent_registry.is_note_spent(&pkg.note_commitment));
    assert!(ledger.is_note_spent(&pkg.note_commitment));
    let queried = recording.queried.borrow();
    assert!(!queried.is_empty(), "rollback must query the chain");
    assert_eq!(
        queried.iter().min().copied(),
        Some(155),
        "ATTACK/DoS SUCCEEDED (spec 5b): scan queried below literal \
         window floor 155 (299 - 144); queried min was {:?}",
        queried.iter().min()
    );
    assert!(
        queried.iter().max().copied().unwrap() <= 299,
        "scan queried above the tip"
    );
    let fetched = recording.fetched.borrow();
    assert!(
        fetched.len() <= 144,
        "re-confirmation scan fetched {} raw blocks, bound is 144",
        fetched.len()
    );
    let unique: std::collections::BTreeSet<_> = fetched.iter().collect();
    assert_eq!(
        unique.len(),
        fetched.len(),
        "re-confirmation scan fetched the same block more than once"
    );
}

/// Chain view with a hole: one in-window height has no block in
/// the view (a pruned / unavailable best-chain block).
struct HoleChain<'a> {
    inner: &'a FakeChain,
    hole: u32,
}

impl ConfirmedChainView for HoleChain<'_> {
    fn tip_height(&self) -> Result<u32, String> {
        self.inner.tip_height()
    }
    fn block_hash_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, String> {
        if height == self.hole {
            return Ok(None);
        }
        self.inner.block_hash_at_height(height)
    }
    fn raw_block(&self, block_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        self.inner.raw_block(block_hash)
    }
}

/// Approved bounded-window spec item 3 (attack test, checklist
/// A): a block inside the bounded window is missing from the
/// view (pruned node). The scan must fail closed with `Err`
/// and keep the note spent — never skip the height and treat
/// the incomplete window as proof of absence. Mutation:
/// restoring the pre-spec `continue` on a missing height rolls
/// the (here genuinely reorged-out, but unprovably so) exit
/// back and fails this test.
#[test]
fn bounded_window_missing_block_fails_closed() {
    let pkg = make_pkg(b"vault-bounded-hole", 100_000);
    let registry = registry_with(&pkg);
    let (mut chain, exit_height) = chain_with_exit(&pkg);
    let scanned = scan_block_at_height(&chain, exit_height, &registry, 1)
        .unwrap()
        .exits[0]
        .clone();

    let mut pool = ShieldedPoolState::new([0x30; 32], vec![3], 4, None).unwrap();
    register_synthetic_lineage(&mut pool, &pkg.note_commitment);
    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 1),
        Ok(true)
    );

    // Exit block reorgs out; the view then loses height 5.
    chain.reorg_replace(exit_height, &[], 99);
    for n in 100..=104 {
        chain.append(&[], n);
    }
    let holey = HoleChain {
        inner: &chain,
        hole: 5,
    };
    let result =
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &holey, &scanned);
    assert!(
        result.is_err(),
        "ATTACK SUCCEEDED (spec 3): missing in-window block was skipped \
         and the exit un-spent on unproven absence: {result:?}"
    );
    assert!(pool.spent_registry.is_note_spent(&pkg.note_commitment));
    assert!(pool.spent_registry.is_pair_nullifier_spent(&pkg.nullifier));
    assert!(ledger.is_note_spent(&pkg.note_commitment));
}

struct RebindWalGuard(std::path::PathBuf);

impl RebindWalGuard {
    fn new(label: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        Self(std::env::temp_dir().join(format!(
            "msc-exit-l1-{label}-{}-{nanos}.wal",
            std::process::id()
        )))
    }
}

impl Drop for RebindWalGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Approved bounded-window spec 5(c): `WAL_REC_L1_EXIT_REBIND`
/// (0x0B) replay round-trip. Import a scanned exit into a
/// WAL-backed pool, reorg it to a new confirming block so the
/// rollback check REBINDS (and WAL-records the rebind), then
/// rebuild the pool purely by replaying the WAL: the rebound
/// `(block_hash, height)` tuple must survive and the note must
/// stay spent. Mutation: dropping the 0x0B WAL append, or its
/// replay arm, leaves the replayed record on the orphaned
/// pre-reorg tuple and fails this test.
#[test]
fn wal_rebind_replay_round_trip_keeps_rebound_tuple_and_spent() {
    let guard = RebindWalGuard::new("rebind-roundtrip");
    let pkg = make_pkg(b"vault-bounded-wal", 100_000);
    let registry = registry_with(&pkg);
    let (mut chain, exit_height) = chain_with_exit(&pkg);
    let scanned = scan_block_at_height(&chain, exit_height, &registry, 1)
        .unwrap()
        .exits[0]
        .clone();

    let mut pool =
        ShieldedPoolState::new([0x30; 32], vec![3], 4, Some(guard.0.clone())).unwrap();
    register_synthetic_lineage(&mut pool, &pkg.note_commitment);
    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit_canonical(&mut pool, &mut ledger, &registry, &chain, &scanned, 1),
        Ok(true)
    );
    assert_eq!(
        pool.spent_registry.l1_exit_record(&pkg.nullifier),
        Some((pkg.note_commitment, scanned.block_hash, exit_height))
    );

    // Reorg: the exit re-confirms at height 6 on the new fork.
    chain.reorg_replace(exit_height, &[], 99);
    for n in 100..=102 {
        chain.append(&[], n);
    }
    chain.append(&[signed_exit_tx(&pkg)], 103); // height 6
    chain.append(&[], 104); // tip 7
    let rescanned = scan_block_at_height(&chain, 6, &registry, 1)
        .unwrap()
        .exits[0]
        .clone();
    assert_eq!(
        rollback_reorged_scanned_exit(&mut pool, &mut ledger, &registry, &chain, &scanned),
        Ok(false),
        "still-confirmed exit must rebind, not roll back"
    );
    assert_eq!(
        pool.spent_registry.l1_exit_record(&pkg.nullifier),
        Some((pkg.note_commitment, rescanned.block_hash, 6))
    );

    // Restart: replay the WAL into a fresh pool. The 0x0B
    // rebind frame must move the record to the rebound tuple.
    let (replayed, _torn) =
        ShieldedPoolState::replay_from_wal([0x30; 32], vec![3], 4, &guard.0).unwrap();
    assert_eq!(
        replayed.spent_registry.l1_exit_record(&pkg.nullifier),
        Some((pkg.note_commitment, rescanned.block_hash, 6)),
        "ATTACK SUCCEEDED (spec 5c): WAL replay lost the rebound tuple"
    );
    assert!(
        replayed.spent_registry.is_note_spent(&pkg.note_commitment),
        "replayed pool must keep the exited note spent"
    );
    assert!(replayed
        .spent_registry
        .is_pair_nullifier_spent(&pkg.nullifier));
}

