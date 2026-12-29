//! Pre-signed P2WSH transaction graph for one MSC vault instance.
//!
//! Setup signatures are created from the Lamport public key and the unsigned
//! templates. The operator claim is applied later as witness openings.

use mastercoin_tx::crypto::SecretKey;
use mastercoin_tx::sighash::bip143_p2wsh_sighash;
use mastercoin_wire::script::p2wpkh_script_pubkey;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};
use mastercoin_wire::Network;

use crate::addclaim::{AddClaim, BoundOperands, CLAIM_BITS};
use crate::error::BitvmError;
use crate::lamport::{LamportPublic, LamportSignature};
use crate::network::require_test_network;
use crate::script::{assert_script, p2wsh_spk, vault_script};
use crate::setup::SetupCommittee;

pub const VAULT_VALUE_SATS: u64 = 100_000;
pub const FEE_SATS: u64 = 1_000;
pub const T_CHALLENGE: u32 = 3;
pub const T_RECOVER: u32 = 20;

pub struct RoleKeys {
    pub operator: SecretKey,
    pub setup: SetupCommittee,
    pub recovery: SecretKey,
}

impl RoleKeys {
    pub fn from_seeds(network: Network) -> Result<Self, BitvmError> {
        require_test_network(network)?;
        Ok(Self {
            operator: SecretKey::from_bytes([0x11; 32], network).map_err(BitvmError::Crypto)?,
            setup: SetupCommittee::ephemeral(network)?,
            recovery: SecretKey::from_bytes([0x33; 32], network).map_err(BitvmError::Crypto)?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct VaultGraph {
    pub vault_script: Vec<u8>,
    pub vault_spk: Vec<u8>,
    pub assert_script: Vec<u8>,
    pub assert_spk: Vec<u8>,
    pub claim_pk: LamportPublic,
    pub operands: BoundOperands,
    pub vault: OutPoint,
    pub vault_value: u64,
    pub setup_assert_sigs: Vec<Vec<u8>>,
    pub setup_payout_sigs: Vec<Vec<u8>>,
    pub setup_disprove_sigs: Vec<Vec<u8>>,
}

impl VaultGraph {
    /// Build scripts from the Lamport public key and the committed operands,
    /// then pre-sign Assert, payout, and disprove. The claimed sum is not an
    /// input; the operator opens it later.
    pub fn presign(
        keys: &RoleKeys,
        claim_pk: LamportPublic,
        operands: BoundOperands,
        vault: OutPoint,
        vault_value: u64,
    ) -> Result<Self, BitvmError> {
        claim_pk.validate()?;
        let operands = BoundOperands::new(operands.a, operands.b)?;
        if vault_value <= FEE_SATS * 2 {
            return Err(BitvmError::InvalidInput("vault value too small".into()));
        }
        let op = keys.operator.compressed_pubkey();
        let setup = keys.setup.pubkeys();
        let rec = keys.recovery.compressed_pubkey();
        let vault_script = vault_script(&op, setup, &rec, T_RECOVER, &claim_pk, operands)?;
        let assert_script = assert_script(&op, setup, T_CHALLENGE, &claim_pk, operands)?;
        let vault_spk = p2wsh_spk(&vault_script);
        let assert_spk = p2wsh_spk(&assert_script);

        let assert_tx = unsigned_spend(
            vault.clone(),
            DEFAULT_SEQUENCE,
            vault_value - FEE_SATS,
            assert_spk.clone(),
        );
        let setup_assert_sigs = keys
            .setup
            .sign_p2wsh(&assert_tx, &vault_script, vault_value)?;

        let assert_out = OutPoint {
            txid: assert_tx.txid_bytes(),
            vout: 0,
        };
        let assert_value = vault_value - FEE_SATS;
        let payout_tx = unsigned_spend(
            assert_out.clone(),
            T_CHALLENGE,
            assert_value - FEE_SATS,
            payout_spk(keys),
        );
        let setup_payout_sigs = keys
            .setup
            .sign_p2wsh(&payout_tx, &assert_script, assert_value)?;
        let disprove_tx = unsigned_spend(
            assert_out,
            DEFAULT_SEQUENCE,
            assert_value - FEE_SATS,
            recovery_spk(keys),
        );
        let setup_disprove_sigs =
            keys.setup
                .sign_p2wsh(&disprove_tx, &assert_script, assert_value)?;

        Ok(Self {
            vault_script,
            vault_spk,
            assert_script,
            assert_spk,
            claim_pk,
            operands,
            vault,
            vault_value,
            setup_assert_sigs,
            setup_payout_sigs,
            setup_disprove_sigs,
        })
    }
}

fn sign_operator(
    tx: &Transaction,
    script: &[u8],
    amount: u64,
    key: &SecretKey,
) -> Result<Vec<u8>, BitvmError> {
    let sighash = bip143_p2wsh_sighash(tx, 0, script, amount).map_err(BitvmError::Sighash)?;
    let mut sig = key.sign_ecdsa_der(&sighash);
    sig.push(0x01);
    Ok(sig)
}

fn unsigned_spend(prev: OutPoint, sequence: u32, value_out: u64, spk_out: Vec<u8>) -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: prev,
            script_sig: Vec::new(),
            sequence,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: value_out,
            script_pubkey: spk_out,
        }],
        lock_time: 0,
    }
}

pub fn payout_spk(keys: &RoleKeys) -> Vec<u8> {
    p2wpkh_script_pubkey(&mastercoin_wire::hash::hash160(
        &keys.operator.compressed_pubkey(),
    ))
}

pub fn recovery_spk(keys: &RoleKeys) -> Vec<u8> {
    p2wpkh_script_pubkey(&mastercoin_wire::hash::hash160(
        &keys.recovery.compressed_pubkey(),
    ))
}

fn push_setup_sigs(witness: &mut Vec<Vec<u8>>, sigs: &[Vec<u8>]) {
    for sig in sigs.iter().rev() {
        witness.push(sig.clone());
    }
}

fn claim_preimages_for_witness(sig: &LamportSignature) -> Vec<Vec<u8>> {
    let mut items = Vec::with_capacity(CLAIM_BITS);
    for bit in (0..CLAIM_BITS).rev() {
        items.push(sig.revealed[bit].to_vec());
    }
    items
}

pub fn build_assert_tx(
    keys: &RoleKeys,
    graph: &VaultGraph,
    openings: &LamportSignature,
) -> Result<Transaction, BitvmError> {
    let mut tx = unsigned_spend(
        graph.vault.clone(),
        DEFAULT_SEQUENCE,
        graph.vault_value - FEE_SATS,
        graph.assert_spk.clone(),
    );
    let op_sig = sign_operator(&tx, &graph.vault_script, graph.vault_value, &keys.operator)?;
    let mut witness = claim_preimages_for_witness(openings);
    witness.push(op_sig);
    push_setup_sigs(&mut witness, &graph.setup_assert_sigs);
    witness.push(vec![0x01]);
    witness.push(graph.vault_script.clone());
    tx.inputs[0].witness = witness;
    Ok(tx)
}

pub fn build_operator_bypass_tx(
    keys: &RoleKeys,
    graph: &VaultGraph,
) -> Result<Transaction, BitvmError> {
    let mut tx = unsigned_spend(
        graph.vault.clone(),
        DEFAULT_SEQUENCE,
        graph.vault_value - FEE_SATS,
        payout_spk(keys),
    );
    let op_sig = sign_operator(&tx, &graph.vault_script, graph.vault_value, &keys.operator)?;
    tx.inputs[0].witness = vec![op_sig, vec![0x01], graph.vault_script.clone()];
    Ok(tx)
}

pub fn build_payout_tx(
    keys: &RoleKeys,
    graph: &VaultGraph,
    assert_out: OutPoint,
    value: u64,
) -> Result<Transaction, BitvmError> {
    let mut tx = unsigned_spend(assert_out, T_CHALLENGE, value - FEE_SATS, payout_spk(keys));
    let op_sig = sign_operator(&tx, &graph.assert_script, value, &keys.operator)?;
    let mut witness = vec![op_sig];
    push_setup_sigs(&mut witness, &graph.setup_payout_sigs);
    witness.push(vec![0x01]);
    witness.push(graph.assert_script.clone());
    tx.inputs[0].witness = witness;
    Ok(tx)
}

pub fn build_disprove_tx(
    keys: &RoleKeys,
    graph: &VaultGraph,
    prev: OutPoint,
    value: u64,
    openings: &LamportSignature,
) -> Result<Transaction, BitvmError> {
    let mut tx = unsigned_spend(prev, DEFAULT_SEQUENCE, value - FEE_SATS, recovery_spk(keys));
    let mut witness = claim_preimages_for_witness(openings);
    push_setup_sigs(&mut witness, &graph.setup_disprove_sigs);
    witness.push(Vec::new());
    witness.push(graph.assert_script.clone());
    tx.inputs[0].witness = witness;
    Ok(tx)
}

pub fn build_recover_tx(
    keys: &RoleKeys,
    graph: &VaultGraph,
    vault: OutPoint,
    value: u64,
) -> Result<Transaction, BitvmError> {
    let mut tx = unsigned_spend(vault, T_RECOVER, value - FEE_SATS, recovery_spk(keys));
    let sig = sign_operator(&tx, &graph.vault_script, value, &keys.recovery)?;
    tx.inputs[0].witness = vec![sig, Vec::new(), graph.vault_script.clone()];
    Ok(tx)
}

pub fn open_claim(
    secret: &crate::lamport::LamportSecret,
    claim: &AddClaim,
    operands: BoundOperands,
) -> Result<LamportSignature, BitvmError> {
    if !claim.in_range() {
        return Err(BitvmError::InvalidInput(
            "ADD claim values exceed the 3/4/5-bit Script range".into(),
        ));
    }
    if !claim.matches_operands(operands) {
        return Err(BitvmError::InvalidInput(
            "ADD claim operands do not match the values committed at setup".into(),
        ));
    }
    secret.sign_bits(&claim.bits())
}
