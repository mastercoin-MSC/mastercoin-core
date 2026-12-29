//! Pre-signed P2WSH transaction graph for one MSC vault instance.

use mastercoin_tx::crypto::SecretKey;
use mastercoin_tx::sighash::bip143_p2wsh_sighash;
use mastercoin_wire::script::p2wpkh_script_pubkey;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};
use mastercoin_wire::Network;

use crate::error::BitvmError;
use crate::hashchain::{chain_input, commitments, evaluate_chain, MscClaim, STATE_COUNT};
use crate::network::require_test_network;
use crate::script::{assert_script, challenge_script, encode_script_num, p2wsh_spk, vault_script};
use crate::setup::SetupCommittee;

pub const VAULT_VALUE_SATS: u64 = 100_000;
pub const FEE_SATS: u64 = 1_000;
pub const T_CHALLENGE: u32 = 3;
pub const T_RESPONSE: u32 = 2;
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
    pub challenge_script: Vec<u8>,
    pub challenge_spk: Vec<u8>,
    pub expected_s0: [u8; 32],
    pub claimed_sn: [u8; 32],
    pub commits: [[u8; 32]; STATE_COUNT],
    pub states: [[u8; 32]; STATE_COUNT],
}

impl VaultGraph {
    pub fn build(keys: &RoleKeys, claim: &MscClaim, states: [[u8; 32]; STATE_COUNT]) -> Result<Self, BitvmError> {
        let expected_s0 = chain_input(claim);
        let commits = commitments(&states);
        let claimed_sn = states[STATE_COUNT - 1];
        let op = keys.operator.compressed_pubkey();
        let setup = keys.setup.pubkeys();
        let rec = keys.recovery.compressed_pubkey();
        let vault_script = vault_script(&op, &rec, T_RECOVER)?;
        let assert_script = assert_script(&op, setup, T_CHALLENGE, &expected_s0, &claimed_sn, &commits)?;
        let challenge_script = challenge_script(
            &op,
            setup,
            &rec,
            T_RESPONSE,
            &expected_s0,
            &claimed_sn,
            &commits,
        )?;
        Ok(Self {
            vault_spk: p2wsh_spk(&vault_script),
            vault_script,
            assert_spk: p2wsh_spk(&assert_script),
            assert_script,
            challenge_spk: p2wsh_spk(&challenge_script),
            challenge_script,
            expected_s0,
            claimed_sn,
            commits,
            states,
        })
    }

    pub fn honest(keys: &RoleKeys, claim: &MscClaim) -> Result<Self, BitvmError> {
        Self::build(keys, claim, evaluate_chain(chain_input(claim)))
    }
}

fn sign_p2wsh(
    tx: &mut Transaction,
    input_index: usize,
    script: &[u8],
    amount: u64,
    key: &SecretKey,
) -> Result<Vec<u8>, BitvmError> {
    let sighash =
        bip143_p2wsh_sighash(tx, input_index, script, amount).map_err(BitvmError::Sighash)?;
    let mut sig = key.sign_ecdsa_der(&sighash);
    sig.push(0x01);
    Ok(sig)
}

fn setup_sighash(
    tx: &Transaction,
    script: &[u8],
    amount: u64,
) -> Result<[u8; 32], BitvmError> {
    bip143_p2wsh_sighash(tx, 0, script, amount).map_err(BitvmError::Sighash)
}

fn setup_witness_prefix(sigs: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut items = vec![Vec::new()];
    items.extend(sigs);
    items
}

fn spend(
    prev: OutPoint,
    sequence: u32,
    value_out: u64,
    spk_out: Vec<u8>,
) -> Transaction {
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

pub fn build_assert_tx(
    keys: &RoleKeys,
    graph: &VaultGraph,
    vault: OutPoint,
    vault_value: u64,
) -> Result<Transaction, BitvmError> {
    let mut tx = spend(
        vault,
        DEFAULT_SEQUENCE,
        vault_value - FEE_SATS,
        graph.assert_spk.clone(),
    );
    let sig = sign_p2wsh(&mut tx, 0, &graph.vault_script, vault_value, &keys.operator)?;
    tx.inputs[0].witness = vec![sig, vec![0x01], graph.vault_script.clone()];
    Ok(tx)
}

pub fn build_payout_tx(
    keys: &RoleKeys,
    graph: &VaultGraph,
    assert_out: OutPoint,
    value: u64,
    from_challenge: bool,
) -> Result<Transaction, BitvmError> {
    let script = if from_challenge {
        &graph.challenge_script
    } else {
        &graph.assert_script
    };
    let delay = if from_challenge { T_RESPONSE } else { T_CHALLENGE };
    let mut tx = spend(assert_out, delay, value - FEE_SATS, payout_spk(keys));
    let sig = sign_p2wsh(&mut tx, 0, script, value, &keys.operator)?;
    tx.inputs[0].witness = vec![sig, vec![0x01], script.clone()];
    Ok(tx)
}

pub fn build_challenge_tx(
    keys: &RoleKeys,
    graph: &VaultGraph,
    assert_out: OutPoint,
    value: u64,
) -> Result<Transaction, BitvmError> {
    let mut tx = spend(
        assert_out,
        DEFAULT_SEQUENCE,
        value - FEE_SATS,
        graph.challenge_spk.clone(),
    );
    let sighash = setup_sighash(&tx, &graph.assert_script, value)?;
    let sigs = keys.setup.sign_all(&sighash)?;
    let mut witness = setup_witness_prefix(sigs);
    witness.push(Vec::new());
    witness.push(Vec::new());
    witness.push(graph.assert_script.clone());
    tx.inputs[0].witness = witness;
    Ok(tx)
}

/// Challenge witness that omits one setup participant. Used by the refusal test.
pub fn build_challenge_tx_missing_participant(
    keys: &RoleKeys,
    graph: &VaultGraph,
    assert_out: OutPoint,
    value: u64,
    missing: usize,
) -> Result<Transaction, BitvmError> {
    let mut tx = spend(
        assert_out,
        DEFAULT_SEQUENCE,
        value - FEE_SATS,
        graph.challenge_spk.clone(),
    );
    let sighash = setup_sighash(&tx, &graph.assert_script, value)?;
    let sigs = keys.setup.sign_without(missing, &sighash)?;
    let mut witness = setup_witness_prefix(sigs);
    witness.push(Vec::new());
    witness.push(Vec::new());
    witness.push(graph.assert_script.clone());
    tx.inputs[0].witness = witness;
    Ok(tx)
}

pub fn build_disprove_tx(
    keys: &RoleKeys,
    graph: &VaultGraph,
    prev: OutPoint,
    value: u64,
    from_challenge: bool,
    s_i: [u8; 32],
    s_j: [u8; 32],
    index: u32,
) -> Result<Transaction, BitvmError> {
    let script = if from_challenge {
        &graph.challenge_script
    } else {
        &graph.assert_script
    };
    let mut tx = spend(prev, DEFAULT_SEQUENCE, value - FEE_SATS, recovery_spk(keys));
    let sighash = setup_sighash(&tx, script, value)?;
    let sigs = keys.setup.sign_all(&sighash)?;
    let mut witness = vec![
        s_i.to_vec(),
        s_j.to_vec(),
        encode_script_num(index as i64),
    ];
    witness.extend(setup_witness_prefix(sigs));
    witness.push(vec![0x01]);
    witness.push(Vec::new());
    witness.push(script.clone());
    tx.inputs[0].witness = witness;
    Ok(tx)
}

pub fn build_challenge_timeout_tx(
    keys: &RoleKeys,
    graph: &VaultGraph,
    challenge_out: OutPoint,
    value: u64,
) -> Result<Transaction, BitvmError> {
    let mut tx = spend(
        challenge_out,
        T_RESPONSE,
        value - FEE_SATS,
        recovery_spk(keys),
    );
    let sig = sign_p2wsh(
        &mut tx,
        0,
        &graph.challenge_script,
        value,
        &keys.recovery,
    )?;
    tx.inputs[0].witness = vec![
        sig,
        Vec::new(),
        Vec::new(),
        graph.challenge_script.clone(),
    ];
    Ok(tx)
}

pub fn build_recover_tx(
    keys: &RoleKeys,
    graph: &VaultGraph,
    vault: OutPoint,
    value: u64,
) -> Result<Transaction, BitvmError> {
    let mut tx = spend(vault, T_RECOVER, value - FEE_SATS, recovery_spk(keys));
    let sig = sign_p2wsh(&mut tx, 0, &graph.vault_script, value, &keys.recovery)?;
    tx.inputs[0].witness = vec![sig, Vec::new(), graph.vault_script.clone()];
    Ok(tx)
}
