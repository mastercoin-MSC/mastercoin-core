//! Pre-signed P2WSH transaction graph for one MSC vault instance.

use mastercoin_tx::crypto::SecretKey;
use mastercoin_tx::sighash::bip143_p2wsh_sighash;
use mastercoin_wire::script::p2wpkh_script_pubkey;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};
use mastercoin_wire::Network;

use crate::error::BitvmError;
use crate::hashchain::{chain_input, commitments, evaluate_chain, MscClaim, STATE_COUNT};
use crate::network::require_test_network;
use crate::script::{assert_script, encode_script_num, p2wsh_spk, vault_script};
use crate::setup::SetupAuth;

pub const VAULT_VALUE_SATS: u64 = 100_000;
pub const FEE_SATS: u64 = 1_000;
pub const T_CHALLENGE: u32 = 3;
pub const T_RECOVER: u32 = 20;

pub struct RoleKeys {
    pub operator: SecretKey,
    pub setup: SetupAuth,
    pub recovery: SecretKey,
}

impl RoleKeys {
    /// Seed constructor. This is the mainnet refusal point.
    /// Transaction builders themselves are network-agnostic.
    pub fn from_seeds(network: Network) -> Result<Self, BitvmError> {
        require_test_network(network)?;
        Ok(Self {
            operator: SecretKey::from_bytes([0x11; 32], network).map_err(BitvmError::Crypto)?,
            setup: SetupAuth::from_seed(network)?,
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
    pub expected_s0: [u8; 32],
    pub claimed_sn: [u8; 32],
    pub commits: [[u8; 32]; STATE_COUNT],
    pub states: [[u8; 32]; STATE_COUNT],
}

impl VaultGraph {
    pub fn build(
        keys: &RoleKeys,
        claim: &MscClaim,
        states: [[u8; 32]; STATE_COUNT],
    ) -> Result<Self, BitvmError> {
        let expected_s0 = chain_input(claim);
        if states[0] != expected_s0 {
            return Err(BitvmError::InvalidInput(
                "setup refuses a graph whose s0 does not match the MSC claim".into(),
            ));
        }
        let commits = commitments(&states);
        let claimed_sn = states[STATE_COUNT - 1];
        let op = keys.operator.compressed_pubkey();
        let setup = keys.setup.compressed_pubkey();
        let rec = keys.recovery.compressed_pubkey();
        let vault_script = vault_script(&op, &setup, &rec, T_RECOVER)?;
        let assert_script = assert_script(&op, &setup, T_CHALLENGE, &commits)?;
        Ok(Self {
            vault_spk: p2wsh_spk(&vault_script),
            vault_script,
            assert_spk: p2wsh_spk(&assert_script),
            assert_script,
            expected_s0,
            claimed_sn,
            commits,
            states,
        })
    }

    pub fn honest(keys: &RoleKeys, claim: &MscClaim) -> Result<Self, BitvmError> {
        Self::build(keys, claim, evaluate_chain(chain_input(claim)))
    }

    /// Setup vets endpoint commitments before signing the graph.
    pub fn endpoints_match_claim(&self) -> bool {
        self.commits[0] == mastercoin_wire::hash::sha256(&self.expected_s0)
            && self.commits[STATE_COUNT - 1] == mastercoin_wire::hash::sha256(&self.claimed_sn)
            && self.states[0] == self.expected_s0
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

fn spend(prev: OutPoint, sequence: u32, value_out: u64, spk_out: Vec<u8>) -> Transaction {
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
    let setup_sig = keys
        .setup
        .sign_p2wsh(&tx, &graph.vault_script, vault_value)?;
    let op_sig = sign_operator(&tx, &graph.vault_script, vault_value, &keys.operator)?;
    tx.inputs[0].witness = vec![
        op_sig,
        setup_sig,
        vec![0x01],
        graph.vault_script.clone(),
    ];
    Ok(tx)
}

/// Operator-only vault spend that skips Assert. Must fail after the fix.
pub fn build_operator_bypass_tx(
    keys: &RoleKeys,
    graph: &VaultGraph,
    vault: OutPoint,
    vault_value: u64,
) -> Result<Transaction, BitvmError> {
    let mut tx = spend(
        vault,
        DEFAULT_SEQUENCE,
        vault_value - FEE_SATS,
        payout_spk(keys),
    );
    let op_sig = sign_operator(&tx, &graph.vault_script, vault_value, &keys.operator)?;
    tx.inputs[0].witness = vec![op_sig, vec![0x01], graph.vault_script.clone()];
    Ok(tx)
}

pub fn build_payout_tx(
    keys: &RoleKeys,
    graph: &VaultGraph,
    assert_out: OutPoint,
    value: u64,
) -> Result<Transaction, BitvmError> {
    let mut tx = spend(
        assert_out,
        T_CHALLENGE,
        value - FEE_SATS,
        payout_spk(keys),
    );
    let setup_sig = keys.setup.sign_p2wsh(&tx, &graph.assert_script, value)?;
    let op_sig = sign_operator(&tx, &graph.assert_script, value, &keys.operator)?;
    let mut witness: Vec<Vec<u8>> = graph.states.iter().map(|s| s.to_vec()).collect();
    witness.push(op_sig);
    witness.push(setup_sig);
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
    s_i: [u8; 32],
    s_j: [u8; 32],
    index: u32,
) -> Result<Transaction, BitvmError> {
    let mut tx = spend(prev, DEFAULT_SEQUENCE, value - FEE_SATS, recovery_spk(keys));
    let setup_sig = keys.setup.sign_p2wsh(&tx, &graph.assert_script, value)?;
    tx.inputs[0].witness = vec![
        s_i.to_vec(),
        s_j.to_vec(),
        encode_script_num(index as i64),
        setup_sig,
        Vec::new(),
        graph.assert_script.clone(),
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
    let sig = sign_operator(&tx, &graph.vault_script, value, &keys.recovery)?;
    tx.inputs[0].witness = vec![sig, Vec::new(), graph.vault_script.clone()];
    Ok(tx)
}
