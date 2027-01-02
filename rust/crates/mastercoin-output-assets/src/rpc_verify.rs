//! Read-only node-backed verifier and mint/transfer lifecycle coordinator.
//!
//! Reuses:
//! - [`mastercoin_shielded::l1_bridge::OmniRpcClient`],
//!   [`mastercoin_shielded::l1_bridge::OmniSimpleSendTx`], and
//!   [`mastercoin_shielded::l1_bridge::DEFAULT_MIN_CONFIRMATIONS`] for JSON-RPC
//!   transport and Omni SimpleSend checks (hardened with strict RFC 8259 JSON
//!   parsing in [`crate::json`] so both divisible and indivisible fungible
//!   properties verify fail-closed).
//! - [`mastercoin_shielded::exit_l1::RpcChainView`],
//!   [`mastercoin_shielded::exit_l1::ConfirmedChainView`], and
//!   [`mastercoin_shielded::exit_l1::parse_block`] (which enforces
//!   `merkle_root_checked` against CVE-2012-2459) for merkle-verified block
//!   reads without requiring `-txindex`.

use mastercoin_shielded::exit_l1::{
    display_hex, parse_block, ConfirmedChainView, RpcChainView,
};
use mastercoin_shielded::l1_bridge::OmniRpcClient;
use mastercoin_wire::address::Address;
use mastercoin_wire::hex;
use mastercoin_wire::single_use::CanonicalOutpoint;
use mastercoin_wire::tx::Transaction;

use crate::claim_store::MintClaimStore;
use crate::json::{parse_btc_number_to_sats, parse_omni_amount_atomic, unwrap_rpc_result, JsonValue};
use crate::{
    build_unsigned_mint_tx, build_unsigned_transfer_tx, derive_lock_descriptor,
    extract_p2wpkh_hash, is_valid_mint_for_lock, parse_hash32_hex, tx_display_txid_bytes,
    validate_lock_tx, validate_mint_tx, validate_transfer_tx, AssetNetwork, AssetProof,
    LockDescriptor, OutputAssetError, ProofStep, StepType, DEFAULT_LOCK_CONFIRMATIONS,
    DEFAULT_MAX_MINT_SCAN_BLOCKS, HARD_MAX_MINT_SCAN_BLOCKS, PROOF_VERSION,
};

/// Verification policy bounds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VerifyPolicy {
    /// Minimum confirmation depth required on the Omni L1 lock transaction
    /// (default [`DEFAULT_LOCK_CONFIRMATIONS`] = 6; `0` is always rejected).
    pub min_lock_confirmations: u32,
    /// Maximum block span (`end_height - lock_height + 1`) scanned for earlier
    /// duplicate mints (default [`DEFAULT_MAX_MINT_SCAN_BLOCKS`] = 4,096).
    pub max_scan_blocks: u32,
}

impl Default for VerifyPolicy {
    fn default() -> Self {
        Self {
            min_lock_confirmations: DEFAULT_LOCK_CONFIRMATIONS,
            max_scan_blocks: DEFAULT_MAX_MINT_SCAN_BLOCKS,
        }
    }
}

impl VerifyPolicy {
    pub fn validate(self) -> Result<(), OutputAssetError> {
        if self.min_lock_confirmations == 0 {
            return Err(OutputAssetError::InvalidMinConfirmations);
        }
        if self.max_scan_blocks == 0 || self.max_scan_blocks > HARD_MAX_MINT_SCAN_BLOCKS {
            return Err(OutputAssetError::MintScanBoundExceeded {
                span_blocks: self.max_scan_blocks,
                max_blocks: HARD_MAX_MINT_SCAN_BLOCKS,
            });
        }
        Ok(())
    }
}

/// Merkle-verified active-chain block returned by a [`ChainBackend`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveBlock {
    pub height: u32,
    /// Display-order 32-byte block hash.
    pub block_hash: [u8; 32],
    pub txs: Vec<Transaction>,
}

/// Strict Omni property metadata from `omni_getproperty`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OmniPropertyInfo {
    pub property_id: u32,
    pub divisible: bool,
    pub non_fungible: bool,
}

/// Strict confirmed Omni Type-0 SimpleSend metadata from `omni_gettransaction`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOmniLockRpc {
    pub txid_hex: String,
    pub sending_address: String,
    pub reference_address: String,
    pub property_id: u32,
    pub divisible: bool,
    pub amount_atomic: u64,
    pub confirmations: u64,
    pub block_height: u32,
    pub block_hash: [u8; 32],
}

/// Live UTXO returned by `gettxout(..., include_mempool=true)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveUtxo {
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
    pub coinbase: bool,
}

/// Read-only chain and Omni state interface implemented by [`NodeRpcBackend`]
/// and by unit-test fixtures.
pub trait ChainBackend {
    fn chain_network(&self) -> Result<AssetNetwork, OutputAssetError>;
    fn genesis_hash(&self) -> Result<[u8; 32], OutputAssetError>;
    fn current_tip(&self) -> Result<(u32, [u8; 32]), OutputAssetError>;
    fn active_block_at_height(
        &self,
        height: u32,
        pinned_tip: u32,
    ) -> Result<ActiveBlock, OutputAssetError>;
    fn omni_property_info(&self, property_id: u32) -> Result<OmniPropertyInfo, OutputAssetError>;
    fn omni_lock_tx(
        &self,
        txid_hex: &str,
        expected_divisible: bool,
    ) -> Result<VerifiedOmniLockRpc, OutputAssetError>;
    fn live_utxo(&self, outpoint: CanonicalOutpoint) -> Result<Option<LiveUtxo>, OutputAssetError>;
}

/// Production read-only backend talking to a local `omnicored` / `mastercoind`
/// over JSON-RPC via [`OmniRpcClient`] and [`RpcChainView`].
pub struct NodeRpcBackend {
    pub chain_view: RpcChainView,
}

impl NodeRpcBackend {
    pub fn new(client: OmniRpcClient) -> Self {
        Self {
            chain_view: RpcChainView::new(client),
        }
    }

    pub fn client(&self) -> &OmniRpcClient {
        &self.chain_view.client
    }
}

impl ChainBackend for NodeRpcBackend {
    fn chain_network(&self) -> Result<AssetNetwork, OutputAssetError> {
        let raw = self
            .client()
            .call_raw("getblockchaininfo", "[]")
            .map_err(OutputAssetError::Rpc)?;
        let res = unwrap_rpc_result(&raw).map_err(OutputAssetError::Rpc)?;
        let obj = res
            .as_object()
            .ok_or_else(|| OutputAssetError::Rpc("getblockchaininfo result is not an object".into()))?;
        let chain = obj
            .get("chain")
            .and_then(|v| v.as_str())
            .ok_or_else(|| OutputAssetError::Rpc("getblockchaininfo missing chain field".into()))?;
        AssetNetwork::from_chain_tag(chain)
    }

    fn genesis_hash(&self) -> Result<[u8; 32], OutputAssetError> {
        let hex_str = self
            .client()
            .get_block_hash(0)
            .map_err(OutputAssetError::Rpc)?;
        parse_hash32_hex(&hex_str)
    }

    fn current_tip(&self) -> Result<(u32, [u8; 32]), OutputAssetError> {
        let tip_h = self
            .chain_view
            .tip_height()
            .map_err(OutputAssetError::Rpc)?;
        let internal = self
            .chain_view
            .block_hash_at_height(tip_h)
            .map_err(OutputAssetError::Rpc)?
            .ok_or_else(|| OutputAssetError::Rpc(format!("missing block hash at tip {tip_h}")))?;
        let display = parse_hash32_hex(&display_hex(&internal))?;
        Ok((tip_h, display))
    }

    fn active_block_at_height(
        &self,
        height: u32,
        pinned_tip: u32,
    ) -> Result<ActiveBlock, OutputAssetError> {
        if height > pinned_tip {
            return Err(OutputAssetError::BlockNotOnActiveChain {
                height,
                expected_hash: "<above-pinned-tip>".to_string(),
            });
        }
        let internal_hash = self
            .chain_view
            .block_hash_at_height(height)
            .map_err(OutputAssetError::Rpc)?
            .ok_or_else(|| OutputAssetError::BlockNotOnActiveChain {
                height,
                expected_hash: "<unknown-height>".to_string(),
            })?;
        let raw = self
            .chain_view
            .raw_block(&internal_hash)
            .map_err(OutputAssetError::Rpc)?
            .ok_or_else(|| {
                OutputAssetError::Rpc(format!("missing raw block bytes at height {height}"))
            })?;
        let parsed = parse_block(&raw)
            .map_err(|e| OutputAssetError::Rpc(format!("raw block parse failed at {height}: {e}")))?;
        if parsed.block_hash != internal_hash {
            return Err(OutputAssetError::Rpc(format!(
                "raw block hash mismatch at height {height}"
            )));
        }
        if height > 0 {
            let parent_internal = self
                .chain_view
                .block_hash_at_height(height - 1)
                .map_err(OutputAssetError::Rpc)?
                .ok_or_else(|| {
                    OutputAssetError::Rpc(format!("missing parent block at height {}", height - 1))
                })?;
            if parsed.header.prev_block_hash != parent_internal {
                return Err(OutputAssetError::BlockNotOnActiveChain {
                    height,
                    expected_hash: display_hex(&internal_hash),
                });
            }
        }
        let block_hash = parse_hash32_hex(&display_hex(&parsed.block_hash))?;
        Ok(ActiveBlock {
            height,
            block_hash,
            txs: parsed.txs,
        })
    }

    fn omni_property_info(&self, property_id: u32) -> Result<OmniPropertyInfo, OutputAssetError> {
        if property_id == 0 {
            return Err(OutputAssetError::InvalidPropertyId(0));
        }
        let raw = self
            .client()
            .call_raw("omni_getproperty", &format!("[{property_id}]"))
            .map_err(OutputAssetError::Rpc)?;
        let res = unwrap_rpc_result(&raw).map_err(OutputAssetError::Rpc)?;
        let obj = res.as_object().ok_or_else(|| {
            OutputAssetError::Rpc("omni_getproperty result is not an object".to_string())
        })?;
        let rpc_pid = obj
            .get("propertyid")
            .ok_or_else(|| OutputAssetError::Rpc("omni_getproperty missing propertyid".to_string()))?
            .as_u32()
            .map_err(OutputAssetError::Rpc)?;
        if rpc_pid != property_id {
            return Err(OutputAssetError::PropertyIdMismatch {
                expected: property_id,
                got: rpc_pid,
            });
        }
        let divisible = obj
            .get("divisible")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| OutputAssetError::Rpc("omni_getproperty missing divisible".to_string()))?;
        let non_fungible = match obj.get("non-fungibletoken") {
            Some(v) => v.as_bool().ok_or_else(|| {
                OutputAssetError::Rpc("omni_getproperty non-fungibletoken is not boolean".to_string())
            })?,
            None => false,
        };
        if non_fungible {
            return Err(OutputAssetError::NonFungibleProperty(property_id));
        }
        Ok(OmniPropertyInfo {
            property_id,
            divisible,
            non_fungible,
        })
    }

    fn omni_lock_tx(
        &self,
        txid_hex: &str,
        expected_divisible: bool,
    ) -> Result<VerifiedOmniLockRpc, OutputAssetError> {
        let _ = parse_hash32_hex(txid_hex)?;
        let raw = self
            .client()
            .call_raw("omni_gettransaction", &format!(r#"["{txid_hex}"]"#))
            .map_err(|e| OutputAssetError::InvalidOmniTransaction(format!("{txid_hex}: {e}")))?;
        let res = unwrap_rpc_result(&raw).map_err(OutputAssetError::Rpc)?;
        let obj = res.as_object().ok_or_else(|| {
            OutputAssetError::Rpc("omni_gettransaction result is not an object".to_string())
        })?;

        let rpc_txid = obj
            .get("txid")
            .and_then(|v| v.as_str())
            .ok_or_else(|| OutputAssetError::InvalidOmniTransaction("missing txid".to_string()))?;
        if rpc_txid != txid_hex {
            return Err(OutputAssetError::InvalidOmniTransaction(format!(
                "RPC txid {rpc_txid} != requested {txid_hex}"
            )));
        }

        let confs_signed = obj
            .get("confirmations")
            .ok_or_else(|| {
                OutputAssetError::InvalidOmniTransaction("missing confirmations".to_string())
            })?
            .as_i64()
            .map_err(OutputAssetError::InvalidOmniTransaction)?;
        if confs_signed <= 0 {
            return Err(OutputAssetError::UnconfirmedLock(txid_hex.to_string()));
        }
        let confirmations = confs_signed as u64;

        let valid = obj
            .get("valid")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| {
                OutputAssetError::InvalidOmniTransaction(
                    "confirmed Omni transaction missing boolean valid flag".to_string(),
                )
            })?;
        if !valid {
            return Err(OutputAssetError::InvalidOmniTransaction(
                "Omni transaction has valid=false".to_string(),
            ));
        }

        let version = obj
            .get("version")
            .ok_or_else(|| OutputAssetError::InvalidOmniTransaction("missing version".to_string()))?
            .as_u64()
            .map_err(OutputAssetError::InvalidOmniTransaction)?;
        if version != 0 {
            return Err(OutputAssetError::InvalidOmniTransaction(format!(
                "expected Omni SimpleSend version 0, got {version}"
            )));
        }

        let type_int = obj
            .get("type_int")
            .ok_or_else(|| OutputAssetError::InvalidOmniTransaction("missing type_int".to_string()))?
            .as_u64()
            .map_err(OutputAssetError::InvalidOmniTransaction)?;
        if type_int != 0 {
            return Err(OutputAssetError::InvalidOmniTransaction(format!(
                "expected Omni SimpleSend type_int=0, got {type_int}"
            )));
        }

        let tx_type_str = obj
            .get("type")
            .and_then(|v| v.as_str())
            .ok_or_else(|| OutputAssetError::InvalidOmniTransaction("missing type string".to_string()))?;
        if tx_type_str != "Simple Send" {
            return Err(OutputAssetError::InvalidOmniTransaction(format!(
                "expected Omni type \"Simple Send\", got {tx_type_str:?}"
            )));
        }

        let property_id = obj
            .get("propertyid")
            .ok_or_else(|| {
                OutputAssetError::InvalidOmniTransaction("missing propertyid".to_string())
            })?
            .as_u32()
            .map_err(OutputAssetError::InvalidOmniTransaction)?;
        if property_id == 0 {
            return Err(OutputAssetError::InvalidPropertyId(0));
        }

        let divisible = obj
            .get("divisible")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| {
                OutputAssetError::InvalidOmniTransaction("missing divisible flag".to_string())
            })?;
        if divisible != expected_divisible {
            return Err(OutputAssetError::InvalidOmniTransaction(format!(
                "divisible mismatch between omni_getproperty ({expected_divisible}) and omni_gettransaction ({divisible})"
            )));
        }

        let amount_str = obj
            .get("amount")
            .and_then(|v| v.as_str())
            .ok_or_else(|| OutputAssetError::InvalidOmniTransaction("missing amount".to_string()))?;
        let amount_atomic = parse_omni_amount_atomic(amount_str, divisible)
            .map_err(OutputAssetError::InvalidAmount)?;

        let sending_address = obj
            .get("sendingaddress")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                OutputAssetError::InvalidOmniTransaction("missing sendingaddress".to_string())
            })?
            .to_string();
        let reference_address = obj
            .get("referenceaddress")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                OutputAssetError::InvalidOmniTransaction("missing referenceaddress".to_string())
            })?
            .to_string();

        let block_height = obj
            .get("block")
            .ok_or_else(|| OutputAssetError::InvalidOmniTransaction("missing block".to_string()))?
            .as_u32()
            .map_err(OutputAssetError::InvalidOmniTransaction)?;
        let block_hash_str = obj
            .get("blockhash")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                OutputAssetError::InvalidOmniTransaction("missing blockhash".to_string())
            })?;
        let block_hash = parse_hash32_hex(block_hash_str)?;

        // Cross-check against `mastercoin_shielded::l1_bridge::OmniRpcClient::omni_get_transaction`
        // (`OmniSimpleSendTx`) on divisible properties (which `extract_decimal_8_atomic` targets).
        if divisible {
            let bridge_parsed = self
                .client()
                .omni_get_transaction(txid_hex)
                .map_err(OutputAssetError::Rpc)?;
            if !bridge_parsed.valid
                || bridge_parsed.property_id != property_id
                || bridge_parsed.amount_atomic != amount_atomic
                || bridge_parsed.sending_address != sending_address
                || bridge_parsed.reference_address != reference_address
                || bridge_parsed.confirmations != confirmations
                || bridge_parsed.block_height != block_height as u64
            {
                return Err(OutputAssetError::InvalidOmniTransaction(
                    "OmniSimpleSendTx cross-check disagreed with strict JSON decode".to_string(),
                ));
            }
        }

        Ok(VerifiedOmniLockRpc {
            txid_hex: txid_hex.to_string(),
            sending_address,
            reference_address,
            property_id,
            divisible,
            amount_atomic,
            confirmations,
            block_height,
            block_hash,
        })
    }

    fn live_utxo(&self, outpoint: CanonicalOutpoint) -> Result<Option<LiveUtxo>, OutputAssetError> {
        let txid_hex = hex::encode(&outpoint.txid);
        let raw = self
            .client()
            .call_raw(
                "gettxout",
                &format!(r#"["{txid_hex}",{},true]"#, outpoint.vout),
            )
            .map_err(OutputAssetError::Rpc)?;
        let res = unwrap_rpc_result(&raw).map_err(OutputAssetError::Rpc)?;
        if res == JsonValue::Null {
            return Ok(None);
        }
        let obj = res
            .as_object()
            .ok_or_else(|| OutputAssetError::Rpc("gettxout result is not an object".to_string()))?;
        let coinbase = obj
            .get("coinbase")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| OutputAssetError::Rpc("gettxout missing coinbase flag".to_string()))?;
        let val_tok = obj
            .get("value")
            .and_then(|v| v.as_number_token())
            .ok_or_else(|| OutputAssetError::Rpc("gettxout missing numeric value".to_string()))?;
        let value_sats = parse_btc_number_to_sats(val_tok).map_err(OutputAssetError::Rpc)?;
        let spk_hex = obj
            .get("scriptPubKey")
            .and_then(|v| v.as_object())
            .and_then(|m| m.get("hex"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| OutputAssetError::Rpc("gettxout missing scriptPubKey.hex".to_string()))?;
        let script_pubkey = hex::decode(spk_hex)
            .map_err(|e| OutputAssetError::Rpc(format!("invalid gettxout scriptPubKey.hex: {e}")))?;
        Ok(Some(LiveUtxo {
            value_sats,
            script_pubkey,
            coinbase,
        }))
    }
}

/// Summary returned by [`verify_proof`] on a completely valid, currently unspent
/// output-bound asset proof chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOwnership {
    pub network: AssetNetwork,
    pub genesis_hash: [u8; 32],
    pub lock_address: String,
    pub lock_outpoint: CanonicalOutpoint,
    pub property_id: u32,
    pub amount: u64,
    pub current_carrier_outpoint: CanonicalOutpoint,
    pub current_carrier_value_sats: u64,
    pub current_owner_address: String,
    pub current_commitment: [u8; 32],
    pub step_count: usize,
    pub pinned_tip_height: u32,
    pub pinned_tip_hash: [u8; 32],
}

/// Verify an confirmed L1 lock against Omni state and active-chain merkle inclusion,
/// returning `(descriptor, lock_block, lock_tx_index)`.
fn verify_confirmed_lock_on_chain(
    backend: &dyn ChainBackend,
    node_network: AssetNetwork,
    node_genesis: &[u8; 32],
    pinned_tip_height: u32,
    lock_outpoint: CanonicalOutpoint,
    expected_lock_height: Option<u32>,
    expected_lock_block_hash: Option<[u8; 32]>,
    property_id: u32,
    amount: u64,
    initial_owner_spk: &[u8],
    min_lock_confirmations: u32,
) -> Result<(LockDescriptor, ActiveBlock, usize), OutputAssetError> {
    if min_lock_confirmations == 0 {
        return Err(OutputAssetError::InvalidMinConfirmations);
    }
    let descriptor =
        derive_lock_descriptor(node_network, node_genesis, property_id, initial_owner_spk)?;
    let prop_info = backend.omni_property_info(property_id)?;
    let txid_hex = hex::encode(&lock_outpoint.txid);
    let omni_tx = backend.omni_lock_tx(&txid_hex, prop_info.divisible)?;

    if omni_tx.property_id != property_id {
        return Err(OutputAssetError::PropertyIdMismatch {
            expected: property_id,
            got: omni_tx.property_id,
        });
    }
    if omni_tx.amount_atomic != amount {
        return Err(OutputAssetError::AmountMismatch {
            expected: amount,
            got: omni_tx.amount_atomic,
        });
    }
    let expected_lock_addr = descriptor.lock_address.encode();
    if omni_tx.reference_address != expected_lock_addr {
        return Err(OutputAssetError::InvalidOmniTransaction(format!(
            "Omni referenceaddress {} != derived lock address {}",
            omni_tx.reference_address, expected_lock_addr
        )));
    }

    let lock_height = match expected_lock_height {
        Some(h) => {
            if omni_tx.block_height != h {
                return Err(OutputAssetError::BlockNotOnActiveChain {
                    height: h,
                    expected_hash: expected_lock_block_hash
                        .map(|b| hex::encode(&b))
                        .unwrap_or_default(),
                });
            }
            h
        }
        None => omni_tx.block_height,
    };
    if lock_height > pinned_tip_height {
        return Err(OutputAssetError::BlockNotOnActiveChain {
            height: lock_height,
            expected_hash: hex::encode(&omni_tx.block_hash),
        });
    }
    let have_confs = pinned_tip_height - lock_height + 1;
    if have_confs < min_lock_confirmations || omni_tx.confirmations < min_lock_confirmations as u64
    {
        return Err(OutputAssetError::InsufficientConfirmations {
            have: have_confs.min(omni_tx.confirmations as u32),
            need: min_lock_confirmations,
        });
    }

    let lock_block = backend.active_block_at_height(lock_height, pinned_tip_height)?;
    if lock_block.block_hash != omni_tx.block_hash {
        return Err(OutputAssetError::BlockNotOnActiveChain {
            height: lock_height,
            expected_hash: hex::encode(&omni_tx.block_hash),
        });
    }
    if let Some(exp_bhash) = expected_lock_block_hash {
        if lock_block.block_hash != exp_bhash {
            return Err(OutputAssetError::BlockNotOnActiveChain {
                height: lock_height,
                expected_hash: hex::encode(&exp_bhash),
            });
        }
    }

    let (lock_tx_index, raw_lock_tx) = find_non_coinbase_tx(&lock_block, &lock_outpoint.txid)?;
    let sender_addr = node_network.parse_address(&omni_tx.sending_address)?;
    validate_lock_tx(
        raw_lock_tx,
        &descriptor,
        lock_outpoint.vout,
        property_id,
        amount,
        &sender_addr.script_pubkey(),
    )?;

    Ok((descriptor, lock_block, lock_tx_index))
}

fn find_non_coinbase_tx<'a>(
    block: &'a ActiveBlock,
    txid_display: &[u8; 32],
) -> Result<(usize, &'a Transaction), OutputAssetError> {
    for (idx, tx) in block.txs.iter().enumerate() {
        if tx_display_txid_bytes(tx) == *txid_display {
            if idx == 0 {
                return Err(OutputAssetError::InvalidLockShape(
                    "coinbase transaction cannot be a lock, mint, or transfer".to_string(),
                ));
            }
            return Ok((idx, tx));
        }
    }
    Err(OutputAssetError::TxNotInBlock {
        txid: hex::encode(txid_display),
        height: block.height,
    })
}

/// Stateless, read-only verifier.
///
/// Pins the node's chain tip at the start and re-checks it at the end (failing
/// closed if it changed), takes `(network, genesis_hash)` from the node,
/// recomputes the P2SH lock address, verifies the lock against Omni state and
/// merkle-checked raw blocks, scans `lock_block..=mint_block` (bounded by
/// `policy.max_scan_blocks`) to reject duplicate mints without any local
/// database, walks every transfer verifying strict shapes, commitments, chain
/// order, and BIP-143 `SIGHASH_ALL` P2WPKH witness signatures, and verifies the
/// final carrier UTXO is currently unspent (`gettxout` including mempool spends).
pub fn verify_proof(
    backend: &dyn ChainBackend,
    proof: &AssetProof,
    policy: VerifyPolicy,
) -> Result<VerifiedOwnership, OutputAssetError> {
    policy.validate()?;
    proof.validate_structure()?;

    let node_network = backend.chain_network()?;
    let node_genesis = backend.genesis_hash()?;
    let (start_tip_height, start_tip_hash) = backend.current_tip()?;

    if proof.network != node_network {
        return Err(OutputAssetError::NetworkMismatch {
            expected: node_network.canonical_tag().to_string(),
            got: proof.network.canonical_tag().to_string(),
        });
    }
    if proof.genesis_hash != node_genesis {
        return Err(OutputAssetError::GenesisMismatch {
            expected: hex::encode(&node_genesis),
            got: hex::encode(&proof.genesis_hash),
        });
    }

    let (descriptor, lock_block, lock_tx_index) = verify_confirmed_lock_on_chain(
        backend,
        node_network,
        &node_genesis,
        start_tip_height,
        proof.lock_outpoint,
        Some(proof.lock_block_height),
        Some(proof.lock_block_hash),
        proof.property_id,
        proof.amount,
        &proof.initial_owner_script_pubkey,
        policy.min_lock_confirmations,
    )?;

    // Step 0: Mint
    let mint_step = &proof.steps[0];
    if mint_step.block_height < proof.lock_block_height {
        return Err(OutputAssetError::OutOfChainOrder(format!(
            "mint block {} precedes lock block {}",
            mint_step.block_height, proof.lock_block_height
        )));
    }
    if mint_step.block_height > start_tip_height {
        return Err(OutputAssetError::BlockNotOnActiveChain {
            height: mint_step.block_height,
            expected_hash: hex::encode(&mint_step.block_hash),
        });
    }

    let scan_span = mint_step.block_height - proof.lock_block_height + 1;
    if scan_span > policy.max_scan_blocks {
        return Err(OutputAssetError::MintScanBoundExceeded {
            span_blocks: scan_span,
            max_blocks: policy.max_scan_blocks,
        });
    }

    let mint_block = if mint_step.block_height == lock_block.height {
        lock_block.clone()
    } else {
        backend.active_block_at_height(mint_step.block_height, start_tip_height)?
    };
    if mint_block.block_hash != mint_step.block_hash {
        return Err(OutputAssetError::BlockNotOnActiveChain {
            height: mint_step.block_height,
            expected_hash: hex::encode(&mint_step.block_hash),
        });
    }
    let (mint_tx_index, raw_mint_tx) = find_non_coinbase_tx(&mint_block, &mint_step.txid)?;
    let lock_pos = (proof.lock_block_height, lock_tx_index);
    let mint_pos = (mint_step.block_height, mint_tx_index);
    if mint_pos <= lock_pos {
        return Err(OutputAssetError::OutOfChainOrder(
            "mint transaction does not strictly follow lock transaction in chain order".to_string(),
        ));
    }

    let vmint = validate_mint_tx(raw_mint_tx, &descriptor, proof.lock_outpoint, proof.amount)?;
    if vmint.carrier_outpoint != mint_step.carrier_outpoint
        || vmint.carrier_value_sats != mint_step.carrier_value_sats
        || vmint.carrier_script_pubkey != mint_step.carrier_script_pubkey
        || vmint.commitment != mint_step.commitment
    {
        return Err(OutputAssetError::CommitmentMismatch(
            "mint proof step fields do not match on-chain mint transaction".to_string(),
        ));
    }

    // Stateless duplicate-mint scan from lock_block through mint_block:
    // the canonical mint is the FIRST valid mint on the active chain.
    for h in proof.lock_block_height..=mint_step.block_height {
        let blk = if h == lock_block.height {
            lock_block.clone()
        } else if h == mint_block.height {
            mint_block.clone()
        } else {
            backend.active_block_at_height(h, start_tip_height)?
        };
        for (idx, candidate_tx) in blk.txs.iter().enumerate() {
            if idx == 0 {
                continue;
            }
            let pos = (h, idx);
            if pos <= lock_pos {
                continue;
            }
            if pos >= mint_pos {
                break;
            }
            if is_valid_mint_for_lock(candidate_tx, &descriptor, proof.lock_outpoint, proof.amount)
            {
                return Err(OutputAssetError::DuplicateLockClaim {
                    earlier_txid: candidate_tx.txid_hex(),
                    earlier_height: h,
                });
            }
        }
    }

    // Walk every transfer step forward in strict chain order:
    let mut prev_pos = mint_pos;
    let mut prev_carrier_op = vmint.carrier_outpoint;
    let mut prev_carrier_val = vmint.carrier_value_sats;
    let mut prev_carrier_spk = vmint.carrier_script_pubkey;
    let mut prev_commit = vmint.commitment;
    let mut cached_block = mint_block;

    for (offset, step) in proof.steps[1..].iter().enumerate() {
        let step_num = offset + 1;
        if step.block_height > start_tip_height {
            return Err(OutputAssetError::BlockNotOnActiveChain {
                height: step.block_height,
                expected_hash: hex::encode(&step.block_hash),
            });
        }
        if step.block_height != cached_block.height {
            cached_block = backend.active_block_at_height(step.block_height, start_tip_height)?;
        }
        if cached_block.block_hash != step.block_hash {
            return Err(OutputAssetError::BlockNotOnActiveChain {
                height: step.block_height,
                expected_hash: hex::encode(&step.block_hash),
            });
        }
        let (tx_idx, raw_xfer_tx) = find_non_coinbase_tx(&cached_block, &step.txid)?;
        let cur_pos = (step.block_height, tx_idx);
        if cur_pos <= prev_pos {
            return Err(OutputAssetError::OutOfChainOrder(format!(
                "transfer step[{step_num}] at {cur_pos:?} does not strictly follow {prev_pos:?}"
            )));
        }

        let vxfer = validate_transfer_tx(
            raw_xfer_tx,
            node_network,
            &node_genesis,
            proof.lock_outpoint,
            proof.property_id,
            proof.amount,
            prev_carrier_op,
            prev_carrier_val,
            &prev_carrier_spk,
            &prev_commit,
        )?;
        if vxfer.carrier_outpoint != step.carrier_outpoint
            || vxfer.carrier_value_sats != step.carrier_value_sats
            || vxfer.carrier_script_pubkey != step.carrier_script_pubkey
            || vxfer.commitment != step.commitment
        {
            return Err(OutputAssetError::CommitmentMismatch(format!(
                "transfer proof step[{step_num}] fields do not match on-chain transaction"
            )));
        }

        prev_pos = cur_pos;
        prev_carrier_op = vxfer.carrier_outpoint;
        prev_carrier_val = vxfer.carrier_value_sats;
        prev_carrier_spk = vxfer.carrier_script_pubkey;
        prev_commit = vxfer.commitment;
    }

    // Final carrier UTXO must currently be unspent (including mempool spends).
    let Some(live) = backend.live_utxo(prev_carrier_op)? else {
        return Err(OutputAssetError::FinalCarrierSpent(
            prev_carrier_op.to_canonical_string(),
        ));
    };
    if live.coinbase {
        return Err(OutputAssetError::FinalCarrierMismatch(
            "final carrier UTXO unexpectedly marked as coinbase".to_string(),
        ));
    }
    if live.value_sats != prev_carrier_val || live.script_pubkey != prev_carrier_spk {
        return Err(OutputAssetError::FinalCarrierMismatch(format!(
            "gettxout reported ({} sat, {}) != proof ({} sat, {})",
            live.value_sats,
            hex::encode(&live.script_pubkey),
            prev_carrier_val,
            hex::encode(&prev_carrier_spk)
        )));
    }

    // Re-check pinned tip and genesis hash before accepting.
    let (end_tip_height, end_tip_hash) = backend.current_tip()?;
    let end_genesis = backend.genesis_hash()?;
    if end_tip_height != start_tip_height
        || end_tip_hash != start_tip_hash
        || end_genesis != node_genesis
    {
        return Err(OutputAssetError::TipChanged {
            start_height: start_tip_height,
            end_height: end_tip_height,
        });
    }

    let owner_pkh = extract_p2wpkh_hash(&prev_carrier_spk)?;
    let owner_addr = Address {
        network: node_network.to_wire_network(),
        kind: mastercoin_wire::AddressKind::P2wpkh(owner_pkh),
    }
    .encode();

    Ok(VerifiedOwnership {
        network: node_network,
        genesis_hash: node_genesis,
        lock_address: descriptor.lock_address.encode(),
        lock_outpoint: proof.lock_outpoint,
        property_id: proof.property_id,
        amount: proof.amount,
        current_carrier_outpoint: prev_carrier_op,
        current_carrier_value_sats: prev_carrier_val,
        current_owner_address: owner_addr,
        current_commitment: prev_commit,
        step_count: proof.steps.len(),
        pinned_tip_height: start_tip_height,
        pinned_tip_hash: start_tip_hash,
    })
}

/// Prepared unsigned mint transaction returned by [`prepare_mint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedMint {
    pub descriptor: LockDescriptor,
    pub lock_block_height: u32,
    pub lock_block_hash: [u8; 32],
    pub unsigned_tx: Transaction,
    pub commitment: [u8; 32],
}

/// Verify a confirmed L1 lock, scan the active chain to ensure no mint already
/// exists for it, reserve the lock in the durable local [`MintClaimStore`]
/// before any mint transaction is emitted or broadcast, and return the unsigned
/// mint transaction.
#[allow(clippy::too_many_arguments)]
pub fn prepare_mint(
    backend: &dyn ChainBackend,
    claim_store: &MintClaimStore,
    lock_outpoint: CanonicalOutpoint,
    property_id: u32,
    amount: u64,
    initial_owner_spk: &[u8],
    funding_outpoint: CanonicalOutpoint,
    funding_value_sats: u64,
    carrier_value_sats: u64,
    fee_sats: u64,
    change_script_pubkey: &[u8],
    policy: VerifyPolicy,
) -> Result<PreparedMint, OutputAssetError> {
    policy.validate()?;
    let node_network = backend.chain_network()?;
    let node_genesis = backend.genesis_hash()?;
    let (start_tip_height, start_tip_hash) = backend.current_tip()?;

    if claim_store.is_claimed(node_network, &node_genesis, lock_outpoint)? {
        return Err(OutputAssetError::LockAlreadyClaimed(
            lock_outpoint.to_canonical_string(),
        ));
    }

    let (descriptor, lock_block, lock_tx_index) = verify_confirmed_lock_on_chain(
        backend,
        node_network,
        &node_genesis,
        start_tip_height,
        lock_outpoint,
        None,
        None,
        property_id,
        amount,
        initial_owner_spk,
        policy.min_lock_confirmations,
    )?;

    let scan_span = start_tip_height - lock_block.height + 1;
    if scan_span > policy.max_scan_blocks {
        return Err(OutputAssetError::MintScanBoundExceeded {
            span_blocks: scan_span,
            max_blocks: policy.max_scan_blocks,
        });
    }

    // Refuse if any valid mint for this lock is already confirmed on the active chain.
    for h in lock_block.height..=start_tip_height {
        let blk = if h == lock_block.height {
            lock_block.clone()
        } else {
            backend.active_block_at_height(h, start_tip_height)?
        };
        for (idx, tx) in blk.txs.iter().enumerate() {
            if idx == 0 || (h == lock_block.height && idx <= lock_tx_index) {
                continue;
            }
            if is_valid_mint_for_lock(tx, &descriptor, lock_outpoint, amount) {
                return Err(OutputAssetError::DuplicateLockClaim {
                    earlier_txid: tx.txid_hex(),
                    earlier_height: h,
                });
            }
        }
    }

    // Confirm the funding UTXO is live and matches `funding_value_sats`.
    let Some(live_fund) = backend.live_utxo(funding_outpoint)? else {
        return Err(OutputAssetError::InvalidMintShape(format!(
            "funding UTXO {} is spent or unknown",
            funding_outpoint.to_canonical_string()
        )));
    };
    if live_fund.value_sats != funding_value_sats {
        return Err(OutputAssetError::InvalidMintShape(format!(
            "funding UTXO value {} sat != expected {} sat",
            live_fund.value_sats, funding_value_sats
        )));
    }

    let (unsigned_tx, commitment) = build_unsigned_mint_tx(
        &descriptor,
        lock_outpoint,
        amount,
        funding_outpoint,
        funding_value_sats,
        carrier_value_sats,
        fee_sats,
        change_script_pubkey,
    )?;

    let (end_tip_height, end_tip_hash) = backend.current_tip()?;
    if end_tip_height != start_tip_height || end_tip_hash != start_tip_hash {
        return Err(OutputAssetError::TipChanged {
            start_height: start_tip_height,
            end_height: end_tip_height,
        });
    }

    // Persist local claim BEFORE returning the unsigned mint transaction.
    claim_store.claim_lock(node_network, &node_genesis, lock_outpoint, &commitment)?;

    Ok(PreparedMint {
        descriptor,
        lock_block_height: lock_block.height,
        lock_block_hash: lock_block.block_hash,
        unsigned_tx,
        commitment,
    })
}

/// Assemble and fully verify an initial [`AssetProof`] from a confirmed signed
/// mint transaction on the active chain.
#[allow(clippy::too_many_arguments)]
pub fn finalize_mint(
    backend: &dyn ChainBackend,
    lock_outpoint: CanonicalOutpoint,
    property_id: u32,
    amount: u64,
    initial_owner_spk: &[u8],
    signed_mint_tx: &Transaction,
    mint_block_height: u32,
    policy: VerifyPolicy,
) -> Result<AssetProof, OutputAssetError> {
    policy.validate()?;
    let node_network = backend.chain_network()?;
    let node_genesis = backend.genesis_hash()?;
    let (tip_height, _) = backend.current_tip()?;

    let (descriptor, lock_block, _) = verify_confirmed_lock_on_chain(
        backend,
        node_network,
        &node_genesis,
        tip_height,
        lock_outpoint,
        None,
        None,
        property_id,
        amount,
        initial_owner_spk,
        policy.min_lock_confirmations,
    )?;

    let mint_block = backend.active_block_at_height(mint_block_height, tip_height)?;
    let vmint = validate_mint_tx(signed_mint_tx, &descriptor, lock_outpoint, amount)?;
    let _ = find_non_coinbase_tx(&mint_block, &vmint.txid)?;

    let proof = AssetProof {
        version: PROOF_VERSION,
        network: node_network,
        genesis_hash: node_genesis,
        lock_outpoint,
        lock_block_height: lock_block.height,
        lock_block_hash: lock_block.block_hash,
        property_id,
        amount,
        initial_owner_script_pubkey: initial_owner_spk.to_vec(),
        steps: vec![ProofStep {
            step_type: StepType::Mint,
            txid: vmint.txid,
            block_height: mint_block.height,
            block_hash: mint_block.block_hash,
            carrier_outpoint: vmint.carrier_outpoint,
            carrier_value_sats: vmint.carrier_value_sats,
            carrier_script_pubkey: vmint.carrier_script_pubkey,
            commitment: vmint.commitment,
        }],
    };
    let _ = verify_proof(backend, &proof, policy)?;
    Ok(proof)
}

/// Verify `current_proof` against the live node (ensuring the current carrier
/// is still unspent, including in the mempool) and emit an unsigned 1-in-2-out
/// transfer transaction to `next_owner_p2wpkh_spk`.
pub fn prepare_transfer(
    backend: &dyn ChainBackend,
    current_proof: &AssetProof,
    next_owner_p2wpkh_spk: &[u8],
    fee_sats: u64,
    policy: VerifyPolicy,
) -> Result<(Transaction, u64, [u8; 32]), OutputAssetError> {
    let verified = verify_proof(backend, current_proof, policy)?;
    build_unsigned_transfer_tx(
        verified.network,
        &verified.genesis_hash,
        verified.lock_outpoint,
        verified.property_id,
        verified.amount,
        verified.current_carrier_outpoint,
        verified.current_carrier_value_sats,
        &verified.current_commitment,
        next_owner_p2wpkh_spk,
        fee_sats,
    )
}

/// Append a confirmed signed transfer transaction to `prev_proof` and run a
/// full [`verify_proof`] check on the resulting chain.
pub fn finalize_transfer(
    backend: &dyn ChainBackend,
    prev_proof: &AssetProof,
    signed_transfer_tx: &Transaction,
    transfer_block_height: u32,
    policy: VerifyPolicy,
) -> Result<AssetProof, OutputAssetError> {
    policy.validate()?;
    prev_proof.validate_structure()?;
    let (tip_height, _) = backend.current_tip()?;
    let prev_step = prev_proof.current_step()?;

    let vxfer = validate_transfer_tx(
        signed_transfer_tx,
        prev_proof.network,
        &prev_proof.genesis_hash,
        prev_proof.lock_outpoint,
        prev_proof.property_id,
        prev_proof.amount,
        prev_step.carrier_outpoint,
        prev_step.carrier_value_sats,
        &prev_step.carrier_script_pubkey,
        &prev_step.commitment,
    )?;

    let xfer_block = backend.active_block_at_height(transfer_block_height, tip_height)?;
    let _ = find_non_coinbase_tx(&xfer_block, &vxfer.txid)?;

    let mut next_proof = prev_proof.clone();
    next_proof.steps.push(ProofStep {
        step_type: StepType::Transfer,
        txid: vxfer.txid,
        block_height: xfer_block.height,
        block_hash: xfer_block.block_hash,
        carrier_outpoint: vxfer.carrier_outpoint,
        carrier_value_sats: vxfer.carrier_value_sats,
        carrier_script_pubkey: vxfer.carrier_script_pubkey,
        commitment: vxfer.commitment,
    });
    let _ = verify_proof(backend, &next_proof, policy)?;
    Ok(next_proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::BTreeMap;

    use mastercoin_tx::builder::SpendingKind;
    use mastercoin_tx::crypto::SecretKey;
    use mastercoin_tx::sighash::sign_p2wpkh_input;
    use mastercoin_wire::hash::{hash160, sha256d};
    use mastercoin_wire::script::p2wpkh_script_pubkey;
    use mastercoin_wire::tx::{OutPoint, TxIn, TxOut, DEFAULT_SEQUENCE};
    use mastercoin_wire::Network;

    use crate::{build_unsigned_lock_tx, DEFAULT_INITIAL_CARRIER_SATS};

    struct MockChain {
        network: AssetNetwork,
        genesis_hash: [u8; 32],
        blocks: BTreeMap<u32, ActiveBlock>,
        properties: BTreeMap<u32, OmniPropertyInfo>,
        omni_txs: BTreeMap<String, VerifiedOmniLockRpc>,
        utxos: BTreeMap<CanonicalOutpoint, LiveUtxo>,
        mutate_tip_on_second_read: bool,
        tip_reads: Cell<u32>,
    }

    impl MockChain {
        fn new(network: AssetNetwork, genesis_hash: [u8; 32]) -> Self {
            let mut blocks = BTreeMap::new();
            blocks.insert(
                0,
                ActiveBlock {
                    height: 0,
                    block_hash: genesis_hash,
                    txs: vec![coinbase_tx(0)],
                },
            );
            let mut properties = BTreeMap::new();
            properties.insert(
                1,
                OmniPropertyInfo {
                    property_id: 1,
                    divisible: true,
                    non_fungible: false,
                },
            );
            properties.insert(
                2,
                OmniPropertyInfo {
                    property_id: 2,
                    divisible: true,
                    non_fungible: false,
                },
            );
            properties.insert(
                77,
                OmniPropertyInfo {
                    property_id: 77,
                    divisible: false,
                    non_fungible: true,
                },
            );
            Self {
                network,
                genesis_hash,
                blocks,
                properties,
                omni_txs: BTreeMap::new(),
                utxos: BTreeMap::new(),
                mutate_tip_on_second_read: false,
                tip_reads: Cell::new(0),
            }
        }

        fn tip_height(&self) -> u32 {
            *self.blocks.keys().next_back().unwrap()
        }

        fn mine_block(&mut self, user_txs: Vec<Transaction>) -> (u32, [u8; 32]) {
            let h = self.tip_height() + 1;
            let mut txs = vec![coinbase_tx(h)];
            for tx in user_txs {
                for inp in &tx.inputs {
                    let spent = crate::wire_to_canonical_outpoint(&inp.previous_output);
                    self.utxos.remove(&spent);
                }
                let txid = tx_display_txid_bytes(&tx);
                for (vout, out) in tx.outputs.iter().enumerate() {
                    if !crate::is_op_return(&out.script_pubkey) {
                        self.utxos.insert(
                            CanonicalOutpoint::new(txid, vout as u32),
                            LiveUtxo {
                                value_sats: out.value,
                                script_pubkey: out.script_pubkey.clone(),
                                coinbase: false,
                            },
                        );
                    }
                }
                txs.push(tx);
            }
            let mut hdr = Vec::new();
            hdr.extend_from_slice(&h.to_be_bytes());
            for tx in &txs {
                hdr.extend_from_slice(&tx.txid_bytes());
            }
            let bhash = sha256d(&hdr);
            self.blocks.insert(
                h,
                ActiveBlock {
                    height: h,
                    block_hash: bhash,
                    txs,
                },
            );
            // Bump Omni tx confirmations on every new block.
            for entry in self.omni_txs.values_mut() {
                if entry.block_height <= h {
                    entry.confirmations = (h - entry.block_height + 1) as u64;
                }
            }
            (h, bhash)
        }

        fn truncate_to_height(&mut self, keep_height: u32) {
            self.blocks.retain(|&h, _| h <= keep_height);
            self.omni_txs.retain(|_, v| v.block_height <= keep_height);
            for entry in self.omni_txs.values_mut() {
                entry.confirmations = (keep_height - entry.block_height + 1) as u64;
            }
        }
    }

    fn coinbase_tx(height: u32) -> Transaction {
        Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint {
                    txid: [0u8; 32],
                    vout: u32::MAX,
                },
                script_sig: height.to_le_bytes().to_vec(),
                sequence: u32::MAX,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
            lock_time: 0,
        }
    }

    impl ChainBackend for MockChain {
        fn chain_network(&self) -> Result<AssetNetwork, OutputAssetError> {
            Ok(self.network)
        }

        fn genesis_hash(&self) -> Result<[u8; 32], OutputAssetError> {
            Ok(self.genesis_hash)
        }

        fn current_tip(&self) -> Result<(u32, [u8; 32]), OutputAssetError> {
            let reads = self.tip_reads.get();
            self.tip_reads.set(reads + 1);
            let h = self.tip_height();
            let b = &self.blocks[&h];
            if self.mutate_tip_on_second_read && reads >= 1 {
                return Ok((h + 1, [0xee; 32]));
            }
            Ok((h, b.block_hash))
        }

        fn active_block_at_height(
            &self,
            height: u32,
            pinned_tip: u32,
        ) -> Result<ActiveBlock, OutputAssetError> {
            if height > pinned_tip {
                return Err(OutputAssetError::BlockNotOnActiveChain {
                    height,
                    expected_hash: String::new(),
                });
            }
            self.blocks.get(&height).cloned().ok_or(
                OutputAssetError::BlockNotOnActiveChain {
                    height,
                    expected_hash: String::new(),
                },
            )
        }

        fn omni_property_info(
            &self,
            property_id: u32,
        ) -> Result<OmniPropertyInfo, OutputAssetError> {
            if property_id == 0 {
                return Err(OutputAssetError::InvalidPropertyId(0));
            }
            let info = self
                .properties
                .get(&property_id)
                .copied()
                .ok_or_else(|| OutputAssetError::Rpc(format!("unknown property {property_id}")))?;
            if info.non_fungible {
                return Err(OutputAssetError::NonFungibleProperty(property_id));
            }
            Ok(info)
        }

        fn omni_lock_tx(
            &self,
            txid_hex: &str,
            _expected_divisible: bool,
        ) -> Result<VerifiedOmniLockRpc, OutputAssetError> {
            self.omni_txs.get(txid_hex).cloned().ok_or_else(|| {
                OutputAssetError::InvalidOmniTransaction(format!("unknown Omni tx {txid_hex}"))
            })
        }

        fn live_utxo(
            &self,
            outpoint: CanonicalOutpoint,
        ) -> Result<Option<LiveUtxo>, OutputAssetError> {
            Ok(self.utxos.get(&outpoint).cloned())
        }
    }

    fn temp_wal(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "mcoa-rpc-verify-{}-{}-{}.wal",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        p
    }

    #[test]
    fn full_lifecycle_and_all_negative_verifier_cases_on_mock_chain() {
        let gen = [0x42u8; 32];
        let mut chain = MockChain::new(AssetNetwork::Regtest, gen);

        let sender_sk = SecretKey::from_bytes([0x01; 32], Network::Regtest).unwrap();
        let alice_sk = SecretKey::from_bytes([0x02; 32], Network::Regtest).unwrap();
        let bob_sk = SecretKey::from_bytes([0x03; 32], Network::Regtest).unwrap();
        let carol_sk = SecretKey::from_bytes([0x04; 32], Network::Regtest).unwrap();

        let sender_addr =
            Address::p2wpkh_from_pubkey(&sender_sk.compressed_pubkey(), Network::Regtest);
        let alice_spk = p2wpkh_script_pubkey(&hash160(&alice_sk.compressed_pubkey()));
        let bob_spk = p2wpkh_script_pubkey(&hash160(&bob_sk.compressed_pubkey()));
        let carol_spk = p2wpkh_script_pubkey(&hash160(&carol_sk.compressed_pubkey()));

        // Seed funding UTXOs for sender.
        for i in 0..5u8 {
            let op = CanonicalOutpoint::new([0x90 + i; 32], 0);
            chain.utxos.insert(
                op,
                LiveUtxo {
                    value_sats: 100_000,
                    script_pubkey: sender_addr.script_pubkey(),
                    coinbase: false,
                },
            );
        }

        let desc = derive_lock_descriptor(AssetNetwork::Regtest, &gen, 1, &alice_spk).unwrap();
        let built_lock = build_unsigned_lock_tx(
            &desc,
            500_000_000,
            CanonicalOutpoint::new([0x90; 32], 0),
            100_000,
            SpendingKind::P2wpkh,
            sender_addr.clone(),
            2,
        )
        .unwrap();
        let mut lock_tx = built_lock.tx;
        sign_p2wpkh_input(&mut lock_tx, 0, 100_000, &sender_sk).unwrap();
        let lock_vout = (lock_tx.outputs.len() - 1) as u32;
        let lock_txid = tx_display_txid_bytes(&lock_tx);
        let lock_op = CanonicalOutpoint::new(lock_txid, lock_vout);

        let (lock_h, lock_bhash) = chain.mine_block(vec![lock_tx]);
        chain.omni_txs.insert(
            hex::encode(&lock_txid),
            VerifiedOmniLockRpc {
                txid_hex: hex::encode(&lock_txid),
                sending_address: sender_addr.encode(),
                reference_address: desc.lock_address.encode(),
                property_id: 1,
                divisible: true,
                amount_atomic: 500_000_000,
                confirmations: 1,
                block_height: lock_h,
                block_hash: lock_bhash,
            },
        );

        let wal_path = temp_wal("lifecycle");
        let store = MintClaimStore::open_or_create(&wal_path).unwrap();

        // 0 confirmations policy is rejected:
        assert!(matches!(
            prepare_mint(
                &chain,
                &store,
                lock_op,
                1,
                500_000_000,
                &alice_spk,
                CanonicalOutpoint::new([0x91; 32], 0),
                100_000,
                DEFAULT_INITIAL_CARRIER_SATS,
                1_000,
                &sender_addr.script_pubkey(),
                VerifyPolicy {
                    min_lock_confirmations: 0,
                    max_scan_blocks: 100,
                },
            ),
            Err(OutputAssetError::InvalidMinConfirmations)
        ));

        // Shallow 1-conf lock rejected when default 6 confirmations required:
        assert!(matches!(
            prepare_mint(
                &chain,
                &store,
                lock_op,
                1,
                500_000_000,
                &alice_spk,
                CanonicalOutpoint::new([0x91; 32], 0),
                100_000,
                DEFAULT_INITIAL_CARRIER_SATS,
                1_000,
                &sender_addr.script_pubkey(),
                VerifyPolicy::default(),
            ),
            Err(OutputAssetError::InsufficientConfirmations { have: 1, need: 6 })
        ));

        // Mine 5 more blocks -> 6 confirmations total.
        for _ in 0..5 {
            chain.mine_block(Vec::new());
        }

        // Amount mismatch (higher & lower) and property mismatch rejected without claiming WAL:
        for bad_amt in [500_000_001u64, 499_999_999u64] {
            assert!(matches!(
                prepare_mint(
                    &chain,
                    &store,
                    lock_op,
                    1,
                    bad_amt,
                    &alice_spk,
                    CanonicalOutpoint::new([0x91; 32], 0),
                    100_000,
                    DEFAULT_INITIAL_CARRIER_SATS,
                    1_000,
                    &sender_addr.script_pubkey(),
                    VerifyPolicy::default(),
                ),
                Err(OutputAssetError::AmountMismatch { .. })
            ));
        }
        assert!(matches!(
            prepare_mint(
                &chain,
                &store,
                lock_op,
                2,
                500_000_000,
                &alice_spk,
                CanonicalOutpoint::new([0x91; 32], 0),
                100_000,
                DEFAULT_INITIAL_CARRIER_SATS,
                1_000,
                &sender_addr.script_pubkey(),
                VerifyPolicy::default(),
            ),
            Err(OutputAssetError::InvalidOmniTransaction(_))
                | Err(OutputAssetError::PropertyIdMismatch { .. })
        ));
        assert!(matches!(
            chain.omni_property_info(77),
            Err(OutputAssetError::NonFungibleProperty(77))
        ));

        // Valid mint #1 preparation succeeds and claims WAL:
        let prep = prepare_mint(
            &chain,
            &store,
            lock_op,
            1,
            500_000_000,
            &alice_spk,
            CanonicalOutpoint::new([0x91; 32], 0),
            100_000,
            DEFAULT_INITIAL_CARRIER_SATS,
            1_000,
            &sender_addr.script_pubkey(),
            VerifyPolicy::default(),
        )
        .unwrap();

        // Second claim via local store rejected before creating another mint:
        assert!(matches!(
            prepare_mint(
                &chain,
                &store,
                lock_op,
                1,
                500_000_000,
                &alice_spk,
                CanonicalOutpoint::new([0x92; 32], 0),
                100_000,
                40_000,
                1_000,
                &sender_addr.script_pubkey(),
                VerifyPolicy::default(),
            ),
            Err(OutputAssetError::LockAlreadyClaimed(_))
        ));

        let mut mint1_tx = prep.unsigned_tx;
        sign_p2wpkh_input(&mut mint1_tx, 0, 100_000, &sender_sk).unwrap();
        let (mint1_h, _) = chain.mine_block(vec![mint1_tx.clone()]);
        let alice_proof = finalize_mint(
            &chain,
            lock_op,
            1,
            500_000_000,
            &alice_spk,
            &mint1_tx,
            mint1_h,
            VerifyPolicy::default(),
        )
        .unwrap();
        verify_proof(&chain, &alice_proof, VerifyPolicy::default()).unwrap();

        // Mine a SECOND syntactically valid mint for the SAME lock in a later block:
        // independent stateless verifier MUST reject mint2 AND keep mint1 valid!
        let (mut mint2_tx, mint2_commit) = build_unsigned_mint_tx(
            &desc,
            lock_op,
            500_000_000,
            CanonicalOutpoint::new([0x92; 32], 0),
            100_000,
            45_000,
            1_000,
            &sender_addr.script_pubkey(),
        )
        .unwrap();
        sign_p2wpkh_input(&mut mint2_tx, 0, 100_000, &sender_sk).unwrap();
        let mint2_txid = tx_display_txid_bytes(&mint2_tx);
        let (mint2_h, mint2_bhash) = chain.mine_block(vec![mint2_tx]);
        let dup_proof = AssetProof {
            version: PROOF_VERSION,
            network: AssetNetwork::Regtest,
            genesis_hash: gen,
            lock_outpoint: lock_op,
            lock_block_height: lock_h,
            lock_block_hash: lock_bhash,
            property_id: 1,
            amount: 500_000_000,
            initial_owner_script_pubkey: alice_spk.clone(),
            steps: vec![ProofStep {
                step_type: StepType::Mint,
                txid: mint2_txid,
                block_height: mint2_h,
                block_hash: mint2_bhash,
                carrier_outpoint: CanonicalOutpoint::new(mint2_txid, 0),
                carrier_value_sats: 45_000,
                carrier_script_pubkey: alice_spk.clone(),
                commitment: mint2_commit,
            }],
        };
        assert!(matches!(
            verify_proof(&chain, &dup_proof, VerifyPolicy::default()),
            Err(OutputAssetError::DuplicateLockClaim { .. })
        ));
        // Canonical first mint remains valid despite later duplicate!
        verify_proof(&chain, &alice_proof, VerifyPolicy::default()).unwrap();

        // Scan bound exceeded fails closed:
        assert!(matches!(
            verify_proof(
                &chain,
                &alice_proof,
                VerifyPolicy {
                    min_lock_confirmations: 6,
                    max_scan_blocks: 2,
                }
            ),
            Err(OutputAssetError::MintScanBoundExceeded { .. })
        ));

        // Transfer 1: Alice -> Bob
        let (mut xfer1_tx, _, _) =
            prepare_transfer(&chain, &alice_proof, &bob_spk, 500, VerifyPolicy::default()).unwrap();
        sign_p2wpkh_input(&mut xfer1_tx, 0, DEFAULT_INITIAL_CARRIER_SATS, &alice_sk).unwrap();
        let (xfer1_h, _) = chain.mine_block(vec![xfer1_tx.clone()]);
        let bob_proof = finalize_transfer(
            &chain,
            &alice_proof,
            &xfer1_tx,
            xfer1_h,
            VerifyPolicy::default(),
        )
        .unwrap();

        // Reuse after spend: Alice's old proof no longer verifies, and Alice's spent carrier cannot transfer again!
        assert!(matches!(
            verify_proof(&chain, &alice_proof, VerifyPolicy::default()),
            Err(OutputAssetError::FinalCarrierSpent(_))
        ));
        assert!(matches!(
            prepare_transfer(&chain, &alice_proof, &carol_spk, 500, VerifyPolicy::default()),
            Err(OutputAssetError::FinalCarrierSpent(_))
        ));

        // Transfer spending wrong UTXO rejected:
        let (_, _, fake_commit) = build_unsigned_transfer_tx(
            AssetNetwork::Regtest,
            &gen,
            lock_op,
            1,
            500_000_000,
            bob_proof.current_step().unwrap().carrier_outpoint,
            bob_proof.current_step().unwrap().carrier_value_sats,
            &bob_proof.current_step().unwrap().commitment,
            &carol_spk,
            500,
        )
        .unwrap();
        let mut wrong_utxo_tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: crate::canonical_to_wire_outpoint(CanonicalOutpoint::new(
                    [0x93; 32],
                    0,
                )),
                script_sig: Vec::new(),
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            }],
            outputs: vec![
                TxOut {
                    value: bob_proof.current_step().unwrap().carrier_value_sats - 500,
                    script_pubkey: carol_spk.clone(),
                },
                TxOut {
                    value: 0,
                    script_pubkey: crate::mcoa_opreturn_script(&fake_commit),
                },
            ],
            lock_time: 0,
        };
        sign_p2wpkh_input(&mut wrong_utxo_tx, 0, 100_000, &sender_sk).unwrap();
        let (wrong_h, _) = chain.mine_block(vec![wrong_utxo_tx.clone()]);
        assert!(matches!(
            finalize_transfer(
                &chain,
                &bob_proof,
                &wrong_utxo_tx,
                wrong_h,
                VerifyPolicy::default()
            ),
            Err(OutputAssetError::WrongPreviousCarrier { .. })
        ));

        // Transfer 2: Bob -> Carol
        let (mut xfer2_tx, _, _) =
            prepare_transfer(&chain, &bob_proof, &carol_spk, 500, VerifyPolicy::default()).unwrap();
        sign_p2wpkh_input(
            &mut xfer2_tx,
            0,
            bob_proof.current_step().unwrap().carrier_value_sats,
            &bob_sk,
        )
        .unwrap();
        let (xfer2_h, _) = chain.mine_block(vec![xfer2_tx.clone()]);
        let carol_proof = finalize_transfer(
            &chain,
            &bob_proof,
            &xfer2_tx,
            xfer2_h,
            VerifyPolicy::default(),
        )
        .unwrap();
        let verified_carol =
            verify_proof(&chain, &carol_proof, VerifyPolicy::default()).unwrap();
        assert_eq!(verified_carol.step_count, 3);
        assert_eq!(verified_carol.amount, 500_000_000);

        // Foreign network / foreign genesis replay rejected:
        let mut foreign_net_proof = carol_proof.clone();
        foreign_net_proof.network = AssetNetwork::Testnet;
        assert!(matches!(
            verify_proof(&chain, &foreign_net_proof, VerifyPolicy::default()),
            Err(OutputAssetError::NetworkMismatch { .. })
        ));

        let mut foreign_gen_proof = carol_proof.clone();
        foreign_gen_proof.genesis_hash = [0x77; 32];
        assert!(matches!(
            verify_proof(&chain, &foreign_gen_proof, VerifyPolicy::default()),
            Err(OutputAssetError::GenesisMismatch { .. })
        ));

        // Tip-changed-mid-verification fails closed:
        chain.mutate_tip_on_second_read = true;
        chain.tip_reads.set(0);
        assert!(matches!(
            verify_proof(&chain, &carol_proof, VerifyPolicy::default()),
            Err(OutputAssetError::TipChanged { .. })
        ));
        chain.mutate_tip_on_second_read = false;

        // Reorg removing Carol's transfer block invalidates carol_proof:
        chain.truncate_to_height(xfer2_h - 1);
        chain.mine_block(Vec::new()); // replacement block without xfer2
        assert!(matches!(
            verify_proof(&chain, &carol_proof, VerifyPolicy::default()),
            Err(OutputAssetError::BlockNotOnActiveChain { .. })
        ));

        // Reorg removing the lock block invalidates all proofs on that lock:
        chain.truncate_to_height(lock_h - 1);
        for _ in 0..8 {
            chain.mine_block(Vec::new());
        }
        assert!(matches!(
            verify_proof(&chain, &bob_proof, VerifyPolicy::default()),
            Err(OutputAssetError::InvalidOmniTransaction(_))
                | Err(OutputAssetError::BlockNotOnActiveChain { .. })
        ));

        let _ = std::fs::remove_file(&wal_path);
    }

    #[test]
    fn same_block_duplicate_mint_omni_send_shape_and_recomputed_foreign_proof_checks() {
        use mastercoin_wire::payload::OmniPayload;
        use mastercoin_wire::script::omni_class_c_script;

        let regtest_gen = [0x55u8; 32];
        let testnet_gen = [0x66u8; 32];
        let mut chain = MockChain::new(AssetNetwork::Regtest, regtest_gen);
        // Add an indivisible fungible property (#3).
        chain.properties.insert(
            3,
            OmniPropertyInfo {
                property_id: 3,
                divisible: false,
                non_fungible: false,
            },
        );

        let sender_sk = SecretKey::from_bytes([0x15; 32], Network::Regtest).unwrap();
        let alice_sk = SecretKey::from_bytes([0x25; 32], Network::Regtest).unwrap();
        let sender_addr =
            Address::p2wpkh_from_pubkey(&sender_sk.compressed_pubkey(), Network::Regtest);
        let alice_spk = p2wpkh_script_pubkey(&hash160(&alice_sk.compressed_pubkey()));

        for i in 0..4u8 {
            chain.utxos.insert(
                CanonicalOutpoint::new([0xa0 + i; 32], 0),
                LiveUtxo {
                    value_sats: 100_000,
                    script_pubkey: sender_addr.script_pubkey(),
                    coinbase: false,
                },
            );
        }

        // 1. `omni_send` output ordering: `[change (0), OP_RETURN (1), lock (2)]` on indivisible property #3.
        let desc =
            derive_lock_descriptor(AssetNetwork::Regtest, &regtest_gen, 3, &alice_spk).unwrap();
        let payload = OmniPayload::SimpleSend {
            property_id: 3,
            amount: 750,
        };
        let mut omni_send_lock = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: crate::canonical_to_wire_outpoint(CanonicalOutpoint::new(
                    [0xa0; 32],
                    0,
                )),
                script_sig: Vec::new(),
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            }],
            outputs: vec![
                TxOut {
                    value: 98_000,
                    script_pubkey: sender_addr.script_pubkey(),
                },
                TxOut {
                    value: 0,
                    script_pubkey: omni_class_c_script(&payload.encode(), true).unwrap(),
                },
                TxOut {
                    value: 546,
                    script_pubkey: desc.lock_script_pubkey.clone(),
                },
            ],
            lock_time: 0,
        };
        sign_p2wpkh_input(&mut omni_send_lock, 0, 100_000, &sender_sk).unwrap();
        let lock_txid = tx_display_txid_bytes(&omni_send_lock);
        let lock_op = CanonicalOutpoint::new(lock_txid, 2);
        let (lock_h, lock_bhash) = chain.mine_block(vec![omni_send_lock]);
        chain.omni_txs.insert(
            hex::encode(&lock_txid),
            VerifiedOmniLockRpc {
                txid_hex: hex::encode(&lock_txid),
                sending_address: sender_addr.encode(),
                reference_address: desc.lock_address.encode(),
                property_id: 3,
                divisible: false,
                amount_atomic: 750,
                confirmations: 1,
                block_height: lock_h,
                block_hash: lock_bhash,
            },
        );
        for _ in 0..5 {
            chain.mine_block(Vec::new());
        }

        // Mine TWO valid mints in the SAME block: first must pass, second must fail!
        let (mut m1, c1) = build_unsigned_mint_tx(
            &desc,
            lock_op,
            750,
            CanonicalOutpoint::new([0xa1; 32], 0),
            100_000,
            50_000,
            1_000,
            &sender_addr.script_pubkey(),
        )
        .unwrap();
        sign_p2wpkh_input(&mut m1, 0, 100_000, &sender_sk).unwrap();
        let m1_txid = tx_display_txid_bytes(&m1);

        let (mut m2, c2) = build_unsigned_mint_tx(
            &desc,
            lock_op,
            750,
            CanonicalOutpoint::new([0xa2; 32], 0),
            100_000,
            40_000,
            1_000,
            &sender_addr.script_pubkey(),
        )
        .unwrap();
        sign_p2wpkh_input(&mut m2, 0, 100_000, &sender_sk).unwrap();
        let m2_txid = tx_display_txid_bytes(&m2);

        let (same_h, same_bhash) = chain.mine_block(vec![m1, m2]);

        let p1 = AssetProof {
            version: PROOF_VERSION,
            network: AssetNetwork::Regtest,
            genesis_hash: regtest_gen,
            lock_outpoint: lock_op,
            lock_block_height: lock_h,
            lock_block_hash: lock_bhash,
            property_id: 3,
            amount: 750,
            initial_owner_script_pubkey: alice_spk.clone(),
            steps: vec![ProofStep {
                step_type: StepType::Mint,
                txid: m1_txid,
                block_height: same_h,
                block_hash: same_bhash,
                carrier_outpoint: CanonicalOutpoint::new(m1_txid, 0),
                carrier_value_sats: 50_000,
                carrier_script_pubkey: alice_spk.clone(),
                commitment: c1,
            }],
        };
        let p2 = AssetProof {
            steps: vec![ProofStep {
                step_type: StepType::Mint,
                txid: m2_txid,
                block_height: same_h,
                block_hash: same_bhash,
                carrier_outpoint: CanonicalOutpoint::new(m2_txid, 0),
                carrier_value_sats: 40_000,
                carrier_script_pubkey: alice_spk.clone(),
                commitment: c2,
            }],
            ..p1.clone()
        };
        verify_proof(&chain, &p1, VerifyPolicy::default()).unwrap();
        assert!(matches!(
            verify_proof(&chain, &p2, VerifyPolicy::default()),
            Err(OutputAssetError::DuplicateLockClaim { .. })
        ));

        // 2. Recomputed foreign-network (`Testnet`) proof mined on `Regtest` using
        // shared `0xc4` P2SH address version bytes MUST be rejected whether presented
        // with `Testnet` header or spoofed `Regtest` header!
        let foreign_desc =
            derive_lock_descriptor(AssetNetwork::Testnet, &testnet_gen, 3, &alice_spk).unwrap();
        let built_foreign_lock = build_unsigned_lock_tx(
            &foreign_desc,
            750,
            CanonicalOutpoint::new([0xa3; 32], 0),
            100_000,
            SpendingKind::P2wpkh,
            sender_addr.clone(),
            2,
        )
        .unwrap();
        let mut foreign_lock_tx = built_foreign_lock.tx;
        sign_p2wpkh_input(&mut foreign_lock_tx, 0, 100_000, &sender_sk).unwrap();
        let fl_vout = (foreign_lock_tx.outputs.len() - 1) as u32;
        let fl_txid = tx_display_txid_bytes(&foreign_lock_tx);
        let fl_op = CanonicalOutpoint::new(fl_txid, fl_vout);
        let (fl_h, fl_bhash) = chain.mine_block(vec![foreign_lock_tx]);
        chain.omni_txs.insert(
            hex::encode(&fl_txid),
            VerifiedOmniLockRpc {
                txid_hex: hex::encode(&fl_txid),
                sending_address: sender_addr.encode(),
                reference_address: foreign_desc.lock_address.encode(),
                property_id: 3,
                divisible: false,
                amount_atomic: 750,
                confirmations: 1,
                block_height: fl_h,
                block_hash: fl_bhash,
            },
        );
        for _ in 0..6 {
            chain.mine_block(Vec::new());
        }
        chain.utxos.insert(
            CanonicalOutpoint::new([0xb0; 32], 0),
            LiveUtxo {
                value_sats: 100_000,
                script_pubkey: sender_addr.script_pubkey(),
                coinbase: false,
            },
        );
        let (mut fm_tx, fm_commit) = build_unsigned_mint_tx(
            &foreign_desc,
            fl_op,
            750,
            CanonicalOutpoint::new([0xb0; 32], 0),
            100_000,
            50_000,
            1_000,
            &sender_addr.script_pubkey(),
        )
        .unwrap();
        sign_p2wpkh_input(&mut fm_tx, 0, 100_000, &sender_sk).unwrap();
        let fm_txid = tx_display_txid_bytes(&fm_tx);
        let (fm_h, fm_bhash) = chain.mine_block(vec![fm_tx]);

        let recomputed_foreign_proof = AssetProof {
            version: PROOF_VERSION,
            network: AssetNetwork::Testnet,
            genesis_hash: testnet_gen,
            lock_outpoint: fl_op,
            lock_block_height: fl_h,
            lock_block_hash: fl_bhash,
            property_id: 3,
            amount: 750,
            initial_owner_script_pubkey: alice_spk.clone(),
            steps: vec![ProofStep {
                step_type: StepType::Mint,
                txid: fm_txid,
                block_height: fm_h,
                block_hash: fm_bhash,
                carrier_outpoint: CanonicalOutpoint::new(fm_txid, 0),
                carrier_value_sats: 50_000,
                carrier_script_pubkey: alice_spk.clone(),
                commitment: fm_commit,
            }],
        };
        assert!(matches!(
            verify_proof(&chain, &recomputed_foreign_proof, VerifyPolicy::default()),
            Err(OutputAssetError::NetworkMismatch { .. })
        ));

        let mut spoofed_regtest_header = recomputed_foreign_proof;
        spoofed_regtest_header.network = AssetNetwork::Regtest;
        spoofed_regtest_header.genesis_hash = regtest_gen;
        assert!(verify_proof(&chain, &spoofed_regtest_header, VerifyPolicy::default()).is_err());
    }
}
