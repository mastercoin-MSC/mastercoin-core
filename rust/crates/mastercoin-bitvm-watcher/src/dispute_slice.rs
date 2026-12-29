//! Watcher path for the `mastercoin-bitvm` pre-signed MSC dispute graph.
//!
//! Setup pre-signs Assert, payout, and disprove. The operator later publishes
//! Lamport openings in the Assert witness. This watcher reads those openings
//! from a confirmed on-chain Assert, checks `a + b == c` off-chain, and
//! broadcasts the pre-signed Disprove spend when the claim is false.
//!
//! Limits, stated plainly:
//! - Regtest and signet/test only. Mainnet is refused.
//! - This is the 3/4/5-bit ADD slice, not Clementine and not a SNARK verifier.
//! - `property_id` is not carried in the Assert witness and is not bound in
//!   Script. An arithmetically true unrelated claim is treated as honest here.
//! - Challenge time is `T_CHALLENGE` blocks, not the Clementine hour window.
//! - The in-process `RoleKeys` still hold the slice's N-of-N setup committee
//!   and recovery keys. That matches the current `mastercoin-bitvm` test
//!   ceremony. It is not a multi-machine ceremony and not a production key split.
//! - One honest watcher can still lose if it is late: after CSV, payout can
//!   spend the Assert output. A BitVM bridge stays trust-minimized under a
//!   1-of-n honesty assumption. It is never trustless.

use crate::rpc::{json_array_strings, json_field_raw, LoopbackRpc};
use crate::types::WatcherError;
use mastercoin_bitvm::addclaim::{A_BITS, B_BITS, C_BITS};
use mastercoin_bitvm::{
    build_disprove_tx, require_test_network, verify_p2wsh_spend, AddClaim, LamportSignature,
    RoleKeys, VaultGraph, CLAIM_BITS, FEE_SATS, MSC_PROPERTY_ID,
};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction};
use mastercoin_wire::Network;

/// Cap on confirmed blocks scanned for the vault spend.
pub const MAX_ASSERTION_SCAN_BLOCKS: u64 = 10_000;

/// Confirmed Assert of one vault instance, with openings recovered from the witness.
#[derive(Clone, Debug)]
pub struct ObservedAssertion {
    pub assert_txid: [u8; 32],
    pub assert_out: OutPoint,
    pub assert_value: u64,
    pub confirmed_height: u64,
    pub claim: AddClaim,
    pub openings: LamportSignature,
    pub honest_add: bool,
}

/// Result of one observe-and-challenge pass.
#[derive(Clone, Debug)]
pub enum ChallengeOutcome {
    /// Vault output is still unspent. No Assert is on chain.
    NoAssertion,
    /// Assert is confirmed and `a + b == c`. Disprove is not broadcast.
    HonestClaim { assertion: ObservedAssertion },
    /// False claim. Disprove was accepted by the node.
    Disproved {
        assertion: ObservedAssertion,
        disprove_txid: [u8; 32],
        disprove_hex: String,
    },
    /// Assert output is already spent by payout or a prior disprove.
    AlreadySpent { assertion: ObservedAssertion },
}

/// Observes one pre-signed vault graph on a loopback test-network node.
pub struct DisputeSliceWatcher {
    network: Network,
    rpc: LoopbackRpc,
    keys: RoleKeys,
    graph: VaultGraph,
    scan_from_height: u64,
}

impl DisputeSliceWatcher {
    pub fn connect(
        network: Network,
        rpc_url: &str,
        rpc_user: &str,
        rpc_pass: &str,
        keys: RoleKeys,
        graph: VaultGraph,
        scan_from_height: u64,
    ) -> Result<Self, WatcherError> {
        require_test_network(network).map_err(|e| WatcherError::InvalidInput(e.to_string()))?;
        if scan_from_height == 0 {
            return Err(WatcherError::InvalidInput(
                "scan_from_height must be > 0".into(),
            ));
        }
        let rpc = LoopbackRpc::connect(rpc_url, rpc_user, rpc_pass)?;
        let watcher = Self {
            network,
            rpc,
            keys,
            graph,
            scan_from_height,
        };
        watcher.require_matching_chain()?;
        Ok(watcher)
    }

    pub fn graph(&self) -> &VaultGraph {
        &self.graph
    }

    fn require_matching_chain(&self) -> Result<(), WatcherError> {
        let info = self.rpc.call("getblockchaininfo", "[]")?;
        let chain = json_field_raw(&info, "chain")
            .and_then(|raw| {
                let t = raw.trim();
                if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
                    Some(t[1..t.len() - 1].to_string())
                } else {
                    None
                }
            })
            .ok_or_else(|| WatcherError::InvalidInput("getblockchaininfo missing chain".into()))?;
        let ok = match self.network {
            Network::Regtest => chain == "regtest",
            Network::Testnet => chain == "test" || chain == "signet",
            Network::Mainnet => false,
        };
        if !ok {
            return Err(WatcherError::InvalidInput(format!(
                "node chain {chain} does not match watcher network {:?}",
                self.network
            )));
        }
        Ok(())
    }

    fn txout_unspent(&self, out: &OutPoint, include_mempool: bool) -> Result<bool, WatcherError> {
        let params = format!(
            "[\"{}\",{},{}]",
            out.display_txid(),
            out.vout,
            if include_mempool { "true" } else { "false" }
        );
        let result = self.rpc.call("gettxout", &params)?;
        Ok(result.trim() != "null")
    }

    fn tip_height(&self) -> Result<u64, WatcherError> {
        self.rpc.call_u64("getblockcount", "[]")
    }

    fn block_txids(&self, height: u64) -> Result<(String, Vec<String>), WatcherError> {
        let hash = self.rpc.call_str("getblockhash", &format!("[{height}]"))?;
        let block = self.rpc.call("getblock", &format!("[\"{hash}\",1]"))?;
        let tx_field = json_field_raw(&block, "tx").ok_or_else(|| {
            WatcherError::InvalidInput(format!("getblock {height} missing tx array"))
        })?;
        let txids = json_array_strings(tx_field)?;
        Ok((hash, txids))
    }

    fn raw_tx_in_block(
        &self,
        txid_hex: &str,
        block_hash: &str,
    ) -> Result<Transaction, WatcherError> {
        let raw_hex = self.rpc.call_str(
            "getrawtransaction",
            &format!("[\"{txid_hex}\",false,\"{block_hash}\"]"),
        )?;
        let bytes = hex::decode(&raw_hex)
            .map_err(|e| WatcherError::InvalidInput(format!("bad tx hex: {e}")))?;
        Transaction::deserialize(&bytes)
            .map_err(|e| WatcherError::InvalidInput(format!("tx deserialize failed: {e}")))
    }

    fn find_confirmed_spend(
        &self,
        prev: &OutPoint,
    ) -> Result<Option<(Transaction, u64)>, WatcherError> {
        let tip = self.tip_height()?;
        if tip < self.scan_from_height {
            return Ok(None);
        }
        let span = tip.saturating_sub(self.scan_from_height).saturating_add(1);
        if span > MAX_ASSERTION_SCAN_BLOCKS {
            return Err(WatcherError::InvalidInput(format!(
                "assertion scan window {span} exceeds {MAX_ASSERTION_SCAN_BLOCKS} blocks"
            )));
        }
        for height in self.scan_from_height..=tip {
            let (block_hash, txids) = self.block_txids(height)?;
            for txid_hex in txids {
                let tx = self.raw_tx_in_block(&txid_hex, &block_hash)?;
                if tx.inputs.iter().any(|input| input.previous_output == *prev) {
                    return Ok(Some((tx, height)));
                }
            }
        }
        Ok(None)
    }

    /// Observe a confirmed on-chain Assert of this vault, if one exists.
    pub fn observe_assertion(&self) -> Result<Option<ObservedAssertion>, WatcherError> {
        self.require_matching_chain()?;
        // Confirmed UTXO set only. A mempool Assert must not look like a
        // confirmed spend, and must not error the observation poll.
        if self.txout_unspent(&self.graph.vault, false)? {
            return Ok(None);
        }
        let Some((spend, height)) = self.find_confirmed_spend(&self.graph.vault)? else {
            return Err(WatcherError::InvalidInput(
                "vault output is spent, but no confirmed spend was found in the scan window".into(),
            ));
        };
        if spend.outputs.is_empty() || spend.outputs[0].script_pubkey != self.graph.assert_spk {
            return Err(WatcherError::InvalidInput(
                "vault spend is not the Assert output of this graph".into(),
            ));
        }
        let (claim, openings) = decode_asserted_claim(&self.graph, &spend)?;
        let assert_txid = spend.txid_bytes();
        Ok(Some(ObservedAssertion {
            assert_txid,
            assert_out: OutPoint {
                txid: assert_txid,
                vout: 0,
            },
            assert_value: spend.outputs[0].value,
            confirmed_height: height,
            honest_add: claim.is_correct_add(),
            claim,
            openings,
        }))
    }

    /// Observe the Assert and broadcast Disprove when the opened ADD is false.
    ///
    /// Honest claims are left alone so the operator can take the CSV payout.
    /// If the Assert output is already spent, the watcher does not broadcast a
    /// conflicting spend.
    pub fn challenge_false_claim(&self) -> Result<ChallengeOutcome, WatcherError> {
        let Some(assertion) = self.observe_assertion()? else {
            return Ok(ChallengeOutcome::NoAssertion);
        };
        if assertion.honest_add {
            return Ok(ChallengeOutcome::HonestClaim { assertion });
        }
        if !self.txout_unspent(&assertion.assert_out, true)? {
            return Ok(ChallengeOutcome::AlreadySpent { assertion });
        }
        let disprove = prepare_disprove_tx(&self.keys, &self.graph, &assertion)?;
        let disprove_hex = hex::encode(&disprove.serialize());
        let accepted = self
            .rpc
            .call_str("sendrawtransaction", &format!("[\"{disprove_hex}\"]"))?;
        let mut txid = hex::decode(&accepted)
            .map_err(|e| WatcherError::InvalidInput(format!("bad disprove txid: {e}")))?;
        if txid.len() != 32 {
            return Err(WatcherError::InvalidInput(
                "sendrawtransaction returned a non-32-byte txid".into(),
            ));
        }
        txid.reverse();
        let mut disprove_txid = [0u8; 32];
        disprove_txid.copy_from_slice(&txid);
        if disprove_txid != disprove.txid_bytes() {
            return Err(WatcherError::InvalidInput(
                "node accepted a txid that does not match the built disprove".into(),
            ));
        }
        Ok(ChallengeOutcome::Disproved {
            assertion,
            disprove_txid,
            disprove_hex,
        })
    }
}

/// Recover the ADD claim and Lamport openings from an Assert transaction.
pub fn decode_asserted_claim(
    graph: &VaultGraph,
    assert_tx: &Transaction,
) -> Result<(AddClaim, LamportSignature), WatcherError> {
    if assert_tx.inputs.len() != 1 {
        return Err(WatcherError::InvalidInput(
            "Assert transaction must have exactly one input".into(),
        ));
    }
    if assert_tx.inputs[0].previous_output != graph.vault {
        return Err(WatcherError::InvalidInput(
            "Assert input does not spend this vault outpoint".into(),
        ));
    }
    if assert_tx.outputs.is_empty() || assert_tx.outputs[0].script_pubkey != graph.assert_spk {
        return Err(WatcherError::InvalidInput(
            "Assert output 0 is not this graph's Assert scriptPubKey".into(),
        ));
    }
    let expected_value = graph
        .vault_value
        .checked_sub(FEE_SATS)
        .ok_or(WatcherError::ArithmeticOverflow("assert_value"))?;
    if assert_tx.outputs[0].value != expected_value {
        return Err(WatcherError::InvalidInput(
            "Assert output value does not match vault_value - FEE_SATS".into(),
        ));
    }
    verify_p2wsh_spend(assert_tx, 0, graph.vault_value, &graph.vault_spk).map_err(|e| {
        WatcherError::InvalidInput(format!("Assert spend failed local verify: {e}"))
    })?;
    let witness = &assert_tx.inputs[0].witness;
    // Openings, operator sig, at least two setup-committee sigs, branch, script.
    if witness.len() < CLAIM_BITS + 5 {
        return Err(WatcherError::InvalidInput(
            "Assert witness is missing Lamport openings".into(),
        ));
    }
    if witness.last().map(|s| s.as_slice()) != Some(graph.vault_script.as_slice()) {
        return Err(WatcherError::InvalidInput(
            "Assert witness script does not match the pre-signed vault script".into(),
        ));
    }
    let mut revealed = [[0u8; 32]; CLAIM_BITS];
    let mut bits = [0usize; CLAIM_BITS];
    for bit in 0..CLAIM_BITS {
        let item = &witness[CLAIM_BITS - 1 - bit];
        if item.len() != 32 {
            return Err(WatcherError::InvalidInput(format!(
                "Lamport opening for bit {bit} is not 32 bytes"
            )));
        }
        let mut preimage = [0u8; 32];
        preimage.copy_from_slice(item);
        let digest = sha256(&preimage);
        if digest == *graph.claim_pk.hash(bit, 0) {
            bits[bit] = 0;
        } else if digest == *graph.claim_pk.hash(bit, 1) {
            bits[bit] = 1;
        } else {
            return Err(WatcherError::InvalidInput(format!(
                "Lamport opening for bit {bit} matches neither public hash"
            )));
        }
        revealed[bit] = preimage;
    }
    let openings = LamportSignature { revealed };
    if !graph.claim_pk.verify_bits(&bits, &openings) {
        return Err(WatcherError::InvalidInput(
            "recovered Lamport openings failed public-key verification".into(),
        ));
    }
    let claim = claim_from_bits(&bits);
    Ok((claim, openings))
}

/// Build and locally verify the pre-signed Disprove spend for a false Assert.
pub fn prepare_disprove_tx(
    keys: &RoleKeys,
    graph: &VaultGraph,
    assertion: &ObservedAssertion,
) -> Result<Transaction, WatcherError> {
    if assertion.honest_add || assertion.claim.is_correct_add() {
        return Err(WatcherError::InvalidInput(
            "refusing to build Disprove for an honest ADD claim".into(),
        ));
    }
    let tx = build_disprove_tx(
        keys,
        graph,
        assertion.assert_out.clone(),
        assertion.assert_value,
        &assertion.openings,
    )
    .map_err(|e| WatcherError::InvalidInput(e.to_string()))?;
    verify_p2wsh_spend(&tx, 0, assertion.assert_value, &graph.assert_spk).map_err(|e| {
        WatcherError::InvalidInput(format!("Disprove spend failed local verify: {e}"))
    })?;
    Ok(tx)
}

fn claim_from_bits(bits: &[usize; CLAIM_BITS]) -> AddClaim {
    AddClaim {
        property_id: MSC_PROPERTY_ID,
        a: bits_to_u8(&bits[0..A_BITS]),
        b: bits_to_u8(&bits[A_BITS..A_BITS + B_BITS]),
        c: bits_to_u8(&bits[A_BITS + B_BITS..A_BITS + B_BITS + C_BITS]),
    }
}

fn bits_to_u8(bits: &[usize]) -> u8 {
    let mut n = 0u8;
    for bit in bits {
        n = (n << 1) | (*bit as u8 & 1);
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_bitvm::{
        build_assert_tx, open_claim, LamportSecret, RoleKeys, VaultGraph, VAULT_VALUE_SATS,
    };
    use mastercoin_wire::tx::OutPoint;

    fn setup() -> (RoleKeys, LamportSecret, VaultGraph) {
        let keys = RoleKeys::from_seeds(Network::Regtest).unwrap();
        let secret = LamportSecret::from_seed(&[0x44; 32]);
        let vault = OutPoint {
            txid: [0x07; 32],
            vout: 0,
        };
        let graph =
            VaultGraph::presign(&keys, secret.public_key(), vault, VAULT_VALUE_SATS).unwrap();
        (keys, secret, graph)
    }

    #[test]
    fn recovers_honest_and_false_claims_from_assert_witness() {
        let (keys, secret, graph) = setup();
        let honest = AddClaim::honest(5, 6);
        let honest_tx =
            build_assert_tx(&keys, &graph, &open_claim(&secret, &honest).unwrap()).unwrap();
        let (decoded, _) = decode_asserted_claim(&graph, &honest_tx).unwrap();
        assert_eq!(decoded, honest);
        assert!(decoded.is_correct_add());

        let cheat = AddClaim {
            property_id: MSC_PROPERTY_ID,
            a: 5,
            b: 6,
            c: 20,
        };
        let cheat_tx =
            build_assert_tx(&keys, &graph, &open_claim(&secret, &cheat).unwrap()).unwrap();
        let (decoded, openings) = decode_asserted_claim(&graph, &cheat_tx).unwrap();
        assert_eq!(decoded.a, 5);
        assert_eq!(decoded.b, 6);
        assert_eq!(decoded.c, 20);
        assert!(!decoded.is_correct_add());

        let assertion = ObservedAssertion {
            assert_txid: cheat_tx.txid_bytes(),
            assert_out: OutPoint {
                txid: cheat_tx.txid_bytes(),
                vout: 0,
            },
            assert_value: VAULT_VALUE_SATS - FEE_SATS,
            confirmed_height: 1,
            claim: decoded,
            openings,
            honest_add: false,
        };
        let disprove = prepare_disprove_tx(&keys, &graph, &assertion).unwrap();
        assert_eq!(disprove.inputs[0].previous_output, assertion.assert_out);
    }

    #[test]
    fn refuses_disprove_of_honest_claim_and_mainnet_connect() {
        let (keys, secret, graph) = setup();
        let honest = AddClaim::honest(5, 6);
        let honest_tx =
            build_assert_tx(&keys, &graph, &open_claim(&secret, &honest).unwrap()).unwrap();
        let (claim, openings) = decode_asserted_claim(&graph, &honest_tx).unwrap();
        let assertion = ObservedAssertion {
            assert_txid: honest_tx.txid_bytes(),
            assert_out: OutPoint {
                txid: honest_tx.txid_bytes(),
                vout: 0,
            },
            assert_value: VAULT_VALUE_SATS - FEE_SATS,
            confirmed_height: 1,
            claim,
            openings,
            honest_add: true,
        };
        assert!(prepare_disprove_tx(&keys, &graph, &assertion).is_err());
        assert!(RoleKeys::from_seeds(Network::Mainnet).is_err());
        assert!(DisputeSliceWatcher::connect(
            Network::Mainnet,
            "http://127.0.0.1:18443",
            "u",
            "p",
            keys,
            graph,
            1,
        )
        .is_err());
    }
}
