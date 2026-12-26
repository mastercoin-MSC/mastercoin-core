#![no_main]
//! L1 bridge exit-claim / binding-proof surface (PR #416).
//! On this head the (vault, note) binding check lives in force_exit.rs
//! (BindingRegistry / wallet_verify_binding / accept_note / ExitLedger);
//! l1_bridge.rs contributes the deposit/amount parsers and the MSC1
//! checkpoint ingest. Both are fuzzed here.
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use mastercoin_shielded::force_exit::{
    binding_leaf, derive_nullifier, synthetic_pubkey, wallet_verify_binding, BindingProof,
    BindingRegistry, ExitLedger, Outpoint, QuorumCheckpoint, VaultDescriptor, VaultOuterForm,
};
use mastercoin_shielded::l1_bridge::{parse_btc_decimal_to_sats, parse_native_btc_deposits};
use mastercoin_shielded::merkle::MerkleProof;
use mastercoin_shielded::wal::decode_checkpoint_opreturn;
use std::collections::BTreeSet;

fn arr32(u: &mut Unstructured) -> [u8; 32] {
    u.arbitrary().unwrap_or([0u8; 32])
}
fn arr33(u: &mut Unstructured) -> [u8; 33] {
    u.arbitrary().unwrap_or([0u8; 33])
}

fuzz_target!(|data: &[u8]| {
    // MSC1 checkpoint codec + equivocation detector on raw bytes.
    let _ = decode_checkpoint_opreturn(data);
    let _ = mastercoin_shielded::force_exit::detect_equivocation(data, data);
    let mut u = Unstructured::new(data);
    match u.int_in_range(0u8..=4).unwrap_or(0) {
        0 => {
            // Binding: bind (note, vault) pairs; second bind probes the
            // one-note-one-vault DoubleClaim guard.
            let mut reg = BindingRegistry::new(u.arbitrary().unwrap_or(0));
            let note = arr33(&mut u);
            let op = Outpoint { tx_hash: arr32(&mut u), vout: u.arbitrary().unwrap_or(0) };
            let denom = [10_000u64, 100_000, 1_000_000, 10_000_000]
                [u.int_in_range(0usize..=3).unwrap_or(0)];
            let _ = reg.bind(&note, &op, denom);
            let op2 = Outpoint { tx_hash: arr32(&mut u), vout: u.arbitrary().unwrap_or(0) };
            let _ = reg.bind(&note, &op2, denom);
            let _ = reg.root();
            let _ = reg.audit();
            let _ = binding_leaf(&note, &op, denom, 0);
            let _ = derive_nullifier(&note, &op);
            // Exit ledger: (vault, nullifier) pair check + global spend set.
            let mut ledger = ExitLedger::new();
            let nf = derive_nullifier(&note, &op);
            let _ = ledger.import_confirmed_exit(Some(op.clone()), nf, &note);
            let _ = ledger.import_confirmed_exit(Some(op), nf, &note);
        }
        1 => {
            // wallet_verify_binding against a synthetic quorum checkpoint.
            let holder = synthetic_pubkey(b"fuzz-holder");
            let ops = [
                synthetic_pubkey(b"fuzz-op1"),
                synthetic_pubkey(b"fuzz-op2"),
                synthetic_pubkey(b"fuzz-op3"),
            ];
            if let Ok(vault) = VaultDescriptor::new(
                VaultOuterForm::default_form(),
                100_000,
                holder,
                ops,
                800_000,
                [3u8; 32],
            ) {
                let _ = vault.witness_script();
                let _ = vault.script_pubkey();
            }
            let mut reg = BindingRegistry::new(0);
            let note = arr33(&mut u);
            let op = Outpoint { tx_hash: arr32(&mut u), vout: 0 };
            let _ = reg.bind(&note, &op, 100_000);
            if let Some(merkle) = reg.prove(0) {
                let proof = BindingProof {
                    note_commitment: note,
                    vault_outpoint: op,
                    denomination_sats: 100_000,
                    network_tag: 0,
                    merkle,
                };
                let pool = [1u8; 32];
                let cp = mastercoin_shielded::force_exit::quorum_checkpoint(
                    &pool,
                    7,
                    &reg,
                    vec![ops[0], ops[1]],
                );
                let _ = wallet_verify_binding(&proof, &cp, &pool, &ops, 7);
                // Fuzzed checkpoint payload / signers must also never panic.
                let bad = QuorumCheckpoint {
                    payload: data[..data.len().min(64)].to_vec(),
                    signer_pubkeys: vec![arr33(&mut u)],
                };
                let _ = wallet_verify_binding(&proof, &bad, &pool, &ops, 7);
                let _ = merkle;
            }
        }
        2 => {
            // L1 amount + deposit-JSON parsers (string surfaces).
            if let Ok(s) = std::str::from_utf8(data) {
                let _ = parse_btc_decimal_to_sats(s);
                let mut addrs = BTreeSet::new();
                addrs.insert("bc1qfuzz".to_string());
                let _ = parse_native_btc_deposits(s, &addrs, 800_000);
            }
        }
        3 => {
            // MerkleProof-shaped binding proof with fuzz siblings.
            let mut siblings = [[0u8; 32]; 32];
            for s in &mut siblings {
                *s = arr32(&mut u);
            }
            let proof = BindingProof {
                note_commitment: arr33(&mut u),
                vault_outpoint: Outpoint { tx_hash: arr32(&mut u), vout: u.arbitrary().unwrap_or(0) },
                denomination_sats: u.arbitrary().unwrap_or(0),
                network_tag: u.arbitrary().unwrap_or(0),
                merkle: MerkleProof { index: u.arbitrary().unwrap_or(0), siblings },
            };
            let pool = [2u8; 32];
            let ops = [
                synthetic_pubkey(b"o1"),
                synthetic_pubkey(b"o2"),
                synthetic_pubkey(b"o3"),
            ];
            let cp = QuorumCheckpoint {
                payload: data[..data.len().min(48)].to_vec(),
                signer_pubkeys: vec![ops[0], ops[1]],
            };
            let _ = wallet_verify_binding(&proof, &cp, &pool, &ops, 0);
        }
        _ => {
            let _ = mastercoin_shielded::force_exit::decompose_denominations(
                u.arbitrary().unwrap_or(0),
            );
            let _ = mastercoin_shielded::force_exit::cpfp_child_fee(
                u.arbitrary().unwrap_or(0),
                u.arbitrary().unwrap_or(0),
                u.arbitrary().unwrap_or(0),
                u.arbitrary().unwrap_or(0),
            );
        }
    }
});
