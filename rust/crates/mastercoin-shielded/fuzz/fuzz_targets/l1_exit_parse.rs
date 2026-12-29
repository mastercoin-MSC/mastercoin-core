#![no_main]
//! L1 bridge exit-claim / binding-proof surface (PR #416).
//! On this head the (vault, note) binding check lives in force_exit.rs
//! (BindingRegistry / wallet_verify_binding / accept_note / ExitLedger);
//! l1_bridge.rs contributes the deposit/amount parsers and the MSC1
//! checkpoint ingest. Both are fuzzed here.
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use mastercoin_shielded::force_exit::{
    binding_leaf, derive_nullifier, synthetic_pubkey, synthetic_secret, wallet_verify_binding,
    BindingProof, BindingRegistry, CheckpointAttestation, ConfirmedExitEvidence, ExitLedger,
    Outpoint, QuorumCheckpoint, VaultDescriptor, VaultOuterForm, EXIT_MARKER,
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

/// Attacker-controlled attestation: fuzzed pubkey plus a bounded
/// signature blob. Listing keys without a verifying signature must
/// never authenticate a checkpoint.
fn fuzz_attestation(u: &mut Unstructured) -> CheckpointAttestation {
    let pubkey = arr33(u);
    let sig_len = u.int_in_range(0usize..=80).unwrap_or(0);
    let mut signature = vec![0u8; sig_len];
    for b in &mut signature {
        *b = u.arbitrary().unwrap_or(0);
    }
    CheckpointAttestation { pubkey, signature }
}

fn fuzz_checkpoint(data: &[u8], u: &mut Unstructured, payload_cap: usize) -> QuorumCheckpoint {
    QuorumCheckpoint {
        payload: data[..data.len().min(payload_cap)].to_vec(),
        attestations: vec![fuzz_attestation(u), fuzz_attestation(u)],
    }
}

fn exit_evidence(vault: Outpoint, nullifier: [u8; 32]) -> ConfirmedExitEvidence {
    let mut payload = EXIT_MARKER.to_vec();
    payload.extend_from_slice(&nullifier);
    ConfirmedExitEvidence {
        vault_outpoint: vault,
        nullifier,
        nullifier_opreturn: payload,
    }
}

fuzz_target!(|data: &[u8]| {
    // MSC1 checkpoint codec on raw bytes.
    let _ = decode_checkpoint_opreturn(data);
    let mut u = Unstructured::new(data);
    // Equivocation detector: two attacker-shaped checkpoints against a
    // fuzzed pool/operator set. Unsigned or invalid attestations must
    // be ignored, never treated as equivocation, and must never panic.
    let pool_eq = arr32(&mut u);
    let ops_eq = [arr33(&mut u), arr33(&mut u), arr33(&mut u)];
    let cp_a = fuzz_checkpoint(data, &mut u, 64);
    let cp_b = fuzz_checkpoint(data, &mut u, 64);
    let _ = mastercoin_shielded::force_exit::detect_equivocation(&cp_a, &cp_b, &pool_eq, &ops_eq);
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
            // Exit ledger: registry-sourced pair check + global spend set.
            // A second import of the same evidence must fail closed.
            let mut ledger = ExitLedger::new();
            let nf = derive_nullifier(&note, &op);
            let evidence = exit_evidence(op.clone(), nf);
            let _ = ledger.import_confirmed_exit(&reg, Some(&evidence));
            let _ = ledger.import_confirmed_exit(&reg, Some(&evidence));
            let _ = ledger.import_confirmed_exit(&reg, None);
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
                let secrets = [
                    synthetic_secret(b"fuzz-op1"),
                    synthetic_secret(b"fuzz-op2"),
                ];
                let cp = mastercoin_shielded::force_exit::quorum_checkpoint(
                    &pool,
                    7,
                    &reg,
                    &secrets,
                );
                let _ = wallet_verify_binding(&proof, &cp, &pool, &ops, 7);
                // Fuzzed checkpoint payload / attestations must also never panic.
                let bad = fuzz_checkpoint(data, &mut u, 64);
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
            let cp = fuzz_checkpoint(data, &mut u, 48);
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
