#![no_main]
//! L1 bridge exit-claim / binding-proof surface (PR #416).
//! On this head the (vault, note) binding check lives in force_exit.rs
//! (BindingRegistry / wallet_verify_binding / accept_note / ExitLedger);
//! l1_bridge.rs contributes the deposit/amount parsers and the MSC1
//! checkpoint ingest. Both are fuzzed here.
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use mastercoin_shielded::force_exit::{
    binding_leaf, checkpoint_attestation, derive_nullifier, detect_equivocation, synthetic_pubkey,
    synthetic_secret, wallet_verify_binding, BindingProof, BindingRegistry, CheckpointAttestation,
    ConfirmedExitEvidence, ExitLedger, Outpoint, QuorumCheckpoint, VaultDescriptor, VaultOuterForm,
    EXIT_MARKER,
};
use mastercoin_shielded::l1_bridge::{parse_btc_decimal_to_sats, parse_native_btc_deposits};
use mastercoin_shielded::merkle::MerkleProof;
use mastercoin_shielded::wal::{decode_checkpoint_opreturn, encode_checkpoint_opreturn};
use std::collections::BTreeSet;

fn arr32(u: &mut Unstructured) -> [u8; 32] {
    u.arbitrary().unwrap_or([0u8; 32])
}
fn arr33(u: &mut Unstructured) -> [u8; 33] {
    u.arbitrary().unwrap_or([0u8; 33])
}

fn fuzz_sig(u: &mut Unstructured) -> Vec<u8> {
    // Prefer the 65-byte SchnorrProof length so deserialize/verify run,
    // while still accepting shorter and longer attacker blobs.
    let sig_len = match u.int_in_range(0u8..=3).unwrap_or(0) {
        0 => 65,
        1 => 0,
        _ => u.int_in_range(0usize..=80).unwrap_or(0),
    };
    let mut signature = vec![0u8; sig_len];
    for b in &mut signature {
        *b = u.arbitrary().unwrap_or(0);
    }
    signature
}

/// Attestation that sometimes names an expected operator (so
/// `verify_checkpoint_quorum` reaches deserialize/verify) and
/// sometimes uses an arbitrary 33-byte key.
fn fuzz_attestation(u: &mut Unstructured, ops: &[[u8; 33]; 3]) -> CheckpointAttestation {
    let pubkey = match u.int_in_range(0u8..=4).unwrap_or(0) {
        0 => ops[0],
        1 => ops[1],
        2 => ops[2],
        3 => ops[u.int_in_range(0usize..=2).unwrap_or(0)],
        _ => arr33(u),
    };
    CheckpointAttestation {
        pubkey,
        signature: fuzz_sig(u),
    }
}

fn raw_checkpoint(data: &[u8], u: &mut Unstructured, ops: &[[u8; 33]; 3]) -> QuorumCheckpoint {
    QuorumCheckpoint {
        payload: data.to_vec(),
        attestations: vec![fuzz_attestation(u, ops), fuzz_attestation(u, ops)],
    }
}

fn structured_checkpoint(
    pool: &[u8; 32],
    epoch: u32,
    root: &[u8; 32],
    attestations: Vec<CheckpointAttestation>,
) -> QuorumCheckpoint {
    QuorumCheckpoint {
        payload: encode_checkpoint_opreturn(pool, epoch, root).to_vec(),
        attestations,
    }
}

fn fuzz_opreturn(u: &mut Unstructured, data: &[u8]) -> Vec<u8> {
    match u.int_in_range(0u8..=3).unwrap_or(0) {
        0 => data.to_vec(),
        1 => {
            let mut p = EXIT_MARKER.to_vec();
            p.extend_from_slice(&arr32(u));
            p
        }
        2 => EXIT_MARKER.to_vec(),
        _ => {
            let n = u.int_in_range(0usize..=48).unwrap_or(0);
            let mut p = vec![0u8; n];
            for b in &mut p {
                *b = u.arbitrary().unwrap_or(0);
            }
            p
        }
    }
}

fuzz_target!(|data: &[u8]| {
    // MSC1 checkpoint codec on raw bytes.
    let _ = decode_checkpoint_opreturn(data);
    if data.is_empty() {
        return;
    }
    // Select the arm from the first byte so short inputs still reach
    // every surface. Do not drain Unstructured before this match.
    let mode = data[0] % 5;
    let mut u = Unstructured::new(data);

    let pool_eq = [9u8; 32];
    let ops_eq = [
        synthetic_pubkey(b"fuzz-eq1"),
        synthetic_pubkey(b"fuzz-eq2"),
        synthetic_pubkey(b"fuzz-eq3"),
    ];
    let secrets_eq = [
        synthetic_secret(b"fuzz-eq1"),
        synthetic_secret(b"fuzz-eq2"),
    ];
    let epoch_a = u.arbitrary().unwrap_or(1u32);
    let epoch_b = epoch_a.wrapping_add(u.int_in_range(0u32..=1).unwrap_or(0));
    let root_a = arr32(&mut u);
    let mut root_b = arr32(&mut u);
    if root_a == root_b {
        root_b[0] ^= 1;
    }
    // Structured 48-byte MSC1 payloads so quorum verification can
    // reach attestations. Distinct roots make equivocation representable.
    let signed_a = structured_checkpoint(
        &pool_eq,
        epoch_a,
        &root_a,
        vec![
            checkpoint_attestation(&pool_eq, epoch_a, &root_a, secrets_eq[0]),
            checkpoint_attestation(&pool_eq, epoch_a, &root_a, secrets_eq[1]),
        ],
    );
    let signed_b = structured_checkpoint(
        &pool_eq,
        epoch_b,
        &root_b,
        vec![
            checkpoint_attestation(&pool_eq, epoch_b, &root_b, secrets_eq[0]),
            checkpoint_attestation(&pool_eq, epoch_b, &root_b, secrets_eq[1]),
        ],
    );
    let _ = detect_equivocation(&signed_a, &signed_b, &pool_eq, &ops_eq);
    // Raw / listing-only checkpoints must never panic and must not
    // count as equivocation without verifying signatures.
    let raw_a = raw_checkpoint(data, &mut u, &ops_eq);
    let raw_b = raw_checkpoint(data, &mut u, &ops_eq);
    let _ = detect_equivocation(&raw_a, &raw_b, &pool_eq, &ops_eq);

    match mode {
        0 => {
            // Binding: bind (note, vault) pairs; second bind probes the
            // one-note-one-vault DoubleClaim guard.
            let mut reg = BindingRegistry::new(u.arbitrary().unwrap_or(0));
            let note = arr33(&mut u);
            let op = Outpoint {
                tx_hash: arr32(&mut u),
                vout: u.arbitrary().unwrap_or(0),
            };
            let denom = [10_000u64, 100_000, 1_000_000, 10_000_000]
                [u.int_in_range(0usize..=3).unwrap_or(0)];
            let bound = reg.bind(&note, &op, denom).is_ok();
            let op2 = Outpoint {
                tx_hash: arr32(&mut u),
                vout: u.arbitrary().unwrap_or(0),
            };
            let _ = reg.bind(&note, &op2, denom);
            let _ = reg.root();
            let _ = reg.audit();
            let _ = binding_leaf(&note, &op, denom, 0);
            let nf = derive_nullifier(&note, &op);
            let mut ledger = ExitLedger::new();

            // Untrusted L1 OP_RETURN parser.
            let fuzzed_opreturn = fuzz_opreturn(&mut u, data);
            let parsed = ConfirmedExitEvidence::from_l1_observation(op.clone(), fuzzed_opreturn);
            if let Ok(ev) = parsed.as_ref() {
                let before = ledger.is_note_spent(&note);
                let imported = ledger.import_confirmed_exit(&reg, Some(ev));
                if imported.is_err() {
                    assert_eq!(ledger.is_note_spent(&note), before);
                }
            }

            // Valid pair evidence, then replay, then bare publication.
            if bound {
                let mut payload = EXIT_MARKER.to_vec();
                payload.extend_from_slice(&nf);
                if let Ok(good) = ConfirmedExitEvidence::from_l1_observation(op.clone(), payload) {
                    let _ = ledger.import_confirmed_exit(&reg, Some(&good));
                    let _ = ledger.import_confirmed_exit(&reg, Some(&good));
                }
            }
            let _ = ledger.import_confirmed_exit(&reg, None);

            // BindingMismatch gates: unbound/wrong vault, forged nullifier,
            // malformed OP_RETURN. Rejected imports must spend nothing.
            let mut forged_nf = nf;
            forged_nf[0] ^= 0xff;
            let wrong_vault = ConfirmedExitEvidence {
                vault_outpoint: op2,
                nullifier: nf,
                nullifier_opreturn: {
                    let mut p = EXIT_MARKER.to_vec();
                    p.extend_from_slice(&nf);
                    p
                },
            };
            let forged = ConfirmedExitEvidence {
                vault_outpoint: op.clone(),
                nullifier: forged_nf,
                nullifier_opreturn: {
                    let mut p = EXIT_MARKER.to_vec();
                    p.extend_from_slice(&forged_nf);
                    p
                },
            };
            let malformed = ConfirmedExitEvidence {
                vault_outpoint: op,
                nullifier: nf,
                nullifier_opreturn: data.to_vec(),
            };
            let spent_after_good = ledger.is_note_spent(&note);
            let _ = ledger.import_confirmed_exit(&reg, Some(&wrong_vault));
            let _ = ledger.import_confirmed_exit(&reg, Some(&forged));
            let _ = ledger.import_confirmed_exit(&reg, Some(&malformed));
            if !spent_after_good {
                assert!(
                    !ledger.is_note_spent(&note),
                    "rejected exit import must leave the bound note unspent"
                );
            }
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
            let op = Outpoint {
                tx_hash: arr32(&mut u),
                vout: 0,
            };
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
                let cp = mastercoin_shielded::force_exit::quorum_checkpoint(&pool, 7, &reg, &secrets);
                let _ = wallet_verify_binding(&proof, &cp, &pool, &ops, 7);
                // Structured 48-byte payload so attestations are inspected.
                // Listing expected operator keys without verifying signatures
                // must fail closed (N3).
                let root = arr32(&mut u);
                let listed = structured_checkpoint(
                    &pool,
                    7,
                    &root,
                    vec![
                        CheckpointAttestation {
                            pubkey: ops[0],
                            signature: fuzz_sig(&mut u),
                        },
                        CheckpointAttestation {
                            pubkey: ops[1],
                            signature: fuzz_sig(&mut u),
                        },
                    ],
                );
                let _ = wallet_verify_binding(&proof, &listed, &pool, &ops, 7);
                let mixed = structured_checkpoint(
                    &pool,
                    7,
                    &root,
                    vec![
                        checkpoint_attestation(&pool, 7, &root, secrets[0]),
                        fuzz_attestation(&mut u, &ops),
                    ],
                );
                let _ = wallet_verify_binding(&proof, &mixed, &pool, &ops, 7);
                let raw = raw_checkpoint(data, &mut u, &ops);
                let _ = wallet_verify_binding(&proof, &raw, &pool, &ops, 7);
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
                vault_outpoint: Outpoint {
                    tx_hash: arr32(&mut u),
                    vout: u.arbitrary().unwrap_or(0),
                },
                denomination_sats: u.arbitrary().unwrap_or(0),
                network_tag: u.arbitrary().unwrap_or(0),
                merkle: MerkleProof {
                    index: u.arbitrary().unwrap_or(0),
                    siblings,
                },
            };
            let pool = [2u8; 32];
            let ops = [
                synthetic_pubkey(b"o1"),
                synthetic_pubkey(b"o2"),
                synthetic_pubkey(b"o3"),
            ];
            let epoch = u.arbitrary().unwrap_or(0u32);
            let root = arr32(&mut u);
            // Name expected operators so signature deserialize/verify and
            // forged-key-listing rejection actually run.
            let listed = structured_checkpoint(
                &pool,
                epoch,
                &root,
                vec![
                    fuzz_attestation(&mut u, &ops),
                    fuzz_attestation(&mut u, &ops),
                ],
            );
            let _ = wallet_verify_binding(&proof, &listed, &pool, &ops, epoch);
            let raw = raw_checkpoint(data, &mut u, &ops);
            let _ = wallet_verify_binding(&proof, &raw, &pool, &ops, epoch);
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
