//! Low-difficulty end-to-end prototype demo (issue #65, sub-job 2).
//!
//! SECURITY LEVEL, UP FRONT: the *design profiles* of PQSB-SegWit are
//! 80-96 bits of classical forgery resistance while a spend is
//! unconfirmed in the mempool and ~150-bit security at rest. This demo
//! runs at deliberately trivial test parameters so it finishes in
//! seconds; its grind time says nothing about production security.
//! Config A QSB remains Mastercoin's high-assurance treasury line;
//! PQSB-SegWit is the relay-friendly operational-spend line. Nothing
//! here touches a network or moves funds: the output is a regtest-shaped
//! transaction in memory plus a printed summary.
//!
//! Output discipline: the result summary is written and flushed to
//! stdout *before* the best-effort removal of the demo's temp file
//! (flush result before temp cleanup), so a cleanup hiccup can never
//! eat the reported outcome.
//!
//! Run: `cargo run --release --manifest-path rust/Cargo.toml -p mastercoin-pqsb --example prototype_demo`

use std::io::Write;

use mastercoin_pqsb::*;
use mastercoin_wire::script::p2pkh_script_pubkey;
use mastercoin_wire::tx::OutPoint;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let puzzle = PuzzleParams::prototype_test();
    let mtp: u32 = 1_796_000_000;
    let funding_value: u64 = 100_000;

    let secrets = SecretPool::from_seed(&[0x5A; 32], puzzle.pool_size).expect("keygen");
    let commitments =
        CommitmentPool::new_sized(secrets.commitments(), puzzle.pool_size).expect("pool");
    let witness_script = build_prototype_witness_script(&commitments, &puzzle).expect("script");
    let wrapper = wrap_p2sh_p2wsh(&witness_script).expect("wrapper");
    let prover = DistanceProver::new(secrets, puzzle).expect("prover");

    let template = build_class_c_template(
        &ClassCTemplateArgs {
            lock_prevout: OutPoint {
                txid: [0xAB; 32],
                vout: 0,
            },
            wrapper: wrapper.clone(),
            recipient_script_pubkey: p2pkh_script_pubkey(&[0x66; 20]),
            recipient_value_sats: 546,
            omni_payload: vec![0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0x98, 0x96, 0x80, 0],
            change: Some((p2pkh_script_pubkey(&[0x77; 20]), 90_000)),
        },
        mtp,
    )
    .expect("template");

    // A scratch file, only to demonstrate the ordering rule below.
    let mut scratch_path = std::env::temp_dir();
    scratch_path.push(format!("mastercoin-pqsb-demo-{}.tmp", std::process::id()));
    let _ = std::fs::write(&scratch_path, b"demo scratch (not the result)");

    let hit = grind_transaction(&template, 0, &witness_script, funding_value, &prover, mtp, 1_000_000)
        .expect("grind at prototype difficulty");
    let witness = prover.assemble_pairs(&hit.selection).expect("assemble");
    let verified = verify_with_script(&puzzle, &commitments, &witness_script, &hit.digests, &witness)
        .expect("verify");
    assert!(verified, "demo spend must verify");
    let final_tx = finalize_spend(&hit, &witness, &witness_script).expect("finalize");

    // 1) FLUSH THE RESULT FIRST.
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    writeln!(out, "PQSB-SegWit pure-hash prototype demo (issue #65)").unwrap();
    writeln!(
        out,
        "profiles: 80-96-bit in-flight / ~150-bit at rest (demo itself runs at trivial test difficulty)"
    )
    .unwrap();
    writeln!(out, "Config A QSB remains the high-assurance treasury line.").unwrap();
    writeln!(
        out,
        "pool N={} positions h={} script={} B ops={}",
        puzzle.pool_size,
        puzzle.positions,
        witness_script.len(),
        mastercoin_pqsb::script::count_ops(&witness_script).unwrap()
    )
    .unwrap();
    writeln!(out, "P2SH funding scriptPubKey: {}", hex(&wrapper.script_pubkey)).unwrap();
    writeln!(
        out,
        "grind: {} trial(s), locktime={} sequence={:#010x} mu={}",
        hit.trials, hit.nonce.locktime, hit.nonce.sequence_vin0, hit.selection.mu
    )
    .unwrap();
    writeln!(
        out,
        "opened pool indices: {:?}",
        hit.selection
            .catches
            .iter()
            .map(|c| c.pool_index)
            .collect::<Vec<_>>()
    )
    .unwrap();
    writeln!(
        out,
        "final tx: txid={} vsize={} vB OP_RETURN outputs={}",
        final_tx.txid_hex(),
        final_tx.vsize(),
        mastercoin_pqsb::template::count_op_return_outputs(&final_tx)
    )
    .unwrap();
    writeln!(out, "verifier mirror + schedule-v0 script execution: PASS").unwrap();
    // Persist through the same flush-first helper the library ships.
    let record = format!(
        "{{\"demo\":\"pqsb-prototype\",\"trials\":{},\"mu\":{},\"txid\":\"{}\"}}\n",
        hit.trials,
        hit.selection.mu,
        final_tx.txid_hex()
    );
    persist_hit_record(&mut out, record.as_bytes()).expect("persist record");
    out.flush().expect("flush stdout");
    drop(out);

    // 2) BEST-EFFORT TEMP CLEANUP LAST (after the flush above).
    let _ = std::fs::remove_file(&scratch_path);
}
