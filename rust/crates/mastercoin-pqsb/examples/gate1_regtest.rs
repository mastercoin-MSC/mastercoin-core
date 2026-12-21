//! Gate 1 regtest transaction builder (issue #65, sub-job 3).
//!
//! SECURITY LEVEL, UP FRONT: PQSB-SegWit carries an 80-96 bit
//! in-flight forgery-resistance window at published profiles and
//! ~150-bit security at rest. This tool runs at
//! `PuzzleParams::prototype_test()` (N=16, h=3, L=2^248) with a fixed
//! public seed, so it is an attribution/policy proof harness for
//! regtest only, not a security-profile claim and never a wallet.
//! Config A QSB remains Mastercoin's high-assurance treasury line.
//!
//! The seed is the same fixed test seed as `prototype_demo.rs`
//! (`[0x5A; 32]`): anyone can recompute the pool, which is the point
//! for reproducibility of the Gate 1 evidence. REGTEST ONLY. The
//! driver asserts the daemon reports `chain == "regtest"` before it
//! broadcasts anything this tool emits, and this tool only ever
//! encodes the funding address for `Network::Regtest`.
//!
//! Subcommands (output is one JSON line, flushed before exit):
//!
//! * `funding-target` — the P2SH-P2WSH funding address/scriptPubKey
//!   the regtest funding transaction must pay.
//! * `build-spend --funding-txid <display-hex> --funding-vout <n>
//!   --funding-value-sats <n> --mtp <secs> --recipient <addr>
//!   --recipient-sats <n> --change <addr> --change-sats <n>
//!   --property-id <n> --amount <n>` — grinds at prototype
//!   difficulty, proves, verifies (mirror + `script_eval`), finalizes
//!   the Class C Simple Send spend, and also emits three witness
//!   variants (stranger / duplicate / short) plus the `script_eval`
//!   and verifier-mirror verdict for each, for the driver's
//!   stock-Script differential via `testmempoolaccept`.
//!
//! `build-spend`'s `--mtp` is the grind's locktime ceiling. The
//! driver passes `tip_mediantime - 7200`, not the tip mediantime
//! itself: `IsFinalTx` needs `nLockTime < tip MTP` strictly
//! (BIP 113), and a grind hit stamped exactly at the tip MTP with a
//! non-final sequence would be rejected as non-final. The margin is
//! recorded in the evidence.
//!
//! Run via the driver (`contrib/mastercoin/tools/regtest_pqsb_gate1.py`)
//! or directly:
//! `cargo run --release --manifest-path rust/Cargo.toml -p mastercoin-pqsb --example gate1_regtest -- funding-target`

use std::fmt::Display;
use std::io::Write;

use mastercoin_pqsb::script_eval::eval_witness_script;
use mastercoin_pqsb::template::{validate_recipient_address, witness_stack};
use mastercoin_pqsb::*;
use mastercoin_wire::address::{Address, AddressKind};
use mastercoin_wire::tx::{OutPoint, Transaction};
use mastercoin_wire::Network;

/// Fixed public test seed (same as `prototype_demo.rs`). Anyone can
/// derive this pool; that is intended for a reproducible proof and
/// is exactly why nothing here may ever hold value.
const GATE1_SEED: [u8; 32] = [0x5A; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Minimal JSON object builder. Values are hex, base58, numbers, or
/// booleans by construction, so no string escaping is needed; keys
/// and string values must never contain a quote (asserted in debug).
#[derive(Default)]
struct Obj(Vec<String>);

impl Obj {
    fn s(&mut self, key: &str, value: &str) {
        debug_assert!(!key.contains('"') && !value.contains('"'));
        self.0.push(format!("\"{key}\":\"{value}\""));
    }
    fn n<T: Display>(&mut self, key: &str, value: T) {
        self.0.push(format!("\"{key}\":{value}"));
    }
    fn raw(&mut self, key: &str, raw_json: String) {
        self.0.push(format!("\"{key}\":{raw_json}"));
    }
    fn done(self) -> String {
        format!("{{{}}}", self.0.join(","))
    }
}

fn fail(msg: &str) -> ! {
    let mut o = Obj::default();
    o.s("error", msg);
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let _ = writeln!(out, "{}", o.done());
    let _ = out.flush();
    std::process::exit(2);
}

fn emit(json: String) {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    // Flush-first rule: the record is handed to the sink and flush()
    // returns before this process ends; the driver writes its
    // evidence file from this line before any datadir cleanup.
    persist_hit_record(&mut out, json.as_bytes()).expect("persist record");
    persist_hit_record(&mut out, b"\n").expect("persist newline");
    out.flush().expect("flush stdout");
}

struct Lock {
    puzzle: PuzzleParams,
    commitments: CommitmentPool,
    witness_script: Vec<u8>,
    wrapper: P2shP2wshWrapper,
}

fn build_lock() -> Lock {
    let puzzle = PuzzleParams::prototype_test();
    let secrets = SecretPool::from_seed(&GATE1_SEED, puzzle.pool_size).expect("keygen");
    let commitments =
        CommitmentPool::new_sized(secrets.commitments(), puzzle.pool_size).expect("pool");
    let witness_script = build_prototype_witness_script(&commitments, &puzzle).expect("script");
    let wrapper = wrap_p2sh_p2wsh(&witness_script).expect("wrapper");
    Lock {
        puzzle,
        commitments,
        witness_script,
        wrapper,
    }
}

fn regtest_pqsb_address(wrapper: &P2shP2wshWrapper) -> String {
    Address {
        network: Network::Regtest,
        kind: AddressKind::P2sh(wrapper.script_hash),
    }
    .encode()
}

fn funding_target() {
    let lock = build_lock();
    let ops = mastercoin_pqsb::script::count_ops(&lock.witness_script).expect("count ops");
    let mut o = Obj::default();
    o.s("mode", "funding-target");
    o.s("network", "regtest");
    o.s("pqsb_address", &regtest_pqsb_address(&lock.wrapper));
    o.s("script_pubkey_hex", &hex(&lock.wrapper.script_pubkey));
    o.s("script_hash_hex", &hex(&lock.wrapper.script_hash));
    o.s("redeem_script_hex", &hex(&lock.wrapper.redeem_script));
    o.s("witness_program_hex", &hex(&lock.wrapper.witness_program));
    o.s("witness_script_hex", &hex(&lock.witness_script));
    o.n("witness_script_len", lock.witness_script.len());
    o.n("counted_ops", ops);
    o.n("pool_size", lock.puzzle.pool_size);
    o.n("positions", lock.puzzle.positions);
    o.s("seed_hex", &hex(&GATE1_SEED));
    emit(o.done());
}

fn arg_value(args: &[String], name: &str) -> String {
    let flag = format!("--{name}");
    let pos = args
        .iter()
        .position(|a| a == &flag)
        .unwrap_or_else(|| fail("missing required argument (see file header)"));
    args.get(pos + 1)
        .cloned()
        .unwrap_or_else(|| fail("argument without value (see file header)"))
}

fn arg_u64(args: &[String], name: &str) -> u64 {
    arg_value(args, name)
        .parse::<u64>()
        .unwrap_or_else(|_| fail("numeric argument did not parse (see file header)"))
}

/// Simple Send (type 0) Omni payload: version u16, type u16,
/// property id u32, amount u64, all big-endian (16 bytes).
fn simple_send_payload(property_id: u32, amount: u64) -> Vec<u8> {
    let mut p = Vec::with_capacity(16);
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&property_id.to_be_bytes());
    p.extend_from_slice(&amount.to_be_bytes());
    p
}

/// One variant's JSON: raw tx plus the script_eval verdict (and
/// whether it errored instead of returning a verdict) and the
/// off-chain verifier-mirror verdict (distance + distinctness + mu)
/// against the hit digests. Stock Script is the driver's third
/// oracle, via the daemon's `testmempoolaccept`.
fn variant_json(
    lock: &Lock,
    base: &Transaction,
    digests: &[[u8; 32]],
    witness: &SpendWitness,
    include_raw: bool,
) -> String {
    let eval = eval_witness_script(&lock.witness_script, &witness.items);
    let mirror = matches!(
        verify_prototype_spend(&lock.puzzle, &lock.commitments, digests, witness),
        Ok(Some(_))
    );
    let mut tx = base.clone();
    tx.inputs[0].witness = witness_stack(witness, &lock.witness_script);
    let mut o = Obj::default();
    if include_raw {
        o.s("raw_hex", &hex(&tx.serialize()));
        o.s("txid", &tx.txid_hex());
    }
    o.n("script_eval", matches!(eval, Ok(true)));
    o.n("script_eval_error", eval.is_err());
    o.n("mirror", mirror);
    o.done()
}

fn build_spend(args: &[String]) {
    let funding_txid = arg_value(args, "funding-txid");
    let funding_vout = arg_u64(args, "funding-vout") as u32;
    let funding_value = arg_u64(args, "funding-value-sats");
    let mtp = arg_u64(args, "mtp") as u32;
    let recipient_addr = arg_value(args, "recipient");
    let recipient_sats = arg_u64(args, "recipient-sats");
    let change_addr = arg_value(args, "change");
    let change_sats = arg_u64(args, "change-sats");
    let property_id = arg_u64(args, "property-id") as u32;
    let amount = arg_u64(args, "amount");

    if funding_value <= recipient_sats + change_sats {
        fail("funding value must exceed recipient plus change (remainder is the fee)");
    }

    let lock = build_lock();
    let secrets = SecretPool::from_seed(&GATE1_SEED, lock.puzzle.pool_size).expect("keygen");
    let prover = DistanceProver::new(secrets, lock.puzzle).expect("prover");

    let recipient_script = validate_recipient_address(&recipient_addr)
        .unwrap_or_else(|_| fail("recipient address refused by the template validator"));
    let change_script = validate_recipient_address(&change_addr)
        .unwrap_or_else(|_| fail("change address refused by the template validator"));
    let prevout = OutPoint::from_display_hex(&funding_txid, funding_vout)
        .unwrap_or_else(|_| fail("funding txid did not parse as display hex"));

    let template = build_class_c_template(
        &ClassCTemplateArgs {
            lock_prevout: prevout,
            wrapper: lock.wrapper.clone(),
            recipient_script_pubkey: recipient_script,
            recipient_value_sats: recipient_sats,
            omni_payload: simple_send_payload(property_id, amount),
            change: Some((change_script, change_sats)),
        },
        mtp,
    )
    .unwrap_or_else(|_| fail("class C template build failed"));

    let hit = grind_transaction(
        &template,
        0,
        &lock.witness_script,
        funding_value,
        &prover,
        mtp,
        1_000_000,
    )
    .unwrap_or_else(|_| fail("grind exhausted at prototype difficulty"));
    let witness = prover
        .assemble_pairs(&hit.selection)
        .unwrap_or_else(|_| fail("witness assembly failed"));
    let verified = verify_with_script(
        &lock.puzzle,
        &lock.commitments,
        &lock.witness_script,
        &hit.digests,
        &witness,
    )
    .unwrap_or_else(|_| fail("verifier errored on the freshly proved spend"));
    if !verified {
        fail("freshly proved spend did not verify");
    }
    let final_tx = finalize_spend(&hit, &witness, &lock.witness_script)
        .unwrap_or_else(|_| fail("finalize failed"));

    // Differential variants: same tx, mutated opening items only.
    let mut stranger = witness.clone();
    stranger.items[1] = vec![0xAA; 32];
    let mut duplicate = witness.clone();
    duplicate.items[0] = duplicate.items[1].clone();
    let short = SpendWitness {
        items: witness.items[..witness.items.len() - 1].to_vec(),
    };

    let indices: Vec<String> = hit
        .selection
        .catches
        .iter()
        .map(|c| c.pool_index.to_string())
        .collect();

    let mut variants = Obj::default();
    variants.raw(
        "stranger",
        variant_json(&lock, &final_tx, &hit.digests, &stranger, true),
    );
    variants.raw(
        "duplicate",
        variant_json(&lock, &final_tx, &hit.digests, &duplicate, true),
    );
    variants.raw(
        "short",
        variant_json(&lock, &final_tx, &hit.digests, &short, true),
    );

    let mut o = Obj::default();
    o.s("mode", "build-spend");
    o.s("network", "regtest");
    o.s("pqsb_address", &regtest_pqsb_address(&lock.wrapper));
    o.s("funding_txid", &funding_txid);
    o.n("funding_vout", funding_vout);
    o.n("funding_value_sats", funding_value);
    o.n("grind_mtp", mtp);
    o.n("grind_trials", hit.trials);
    o.n("locktime", hit.nonce.locktime);
    o.n("sequence_vin0", hit.nonce.sequence_vin0);
    o.n("mu", hit.selection.mu);
    o.raw(
        "opened_pool_indices",
        format!("[{}]", indices.join(",")),
    );
    o.n("property_id", property_id);
    o.n("omni_amount", amount);
    o.s("spend_txid", &final_tx.txid_hex());
    o.n("spend_vsize", final_tx.vsize());
    o.s("spend_raw_hex", &hex(&final_tx.serialize()));
    o.n("fee_sats", funding_value - recipient_sats - change_sats);
    o.raw(
        "valid",
        variant_json(&lock, &final_tx, &hit.digests, &witness, false),
    );
    o.raw("variants", variants.done());
    emit(o.done());
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("funding-target") => funding_target(),
        Some("build-spend") => build_spend(&args[1..]),
        _ => fail("usage: gate1_regtest funding-target or build-spend (see file header)"),
    }
}
