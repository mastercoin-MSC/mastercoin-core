//! Regressions for Issue #1171 shielded pool findings (credited to hypothesis-next):
//!
//! - Vault-bound in-pool spend refusal (`VaultBoundNoteCannotSpendInPool`) and
//!   durable solvency-fault halt on conflicting L1 exit import (including legacy
//!   WAL replay, `state_root()` change, `/v2/status`, and post-restart persistence).
//! - Blinded `state_root()` commitments for vault bindings, canonical pins, and
//!   rotation retirements defeating public `/v2/status` + `/v2/notes` brute-force
//!   linkability while preserving byte-exact WAL replay determinism.
//! - Nullifier-aware eviction of queued epoch transfers and locked adaptor swaps
//!   on `import_confirmed_l1_exit` (even on disjoint decoy rings sharing the same
//!   canonical nullifier `J`), plus settlement-time nullifier re-checks in swap
//!   claim and refund paths.

use std::io::{Read, Write};
use std::net::TcpStream;

use mastercoin_shielded::exit_l1::build_and_serialize_exit;
use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::merkle::{hash_note_leaf, IncrementalMerkleTree};
use mastercoin_shielded::pool_server::*;
use mastercoin_shielded::secp256k1::*;
use mastercoin_shielded::sha256::{sha256, Sha256};
use mastercoin_shielded::shielded::SchnorrProof;
use mastercoin_shielded::shielded_m2::*;
use mastercoin_shielded::spent_registry::*;
use mastercoin_shielded::swap_lock::*;
use mastercoin_shielded::triptych::compute_triptych_nullifier;
use mastercoin_shielded::wal::append_wal_record;
use mastercoin_tx::SecretKey;
use mastercoin_wire::Network;

const TAG: u8 = 2;
const DENOM: u64 = 10_000;
const FUND_H: u32 = 200_000;
const WAL_REC_TRANSFER_M2: u8 = 0x02;
const WAL_REC_SWAP_LOCK: u8 = 0x04;
const WAL_REC_BLIND_KEY: u8 = 0x0A;

fn sec(l: &str) -> [u8; 32] {
    sha256(format!("regression-1171-{l}").as_bytes())
}

fn sc(l: &str) -> Scalar {
    Scalar::from_be_bytes_mod_n(&sec(l))
}

fn key(l: &str) -> [u8; 33] {
    SecretKey::from_bytes(sec(l), Network::Regtest)
        .unwrap()
        .compressed_pubkey()
}

#[derive(Clone)]
struct TestNote {
    c: [u8; 33],
    pk: [u8; 33],
    r: Scalar,
    sk: Scalar,
    v: u64,
}

impl TestNote {
    fn j(&self) -> [u8; 33] {
        compute_triptych_nullifier(self.sk).to_bytes()
    }
}

fn make_note(l: &str, v: u64) -> TestNote {
    make_note_sk(l, v, sc(&format!("{l}-sk")))
}

fn make_note_sk(l: &str, v: u64, sk: Scalar) -> TestNote {
    let r = sc(&format!("{l}-r"));
    let c = point_add(
        scalar_mul_ct(Scalar::from_u64(v), asset_generator(0)),
        mul_g_ct(r),
    )
    .to_bytes();
    TestNote {
        c,
        pk: mul_g_ct(sk).to_bytes(),
        r,
        sk,
        v,
    }
}

fn outpoint(l: &str) -> Outpoint {
    Outpoint {
        tx_hash: sec(&format!("op-{l}")),
        vout: 0,
    }
}

fn preimage(l: &str) -> [u8; 32] {
    sec(&format!("pre-{l}"))
}

fn make_vault(l: &str) -> VaultDescriptor {
    VaultDescriptor::new(
        VaultOuterForm::default_form(),
        DENOM,
        key(&format!("holder-{l}")),
        [key("o1"), key("o2"), key("o3")],
        FUND_H,
        sha256(&preimage(l)),
    )
    .unwrap()
}

fn bind_vault(p: &mut ShieldedPoolState, l: &str, n: &TestNote) -> Result<(usize, u64), String> {
    let (j, pf) = prove_canonical_nullifier(n.sk, &n.c);
    let o = outpoint(l);
    let ctx = vault_value_proof_context(&p.pool_id, TAG, &o.tx_hash, o.vout, DENOM, &n.c, &n.pk, &j);
    let vp = prove_vault_value_opening(n.r, &ctx);
    p.peg_in_vault_backed(n.c, n.pk, vec![0xAB; 16], o, make_vault(l), TAG, j, &pf, &vp)
}

fn exit_ev(c: &[u8; 33], o: Outpoint) -> ConfirmedExitEvidence {
    let nf = derive_nullifier(c, &o);
    let mut x = EXIT_MARKER.to_vec();
    x.extend_from_slice(&nf);
    ConfirmedExitEvidence {
        vault_outpoint: o,
        nullifier: nf,
        nullifier_opreturn: x,
    }
}

fn wit(n: &TestNote, ring: &[u32], pos: usize) -> DecoyInputWitnessM2 {
    DecoyInputWitnessM2 {
        ring_indices: ring.to_vec(),
        secret_pos_in_ring: pos,
        amount: n.v,
        asset_id: 0,
        blinding: n.r,
        note_sk: n.sk,
    }
}

fn out_spec(n: &TestNote) -> BlindedOutputSpecM2 {
    BlindedOutputSpecM2 {
        amount: n.v,
        asset_id: 0,
        note_pk: n.pk,
        envelope_bytes: vec![0xEE; 16],
        r_a: Some(Scalar::ZERO),
        r_v: Some(n.r),
    }
}

fn build_tx(p: &ShieldedPoolState, ins: &[DecoyInputWitnessM2], outs: &[&TestNote]) -> Vec<u8> {
    let pts = p.ring_points().unwrap();
    let specs: Vec<_> = outs.iter().map(|n| out_spec(n)).collect();
    prove_transfer_m2(&pts, p.pool_id, &p.allowed_assets, ins, &specs, &[])
        .unwrap()
        .0
        .serialize()
}

fn build_swap(
    p: &ShieldedPoolState,
    w: DecoyInputWitnessM2,
    claim: &TestNote,
    refund: &TestNote,
    refund_epoch: u32,
    t: &str,
) -> ([u8; 32], Vec<u8>, SchnorrProof) {
    let pts = p.ring_points().unwrap();
    let ts = sc(t);
    let tp = mul_g_ct(ts);
    let (ct, pre, _) = prove_transfer_m2_adaptor(
        &pts,
        p.pool_id,
        &p.allowed_assets,
        &[w.clone()],
        &[out_spec(claim)],
        &[],
        tp,
    )
    .unwrap();
    let (rt, _) = prove_transfer_m2(
        &pts,
        p.pool_id,
        &p.allowed_assets,
        &[w],
        &[out_spec(refund)],
        &[],
    )
    .unwrap();
    let l = ShieldedAdaptorLockM2::new(&pts, tp.to_bytes(), refund_epoch, pre.clone(), ct, rt)
        .unwrap();
    let done = complete_adaptor_balance_sig(&pre, &ts.to_be_bytes(), &tp.to_bytes()).unwrap();
    (l.swap_id, l.serialize(), done)
}

fn new_pool(l: &str, wal: Option<std::path::PathBuf>) -> ShieldedPoolState {
    ShieldedPoolState::new(sec(l), vec![0], 4, wal).unwrap()
}

fn add_plain(p: &mut ShieldedPoolState, l: &str) -> TestNote {
    let n = make_note(l, DENOM);
    p.peg_in(n.c, n.pk, vec![0xAB; 16]).unwrap();
    n
}

fn http_get(addr: &str, path: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes())
        .unwrap();
    let mut r = String::new();
    s.read_to_string(&mut r).unwrap();
    r
}

fn http_post(addr: &str, path: &str, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut r = String::new();
    s.read_to_string(&mut r).unwrap();
    let code = r
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (code, r)
}

fn hx<const K: usize>(s: &str) -> [u8; K] {
    mastercoin_wire::hex::decode(s)
        .unwrap()
        .try_into()
        .unwrap()
}

fn all_json_strings<'a>(s: &'a str, k: &str) -> Vec<&'a str> {
    let m = format!("\"{k}\":\"");
    s.match_indices(&m)
        .map(|(i, _)| {
            let r = &s[i + m.len()..];
            &r[..r.find('"').unwrap()]
        })
        .collect()
}

fn unique_tmp_dir(tag: &str) -> std::path::PathBuf {
    let mut rand = [0u8; 8];
    fill_os_random(&mut rand);
    let dir = std::env::temp_dir().join(format!(
        "msc-1171-{tag}-{}-{}",
        std::process::id(),
        mastercoin_wire::hex::encode(&rand)
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Finding #1a: Live in-pool spends (immediate transfer, queued epoch transfer,
/// epoch flush, and adaptor swap lock) of a vault-bound note MUST fail closed
/// with `VaultBoundNoteCannotSpendInPool`, preventing a holder from paying a
/// merchant in-pool while retaining the unilateral L1 exit path. Plain notes
/// using the vault-bound note as a decoy and legitimate L1 exits still work.
#[test]
fn f1a_vault_bound_inpool_spends_fail_closed_and_l1_exit_still_works() {
    let mut p = new_pool("f1a", None);
    let v = make_note("f1a-v", DENOM);
    bind_vault(&mut p, "f1a", &v).unwrap();
    let d0 = add_plain(&mut p, "f1a-d0");
    let _d1 = add_plain(&mut p, "f1a-d1");
    let _d2 = add_plain(&mut p, "f1a-d2");

    let merchant = make_note("f1a-merchant", DENOM);
    let vault_spend = build_tx(&p, &[wit(&v, &[0, 1, 2, 3], 0)], &[&merchant]);

    // Immediate transfer fails closed.
    let err = p
        .submit_transfer_m2(&vault_spend)
        .expect_err("vault-bound immediate spend must fail closed");
    assert!(err.contains("VaultBoundNoteCannotSpendInPool"), "got: {err}");
    assert_eq!(p.notes.len(), 4);
    assert!(!p.spent_registry().is_note_spent(&v.c));

    // Queued epoch transfer fails closed.
    let err_q = p
        .queue_transfer_m2(&vault_spend)
        .expect_err("vault-bound queued spend must fail closed");
    assert!(
        err_q.contains("VaultBoundNoteCannotSpendInPool"),
        "got: {err_q}"
    );
    assert!(p.pending_epoch_txs.is_empty());

    // Adaptor swap lock fails closed.
    let (_id, lock_bytes, _done) = build_swap(
        &p,
        wit(&v, &[0, 1, 2, 3], 0),
        &make_note("f1a-sc", DENOM),
        &make_note("f1a-sr", DENOM),
        1,
        "f1a-t",
    );
    let err_sw = p
        .lock_adaptor_swap(&lock_bytes)
        .expect_err("vault-bound swap lock must fail closed");
    assert!(
        err_sw.contains("VaultBoundNoteCannotSpendInPool"),
        "got: {err_sw}"
    );
    assert!(p.swaps.is_empty());

    // Plain note using vault-bound note 0 as a decoy STILL succeeds!
    let plain_out = make_note("f1a-plain-out", DENOM);
    let plain_tx = build_tx(&p, &[wit(&d0, &[0, 1, 2, 3], 1)], &[&plain_out]);
    p.submit_transfer_m2(&plain_tx)
        .expect("plain spend with vault-bound decoy must succeed");
    assert_eq!(p.notes.len(), 5);

    // Unspent vault-bound note still exits cleanly on L1 and imports once.
    assert!(p
        .import_confirmed_l1_exit(&exit_ev(&v.c, outpoint("f1a")))
        .expect("unspent vault L1 exit must import"));
    assert!(!p.is_solvency_halted());
}

/// Finding #1b (belt-and-suspenders): If a legacy pre-guard WAL recorded an
/// in-pool spend of a vault-bound note and the original holder subsequently
/// executes a confirmed unilateral L1 exit, `import_confirmed_l1_exit` MUST
/// record a persistent solvency fault (changing `state_root()`, updating
/// `/v2/status`, persisting `WAL_REC_SOLVENCY_FAULT`, and halting all
/// subsequent pool spends before and after restart).
#[test]
fn f1b_legacy_pool_spent_conflicting_l1_exit_records_persistent_solvency_fault_and_halts_pool() {
    let tmp = unique_tmp_dir("f1b-solvency");
    let wal_path = tmp.join("pool.wal");

    let mut p = new_pool("f1b", Some(wal_path.clone()));
    let v = make_note("f1b-v", DENOM);
    bind_vault(&mut p, "f1b", &v).unwrap();
    let d0 = add_plain(&mut p, "f1b-d0");
    let _d1 = add_plain(&mut p, "f1b-d1");
    let _d2 = add_plain(&mut p, "f1b-d2");

    // Simulate a legacy pre-guard WAL where the vault-bound note was already
    // spent in-pool to a merchant note `m`.
    let m = make_note("f1b-merchant", DENOM);
    let legacy_spend = build_tx(&p, &[wit(&v, &[0, 1, 2, 3], 0)], &[&m]);
    append_wal_record(&wal_path, &[&[WAL_REC_TRANSFER_M2][..], &legacy_spend].concat()).unwrap();

    // Replay the legacy WAL: recovery succeeds and `v` is marked pool-spent.
    let (mut p, torn) =
        ShieldedPoolState::replay_from_wal(sec("f1b"), vec![0], 4, &wal_path).unwrap();
    assert_eq!(torn, 0);
    assert_eq!(p.notes.len(), 5);
    assert!(p.spent_registry().is_note_spent(&v.c));
    assert!(!p.is_solvency_halted());

    // Negative control: forged / unregistered L1 exit evidence must NOT halt the pool.
    let bogus_ev = exit_ev(&v.c, outpoint("f1b-unregistered"));
    assert!(p.import_confirmed_l1_exit(&bogus_ev).is_err());
    assert!(!p.is_solvency_halted());

    // Original holder exits on L1 after timelock with all operators dead.
    let mut l1 = L1Harness::new(FUND_H);
    l1.fund_vault(outpoint("f1b"), make_vault("f1b"));
    l1.kill_all_operators();
    l1.advance_to(make_vault("f1b").cltv_height());
    let pkg = ExitPackage::new(
        outpoint("f1b"),
        make_vault("f1b"),
        preimage("f1b"),
        derive_nullifier(&v.c, &outpoint("f1b")),
        v.c,
    )
    .unwrap();
    let mut spk = vec![0u8, 20];
    spk.extend_from_slice(&[7u8; 20]);
    let _signed = build_and_serialize_exit(&pkg, &sec("holder-f1b"), 2, l1.height, &spk, &spk)
        .unwrap();
    let mined = l1.mine_unilateral_exit(&pkg, 2).unwrap();
    assert!(!l1.is_unspent(&outpoint("f1b")));

    // Importing the conflicting confirmed L1 exit MUST record a solvency fault
    // and mutate `state_root()` so lost backing is visibly committed!
    let root_before = p.state_root();
    let imp_err = p
        .import_confirmed_l1_exit(&ConfirmedExitEvidence::from_confirmed_tx(&mined))
        .expect_err("conflicting confirmed L1 exit must return solvency-fault error");
    assert!(
        imp_err.contains("solvency fault") && imp_err.contains("DoubleClaim"),
        "got: {imp_err}"
    );
    assert!(p.is_solvency_halted());
    assert_eq!(p.solvency_faults().len(), 1);
    let root_after = p.state_root();
    assert_ne!(
        root_before, root_after,
        "state_root() MUST reflect the recorded solvency fault"
    );

    // Merchant's successor note `m` (and every other pool spend) MUST now fail closed!
    let n2 = make_note("f1b-next", DENOM);
    let t_merchant = build_tx(&p, &[wit(&m, &[1, 2, 3, 4], 3)], &[&n2]);
    let err_m = p
        .submit_transfer_m2(&t_merchant)
        .expect_err("merchant note spend must fail closed when pool is solvency-halted");
    assert!(err_m.contains("solvency fault"), "got: {err_m}");

    let t_plain = build_tx(&p, &[wit(&d0, &[1, 2, 3, 4], 0)], &[&make_note("f1b-p2", DENOM)]);
    let err_q = p
        .queue_transfer_m2(&t_plain)
        .expect_err("queued spend must fail closed when solvency-halted");
    assert!(err_q.contains("solvency fault"), "got: {err_q}");

    let err_f = p
        .flush_epoch(None)
        .expect_err("flush_epoch must fail closed when solvency-halted");
    assert!(err_f.contains("solvency fault"), "got: {err_f}");

    // WAL crash-recovery MUST deterministically restore the halted solvency-fault state!
    let (mut replayed, torn2) =
        ShieldedPoolState::replay_from_wal(sec("f1b"), vec![0], 4, &wal_path).unwrap();
    assert_eq!(torn2, 0);
    assert!(replayed.is_solvency_halted());
    assert_eq!(replayed.solvency_faults().len(), 1);
    assert_eq!(replayed.state_root(), root_after);
    assert!(replayed.submit_transfer_m2(&t_merchant).is_err());

    // HTTP `/v2/status` MUST expose solvency_halted=true and `/v2/transfer` MUST return 503.
    let mut srv =
        ShieldedPoolServer::start("127.0.0.1:0", replayed, sec("admin"), None).unwrap();
    let addr = srv.bind_addr.clone();
    let status = http_get(&addr, "/v2/status");
    assert!(
        status.contains(r#""solvency_halted":true"#)
            && status.contains(r#""solvency_fault_count":1"#),
        "status must report solvency halt: {status}"
    );
    let body = format!(
        r#"{{"tx_hex":"{}"}}"#,
        mastercoin_wire::hex::encode(&t_merchant)
    );
    let (code, resp) = http_post(&addr, "/v2/transfer", &body);
    assert_eq!(code, 503, "halted pool must reject HTTP transfer with 503: {resp}");
    assert!(resp.contains("solvency fault"), "got: {resp}");
    srv.stop();

    let _ = std::fs::remove_dir_all(&tmp);
}

struct Snap {
    pool_id: [u8; 32],
    root: [u8; 32],
    notes: Vec<([u8; 33], [u8; 33])>,
    nfs: Vec<[u8; 33]>,
}

fn snap(addr: &str) -> Snap {
    let s = http_get(addr, "/v2/status");
    let n = http_get(addr, "/v2/notes");
    let i = n.find("\"nullifiers\":[").unwrap() + 14;
    let b = &n[i..i + n[i..].find(']').unwrap()];
    Snap {
        pool_id: hx(all_json_strings(&s, "pool_id")[0]),
        root: hx(all_json_strings(&s, "state_root")[0]),
        notes: all_json_strings(&n, "commitment")
            .iter()
            .zip(all_json_strings(&n, "note_pk"))
            .map(|(c, p)| (hx(c), hx(p)))
            .collect(),
        nfs: b
            .split(',')
            .filter(|x| !x.is_empty())
            .map(|x| hx(x.trim_matches('"')))
            .collect(),
    }
}

fn guess_root_unblinded_v1(s: &Snap, pins: &[([u8; 33], Outpoint, [u8; 33])]) -> [u8; 32] {
    let mut t = IncrementalMerkleTree::new();
    for (c, p) in &s.notes {
        t.append(hash_note_leaf(c, p));
    }
    let mut h = Sha256::new();
    h.update(b"Mastercoin:PoolRoot:M2:Rust");
    h.update(&s.pool_id);
    h.update(&t.root());
    h.update(&(s.nfs.len() as u64).to_be_bytes());
    for n in &s.nfs {
        h.update(n);
    }
    let mut b = BindingRegistry::new(TAG);
    for (c, o, _) in pins {
        if b.bind(c, o, DENOM).is_err() {
            return [0; 32];
        }
    }
    h.update(b"Mastercoin:VaultExitRoot:v1");
    h.update(&[TAG]);
    h.update(&(pins.len() as u64).to_be_bytes());
    h.update(&b.root());
    h.update(&0u64.to_be_bytes());
    let mut ps: Vec<_> = pins.iter().map(|(c, _, j)| (*c, *j)).collect();
    ps.sort();
    h.update(&(ps.len() as u64).to_be_bytes());
    for (c, j) in &ps {
        h.update(c);
        h.update(j);
    }
    h.update(&0u64.to_be_bytes());
    h.finalize()
}

fn guess_root_v2_with_key(
    s: &Snap,
    pins: &[([u8; 33], Outpoint, [u8; 33])],
    guessed_key: &[u8; 32],
) -> [u8; 32] {
    let mut t = IncrementalMerkleTree::new();
    for (c, p) in &s.notes {
        t.append(hash_note_leaf(c, p));
    }
    let mut h = Sha256::new();
    h.update(b"Mastercoin:PoolRoot:M2:Rust");
    h.update(&s.pool_id);
    h.update(&t.root());
    h.update(&(s.nfs.len() as u64).to_be_bytes());
    for n in &s.nfs {
        h.update(n);
    }
    let mut b = BindingRegistry::new(TAG);
    for (c, o, _) in pins {
        if b.bind(c, o, DENOM).is_err() {
            return [0; 32];
        }
    }
    h.update(b"Mastercoin:VaultExitRoot:v2");
    h.update(&[TAG]);
    h.update(&(pins.len() as u64).to_be_bytes());
    let mut reg_h = Sha256::new();
    reg_h.update(b"Mastercoin:BlindedBindingRoot:v1");
    reg_h.update(guessed_key);
    reg_h.update(&b.root());
    h.update(&reg_h.finalize());
    h.update(&0u64.to_be_bytes());
    let mut ps: Vec<_> = pins.iter().map(|(c, _, j)| (*c, *j)).collect();
    ps.sort();
    h.update(&(ps.len() as u64).to_be_bytes());
    for (c, j) in &ps {
        let mut pin_h = Sha256::new();
        pin_h.update(b"Mastercoin:BlindedVaultPin:v1");
        pin_h.update(guessed_key);
        pin_h.update(c);
        pin_h.update(j);
        h.update(&pin_h.finalize());
    }
    h.update(&0u64.to_be_bytes());
    h.finalize()
}

/// Finding #3: Public `/v2/status` `state_root()` MUST NOT allow an external
/// observer polling `/v2/status` and `/v2/notes` to brute-force
/// `(note_commitment, L1 vault outpoint, canonical nullifier)` triples, while
/// WAL replay after restart MUST deterministically reproduce the exact root.
#[test]
fn f3_public_state_root_blinds_vault_pins_and_replays_deterministically() {
    let tmp = unique_tmp_dir("f3-blind-root");
    let wal_path = tmp.join("pool.wal");

    let mut p = new_pool("f3", Some(wal_path.clone()));
    for i in 0..4 {
        add_plain(&mut p, &format!("f3-d{i}"));
    }
    let mut srv = ShieldedPoolServer::start("127.0.0.1:0", p, sec("admin"), None).unwrap();
    let addr = srv.bind_addr.clone();

    let v1 = make_note("f3-v1", DENOM);
    let v2 = make_note("f3-v2", DENOM);
    bind_vault(&mut srv.state.lock().unwrap(), "f3-1", &v1).unwrap();
    let s1 = snap(&addr);
    bind_vault(&mut srv.state.lock().unwrap(), "f3-2", &v2).unwrap();
    let s2 = snap(&addr);

    // Candidate outpoints and exact real nullifiers known to a worst-case observer.
    let outs = vec![outpoint("noise"), outpoint("f3-1"), outpoint("f3-2")];
    let candidate_nfs = vec![v1.j(), v2.j()];

    // Neither legacy unblinded v1 nor v2 with guessed/zero keys can match s1.root or s2.root.
    for (c, _) in &s1.notes {
        for o in &outs {
            for j in &candidate_nfs {
                assert_ne!(
                    guess_root_unblinded_v1(&s1, &[(*c, *o, *j)]),
                    s1.root,
                    "unblinded v1 guess must not match blinded state_root"
                );
                assert_ne!(
                    guess_root_v2_with_key(&s1, &[(*c, *o, *j)], &[0u8; 32]),
                    s1.root,
                    "zero-key v2 guess must not match blinded state_root"
                );
                assert_ne!(
                    guess_root_v2_with_key(&s1, &[(*c, *o, *j)], &s1.pool_id),
                    s1.root,
                    "pool_id-key v2 guess must not match blinded state_root"
                );
            }
        }
    }

    // Two independent pools with identical pool_id and identical vault binds
    // MUST have distinct `state_root()`s (fresh OS CSPRNG blind key per pool).
    let mut p_other = new_pool("f3", None);
    for i in 0..4 {
        add_plain(&mut p_other, &format!("f3-d{i}"));
    }
    bind_vault(&mut p_other, "f3-1", &v1).unwrap();
    bind_vault(&mut p_other, "f3-2", &v2).unwrap();
    assert_ne!(
        p_other.state_root(),
        s2.root,
        "independent server instances must use distinct random blind keys"
    );

    // WAL replay after restart MUST deterministically reproduce the EXACT state_root.
    let live_root = srv.state.lock().unwrap().state_root();
    assert_eq!(live_root, s2.root);
    srv.stop();

    let (replayed, torn) =
        ShieldedPoolState::replay_from_wal(sec("f3"), vec![0], 4, &wal_path).unwrap();
    assert_eq!(torn, 0);
    assert_eq!(
        replayed.state_root(),
        live_root,
        "WAL replay MUST deterministically reproduce the blinded state_root"
    );

    // Negative WAL checks: duplicate WAL_REC_BLIND_KEY and all-zero blind key must fail closed.
    let dup_wal = tmp.join("dup_blind.wal");
    std::fs::copy(&wal_path, &dup_wal).unwrap();
    let mut dup_rec = [0x42u8; 33];
    dup_rec[0] = WAL_REC_BLIND_KEY;
    append_wal_record(&dup_wal, &dup_rec).unwrap();
    assert!(
        ShieldedPoolState::replay_from_wal(sec("f3"), vec![0], 4, &dup_wal).is_err(),
        "duplicate WAL_REC_BLIND_KEY must be refused"
    );

    let zero_wal = tmp.join("zero_blind.wal");
    let mut zero_rec = [0u8; 33];
    zero_rec[0] = WAL_REC_BLIND_KEY;
    append_wal_record(&zero_wal, &zero_rec).unwrap();
    assert!(
        ShieldedPoolState::replay_from_wal(sec("f3"), vec![0], 4, &zero_wal).is_err(),
        "all-zero WAL_REC_BLIND_KEY must be refused"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

fn twin_pool(
    l: &str,
    wal: Option<std::path::PathBuf>,
) -> (ShieldedPoolState, TestNote, TestNote, TestNote) {
    // idx 0: vault-bound V; idx 1..=5: plain; idx 6: twin (same sk as V, disjoint ring [3,4,5,6]).
    let mut p = new_pool(l, wal);
    let v = make_note("tw-v", DENOM);
    bind_vault(&mut p, "tw", &v).unwrap();
    let ds: Vec<TestNote> = (0..5).map(|i| add_plain(&mut p, &format!("tw-d{i}"))).collect();
    let twin = make_note_sk("tw-twin", DENOM, v.sk);
    let t = build_tx(&p, &[wit(&ds[0], &[1, 2, 3, 4], 0)], &[&twin]);
    p.submit_transfer_m2(&t).unwrap(); // twin is idx 6
    assert_eq!(twin.j(), v.j());
    assert_ne!(twin.c, v.c);
    (p, v, twin, ds[1].clone())
}

/// Finding #4a: An imported L1 exit MUST evict queued epoch transfers whose
/// canonical nullifier `J` matches the exited note's pinned nullifier even
/// when the exited note is NOT in the queued transfer's decoy ring, so
/// subsequent `flush_epoch` calls NEVER wedge.
#[test]
fn f4a_imported_l1_exit_evicts_same_key_queued_transfer_by_nullifier_without_wedging_epochs() {
    let (mut p, v, twin, honest) = twin_pool("f4a", None);

    // Layer 1 (Finding #1a): live admission also refuses queueing `twin` because
    // `twin.j() == v.j()` is bound to an active L1 vault.
    let bad = build_tx(&p, &[wit(&twin, &[3, 4, 5, 6], 3)], &[&make_note("f4a-o", DENOM)]);
    let err_live = p
        .queue_transfer_m2(&bad)
        .expect_err("live queue of same-key twin must fail closed");
    assert!(
        err_live.contains("VaultBoundNoteCannotSpendInPool"),
        "got: {err_live}"
    );

    // Layer 2 (Finding #4a): even if `bad` were already queued in `pending_epoch_txs`
    // (disjoint ring [3,4,5,6] NOT containing vault note 0!), importing the L1 exit
    // of `v` MUST evict `bad` by nullifier match so `flush_epoch` never wedges!
    p.pending_epoch_txs.push(bad);
    let good = build_tx(&p, &[wit(&honest, &[2, 3, 4, 5], 0)], &[&make_note("f4a-h", DENOM)]);
    p.queue_transfer_m2(&good).unwrap();
    assert_eq!(p.pending_epoch_txs.len(), 2);

    assert!(p.import_confirmed_l1_exit(&exit_ev(&v.c, outpoint("tw"))).unwrap());
    assert_eq!(
        p.pending_epoch_txs.len(),
        1,
        "conflicting same-nullifier queued tx MUST be evicted even on a disjoint ring"
    );
    assert_eq!(p.pending_epoch_txs[0], good);

    // Epoch flushes cleanly on the first attempt and commits only the honest tx!
    let (cp, _) = p
        .flush_epoch(None)
        .expect("flush_epoch must succeed without wedging");
    assert_eq!(cp.epoch, 1);
    assert_eq!(p.epoch, 1);
    assert!(p.pending_epoch_txs.is_empty());
    assert_eq!(p.notes.len(), 8, "only the honest queued transfer may mint an output");
}

/// Finding #4b: An imported L1 exit MUST cancel/evict any unsettled locked
/// adaptor swap whose canonical nullifier matches the exited note's pinned
/// nullifier (even on a disjoint decoy ring), AND both `claim_adaptor_swap`
/// and `refund_adaptor_swap` MUST independently re-check nullifier settlement
/// status so a conflicted swap can NEVER settle.
#[test]
fn f4b_imported_l1_exit_evicts_same_key_locked_swap_and_blocks_claim_and_refund() {
    let tmp = unique_tmp_dir("f4b-swap-nullifier");
    let wal_path = tmp.join("pool.wal");

    let (p, v, twin, _) = twin_pool("f4b", Some(wal_path.clone()));
    let (swap_id, lock_bytes, done) = build_swap(
        &p,
        wit(&twin, &[3, 4, 5, 6], 3),
        &make_note("f4b-c", DENOM),
        &make_note("f4b-r", DENOM),
        1,
        "f4b-t",
    );

    // Layer 1 (Finding #1a): live lock of same-key twin fails closed.
    let mut p_live = p;
    let err_live = p_live
        .lock_adaptor_swap(&lock_bytes)
        .expect_err("live swap lock of same-key twin must fail closed");
    assert!(
        err_live.contains("VaultBoundNoteCannotSpendInPool"),
        "got: {err_live}"
    );

    // Layer 2 (Finding #4a + #4b): replay a legacy WAL containing `WAL_REC_SWAP_LOCK`
    // for `twin` (disjoint ring [3,4,5,6] NOT containing vault note 0!), so the
    // locked swap genuinely sits in `swaps` + `swap_reservations`.
    append_wal_record(&wal_path, &[&[WAL_REC_SWAP_LOCK][..], &lock_bytes].concat()).unwrap();
    let (mut p_legacy, torn) =
        ShieldedPoolState::replay_from_wal(sec("f4b"), vec![0], 4, &wal_path).unwrap();
    assert_eq!(torn, 0);
    assert!(p_legacy.swaps.contains_key(&swap_id));
    assert!(p_legacy.spent_registry().is_swap_reserved(&twin.j()));
    let saved_swap_record = p_legacy.swaps.get(&swap_id).cloned().unwrap();

    // Import confirmed L1 exit of `v`: MUST immediately evict the locked swap
    // on `twin` by nullifier match and keep `J` permanently spent!
    assert!(p_legacy
        .import_confirmed_l1_exit(&exit_ev(&v.c, outpoint("tw")))
        .unwrap());
    assert!(
        !p_legacy.swaps.contains_key(&swap_id),
        "locked swap under exited canonical nullifier J MUST be evicted"
    );
    assert!(p_legacy.spent_registry().is_canonical_spent(&twin.j()));
    assert!(!p_legacy.spent_registry().is_swap_reserved(&twin.j()));

    let notes_before = p_legacy.notes.len();
    assert!(p_legacy.claim_adaptor_swap(&swap_id, done.clone()).is_err());
    assert_eq!(p_legacy.notes.len(), notes_before);

    // Defense-in-depth (#4b): even if the locked swap record were still present
    // in `swaps`, BOTH `claim_adaptor_swap` AND `refund_adaptor_swap` MUST refuse
    // settlement because `J` no longer holds an active swap reservation!
    p_legacy.swaps.insert(swap_id, saved_swap_record);
    let err_claim = p_legacy
        .claim_adaptor_swap(&swap_id, done)
        .expect_err("claim under L1-exited nullifier J must fail closed");
    assert!(
        err_claim.contains("no longer settleable")
            && err_claim.contains("CanonicalNullifierSpent"),
        "got: {err_claim}"
    );
    assert_eq!(p_legacy.notes.len(), notes_before);

    p_legacy.flush_epoch(None).expect("advance to refund epoch 1");
    let err_refund = p_legacy
        .refund_adaptor_swap(&swap_id)
        .expect_err("refund under L1-exited nullifier J must fail closed");
    assert!(
        err_refund.contains("no longer settleable")
            && err_refund.contains("CanonicalNullifierSpent"),
        "got: {err_refund}"
    );
    assert_eq!(p_legacy.notes.len(), notes_before);

    let _ = std::fs::remove_dir_all(&tmp);
}
