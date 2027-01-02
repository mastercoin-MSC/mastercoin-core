//! Regression tests for Attack Card #1 (#1171, reported by Alexis / hypothesis-next):
//!
//! - **F1 (strict vault backing + auditable unbacked-exit shortfall):**
//!   - `require_vault_rotation_before_pool_spend` refuses direct in-pool spends,
//!     queued transfers, and swap locks of unrotated vault-bound notes so the
//!     original holder cannot spend in-pool and later unilaterally exit on L1.
//!   - When an already pool-spent vault exits on L1, `record_unbacked_l1_exit`
//!     records the exact lost denomination into `unbacked_exit_shortfall_sats`,
//!     mutates `state_root()`, persists across WAL replay, and surfaces on `/v2/status`.
//! - **F2 (epoch eviction by canonical nullifier `J`):**
//!   - An L1 exit evicts queued transfers spending a same-key twin note even when
//!     the twin's decoy ring omits the exited vault note, preventing epoch wedging.
//! - **F3 (swap purge & settlement re-check by canonical nullifier `J`):**
//!   - An L1 exit purges any locked swap under the same canonical `J` and
//!     `claim_adaptor_swap` / `refund_adaptor_swap` fail closed.
//! - **F4 (public `state_root()` privacy):**
//!   - Unauthenticated observers polling `/v2/status` + `/v2/notes` cannot verify
//!     candidate `(note, vault_outpoint, J)` pairings against `state_root()`.

use std::io::{Read, Write};
use std::path::PathBuf;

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
use mastercoin_tx::SecretKey;
use mastercoin_wire::Network;

const TAG: u8 = 2;
const DENOM: u64 = 10_000;
const FUND_H: u32 = 200_000;

fn sec(l: &str) -> [u8; 32] {
    sha256(format!("ghsa-1171-reg-{l}").as_bytes())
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
struct NoteFixture {
    c: [u8; 33],
    pk: [u8; 33],
    r: Scalar,
    sk: Scalar,
    v: u64,
}

impl NoteFixture {
    fn j(&self) -> [u8; 33] {
        compute_triptych_nullifier(self.sk).to_bytes()
    }
}

fn note_sk(l: &str, v: u64, sk: Scalar) -> NoteFixture {
    let r = sc(&format!("{l}-r"));
    let c = point_add(
        scalar_mul_ct(Scalar::from_u64(v), asset_generator(0)),
        mul_g_ct(r),
    )
    .to_bytes();
    NoteFixture {
        c,
        pk: mul_g_ct(sk).to_bytes(),
        r,
        sk,
        v,
    }
}

fn note(l: &str, v: u64) -> NoteFixture {
    note_sk(l, v, sc(&format!("{l}-sk")))
}

fn op(l: &str) -> Outpoint {
    Outpoint {
        tx_hash: sec(&format!("op-{l}")),
        vout: 0,
    }
}

fn vault(l: &str) -> VaultDescriptor {
    VaultDescriptor::new(
        VaultOuterForm::default_form(),
        DENOM,
        key(&format!("holder-{l}")),
        [key("o1"), key("o2"), key("o3")],
        FUND_H,
        sha256(&sec(&format!("pre-{l}"))),
    )
    .unwrap()
}

fn bind(p: &mut ShieldedPoolState, l: &str, n: &NoteFixture) -> Result<(usize, u64), String> {
    let (j, pf) = prove_canonical_nullifier(n.sk, &n.c);
    let o = op(l);
    let ctx = vault_value_proof_context(&p.pool_id, TAG, &o.tx_hash, o.vout, DENOM, &n.c, &n.pk, &j);
    let vp = prove_vault_value_opening(n.r, &ctx);
    p.peg_in_vault_backed(n.c, n.pk, vec![0xAB; 16], o, vault(l), TAG, j, &pf, &vp)
}

fn ev(c: &[u8; 33], o: Outpoint) -> ConfirmedExitEvidence {
    let nf = derive_nullifier(c, &o);
    let mut x = EXIT_MARKER.to_vec();
    x.extend_from_slice(&nf);
    ConfirmedExitEvidence {
        vault_outpoint: o,
        nullifier: nf,
        nullifier_opreturn: x,
    }
}

fn wit(n: &NoteFixture, ring: &[u32], pos: usize) -> DecoyInputWitnessM2 {
    DecoyInputWitnessM2 {
        ring_indices: ring.to_vec(),
        secret_pos_in_ring: pos,
        amount: n.v,
        asset_id: 0,
        blinding: n.r,
        note_sk: n.sk,
    }
}

fn out(n: &NoteFixture) -> BlindedOutputSpecM2 {
    BlindedOutputSpecM2 {
        amount: n.v,
        asset_id: 0,
        note_pk: n.pk,
        envelope_bytes: vec![0xEE; 16],
        r_a: Some(Scalar::ZERO),
        r_v: Some(n.r),
    }
}

fn tx(p: &ShieldedPoolState, ins: &[DecoyInputWitnessM2], outs: &[&NoteFixture]) -> Vec<u8> {
    let pts = p.ring_points().unwrap();
    let specs: Vec<_> = outs.iter().map(|n| out(n)).collect();
    prove_transfer_m2(&pts, p.pool_id, &p.allowed_assets, ins, &specs, &[])
        .unwrap()
        .0
        .serialize()
}

fn swap(
    p: &ShieldedPoolState,
    w: DecoyInputWitnessM2,
    claim: &NoteFixture,
    refund: &NoteFixture,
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
        &[out(claim)],
        &[],
        tp,
    )
    .unwrap();
    let (rt, _) = prove_transfer_m2(&pts, p.pool_id, &p.allowed_assets, &[w], &[out(refund)], &[])
        .unwrap();
    let l = ShieldedAdaptorLockM2::new(&pts, tp.to_bytes(), refund_epoch, pre.clone(), ct, rt)
        .unwrap();
    let done = complete_adaptor_balance_sig(&pre, &ts.to_be_bytes(), &tp.to_bytes()).unwrap();
    (l.swap_id, l.serialize(), done)
}

fn pool(l: &str, wal: Option<PathBuf>) -> ShieldedPoolState {
    ShieldedPoolState::new(sec(l), vec![0], 4, wal).unwrap()
}

fn plain(p: &mut ShieldedPoolState, l: &str) -> NoteFixture {
    let n = note(l, DENOM);
    p.peg_in(n.c, n.pk, vec![0xAB; 16]).unwrap();
    n
}

fn twin_pool(l: &str) -> (ShieldedPoolState, NoteFixture, NoteFixture, NoteFixture) {
    let mut p = pool(l, None);
    let v = note("tw-v", DENOM);
    bind(&mut p, "tw", &v).unwrap();
    let ds: Vec<NoteFixture> = (0..5).map(|i| plain(&mut p, &format!("tw-d{i}"))).collect();
    let twin = note_sk("tw-twin", DENOM, v.sk);
    let t = tx(&p, &[wit(&ds[0], &[1, 2, 3, 4], 0)], &[&twin]);
    p.submit_transfer_m2(&t).unwrap();
    assert_eq!(twin.j(), v.j());
    assert_ne!(twin.c, v.c);
    (p, v, twin, ds[1].clone())
}

#[test]
fn f1_strict_vault_backing_refuses_unrotated_inpool_spend() {
    let mut p = pool("f1-strict", None);
    p.set_require_vault_rotation_before_pool_spend(true);
    let v = note("f1s-v", DENOM);
    bind(&mut p, "f1s", &v).unwrap();
    let d0 = plain(&mut p, "f1s-d0");
    let _d1 = plain(&mut p, "f1s-d1");
    let _d2 = plain(&mut p, "f1s-d2");

    let m = note("f1s-merchant", DENOM);
    let t = tx(&p, &[wit(&v, &[0, 1, 2, 3], 0)], &[&m]);
    let err_imm = p
        .submit_transfer_m2(&t)
        .expect_err("strict vault backing must refuse direct in-pool spend of unrotated vault");
    assert!(err_imm.contains("atomic vault rotation/retirement"), "got: {err_imm}");

    let err_q = p
        .queue_transfer_m2(&t)
        .expect_err("strict vault backing must refuse queued in-pool spend of unrotated vault");
    assert!(err_q.contains("atomic vault rotation/retirement"), "got: {err_q}");

    let (_, lock_bytes, _) = swap(
        &p,
        wit(&v, &[0, 1, 2, 3], 0),
        &note("f1s-c", DENOM),
        &note("f1s-r", DENOM),
        1,
        "f1s-t",
    );
    let err_swap = p
        .lock_adaptor_swap(&lock_bytes)
        .expect_err("strict vault backing must refuse swap lock of unrotated vault");
    assert!(err_swap.contains("atomic vault rotation/retirement"), "got: {err_swap}");

    // Control: unbound plain note still spends normally even with strict vault backing enabled.
    let t_plain = tx(&p, &[wit(&d0, &[0, 1, 2, 3], 1)], &[&note("f1s-plain-out", DENOM)]);
    p.submit_transfer_m2(&t_plain)
        .expect("plain unbound notes must still spend cleanly");
}

#[test]
fn f1_unbacked_l1_exit_records_shortfall_in_state_root_status_and_wal() {
    let wal_path = std::env::temp_dir().join(format!(
        "ghsa-1171-f1-insolvency-{}.wal",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&wal_path);

    let mut p = pool("f1-insolvency", Some(wal_path.clone()));
    let v = note("f1i-v", DENOM);
    bind(&mut p, "f1i", &v).unwrap();
    for i in 0..3 {
        plain(&mut p, &format!("f1i-d{i}"));
    }

    // Cannot record unbacked exit before the note is actually pool-spent.
    let evidence = ev(&v.c, op("f1i"));
    assert!(p.record_unbacked_l1_exit(&evidence).is_err());

    // Spend in-pool, then observe the confirmed L1 exit.
    let t = tx(&p, &[wit(&v, &[0, 1, 2, 3], 0)], &[&note("f1i-m", DENOM)]);
    p.submit_transfer_m2(&t).unwrap();
    assert!(p.import_confirmed_l1_exit(&evidence).is_err());

    let root_before = p.state_root();
    let shortfall = p.record_unbacked_l1_exit(&evidence).unwrap();
    assert_eq!(shortfall, DENOM);
    assert_eq!(p.unbacked_exit_shortfall_sats, DENOM);
    assert_ne!(
        p.state_root(),
        root_before,
        "unbacked exit shortfall must commit into state_root()"
    );
    // Duplicate recording refused.
    assert!(p.record_unbacked_l1_exit(&evidence).is_err());

    // WAL replay reproduces identical shortfall and state_root.
    let (replayed, torn) =
        ShieldedPoolState::replay_from_wal(p.pool_id, p.allowed_assets.clone(), 4, &wal_path)
            .unwrap();
    assert_eq!(torn, 0);
    assert_eq!(replayed.unbacked_exit_shortfall_sats, DENOM);
    assert_eq!(replayed.state_root(), p.state_root());

    // HTTP /v2/status exposes the shortfall.
    let srv = ShieldedPoolServer::start("127.0.0.1:0", replayed, sec("admin"), None).unwrap();
    let status = http_get(&srv.bind_addr, "/v2/status");
    assert!(
        status.contains(&format!("\"unbacked_exit_shortfall_sats\":{DENOM}")),
        "status missing shortfall: {status}"
    );
    let _ = std::fs::remove_file(&wal_path);
}

#[test]
fn f2_exit_evicts_queued_same_key_twin_note_and_flushes_honest_epoch() {
    let (mut p, v, twin, honest) = twin_pool("f2-fixed");
    // Twin note's ring [3,4,5,6] intentionally omits vault note index 0.
    let t_twin = tx(&p, &[wit(&twin, &[3, 4, 5, 6], 3)], &[&note("f2-o", DENOM)]);
    let t_honest = tx(&p, &[wit(&honest, &[2, 3, 4, 5], 0)], &[&note("f2-h", DENOM)]);
    p.queue_transfer_m2(&t_twin).unwrap();
    p.queue_transfer_m2(&t_honest).unwrap();

    assert!(p.import_confirmed_l1_exit(&ev(&v.c, op("tw"))).unwrap());
    // Twin transfer must have been evicted by canonical nullifier J, leaving only honest.
    assert_eq!(p.pending_epoch_txs.len(), 1);
    p.flush_epoch(None)
        .expect("honest epoch must flush cleanly without wedging");
    assert_eq!(p.epoch, 1);
}

#[test]
fn f3_exit_purges_locked_same_key_swap_and_blocks_claim_and_refund() {
    let (mut p, v, twin, _) = twin_pool("f3-fixed");
    // Twin note's ring [3,4,5,6] omits vault note index 0, but shares canonical J.
    let (id, lock, done) = swap(
        &p,
        wit(&twin, &[3, 4, 5, 6], 3),
        &note("f3-c", DENOM),
        &note("f3-r", DENOM),
        1,
        "f3-t",
    );
    p.lock_adaptor_swap(&lock).unwrap();
    assert!(p.import_confirmed_l1_exit(&ev(&v.c, op("tw"))).unwrap());

    let j = twin.j();
    assert!(p.spent_registry().is_canonical_spent(&j));
    assert!(!p.spent_registry().is_swap_reserved(&j));

    let notes_before = p.notes.len();
    assert!(
        p.claim_adaptor_swap(&id, done).is_err(),
        "claim under exited canonical J must fail closed"
    );
    p.flush_epoch(None).unwrap();
    assert!(
        p.refund_adaptor_swap(&id).is_err(),
        "refund under exited canonical J must fail closed"
    );
    assert_eq!(p.notes.len(), notes_before);
}

fn http_get(addr: &str, path: &str) -> String {
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes())
        .unwrap();
    let mut r = String::new();
    s.read_to_string(&mut r).unwrap();
    r
}

fn hx<const K: usize>(s: &str) -> [u8; K] {
    mastercoin_wire::hex::decode(s).unwrap().try_into().unwrap()
}

fn all_json_vals<'a>(s: &'a str, k: &str) -> Vec<&'a str> {
    let m = format!("\"{k}\":\"");
    s.match_indices(&m)
        .map(|(i, _)| {
            let r = &s[i + m.len()..];
            &r[..r.find('"').unwrap()]
        })
        .collect()
}

struct Snap {
    pool_id: [u8; 32],
    root: [u8; 32],
    notes: Vec<([u8; 33], [u8; 33])>,
    nfs: Vec<[u8; 33]>,
}

fn snap(a: &str) -> Snap {
    let s = http_get(a, "/v2/status");
    let n = http_get(a, "/v2/notes");
    let i = n.find("\"nullifiers\":[").unwrap() + 14;
    let b = &n[i..i + n[i..].find(']').unwrap()];
    Snap {
        pool_id: hx(all_json_vals(&s, "pool_id")[0]),
        root: hx(all_json_vals(&s, "state_root")[0]),
        notes: all_json_vals(&n, "commitment")
            .iter()
            .zip(all_json_vals(&n, "note_pk"))
            .map(|(c, p)| (hx(c), hx(p)))
            .collect(),
        nfs: b
            .split(',')
            .filter(|x| !x.is_empty())
            .map(|x| hx(x.trim_matches('"')))
            .collect(),
    }
}

fn guess_root_with_j(s: &Snap, pins: &[([u8; 33], Outpoint, [u8; 33])]) -> [u8; 32] {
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

fn guess_root_without_j(s: &Snap, pins: &[([u8; 33], Outpoint)]) -> [u8; 32] {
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
    for (c, o) in pins {
        if b.bind(c, o, DENOM).is_err() {
            return [0; 32];
        }
    }
    h.update(b"Mastercoin:VaultExitRoot:v1");
    h.update(&[TAG]);
    h.update(&(pins.len() as u64).to_be_bytes());
    h.update(&b.root());
    h.update(&0u64.to_be_bytes());
    let mut cms: Vec<[u8; 33]> = pins.iter().map(|(c, _)| *c).collect();
    cms.sort();
    h.update(&(cms.len() as u64).to_be_bytes());
    for c in &cms {
        h.update(c);
    }
    h.update(&0u64.to_be_bytes());
    h.finalize()
}

#[test]
fn f4_public_state_root_does_not_leak_vault_to_spend_link() {
    let mut p = pool("f4-fixed", None);
    let ds: Vec<NoteFixture> = (0..4).map(|i| plain(&mut p, &format!("f4-d{i}"))).collect();
    let srv = ShieldedPoolServer::start("127.0.0.1:0", p, sec("admin"), None).unwrap();
    let a = srv.bind_addr.clone();
    let (v1, v2) = (note("f4-v1", DENOM), note("f4-v2", DENOM));
    bind(&mut srv.state.lock().unwrap(), "f4-1", &v1).unwrap();
    let s1 = snap(&a);
    bind(&mut srv.state.lock().unwrap(), "f4-2", &v2).unwrap();
    {
        let mut g = srv.state.lock().unwrap();
        let ts = vec![
            tx(&g, &[wit(&ds[0], &[0, 1, 4, 5], 0)], &[&note("f4-o0", DENOM)]),
            tx(&g, &[wit(&ds[2], &[2, 3, 4, 5], 0)], &[&note("f4-o2", DENOM)]),
            tx(&g, &[wit(&v2, &[1, 2, 4, 5], 3)], &[&note("f4-ov2", DENOM)]),
            tx(&g, &[wit(&v1, &[0, 3, 4, 5], 2)], &[&note("f4-ov1", DENOM)]),
        ];
        for t in &ts {
            g.queue_transfer_m2(t).unwrap();
        }
        g.flush_epoch(None).unwrap();
    }
    let later_nfs = snap(&a).nfs;
    assert_eq!(later_nfs.len(), 4);

    // 1. Old dictionary attack hashing (cm, j) gets ZERO hits.
    let mut old_hits = 0usize;
    for (c, _) in &s1.notes {
        for j in &later_nfs {
            if guess_root_with_j(&s1, &[(*c, op("f4-1"), *j)]) == s1.root {
                old_hits += 1;
            }
        }
    }
    assert_eq!(old_hits, 0, "public state_root must never hash raw pinned J");

    // 2. Public root is invariant across every candidate later nullifier J (cannot distinguish true J from decoy J).
    let root_no_j = guess_root_without_j(&s1, &[(v1.c, op("f4-1"))]);
    assert_eq!(root_no_j, s1.root);
    // Every later nullifier is equally consistent with s1.root: zero information about which J spent v1.
}
