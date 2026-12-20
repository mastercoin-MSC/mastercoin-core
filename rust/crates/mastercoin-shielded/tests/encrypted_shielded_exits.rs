//! Encrypted shielded exits: acceptance + adversarial attack tests.
//!
//! Acceptance mapping (job 20261216-1044):
//! - (a) the exit payload is not recoverable from bridge state (or from the
//!   serialized transfer an operator stores) without the recipient key;
//! - (b) round-trip: the exiting user decrypts locally, reveals the
//!   commitment opening, and the bridge pays exactly once;
//! - (c) malformed or tampered ciphertext/commitments/claims fail closed.
//!
//! Residual cleartext metadata under test here by design: `asset_id` and
//! `amount` (Pedersen balance + turnstile accounting need them) plus
//! `release_after_epoch` scheduling. Destinations must never appear.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use mastercoin_shielded::l1_bridge::{L1BridgeWatcher, OmniRpcClient, PendingPegout};
use mastercoin_shielded::pq_kem::derive_hybrid_pq_keypair;
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::shielded_m2::ShieldedTransferM2;
use mastercoin_shielded::shielded_v2::{
    decrypt_shielded_exit, validate_exit_address, validate_exit_envelope_structure,
    verify_exit_claim,
};
use mastercoin_shielded::wallet_daemon::ShieldedWallet;
use mastercoin_wire::hex;

const EXIT_ADDR: &str = "tb1q7sj3caun2p8nk7snhxmstu5ppqntnryd42tkts";

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

fn unique_state_path(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "mc-encrypted-exit-{tag}-{}-{nanos}.json",
        std::process::id()
    ))
}

/// Minimal mock `omnicored` recording every request body; answers
/// `omni_send`/`sendtoaddress` with a fixed txid.
struct MockOmni {
    endpoint: String,
    calls: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockOmni {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        listener.set_nonblocking(true).unwrap();
        let calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let calls_bg = calls.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).unwrap_or(0);
                        calls_bg
                            .lock()
                            .unwrap()
                            .push(String::from_utf8_lossy(&buf[..n]).to_string());
                        let body = r#"{"result":"tx_encrypted_pegout","error":null,"id":"mc-bridge"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            endpoint,
            calls,
            stop,
            handle: Some(handle),
        }
    }

    fn send_count(&self) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.contains("omni_send") || c.contains("sendtoaddress"))
            .count()
    }
}

impl Drop for MockOmni {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ---------------------------------------------------------------------------
// (a) Opacity: no destination recovery without the recipient key
// ---------------------------------------------------------------------------

#[test]
fn exit_payload_opaque_in_bridge_state_and_undecryptable_without_recipient_key() {
    let pool_id = sha256(b"encrypted-exit-pool-a");
    let user = ShieldedWallet::from_seed(&sha256(b"exiting-user-a"), "127.0.0.1:1");
    let attacker = ShieldedWallet::from_seed(&sha256(b"attacker-a"), "127.0.0.1:1");

    let exit = user
        .build_encrypted_exit(&pool_id, 1, 40_000_000, EXIT_ADDR)
        .unwrap();

    // The envelope and commitment bytes contain no plaintext destination,
    // and re-encrypting the same exit yields fresh commitment/envelope
    // bytes (random blinding + ephemeral keys), so exits are unlinkable
    // by destination even for identical (asset, amount, address) triples.
    assert!(!contains_subslice(&exit.exit_envelope, EXIT_ADDR.as_bytes()));
    assert!(!contains_subslice(&exit.exit_commitment, EXIT_ADDR.as_bytes()));
    let exit2 = user
        .build_encrypted_exit(&pool_id, 1, 40_000_000, EXIT_ADDR)
        .unwrap();
    assert_ne!(exit.exit_commitment, exit2.exit_commitment);
    assert_ne!(exit.exit_envelope, exit2.exit_envelope);

    // Only the exiting user's keys decrypt; an attacker keypair (and the
    // bridge, which holds no key at all) gets nothing.
    assert!(user.decrypt_encrypted_exit(&pool_id, &exit).is_some());
    assert!(attacker.decrypt_encrypted_exit(&pool_id, &exit).is_none());
    let attacker_kp = derive_hybrid_pq_keypair(&sha256(b"attacker-raw-kp"));
    assert!(decrypt_shielded_exit(&attacker_kp, &pool_id, &exit).is_none());

    // Persisted bridge state: destination absent in raw and hex form,
    // while the justified cleartext metadata (asset, amount) is present.
    let mock = MockOmni::start();
    let state_file = unique_state_path("opacity");
    let _ = fs::remove_file(&state_file);
    let mut watcher = L1BridgeWatcher::new(
        OmniRpcClient::new(mock.endpoint.clone()),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[1],
        1,
    )
    .with_state_file(&state_file)
    .unwrap();
    watcher
        .queue_pegout(PendingPegout::from_encrypted_exit(pool_id, &exit, 0))
        .unwrap();
    assert_eq!(watcher.pending_pegouts[0].claimed_exit_address, None);

    let raw = fs::read_to_string(&state_file).unwrap();
    assert!(
        !raw.contains(EXIT_ADDR),
        "bridge state leaks plaintext exit address"
    );
    assert!(
        !raw.contains(&hex::encode(EXIT_ADDR.as_bytes())),
        "bridge state leaks hex-encoded exit address"
    );
    assert!(
        !raw.contains("\"exit_address\""),
        "bridge state still carries a plaintext exit_address field"
    );
    assert!(raw.contains("\"amount_atomic\":40000000"));
    assert!(raw.contains(&hex::encode(&exit.exit_commitment)));

    let _ = fs::remove_file(&state_file);
}

// ---------------------------------------------------------------------------
// (b) Round-trip: decrypt, reveal, claim, pay exactly once
// ---------------------------------------------------------------------------

#[test]
fn round_trip_user_decrypts_reveals_and_bridge_pays_exactly_once() {
    let pool_id = sha256(b"encrypted-exit-pool-b");
    let user = ShieldedWallet::from_seed(&sha256(b"exiting-user-b"), "127.0.0.1:1");
    let exit = user
        .build_encrypted_exit(&pool_id, 1, 25_000_000, EXIT_ADDR)
        .unwrap();

    let mock = MockOmni::start();
    let mut watcher = L1BridgeWatcher::new(
        OmniRpcClient::new(mock.endpoint.clone()),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[1],
        1,
    );
    watcher
        .queue_pegout(PendingPegout::from_encrypted_exit(pool_id, &exit, 0))
        .unwrap();

    // Unclaimed: flush pays nothing and the entry stays queued.
    let (sent, _) = watcher.flush_pegouts().unwrap();
    assert!(sent.is_empty());
    assert_eq!(mock.send_count(), 0);
    assert_eq!(watcher.pending_pegouts.len(), 1);

    // The user recovers (address, blinding) from the public envelope alone.
    let (addr, blinding) = user.decrypt_encrypted_exit(&pool_id, &exit).unwrap();
    assert_eq!(addr, EXIT_ADDR);
    assert!(verify_exit_claim(
        &pool_id,
        1,
        25_000_000,
        &exit.exit_commitment,
        &addr,
        &blinding
    ));

    watcher
        .reveal_pegout_claim(&exit.exit_commitment, &addr, &blinding)
        .unwrap();
    let (sent, blocked) = watcher.flush_pegouts().unwrap();
    assert_eq!(sent, vec!["tx_encrypted_pegout".to_string()]);
    assert!(blocked.is_empty());
    assert_eq!(mock.send_count(), 1);
    assert!(watcher.pending_pegouts.is_empty());
    {
        let calls = mock.calls.lock().unwrap();
        assert!(
            calls.iter().any(|c| c.contains(EXIT_ADDR)),
            "peg-out must pay the revealed destination"
        );
    }

    // Replay: the same opening can never pay twice.
    assert!(watcher
        .reveal_pegout_claim(&exit.exit_commitment, &addr, &blinding)
        .is_err());
    let (sent_again, _) = watcher.flush_pegouts().unwrap();
    assert!(sent_again.is_empty());
    assert_eq!(mock.send_count(), 1, "replayed claim must not double-pay");
}

// ---------------------------------------------------------------------------
// (c) Fail-closed: tampering, transplant, malformed inputs, bad claims
// ---------------------------------------------------------------------------

#[test]
fn tampered_exit_ciphertext_and_claims_fail_closed() {
    let pool_id = sha256(b"encrypted-exit-pool-c");
    let other_pool = sha256(b"encrypted-exit-pool-other");
    let user = ShieldedWallet::from_seed(&sha256(b"exiting-user-c"), "127.0.0.1:1");
    let exit = user
        .build_encrypted_exit(&pool_id, 1, 10_000_000, EXIT_ADDR)
        .unwrap();
    let (addr, blinding) = user.decrypt_encrypted_exit(&pool_id, &exit).unwrap();

    // Single-byte flips in every envelope region (version, ephemeral key,
    // ML-KEM ciphertext, MAC, payload head/tail) must fail decryption.
    let env_len = exit.exit_envelope.len();
    for pos in [0usize, 1, 32, 40, 500, env_len - 33, env_len - 32, env_len - 1] {
        let mut tampered = exit.clone();
        tampered.exit_envelope[pos] ^= 0x01;
        assert!(
            user.decrypt_encrypted_exit(&pool_id, &tampered).is_none(),
            "tampered exit envelope at byte {pos} must fail closed"
        );
    }
    // Tampered commitment, cross-pool transplant, truncated/empty envelopes.
    let mut bad_commit = exit.clone();
    bad_commit.exit_commitment[0] ^= 0x01;
    assert!(user.decrypt_encrypted_exit(&pool_id, &bad_commit).is_none());
    assert!(user.decrypt_encrypted_exit(&other_pool, &exit).is_none());
    let mut truncated = exit.clone();
    truncated.exit_envelope.truncate(100);
    assert!(user.decrypt_encrypted_exit(&pool_id, &truncated).is_none());
    assert!(truncated.validate_structure().is_err());
    assert!(validate_exit_envelope_structure(&[]).is_err());
    assert!(validate_exit_envelope_structure(&vec![4u8; 2049]).is_err());

    // Claim verification binds pool, asset, amount, address, and blinding.
    let mut wrong_blinding = blinding;
    wrong_blinding[0] ^= 0x01;
    assert!(!verify_exit_claim(&pool_id, 1, 10_000_000, &exit.exit_commitment, &addr, &wrong_blinding));
    assert!(!verify_exit_claim(&pool_id, 1, 10_000_001, &exit.exit_commitment, &addr, &blinding));
    assert!(!verify_exit_claim(&pool_id, 31, 10_000_000, &exit.exit_commitment, &addr, &blinding));
    assert!(!verify_exit_claim(&other_pool, 1, 10_000_000, &exit.exit_commitment, &addr, &blinding));
    assert!(!verify_exit_claim(&pool_id, 1, 10_000_000, &exit.exit_commitment, "tb1que968zjtjkx890qdggg4pwjxgcmyyfy9pnvssv", &blinding));
    assert!(!verify_exit_claim(&pool_id, 1, 0, &exit.exit_commitment, &addr, &blinding));

    // Bridge-side attacks: wrong opening, redirect, duplicates, pre-claims.
    let mock = MockOmni::start();
    let mut watcher = L1BridgeWatcher::new(
        OmniRpcClient::new(mock.endpoint.clone()),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[1],
        1,
    );
    watcher
        .queue_pegout(PendingPegout::from_encrypted_exit(pool_id, &exit, 0))
        .unwrap();
    assert!(watcher
        .queue_pegout(PendingPegout::from_encrypted_exit(pool_id, &exit, 0))
        .is_err(), "duplicate exit_commitment must be refused");
    let mut pre_claimed = PendingPegout::from_encrypted_exit(
        pool_id,
        &user.build_encrypted_exit(&pool_id, 1, 5, EXIT_ADDR).unwrap(),
        0,
    );
    pre_claimed.claimed_exit_address = Some("tb1que968zjtjkx890qdggg4pwjxgcmyyfy9pnvssv".to_string());
    assert!(watcher.queue_pegout(pre_claimed).is_err(), "pre-claimed entry must be refused");
    assert!(watcher
        .reveal_pegout_claim(&exit.exit_commitment, &addr, &wrong_blinding)
        .is_err());
    assert!(watcher
        .reveal_pegout_claim(&exit.exit_commitment, "tb1que968zjtjkx890qdggg4pwjxgcmyyfy9pnvssv", &blinding)
        .is_err(), "claim must not redirect the peg-out");
    assert_eq!(watcher.pending_pegouts[0].claimed_exit_address, None);
    assert_eq!(mock.send_count(), 0, "failed claims must never broadcast");

    // Valid reveal, then freeze: flush re-check blocks without paying.
    watcher.reveal_pegout_claim(&exit.exit_commitment, &addr, &blinding).unwrap();
    assert!(watcher
        .reveal_pegout_claim(&exit.exit_commitment, &addr, &blinding)
        .is_err(), "second reveal must be refused (single-use)");
    watcher.frozen_exit_addresses.insert(EXIT_ADDR.to_string());
    let (sent, blocked) = watcher.flush_pegouts().unwrap();
    assert!(sent.is_empty());
    assert_eq!(blocked.len(), 1);
    assert_eq!(mock.send_count(), 0);

    // Encryption-side bounds (literals, not the constants under test).
    assert!(user.build_encrypted_exit(&pool_id, 1, 0, EXIT_ADDR).is_err());
    assert!(user.build_encrypted_exit(&pool_id, 1, 1, "").is_err());
    assert!(user.build_encrypted_exit(&pool_id, 1, 1, "tb1q with space").is_err());
    assert!(user.build_encrypted_exit(&pool_id, 1, 1, &"a".repeat(257)).is_err());
    assert!(validate_exit_address("tb1q\"quote").is_err());

    // Legacy wire versions / bridge schemas fail closed, never mis-parse.
    assert!(ShieldedTransferM2::deserialize(&[0x22]).is_err());
    let v1_payload = "{\"schema\":\"mastercoin-bridge-state-v1\",\"last_scanned_height\":null,\"block_hashes\":{},\"minted_txids\":[],\"pending_pegouts\":[]}";
    let v1_file = unique_state_path("legacy-v1");
    let envelope = format!(
        "{{\"integrity_sha256\":\"{}\",\"state\":{}}}\n",
        hex::encode(&sha256(v1_payload.as_bytes())),
        v1_payload
    );
    fs::write(&v1_file, envelope).unwrap();
    let legacy_err = L1BridgeWatcher::new(
        OmniRpcClient::new(mock.endpoint.clone()),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[1],
        1,
    )
    .with_state_file(&v1_file)
    .err()
    .expect("legacy v1 bridge state must fail closed");
    assert!(legacy_err.contains("unsupported bridge state schema"), "got: {legacy_err}");
    let _ = fs::remove_file(&v1_file);
}
