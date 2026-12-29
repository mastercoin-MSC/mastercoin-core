//! PRIV-H4 [B-1] end-to-end regression: notes received in pool epoch 0
//! and discovered by a plain `sync_from_pool()` (no preceding spend-path
//! `/v2/status` fetch) must be stamped with the real epoch, blocked
//! while fresh, and spendable once mature — never permanently bricked.

use mastercoin_shielded::pool_server::{ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::wallet_daemon::{build_hybrid_pegin_note, http_request, ShieldedWallet};
use mastercoin_wire::hex;

#[test]
fn epoch_zero_notes_sync_stamp_mature_and_spend() {
    let pool_id = sha256(b"priv-h4-epoch0-pool");
    let admin_tok = sha256(b"priv-h4-epoch0-admin");
    let admin_hex = hex::encode(&admin_tok);
    let state = ShieldedPoolState::new(pool_id, vec![1, 31], 4, None).unwrap();
    let mut pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_tok, None).unwrap();
    assert_eq!(pool.state.lock().unwrap().epoch, 0, "pool starts at epoch 0");

    // Seed 4 peg-ins at epoch 0 (Alice x2, Bob x2) for the decoy ring.
    let mut alice = ShieldedWallet::from_seed(&sha256(b"priv-h4-alice"), pool.bind_addr.clone())
        .with_min_exit_epochs(2);
    let bob = ShieldedWallet::from_seed(&sha256(b"priv-h4-bob"), pool.bind_addr.clone());
    let alice_addr = alice.address();
    let bob_addr = bob.address();
    let initial: u64 = 100 * 100_000_000;
    for (idx, target) in [&alice_addr, &bob_addr, &alice_addr, &bob_addr]
        .iter()
        .enumerate()
    {
        let (c, pk, env) =
            build_hybrid_pegin_note(target, 1, initial, format!("h4-{idx}").as_bytes()).unwrap();
        pool.state.lock().unwrap().peg_in(c, pk, env).unwrap();
    }

    // Plain sync (POST /wallet/sync path): no spend call has fetched
    // /v2/status first, yet notes must carry Some(0), not unknown.
    assert_eq!(alice.sync_from_pool().unwrap(), 2);
    assert_eq!(alice.current_pool_epoch, Some(0));
    assert!(
        alice.owned_notes.iter().all(|n| n.received_epoch == Some(0)),
        "epoch-0 notes must be stamped Some(0), got {:?}",
        alice.owned_notes.iter().map(|n| n.received_epoch).collect::<Vec<_>>()
    );

    // Attack: immediate fresh-note exit (age 0 < 2) must be refused.
    let fresh_err = alice
        .send_private(&bob_addr, 1, 10 * 100_000_000, b"fresh-exit")
        .expect_err("fresh epoch-0 note exit must be blocked");
    assert!(
        fresh_err.contains("fresh-note exit guard"),
        "expected guard error, got: {fresh_err}"
    );

    // Advance two epochs; resync (which skips already-synced indices)
    // must not re-brick the notes: they are now mature (age 2).
    for expected in [1u32, 2] {
        let flush = http_request(
            &pool.bind_addr,
            "POST",
            "/v2/epoch/flush",
            Some(&admin_hex),
            Some(r#"{"force": true}"#),
        )
        .expect("flush epoch");
        assert!(flush.contains(&format!(r#""epoch":{expected}"#)), "got: {flush}");
    }
    assert_eq!(alice.sync_from_pool().unwrap(), 0, "no new notes on resync");
    assert_eq!(alice.current_pool_epoch, Some(2));

    let digest = alice
        .send_private(&bob_addr, 1, 10 * 100_000_000, b"mature-exit")
        .expect("matured epoch-0 note must be spendable");
    assert!(!digest.is_empty());

    pool.stop();
}

/// B-1 attack/regression (Gemini red-team PR #1035): a wallet that
/// observed epoch 5 earlier must NOT stamp a brand-new note with that
/// stale epoch when a later sync's `/v2/notes` omits `"epoch"` (older
/// pool) and the fallback `GET /v2/status` fails with 503. The sync
/// must fail closed (error, no note stamped, cursor not advanced) so
/// an age-0 note can never exit immediately under `--min-exit-epochs`.
mod b1_mock {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    pub struct MockPool {
        pub epoch: u64,
        pub include_epoch_in_notes: bool,
        pub status_ok: bool,
        /// `(commitment_hex, note_pk_hex, envelope_hex)` per pool note.
        pub notes: Vec<(String, String, String)>,
    }

    fn respond(stream: &mut std::net::TcpStream, status: &str, body: &str) {
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    }

    /// Start the mock older-pool server; returns its `host:port`.
    pub fn start(state: Arc<Mutex<MockPool>>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pool");
        let addr = listener.local_addr().expect("mock addr").to_string();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            req.extend_from_slice(&buf[..n]);
                            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let req = String::from_utf8_lossy(&req);
                let line = req.lines().next().unwrap_or("");
                let st = state.lock().expect("mock state");
                if line.starts_with("GET /v2/status") {
                    if st.status_ok {
                        respond(&mut stream, "200 OK", &format!("{{\"epoch\":{}}}", st.epoch));
                    } else {
                        respond(&mut stream, "503 Service Unavailable", "{\"error\":\"busy\"}");
                    }
                } else if line.starts_with("GET /v2/notes") {
                    let since: usize = line
                        .split("since=")
                        .nth(1)
                        .map(|s| {
                            s.chars()
                                .take_while(|c| c.is_ascii_digit())
                                .collect::<String>()
                                .parse()
                                .unwrap_or(0)
                        })
                        .unwrap_or(0);
                    let total = st.notes.len();
                    let items: Vec<String> = st
                        .notes
                        .iter()
                        .enumerate()
                        .skip(since.min(total))
                        .map(|(i, (c, p, e))| {
                            format!(
                                "{{\"index\":{i},\"commitment\":\"{c}\",\"note_pk\":\"{p}\",\"envelope_hex\":\"{e}\"}}"
                            )
                        })
                        .collect();
                    let epoch_part = if st.include_epoch_in_notes {
                        format!(",\"epoch\":{}", st.epoch)
                    } else {
                        String::new()
                    };
                    let body = format!(
                        "{{\"notes\":[{}],\"nullifiers\":[],\"total_notes\":{total},\"next_since\":{total}{epoch_part}}}",
                        items.join(",")
                    );
                    respond(&mut stream, "200 OK", &body);
                } else {
                    respond(&mut stream, "404 Not Found", "{\"error\":\"not found\"}");
                }
            }
        });
        addr
    }
}

#[test]
fn b1_stale_epoch_never_stamped_when_status_fallback_fails() {
    use std::sync::{Arc, Mutex};

    let mock = Arc::new(Mutex::new(b1_mock::MockPool {
        epoch: 5,
        include_epoch_in_notes: true,
        status_ok: true,
        notes: Vec::new(),
    }));
    let addr = b1_mock::start(mock.clone());

    let mut alice = ShieldedWallet::from_seed(&sha256(b"b1-alice"), addr).with_min_exit_epochs(3);
    // Step 1: sync at epoch 5 with no notes yet.
    assert_eq!(alice.sync_from_pool().expect("epoch-5 sync"), 0);
    assert_eq!(alice.current_pool_epoch, Some(5));

    // Alice receives a fresh note; the pool is now at epoch 10 but
    // behaves like an older pool (no `epoch` in `/v2/notes`) whose
    // `/v2/status` fallback returns 503.
    let alice_addr = alice.address();
    let (c, pk, env) = build_hybrid_pegin_note(&alice_addr, 1, 100, b"b1-fresh").expect("note");
    {
        let mut st = mock.lock().expect("mock state");
        st.notes
            .push((hex::encode(&c), hex::encode(&pk), hex::encode(&env)));
        st.epoch = 10;
        st.include_epoch_in_notes = false;
        st.status_ok = false;
    }

    // Step 2 (attack): the sync must fail closed — never stamp the
    // age-0 note with stale `Some(5)` (which would pass the guard at
    // epoch 10 since 10 - 5 = 5 >= 3).
    let err = alice
        .sync_from_pool()
        .expect_err("sync without a learnable epoch must fail closed while the guard is enabled");
    assert!(err.contains("missing epoch"), "unexpected error: {err}");
    assert!(
        alice.owned_notes.is_empty(),
        "no note may be stamped by a sync that learned no epoch, got {:?}",
        alice.owned_notes.iter().map(|n| n.received_epoch).collect::<Vec<_>>()
    );
    assert_eq!(alice.current_pool_epoch, Some(5), "stale epoch retained but unused");

    // Step 3: epoch becomes learnable again at 10; the same note now
    // syncs stamped `Some(10)` (true age 0) and is refused until 13.
    {
        let mut st = mock.lock().expect("mock state");
        st.include_epoch_in_notes = true;
        st.status_ok = true;
    }
    assert_eq!(alice.sync_from_pool().expect("epoch-10 sync"), 1);
    assert_eq!(alice.owned_notes[0].received_epoch, Some(10));
    assert!(alice.enforce_fresh_note_exit_guard(0, Some(10)).is_err());
    assert!(alice.enforce_fresh_note_exit_guard(0, Some(12)).is_err());
    assert!(alice.enforce_fresh_note_exit_guard(0, Some(13)).is_ok());
}
