//! Deterministic pure-`std` adversarial fuzz and property-test corpus for `mastercoin-swap`.
//!
//! Uses a fixed-seed `SplitMix64` PRNG (`0x5357_4150_4655_5A5A`) with zero external crates
//! and prints the seed and iteration index on any failure for exact reproduction.
//!
//! Covers:
//! 1. `secp340`: scalar/field/point algebra, edge scalars, off-curve rejection, BIP-340 Schnorr
//!    & adaptor signatures (both standard and aggregated-internal-key), ECDSA, and single-bit-flip
//!    tamper rejection across every byte position (2,000+ iterations).
//! 2. `dleq`: cross-curve `Mastercoin:CrossCurveDLEQ:v2` proofs, Ed25519 identity/torsion/non-canonical
//!    rejection, scalar-mapping boundaries, and tamper rejection across proofs/contexts/pubkeys (300+ iterations).
//! 3. `private_link`: ChaCha20-Poly1305 AEAD, fixed-bucket padding, `PrivateRequestEnvelope`,
//!    `PrivateHttpRequest`/`PrivateHttpResponse` framing, `MastercoinConnectLink` URIs, and
//!    `PrivacyTransportPolicy` route guards (2,000+ adversarial buffers).
//! 4. Swap legs: `utxo_htlc_leg`, `omni_p2sh_leg`, `omni_p2sh_spend`, `ln_leg`, and `monero_leg`
//!    (plus `btc_evm_swap` MuSig2/timelock boundaries) (2,000+ adversarial/boundary inputs).
//! 5. Strict JSON parsing (`ln_leg` strict JSON parser via loopback mock RPC, `clearinghouse`
//!    `SignedMakerQuote::from_json`, `journal` `SwapJournalRecord::from_json`) and randomized
//!    `safety_receipt` invariant fuzzing across all 4 pre-flight verifiers (2,000+ inputs).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_shielded::force_exit::{Outpoint as VaultOutpoint, VaultDescriptor, VaultOuterForm};
use mastercoin_swap::adapter::evm_rpc::EvmSwapStage;
use mastercoin_swap::btc_evm_swap::{musig2_key_agg, validate_btc_evm_timelocks_at_time};
use mastercoin_swap::clearinghouse::SignedMakerQuote;
use mastercoin_swap::dleq::{
    ed_add, ed_basepoint, ed_bytes_to_point, ed_equal, ed_mul_g, ed_mul_g_ct, ed_point_to_bytes,
    ed_reduce_mod_l, extract_cross_curve_scalar, map_secp_adaptor_secret_to_ed_scalar,
    prove_cross_curve_dleq, verify_cross_curve_dleq, AdaptorSecret,
    DLEQ_NONCE_LIMIT, ED_L, REQUIRED_DLEQ_ROUNDS, U256,
};
use mastercoin_swap::journal::SwapJournalRecord;
use mastercoin_swap::ln_leg::{
    build_bolt11_invoice, parse_bolt11_invoice, LightningNetwork, LightningRpcClient,
    LightningSwapLeg,
};
use mastercoin_swap::monero_leg::{
    combine_monero_spend_keys, combine_monero_spend_keys_from_shares_be,
    encode_monero_standard_address, keccak256, monero_base58_encode, monero_public_from_secret_le,
    MoneroAdapterLeg, MoneroIncomingTransfer, MoneroNetwork, MoneroWalletRpcClient,
};
use mastercoin_swap::omni_p2sh_leg::{
    build_htlc_redeem_script as omni_leg_build_htlc_redeem_script, OmniP2shLockDescriptor,
    OmniP2shNetwork, LOCKTIME_THRESHOLD, MAX_REFUND_LOCKTIME,
};
use mastercoin_swap::omni_p2sh_spend::{
    build_htlc_redeem_script as omni_spend_build_htlc_redeem_script, legacy_p2sh_sighash,
    OmniP2shSpend, OmniP2shSpendLockDescriptor, EXODUS_ADDRESS, EXODUS_TESTNET_ADDRESS,
};
use mastercoin_swap::private_link::{
    aead_chacha20_poly1305_open, aead_chacha20_poly1305_seal, is_loopback_host,
    is_valid_tor_v3_onion, pad_to_fixed_bucket, poly1305_mac, seal_private_request,
    unpad_from_fixed_bucket, MastercoinConnectLink, PrivacyTransportPolicy, PrivateHttpRequest,
    PrivateHttpResponse, PrivateRequestEnvelope,
};
use mastercoin_swap::safety_receipt::{
    compute_btc_msc_swap_id, verify_btc_msc_preflight, verify_btc_usdt_arb_preflight_at_time,
    verify_btc_xmr_preflight, verify_shielded_vault_preflight, BtcMscFundingOrder,
    BtcMscPreflightInput, BtcUsdtArbPreflightInput, ObservedEvmEscrowState,
    ShieldedVaultPreflightInput, CANONICAL_ARBITRUM_ONE_USDT,
};
use mastercoin_swap::secp340::{
    agg_internal_xonly, bip340_adaptor_complete, bip340_adaptor_complete_agg_internal,
    bip340_adaptor_extract, bip340_adaptor_extract_agg_internal, bip340_adaptor_presign,
    bip340_adaptor_presign_agg_internal, bip340_adaptor_preverify,
    bip340_adaptor_preverify_agg_internal, bip340_sign, bip340_verify, ecdsa_sign_recoverable,
    ecdsa_verify_secp256k1, encode_bech32m_p2tr, mul_g_ct, point_add, scalar_mul_ct,
    scalar_mul_public, tapleaf_hash, taproot_tweak_pubkey, taproot_tweak_seckey, AffinePoint, Fe,
    Scalar, N as SECP_N,
};
use mastercoin_swap::swap_leg::{ClaimArtifact, SwapLeg};
use mastercoin_swap::taproot_leg::{TaprootLockDescriptor, TaprootNetwork};
use mastercoin_swap::utxo_htlc_leg::{
    build_htlc_redeem_script as utxo_build_htlc_redeem_script, LegacyUtxoChain,
    LegacyUtxoHtlcDescriptor, LegacyUtxoHtlcLeg,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::{Address, AddressKind, Network as WireNetwork};
use mastercoin_wire::hash::{hash160, sha256};
use mastercoin_wire::hex;
use mastercoin_wire::script::p2pkh_script_pubkey;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};

const FUZZ_SEED: u64 = 0x5357_4150_4655_5A5A;

// secp256k1 field prime p = 2^256 - 2^32 - 977 (big-endian)
const SECP_P_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff,
    0xfc, 0x2f,
];

// secp256k1 group order n (big-endian)
const SECP_N_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
    0x41, 0x41,
];

const SECP_N_MINUS_1_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
    0x41, 0x40,
];

const SECP_N_PLUS_1_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
    0x41, 0x42,
];

/// Deterministic `SplitMix64` PRNG (zero external crates).
#[derive(Clone, Debug)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn sub(domain: u64) -> Self {
        let mut parent = Self::new(FUZZ_SEED ^ domain.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mixed = parent.next_u64();
        Self::new(mixed)
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() % (upper as u64)) as usize
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        let mut i = 0;
        while i < dst.len() {
            let chunk = self.next_u64().to_le_bytes();
            let take = (dst.len() - i).min(8);
            dst[i..i + take].copy_from_slice(&chunk[..take]);
            i += take;
        }
    }

    fn next_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.next_usize(max_len + 1);
        let mut out = vec![0u8; len];
        self.fill_bytes(&mut out);
        out
    }

    fn next_bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.fill_bytes(&mut out);
        out
    }

    fn next_scalar_nonzero(&mut self) -> Scalar {
        loop {
            let b = self.next_bytes32();
            let s = Scalar::from_be_bytes_mod_n(&b);
            if !s.is_zero() {
                return s;
            }
        }
    }

    fn next_secret_key(&mut self, network: WireNetwork) -> SecretKey {
        loop {
            let b = self.next_bytes32();
            if let Ok(sk) = SecretKey::from_bytes(b, network) {
                return sk;
            }
        }
    }

    fn next_ascii(&mut self, max_len: usize) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789:-/.=&?_,\"\\{}[] \t\r\n";
        let len = self.next_usize(max_len + 1);
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let idx = self.next_usize(ALPHABET.len());
            s.push(ALPHABET[idx] as char);
        }
        s
    }

    fn mutate_bytes(&mut self, src: &[u8]) -> Vec<u8> {
        let mut out = src.to_vec();
        let mode = self.next_usize(5);
        match mode {
            0 if !out.is_empty() => {
                let pos = self.next_usize(out.len());
                out[pos] ^= 1u8 << (self.next_usize(8) as u8);
            }
            1 if !out.is_empty() => {
                let cut = self.next_usize(out.len());
                out.truncate(cut);
            }
            2 => {
                let extra = self.next_bytes(16);
                out.extend_from_slice(&extra);
            }
            3 if !out.is_empty() => {
                let pos = self.next_usize(out.len());
                out[pos] = 0x00;
            }
            _ => {
                if !out.is_empty() {
                    let pos = self.next_usize(out.len());
                    out[pos] = 0xff;
                } else {
                    out.push(self.next_u64() as u8);
                }
            }
        }
        out
    }
}

fn be_sub_one(mut b: [u8; 32]) -> [u8; 32] {
    for byte in b.iter_mut().rev() {
        if *byte > 0 {
            *byte -= 1;
            break;
        }
        *byte = 0xff;
    }
    b
}

fn be_add_one(mut b: [u8; 32]) -> [u8; 32] {
    for byte in b.iter_mut().rev() {
        if *byte < 0xff {
            *byte += 1;
            break;
        }
        *byte = 0x00;
    }
    b
}

fn u256_to_be_from_secp_n_minus(u: U256) -> [u8; 32] {
    let (diff, borrow) = U256(SECP_N).sub(u);
    assert!(!borrow, "u <= SECP_N expected (seed=0x{FUZZ_SEED:016x})");
    diff.to_be_bytes()
}

fn tx_sk_from_seed(seed: &[u8], network: WireNetwork) -> SecretKey {
    let mut m = sha256(seed);
    for _ in 0..16 {
        if let Ok(sk) = SecretKey::from_bytes(m, network) {
            return sk;
        }
        m = sha256(&m);
    }
    panic!("failed to derive SecretKey (seed=0x{FUZZ_SEED:016x})");
}

fn off_curve_compressed_pubkey(rng: &mut SplitMix64) -> [u8; 33] {
    loop {
        let x = rng.next_bytes32();
        if AffinePoint::lift_x(&x).is_none() {
            let mut pk = [0u8; 33];
            pk[0] = if rng.next_bool() { 0x02 } else { 0x03 };
            pk[1..].copy_from_slice(&x);
            return pk;
        }
    }
}

fn base64_encode_test(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Reusable single-threaded loopback HTTP mock server for driving strict JSON RPC parsers.
struct MockHttpServer {
    addr: String,
    next_response: Arc<Mutex<Vec<u8>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockHttpServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock");
        listener.set_nonblocking(true).expect("set_nonblocking");
        let addr = listener.local_addr().expect("local_addr").to_string();
        let next_response = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let resp_ref = Arc::clone(&next_response);
        let stop_ref = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_ref.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf);
                        let payload = resp_ref.lock().unwrap().clone();
                        let _ = stream.write_all(&payload);
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_micros(200));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            next_response,
            stop,
            handle: Some(handle),
        }
    }

    fn set_json_body(&self, body: &str) {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        *self.next_response.lock().unwrap() = resp.into_bytes();
    }

    fn set_raw_response(&self, raw: Vec<u8>) {
        *self.next_response.lock().unwrap() = raw;
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ===========================================================================
// 1. secp340 scalar/point algebra & adaptor sig bit-flip fuzz (2,000+ iters)
// ===========================================================================

#[test]
fn fuzz_secp340_scalar_point_and_adaptor_bitflips() {
    let mut rng = SplitMix64::sub(1);

    // --- Edge scalars & field elements ---
    let zero_be = [0u8; 32];
    let mut one_be = [0u8; 32];
    one_be[31] = 1;
    let max_be = [0xffu8; 32];
    let p_minus_1 = be_sub_one(SECP_P_BE);
    let p_plus_1 = be_add_one(SECP_P_BE);

    assert_eq!(Scalar::from_be_bytes_exact(&zero_be), Some(Scalar::ZERO));
    assert_eq!(Scalar::from_be_bytes_exact(&one_be), Some(Scalar::ONE));
    let n_minus_1 = Scalar::from_be_bytes_exact(&SECP_N_MINUS_1_BE)
        .expect("n-1 must be valid scalar");
    assert_eq!(n_minus_1.add(Scalar::ONE), Scalar::ZERO);
    assert_eq!(n_minus_1.neg(), Scalar::ONE);
    assert_eq!(n_minus_1.invert(), Some(n_minus_1));
    assert_eq!(n_minus_1.inv(), Some(n_minus_1));
    assert_eq!(Scalar::ZERO.invert(), None);
    assert_eq!(Scalar::ZERO.inv(), None);
    assert_eq!(Scalar::ONE.invert(), Some(Scalar::ONE));
    assert_eq!(Scalar::from_be_bytes_exact(&SECP_N_BE), None);
    assert_eq!(Scalar::from_be_bytes_exact(&SECP_N_PLUS_1_BE), None);
    assert_eq!(Scalar::from_be_bytes_exact(&SECP_P_BE), None);
    assert_eq!(Scalar::from_be_bytes_exact(&max_be), None);
    assert_eq!(Scalar::from_be_bytes_mod_n(&SECP_N_BE), Scalar::ZERO);
    assert_eq!(Scalar::from_be_bytes_mod_n(&SECP_N_PLUS_1_BE), Scalar::ONE);
    // 2^256 - 1 - n
    let expected_max_mod_n = {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = max_be[i] - SECP_N_BE[i];
        }
        Scalar::from_be_bytes_exact(&out).unwrap()
    };
    assert_eq!(Scalar::from_be_bytes_mod_n(&max_be), expected_max_mod_n);

    assert_eq!(Fe::from_be_bytes_exact(&zero_be), Some(Fe::ZERO));
    assert!(Fe::from_be_bytes_exact(&p_minus_1).is_some());
    assert_eq!(Fe::from_be_bytes_exact(&SECP_P_BE), None);
    assert_eq!(Fe::from_be_bytes_exact(&p_plus_1), None);
    assert_eq!(Fe::from_be_bytes_exact(&max_be), None);

    // Off-curve & infinity rejection
    let off_curve = AffinePoint {
        x: Fe::ONE,
        y: Fe::ONE,
        infinity: false,
    };
    assert!(!off_curve.is_on_curve());
    assert!(!AffinePoint::INFINITY.is_on_curve());
    assert_eq!(AffinePoint::INFINITY.eth_address(), None);
    assert_eq!(point_add(AffinePoint::INFINITY, AffinePoint::G), AffinePoint::G);
    assert_eq!(point_add(AffinePoint::G, AffinePoint::G.neg()), AffinePoint::INFINITY);
    assert_eq!(mul_g_ct(Scalar::ZERO), AffinePoint::INFINITY);
    assert_eq!(scalar_mul_ct(Scalar::ZERO, AffinePoint::G), AffinePoint::INFINITY);
    assert_eq!(scalar_mul_public(Scalar::ZERO, AffinePoint::G), AffinePoint::INFINITY);
    assert_eq!(AffinePoint::lift_x(&SECP_P_BE), None);
    assert_eq!(AffinePoint::lift_x(&p_plus_1), None);
    assert_eq!(AffinePoint::lift_x(&max_be), None);

    let g_x = AffinePoint::G.x_only_bytes();
    let msg0 = sha256(b"fuzz-edge-msg");
    assert!(bip340_sign(Scalar::ZERO, &msg0, &zero_be).is_err());
    assert!(ecdsa_sign_recoverable(Scalar::ZERO, &msg0).is_err());
    assert!(bip340_adaptor_presign(Scalar::ZERO, AffinePoint::G, &msg0, &zero_be).is_err());
    assert!(bip340_adaptor_presign(Scalar::ONE, off_curve, &msg0, &zero_be).is_err());
    assert!(bip340_adaptor_presign(Scalar::ONE, AffinePoint::INFINITY, &msg0, &zero_be).is_err());
    assert_eq!(agg_internal_xonly(&g_x, AffinePoint::INFINITY), None);
    assert_eq!(agg_internal_xonly(&g_x, off_curve), None);
    assert_eq!(agg_internal_xonly(&g_x, AffinePoint::G.neg()), None);
    assert_eq!(
        agg_internal_xonly(&g_x, point_add(AffinePoint::G, AffinePoint::G).neg()),
        None
    );
    assert!(!ecdsa_verify_secp256k1(off_curve, &msg0, &one_be, &one_be));
    assert!(!ecdsa_verify_secp256k1(AffinePoint::INFINITY, &msg0, &one_be, &one_be));
    assert!(!ecdsa_verify_secp256k1(AffinePoint::G, &msg0, &zero_be, &one_be));
    assert!(!ecdsa_verify_secp256k1(AffinePoint::G, &msg0, &one_be, &zero_be));
    assert!(!ecdsa_verify_secp256k1(AffinePoint::G, &msg0, &SECP_N_BE, &one_be));
    assert!(!ecdsa_verify_secp256k1(AffinePoint::G, &msg0, &one_be, &SECP_N_BE));

    // --- 2,200 random scalar, field, and lift_x algebraic property iterations ---
    for iter in 0..2_200usize {
        let a_raw = rng.next_bytes32();
        let b_raw = rng.next_bytes32();
        let a = Scalar::from_be_bytes_mod_n(&a_raw);
        let b = Scalar::from_be_bytes_mod_n(&b_raw);
        let roundtrip = Scalar::from_be_bytes_exact(&a.to_be_bytes());
        assert_eq!(
            roundtrip,
            Some(a),
            "scalar roundtrip failed seed=0x{FUZZ_SEED:016x} iter={iter}"
        );
        assert_eq!(
            a.add(b).sub(b),
            a,
            "scalar add/sub failed seed=0x{FUZZ_SEED:016x} iter={iter}"
        );
        assert_eq!(
            a.add(a.neg()),
            Scalar::ZERO,
            "scalar neg failed seed=0x{FUZZ_SEED:016x} iter={iter}"
        );
        assert_eq!(
            a.mul(b),
            b.mul(a),
            "scalar mul commutativity failed seed=0x{FUZZ_SEED:016x} iter={iter}"
        );

        // Field element axioms
        if let Some(fe) = Fe::from_be_bytes_exact(&a_raw) {
            assert_eq!(fe.add(fe.neg()), Fe::ZERO);
            assert_eq!(Fe::from_be_bytes_exact(&fe.to_be_bytes()), Some(fe));
            if let Some(root) = fe.sqrt() {
                assert_eq!(
                    root.sq(),
                    fe,
                    "Fe::sqrt failed seed=0x{FUZZ_SEED:016x} iter={iter}"
                );
            }
        }

        // lift_x check on random bytes
        if let Some(pt) = AffinePoint::lift_x(&a_raw) {
            assert!(
                pt.is_on_curve() && !pt.infinity && !pt.is_odd_y() && pt.x_only_bytes() == a_raw,
                "lift_x invariant violated seed=0x{FUZZ_SEED:016x} iter={iter}"
            );
        }

        // Spot-check scalar mul consistency and Fe inverse every 64 iterations
        if iter % 64 == 0 {
            let k = rng.next_scalar_nonzero();
            let p_ct = mul_g_ct(k);
            let p_pub = scalar_mul_public(k, AffinePoint::G);
            assert!(p_ct.is_on_curve(), "mul_g_ct off-curve iter={iter}");
            assert_eq!(
                p_ct, p_pub,
                "mul_g_ct != scalar_mul_public seed=0x{FUZZ_SEED:016x} iter={iter}"
            );
            assert_eq!(
                scalar_mul_ct(k, AffinePoint::G),
                p_ct,
                "scalar_mul_ct mismatch seed=0x{FUZZ_SEED:016x} iter={iter}"
            );
            if !p_ct.x.is_zero() {
                assert_eq!(p_ct.x.mul(p_ct.x.inv()), Fe::ONE);
            }
        }
    }

    // --- Adaptor sig round-trips + EVERY-byte single-bit-flip tamper rejection ---
    // 24 full round-trips -> 24 * (33+32+32+32+64 + agg 33+32+32+32+64) = 9,264 bit-flip checks!
    let mut saw_std_even = false;
    let mut saw_std_odd = false;
    let mut saw_agg_even = false;
    let mut saw_agg_odd = false;

    for iter in 0..24usize {
        let sk = rng.next_scalar_nonzero();
        let pk_x = mul_g_ct(sk).x_only_bytes();
        let t = rng.next_scalar_nonzero();
        let t_pt = mul_g_ct(t);
        let msg = rng.next_bytes32();
        let nonce_seed = rng.next_bytes32();
        let aux = rng.next_bytes32();

        // Plain BIP-340 sign/verify
        let schnorr_sig = bip340_sign(sk, &msg, &aux).expect("bip340_sign");
        assert!(
            bip340_verify(&pk_x, &msg, &schnorr_sig),
            "bip340_verify failed seed=0x{FUZZ_SEED:016x} iter={iter}"
        );
        for b in 0..64usize {
            let mut bad = schnorr_sig;
            bad[b] ^= 1u8 << ((iter + b) % 8);
            assert!(
                !bip340_verify(&pk_x, &msg, &bad),
                "bip340 accepted flipped sig byte {b} seed=0x{FUZZ_SEED:016x} iter={iter}"
            );
        }

        // Standard BIP-340 adaptor round-trip
        let pre = bip340_adaptor_presign(sk, t_pt, &msg, &nonce_seed).expect("presign");
        if pre.negated_t {
            saw_std_odd = true;
        } else {
            saw_std_even = true;
        }
        assert!(
            bip340_adaptor_preverify(&pk_x, t_pt, &msg, &pre),
            "preverify failed seed=0x{FUZZ_SEED:016x} iter={iter}"
        );
        let sig = bip340_adaptor_complete(&pre, t, t_pt).expect("complete");
        assert!(
            bip340_verify(&pk_x, &msg, &sig),
            "completed sig failed verify seed=0x{FUZZ_SEED:016x} iter={iter}"
        );
        let extracted = bip340_adaptor_extract(&pre, &sig).expect("extract");
        assert_eq!(
            extracted, t,
            "extracted adaptor secret mismatch seed=0x{FUZZ_SEED:016x} iter={iter}"
        );

        // Single-bit flip across EVERY byte of r_compressed, s_hat, msg, pk_x, sig, and negated_t
        for b in 0..33usize {
            let mut bad_pre = pre.clone();
            bad_pre.r_compressed[b] ^= 1u8 << ((iter + b) % 8);
            assert!(
                !bip340_adaptor_preverify(&pk_x, t_pt, &msg, &bad_pre),
                "preverify accepted flipped r_compressed[{b}] seed=0x{FUZZ_SEED:016x} iter={iter}"
            );
            // NOTE: `bip340_adaptor_complete` does not take (pk_xonly, msg) to run preverify
            // internally (unlike `bip340_adaptor_complete_agg_internal`). If mutated R' stays
            // on-curve with matching (R'+T) parity, `complete` can return Ok(invalid_sig);
            // that signature must NEVER pass BIP-340 verification.
            if let Ok(bad_sig) = bip340_adaptor_complete(&bad_pre, t, t_pt) {
                assert!(
                    !bip340_verify(&pk_x, &msg, &bad_sig),
                    "completed sig from flipped r_compressed[{b}] passed BIP-340 verify seed=0x{FUZZ_SEED:016x} iter={iter}"
                );
            }
        }
        for b in 0..32usize {
            let mut bad_pre = pre.clone();
            bad_pre.s_hat[b] ^= 1u8 << ((iter + b) % 8);
            assert!(
                !bip340_adaptor_preverify(&pk_x, t_pt, &msg, &bad_pre),
                "preverify accepted flipped s_hat[{b}] seed=0x{FUZZ_SEED:016x} iter={iter}"
            );

            let mut bad_msg = msg;
            bad_msg[b] ^= 1u8 << ((iter + b) % 8);
            assert!(
                !bip340_adaptor_preverify(&pk_x, t_pt, &bad_msg, &pre),
                "preverify accepted flipped msg[{b}] seed=0x{FUZZ_SEED:016x} iter={iter}"
            );

            let mut bad_pk = pk_x;
            bad_pk[b] ^= 1u8 << ((iter + b) % 8);
            assert!(
                !bip340_adaptor_preverify(&bad_pk, t_pt, &msg, &pre),
                "preverify accepted flipped pk_x[{b}] seed=0x{FUZZ_SEED:016x} iter={iter}"
            );
        }
        {
            let mut bad_pre = pre.clone();
            bad_pre.negated_t = !bad_pre.negated_t;
            assert!(!bip340_adaptor_preverify(&pk_x, t_pt, &msg, &bad_pre));
            assert!(bip340_adaptor_complete(&bad_pre, t, t_pt).is_err());
        }
        for b in 0..64usize {
            let mut bad_sig = sig;
            bad_sig[b] ^= 1u8 << ((iter + b) % 8);
            assert!(
                !bip340_verify(&pk_x, &msg, &bad_sig),
                "verify accepted flipped completed sig[{b}] seed=0x{FUZZ_SEED:016x} iter={iter}"
            );
        }

        // Aggregated-internal-key adaptor round-trip & bit-flips
        let maker_refund_sk = rng.next_scalar_nonzero();
        let maker_refund_x = mul_g_ct(maker_refund_sk).x_only_bytes();
        let script = [0x51u8, 0xb2, 0x75, 0x20]
            .into_iter()
            .chain(maker_refund_x)
            .chain([0xac])
            .collect::<Vec<_>>();
        let merkle_root = tapleaf_hash(&script);
        if let Some(agg_x) = agg_internal_xonly(&pk_x, t_pt) {
            let (q_pt, _tw, _odd) =
                taproot_tweak_pubkey(&agg_x, Some(&merkle_root)).expect("taproot tweak");
            let out_x = q_pt.x_only_bytes();
            let agg_pre = bip340_adaptor_presign_agg_internal(
                sk,
                t_pt,
                Some(&merkle_root),
                &msg,
                &nonce_seed,
            )
            .expect("agg presign");
            if agg_pre.negated_t {
                saw_agg_odd = true;
            } else {
                saw_agg_even = true;
            }
            assert!(bip340_adaptor_preverify_agg_internal(&out_x, t_pt, &msg, &agg_pre));
            let agg_sig =
                bip340_adaptor_complete_agg_internal(&agg_pre, t, t_pt, &out_x, &msg)
                    .expect("agg complete");
            assert!(bip340_verify(&out_x, &msg, &agg_sig));
            let agg_extracted =
                bip340_adaptor_extract_agg_internal(&agg_pre, &agg_sig, &out_x, &msg)
                    .expect("agg extract");
            assert_eq!(agg_extracted, t);

            // Every byte flip on agg_pre, out_x, msg, agg_sig
            for b in 0..33usize {
                let mut bad = agg_pre.clone();
                bad.r_compressed[b] ^= 1u8 << ((iter + b) % 8);
                assert!(!bip340_adaptor_preverify_agg_internal(&out_x, t_pt, &msg, &bad));
                assert!(bip340_adaptor_complete_agg_internal(&bad, t, t_pt, &out_x, &msg).is_err());
            }
            for b in 0..32usize {
                let mut bad = agg_pre.clone();
                bad.s_hat[b] ^= 1u8 << ((iter + b) % 8);
                assert!(!bip340_adaptor_preverify_agg_internal(&out_x, t_pt, &msg, &bad));
                assert!(bip340_adaptor_complete_agg_internal(&bad, t, t_pt, &out_x, &msg).is_err());

                let mut bad_out = out_x;
                bad_out[b] ^= 1u8 << ((iter + b) % 8);
                assert!(!bip340_adaptor_preverify_agg_internal(&bad_out, t_pt, &msg, &agg_pre));
                assert!(
                    bip340_adaptor_extract_agg_internal(&agg_pre, &agg_sig, &bad_out, &msg).is_err()
                );

                let mut bad_msg = msg;
                bad_msg[b] ^= 1u8 << ((iter + b) % 8);
                assert!(!bip340_adaptor_preverify_agg_internal(&out_x, t_pt, &bad_msg, &agg_pre));
            }
            for b in 0..64usize {
                let mut bad_sig = agg_sig;
                bad_sig[b] ^= 1u8 << ((iter + b) % 8);
                assert!(
                    bip340_adaptor_extract_agg_internal(&agg_pre, &bad_sig, &out_x, &msg).is_err()
                );
            }
            let mut flipped_neg = agg_pre.clone();
            flipped_neg.negated_t = !flipped_neg.negated_t;
            assert!(!bip340_adaptor_preverify_agg_internal(&out_x, t_pt, &msg, &flipped_neg));
        }

        // Taproot tweak key consistency & Bech32m encoding
        let (q_sk, q_x) = taproot_tweak_seckey(sk, Some(&merkle_root)).expect("tweak seckey");
        assert_eq!(mul_g_ct(q_sk).x_only_bytes(), q_x);
        assert!(!mul_g_ct(q_sk).is_odd_y());
        let addr = encode_bech32m_p2tr("bc", &q_x);
        assert!(addr.starts_with("bc1p") && addr.len() == 62);

        // Recoverable ECDSA round-trip + tamper check
        let (r, s, parity) = ecdsa_sign_recoverable(sk, &msg).expect("ecdsa sign");
        assert!(parity <= 1);
        let pk = mul_g_ct(sk);
        assert!(ecdsa_verify_secp256k1(pk, &msg, &r, &s));
        let mut bad_s = s;
        bad_s[iter % 32] ^= 1;
        assert!(!ecdsa_verify_secp256k1(pk, &msg, &r, &bad_s));
    }
    assert!(saw_std_even && saw_std_odd && saw_agg_even && saw_agg_odd);
}

// ===========================================================================
// 2. dleq cross-curve proof fuzz (300+ tamper/verification iterations)
// ===========================================================================

#[test]
fn fuzz_dleq_cross_curve_proofs_and_torsion_rejection() {
    let mut rng = SplitMix64::sub(2);

    // Ed25519 identity & small-order torsion points (order 1, 2, 4, 8)
    let mut ed_identity = [0u8; 32];
    ed_identity[0] = 1;
    let mut ed_order2 = [0xffu8; 32];
    ed_order2[0] = 0xec;
    ed_order2[31] = 0x7f;
    // Order-4 points: (y=0, sign=0/1)
    let ed_order4_pos = [0u8; 32];
    let mut ed_order4_neg = [0u8; 32];
    ed_order4_neg[31] = 0x80;
    // Non-canonical y = p (2^255 - 19)
    let mut ed_non_canonical_p = [0xffu8; 32];
    ed_non_canonical_p[0] = 0xed;
    ed_non_canonical_p[31] = 0x7f;

    let order2_pt = {
        // Construct order-2 point directly in coordinates: (0, -1)
        let neg_one = ed_basepoint().y.sub(ed_basepoint().y); // wait, build via known encoding:
        let _ = neg_one;
        // Easier: ed_mul_g(ED_L) is identity; check ed_bytes_to_point rejects all low-order encodings
        [ed_identity, ed_order2, ed_order4_pos, ed_order4_neg, ed_non_canonical_p]
    };
    for bad in order2_pt {
        assert!(
            ed_bytes_to_point(&bad).is_err(),
            "ed_bytes_to_point accepted invalid/low-order point {bad:?} seed=0x{FUZZ_SEED:016x}"
        );
    }
    assert!(ed_bytes_to_point(&[]).is_err());
    assert!(ed_bytes_to_point(&[1u8; 31]).is_err());
    assert!(ed_bytes_to_point(&[1u8; 33]).is_err());

    // AdaptorSecret boundary checks: [1, 2^192 - 1]
    assert!(AdaptorSecret::from_u256(U256([0, 0, 0, 0])).is_none());
    assert!(AdaptorSecret::from_u256(U256([1, 0, 0, 0])).is_some());
    assert!(AdaptorSecret::from_u256(U256([u64::MAX, u64::MAX, u64::MAX, 0])).is_some());
    assert!(AdaptorSecret::from_u256(U256([0, 0, 0, 1])).is_none());
    assert!(AdaptorSecret::from_u256(U256([u64::MAX; 4])).is_none());

    // Cross-curve scalar mapping boundaries (positive + negative Delta)
    let (max_s, _) = DLEQ_NONCE_LIMIT.add(U256([0, 0, 0, 1]));
    let (max_s_minus_1, _) = max_s.sub(U256([1, 0, 0, 0]));
    assert!(map_secp_adaptor_secret_to_ed_scalar(&[0u8; 32]).is_none());
    assert!(map_secp_adaptor_secret_to_ed_scalar(&SECP_N_BE).is_none());
    assert!(map_secp_adaptor_secret_to_ed_scalar(&[0xffu8; 32]).is_none());
    assert!(map_secp_adaptor_secret_to_ed_scalar(&max_s.to_be_bytes()).is_none());
    assert!(map_secp_adaptor_secret_to_ed_scalar(&u256_to_be_from_secp_n_minus(max_s)).is_none());
    assert_eq!(
        map_secp_adaptor_secret_to_ed_scalar(&U256([1, 0, 0, 0]).to_be_bytes()),
        Some(U256([1, 0, 0, 0]))
    );
    assert_eq!(
        map_secp_adaptor_secret_to_ed_scalar(&max_s_minus_1.to_be_bytes()),
        Some(ed_reduce_mod_l(max_s_minus_1))
    );
    // Negative Delta = -1 => secp = N - 1, ed = ED_L - 1
    let (ed_l_minus_1, _) = ED_L.sub(U256([1, 0, 0, 0]));
    assert_eq!(
        map_secp_adaptor_secret_to_ed_scalar(&SECP_N_MINUS_1_BE),
        Some(ed_l_minus_1)
    );
    let t_secp_neg1 = Scalar::from_be_bytes_exact(&SECP_N_MINUS_1_BE).unwrap();
    let t_secp_neg1_bytes = mul_g_ct(t_secp_neg1).to_compressed_bytes();
    let t_ed_neg1_bytes = ed_point_to_bytes(ed_mul_g_ct(ed_l_minus_1));
    let ext = extract_cross_curve_scalar(t_secp_neg1, &t_secp_neg1_bytes, &t_ed_neg1_bytes)
        .expect("extract negative Delta=-1");
    assert!(ext.negative);
    assert_eq!(ext.ed, ed_l_minus_1);
    assert!(extract_cross_curve_scalar(t_secp_neg1, &t_secp_neg1_bytes, &ed_identity).is_none());
    assert!(extract_cross_curve_scalar(Scalar::ZERO, &t_secp_neg1_bytes, &t_ed_neg1_bytes).is_none());

    // Random Ed25519 basepoint mul consistency check
    for _ in 0..32 {
        let mut raw = [0u8; 32];
        rng.fill_bytes(&mut raw);
        let k = U256::from_le_bytes(&raw);
        assert!(ed_equal(ed_mul_g(k), ed_mul_g_ct(k)));
    }

    // Generate 24 real 128-round proofs and run 360+ adversarial verify/tamper iterations.
    // (15 tamper vectors per proof * 24 proofs = 360 verify checks, keeping runtime well under 10s.)
    let mut proofs = Vec::with_capacity(24);
    for i in 0..24usize {
        let mut secret_be = [0u8; 32];
        rng.fill_bytes(&mut secret_be[8..32]);
        if secret_be[8..32].iter().all(|&b| b == 0) {
            secret_be[31] = 1;
        }
        let secret = AdaptorSecret::from_be_bytes(&secret_be).expect("192-bit adaptor secret");
        let ctx = format!("mastercoin-fuzz-dleq-ctx-{i}-{}", rng.next_u64()).into_bytes();

        // Reject invalid rounds and empty context
        assert!(prove_cross_curve_dleq(&secret, b"", REQUIRED_DLEQ_ROUNDS).is_err());
        assert!(prove_cross_curve_dleq(&secret, &ctx, 64).is_err());
        assert!(prove_cross_curve_dleq(&secret, &ctx, 127).is_err());
        assert!(prove_cross_curve_dleq(&secret, &ctx, 129).is_err());

        let (t_secp, t_ed, proof) =
            prove_cross_curve_dleq(&secret, &ctx, REQUIRED_DLEQ_ROUNDS).expect("prove dleq");
        assert!(
            verify_cross_curve_dleq(&t_secp, &t_ed, &proof, &ctx),
            "valid DLEQ proof failed verify seed=0x{FUZZ_SEED:016x} i={i}"
        );
        proofs.push((t_secp, t_ed, proof, ctx));
    }

    let mut tamper_checks = 0usize;
    for (i, (t_secp, t_ed, proof, ctx)) in proofs.iter().enumerate() {
        let other = &proofs[(i + 1) % proofs.len()];

        // 1. Empty context rejected
        assert!(!verify_cross_curve_dleq(t_secp, t_ed, proof, b""));
        tamper_checks += 1;

        // 2. Single-bit flip in context
        let mut bad_ctx = ctx.clone();
        let cpos = rng.next_usize(bad_ctx.len());
        bad_ctx[cpos] ^= 1u8 << rng.next_usize(8);
        assert!(!verify_cross_curve_dleq(t_secp, t_ed, proof, &bad_ctx));
        tamper_checks += 1;

        // 3. Wrong rounds metadata & truncated vectors
        let mut bad_rounds = proof.clone();
        bad_rounds.rounds = 127;
        assert!(!verify_cross_curve_dleq(t_secp, t_ed, &bad_rounds, ctx));
        let mut trunc_rs = proof.clone();
        trunc_rs.r_secp.pop();
        assert!(!verify_cross_curve_dleq(t_secp, t_ed, &trunc_rs, ctx));
        let mut trunc_re = proof.clone();
        trunc_re.r_ed.pop();
        assert!(!verify_cross_curve_dleq(t_secp, t_ed, &trunc_re, ctx));
        let mut trunc_resp = proof.clone();
        trunc_resp.responses.pop();
        assert!(!verify_cross_curve_dleq(t_secp, t_ed, &trunc_resp, ctx));
        tamper_checks += 4;

        // 4. Identity / low-order / mutated t_secp and t_ed
        assert!(!verify_cross_curve_dleq(&[0u8; 33], t_ed, proof, ctx));
        assert!(!verify_cross_curve_dleq(&[0x04; 33], t_ed, proof, ctx));
        assert!(!verify_cross_curve_dleq(t_secp, &ed_identity, proof, ctx));
        assert!(!verify_cross_curve_dleq(t_secp, &ed_order2, proof, ctx));
        assert!(!verify_cross_curve_dleq(t_secp, &ed_order4_pos, proof, ctx));
        tamper_checks += 5;

        // 5. Flip byte in proof.r_secp, proof.r_ed, proof.responses, t_secp, t_ed
        let ridx = rng.next_usize(REQUIRED_DLEQ_ROUNDS as usize);
        let mut bad_rs = proof.clone();
        bad_rs.r_secp[ridx][rng.next_usize(33)] ^= 1u8 << rng.next_usize(8);
        assert!(
            !verify_cross_curve_dleq(t_secp, t_ed, &bad_rs, ctx),
            "accepted flipped r_secp seed=0x{FUZZ_SEED:016x} i={i} ridx={ridx}"
        );
        let mut bad_re = proof.clone();
        bad_re.r_ed[ridx][rng.next_usize(32)] ^= 1u8 << rng.next_usize(8);
        assert!(
            !verify_cross_curve_dleq(t_secp, t_ed, &bad_re, ctx),
            "accepted flipped r_ed seed=0x{FUZZ_SEED:016x} i={i} ridx={ridx}"
        );
        let mut bad_resp = proof.clone();
        bad_resp.responses[ridx].0[rng.next_usize(4)] ^= 1u64 << rng.next_usize(64);
        assert!(
            !verify_cross_curve_dleq(t_secp, t_ed, &bad_resp, ctx),
            "accepted flipped response seed=0x{FUZZ_SEED:016x} i={i} ridx={ridx}"
        );
        let mut bad_ts = *t_secp;
        bad_ts[rng.next_usize(33)] ^= 1u8 << rng.next_usize(8);
        assert!(!verify_cross_curve_dleq(&bad_ts, t_ed, proof, ctx));
        let mut bad_te = *t_ed;
        bad_te[rng.next_usize(32)] ^= 1u8 << rng.next_usize(8);
        assert!(!verify_cross_curve_dleq(t_secp, &bad_te, proof, ctx));

        // 6. Response >= max_s rejected
        let mut overflow_resp = proof.clone();
        overflow_resp.responses[0] = max_s;
        assert!(!verify_cross_curve_dleq(t_secp, t_ed, &overflow_resp, ctx));

        // 7. Cross-proof splice rejected
        assert!(!verify_cross_curve_dleq(t_secp, &other.1, proof, ctx));
        assert!(!verify_cross_curve_dleq(&other.0, t_ed, proof, ctx));
        tamper_checks += 8;
    }

    // Add a torsion point to a valid t_ed (via ed_add with non-identity small order? Just mutate sign & check >=300)
    // Verify we executed well over 300 adversarial DLEQ checks.
    assert!(
        tamper_checks >= 300,
        "expected >= 300 DLEQ checks, got {tamper_checks}"
    );
    // Sanity check ed_add commutativity with basepoint
    let g = ed_basepoint();
    assert!(ed_equal(ed_add(g, g), ed_mul_g(U256([2, 0, 0, 0]))));
}

// ===========================================================================
// 3. private_link frame/handshake/ciphertext fuzz (2,000+ buffers)
// ===========================================================================

#[test]
fn fuzz_private_link_framing_aead_and_uri() {
    let mut rng = SplitMix64::sub(3);

    // Valid baseline link
    let server_sk = rng.next_scalar_nonzero();
    let server_pk_x = mul_g_ct(server_sk).x_only_bytes();
    let valid_onion = format!("{}.onion:8332", "a".repeat(56));
    let tor_link = MastercoinConnectLink {
        endpoint: valid_onion.clone(),
        peer_xonly_pk: server_pk_x,
        network: "mainnet".into(),
        capabilities: vec!["swap".into(), "clearinghouse".into()],
        mode: "tor-strict".into(),
    };
    let tor_uri = tor_link.to_uri().expect("tor link uri");
    assert_eq!(MastercoinConnectLink::parse_uri(&tor_uri).unwrap(), tor_link);

    let local_link = MastercoinConnectLink {
        endpoint: "127.0.0.1:18443".into(),
        peer_xonly_pk: server_pk_x,
        network: "regtest".into(),
        capabilities: vec!["swap".into()],
        mode: "loopback-only".into(),
    };
    let local_uri = local_link.to_uri().expect("local link uri");
    assert_eq!(MastercoinConnectLink::parse_uri(&local_uri).unwrap(), local_link);

    // Real sealed envelope & pending client session
    let sample_pt = b"{\"method\":\"quote\",\"amount\":100000}";
    let (env, pending) = seal_private_request(&tor_link, sample_pt).expect("seal request");
    let env_wire = env.to_bytes();
    assert_eq!(PrivateRequestEnvelope::from_bytes(&env_wire).unwrap(), env);

    // 1. AEAD ChaCha20-Poly1305 round-trip + tamper rejection (600 iterations)
    for iter in 0..600usize {
        let key = rng.next_bytes32();
        let mut nonce = [0u8; 12];
        rng.fill_bytes(&mut nonce);
        let aad = rng.next_bytes(96);
        let pt = rng.next_bytes(300);
        let _ = poly1305_mac(&key, &pt);

        let (ct, tag) = aead_chacha20_poly1305_seal(&key, &nonce, &aad, &pt);
        let opened = aead_chacha20_poly1305_open(&key, &nonce, &aad, &ct, &tag)
            .unwrap_or_else(|e| panic!("AEAD roundtrip failed seed=0x{FUZZ_SEED:016x} iter={iter}: {e}"));
        assert_eq!(opened, pt);

        // Tamper tag
        let mut bad_tag = tag;
        bad_tag[rng.next_usize(16)] ^= 1u8 << rng.next_usize(8);
        assert!(
            aead_chacha20_poly1305_open(&key, &nonce, &aad, &ct, &bad_tag).is_err(),
            "AEAD accepted bad tag seed=0x{FUZZ_SEED:016x} iter={iter}"
        );
        // Tamper key
        let mut bad_key = key;
        bad_key[rng.next_usize(32)] ^= 1u8 << rng.next_usize(8);
        assert!(aead_chacha20_poly1305_open(&bad_key, &nonce, &aad, &ct, &tag).is_err());
        // Tamper nonce
        let mut bad_nonce = nonce;
        bad_nonce[rng.next_usize(12)] ^= 1u8 << rng.next_usize(8);
        assert!(aead_chacha20_poly1305_open(&key, &bad_nonce, &aad, &ct, &tag).is_err());
        // Tamper ciphertext or aad
        if !ct.is_empty() {
            let mut bad_ct = ct.clone();
            let p = rng.next_usize(bad_ct.len());
            bad_ct[p] ^= 1u8 << rng.next_usize(8);
            assert!(aead_chacha20_poly1305_open(&key, &nonce, &aad, &bad_ct, &tag).is_err());
            let trunc = &ct[..ct.len() - 1];
            assert!(aead_chacha20_poly1305_open(&key, &nonce, &aad, trunc, &tag).is_err());
        }
        if !aad.is_empty() {
            let mut bad_aad = aad.clone();
            let p = rng.next_usize(bad_aad.len());
            bad_aad[p] ^= 1u8 << rng.next_usize(8);
            assert!(aead_chacha20_poly1305_open(&key, &nonce, &bad_aad, &ct, &tag).is_err());
        }
    }

    // 2. Padding bucket, envelope, response, and HTTP frame fuzz (2,200+ buffers)
    for iter in 0..2_200usize {
        let raw = if iter < env_wire.len() {
            // Every strict truncation of a valid envelope
            env_wire[..iter].to_vec()
        } else if iter % 3 == 0 {
            rng.mutate_bytes(&env_wire)
        } else {
            rng.next_bytes(600)
        };

        // Envelope parsing: < 61 bytes must fail; zero panics anywhere
        let env_res = PrivateRequestEnvelope::from_bytes(&raw);
        if raw.len() < 61 {
            assert!(
                env_res.is_err(),
                "accepted short envelope len={} seed=0x{FUZZ_SEED:016x} iter={iter}",
                raw.len()
            );
        }

        // Response opening against real PendingClientSession: arbitrary bytes must ALWAYS fail MAC
        assert!(
            pending.open_response(&raw).is_err(),
            "open_response accepted unauthenticated bytes seed=0x{FUZZ_SEED:016x} iter={iter}"
        );

        // Unpad random/mutated buffers: never panics
        let _ = unpad_from_fixed_bucket(&raw);
        if raw.len() < 4 {
            assert!(unpad_from_fixed_bucket(&raw).is_err());
        }

        // Inner HTTP framing: never panics
        if let Ok(req) = PrivateHttpRequest::decode(&raw) {
            assert!(req.validate().is_ok());
            let re = req.encode().expect("re-encode valid decoded req");
            assert_eq!(PrivateHttpRequest::decode(&re).unwrap(), req);
        }
        if let Ok(resp) = PrivateHttpResponse::decode(&raw) {
            if let Ok(re) = resp.encode() {
                assert_eq!(PrivateHttpResponse::decode(&re).unwrap(), resp);
            }
        }
    }

    // Valid padding round-trips & invalid bucket/length rejection
    for &len in &[0usize, 1, 507, 508, 509, 1020, 4092, 16_380] {
        let mut pt = vec![0u8; len];
        rng.fill_bytes(&mut pt);
        let padded = pad_to_fixed_bucket(&pt).expect("pad");
        assert!(padded.len().is_power_of_two());
        assert_eq!(unpad_from_fixed_bucket(&padded).unwrap(), pt);
        // Corrupt length prefix beyond bucket size
        let mut bad = padded.clone();
        bad[0..4].copy_from_slice(&((padded.len() as u32) - 3).to_be_bytes());
        assert!(unpad_from_fixed_bucket(&bad).is_err());
    }
    assert!(pad_to_fixed_bucket(&vec![0u8; 200_000]).is_err());
    assert!(PrivateRequestEnvelope::from_bytes(&vec![0u8; 200_000]).is_err());

    // Invalid HTTP requests (CRLF, space, non-leading-slash, bad method, bad body len)
    for (method, path) in [
        ("TRACE", "/ok"),
        ("GET", "no-slash"),
        ("POST", "/bad\r\npath"),
        ("POST", "/bad path"),
        ("POST", "/bad\x00path"),
        ("DELETE", ""),
    ] {
        let r = PrivateHttpRequest {
            method: method.into(),
            path: path.into(),
            body: Vec::new(),
        };
        assert!(r.validate().is_err());
        assert!(r.encode().is_err());
    }
    let long_path = format!("/{}", "a".repeat(1025));
    assert!(PrivateHttpRequest {
        method: "GET".into(),
        path: long_path,
        body: Vec::new()
    }
    .encode()
    .is_err());

    // 3. Connect URI & Transport Policy fuzz (1,000+ adversarial strings)
    let tor_policy = PrivacyTransportPolicy::tor_strict("127.0.0.1:9050");
    let loop_policy = PrivacyTransportPolicy::LoopbackOnly;
    assert!(tor_policy.resolve_route(&valid_onion).is_ok());
    assert!(tor_policy.resolve_route("example.com:443").is_err());
    assert!(tor_policy.resolve_route("127.0.0.1:8332").is_err());
    assert!(tor_policy.resolve_route(&format!("{}.onion:0", "a".repeat(56))).is_err());
    assert!(tor_policy.resolve_route(&format!("{}.onion:8332", "1".repeat(56))).is_err());
    assert!(loop_policy.resolve_route("127.0.0.1:8332").is_ok());
    assert!(loop_policy.resolve_route("[::1]:8332").is_ok());
    assert!(loop_policy.resolve_route("8.8.8.8:8332").is_err());

    // Mutate valid URI bytes -> MUST fail checksum or validation
    for i in 0..tor_uri.len() {
        let mut bytes = tor_uri.as_bytes().to_vec();
        bytes[i] = if bytes[i] == b'a' { b'b' } else { b'a' };
        let mutated = String::from_utf8_lossy(&bytes);
        assert!(
            MastercoinConnectLink::parse_uri(&mutated).is_err(),
            "parse_uri accepted mutated byte {i}: {mutated} seed=0x{FUZZ_SEED:016x}"
        );
    }
    for iter in 0..1_000usize {
        let s = if iter % 2 == 0 {
            let mut m = tor_uri.clone();
            let extra = rng.next_ascii(24);
            m.push_str(&extra);
            m
        } else {
            rng.next_ascii(120)
        };
        let _ = is_valid_tor_v3_onion(&s);
        let _ = is_loopback_host(&s);
        let _ = tor_policy.resolve_route(&s);
        let _ = loop_policy.resolve_route(&s);
        let _ = MastercoinConnectLink::parse_uri(&s);
    }
    assert!(MastercoinConnectLink::parse_uri(&format!("{tor_uri}&evil=1")).is_err());
    assert!(MastercoinConnectLink::parse_uri(&format!("http://link?ep={valid_onion}")).is_err());
}

// ===========================================================================
// 4. utxo_htlc_leg, omni_p2sh_leg, omni_p2sh_spend, ln_leg, monero_leg fuzz
// ===========================================================================

#[test]
fn fuzz_swap_legs_boundaries_and_malformed_inputs() {
    let mut rng = SplitMix64::sub(4);

    let claim_sk = tx_sk_from_seed(b"fuzz-utxo-claim-sk", WireNetwork::Mainnet);
    let refund_sk = tx_sk_from_seed(b"fuzz-utxo-refund-sk", WireNetwork::Mainnet);
    let claim_pk = claim_sk.compressed_pubkey();
    let refund_pk = refund_sk.compressed_pubkey();
    let preimage = sha256(b"fuzz-htlc-preimage-32bytes");
    let hashlock = sha256(&preimage);
    let claim_dest_spk = p2pkh_script_pubkey(&hash160(&claim_pk));
    let refund_dest_spk = p2pkh_script_pubkey(&hash160(&refund_pk));
    let outpoint = OutPoint {
        txid: sha256(b"fuzz-funding-txid"),
        vout: 0,
    };

    // --- 4a. utxo_htlc_leg: Zcash transparent always fails closed ---
    for zec in [
        LegacyUtxoChain::ZcashTransparentMainnet,
        LegacyUtxoChain::ZcashTransparentTestnet,
    ] {
        assert!(LegacyUtxoHtlcDescriptor::derive(zec, &hashlock, &claim_pk, &refund_pk, 100).is_err());
    }

    // CLTV boundaries
    for bad_cltv in [0u32, 500_000_000, 500_000_001, u32::MAX] {
        assert!(utxo_build_htlc_redeem_script(&hashlock, &claim_pk, &refund_pk, bad_cltv).is_err());
    }
    for ok_cltv in [1u32, 16, 17, 127, 128, 499_999_999] {
        assert!(utxo_build_htlc_redeem_script(&hashlock, &claim_pk, &refund_pk, ok_cltv).is_ok());
    }
    assert!(utxo_build_htlc_redeem_script(&hashlock, &claim_pk, &claim_pk, 100).is_err());

    // Valid DOGE & BCH legs for signing + adversarial extraction fuzz
    for chain in [
        LegacyUtxoChain::DogecoinMainnet,
        LegacyUtxoChain::DogecoinTestnet,
        LegacyUtxoChain::BitcoinCashMainnet,
        LegacyUtxoChain::BitcoinCashTestnet,
        LegacyUtxoChain::DashMainnet,
        LegacyUtxoChain::DashTestnet,
    ] {
        let desc = LegacyUtxoHtlcDescriptor::derive(chain, &hashlock, &claim_pk, &refund_pk, 500_000)
            .expect("derive legacy HTLC");
        let funding = chain.dust_limit_atomic() + 50_000;
        let fee = 2_000;
        let mut leg = LegacyUtxoHtlcLeg {
            descriptor: desc.clone(),
            funding_outpoint: outpoint.clone(),
            funding_amount_atomic: funding,
            funding_confirmations: 6,
            min_confs: 2,
            claim_dest_script_pubkey: claim_dest_spk.clone(),
            refund_dest_script_pubkey: refund_dest_spk.clone(),
            fee_atomic: fee,
            claim_sig_bytes: Vec::new(),
            refund_sig_bytes: Vec::new(),
        };
        let csh = leg.claim_sighash().expect("claim sighash");
        let rsh = leg.refund_sighash().expect("refund sighash");
        let mut csig = claim_sk.sign_ecdsa_der(&csh);
        csig.push(chain.sighash_type());
        let mut rsig = refund_sk.sign_ecdsa_der(&rsh);
        rsig.push(chain.sighash_type());
        leg.claim_sig_bytes = csig.clone();
        leg.refund_sig_bytes = rsig;

        assert!(leg.verify_lock(funding).is_ok());
        let claim = leg.claim_with_secret(&preimage).expect("claim_with_secret");
        assert_eq!(leg.extract_secret_from_claim(&claim).unwrap(), preimage);
        assert!(leg.build_refund().is_ok());

        // Wrong sighash byte rejected
        let mut wrong_ht = leg.clone();
        *wrong_ht.claim_sig_bytes.last_mut().unwrap() ^= 0x40;
        assert!(wrong_ht.verify_lock(funding).is_err());

        // Empty, OP_RETURN, self-relock, P2WPKH destinations rejected
        for bad_spk in [
            vec![],
            vec![0x6a, 0x04, 1, 2, 3, 4],
            desc.script_pubkey.to_vec(),
            [&[0x00u8, 0x14][..], &[0x22; 20]].concat(),
        ] {
            let mut bad_leg = leg.clone();
            bad_leg.claim_dest_script_pubkey = bad_spk;
            assert!(bad_leg.verify_lock(funding).is_err());
        }

        // Amount/fee boundaries
        for (f_amt, f_fee) in [
            (0u64, 0u64),
            (chain.dust_limit_atomic() - 1, 0),
            (funding, funding),
            (funding, funding + 1),
            (i64::MAX as u64 + 1, 100),
            (u64::MAX, 100),
        ] {
            let mut bad_leg = leg.clone();
            bad_leg.funding_amount_atomic = f_amt;
            bad_leg.fee_atomic = f_fee;
            assert!(bad_leg.verify_lock(1).is_err());
        }
        // min_confs == 0 and expected_amount == 0 rejected
        let mut bad_min = leg.clone();
        bad_min.min_confs = 0;
        assert!(bad_min.verify_lock(funding).is_err());
        assert!(leg.verify_lock(0).is_err());

        // Descriptor tamper checks
        let mut bad_desc = leg.clone();
        bad_desc.descriptor.script_hash[0] ^= 1;
        assert!(bad_desc.lock_address().is_err());
        let mut bad_addr = leg.clone();
        bad_addr.descriptor.address.push('X');
        assert!(bad_addr.verify_lock(funding).is_err());
    }

    // 550+ adversarial `extract_secret_from_claim` inputs (malformed scripts, OP_PUSHDATA4 bombs,
    // falsy selectors, wrong outpoint, 31/33-byte preimages, garbage hex)
    let base_desc = LegacyUtxoHtlcDescriptor::derive(
        LegacyUtxoChain::DogecoinMainnet,
        &hashlock,
        &claim_pk,
        &refund_pk,
        500_000,
    )
    .unwrap();
    let base_leg = LegacyUtxoHtlcLeg {
        descriptor: base_desc.clone(),
        funding_outpoint: outpoint.clone(),
        funding_amount_atomic: 2_000_000,
        funding_confirmations: 6,
        min_confs: 1,
        claim_dest_script_pubkey: claim_dest_spk.clone(),
        refund_dest_script_pubkey: refund_dest_spk.clone(),
        fee_atomic: 1_000,
        claim_sig_bytes: Vec::new(),
        refund_sig_bytes: Vec::new(),
    };
    let forged_scriptsigs: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x4c],                         // truncated OP_PUSHDATA1
        vec![0x4c, 0xff, 0x01],             // oversized OP_PUSHDATA1
        vec![0x4d, 0x01],                   // truncated OP_PUSHDATA2
        vec![0x4d, 0xff, 0xff, 0x01],       // oversized OP_PUSHDATA2
        vec![0x4e, 0xff, 0xff, 0xff, 0xff], // huge OP_PUSHDATA4 bomb
        vec![0x4e, 0x01, 0x00],             // truncated OP_PUSHDATA4
        vec![0xac],                         // non-push opcode OP_CHECKSIG
        vec![0x01, 0x02],                   // truncated direct push
    ];
    for ss in forged_scriptsigs {
        let tx = Transaction {
            version: 1,
            inputs: vec![TxIn {
                previous_output: outpoint.clone(),
                script_sig: ss,
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: 1_000_000,
                script_pubkey: claim_dest_spk.clone(),
            }],
            lock_time: 0,
        };
        let art = ClaimArtifact {
            txid_or_hex: hex::encode(&tx.serialize()),
            revealed_secret: None,
        };
        assert!(base_leg.extract_secret_from_claim(&art).is_err());
    }
    for iter in 0..550usize {
        let raw = if iter % 2 == 0 {
            rng.next_bytes(220)
        } else {
            let mut ss = rng.next_bytes(160);
            if iter % 4 == 1 && !ss.is_empty() {
                ss[0] = 0x4e; // OP_PUSHDATA4 fuzz
            }
            let tx = Transaction {
                version: 1,
                inputs: vec![TxIn {
                    previous_output: outpoint.clone(),
                    script_sig: ss,
                    sequence: DEFAULT_SEQUENCE,
                    witness: Vec::new(),
                }],
                outputs: vec![TxOut {
                    value: 1_000_000,
                    script_pubkey: claim_dest_spk.clone(),
                }],
                lock_time: 0,
            };
            tx.serialize()
        };
        let art = ClaimArtifact {
            txid_or_hex: hex::encode(&raw),
            revealed_secret: None,
        };
        assert!(
            base_leg.extract_secret_from_claim(&art).is_err(),
            "extract_secret_from_claim accepted fuzz input seed=0x{FUZZ_SEED:016x} iter={iter}"
        );
    }

    // --- 4b. omni_p2sh_leg & omni_p2sh_spend fuzz (400+ iterations) ---
    assert_eq!(LOCKTIME_THRESHOLD, 500_000_000);
    assert_eq!(MAX_REFUND_LOCKTIME, 499_999_999);
    for iter in 0..300usize {
        let bad_pk = off_curve_compressed_pubkey(&mut rng);
        assert!(omni_leg_build_htlc_redeem_script(&hashlock, &bad_pk, &refund_pk, 900_000).is_err());
        assert!(omni_leg_build_htlc_redeem_script(&hashlock, &claim_pk, &bad_pk, 900_000).is_err());
        assert!(omni_spend_build_htlc_redeem_script(&bad_pk, &refund_pk, &hashlock, 900_000).is_err());
        assert!(omni_spend_build_htlc_redeem_script(&claim_pk, &bad_pk, &hashlock, 900_000).is_err());
        if iter % 3 == 0 {
            let k1 = rng.next_secret_key(WireNetwork::Mainnet).compressed_pubkey();
            let k2 = rng.next_secret_key(WireNetwork::Mainnet).compressed_pubkey();
            let h = rng.next_bytes32();
            let lt = 1 + (rng.next_u32() % MAX_REFUND_LOCKTIME);
            let s_a = omni_leg_build_htlc_redeem_script(&h, &k1, &k2, lt).expect("omni_p2sh_leg");
            let s_b = omni_spend_build_htlc_redeem_script(&k1, &k2, &h, lt).expect("omni_p2sh_spend");
            assert_eq!(
                s_a, s_b,
                "omni_p2sh_leg and omni_p2sh_spend redeem scripts diverged seed=0x{FUZZ_SEED:016x} iter={iter}"
            );
        }
    }
    for net in [
        OmniP2shNetwork::Mainnet,
        OmniP2shNetwork::Testnet,
        OmniP2shNetwork::Signet,
        OmniP2shNetwork::Regtest,
    ] {
        assert!(OmniP2shLockDescriptor::derive(net, &hashlock, &claim_pk, &refund_pk, 900_000, 0, 100).is_err());
        assert!(OmniP2shLockDescriptor::derive(net, &hashlock, &claim_pk, &refund_pk, 900_000, 1, 0).is_err());
        assert!(OmniP2shLockDescriptor::derive(
            net,
            &hashlock,
            &claim_pk,
            &refund_pk,
            900_000,
            1,
            i64::MAX as u64 + 1
        )
        .is_err());
        assert!(OmniP2shLockDescriptor::derive(net, &hashlock, &claim_pk, &refund_pk, 500_000_000, 1, 10).is_err());
        assert!(OmniP2shLockDescriptor::derive(net, &hashlock, &claim_pk, &refund_pk, 0, 1, 10).is_err());
    }

    // omni_p2sh_spend adversarial destinations, bounds & sighash
    let spend_lock = OmniP2shSpendLockDescriptor::new(claim_pk, refund_pk, hashlock, 900_000).unwrap();
    let empty_tx = Transaction {
        version: 2,
        inputs: Vec::new(),
        outputs: Vec::new(),
        lock_time: 0,
    };
    assert!(legacy_p2sh_sighash(&empty_tx, 0, &spend_lock.redeem_script).is_err());
    assert!(legacy_p2sh_sighash(&empty_tx, usize::MAX, &spend_lock.redeem_script).is_err());

    let valid_mainnet_claim = Address::p2pkh_from_pubkey(&claim_pk, WireNetwork::Mainnet).encode();
    let valid_mainnet_refund = Address::p2pkh_from_pubkey(&refund_pk, WireNetwork::Mainnet).encode();
    let lock_addr = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2sh(spend_lock.script_hash),
    }
    .encode();
    let witness_mainnet = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2wpkh(hash160(&claim_pk)),
    }
    .encode();
    let base_spend = OmniP2shSpend {
        lock: spend_lock,
        funding_outpoint: outpoint.clone(),
        funding_btc_sats: 10_000,
        property_id: 1,
        property_amount: 1_000_000,
        fee_sats: 1_000,
        network: WireNetwork::Mainnet,
        claim_dest_address: valid_mainnet_claim,
        refund_dest_address: valid_mainnet_refund,
    };
    assert!(base_spend.sign_claim(&claim_sk, &preimage).is_ok());
    assert!(base_spend.sign_refund(&refund_sk).is_ok());
    assert!(base_spend.sign_claim(&refund_sk, &preimage).is_err());
    let mut bad_pre = preimage;
    bad_pre[0] ^= 1;
    assert!(base_spend.sign_claim(&claim_sk, &bad_pre).is_err());
    for bad_addr in [
        "",
        "   ",
        EXODUS_ADDRESS,
        EXODUS_TESTNET_ADDRESS,
        &lock_addr,
        &witness_mainnet,
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        "not-an-address\x00",
    ] {
        let mut s = base_spend.clone();
        s.claim_dest_address = bad_addr.into();
        assert!(s.claim_tx_template().is_err(), "accepted bad claim addr {bad_addr:?}");
        let mut r = base_spend.clone();
        r.refund_dest_address = bad_addr.into();
        assert!(r.refund_tx_template().is_err(), "accepted bad refund addr {bad_addr:?}");
    }
    for (fund, fee, pid, pamt) in [
        (0, 0, 1, 100),
        (545, 0, 1, 100),
        (1545, 1000, 1, 100),
        (10_000, u64::MAX, 1, 100),
        (10_000, 100, 0, 100),
        (10_000, 100, 1, 0),
        (10_000, 100, 1, i64::MAX as u64 + 1),
    ] {
        let mut s = base_spend.clone();
        s.funding_btc_sats = fund;
        s.fee_sats = fee;
        s.property_id = pid;
        s.property_amount = pamt;
        assert!(s.claim_tx_template().is_err());
        assert!(s.refund_tx_template().is_err());
    }

    // --- 4c. ln_leg BOLT-11 fuzz (800+ inputs) ---
    let mut valid_invoices = Vec::new();
    for net in [
        LightningNetwork::Mainnet,
        LightningNetwork::Testnet,
        LightningNetwork::Signet,
        LightningNetwork::Regtest,
    ] {
        let inv = build_bolt11_invoice(net, 50_000, 1_800_000_000, &hashlock, 3600);
        let parsed = parse_bolt11_invoice(&inv).expect("valid bolt11");
        assert_eq!(parsed.network, net);
        assert_eq!(parsed.amount_msat, Some(50_000_000));
        assert_eq!(parsed.payment_hash, hashlock);
        assert_eq!(parsed.expiry_secs, 3600);
        // Uppercase round-trip valid
        assert!(parse_bolt11_invoice(&inv.to_ascii_uppercase()).is_ok());
        // Mixed case rejected
        let mut mixed = inv.clone().into_bytes();
        mixed[0] = mixed[0].to_ascii_uppercase();
        assert!(parse_bolt11_invoice(&String::from_utf8(mixed).unwrap()).is_err());
        valid_invoices.push(inv);
    }
    let bad_bolt11 = [
        "",
        "lnbc1",
        "lnbc0n1",
        "lnbc01n1",
        "lnbc+10n1",
        "lnbc1p1",
        "lndoge10n1",
        "lnbc10x1",
        "not_bolt11\x00",
    ];
    for s in bad_bolt11 {
        assert!(parse_bolt11_invoice(s).is_err());
    }
    for iter in 0..800usize {
        let s = if iter % 2 == 0 {
            let base = &valid_invoices[iter % valid_invoices.len()];
            let mut b = base.as_bytes().to_vec();
            let pos = rng.next_usize(b.len());
            b[pos] = if b[pos] == b'q' { b'p' } else { b'q' };
            if iter % 4 == 0 && b.len() > 2 {
                b.truncate(rng.next_usize(b.len()));
            }
            String::from_utf8_lossy(&b).into_owned()
        } else {
            rng.next_ascii(180)
        };
        assert!(
            parse_bolt11_invoice(&s).is_err(),
            "parse_bolt11_invoice accepted mutated/random input seed=0x{FUZZ_SEED:016x} iter={iter}: {s:?}"
        );
    }
    // Expired BOLT-11 rejected by LightningSwapLeg::lock_address
    let expired = build_bolt11_invoice(LightningNetwork::Regtest, 10_000, 1_000, &hashlock, 10);
    let ln_leg = LightningSwapLeg::new(
        LightningNetwork::Regtest,
        expired,
        hashlock,
        LightningRpcClient::lnd("127.0.0.1:9"),
    );
    assert!(ln_leg.lock_address().is_err());

    // --- 4d. monero_leg fuzz (400+ inputs) ---
    for len in [0usize, 1, 7, 8, 9, 69, 135, 136, 137, 272] {
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        let _ = keccak256(&buf);
        let enc = monero_base58_encode(&buf);
        let rem = [0usize, 2, 3, 5, 6, 7, 9, 10, 11][len % 8];
        assert_eq!(enc.len(), (len / 8) * 11 + rem);
    }
    let zero_le = [0u8; 32];
    let pk_a = monero_public_from_secret_le(&[1u8; 32]);
    let pk_b = monero_public_from_secret_le(&[2u8; 32]);
    for (net, ch) in [
        (MoneroNetwork::Mainnet, '4'),
        (MoneroNetwork::Stagenet, '5'),
        (MoneroNetwork::Testnet, '9'),
    ] {
        let addr = encode_monero_standard_address(net, &pk_a, &pk_b);
        assert_eq!(addr.len(), 95);
        assert!(addr.starts_with(ch));
    }
    for iter in 0..400usize {
        let amt = rng.next_u64();
        let expected = rng.next_u64();
        let confs = rng.next_u64() % 20;
        let unlock_time = if iter % 3 == 0 { 0 } else { rng.next_u64().max(1) };
        let locked = rng.next_bool();
        let ds = rng.next_bool();
        let addr = if iter % 2 == 0 { "lock_addr" } else { "wrong_addr" };
        let tr = MoneroIncomingTransfer {
            txid: "tx".into(),
            amount_piconero: amt,
            confirmations: confs,
            address: addr.into(),
            unlock_time,
            locked,
            double_spend_seen: ds,
        };
        let safe = tr.is_safe_lock("lock_addr", expected, 10);
        if safe {
            assert!(amt >= expected && addr == "lock_addr" && unlock_time == 0 && !ds && !locked && confs >= 10);
        }

        // combine_monero_spend_keys boundaries
        if iter < 4 {
            assert!(combine_monero_spend_keys(None, &zero_le).is_err());
            assert!(combine_monero_spend_keys(None, &SECP_N_BE).is_err());
            assert!(combine_monero_spend_keys(None, &[0xff; 32]).is_err());
            assert!(combine_monero_spend_keys_from_shares_be(&zero_le, &SECP_N_MINUS_1_BE).is_err());
        } else if iter % 8 == 0 {
            let mut a = [0u8; 32];
            let mut b = [0u8; 32];
            rng.fill_bytes(&mut a[8..32]);
            rng.fill_bytes(&mut b[8..32]);
            a[31] |= 1;
            b[31] |= 1;
            let ab = combine_monero_spend_keys_from_shares_be(&a, &b).expect("combine a+b");
            let ba = combine_monero_spend_keys_from_shares_be(&b, &a).expect("combine b+a");
            assert_eq!(ab, ba, "combine not commutative seed=0x{FUZZ_SEED:016x} iter={iter}");
            let mut a_le = a;
            a_le.reverse();
            let leg = MoneroAdapterLeg {
                network: MoneroNetwork::Stagenet,
                lock_spend_pk: monero_public_from_secret_le(&ab),
                lock_view_pk: pk_b,
                local_spend_share: Some(a_le),
                claim_wallet_provision: None,
                claim_dest_address: String::new(),
                refund_dest_address: String::new(),
                refund_provision: None,
                min_confs: 10,
                rpc: MoneroWalletRpcClient::new("127.0.0.1:9"),
            };
            let mut wrong = b;
            wrong[31] ^= 2;
            assert!(leg.derive_refund_spend_key(&a, &wrong).is_err());
            assert_eq!(leg.derive_refund_spend_key(&a, &b).unwrap(), ab);
            assert!(leg.derive_claim_spend_key(&wrong).is_err());
        }
    }

    // btc_evm_swap MuSig2 & timelock boundaries
    let mut pk_bob_bad = claim_pk;
    pk_bob_bad[0] = 0x04;
    assert!(musig2_key_agg(pk_bob_bad, refund_pk).is_err());
    assert!(musig2_key_agg(claim_pk, claim_pk).is_err());
    let mut negated_claim = claim_pk;
    negated_claim[0] ^= 1;
    assert!(musig2_key_agg(claim_pk, negated_claim).is_err());
    assert!(validate_btc_evm_timelocks_at_time(
        TaprootNetwork::Mainnet,
        mastercoin_swap::adapter::evm::chain_by_id(42161).unwrap(),
        72,
        1_800_000_000,
        1_800_000_000,
        1_800_001_000,
    )
    .is_err());
}

// ===========================================================================
// 5. json_strict (ln_leg + clearinghouse + journal) & safety_receipt fuzz
// ===========================================================================

#[test]
fn fuzz_json_strict_parsers_and_safety_receipt_invariants() {
    let mut rng = SplitMix64::sub(5);
    let payment_hash = sha256(b"fuzz-ln-payment-hash");
    let r_hash_b64 = base64_encode_test(&payment_hash);
    let payment_hash_hex = hex::encode(&payment_hash);
    let bolt11 = build_bolt11_invoice(
        LightningNetwork::Regtest,
        10_000,
        1_800_000_000,
        &payment_hash,
        3600,
    );

    // --- 5a. ln_leg strict JSON parser via local mock HTTP RPC (1,100+ payloads) ---
    let server = MockHttpServer::start();
    let lnd_client = LightningRpcClient::lnd(&server.addr);
    let cln_client = LightningRpcClient::cln(&server.addr);

    // Valid baseline LND & CLN responses must parse cleanly
    let valid_lnd = format!(
        r#"{{"r_hash":"{r_hash_b64}","state":"ACCEPTED","amt_paid_sat":"10000","payment_request":"{bolt11}","htlcs":[{{"expiry_height":900100}}]}}"#
    );
    server.set_json_body(&valid_lnd);
    let parsed_lnd = lnd_client.lookup_invoice_detailed(&payment_hash).expect("valid LND JSON");
    assert_eq!(parsed_lnd.paid_sats, 10_000);

    let valid_cln = format!(
        r#"{{"invoices":[{{"payment_hash":"{payment_hash_hex}","status":"accepted","amount_received_msat":"10000000msat","bolt11":"{bolt11}","htlcs":[{{"expiry_height":900100}}]}}]}}"#
    );
    server.set_json_body(&valid_cln);
    let parsed_cln = cln_client.lookup_invoice_detailed(&payment_hash).expect("valid CLN JSON");
    assert_eq!(parsed_cln.paid_sats, 10_000);

    // Curated adversarial strict-JSON corpus
    let adversarial_json: Vec<String> = vec![
        String::new(),
        "   \t\r\n  ".into(),
        "null".into(),
        "[]".into(),
        format!(r#"{valid_lnd} trailing"#),
        format!(r#"{{"state":"OPEN","state":"ACCEPTED","r_hash":"{r_hash_b64}","amt_paid_sat":"10000","payment_request":"{bolt11}"}}"#),
        format!(r#"{{"st\u0061te":"OPEN","state":"ACCEPTED","r_hash":"{r_hash_b64}","amt_paid_sat":"10000","payment_request":"{bolt11}"}}"#),
        format!(r#"{{"r_hash":"{r_hash_b64}","state":"ACCEPTED","amt_paid_sat":-1,"payment_request":"{bolt11}"}}"#),
        format!(r#"{{"r_hash":"{r_hash_b64}","state":"ACCEPTED","amt_paid_sat":10000.0,"payment_request":"{bolt11}"}}"#),
        format!(r#"{{"r_hash":"{r_hash_b64}","state":"ACCEPTED","amt_paid_sat":1e4,"payment_request":"{bolt11}"}}"#),
        format!(r#"{{"r_hash":"{r_hash_b64}","state":"ACCEPTED","amt_paid_sat":0100,"payment_request":"{bolt11}"}}"#),
        format!(r#"{{"r_hash":"{r_hash_b64}","state":"ACCEPTED","amt_paid_sat":"10000sat","payment_request":"{bolt11}"}}"#),
        format!(r#"{{"r_hash":"{r_hash_b64}","state":"ACCEPTED","amt_paid_sat":"18446744073709551616","payment_request":"{bolt11}"}}"#),
        format!(r#"{{"r_hash":"{r_hash_b64}","state":"ACCEPTED","amt_paid_sat":"","payment_request":"{bolt11}"}}"#),
        format!(r#"{{"r_hash":"{r_hash_b64}","state":"ACCEPTED","amt_paid_sat":true,"payment_request":"{bolt11}"}}"#),
        format!(r#"{{"r_hash":"{r_hash_b64}","state":"ACCEPTED","amt_paid_sat":"10000","payment_request":"{bolt11}","memo":"ok\x00bad"}}"#),
        format!(r#"{{"r_hash":"{r_hash_b64}","state":"ACCEPTED","amt_paid_sat":"10000","payment_request":"{bolt11}","memo":"\uD800"}}"#),
        format!(r#"{{"r_hash":"{r_hash_b64}","state":"ACCEPTED","amt_paid_sat":"10000","payment_request":"{bolt11}","memo":"\uDC00"}}"#),
        format!(r#"{{"r_hash":"{r_hash_b64}","state":"ACCEPTED","amt_paid_sat":"10000","payment_request":"{bolt11}","memo":"\uD800\u0041"}}"#),
        format!(r#"{{"r_hash":"{r_hash_b64}","state":"ACCEPTED","amt_paid_sat":"10000","payment_request":"{bolt11}","memo":"\x"}}"#),
        format!(r#"{{"r_hash":"{}","state":"ACCEPTED","amt_paid_sat":"10000","payment_request":"{bolt11}"}}"#, r_hash_b64.replace('+', "-").replace('/', "_")),
        format!(r#"{{"r_hash":" {r_hash_b64} ","state":"ACCEPTED","amt_paid_sat":"10000","payment_request":"{bolt11}"}}"#),
        format!(r#"{{"r_hash":"{r_hash_b64}","state":"OPEN","amt_paid_sat":"0","payment_request":"{bolt11}","htlcs":[{{"state":"ACCEPTED","amt_paid_sat":"999999","expiry_height":900100}}]}}"#),
        format!(r#"{{"r_hash":"{r_hash_b64}","state":"ACCEPTED","amt_paid_sat":"10000","payment_request":"{bolt11}","htlcs":"not-arr"}}"#),
        format!(r#"{{"r_hash":"{r_hash_b64}","state":"ACCEPTED","amt_paid_sat":"10000","payment_request":"{bolt11}","htlcs":[{{}}]}}"#),
        format!(r#"{{"invoices":[{{"payment_hash":"{payment_hash_hex}","status":"accepted","amount_received_msat":"10000xmsat","bolt11":"{bolt11}"}}]}}"#),
        format!(r#"{{"invoices":[]}}"#),
        format!(r#"{{"invoices":[{{"payment_hash":"{payment_hash_hex}","status":"accepted","amount_received_msat":"10000000msat","bolt11":"{bolt11}"}},{{"payment_hash":"{payment_hash_hex}","status":"accepted","amount_received_msat":"10000000msat","bolt11":"{bolt11}"}}]}}"#),
        // Deeply nested arrays/objects exceeding MAX_JSON_DEPTH (32)
        format!("{}{}", "[".repeat(40), "]".repeat(40)),
        format!("{}{}", "[".repeat(200), "]".repeat(200)),
        format!("{}1{}", r#"{"a":"#.repeat(40), "}".repeat(40)),
        // Strict truncation at key points of valid LND JSON
        valid_lnd[..valid_lnd.len() / 2].to_string(),
        valid_lnd[..valid_lnd.len() - 1].to_string(),
    ];

    // Memo injection test: state=OPEN must NOT be shadowed by memo text
    let memo_inject = format!(
        r#"{{"r_hash":"{r_hash_b64}","memo":"\"state\":\"ACCEPTED\",\"amt_paid_sat\":\"99999\"","state":"OPEN","amt_paid_sat":"0","payment_request":"{bolt11}"}}"#
    );
    server.set_json_body(&memo_inject);
    let injected = lnd_client.lookup_invoice_detailed(&payment_hash).expect("memo escaped");
    assert_eq!(injected.state, mastercoin_swap::ln_leg::LightningInvoiceState::Open);
    assert_eq!(injected.paid_sats, 0);

    for (i, payload) in adversarial_json.iter().enumerate() {
        server.set_json_body(payload);
        // Either LND or CLN must fail on every single malformed entry above
        if i == 22 {
            // Valid JSON where top-level state is OPEN despite nested htlcs[].state == ACCEPTED
            let v = lnd_client.lookup_invoice_detailed(&payment_hash).expect("valid JSON");
            assert_eq!(v.state, mastercoin_swap::ln_leg::LightningInvoiceState::Open);
            assert_eq!(v.paid_sats, 0);
        } else if i >= 25 && i <= 27 {
            assert!(
                cln_client.lookup_invoice_detailed(&payment_hash).is_err(),
                "CLN accepted adversarial JSON[{i}]: {payload}"
            );
        } else {
            assert!(
                lnd_client.lookup_invoice_detailed(&payment_hash).is_err(),
                "LND accepted adversarial JSON[{i}]: {payload}"
            );
        }
    }

    // Non-UTF-8 & malformed HTTP framing
    server.set_raw_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n\xff\xfe".to_vec());
    assert!(lnd_client.lookup_invoice_detailed(&payment_hash).is_err());
    server.set_raw_response(b"NOT_HTTP_AT_ALL".to_vec());
    assert!(lnd_client.chain_tip_height().is_err());

    // 1,050 randomized/truncated/mutated JSON payloads through LND + CLN + chain_tip_height
    for iter in 0..1_050usize {
        let payload = if iter < valid_lnd.len() {
            valid_lnd[..iter].to_string()
        } else if iter % 3 == 0 {
            let mut b = valid_lnd.as_bytes().to_vec();
            let pos = rng.next_usize(b.len());
            b[pos] = match iter % 6 {
                0 => 0x00,
                1 => b'"',
                2 => b'\\',
                _ => b[pos].wrapping_add(1),
            };
            String::from_utf8_lossy(&b).into_owned()
        } else if iter % 3 == 1 {
            let val = rng.next_ascii(24);
            format!(r#"{{"block_height":{val}}}"#)
        } else {
            rng.next_ascii(160)
        };
        server.set_json_body(&payload);
        if iter >= valid_lnd.len() && iter % 3 == 1 {
            let inner = payload
                .strip_prefix(r#"{"block_height":"#)
                .and_then(|s| s.strip_suffix('}'))
                .unwrap()
                .trim();
            let valid_unquoted = !inner.is_empty()
                && inner.bytes().all(|b| b.is_ascii_digit())
                && (!inner.starts_with('0') || inner == "0")
                && inner.parse::<u64>().is_ok();
            let valid_quoted = inner
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()) && d.parse::<u64>().is_ok());
            if valid_unquoted || valid_quoted {
                assert!(
                    lnd_client.chain_tip_height().is_ok(),
                    "chain_tip_height rejected valid u64 JSON seed=0x{FUZZ_SEED:016x} iter={iter}: {payload:?}"
                );
            } else {
                assert!(
                    lnd_client.chain_tip_height().is_err(),
                    "chain_tip_height accepted fuzz JSON seed=0x{FUZZ_SEED:016x} iter={iter}: {payload:?}"
                );
            }
        } else if iter % 2 == 0 {
            assert!(
                lnd_client.lookup_invoice_detailed(&payment_hash).is_err(),
                "LND accepted fuzz JSON seed=0x{FUZZ_SEED:016x} iter={iter}: {payload:?}"
            );
        } else {
            assert!(
                cln_client.lookup_invoice_detailed(&payment_hash).is_err(),
                "CLN accepted fuzz JSON seed=0x{FUZZ_SEED:016x} iter={iter}: {payload:?}"
            );
        }
    }

    // --- 5b. clearinghouse::SignedMakerQuote::from_json & journal::SwapJournalRecord::from_json fuzz (1,000+ inputs) ---
    for iter in 0..1_000usize {
        let s = if iter % 4 == 0 {
            format!("{}{}", "{".repeat(64), "}".repeat(64))
        } else if iter % 4 == 1 {
            format!(r#"{{"version":1,"version":999,"role":"maker","swap_id":"{}","bad":"\u0000"}}"#, "ab".repeat(32))
        } else {
            rng.next_ascii(240)
        };
        assert!(
            SignedMakerQuote::from_json(&s).is_err(),
            "SignedMakerQuote accepted fuzz JSON seed=0x{FUZZ_SEED:016x} iter={iter}: {s:?}"
        );
        assert!(
            SwapJournalRecord::from_json(&s).is_err(),
            "SwapJournalRecord accepted fuzz JSON seed=0x{FUZZ_SEED:016x} iter={iter}: {s:?}"
        );
    }

    // --- 5c. Randomized safety_receipt invariant fuzz across all 4 verifiers (400+ mutations) ---
    // Baseline fixtures
    let maker_int_sk = Scalar::from_be_bytes_mod_n(&sha256(b"fuzz-sr-int"));
    let maker_ref_sk = Scalar::from_be_bytes_mod_n(&sha256(b"fuzz-sr-ref"));
    let adaptor_sk = Scalar::from_be_bytes_mod_n(&sha256(b"fuzz-sr-t"));
    let maker_int_x = mul_g_ct(maker_int_sk).x_only_bytes();
    let maker_ref_x = mul_g_ct(maker_ref_sk).x_only_bytes();
    let t_pt = mul_g_ct(adaptor_sk);
    let r_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"fuzz-sr-r")));
    let alice_sk = Scalar::from_be_bytes_mod_n(&sha256(b"fuzz-sr-alice"));

    // Verify BTC-XMR happy path passes first
    assert!(
        verify_btc_xmr_preflight(
            TaprootNetwork::Mainnet,
            MoneroNetwork::Mainnet,
            200_000,
            1_500,
            72,
            &maker_int_x,
            &maker_ref_x,
            t_pt,
        )
        .verdict_safe_to_sign
    );

    // BTC-MSC fixture
    let omni_taker_sk = tx_sk_from_seed(b"fuzz-sr-omni-t", WireNetwork::Mainnet);
    let omni_maker_sk = tx_sk_from_seed(b"fuzz-sr-omni-m", WireNetwork::Mainnet);
    let btc_refund_addr = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2tr(maker_ref_x),
    }
    .encode();
    let omni_claim_addr = Address::p2pkh_from_pubkey(&omni_taker_sk.compressed_pubkey(), WireNetwork::Mainnet).encode();
    let omni_refund_addr = Address::p2pkh_from_pubkey(&omni_maker_sk.compressed_pubkey(), WireNetwork::Mainnet).encode();
    let agg_msc = agg_internal_xonly(&maker_int_x, t_pt).expect("agg msc");
    let desc_msc = TaprootLockDescriptor::derive(TaprootNetwork::Mainnet, agg_msc, maker_ref_x, 120).unwrap();
    let claim_sh = sha256(b"fuzz-sr-msc-sighash");
    let presig_msc = bip340_adaptor_presign_agg_internal(
        maker_int_sk,
        t_pt,
        Some(&desc_msc.merkle_root),
        &claim_sh,
        &sha256(b"fuzz-sr-msc-nonce"),
    )
    .unwrap();
    let mut base_msc = BtcMscPreflightInput {
        btc_network: TaprootNetwork::Mainnet,
        omni_network: WireNetwork::Mainnet,
        funding_order: BtcMscFundingOrder::OmniLocksFirst,
        current_btc_height: 890_000,
        btc_funding_confirmations: 0,
        btc_amount_sats: 200_000,
        btc_fee_sats: 1_500,
        btc_csv_blocks: 120,
        btc_maker_internal_xonly: maker_int_x,
        btc_maker_refund_xonly: maker_ref_x,
        adaptor_point_t: t_pt,
        swap_id: [0u8; 32],
        adaptor_presig: Some(presig_msc),
        btc_claim_sighash: Some(claim_sh),
        adaptor_point_ed: None,
        cross_curve_dleq: None,
        btc_refund_dest_address: btc_refund_addr.clone(),
        expected_btc_p2tr_address: None,
        omni_property_id: 1,
        omni_property_amount: 100_000_000,
        omni_funding_btc_sats: 10_000,
        omni_fee_sats: 1_500,
        omni_taker_pubkey: omni_taker_sk.compressed_pubkey(),
        omni_maker_pubkey: omni_maker_sk.compressed_pubkey(),
        omni_preimage_hash: sha256(&adaptor_sk.to_be_bytes()),
        omni_refund_locktime: 890_072,
        omni_claim_dest_address: omni_claim_addr,
        omni_refund_dest_address: omni_refund_addr,
        expected_omni_p2sh_address: None,
    };
    base_msc.swap_id = compute_btc_msc_swap_id(&base_msc);
    let base_msc_receipt = verify_btc_msc_preflight(&base_msc);
    assert!(
        !base_msc_receipt.verdict_safe_to_sign,
        "hybrid BTC-MSC baseline must fail closed on origin/main (public T/H cannot prove sha256(t)==H, and P_maker+T lacks 2-of-2 MuSig2 custody)"
    );
    let base_msc_failed: Vec<&str> = base_msc_receipt.failed_checks().iter().map(|c| c.id).collect();
    assert_eq!(
        base_msc_failed,
        vec!["cross_leg_th_correspondence", "btc_adaptor_custody"],
        "clean BTC-MSC baseline should fail ONLY the two unconditional fail-closed checks, got {base_msc_failed:?}"
    );

    // BTC-USDT-Arb fixture
    let now_unix = 1_800_000_000u64;
    let t0_unix = now_unix + 2_700;
    let t1_unix = t0_unix + 72 * 600 + 93_600;
    let code_hash = sha256(b"fuzz-sr-escrow-bytecode");
    let base_arb = BtcUsdtArbPreflightInput {
        btc_network: TaprootNetwork::Mainnet,
        evm_chain_id: 42161,
        escrow: [0xEE; 20],
        evm_asset: CANONICAL_ARBITRUM_ONE_USDT,
        allow_custom_erc20: false,
        btc_amount_sats: 150_000,
        btc_fee_sats: 1_200,
        evm_amount_atomic: 150_000_000,
        planned_erc20_approve_amount: 150_000_000,
        csv_btc_blocks: 72,
        evm_depositor: [0x11; 20],
        evm_recipient: [0x22; 20],
        btc_locker_pubkey: mul_g_ct(maker_int_sk).to_compressed_bytes(),
        evm_depositor_btc_pubkey: mul_g_ct(alice_sk).to_compressed_bytes(),
        btc_locker_refund_xonly: maker_ref_x,
        btc_refund_dest_address: btc_refund_addr,
        expected_btc_p2tr_address: None,
        adaptor_point_t: t_pt,
        evm_refund_point_r: r_pt,
        t0_unix,
        t1_unix,
        escrow_nonce: 7,
        expected_escrow_code_hash: Some(code_hash),
        observed_evm_state: Some(ObservedEvmEscrowState::clean_immutable(
            42161,
            290_000_001,
            now_unix + 60,
            EvmSwapStage::Ready,
            code_hash,
            true,
        )),
    };
    assert!(
        verify_btc_usdt_arb_preflight_at_time(&base_arb, now_unix).verdict_safe_to_sign,
        "baseline BTC-USDT-Arb fixture must pass"
    );

    // Shielded Vault fixture
    let holder_pk = tx_sk_from_seed(b"fuzz-vault-h", WireNetwork::Mainnet).compressed_pubkey();
    let op1 = tx_sk_from_seed(b"fuzz-vault-o1", WireNetwork::Mainnet).compressed_pubkey();
    let op2 = tx_sk_from_seed(b"fuzz-vault-o2", WireNetwork::Mainnet).compressed_pubkey();
    let op3 = tx_sk_from_seed(b"fuzz-vault-o3", WireNetwork::Mainnet).compressed_pubkey();
    let exit_pre = sha256(b"fuzz-vault-exit");
    let vault = VaultDescriptor::new(
        VaultOuterForm::P2wsh,
        1_000_000,
        holder_pk,
        [op1, op2, op3],
        890_000,
        sha256(&exit_pre),
    )
    .unwrap();
    let base_vault = ShieldedVaultPreflightInput {
        denomination_sats: 1_000_000,
        holder_pubkey: holder_pk,
        operator_pubkeys: [op1, op2, op3],
        funding_height: 890_000,
        vault_outpoint: VaultOutpoint {
            tx_hash: sha256(b"fuzz-vault-funding"),
            vout: 0,
        },
        note_commitment: tx_sk_from_seed(b"fuzz-vault-note", WireNetwork::Mainnet).compressed_pubkey(),
        exit_preimage: exit_pre,
        presented_script_pubkey: vault.script_pubkey().unwrap(),
        revealed_witness_script: vault.witness_script(),
        exit_fee_rate_sat_per_vb: 25,
    };
    assert!(
        verify_shielded_vault_preflight(&base_vault).verdict_safe_to_sign,
        "baseline ShieldedVault fixture must pass"
    );

    let off_curve_pt = AffinePoint {
        x: Fe::ONE,
        y: Fe::ONE,
        infinity: false,
    };
    let mut xmr_hits = [0usize; 10];
    let mut msc_hits = [0usize; 9];
    let mut arb_hits = [0usize; 18];
    let mut vault_hits = [0usize; 9];

    for iter in 0..400usize {
        let k = iter / 4;
        match iter % 4 {
            0 => {
                // Mutate one safety invariant of BTC-XMR (dispatch on k so no aliasing with iter % 4).
                let arm = k % xmr_hits.len();
                xmr_hits[arm] += 1;
                let ((bn, xn, amt, fee, csv, pm, pr, tp), expected_check) = match arm {
                    0 => ((TaprootNetwork::Mainnet, MoneroNetwork::Stagenet, 200_000, 1_500, 72, maker_int_x, maker_ref_x, t_pt), "network_parity"),
                    1 => ((TaprootNetwork::Mainnet, MoneroNetwork::Mainnet, 999, 141, 72, maker_int_x, maker_ref_x, t_pt), "amounts_and_fees"),
                    2 => ((TaprootNetwork::Mainnet, MoneroNetwork::Mainnet, 1_000, 140, 72, maker_int_x, maker_ref_x, t_pt), "amounts_and_fees"),
                    3 => ((TaprootNetwork::Mainnet, MoneroNetwork::Mainnet, 1_000, 500, 72, maker_int_x, maker_ref_x, t_pt), "amounts_and_fees"),
                    4 => ((TaprootNetwork::Mainnet, MoneroNetwork::Mainnet, 200_000, 1_500, 23, maker_int_x, maker_ref_x, t_pt), "csv_timelock_floor"),
                    5 => ((TaprootNetwork::Testnet, MoneroNetwork::Testnet, 200_000, 1_500, 5, maker_int_x, maker_ref_x, t_pt), "csv_timelock_floor"),
                    6 => ((TaprootNetwork::Mainnet, MoneroNetwork::Mainnet, 200_000, 1_500, 72, maker_int_x, maker_ref_x, mul_g_ct(maker_int_sk)), "rogue_key_collapse_guard"),
                    7 => ((TaprootNetwork::Mainnet, MoneroNetwork::Mainnet, 200_000, 1_500, 72, maker_int_x, maker_ref_x, AffinePoint::INFINITY), "rogue_key_collapse_guard"),
                    8 => ((TaprootNetwork::Mainnet, MoneroNetwork::Mainnet, 200_000, 1_500, 72, maker_int_x, maker_ref_x, off_curve_pt), "rogue_key_collapse_guard"),
                    _ => {
                        let p_m = AffinePoint::lift_x(&maker_int_x).unwrap();
                        ((TaprootNetwork::Mainnet, MoneroNetwork::Mainnet, 200_000, 1_500, 72, maker_int_x, maker_ref_x, point_add(p_m, p_m).neg()), "rogue_key_collapse_guard")
                    }
                };
                let r = verify_btc_xmr_preflight(bn, xn, amt, fee, csv, &pm, &pr, tp);
                assert!(
                    !r.verdict_safe_to_sign && r.enforce_safe_to_sign().is_err(),
                    "BTC-XMR accepted safety violation arm={arm} seed=0x{FUZZ_SEED:016x} iter={iter}"
                );
                assert!(
                    r.failed_checks().iter().any(|c| c.id == expected_check),
                    "BTC-XMR arm={arm} expected failed check {expected_check}, got {:?} seed=0x{FUZZ_SEED:016x} iter={iter}",
                    r.failed_checks().iter().map(|c| c.id).collect::<Vec<_>>()
                );
                assert!(r.render_json().contains("REFUSE_TO_SIGN"));
            }
            1 => {
                // Mutate BTC-MSC: prove each mutation triggers its own expected check failure
                // IN ADDITION TO the baseline `cross_leg_th_correspondence` refusal.
                let arm = k % msc_hits.len();
                msc_hits[arm] += 1;
                let mut m = base_msc.clone();
                let expected_check = match arm {
                    0 => { m.omni_network = WireNetwork::Testnet; "network_parity" }
                    1 => { m.btc_fee_sats = m.btc_amount_sats; "amounts_and_fees" }
                    2 => { m.omni_claim_dest_address = EXODUS_ADDRESS.into(); "omni_and_btc_destinations_safe" }
                    3 => { m.omni_refund_dest_address = "bad\"\n\\\x00addr".into(); "omni_and_btc_destinations_safe" }
                    4 => { m.omni_refund_locktime = 500_000_000; "omni_p2sh_htlc_absolute_cltv" }
                    5 => { m.omni_refund_locktime = 890_000; "timelock_ordering_safety_margin" }
                    6 => { m.swap_id[rng.next_usize(32)] ^= 1; "cross_leg_secret_binding" }
                    7 => { m.adaptor_point_t = AffinePoint::INFINITY; "pubkeys_on_curve_and_distinct" }
                    _ => { m.adaptor_point_ed = Some([1u8; 32]); "cross_leg_secret_binding" }
                };
                let r = verify_btc_msc_preflight(&m);
                assert!(
                    !r.verdict_safe_to_sign && r.enforce_safe_to_sign().is_err(),
                    "BTC-MSC accepted unsafe input arm={arm} seed=0x{FUZZ_SEED:016x} iter={iter}"
                );
                let failed: Vec<&str> = r.failed_checks().iter().map(|c| c.id).collect();
                assert!(
                    failed.contains(&"cross_leg_th_correspondence"),
                    "BTC-MSC arm={arm} lost cross_leg_th_correspondence refusal: {failed:?}"
                );
                assert!(
                    failed.contains(&expected_check),
                    "BTC-MSC arm={arm} expected failed check {expected_check}, got {failed:?} seed=0x{FUZZ_SEED:016x} iter={iter}"
                );
                let _ = r.render_json();
                let _ = r.render_human();
            }
            2 => {
                // Mutate one safety invariant of BTC-USDT-Arb (dispatch on k).
                let arm = k % arb_hits.len();
                arb_hits[arm] += 1;
                let mut m = base_arb.clone();
                let mut clk = now_unix;
                let expected_check = match arm {
                    0 => { clk = 0; "local_clock_plausible" }
                    1 => { m.btc_network = TaprootNetwork::Signet; "network_parity" }
                    2 => { m.evm_chain_id = 999_999; "network_parity" }
                    3 => { m.evm_asset = [0x99; 20]; "canonical_asset_and_addresses" }
                    4 => { m.planned_erc20_approve_amount = u128::MAX; "amounts_and_exact_approve_cap" }
                    5 => { m.evm_amount_atomic = 0; "amounts_and_exact_approve_cap" }
                    6 => { m.csv_btc_blocks = 12; "arbitrum_force_inclusion_timelock_margin" }
                    7 => { m.t1_unix = m.t0_unix + 100; "arbitrum_force_inclusion_timelock_margin" }
                    8 => { m.observed_evm_state = None; "observed_evm_escrow_required" }
                    9 => { m.observed_evm_state.as_mut().unwrap().chain_id = 1; "observed_evm_chain_id" }
                    10 => { m.observed_evm_state.as_mut().unwrap().escrow_code_non_empty = false; "immutable_escrow_bytecode_pin" }
                    11 => { m.observed_evm_state.as_mut().unwrap().escrow_has_proxy_or_mutable_opcodes = true; "immutable_escrow_bytecode_pin" }
                    12 => { m.observed_evm_state.as_mut().unwrap().escrow_runtime_code_hash[0] ^= 1; "immutable_escrow_bytecode_pin" }
                    13 => { m.observed_evm_state.as_mut().unwrap().token_paused = true; "stablecoin_blacklist_pause_and_balance" }
                    14 => { m.observed_evm_state.as_mut().unwrap().escrow_blacklisted = true; "stablecoin_blacklist_pause_and_balance" }
                    15 => { m.observed_evm_state.as_mut().unwrap().observed_token_decimals = Some(18); "stablecoin_blacklist_pause_and_balance" }
                    16 => { m.observed_evm_state.as_mut().unwrap().observed_escrow_token_balance = Some(1); "stablecoin_blacklist_pause_and_balance" }
                    _ => { m.observed_evm_state.as_mut().unwrap().stage = EvmSwapStage::Pending; "early_abort_pending_closure" }
                };
                let r = verify_btc_usdt_arb_preflight_at_time(&m, clk);
                assert!(
                    !r.verdict_safe_to_sign && r.enforce_safe_to_sign().is_err(),
                    "BTC-USDT-Arb accepted safety violation arm={arm} seed=0x{FUZZ_SEED:016x} iter={iter}"
                );
                assert!(
                    r.failed_checks().iter().any(|c| c.id == expected_check),
                    "BTC-USDT-Arb arm={arm} expected failed check {expected_check}, got {:?} seed=0x{FUZZ_SEED:016x} iter={iter}",
                    r.failed_checks().iter().map(|c| c.id).collect::<Vec<_>>()
                );
                let _ = r.render_json();
            }
            _ => {
                // Mutate one safety invariant of ShieldedVault (dispatch on k).
                let arm = k % vault_hits.len();
                vault_hits[arm] += 1;
                let mut m = base_vault.clone();
                let expected_check = match arm {
                    0 => { m.denomination_sats = 12345; "canonical_vault_descriptor" }
                    1 => { m.operator_pubkeys[1] = m.operator_pubkeys[0]; "canonical_vault_descriptor" }
                    2 => { m.operator_pubkeys[0] = m.holder_pubkey; "canonical_vault_descriptor" }
                    3 => { m.exit_preimage[rng.next_usize(32)] ^= 1; "wallet_verify_vault_no_operator_only_path" }
                    4 => {
                        let mut mutated = rng.mutate_bytes(&m.presented_script_pubkey);
                        if mutated == m.presented_script_pubkey {
                            mutated[0] ^= 1;
                        }
                        m.presented_script_pubkey = mutated;
                        "wallet_verify_vault_no_operator_only_path"
                    }
                    5 => {
                        let mut mutated = rng.mutate_bytes(&m.revealed_witness_script);
                        if mutated == m.revealed_witness_script {
                            mutated[0] ^= 1;
                        }
                        m.revealed_witness_script = mutated;
                        "wallet_verify_vault_no_operator_only_path"
                    }
                    6 => { m.funding_height = 0; "wallet_verify_vault_no_operator_only_path" }
                    7 => { m.funding_height = 500_000_000; "canonical_vault_descriptor" }
                    _ => { m.exit_fee_rate_sat_per_vb = 1_000_000; "unilateral_cltv_exit_tx_verified" }
                };
                let r = verify_shielded_vault_preflight(&m);
                assert!(
                    !r.verdict_safe_to_sign && r.enforce_safe_to_sign().is_err(),
                    "ShieldedVault accepted safety violation arm={arm} seed=0x{FUZZ_SEED:016x} iter={iter}"
                );
                assert!(
                    r.failed_checks().iter().any(|c| c.id == expected_check),
                    "ShieldedVault arm={arm} expected failed check {expected_check}, got {:?} seed=0x{FUZZ_SEED:016x} iter={iter}",
                    r.failed_checks().iter().map(|c| c.id).collect::<Vec<_>>()
                );
            }
        }
    }

    assert!(
        xmr_hits.iter().all(|&c| c > 0),
        "uncovered BTC-XMR mutation arm: {xmr_hits:?}"
    );
    assert!(
        msc_hits.iter().all(|&c| c > 0),
        "uncovered BTC-MSC mutation arm: {msc_hits:?}"
    );
    assert!(
        arb_hits.iter().all(|&c| c > 0),
        "uncovered BTC-USDT-Arb mutation arm: {arb_hits:?}"
    );
    assert!(
        vault_hits.iter().all(|&c| c > 0),
        "uncovered ShieldedVault mutation arm: {vault_hits:?}"
    );
}
