//! Secure, Private, Fail-Closed Protocol Linking (`private_link`).
//!
//! Enables users, wallets, dApps, Makers, and Clearinghouse peers to link into
//! Mastercoin with zero clearnet IP/DNS leaks, cryptographic peer identity
//! pinning, end-to-end authenticated encryption, and fixed-bucket traffic
//! padding — using 100% `std`-only Rust and **zero** external `crates.io`
//! dependencies:
//!
//! 1. **Fail-Closed `PrivacyTransportPolicy`**:
//!    - `TorStrict`: permits ONLY validated 56-char Tor v3 `.onion:port`
//!      endpoints (always routed via SOCKS5 `ATYP = 0x03`, zero local OS DNS)
//!      and optional explicit loopback (`127.0.0.1` / `[::1]`). Refuses every
//!      clearnet IP or hostname so misconfiguration can never silently leak IP.
//!    - `TorAllTraffic`: routes every remote target through SOCKS5 (no direct TCP).
//!    - `LoopbackOnly`: refuses all non-loopback targets (for local daemons).
//! 2. **Self-Authenticating `MastercoinConnectLink` (`mastercoin://link?...`)**:
//!    - Pins the peer's 32-byte x-only `secp256k1` identity key (`pk`), network,
//!      capabilities, endpoint, privacy mode, and 4-byte domain-separated SHA-256
//!      checksum. Prevents MITM, phishing, and DNS spoofing.
//! 3. **RFC 8439 ChaCha20-Poly1305 + Ephemeral `secp256k1` ECDH + Fixed-Bucket
//!    Padding (`PrivateEnvelope`, `PrivateLinkServer`, `PrivateLinkClient`)**:
//!    - Ephemeral `secp256k1` ECDH key agreement pinned to the server's `pk`
//!      with separate unidirectional `req_key` / `resp_key`, constant-time
//!      Poly1305 verification, bounded replay cache, volatile secret zeroization,
//!      and power-of-two fixed-size padding (`512 B` .. `128 KiB`).

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{compiler_fence, AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::btc_rpc::connect_tcp_or_socks5;
use crate::dleq::fill_os_random;
use crate::secp340::{mul_g_ct, scalar_mul_ct, AffinePoint, Scalar};
use crate::swap_leg::SwapError;

pub const MAX_PRIVATE_PLAINTEXT_BYTES: usize = 131_068; // 128 KiB - 4-byte length prefix
pub const MAX_ENVELOPE_WIRE_BYTES: usize = 140_000;
pub const MAX_ENVELOPE_CLOCK_SKEW_SECS: u64 = 120;
const ENVELOPE_TS_MAGIC: &[u8; 4] = b"PLTS";
const ENVELOPE_TS_HEADER_LEN: usize = 12; // "PLTS" (4B) || unix_secs_be (8B)
const PADDING_BUCKETS: &[usize] = &[512, 4_096, 16_384, 65_536, 131_072];
const MAX_REPLAY_CACHE: usize = 65_536;
const MAX_CONCURRENT_CONNS: usize = 16;
const REQUEST_DEADLINE: Duration = Duration::from_secs(15);

fn now_unix_secs() -> Result<u64, SwapError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| SwapError::InvalidState("system clock precedes UNIX epoch".into()))
}

#[inline(never)]
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// 1. RFC 8439 ChaCha20-Poly1305 AEAD (Zero External Dependencies)
// ---------------------------------------------------------------------------

#[inline(always)]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865; // "expa"
    state[1] = 0x3320_646e; // "nd 3"
    state[2] = 0x7962_2d32; // "2-by"
    state[3] = 0x6b20_6574; // "te k"
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..(i + 1) * 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..(i + 1) * 4].try_into().unwrap());
    }

    let mut working = state;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = working[i].wrapping_add(state[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut counter = initial_counter;
    for chunk in data.chunks_mut(64) {
        let mut block = chacha20_block(key, counter, nonce);
        for (d, k) in chunk.iter_mut().zip(block.iter()) {
            *d ^= *k;
        }
        zeroize_bytes(&mut block);
        counter = counter.wrapping_add(1);
    }
}

/// RFC 8439 Poly1305 one-time MAC using exact 26-bit limb arithmetic (`mod 2^130 - 5`).
pub fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    // Clamp r = otk[0..16]
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&otk[0..16]);
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;

    let t0 = u32::from_le_bytes(r_bytes[0..4].try_into().unwrap()) as u64;
    let t1 = u32::from_le_bytes(r_bytes[4..8].try_into().unwrap()) as u64;
    let t2 = u32::from_le_bytes(r_bytes[8..12].try_into().unwrap()) as u64;
    let t3 = u32::from_le_bytes(r_bytes[12..16].try_into().unwrap()) as u64;

    let r0 = t0 & 0x03ff_ffff;
    let r1 = ((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff;
    let r2 = ((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff;
    let r3 = ((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff;
    let r4 = t3 >> 8;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let mut h0: u64 = 0;
    let mut h1: u64 = 0;
    let mut h2: u64 = 0;
    let mut h3: u64 = 0;
    let mut h4: u64 = 0;

    for chunk in msg.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1; // append 0x01 byte above highest message byte

        let b0 = u32::from_le_bytes(block[0..4].try_into().unwrap()) as u64;
        let b1 = u32::from_le_bytes(block[4..8].try_into().unwrap()) as u64;
        let b2 = u32::from_le_bytes(block[8..12].try_into().unwrap()) as u64;
        let b3 = u32::from_le_bytes(block[12..16].try_into().unwrap()) as u64;
        let b4 = block[16] as u64;

        h0 += b0 & 0x03ff_ffff;
        h1 += ((b0 >> 26) | (b1 << 6)) & 0x03ff_ffff;
        h2 += ((b1 >> 20) | (b2 << 12)) & 0x03ff_ffff;
        h3 += ((b2 >> 14) | (b3 << 18)) & 0x03ff_ffff;
        h4 += (b3 >> 8) | (b4 << 24);

        let d0 = (h0 as u128) * (r0 as u128)
            + (h1 as u128) * (s4 as u128)
            + (h2 as u128) * (s3 as u128)
            + (h3 as u128) * (s2 as u128)
            + (h4 as u128) * (s1 as u128);
        let d1 = (h0 as u128) * (r1 as u128)
            + (h1 as u128) * (r0 as u128)
            + (h2 as u128) * (s4 as u128)
            + (h3 as u128) * (s3 as u128)
            + (h4 as u128) * (s2 as u128);
        let d2 = (h0 as u128) * (r2 as u128)
            + (h1 as u128) * (r1 as u128)
            + (h2 as u128) * (r0 as u128)
            + (h3 as u128) * (s4 as u128)
            + (h4 as u128) * (s3 as u128);
        let d3 = (h0 as u128) * (r3 as u128)
            + (h1 as u128) * (r2 as u128)
            + (h2 as u128) * (r1 as u128)
            + (h3 as u128) * (r0 as u128)
            + (h4 as u128) * (s4 as u128);
        let d4 = (h0 as u128) * (r4 as u128)
            + (h1 as u128) * (r3 as u128)
            + (h2 as u128) * (r2 as u128)
            + (h3 as u128) * (r1 as u128)
            + (h4 as u128) * (r0 as u128);

        let mut c: u128;
        c = d0 >> 26;
        h0 = (d0 as u64) & 0x03ff_ffff;
        let d1 = d1 + c;
        c = d1 >> 26;
        h1 = (d1 as u64) & 0x03ff_ffff;
        let d2 = d2 + c;
        c = d2 >> 26;
        h2 = (d2 as u64) & 0x03ff_ffff;
        let d3 = d3 + c;
        c = d3 >> 26;
        h3 = (d3 as u64) & 0x03ff_ffff;
        let d4 = d4 + c;
        c = d4 >> 26;
        h4 = (d4 as u64) & 0x03ff_ffff;
        h0 += (c as u64) * 5;
        let c0 = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c0;
    }

    // Final carry propagation and conditional subtraction of 2^130 - 5
    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    // Select h if g4 borrowed (bit 63 set), else select g
    let mask = (g4 >> 63).wrapping_sub(1);
    let nmask = !mask;
    h0 = (h0 & nmask) | (g0 & mask);
    h1 = (h1 & nmask) | (g1 & mask);
    h2 = (h2 & nmask) | (g2 & mask);
    h3 = (h3 & nmask) | (g3 & mask);
    h4 = (h4 & nmask) | (g4 & mask);

    // Pack h into 128-bit little-endian + add s = otk[16..32] mod 2^128
    let f0 = ((h0) | (h1 << 26)) as u32 as u64;
    let f1 = ((h1 >> 6) | (h2 << 20)) as u32 as u64;
    let f2 = ((h2 >> 12) | (h3 << 14)) as u32 as u64;
    let f3 = ((h3 >> 18) | (h4 << 8)) as u32 as u64;

    let mut acc = f0 + (u32::from_le_bytes(otk[16..20].try_into().unwrap()) as u64);
    let w0 = acc as u32;
    acc = f1 + (u32::from_le_bytes(otk[20..24].try_into().unwrap()) as u64) + (acc >> 32);
    let w1 = acc as u32;
    acc = f2 + (u32::from_le_bytes(otk[24..28].try_into().unwrap()) as u64) + (acc >> 32);
    let w2 = acc as u32;
    acc = f3 + (u32::from_le_bytes(otk[28..32].try_into().unwrap()) as u64) + (acc >> 32);
    let w3 = acc as u32;

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&w0.to_le_bytes());
    tag[4..8].copy_from_slice(&w1.to_le_bytes());
    tag[8..12].copy_from_slice(&w2.to_le_bytes());
    tag[12..16].copy_from_slice(&w3.to_le_bytes());
    tag
}

fn poly1305_aead_input(aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let aad_pad = (16 - (aad.len() % 16)) % 16;
    let ct_pad = (16 - (ciphertext.len() % 16)) % 16;
    let mut mac_data = Vec::with_capacity(aad.len() + aad_pad + ciphertext.len() + ct_pad + 16);
    mac_data.extend_from_slice(aad);
    mac_data.resize(mac_data.len() + aad_pad, 0);
    mac_data.extend_from_slice(ciphertext);
    mac_data.resize(mac_data.len() + ct_pad, 0);
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac_data
}

/// Seal `plaintext` under RFC 8439 ChaCha20-Poly1305, returning `(ciphertext, tag)`.
pub fn aead_chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let mut block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[0..32]);
    zeroize_bytes(&mut block0);

    let mut ciphertext = plaintext.to_vec();
    chacha20_xor(key, 1, nonce, &mut ciphertext);
    let mac_input = poly1305_aead_input(aad, &ciphertext);
    let tag = poly1305_mac(&otk, &mac_input);
    zeroize_bytes(&mut otk);
    (ciphertext, tag)
}

/// Open `ciphertext` under RFC 8439 ChaCha20-Poly1305 (verifies constant-time MAC before decrypting).
pub fn aead_chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, SwapError> {
    let mut block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[0..32]);
    zeroize_bytes(&mut block0);

    let mac_input = poly1305_aead_input(aad, ciphertext);
    let expected = poly1305_mac(&otk, &mac_input);
    zeroize_bytes(&mut otk);
    if !ct_eq_16(&expected, tag) {
        return Err(SwapError::Crypto(
            "ChaCha20-Poly1305 authentication tag mismatch".into(),
        ));
    }

    let mut plaintext = ciphertext.to_vec();
    chacha20_xor(key, 1, nonce, &mut plaintext);
    Ok(plaintext)
}

// ---------------------------------------------------------------------------
// 2. Fail-Closed Privacy Transport Policy (No Clearnet or DNS Leaks)
// ---------------------------------------------------------------------------

/// Validate a Tor v3 `.onion` hostname (56 lowercase RFC 4648 base32 chars + `.onion`).
pub fn is_valid_tor_v3_onion(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    let Some(stem) = lower.strip_suffix(".onion") else {
        return false;
    };
    if stem.len() != 56 {
        return false;
    }
    stem.bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
}

pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim_matches(|c| c == '[' || c == ']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

/// Fail-closed network transport policy preventing clearnet IP/DNS metadata leaks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrivacyTransportPolicy {
    /// Strictest default for remote peers: ONLY Tor v3 `.onion` endpoints routed
    /// through `socks5_proxy` (zero local OS DNS!), plus optional loopback for local testing.
    TorStrict {
        socks5_proxy: String,
        allow_loopback: bool,
    },
    /// Routes all remote targets through `socks5_proxy` (never direct TCP to clearnet).
    TorAllTraffic {
        socks5_proxy: String,
        allow_loopback: bool,
    },
    /// Refuses all non-loopback endpoints (for local desktop/wallet/MCP daemons).
    LoopbackOnly,
}

impl PrivacyTransportPolicy {
    pub fn tor_strict(socks5_proxy: impl Into<String>) -> Self {
        Self::TorStrict {
            socks5_proxy: socks5_proxy.into(),
            allow_loopback: false,
        }
    }

    /// Validate `target` (`host:port`) against this policy and return `Some(socks5_proxy)`
    /// for proxied connections or `None` for permitted loopback connections.
    pub fn resolve_route(&self, target: &str) -> Result<Option<&str>, SwapError> {
        if target.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err(SwapError::InvalidProof(
                "target endpoint contains forbidden control/whitespace characters".into(),
            ));
        }
        let (host, port_str) = target
            .rsplit_once(':')
            .ok_or_else(|| SwapError::InvalidProof(format!("endpoint missing port: '{target}'")))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| SwapError::InvalidProof(format!("invalid port in '{target}'")))?;
        if port == 0 {
            return Err(SwapError::InvalidProof("endpoint port must be > 0".into()));
        }

        let loopback = is_loopback_host(host);
        match self {
            PrivacyTransportPolicy::LoopbackOnly => {
                if loopback {
                    Ok(None)
                } else {
                    Err(SwapError::InvalidState(format!(
                        "LoopbackOnly policy blocked non-loopback target '{target}'"
                    )))
                }
            }
            PrivacyTransportPolicy::TorStrict {
                socks5_proxy,
                allow_loopback,
            } => {
                if loopback {
                    if *allow_loopback {
                        return Ok(None);
                    }
                    return Err(SwapError::InvalidState(format!(
                        "TorStrict policy blocked loopback target '{target}'"
                    )));
                }
                if !is_valid_tor_v3_onion(host) {
                    return Err(SwapError::InvalidState(format!(
                        "TorStrict policy refused non-Tor-v3 target '{target}' (fail-closed clearnet block)"
                    )));
                }
                Ok(Some(socks5_proxy.as_str()))
            }
            PrivacyTransportPolicy::TorAllTraffic {
                socks5_proxy,
                allow_loopback,
            } => {
                if loopback && *allow_loopback {
                    return Ok(None);
                }
                Ok(Some(socks5_proxy.as_str()))
            }
        }
    }

    /// Connect to `target` strictly enforcing this privacy policy.
    pub fn connect(&self, target: &str, timeout_ms: u64) -> Result<TcpStream, SwapError> {
        let proxy = self.resolve_route(target)?;
        connect_tcp_or_socks5(target, proxy, timeout_ms)
    }
}

// ---------------------------------------------------------------------------
// 3. Self-Authenticating `mastercoin://link?...` Connect URI
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MastercoinConnectLink {
    pub endpoint: String,
    /// Pinned 32-byte BIP-340 / secp256k1 x-only server identity public key.
    pub peer_xonly_pk: [u8; 32],
    /// Network domain (`"mainnet"`, `"signet"`, `"regtest"`).
    pub network: String,
    /// Advertised capabilities (e.g. `["clearinghouse", "swap", "private-transfer"]`).
    pub capabilities: Vec<String>,
    /// Required privacy mode (`"tor-strict"` or `"loopback-only"`).
    pub mode: String,
}

impl MastercoinConnectLink {
    fn compute_checksum(
        endpoint: &str,
        peer_xonly_pk: &[u8; 32],
        network: &str,
        caps_csv: &str,
        mode: &str,
    ) -> [u8; 4] {
        let mut pre = Vec::with_capacity(128);
        pre.extend_from_slice(b"Mastercoin:PrivateLinkURI:v1:");
        pre.extend_from_slice(endpoint.as_bytes());
        pre.push(0);
        pre.extend_from_slice(peer_xonly_pk);
        pre.push(0);
        pre.extend_from_slice(network.as_bytes());
        pre.push(0);
        pre.extend_from_slice(caps_csv.as_bytes());
        pre.push(0);
        pre.extend_from_slice(mode.as_bytes());
        let h = sha256(&pre);
        [h[0], h[1], h[2], h[3]]
    }

    pub fn validate(&self) -> Result<(), SwapError> {
        if self.endpoint.is_empty()
            || self.endpoint.len() > 256
            || self
                .endpoint
                .bytes()
                .any(|b| b.is_ascii_control() || matches!(b, b' ' | b'&' | b'=' | b'?'))
        {
            return Err(SwapError::InvalidProof("invalid connect link endpoint".into()));
        }
        let (host, port_str) = self
            .endpoint
            .rsplit_once(':')
            .ok_or_else(|| SwapError::InvalidProof("connect link endpoint missing port".into()))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| SwapError::InvalidProof("connect link endpoint invalid port".into()))?;
        if port == 0 {
            return Err(SwapError::InvalidProof(
                "connect link endpoint port must be > 0".into(),
            ));
        }
        if AffinePoint::lift_x(&self.peer_xonly_pk).is_none() {
            return Err(SwapError::InvalidProof(
                "connect link peer_xonly_pk is not a valid secp256k1 x-only key".into(),
            ));
        }
        if !matches!(self.network.as_str(), "mainnet" | "signet" | "regtest") {
            return Err(SwapError::InvalidProof(format!(
                "unsupported connect link network '{}'",
                self.network
            )));
        }
        match self.mode.as_str() {
            "tor-strict" => {
                if !is_valid_tor_v3_onion(host) {
                    return Err(SwapError::InvalidProof(
                        "tor-strict connect link requires a valid Tor v3 .onion host".into(),
                    ));
                }
            }
            "loopback-only" => {
                if !is_loopback_host(host) {
                    return Err(SwapError::InvalidProof(
                        "loopback-only connect link requires a loopback host".into(),
                    ));
                }
            }
            other => {
                return Err(SwapError::InvalidProof(format!(
                    "unsupported connect link mode '{other}'"
                )));
            }
        }
        Ok(())
    }

    /// Encode as a checksummed `mastercoin://link?...` URI.
    pub fn to_uri(&self) -> Result<String, SwapError> {
        self.validate()?;
        let caps_csv = self.capabilities.join(",");
        let cs = Self::compute_checksum(
            &self.endpoint,
            &self.peer_xonly_pk,
            &self.network,
            &caps_csv,
            &self.mode,
        );
        Ok(format!(
            "mastercoin://link?ep={}&pk={}&net={}&caps={}&mode={}&cs={}",
            self.endpoint,
            hex::encode(&self.peer_xonly_pk),
            self.network,
            caps_csv,
            self.mode,
            hex::encode(&cs)
        ))
    }

    /// Strictly parse and checksum-verify a `mastercoin://link?...` URI.
    pub fn parse_uri(uri: &str) -> Result<Self, SwapError> {
        let query = uri
            .trim()
            .strip_prefix("mastercoin://link?")
            .ok_or_else(|| SwapError::InvalidProof("URI must start with mastercoin://link?".into()))?;
        let mut ep = None;
        let mut pk_hex = None;
        let mut net = None;
        let mut caps_csv = None;
        let mut mode = None;
        let mut cs_hex = None;

        for pair in query.split('&') {
            let (k, v) = pair
                .split_once('=')
                .ok_or_else(|| SwapError::InvalidProof("malformed query param in URI".into()))?;
            match k {
                "ep" => ep = Some(v.to_string()),
                "pk" => pk_hex = Some(v.to_string()),
                "net" => net = Some(v.to_string()),
                "caps" => caps_csv = Some(v.to_string()),
                "mode" => mode = Some(v.to_string()),
                "cs" => cs_hex = Some(v.to_string()),
                other => {
                    return Err(SwapError::InvalidProof(format!(
                        "unknown mastercoin://link parameter '{other}'"
                    )))
                }
            }
        }

        let endpoint = ep.ok_or_else(|| SwapError::InvalidProof("missing ep".into()))?;
        let pk_s = pk_hex.ok_or_else(|| SwapError::InvalidProof("missing pk".into()))?;
        let network = net.ok_or_else(|| SwapError::InvalidProof("missing net".into()))?;
        let caps_s = caps_csv.unwrap_or_default();
        let mode = mode.ok_or_else(|| SwapError::InvalidProof("missing mode".into()))?;
        let cs_s = cs_hex.ok_or_else(|| SwapError::InvalidProof("missing cs checksum".into()))?;

        let pk_v = hex::decode(&pk_s)
            .map_err(|e| SwapError::InvalidProof(format!("invalid pk hex: {e}")))?;
        if pk_v.len() != 32 {
            return Err(SwapError::InvalidProof("pk must be 32 bytes".into()));
        }
        let peer_xonly_pk: [u8; 32] = pk_v.try_into().unwrap();

        let cs_v = hex::decode(&cs_s)
            .map_err(|e| SwapError::InvalidProof(format!("invalid cs hex: {e}")))?;
        if cs_v.len() != 4 {
            return Err(SwapError::InvalidProof("cs checksum must be 4 bytes".into()));
        }
        let expected_cs = Self::compute_checksum(&endpoint, &peer_xonly_pk, &network, &caps_s, &mode);
        if cs_v.as_slice() != expected_cs {
            return Err(SwapError::InvalidProof(
                "mastercoin://link checksum mismatch (URI corrupted or tampered)".into(),
            ));
        }

        let capabilities = if caps_s.is_empty() {
            Vec::new()
        } else {
            caps_s.split(',').map(|s| s.to_string()).collect()
        };

        let link = Self {
            endpoint,
            peer_xonly_pk,
            network,
            capabilities,
            mode,
        };
        link.validate()?;
        Ok(link)
    }
}

// ---------------------------------------------------------------------------
// 4. Fixed-Bucket Padding & Ephemeral secp256k1 ECDH + ChaCha20-Poly1305 E2EE
// ---------------------------------------------------------------------------

/// Pad `plaintext` to a fixed power-of-two traffic bucket (`512 B` .. `128 KiB`)
/// so packet sizes cannot reveal operation type or payload length.
pub fn pad_to_fixed_bucket(plaintext: &[u8]) -> Result<Vec<u8>, SwapError> {
    if plaintext.len() > MAX_PRIVATE_PLAINTEXT_BYTES {
        return Err(SwapError::InvalidProof(
            "plaintext exceeds MAX_PRIVATE_PLAINTEXT_BYTES".into(),
        ));
    }
    let needed = 4 + plaintext.len();
    let bucket = PADDING_BUCKETS
        .iter()
        .copied()
        .find(|&b| b >= needed)
        .ok_or_else(|| SwapError::InvalidProof("plaintext exceeds largest padding bucket".into()))?;
    let mut out = vec![0u8; bucket];
    out[0..4].copy_from_slice(&(plaintext.len() as u32).to_be_bytes());
    out[4..4 + plaintext.len()].copy_from_slice(plaintext);
    Ok(out)
}

/// Remove fixed-bucket padding and verify exact length framing.
pub fn unpad_from_fixed_bucket(padded: &[u8]) -> Result<Vec<u8>, SwapError> {
    if padded.len() < 4 || !PADDING_BUCKETS.contains(&padded.len()) {
        return Err(SwapError::InvalidProof(
            "decrypted payload does not match an allowed fixed padding bucket".into(),
        ));
    }
    let len = u32::from_be_bytes(padded[0..4].try_into().unwrap()) as usize;
    if 4 + len > padded.len() {
        return Err(SwapError::InvalidProof("invalid padded plaintext length".into()));
    }
    Ok(padded[4..4 + len].to_vec())
}

fn point_to_compressed(pt: AffinePoint) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = if pt.is_odd_y() { 0x03 } else { 0x02 };
    out[1..33].copy_from_slice(&pt.x_only_bytes());
    out
}

fn parse_compressed_point(bytes: &[u8; 33]) -> Result<AffinePoint, SwapError> {
    let rx: [u8; 32] = bytes[1..33].try_into().unwrap();
    let pt = AffinePoint::lift_x(&rx)
        .ok_or_else(|| SwapError::InvalidProof("invalid ephemeral secp256k1 point".into()))?;
    match bytes[0] {
        0x02 => Ok(pt),
        0x03 => Ok(pt.neg()),
        _ => Err(SwapError::InvalidProof("invalid compressed point prefix".into())),
    }
}

fn derive_session_keys(
    shared_x: &[u8; 32],
    eph_pub_33: &[u8; 33],
    server_xonly: &[u8; 32],
    nonce: &[u8; 12],
    network: &str,
) -> ([u8; 32], [u8; 32]) {
    let mut pre = Vec::with_capacity(140);
    pre.extend_from_slice(b"Mastercoin:PrivateLink:ReqKey:v1:");
    pre.extend_from_slice(network.as_bytes());
    pre.push(0);
    pre.extend_from_slice(shared_x);
    pre.extend_from_slice(eph_pub_33);
    pre.extend_from_slice(server_xonly);
    pre.extend_from_slice(nonce);
    let req_key = sha256(&pre);

    pre[23..29].copy_from_slice(b"RspKey");
    let resp_key = sha256(&pre);
    zeroize_bytes(&mut pre);
    (req_key, resp_key)
}

fn envelope_aad(
    dir_tag: &[u8],
    network: &str,
    server_xonly: &[u8; 32],
    eph_pub_33: &[u8; 33],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(128);
    aad.extend_from_slice(dir_tag);
    aad.extend_from_slice(network.as_bytes());
    aad.push(0);
    aad.extend_from_slice(server_xonly);
    aad.extend_from_slice(eph_pub_33);
    aad
}

/// Wire format of an encrypted private-link request envelope:
/// `[eph_pub: 33B] || [nonce: 12B] || [tag: 16B] || [ciphertext: bucket_len]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateRequestEnvelope {
    pub eph_pub_33: [u8; 33],
    pub nonce: [u8; 12],
    pub tag: [u8; 16],
    pub ciphertext: Vec<u8>,
}

impl PrivateRequestEnvelope {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(61 + self.ciphertext.len());
        out.extend_from_slice(&self.eph_pub_33);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.tag);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, SwapError> {
        if raw.len() < 61 || raw.len() > MAX_ENVELOPE_WIRE_BYTES {
            return Err(SwapError::InvalidProof("invalid private envelope size".into()));
        }
        Ok(Self {
            eph_pub_33: raw[0..33].try_into().unwrap(),
            nonce: raw[33..45].try_into().unwrap(),
            tag: raw[45..61].try_into().unwrap(),
            ciphertext: raw[61..].to_vec(),
        })
    }
}

/// Ephemeral client session keys kept only for the single request/response roundtrip
/// and zeroized automatically on [`Drop`].
pub struct PendingClientSession {
    resp_key: [u8; 32],
    resp_nonce: [u8; 12],
    resp_aad: Vec<u8>,
}

impl Drop for PendingClientSession {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.resp_key);
        zeroize_bytes(&mut self.resp_nonce);
    }
}

impl PendingClientSession {
    /// Authenticate and decrypt the server's padded response `[tag: 16B] || [ciphertext]`.
    pub fn open_response(&self, resp_bytes: &[u8]) -> Result<Vec<u8>, SwapError> {
        if resp_bytes.len() < 16 {
            return Err(SwapError::Crypto("truncated private response envelope".into()));
        }
        let tag: [u8; 16] = resp_bytes[0..16].try_into().unwrap();
        let ct = &resp_bytes[16..];
        let mut padded =
            aead_chacha20_poly1305_open(&self.resp_key, &self.resp_nonce, &self.resp_aad, ct, &tag)?;
        let res = unpad_from_fixed_bucket(&padded);
        zeroize_bytes(&mut padded);
        res
    }
}

/// Seal a request payload pinned to `link.peer_xonly_pk` with fresh ephemeral `secp256k1` ECDH,
/// an authenticated timestamp header (`"PLTS" || unix_secs_be`), and fixed-bucket padding.
pub fn seal_private_request(
    link: &MastercoinConnectLink,
    plaintext: &[u8],
) -> Result<(PrivateRequestEnvelope, PendingClientSession), SwapError> {
    seal_private_request_at(link, plaintext, now_unix_secs()?)
}

/// Deterministic timestamp variant of [`seal_private_request`] (embeds `now_unix_secs` inside the
/// AEAD-authenticated plaintext so replays outside [`MAX_ENVELOPE_CLOCK_SKEW_SECS`] fail even after
/// cache eviction or daemon restarts).
pub fn seal_private_request_at(
    link: &MastercoinConnectLink,
    plaintext: &[u8],
    now_unix_secs: u64,
) -> Result<(PrivateRequestEnvelope, PendingClientSession), SwapError> {
    link.validate()?;
    if plaintext.len() > MAX_PRIVATE_PLAINTEXT_BYTES - ENVELOPE_TS_HEADER_LEN {
        return Err(SwapError::InvalidProof(
            "private request plaintext exceeds limit after timestamp header".into(),
        ));
    }
    let server_pt = AffinePoint::lift_x(&link.peer_xonly_pk)
        .ok_or_else(|| SwapError::InvalidProof("invalid server x-only pubkey".into()))?;

    let mut seed = [0u8; 32];
    fill_os_random(&mut seed);
    let mut eph_sk = Scalar::from_be_bytes_mod_n(&seed);
    zeroize_bytes(&mut seed);
    if eph_sk.is_zero() {
        eph_sk = Scalar::ONE;
    }
    let eph_pub_33 = point_to_compressed(mul_g_ct(eph_sk));
    let shared_pt = scalar_mul_ct(eph_sk, server_pt);
    eph_sk.zeroize();
    if shared_pt.infinity {
        return Err(SwapError::Crypto("degenerate ECDH shared point".into()));
    }
    let mut shared_x = shared_pt.x_only_bytes();
    if shared_x == [0u8; 32] {
        return Err(SwapError::Crypto("degenerate ECDH shared secret".into()));
    }

    let mut nonce = [0u8; 12];
    fill_os_random(&mut nonce);

    let (mut req_key, resp_key) =
        derive_session_keys(&shared_x, &eph_pub_33, &link.peer_xonly_pk, &nonce, &link.network);
    zeroize_bytes(&mut shared_x);

    let mut framed = Vec::with_capacity(ENVELOPE_TS_HEADER_LEN + plaintext.len());
    framed.extend_from_slice(ENVELOPE_TS_MAGIC);
    framed.extend_from_slice(&now_unix_secs.to_be_bytes());
    framed.extend_from_slice(plaintext);
    let mut padded = pad_to_fixed_bucket(&framed)?;
    zeroize_bytes(&mut framed);
    let req_aad = envelope_aad(
        b"Mastercoin:PrivateLink:Req:v1:",
        &link.network,
        &link.peer_xonly_pk,
        &eph_pub_33,
    );
    let (ciphertext, tag) = aead_chacha20_poly1305_seal(&req_key, &nonce, &req_aad, &padded);
    zeroize_bytes(&mut padded);
    zeroize_bytes(&mut req_key);

    let mut resp_nonce = nonce;
    for b in resp_nonce.iter_mut() {
        *b ^= 0xff;
    }
    let resp_aad = envelope_aad(
        b"Mastercoin:PrivateLink:Resp:v1:",
        &link.network,
        &link.peer_xonly_pk,
        &eph_pub_33,
    );

    Ok((
        PrivateRequestEnvelope {
            eph_pub_33,
            nonce,
            tag,
            ciphertext,
        },
        PendingClientSession {
            resp_key,
            resp_nonce,
            resp_aad,
        },
    ))
}

// ---------------------------------------------------------------------------
// 5. Private-Link HTTP/1.1 Server & Fail-Closed Client
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum ReplayReject {
    Duplicate,
    CapacityFull,
}

struct ZeroizingVec(Vec<u8>);

impl Drop for ZeroizingVec {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

struct ReplayCache {
    seen: HashSet<[u8; 32]>,
    expiry_heap: BinaryHeap<Reverse<(u64, [u8; 32])>>,
}

impl ReplayCache {
    fn new() -> Self {
        Self {
            seen: HashSet::new(),
            expiry_heap: BinaryHeap::new(),
        }
    }

    fn insert_once(&mut self, token: [u8; 32], now_unix: u64) -> Result<(), ReplayReject> {
        while let Some(&Reverse((exp, _))) = self.expiry_heap.peek() {
            if exp < now_unix {
                if let Some(Reverse((_, old))) = self.expiry_heap.pop() {
                    self.seen.remove(&old);
                }
            } else {
                break;
            }
        }
        if self.seen.contains(&token) {
            return Err(ReplayReject::Duplicate);
        }
        // Fail closed rather than evicting live unexpired tokens (RT-M2).
        if self.seen.len() >= MAX_REPLAY_CACHE {
            return Err(ReplayReject::CapacityFull);
        }
        self.seen.insert(token);
        // An accepted envelope may carry client_ts up to now_unix + SKEW, and stays within
        // the acceptance window until client_ts + SKEW <= now_unix + 2 * SKEW. Retaining until
        // now_unix + 2 * SKEW in an expiry-ordered min-heap closes the future-skew replay gap
        // while ensuring earliest-expiring entries always prune first even after backward NTP
        // wall-clock steps or out-of-order concurrent timestamp samples.
        self.expiry_heap.push(Reverse((
            now_unix.saturating_add(MAX_ENVELOPE_CLOCK_SKEW_SECS.saturating_mul(2)),
            token,
        )));
        Ok(())
    }
}

struct ServerIdentity {
    sk: Scalar,
    xonly_pk: [u8; 32],
    network: String,
    replay: Mutex<ReplayCache>,
}

impl Drop for ServerIdentity {
    fn drop(&mut self) {
        self.sk.zeroize();
    }
}

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Encrypted, peer-pinned Private-Link HTTP/1.1 server (`POST /private/rpc`).
/// Every request and response is E2EE with ephemeral `secp256k1` ECDH +
/// ChaCha20-Poly1305 + fixed-bucket padding + replay protection.
pub struct PrivateLinkServer {
    pub bind_addr: String,
    pub connect_link: MastercoinConnectLink,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl PrivateLinkServer {
    pub fn start<F>(
        bind_addr: &str,
        mut server_sk: Scalar,
        network: impl Into<String>,
        capabilities: Vec<String>,
        mode: impl Into<String>,
        advertised_endpoint: Option<String>,
        handler: F,
    ) -> Result<Self, SwapError>
    where
        F: Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
    {
        if server_sk.is_zero() {
            return Err(SwapError::InvalidProof(
                "PrivateLinkServer server_sk must be non-zero".into(),
            ));
        }
        // Normalize server_sk so its public key has even Y (matching `AffinePoint::lift_x(xonly_pk)`!)
        let pt = mul_g_ct(server_sk);
        if pt.is_odd_y() {
            server_sk = server_sk.neg();
        }
        let xonly_pk = mul_g_ct(server_sk).x_only_bytes();
        let network = network.into();
        let mode = mode.into();

        let listener = TcpListener::bind(bind_addr)
            .map_err(|e| SwapError::Rpc(format!("bind {bind_addr}: {e}")))?;
        let actual_addr = listener
            .local_addr()
            .map_err(|e| SwapError::Rpc(format!("local_addr: {e}")))?
            .to_string();
        listener
            .set_nonblocking(true)
            .map_err(|e| SwapError::Rpc(format!("set_nonblocking: {e}")))?;

        let connect_link = MastercoinConnectLink {
            endpoint: advertised_endpoint.unwrap_or_else(|| actual_addr.clone()),
            peer_xonly_pk: xonly_pk,
            network: network.clone(),
            capabilities,
            mode,
        };
        connect_link.validate()?;

        let id = Arc::new(ServerIdentity {
            sk: server_sk,
            xonly_pk,
            network,
            replay: Mutex::new(ReplayCache::new()),
        });
        let handler = Arc::new(handler);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let active_conns = Arc::new(AtomicUsize::new(0));

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_write_timeout(Some(REQUEST_DEADLINE));
                        if active_conns.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_CONNS {
                            active_conns.fetch_sub(1, Ordering::AcqRel);
                            write_raw(&mut stream, "503 Service Unavailable", b"busy");
                            continue;
                        }
                        let id_c = id.clone();
                        let h_c = handler.clone();
                        let guard = ConnGuard(active_conns.clone());
                        thread::spawn(move || {
                            let _guard = guard;
                            handle_private_conn(&mut stream, &id_c, h_c.as_ref());
                        });
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::Interrupted =>
                    {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            bind_addr: actual_addr,
            connect_link,
            stop,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for PrivateLinkServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn write_raw(stream: &mut TcpStream, status: &str, body: &[u8]) {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body);
}

fn handle_private_conn<F: Fn(&[u8]) -> Vec<u8>>(
    stream: &mut TcpStream,
    id: &ServerIdentity,
    handler: &F,
) {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end;
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            write_raw(stream, "408 Request Timeout", b"timeout");
            return;
        };
        let _ = stream.set_read_timeout(Some(rem));
        let Ok(n) = stream.read(&mut chunk) else {
            return;
        };
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if raw.len() > 8192 {
            write_raw(stream, "431 Request Header Fields Too Large", b"headers too large");
            return;
        }
    }
    let headers = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let req_line = headers.lines().next().unwrap_or("");
    if !req_line.starts_with("POST /private/rpc ") {
        write_raw(stream, "404 Not Found", b"not found");
        return;
    }
    let content_len: usize = headers
        .lines()
        .skip(1)
        .find_map(|l| {
            let lower = l.to_ascii_lowercase();
            lower
                .strip_prefix("content-length:")
                .and_then(|v| v.trim().parse::<usize>().ok())
        })
        .unwrap_or(0);
    if content_len > MAX_ENVELOPE_WIRE_BYTES {
        write_raw(stream, "413 Payload Too Large", b"envelope too large");
        return;
    }
    let body_start = header_end + 4;
    while raw.len() - body_start < content_len {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            write_raw(stream, "408 Request Timeout", b"body timeout");
            return;
        };
        let _ = stream.set_read_timeout(Some(rem));
        let Ok(n) = stream.read(&mut chunk) else {
            return;
        };
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let body = &raw[body_start..body_start + content_len];

    let env = match PrivateRequestEnvelope::from_bytes(body) {
        Ok(e) => e,
        Err(_) => {
            write_raw(stream, "400 Bad Request", b"bad envelope");
            return;
        }
    };

    let Ok(eph_pt) = parse_compressed_point(&env.eph_pub_33) else {
        write_raw(stream, "400 Bad Request", b"invalid ephemeral key");
        return;
    };
    let shared_pt = scalar_mul_ct(id.sk, eph_pt);
    if shared_pt.infinity {
        write_raw(stream, "400 Bad Request", b"invalid shared point");
        return;
    }
    let mut shared_x = shared_pt.x_only_bytes();
    if shared_x == [0u8; 32] {
        write_raw(stream, "400 Bad Request", b"invalid shared secret");
        return;
    }
    let (mut req_key, mut resp_key) =
        derive_session_keys(&shared_x, &env.eph_pub_33, &id.xonly_pk, &env.nonce, &id.network);
    zeroize_bytes(&mut shared_x);

    let req_aad = envelope_aad(
        b"Mastercoin:PrivateLink:Req:v1:",
        &id.network,
        &id.xonly_pk,
        &env.eph_pub_33,
    );
    let mut padded_pt = match aead_chacha20_poly1305_open(
        &req_key,
        &env.nonce,
        &req_aad,
        &env.ciphertext,
        &env.tag,
    ) {
        Ok(p) => p,
        Err(_) => {
            zeroize_bytes(&mut req_key);
            zeroize_bytes(&mut resp_key);
            write_raw(stream, "401 Unauthorized", b"decryption failed");
            return;
        }
    };
    zeroize_bytes(&mut req_key);

    let plaintext = match unpad_from_fixed_bucket(&padded_pt) {
        Ok(p) => {
            zeroize_bytes(&mut padded_pt);
            ZeroizingVec(p)
        }
        Err(_) => {
            zeroize_bytes(&mut padded_pt);
            zeroize_bytes(&mut resp_key);
            write_raw(stream, "400 Bad Request", b"invalid padding");
            return;
        }
    };

    if plaintext.0.len() < ENVELOPE_TS_HEADER_LEN || &plaintext.0[0..4] != ENVELOPE_TS_MAGIC {
        zeroize_bytes(&mut resp_key);
        write_raw(stream, "401 Unauthorized", b"missing envelope timestamp header");
        return;
    }
    let client_ts = u64::from_be_bytes(plaintext.0[4..12].try_into().unwrap());
    let Ok(now) = now_unix_secs() else {
        zeroize_bytes(&mut resp_key);
        write_raw(stream, "503 Service Unavailable", b"clock unavailable");
        return;
    };
    if now.abs_diff(client_ts) > MAX_ENVELOPE_CLOCK_SKEW_SECS {
        zeroize_bytes(&mut resp_key);
        write_raw(stream, "401 Unauthorized", b"envelope timestamp outside skew window");
        return;
    }

    // Replay check on (eph_pub || nonce) ONLY AFTER AEAD authentication AND timestamp
    // validation succeed, so attackers cannot poison or evict the replay cache (RT-M2).
    let mut replay_pre = [0u8; 45];
    replay_pre[0..33].copy_from_slice(&env.eph_pub_33);
    replay_pre[33..45].copy_from_slice(&env.nonce);
    let replay_token = sha256(&replay_pre);
    {
        let mut cache = id.replay.lock().unwrap_or_else(|e| e.into_inner());
        match cache.insert_once(replay_token, now) {
            Ok(()) => {}
            Err(ReplayReject::Duplicate) => {
                zeroize_bytes(&mut resp_key);
                write_raw(stream, "409 Conflict", b"replayed envelope");
                return;
            }
            Err(ReplayReject::CapacityFull) => {
                zeroize_bytes(&mut resp_key);
                write_raw(stream, "503 Service Unavailable", b"replay cache full");
                return;
            }
        }
    }

    let resp_plain = ZeroizingVec(handler(&plaintext.0[ENVELOPE_TS_HEADER_LEN..]));
    drop(plaintext);
    let Ok(mut resp_padded) = pad_to_fixed_bucket(&resp_plain.0) else {
        zeroize_bytes(&mut resp_key);
        write_raw(stream, "500 Internal Server Error", b"response too large");
        return;
    };
    drop(resp_plain);

    let mut resp_nonce = env.nonce;
    for b in resp_nonce.iter_mut() {
        *b ^= 0xff;
    }
    let resp_aad = envelope_aad(
        b"Mastercoin:PrivateLink:Resp:v1:",
        &id.network,
        &id.xonly_pk,
        &env.eph_pub_33,
    );
    let (resp_ct, resp_tag) =
        aead_chacha20_poly1305_seal(&resp_key, &resp_nonce, &resp_aad, &resp_padded);
    zeroize_bytes(&mut resp_padded);
    zeroize_bytes(&mut resp_key);

    let mut out = Vec::with_capacity(16 + resp_ct.len());
    out.extend_from_slice(&resp_tag);
    out.extend_from_slice(&resp_ct);
    write_raw(stream, "200 OK", &out);
}

/// Fail-closed, peer-pinned E2EE Private-Link client.
#[derive(Clone, Debug)]
pub struct PrivateLinkClient {
    pub link: MastercoinConnectLink,
    pub policy: PrivacyTransportPolicy,
    pub timeout_ms: u64,
}

impl PrivateLinkClient {
    pub fn from_uri(uri: &str, policy: PrivacyTransportPolicy) -> Result<Self, SwapError> {
        let link = MastercoinConnectLink::parse_uri(uri)?;
        // Fail-closed: verify target conforms to transport policy immediately on construction!
        let _ = policy.resolve_route(&link.endpoint)?;
        Ok(Self {
            link,
            policy,
            timeout_ms: 30_000,
        })
    }

    /// Send an end-to-end encrypted, fixed-bucket padded payload to the pinned peer
    /// and authenticate + decrypt its response.
    pub fn send_private(&self, plaintext: &[u8]) -> Result<Vec<u8>, SwapError> {
        let (env, session) = seal_private_request(&self.link, plaintext)?;
        let raw_env = env.to_bytes();
        self.send_raw_envelope(&raw_env, &session)
    }

    /// Low-level helper sending a pre-sealed envelope (useful for testing replay guards).
    pub fn send_raw_envelope(
        &self,
        raw_env: &[u8],
        session: &PendingClientSession,
    ) -> Result<Vec<u8>, SwapError> {
        let mut stream = self.policy.connect(&self.link.endpoint, self.timeout_ms)?;
        let hdr = format!(
            "POST /private/rpc HTTP/1.1\r\nHost: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.link.endpoint,
            raw_env.len()
        );
        stream
            .write_all(hdr.as_bytes())
            .and_then(|()| stream.write_all(raw_env))
            .map_err(|e| SwapError::Rpc(format!("private_link write: {e}")))?;

        let mut resp = Vec::new();
        stream
            .take((MAX_ENVELOPE_WIRE_BYTES + 4096) as u64)
            .read_to_end(&mut resp)
            .map_err(|e| SwapError::Rpc(format!("private_link read: {e}")))?;

        let sep = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| SwapError::Rpc("malformed private_link HTTP response".into()))?;
        let status_line = String::from_utf8_lossy(&resp[..sep]);
        let first_line = status_line.lines().next().unwrap_or("");
        if !first_line.contains(" 200 ") {
            return Err(SwapError::Rpc(format!("private_link HTTP error: {first_line}")));
        }
        session.open_response(&resp[sep + 4..])
    }

    /// Execute an encrypted, fixed-bucket padded HTTP request through a
    /// [`PrivateLinkServer::start_loopback_http_tunnel`] peer.
    pub fn call_http(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<PrivateHttpResponse, SwapError> {
        let req = PrivateHttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            body: body.to_vec(),
        };
        let encoded = req.encode()?;
        let resp_bytes = self.send_private(&encoded)?;
        PrivateHttpResponse::decode(&resp_bytes)
    }
}

// ---------------------------------------------------------------------------
// 6. Encrypted Loopback HTTP Tunnel (Wraps Clearinghouse, Maker, Shielded Pool)
//    + `0600` Identity Key Persistence
// ---------------------------------------------------------------------------

/// Derive the canonical BIP-340 x-only public key for a `secp256k1` scalar
/// (matching [`PrivateLinkServer::start`]).
pub fn xonly_pubkey_from_scalar(mut sk: Scalar) -> Result<[u8; 32], SwapError> {
    if sk.is_zero() {
        return Err(SwapError::InvalidProof(
            "identity scalar must be non-zero".into(),
        ));
    }
    let pt = mul_g_ct(sk);
    if pt.is_odd_y() {
        sk = sk.neg();
    }
    let xonly = mul_g_ct(sk).x_only_bytes();
    sk.zeroize();
    Ok(xonly)
}

/// Load a 32-byte hex `secp256k1` identity key from `path`, or generate and save
/// one atomically with `0600` owner-only permissions on Unix.
pub fn load_or_create_identity_key(path: &Path) -> Result<Scalar, SwapError> {
    if path.exists() {
        let mut raw = fs::read_to_string(path)
            .map_err(|e| SwapError::Rpc(format!("read identity key '{}': {e}", path.display())))?;
        let trimmed = raw.trim();
        let bytes_res = hex::decode(trimmed);
        let mut bytes = match bytes_res {
            Ok(b) => b,
            Err(e) => {
                unsafe { zeroize_bytes(raw.as_bytes_mut()) };
                return Err(SwapError::InvalidProof(format!(
                    "invalid hex in identity key '{}': {e}",
                    path.display()
                )));
            }
        };
        unsafe { zeroize_bytes(raw.as_bytes_mut()) };
        if bytes.len() != 32 {
            zeroize_bytes(&mut bytes);
            return Err(SwapError::InvalidProof(
                "identity key file must contain 32 hex-encoded bytes".into(),
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        zeroize_bytes(&mut bytes);
        let sk = Scalar::from_be_bytes_mod_n(&arr);
        zeroize_bytes(&mut arr);
        if sk.is_zero() {
            return Err(SwapError::InvalidProof("identity key scalar is zero".into()));
        }
        return Ok(sk);
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                SwapError::Rpc(format!("create dir '{}': {e}", parent.display()))
            })?;
        }
    }

    let mut seed = [0u8; 32];
    fill_os_random(&mut seed);
    let mut sk = Scalar::from_be_bytes_mod_n(&seed);
    if sk.is_zero() {
        sk = Scalar::ONE;
        seed[31] = 1;
    }
    let mut hex_str = hex::encode(&seed);
    zeroize_bytes(&mut seed);
    hex_str.push('\n');

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let tmp_path = path.with_extension("tmp");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| SwapError::Rpc(format!("create '{}': {e}", tmp_path.display())))?;
        let write_res = file
            .write_all(hex_str.as_bytes())
            .and_then(|()| file.sync_all());
        unsafe { zeroize_bytes(hex_str.as_bytes_mut()) };
        write_res.map_err(|e| SwapError::Rpc(format!("write '{}': {e}", tmp_path.display())))?;
        fs::rename(&tmp_path, path)
            .map_err(|e| SwapError::Rpc(format!("rename '{}': {e}", path.display())))?;
    }
    #[cfg(not(unix))]
    {
        let write_res = fs::write(path, hex_str.as_bytes());
        unsafe { zeroize_bytes(hex_str.as_bytes_mut()) };
        write_res.map_err(|e| SwapError::Rpc(format!("write '{}': {e}", path.display())))?;
    }

    Ok(sk)
}

const MAX_TUNNEL_PATH_BYTES: usize = 1024;
const MAX_TUNNEL_BODY_BYTES: usize = MAX_PRIVATE_PLAINTEXT_BYTES - 1200;

/// Inner HTTP request tunneled inside a padded ChaCha20-Poly1305 [`PrivateRequestEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateHttpRequest {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
}

impl PrivateHttpRequest {
    pub fn validate(&self) -> Result<(), SwapError> {
        if !matches!(self.method.as_str(), "GET" | "POST" | "PUT" | "DELETE") {
            return Err(SwapError::InvalidProof(format!(
                "unsupported private tunnel HTTP method '{}'",
                self.method
            )));
        }
        if self.path.is_empty()
            || self.path.len() > MAX_TUNNEL_PATH_BYTES
            || !self.path.starts_with('/')
            || self
                .path
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7f)
        {
            return Err(SwapError::InvalidProof(
                "invalid private tunnel HTTP path (must start with '/' and contain no whitespace/control chars)".into(),
            ));
        }
        if self.body.len() > MAX_TUNNEL_BODY_BYTES {
            return Err(SwapError::InvalidProof(
                "private tunnel HTTP body exceeds limit".into(),
            ));
        }
        Ok(())
    }

    /// Encode as `[u8 method_len][method][u16_be path_len][path][u32_be body_len][body]`.
    pub fn encode(&self) -> Result<Vec<u8>, SwapError> {
        self.validate()?;
        let mb = self.method.as_bytes();
        let pb = self.path.as_bytes();
        let mut out = Vec::with_capacity(1 + mb.len() + 2 + pb.len() + 4 + self.body.len());
        out.push(mb.len() as u8);
        out.extend_from_slice(mb);
        out.extend_from_slice(&(pb.len() as u16).to_be_bytes());
        out.extend_from_slice(pb);
        out.extend_from_slice(&(self.body.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.body);
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, SwapError> {
        if raw.len() < 7 {
            return Err(SwapError::InvalidProof("truncated private HTTP request".into()));
        }
        let mlen = raw[0] as usize;
        if 1 + mlen + 2 > raw.len() {
            return Err(SwapError::InvalidProof("truncated method in private HTTP request".into()));
        }
        let method = std::str::from_utf8(&raw[1..1 + mlen])
            .map_err(|_| SwapError::InvalidProof("non-UTF8 method".into()))?
            .to_string();
        let p_off = 1 + mlen;
        let plen = u16::from_be_bytes([raw[p_off], raw[p_off + 1]]) as usize;
        let b_off = p_off + 2 + plen;
        if b_off + 4 > raw.len() {
            return Err(SwapError::InvalidProof("truncated path in private HTTP request".into()));
        }
        let path = std::str::from_utf8(&raw[p_off + 2..b_off])
            .map_err(|_| SwapError::InvalidProof("non-UTF8 path".into()))?
            .to_string();
        let blen = u32::from_be_bytes(raw[b_off..b_off + 4].try_into().unwrap()) as usize;
        if b_off + 4 + blen != raw.len() {
            return Err(SwapError::InvalidProof("body length mismatch in private HTTP request".into()));
        }
        let req = Self {
            method,
            path,
            body: raw[b_off + 4..].to_vec(),
        };
        req.validate()?;
        Ok(req)
    }
}

/// Inner HTTP response returned inside a padded ChaCha20-Poly1305 response envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateHttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl PrivateHttpResponse {
    /// Encode as `[u16_be status][u32_be body_len][body]`.
    pub fn encode(&self) -> Result<Vec<u8>, SwapError> {
        if self.body.len() > MAX_PRIVATE_PLAINTEXT_BYTES - 6 {
            return Err(SwapError::InvalidProof(
                "private tunnel HTTP response body exceeds limit".into(),
            ));
        }
        let mut out = Vec::with_capacity(6 + self.body.len());
        out.extend_from_slice(&self.status.to_be_bytes());
        out.extend_from_slice(&(self.body.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.body);
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, SwapError> {
        if raw.len() < 6 {
            return Err(SwapError::InvalidProof("truncated private HTTP response".into()));
        }
        let status = u16::from_be_bytes([raw[0], raw[1]]);
        let blen = u32::from_be_bytes(raw[2..6].try_into().unwrap()) as usize;
        if 6 + blen != raw.len() {
            return Err(SwapError::InvalidProof(
                "body length mismatch in private HTTP response".into(),
            ));
        }
        Ok(Self {
            status,
            body: raw[6..].to_vec(),
        })
    }
}

fn forward_loopback_http(
    upstream_addr: &str,
    req: &PrivateHttpRequest,
    timeout_ms: u64,
) -> Result<PrivateHttpResponse, SwapError> {
    req.validate()?;
    // Fail-closed SSRF guard: upstream MUST be loopback (`127.0.0.1` / `[::1]` / `localhost`).
    let mut stream = PrivacyTransportPolicy::LoopbackOnly.connect(upstream_addr, timeout_ms)?;
    let mut hdr = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        req.method,
        req.path,
        upstream_addr,
        req.body.len()
    );
    if !req.body.is_empty() {
        hdr.push_str("Content-Type: application/json\r\n");
    }
    hdr.push_str("\r\n");

    stream
        .write_all(hdr.as_bytes())
        .and_then(|()| stream.write_all(&req.body))
        .map_err(|e| SwapError::Rpc(format!("upstream write '{upstream_addr}': {e}")))?;

    let mut resp = Vec::new();
    let max_read = (MAX_PRIVATE_PLAINTEXT_BYTES + 4096) as u64;
    stream
        .take(max_read)
        .read_to_end(&mut resp)
        .map_err(|e| SwapError::Rpc(format!("upstream read '{upstream_addr}': {e}")))?;

    let sep = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| SwapError::Rpc("malformed upstream HTTP response".into()))?;
    let head = String::from_utf8_lossy(&resp[..sep]);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| SwapError::Rpc("missing status code in upstream HTTP response".into()))?;
    let body = resp[sep + 4..].to_vec();
    if body.len() > MAX_PRIVATE_PLAINTEXT_BYTES - 6 {
        return Err(SwapError::Rpc("upstream response exceeds private envelope limit".into()));
    }
    Ok(PrivateHttpResponse { status, body })
}

impl PrivateLinkServer {
    /// Start an encrypted E2EE [`PrivateLinkServer`] that reverse-tunnels authenticated
    /// requests strictly to a local loopback Mastercoin HTTP daemon (`127.0.0.1:<port>`
    /// — e.g. `ClearinghouseServer`, `MakerSwapServer`, or Shielded Pool server).
    ///
    /// Refuses non-loopback `upstream_addr` fail-closed to prevent SSRF/open-proxy abuse.
    pub fn start_loopback_http_tunnel(
        bind_addr: &str,
        server_sk: Scalar,
        upstream_addr: impl Into<String>,
        network: impl Into<String>,
        capabilities: Vec<String>,
        mode: impl Into<String>,
        advertised_endpoint: Option<String>,
    ) -> Result<Self, SwapError> {
        let upstream = upstream_addr.into();
        // Fail-closed SSRF validation before binding!
        let _ = PrivacyTransportPolicy::LoopbackOnly.resolve_route(&upstream)?;

        Self::start(
            bind_addr,
            server_sk,
            network,
            capabilities,
            mode,
            advertised_endpoint,
            move |req_bytes| {
                let resp = match PrivateHttpRequest::decode(req_bytes) {
                    Ok(req) => match forward_loopback_http(&upstream, &req, 15_000) {
                        Ok(r) => r,
                        Err(e) => PrivateHttpResponse {
                            status: 502,
                            body: format!("{{\"error\":\"{}\"}}", e).into_bytes(),
                        },
                    },
                    Err(e) => PrivateHttpResponse {
                        status: 400,
                        body: format!("{{\"error\":\"{}\"}}", e).into_bytes(),
                    },
                };
                resp.encode().unwrap_or_else(|_| {
                    PrivateHttpResponse {
                        status: 500,
                        body: b"{\"error\":\"response encoding limit\"}".to_vec(),
                    }
                    .encode()
                    .unwrap()
                })
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_cache_prunes_expired_and_fails_closed_at_capacity() {
        let mut cache = ReplayCache::new();
        let t0 = 1_700_000_000u64;
        for i in 0..MAX_REPLAY_CACHE {
            let mut tok = [0u8; 32];
            tok[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            assert_eq!(cache.insert_once(tok, t0), Ok(()));
        }
        // Duplicate unexpired token rejected as Duplicate
        let first = [0u8; 32];
        assert_eq!(cache.insert_once(first, t0 + 10), Err(ReplayReject::Duplicate));
        // Distinct token while cache is full of unexpired tokens MUST fail closed (never evict!)
        let overflow = [0xffu8; 32];
        assert_eq!(
            cache.insert_once(overflow, t0 + 10),
            Err(ReplayReject::CapacityFull)
        );
        // Existing token must still be present across the full 2 * SKEW window (future-skew safety)
        assert_eq!(
            cache.insert_once(first, t0 + MAX_ENVELOPE_CLOCK_SKEW_SECS),
            Err(ReplayReject::Duplicate)
        );
        assert_eq!(
            cache.insert_once(first, t0 + MAX_ENVELOPE_CLOCK_SKEW_SECS * 2),
            Err(ReplayReject::Duplicate)
        );
        // Once strictly past 2 * SKEW, expired tokens are pruned and new tokens succeed
        assert_eq!(
            cache.insert_once(overflow, t0 + MAX_ENVELOPE_CLOCK_SKEW_SECS * 2 + 1),
            Ok(())
        );
        assert_eq!(cache.seen.len(), 1);
        assert_eq!(cache.expiry_heap.len(), 1);
    }

    #[test]
    fn replay_cache_prunes_post_step_entries_after_backward_ntp_jump() {
        let mut cache = ReplayCache::new();
        let t_pre = 10_000u64;
        let t_post = 5_000u64;
        let horizon = MAX_ENVELOPE_CLOCK_SKEW_SECS * 2; // 240s

        // 1. Accept entry A before a backward NTP wall-clock step (exp = 10_240).
        let mut entry_a = [0u8; 32];
        entry_a[0] = 0xAA;
        assert_eq!(cache.insert_once(entry_a, t_pre), Ok(()));

        // 2. Wall-clock steps backward to T = 5_000; fill all remaining capacity with
        //    post-step entries B_1..B_{MAX_REPLAY_CACHE-1} (exp = 5_240).
        for i in 1..MAX_REPLAY_CACHE {
            let mut tok = [0u8; 32];
            tok[0] = 0xBB;
            tok[1..9].copy_from_slice(&(i as u64).to_le_bytes());
            assert_eq!(cache.insert_once(tok, t_post), Ok(()));
        }
        assert_eq!(cache.seen.len(), MAX_REPLAY_CACHE);
        assert_eq!(cache.expiry_heap.len(), MAX_REPLAY_CACHE);

        // At exact expiry boundary (T = 5_240), nothing is strictly expired yet -> fail closed.
        let mut entry_c = [0u8; 32];
        entry_c[0] = 0xCC;
        assert_eq!(
            cache.insert_once(entry_c, t_post + horizon),
            Err(ReplayReject::CapacityFull)
        );

        // 3. Advance wall-clock to T = 5_241 (strictly past B_1..B_k expiry of 5_240,
        //    well before A's expiry of 10_240). Entry A MUST NOT head-of-line block pruning!
        assert_eq!(cache.insert_once(entry_c, t_post + horizon + 1), Ok(()));
        assert_eq!(cache.seen.len(), 2);
        assert_eq!(cache.expiry_heap.len(), 2);

        // 4. Entry A MUST remain cached and reject replays until strictly past T = 10_240.
        assert_eq!(
            cache.insert_once(entry_a, t_post + horizon + 1),
            Err(ReplayReject::Duplicate)
        );
        assert_eq!(
            cache.insert_once(entry_a, t_pre + horizon),
            Err(ReplayReject::Duplicate)
        );

        // 5. Once strictly past A's expiry (T = 10_241), A and C are pruned cleanly (1:1 invariant).
        let mut entry_d = [0u8; 32];
        entry_d[0] = 0xDD;
        assert_eq!(cache.insert_once(entry_d, t_pre + horizon + 1), Ok(()));
        assert_eq!(cache.seen.len(), 1);
        assert_eq!(cache.expiry_heap.len(), 1);
    }
}
