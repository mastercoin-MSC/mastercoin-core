//! Sigma-value openings and the pool rule (published section 6.4 /
//! paper sections 5.2.3-5.2.4 and 7.2, as instantiated for the
//! N=105 lock by Delving Bitcoin topic 3228).
//!
//! ## What a Sigma opening is
//!
//! Fix `kappa = 2^-1 mod q`, the public point `R = kappa * G`, and
//! `r = x(R)`. Each pool scalar `s_j` is committed not as a bare
//! 32-byte scalar (the prototype's schedule-v0 shortcut) but as the
//! encoded low-s ECDSA signature value `Sigma_j = (r, s_j)` in strict
//! DER with a fixed `SIGHASH_ALL` byte. The lock commits to
//! `HASH160(Sigma_j)`; the tag is `SHA256(Sigma_j)` (so a pin can
//! check `RIPEMD160(tag) == commitment`). The published `r` is short:
//! its DER integer payload is 21 bytes, which is what makes the
//! exact-length short signatures `T = (r, t)` fit the byte budgets.
//!
//! ## How paired CHECKSIGs force the distance relation on-chain
//!
//! Per position the witness supplies keys `A`, `B` and a short
//! signature `T = (r, t)`. The script's ECDSA block (see `script.rs`)
//! runs four CHECKSIGVERIFYs across one OP_CODESEPARATOR. Writing
//! `za` for the sighash over the pre-separator suffix and `zb` for
//! the post-separator suffix, the block checks `Sigma` under `A` at
//! `za`, `T` under `B` at `za`, `Sigma` under `B` at `zb`, and `T`
//! under `A` at `zb`, plus `OP_SIZE` forcing `|T| = D` exactly.
//! Because the only curve points with x-coordinate `r` are `+/-R`,
//! the two checks under `A` give `za*G + r*A = e*s*R` and
//! `zb*G + r*A = a*t*R` for signs `e, a`; subtracting eliminates the
//! untrusted key and yields `d + e*s = a*t` for
//! `d = (za - zb)/kappa = 2*(za - zb) mod q` -- exactly the distance
//! predicate of `distance.rs`, enforced by consensus Script instead
//! of only by the off-chain mirror. The signer, having found a catch
//! by integer lookup, computes the keys directly as points:
//! `A = (e*s*R - za*G)/r` and `B = (-e*s*R - zb*G)/r` -- since
//! `R = kappa*G`, both are scalar multiples of `G` and need only
//! scalar arithmetic mod q plus one scalar multiplication each (the
//! workspace's `mastercoin-tx` secp256k1). No discrete logs.
//!
//! `OP_SIZE` cannot see inside `T`, so on-chain accepts the paper's
//! *relaxed* predicate (`T = (x, t)` with arbitrary `x`, arbitrary
//! sighash byte) whose acceptance probability exceeds the ideal
//! `p_D = 4*L/q` only by the Lemma-1 correction `Delta_D`. The exact
//! length `|T| = D` (DER plus sighash byte: `7 + Len(x) + Len(t)`)
//! with `Len(r) = 21` leaves `omega = D - 28` payload bytes for the
//! honest `t`, i.e. `2^(8*omega-9) <= t <= 2^(8*omega-1) - 1` for
//! `omega >= 2`. Per-profile lengths (paper Table 1): position 1
//! carries the tight length, positions 2-8 use `D = 59`.
//!
//! ## The pool rule (selections and pins)
//!
//! `simulate_pool_rule` is the signer's and mirror's model of the
//! script's stack pool: entries leave a list one at a time, in the
//! order positions 1, 2, pin 1, positions 3, 4, pin 2, positions
//! 5, 6, 7, pin 3, position 8. Position depths `j_l` are 0-based
//! depths in the *current* pool at removal time. The pins (Delving
//! Bitcoin 3228, "How multi-position pins work") remove depths
//! `p1 = j2 - j1 + 51`, `p2 = |j4 - j3|`, `p3 = j5 + j6 - j7`, and
//! check only tags. A selection is *valid* if every pin depth lands
//! inside the current pool on an entry that is not itself selected.

use std::sync::OnceLock;

use mastercoin_tx::crypto::secp_point_from_scalar;
use mastercoin_wire::hash::{hash160, sha256};

use crate::distance::Scalar;
use crate::error::PqsbError;
use crate::keygen::SecretPool;
use crate::params::{SecurityProfile, PINS_C, POSITIONS_H};
use crate::script::Commitment;
use crate::u256::U256;

/// SIGHASH_ALL, the fixed hash-type byte of every Sigma/T encoding.
pub const SIGHASH_ALL: u8 = 0x01;

/// `kappa = 2^-1 mod q = (q+1)/2`.
pub fn kappa() -> U256 {
    U256::q().shr(1).add_wrapping(U256::ONE).0
}

/// The fixed point `R = kappa * G` and `r = x(R) mod q`, computed
/// once. `r` fits 21 DER payload bytes (asserted in tests against
/// the published value and an independent computation).
fn fixed_r() -> &'static (U256, [u8; 33]) {
    static FIXED: OnceLock<(U256, [u8; 33])> = OnceLock::new();
    FIXED.get_or_init(|| {
        let point = secp_point_from_scalar(&kappa().to_be_bytes())
            .expect("kappa is a valid nonzero scalar below q");
        let mut x = [0u8; 32];
        x.copy_from_slice(&point[1..33]);
        (U256::from_be_bytes(&x).reduce_mod_q(), point)
    })
}

/// `r = x(kappa * G) mod q`, the fixed first ECDSA component.
pub fn fixed_r_scalar() -> U256 {
    fixed_r().0
}

/// Compressed SEC1 encoding of the fixed point `R = kappa * G`.
pub fn fixed_r_point() -> [u8; 33] {
    fixed_r().1
}

/// DER integer payload: minimal big-endian bytes of a positive
/// scalar, with a leading zero byte when the top bit would read as
/// a sign bit.
pub fn der_int_payload(v: U256) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(31);
    let minimal = &bytes[first..];
    if minimal[0] >= 0x80 {
        let mut out = Vec::with_capacity(minimal.len() + 1);
        out.push(0);
        out.extend_from_slice(minimal);
        out
    } else {
        minimal.to_vec()
    }
}

/// `Len(v)`: the DER integer-payload length of a positive scalar.
pub fn der_int_len(v: U256) -> usize {
    der_int_payload(v).len()
}

/// Strict-DER ECDSA signature encoding of `(r, s)` (no sighash byte).
pub fn encode_der_sig(r: U256, s: U256) -> Vec<u8> {
    let rb = der_int_payload(r);
    let sb = der_int_payload(s);
    let mut out = Vec::with_capacity(6 + rb.len() + sb.len());
    out.push(0x30);
    out.push((4 + rb.len() + sb.len()) as u8);
    out.push(0x02);
    out.push(rb.len() as u8);
    out.extend_from_slice(&rb);
    out.push(0x02);
    out.push(sb.len() as u8);
    out.extend_from_slice(&sb);
    out
}

/// Parse a strict-DER ECDSA signature (no sighash byte) into its
/// `(x, t)` scalar pair. Mirrors the encoding rules the verifier
/// relies on; consensus-level strictness in evaluation comes from
/// `mastercoin-tx`'s BIP-66 decoder inside CHECKSIG.
pub fn parse_der_sig(der: &[u8]) -> Option<(U256, U256)> {
    fn read_int(der: &[u8], i: &mut usize) -> Option<U256> {
        if *i + 2 > der.len() || der[*i] != 0x02 {
            return None;
        }
        let len = der[*i + 1] as usize;
        *i += 2;
        if len == 0 || *i + len > der.len() || len > 33 {
            return None;
        }
        let payload = &der[*i..*i + len];
        if payload[0] >= 0x80 {
            return None; // negative
        }
        if len > 1 && payload[0] == 0 && payload[1] < 0x80 {
            return None; // non-minimal
        }
        *i += len;
        let start = if payload[0] == 0 { 1 } else { 0 };
        let mut bytes = [0u8; 32];
        let body = &payload[start..];
        if body.len() > 32 {
            return None;
        }
        bytes[32 - body.len()..].copy_from_slice(body);
        Some(U256::from_be_bytes(&bytes))
    }
    if der.len() < 8 || der[0] != 0x30 || der[1] as usize != der.len() - 2 {
        return None;
    }
    let mut i = 2usize;
    let x = read_int(der, &mut i)?;
    let t = read_int(der, &mut i)?;
    if i != der.len() {
        return None;
    }
    Some((x, t))
}

/// The canonical low representative of a pool scalar:
/// `min(s, q - s)`. Sigma entries are encoded with this value;
/// replacing `s` by `-s` flips only a sign in the CHECKSIG
/// equations and leaves the accepted set unchanged (paper 5.2.4).
pub fn canonical_low_scalar(s_be: &Scalar) -> Scalar {
    let s = U256::from_be_bytes(s_be).reduce_mod_q();
    let neg = s.neg_mod_q();
    if s <= neg {
        s.to_be_bytes()
    } else {
        neg.to_be_bytes()
    }
}

/// A copy of `pool` with every scalar replaced by its canonical low
/// representative, for the Sigma path. Fails if canonicalization
/// collides two entries (`s` and `-s` both present).
pub fn canonical_pool(pool: &SecretPool) -> Result<SecretPool, PqsbError> {
    SecretPool::from_scalars(pool.scalars().iter().map(canonical_low_scalar).collect())
}

/// The Sigma opening bytes for one canonical low scalar:
/// strict-DER `(r, s)` plus the fixed SIGHASH_ALL byte. This entire
/// byte string is what the commitment authenticates and what the
/// witness supplies.
pub fn sigma_bytes(s_be: &Scalar) -> Vec<u8> {
    let s = U256::from_be_bytes(s_be);
    let mut out = encode_der_sig(fixed_r_scalar(), s);
    out.push(SIGHASH_ALL);
    out
}

/// The short signature bytes `T = (r, t)` plus SIGHASH_ALL.
pub fn short_sig_bytes(t: U256) -> Vec<u8> {
    let mut out = encode_der_sig(fixed_r_scalar(), t);
    out.push(SIGHASH_ALL);
    out
}

/// `HASH160(Sigma_j)` commitments in pool order (Sigma path; the
/// pool is expected canonical -- see [`canonical_pool`]).
pub fn sigma_commitments(pool: &SecretPool) -> Vec<Commitment> {
    pool.scalars()
        .iter()
        .map(|s| hash160(&sigma_bytes(s)))
        .collect()
}

/// `SHA256(Sigma_j)` tags in pool order: `RIPEMD160(tag)` is the
/// commitment a pin checks.
pub fn sigma_tags(pool: &SecretPool) -> Vec<[u8; 32]> {
    pool.scalars()
        .iter()
        .map(|s| sha256(&sigma_bytes(s)))
        .collect()
}

/// `L_omega = 2^(8*omega - 1) - 1`: the largest `t` whose DER
/// payload fits `omega` bytes.
pub fn l_omega(omega: usize) -> U256 {
    if omega == 0 {
        return U256::ZERO;
    }
    U256::pow2(8 * omega - 1).sub_wrapping(U256::ONE).0
}

/// The exact honest `t` range for total length `D` (DER + sighash
/// byte): with `Len(r) = 21`, `omega = D - 28` payload bytes remain
/// for `t`, and exact length means the payload *is* `omega` bytes.
/// Returns `(lo, hi)` inclusive; `lo = 2^(8*omega-9)` for
/// `omega >= 2`, else 1.
pub fn t_range(d: u8) -> (U256, U256) {
    let omega = (d as usize).saturating_sub(28);
    let lo = if omega >= 2 {
        U256::pow2(8 * omega - 9)
    } else {
        U256::ONE
    };
    (lo, l_omega(omega))
}

/// Published per-position exact lengths `D_l` by security profile
/// (paper Table 1): only position 1 varies; positions 2-8 use 59.
pub fn d_lengths_for_profile(profile: SecurityProfile) -> [u8; POSITIONS_H] {
    let d1 = match profile {
        SecurityProfile::Bits80 => 56,
        SecurityProfile::Bits88 => 55,
        SecurityProfile::Bits95 | SecurityProfile::Bits96 => 54,
    };
    let mut d = [59u8; POSITIONS_H];
    d[0] = d1;
    d
}

/// Weak test lengths: `D = 59` at every position (the loosest
/// published length), so an honest grind at N=105/h=8 finishes in
/// hundreds of trials. NOT a security profile.
pub const TEST_D_LENGTHS: [u8; POSITIONS_H] = [59; POSITIONS_H];

/// True iff canonical scalar `s` is in the key-generation band
/// `L < s <= (q-1)/2 - L` for half-width `l` (paper 5.2.1): outside
/// it the `+/-s` acceptance intervals can wrap the cycle and the
/// centered-magnitude predicate no longer matches.
pub fn scalar_in_band(s: U256, l: U256) -> bool {
    if s <= l {
        return false;
    }
    let half = U256::q().shr(1); // (q-1)/2
    let (bound, borrow) = half.sub_wrapping(l);
    !borrow && s <= bound
}

/// Derive the ephemeral keys `A`, `B` for one position from a catch.
///
/// `positive` says `d` was caught near `+s` (else near `-s`);
/// `za`/`zb` are the pre-/post-separator sighashes with
/// `d = 2*(za - zb) mod q`. With `e = +1` for a positive catch and
/// `-1` otherwise, the keys are the points `A = a*G`, `B = b*G` for
/// `a = (e*s*kappa - za)/r`, `b = (-e*s*kappa - zb)/r (mod q)`, so
/// that `za*G + r*A = e*s*R` and `zb*G + r*B = -e*s*R` while the
/// cross checks give `+/-(d + e*s)*R = +/-t*R`. Fails closed if a
/// derived key would be the identity (probability ~2/q per spend;
/// the signer retries with another nonce).
pub fn derive_ab(
    s_be: &Scalar,
    positive: bool,
    za: &[u8; 32],
    zb: &[u8; 32],
) -> Result<([u8; 33], [u8; 33]), PqsbError> {
    let s = U256::from_be_bytes(s_be).reduce_mod_q();
    let za_v = U256::from_be_bytes(za).reduce_mod_q();
    let zb_v = U256::from_be_bytes(zb).reduce_mod_q();
    let r_inv = fixed_r_scalar()
        .inv_mod_q_checked()
        .ok_or_else(|| PqsbError::InvalidParams("fixed r has no inverse".into()))?;
    let s_kappa = s.mul_mod_q(kappa());
    let (a_num, b_num) = if positive {
        (s_kappa.sub_mod_q(za_v), s_kappa.neg_mod_q().sub_mod_q(zb_v))
    } else {
        (s_kappa.neg_mod_q().sub_mod_q(za_v), s_kappa.sub_mod_q(zb_v))
    };
    let a = a_num.mul_mod_q(r_inv);
    let b = b_num.mul_mod_q(r_inv);
    if a.is_zero() || b.is_zero() {
        return Err(PqsbError::InvalidWitness(
            "derived ephemeral key is the identity; retry with another nonce".into(),
        ));
    }
    let key = |v: U256| secp_point_from_scalar(&v.to_be_bytes()).map_err(PqsbError::InvalidWitness);
    Ok((key(a)?, key(b)?))
}

/// The outcome of running the pool rule on one ordered selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolPlan {
    /// Pool depth removed at each position, in position order.
    /// These are the witness numbers `w_l` of the script schedule.
    pub depths: Vec<usize>,
    /// Original pool index removed by each pin, in pin order.
    pub pin_entries: Vec<usize>,
    /// Pool depth removed by each pin, in pin order.
    pub pin_depths: Vec<usize>,
}

/// Removal order of the schedule: `true` = pin, `false` = position.
/// Positions 1,2, pin 1, positions 3,4, pin 2, positions 5,6,7,
/// pin 3, position 8.
pub const REMOVAL_ORDER: [bool; POSITIONS_H + PINS_C] = [
    false, false, true, false, false, true, false, false, false, true, false,
];

fn pin_depth(pin: usize, j: &[usize]) -> Option<usize> {
    // j is 1-based-conceptually here: j[0] is position 1's depth.
    let v: i64 = match pin {
        0 => j[1] as i64 - j[0] as i64 + 51,
        1 => (j[3] as i64 - j[2] as i64).abs(),
        2 => j[4] as i64 + j[5] as i64 - j[6] as i64,
        _ => return None,
    };
    usize::try_from(v).ok()
}

/// Run the pool rule for `selected` (original pool indices in
/// position order) over a pool of `pool_size`. `None` if the
/// selection is not pool-valid: a duplicate/out-of-range entry, a
/// pin depth outside the current pool, or a pin landing on a
/// selected entry.
pub fn simulate_pool_rule(selected: &[usize], pool_size: usize) -> Option<PoolPlan> {
    if selected.len() != POSITIONS_H || pool_size < POSITIONS_H + PINS_C {
        return None;
    }
    // Pool list, top (depth 0) first: original indices in order.
    let mut pool: Vec<usize> = (0..pool_size).collect();
    let mut depths = Vec::with_capacity(POSITIONS_H);
    let mut pin_entries = Vec::with_capacity(PINS_C);
    let mut pin_depths = Vec::with_capacity(PINS_C);
    let mut pos = 0usize;
    let mut pin = 0usize;
    for is_pin in REMOVAL_ORDER {
        if is_pin {
            let p = pin_depth(pin, &depths)?;
            if p >= pool.len() {
                return None;
            }
            let entry = pool[p];
            if selected.contains(&entry) {
                return None;
            }
            pool.remove(p);
            pin_entries.push(entry);
            pin_depths.push(p);
            pin += 1;
        } else {
            let entry = selected[pos];
            let j = pool.iter().position(|&e| e == entry)?;
            pool.remove(j);
            depths.push(j);
            pos += 1;
        }
    }
    Some(PoolPlan {
        depths,
        pin_entries,
        pin_depths,
    })
}

/// Count the arrangements of one disclosed spend: the assignments
/// of the `h` disclosed entries to positions (each catching, per
/// `ok[pos][k]`) whose pool-rule run removes exactly the disclosed
/// pin entries. This is the mu of the Sigma path: the release rule
/// is `arrangements <= max_mu`.
pub fn count_arrangements(
    ok: &[Vec<bool>],
    entries: &[usize],
    pin_entries: &[usize],
    pool_size: usize,
) -> u32 {
    fn dfs(
        pos: usize,
        ok: &[Vec<bool>],
        entries: &[usize],
        used: &mut Vec<bool>,
        chosen: &mut Vec<usize>,
        pin_entries: &[usize],
        pool_size: usize,
    ) -> u32 {
        if pos == entries.len() {
            return match simulate_pool_rule(chosen, pool_size) {
                Some(plan) => {
                    let mut got = plan.pin_entries.clone();
                    let mut want = pin_entries.to_vec();
                    got.sort_unstable();
                    want.sort_unstable();
                    (got == want) as u32
                }
                None => 0,
            };
        }
        let mut total = 0u32;
        for k in 0..entries.len() {
            if ok[pos][k] && !used[k] {
                used[k] = true;
                chosen.push(entries[k]);
                total = total.saturating_add(dfs(
                    pos + 1,
                    ok,
                    entries,
                    used,
                    chosen,
                    pin_entries,
                    pool_size,
                ));
                chosen.pop();
                used[k] = false;
            }
        }
        total
    }
    let mut used = vec![false; entries.len()];
    let mut chosen = Vec::with_capacity(entries.len());
    dfs(
        0,
        ok,
        entries,
        &mut used,
        &mut chosen,
        pin_entries,
        pool_size,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distance::{catch_at, challenge_d, scalar_catches, DigestPair};
    use mastercoin_tx::crypto::verify_ecdsa_der_sec1;

    #[test]
    fn fixed_r_matches_published_short_value() {
        // Independent computation (Python secp256k1): R = ((q+1)/2)*G
        // has x = 0x3b78ce56...f9c63, a 21-byte DER payload -- the
        // published Len(r) = 21 the byte budgets rely on.
        let r = fixed_r_scalar();
        let expect: [u8; 32] = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x3b, 0x78, 0xce, 0x56, 0x3f, 0x89, 0xa0, 0xed, 0x94,
            0x14, 0xf5, 0xaa, 0x28, 0xad, 0x0d, 0x96, 0xd6, 0x79, 0x5f, 0x9c, 0x63,
        ];
        assert_eq!(r.to_be_bytes(), expect);
        assert_eq!(der_int_len(r), 21);
        assert_eq!(fixed_r_point()[0], 0x02);
        assert_eq!(&fixed_r_point()[12..], &expect[11..]);
    }

    #[test]
    fn der_roundtrip_and_t_range_boundaries() {
        let r = fixed_r_scalar();
        for (x, t) in [
            (r, U256::ONE),
            (r, U256::from_u64(127)),
            (r, U256::from_u64(128)),
            (U256::from_u64(7), l_omega(31)),
        ] {
            let der = encode_der_sig(x, t);
            assert_eq!(parse_der_sig(&der), Some((x, t)));
        }
        // Exact-length range: payload(t) == omega exactly on [lo, hi].
        for d in [54u8, 55, 56, 59] {
            let (lo, hi) = t_range(d);
            let omega = (d as usize) - 28;
            assert_eq!(der_int_len(lo), omega, "d={d} lo");
            assert_eq!(der_int_len(hi), omega, "d={d} hi");
            assert_eq!(
                der_int_len(hi.add_wrapping(U256::ONE).0),
                omega + 1,
                "d={d} hi+1 must spill a payload byte"
            );
            assert_eq!(
                der_int_len(lo.sub_wrapping(U256::ONE).0),
                omega - 1,
                "d={d} lo-1 must lose a payload byte"
            );
            // And the full witness item is exactly D bytes at both ends.
            assert_eq!(short_sig_bytes(lo).len(), d as usize);
            assert_eq!(short_sig_bytes(hi).len(), d as usize);
        }
        assert_eq!(d_lengths_for_profile(SecurityProfile::Bits80)[0], 56);
        assert_eq!(d_lengths_for_profile(SecurityProfile::Bits88)[0], 55);
        assert_eq!(d_lengths_for_profile(SecurityProfile::Bits96)[0], 54);
        assert!(d_lengths_for_profile(SecurityProfile::Bits96)[1..]
            .iter()
            .all(|&d| d == 59));
    }

    #[test]
    fn derive_ab_satisfies_all_four_ecdsa_checks() {
        // Plant: choose s, t, and za; solve zb so d = 2(za-zb) = s + t
        // (positive catch, t the short difference). Then the four
        // verification equations must hold under an independent ECDSA
        // verifier (mastercoin-tx), and a wrong t must break them.
        let s_v = U256::pow2(200).add_wrapping(U256::from_u64(12345)).0;
        let t_v = U256::from_u64(777);
        let s_be = s_v.to_be_bytes();
        let za_v = U256::pow2(210).add_wrapping(U256::from_u64(99)).0;
        let d = s_v.add_mod_q(t_v);
        let zb_v = za_v.sub_mod_q(d.mul_mod_q(kappa()));
        let (za, zb) = (za_v.to_be_bytes(), zb_v.to_be_bytes());
        // The integer predicate sees the same planted catch.
        let pair = DigestPair { z0: za, z1: zb };
        assert_eq!(challenge_d(&pair), d);
        assert_eq!(
            scalar_catches(d, s_v, U256::from_u64(1000)),
            Some((true, t_v))
        );
        let catch = catch_at(0, &s_be, d, U256::from_u64(1000)).unwrap();
        let (a, b) = derive_ab(&s_be, catch.positive, &za, &zb).unwrap();
        let sigma = sigma_bytes(&s_be);
        let sig_t = short_sig_bytes(t_v);
        let der = |item: &[u8]| item[..item.len() - 1].to_vec();
        // Sigma/A/za, T/B/za, Sigma/B/zb, T/A/zb -- script order.
        assert!(verify_ecdsa_der_sec1(&a, &za, &der(&sigma)).unwrap());
        assert!(verify_ecdsa_der_sec1(&b, &za, &der(&sig_t)).unwrap());
        assert!(verify_ecdsa_der_sec1(&b, &zb, &der(&sigma)).unwrap());
        assert!(verify_ecdsa_der_sec1(&a, &zb, &der(&sig_t)).unwrap());
        // Wrong short value and wrong scalar both break the checks.
        let bad_t = short_sig_bytes(t_v.add_wrapping(U256::ONE).0);
        assert!(!verify_ecdsa_der_sec1(&b, &za, &der(&bad_t)).unwrap());
        let other = sigma_bytes(&U256::pow2(201).to_be_bytes());
        assert!(!verify_ecdsa_der_sec1(&a, &za, &der(&other)).unwrap());
        // Commitment/tag chain: RIPEMD160(SHA256(Sigma)) == HASH160.
        assert_eq!(
            mastercoin_wire::hash::ripemd160(&sha256(&sigma)),
            hash160(&sigma)
        );
    }

    #[test]
    fn pool_rule_simulation_and_arrangements() {
        // Cross-checked against an independent hand simulation of
        // the same published rule (depths/pins below).
        let sel = [10usize, 20, 30, 40, 50, 60, 70, 80];
        let plan = simulate_pool_rule(&sel, 105).expect("valid selection");
        assert_eq!(plan.depths, vec![10, 19, 28, 37, 45, 54, 62, 70]);
        assert_eq!(plan.pin_depths, vec![60, 9, 37]);
        assert_eq!(plan.pin_entries, vec![62, 9, 42]);
        // Pin formulas recompute from the depths.
        assert_eq!(plan.pin_depths[0], plan.depths[1] - plan.depths[0] + 51);
        assert_eq!(plan.pin_depths[1], plan.depths[3].abs_diff(plan.depths[2]));
        assert_eq!(
            plan.pin_depths[2],
            plan.depths[4] + plan.depths[5] - plan.depths[6]
        );
        // Pin 2 landing on a selected entry is invalid: after
        // positions 1-4 remove 0,1,2,3 (depths 0,0,0,0), p2 = 0 is
        // the pool head, entry 4 -- selected at position 6 here.
        let bad2 = [0usize, 1, 2, 3, 8, 4, 5, 6];
        assert_eq!(simulate_pool_rule(&bad2, 105), None);
        // Negative pin depth is invalid: j1=104, j2=0 -> p1 = -53.
        let far = [104usize, 0, 1, 2, 3, 4, 5, 6];
        assert_eq!(simulate_pool_rule(&far, 105), None);
        // The head-run selection is likewise invalid (p2 = 0 takes
        // the pool head, entry 4, selected at position 5).
        assert_eq!(simulate_pool_rule(&[0, 1, 2, 3, 4, 5, 6, 7], 105), None);
        // Arrangements: identity-only catch matrix counts 1; a matrix
        // where entries 0 and 1 both catch positions 1 and 2 counts
        // the swap only if the pool rule still lands on the same pins
        // (here p1 = j2-j1+51 changes sign of the difference, so the
        // swapped run removes a different pin entry -> still 1).
        let entries = sel.to_vec();
        let identity: Vec<Vec<bool>> = (0..8).map(|p| (0..8).map(|k| k == p).collect()).collect();
        assert_eq!(
            count_arrangements(&identity, &entries, &plan.pin_entries, 105),
            1
        );
        let mut swap_ok = identity.clone();
        swap_ok[0][1] = true;
        swap_ok[1][0] = true;
        assert_eq!(
            count_arrangements(&swap_ok, &entries, &plan.pin_entries, 105),
            1,
            "swapping positions 1/2 moves pin 1 to a different entry"
        );
    }

    #[test]
    fn canonicalization_and_sigma_commitment_shape() {
        let pool = SecretPool::from_seed(&[6u8; 32], 105).unwrap();
        let canon = canonical_pool(&pool).unwrap();
        let half = U256::q().shr(1);
        for s in canon.scalars() {
            assert!(U256::from_be_bytes(s) <= half);
        }
        let commitments = sigma_commitments(&canon);
        let tags = sigma_tags(&canon);
        for (i, s) in canon.scalars().iter().enumerate() {
            let sigma = sigma_bytes(s);
            assert!(sigma.len() <= 60, "opening must fit witness policy");
            assert_eq!(*sigma.last().unwrap(), SIGHASH_ALL);
            assert_eq!(commitments[i], hash160(&sigma));
            assert_eq!(tags[i], sha256(&sigma));
            let (x, sv) = parse_der_sig(&sigma[..sigma.len() - 1]).unwrap();
            assert_eq!(x, fixed_r_scalar());
            assert_eq!(sv, U256::from_be_bytes(s));
        }
    }
}
