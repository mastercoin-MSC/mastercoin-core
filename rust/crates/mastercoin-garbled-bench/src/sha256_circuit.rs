//! SHA-256 and BLAKE3 compression as Boolean circuits.
//! Words are 32 wires, little-endian bit order (wire 0 = LSB).
//! AND-optimised forms: Ch(e,f,g) = g ^ (e & (f^g)) (1 AND/bit),
//! Maj via the adder carry form (2 AND/bit), full-adder carry 2 AND/bit.

use crate::circuit::{Builder, Circuit, Wire};

pub type Word = Vec<Wire>;

fn rotr(w: &[Wire], n: usize) -> Word {
    (0..32).map(|i| w[(i + n) % 32]).collect()
}
fn shr(z: Wire, w: &[Wire], n: usize) -> Word {
    (0..32).map(|i| if i + n < 32 { w[i + n] } else { z }).collect()
}
fn xor3(b: &mut Builder, x: &[Wire], y: &[Wire], z: &[Wire]) -> Word {
    (0..32).map(|i| b.xor_many(&[x[i], y[i], z[i]])).collect()
}
fn const_word(b: &mut Builder, v: u32) -> Word {
    (0..32).map(|i| b.constant((v >> i) & 1 == 1)).collect()
}
fn addn(b: &mut Builder, ws: &[Word]) -> Word {
    let mut acc = ws[0].clone();
    for w in &ws[1..] {
        acc = b.add(&acc, w);
    }
    acc
}

const SHA_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// One SHA-256 compression (including feed-forward) on builder `b`.
/// block_words: 16 words already in circuit order.
fn sha256_compress(b: &mut Builder, state: &[Word; 8], block: &[Word; 16]) -> [Word; 8] {
    let z = b.constant(false);
    let mut w: Vec<Word> = block.to_vec();
    for i in 16..64 {
        let s0 = xor3(b, &rotr(&w[i - 15], 7), &rotr(&w[i - 15], 18), &shr(z, &w[i - 15], 3));
        let s1 = xor3(b, &rotr(&w[i - 2], 17), &rotr(&w[i - 2], 19), &shr(z, &w[i - 2], 10));
        let next = addn(b, &[w[i - 16].clone(), s0, w[i - 7].clone(), s1]);
        w.push(next);
    }
    let (mut a, mut bb, mut c, mut d, mut e, mut f, mut g, mut h) = (
        state[0].clone(), state[1].clone(), state[2].clone(), state[3].clone(),
        state[4].clone(), state[5].clone(), state[6].clone(), state[7].clone(),
    );
    for i in 0..64 {
        let s1 = xor3(b, &rotr(&e, 6), &rotr(&e, 11), &rotr(&e, 25));
        // Ch = g ^ (e & (f ^ g))
        let ch: Word = (0..32)
            .map(|j| {
                let fg = b.xor(f[j], g[j]);
                let t = b.and(e[j], fg);
                b.xor(g[j], t)
            })
            .collect();
        let k = const_word(b, SHA_K[i]);
        let t1 = addn(b, &[h.clone(), s1, ch, k, w[i].clone()]);
        let s0 = xor3(b, &rotr(&a, 2), &rotr(&a, 13), &rotr(&a, 22));
        // Maj(a,b,c) = (a&b) ^ ((a^b)&c)  -- carry form, 2 AND/bit
        let maj: Word = (0..32)
            .map(|j| {
                let ab = b.and(a[j], bb[j]);
                let axb = b.xor(a[j], bb[j]);
                let t = b.and(axb, c[j]);
                b.xor(ab, t)
            })
            .collect();
        let t2 = b.add(&s0, &maj);
        h = g;
        g = f;
        f = e;
        e = b.add(&d, &t1);
        d = c;
        c = bb;
        bb = a;
        a = b.add(&t1, &t2);
    }
    let vars = [a, bb, c, d, e, f, g, h];
    std::array::from_fn(|i| b.add(&state[i], &vars[i]))
}

fn words_of(b: &mut Builder, n: usize) -> Vec<Word> {
    (0..n).map(|_| (0..32).map(|_| b.input()).collect()).collect()
}

/// Circuit: state(256) || block(512) -> new state(256), all in circuit bit order.
pub fn sha256_compression_circuit() -> Circuit {
    let mut b = Builder::new();
    let state_v = words_of(&mut b, 8);
    let block_v = words_of(&mut b, 16);
    let state: [Word; 8] = state_v.try_into().unwrap();
    let block: [Word; 16] = block_v.try_into().unwrap();
    let out = sha256_compress(&mut b, &state, &block);
    let outputs: Vec<Wire> = out.into_iter().flatten().collect();
    b.finish(outputs)
}

/// Free-input bits for [`sha256_hash_circuit`], in circuit order:
/// exactly `msg.len() * 8` bits — the message bytes packed into
/// big-endian words, each word in little-endian bit order, with the
/// padding bits of a final partial word omitted (they are circuit
/// constants, not inputs).
pub fn sha256_hash_input_bits(msg: &[u8]) -> Vec<bool> {
    let mut out = Vec::with_capacity(msg.len() * 8);
    for wi in 0..msg.len().div_ceil(4) {
        let mut chunk = [0u8; 4];
        let n = (msg.len() - wi * 4).min(4);
        chunk[..n].copy_from_slice(&msg[wi * 4..wi * 4 + n]);
        let word = u32::from_be_bytes(chunk);
        for j in 0..32 {
            // LE bit j of the BE word belongs to byte wi*4 + (3 - j/8).
            if wi * 4 + (3 - j / 8) < msg.len() {
                out.push((word >> j) & 1 == 1);
            }
        }
    }
    out
}

/// Circuit hashing `msg_len` input bytes with FIPS 180-4 padding.
/// Exactly `msg_len * 8` free input wires are allocated (see
/// [`sha256_hash_input_bits`] for their order); every padding bit —
/// the `0x80` byte, zero fill, and the 64-bit length — is wired
/// directly from circuit constants, so a prover cannot supply or
/// flip any padding bit.
pub fn sha256_hash_circuit(msg_len: usize) -> Circuit {
    let total_bits = msg_len * 8;
    let padded_len = ((msg_len + 9 + 63) / 64) * 64;
    let n_blocks = padded_len / 64;
    let n_words_total = padded_len / 4;
    let n_input_words = msg_len.div_ceil(4);
    let mut b = Builder::new();
    // Allocate exactly the message bits, in sha256_hash_input_bits order.
    // (No gates are created in this loop: constants are the reserved
    // wires 0/1, so input allocation stays ahead of all gates.)
    let mut padded_bytes = vec![0u8; padded_len];
    padded_bytes[msg_len] = 0x80;
    padded_bytes[padded_len - 8..].copy_from_slice(&(total_bits as u64).to_be_bytes());
    let mut words: Vec<Word> = Vec::with_capacity(n_words_total);
    for wi in 0..n_words_total {
        if wi < n_input_words {
            let mut word: Word = Vec::with_capacity(32);
            for j in 0..32 {
                let pos = wi * 4 + (3 - j / 8);
                if pos < msg_len {
                    word.push(b.input());
                } else {
                    word.push(b.constant((padded_bytes[pos] >> (j % 8)) & 1 == 1));
                }
            }
            words.push(word);
        } else {
            let v = u32::from_be_bytes([
                padded_bytes[4 * wi],
                padded_bytes[4 * wi + 1],
                padded_bytes[4 * wi + 2],
                padded_bytes[4 * wi + 3],
            ]);
            words.push(const_word(&mut b, v));
        }
    }
    let mut state: [Word; 8] = crate::sha256::IV.map(|v| const_word(&mut b, v));
    for blk in 0..n_blocks {
        let block: [Word; 16] = words[blk * 16..blk * 16 + 16].to_vec().try_into().unwrap();
        state = sha256_compress(&mut b, &state, &block);
    }
    let outputs: Vec<Wire> = state.into_iter().flatten().collect();
    b.finish(outputs)
}

/// The p3-sha256 Merkle node hash: SHA-256 of a 64-byte input
/// (two 32-byte digests) as used by `CompressionFunctionFromHasher`
/// in mastercoin-stark's config — padding spills into a second block,
/// so this is exactly two compressions.
pub fn sha256_p3_two_block_circuit() -> Circuit {
    sha256_hash_circuit(64)
}

// ---------------- BLAKE3 compression circuit ----------------

fn bg(b: &mut Builder, s: &mut [Word; 16], a: usize, bb: usize, c: usize, d: usize, mx: &[Wire], my: &[Wire]) {
    let t = b.add(&s[a], &s[bb]);
    s[a] = b.add(&t, &mx.to_vec());
    s[d] = rotr(&(0..32).map(|j| b.xor(s[d][j], s[a][j])).collect::<Vec<_>>(), 16);
    s[c] = b.add(&s[c].clone(), &s[d].clone());
    s[bb] = rotr(&(0..32).map(|j| b.xor(s[bb][j], s[c][j])).collect::<Vec<_>>(), 12);
    let t = b.add(&s[a].clone(), &s[bb].clone());
    s[a] = b.add(&t, &my.to_vec());
    s[d] = rotr(&(0..32).map(|j| b.xor(s[d][j], s[a][j])).collect::<Vec<_>>(), 8);
    s[c] = b.add(&s[c].clone(), &s[d].clone());
    s[bb] = rotr(&(0..32).map(|j| b.xor(s[bb][j], s[c][j])).collect::<Vec<_>>(), 7);
}

fn blake_round(b: &mut Builder, s: &mut [Word; 16], m: &[Word; 16]) {
    bg(b, s, 0, 4, 8, 12, &m[0], &m[1]);
    bg(b, s, 1, 5, 9, 13, &m[2], &m[3]);
    bg(b, s, 2, 6, 10, 14, &m[4], &m[5]);
    bg(b, s, 3, 7, 11, 15, &m[6], &m[7]);
    bg(b, s, 0, 5, 10, 15, &m[8], &m[9]);
    bg(b, s, 1, 6, 11, 12, &m[10], &m[11]);
    bg(b, s, 2, 7, 8, 13, &m[12], &m[13]);
    bg(b, s, 3, 4, 9, 14, &m[14], &m[15]);
}

const BLAKE_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

/// Circuit: cv(8 words) || block(16 words) || counter_lo || counter_hi ||
/// block_len || flags -> 16 output words.
pub fn blake3_compression_circuit() -> Circuit {
    let mut b = Builder::new();
    let cv = words_of(&mut b, 8);
    let block = words_of(&mut b, 16);
    let params = words_of(&mut b, 4);
    let iv: Vec<Word> = crate::blake3::IV[..4].iter().map(|&v| const_word(&mut b, v)).collect();
    let mut state: [Word; 16] = std::array::from_fn(|i| {
        if i < 8 {
            cv[i].clone()
        } else if i < 12 {
            iv[i - 8].clone()
        } else {
            params[i - 12].clone()
        }
    });
    let mut m: [Word; 16] = block.try_into().unwrap();
    blake_round(&mut b, &mut state, &m);
    for _ in 0..6 {
        let old = m.clone();
        for i in 0..16 {
            m[i] = old[BLAKE_PERM[i]].clone();
        }
        blake_round(&mut b, &mut state, &m);
    }
    let mut outputs = Vec::with_capacity(512);
    for i in 0..8 {
        for j in 0..32 {
            outputs.push(b.xor(state[i][j], state[i + 8][j]));
        }
    }
    for i in 0..8 {
        for j in 0..32 {
            outputs.push(b.xor(state[i + 8][j], cv[i][j]));
        }
    }
    b.finish(outputs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{bits_to_u32_le, u32_bits_le, word_bits_to_bytes, bytes_to_word_bits};
    use crate::sha256::hex;

    fn run_hash_circuit(msg: &[u8]) -> Vec<u8> {
        let circuit = sha256_hash_circuit(msg.len());
        let free = sha256_hash_input_bits(msg);
        assert_eq!(free.len(), msg.len() * 8);
        let full = circuit.full_inputs(&free);
        let out = circuit.eval_plain(&full);
        word_bits_to_bytes(&out)
    }

    #[test]
    fn sha256_circuit_fips_vectors() {
        assert_eq!(
            hex(&run_hash_circuit(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&run_hash_circuit(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            hex(&run_hash_circuit(&[0u8; 64])),
            hex(&crate::sha256::sha256(&[0u8; 64]))
        );
    }

    #[test]
    fn sha256_compression_circuit_matches_plain() {
        let circuit = sha256_compression_circuit();
        let mut state = crate::sha256::IV;
        let block = [7u8; 64];
        let mut free = Vec::new();
        for &w in &state {
            free.extend_from_slice(&u32_bits_le(w));
        }
        free.extend_from_slice(&bytes_to_word_bits(&block));
        let out = circuit.eval_plain(&circuit.full_inputs(&free));
        crate::sha256::compress(&mut state, &block);
        for i in 0..8 {
            assert_eq!(bits_to_u32_le(&out[32 * i..32 * i + 32]), state[i]);
        }
    }

    #[test]
    fn blake3_compression_circuit_matches_plain() {
        let circuit = blake3_compression_circuit();
        let cv = crate::blake3::IV;
        let block = [3u32; 16];
        let params = [0u32, 0, 64, 11]; // counter 0, len 64, CHUNK_START|CHUNK_END|ROOT = 1|2|8
        let mut free = Vec::new();
        for &w in cv.iter().chain(block.iter()).chain(params.iter()) {
            free.extend_from_slice(&u32_bits_le(w));
        }
        let out = circuit.eval_plain(&circuit.full_inputs(&free));
        let plain = crate::blake3::compress(&cv, &block, 0, 64, 11);
        for i in 0..16 {
            assert_eq!(bits_to_u32_le(&out[32 * i..32 * i + 32]), plain[i], "word {i}");
        }
    }

    /// Padding-forgery attack: when `msg_len % 4 != 0` there must be
    /// no free wire a prover can set to hash non-FIPS padding. The
    /// circuit allocates exactly the message bits, matches the plain
    /// hash at every length class, and garbled evaluation of "abc"
    /// (the old 32-free-bit layout) yields the FIPS digest.
    #[test]
    fn hash_circuit_padding_is_constant_not_free() {
        for &len in &[0usize, 1, 2, 3, 4, 5, 6, 7, 8, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128] {
            let circuit = sha256_hash_circuit(len);
            assert_eq!(
                circuit.free_input_count(),
                len * 8,
                "msg_len={len}: free inputs must be exactly the message bits"
            );
            let msg: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37).wrapping_add(11)).collect();
            assert_eq!(run_hash_circuit(&msg), crate::sha256::sha256(&msg), "msg_len={len}");
        }
        // Every free bit is a message bit: flipping byte/bit of the
        // message through the input helper hashes the mutated message.
        let base = b"abc";
        for byte in 0..3 {
            for bit in 0..8 {
                let mut m = *base;
                m[byte] ^= 1 << bit;
                assert_eq!(run_hash_circuit(&m), crate::sha256::sha256(&m));
            }
        }
        // Garbled path, as a prover/evaluator pair would run it.
        use crate::entropy::Drbg;
        use crate::garble::{evaluate, garble, Prf, Scheme};
        let circuit = sha256_hash_circuit(3);
        let (gc, secrets) = garble(&circuit, Scheme::Pfhg, Prf::Blake3, &mut Drbg::new_seeded());
        let full = circuit.full_inputs(&sha256_hash_input_bits(b"abc"));
        let (bits, _) = evaluate(&circuit, &gc, &secrets.input_labels(&full));
        assert_eq!(
            hex(&word_bits_to_bytes(&bits)),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    #[should_panic(expected = "too many free inputs")]
    fn hash_circuit_rejects_padding_bits_as_inputs() {
        // The pre-fix layout accepted 32 free bits for a 3-byte
        // message; the extra 8 were the forgeable padding byte.
        let circuit = sha256_hash_circuit(3);
        let mut free = sha256_hash_input_bits(b"abc");
        free.extend([true; 8]);
        let _ = circuit.full_inputs(&free);
    }

    #[test]
    fn two_block_is_two_compressions_worth_of_and() {
        let one = sha256_compression_circuit();
        let two = sha256_p3_two_block_circuit();
        // second block is all-constant except chaining state; AND count
        // is slightly less than 2x only where constants fold — builder
        // does not constant-fold ANDs, so expect close to 2x.
        assert!(two.and_count() > (one.and_count() as f64 * 1.9) as usize);
        assert!(two.and_count() <= one.and_count() * 2 + 64);
    }
}
