//! Keccak-f[1600] + SHAKE256 (`std`-only), used for secret-key
//! derivation (STARK-PRIVATE-TRANSFER-SPEC §1.2: `sk` is derived via
//! `SHAKE256("MCL1-STARK-v1/sk" || net || chain_id || seed32)`).
//! Tables and round structure are the FIPS 202 ones; the tests pin
//! the empty-string and `"abc"` known answers.

const RC: [u64; 24] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
    0x0000_0000_0000_808b, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x0000_0000_0000_008a, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
    0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];

/// Rho rotation offsets indexed by lane `x + 5*y` (FIPS 202 Table 2).
const ROT: [u32; 25] = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
];

fn keccak_f1600(a: &mut [u64; 25]) {
    for rnd in 0..24 {
        // Theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] ^= d[x];
            }
        }
        // Rho + Pi: B[y + 5*((2x + 3y) % 5)] = rol(A[x + 5y], ROT[x + 5y])
        let mut b = [0u64; 25];
        for y in 0..5 {
            for x in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(ROT[x + 5 * y]);
            }
        }
        // Chi
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y]
                    ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        // Iota
        a[0] ^= RC[rnd];
    }
}

const RATE: usize = 136; // SHAKE256 rate in bytes (1088 bits).

/// Streaming SHAKE256 reader: absorb once, squeeze incrementally.
pub struct Shake256 {
    state: [u64; 25],
    buf: [u8; RATE],
    pos: usize,
}

impl Shake256 {
    pub fn new(input: &[u8]) -> Shake256 {
        let mut state = [0u64; 25];
        let mut offset = 0usize;
        while offset + RATE <= input.len() {
            absorb_block(&mut state, &input[offset..offset + RATE]);
            keccak_f1600(&mut state);
            offset += RATE;
        }
        let rem = &input[offset..];
        let mut block = [0u8; RATE];
        block[..rem.len()].copy_from_slice(rem);
        block[rem.len()] ^= 0x1F; // SHAKE suffix
        block[RATE - 1] ^= 0x80; // pad10*1 final bit
        absorb_block(&mut state, &block);
        block.fill(0);
        std::hint::black_box(&block);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        keccak_f1600(&mut state);
        let mut s = Shake256 { state, buf: [0u8; RATE], pos: RATE };
        s.refill();
        s
    }

    fn refill(&mut self) {
        for i in 0..RATE / 8 {
            self.buf[i * 8..i * 8 + 8].copy_from_slice(&self.state[i].to_le_bytes());
        }
        self.pos = 0;
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        for byte in out.iter_mut() {
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.refill();
            }
            *byte = self.buf[self.pos];
            self.pos += 1;
        }
    }

    /// Next big-endian `u32` of the stream (for rejection sampling).
    pub fn next_u32_be(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.squeeze(&mut b);
        u32::from_be_bytes(b)
    }
}

impl Drop for Shake256 {
    fn drop(&mut self) {
        self.state.fill(0);
        self.buf.fill(0);
        self.pos = 0;
        std::hint::black_box((&self.state, &self.buf));
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

fn absorb_block(state: &mut [u64; 25], block: &[u8]) {
    debug_assert_eq!(block.len(), RATE);
    for i in 0..RATE / 8 {
        let mut lane = [0u8; 8];
        lane.copy_from_slice(&block[i * 8..i * 8 + 8]);
        state[i] ^= u64::from_le_bytes(lane);
    }
}

/// One-shot SHAKE256.
pub fn shake256(input: &[u8], out_len: usize) -> Vec<u8> {
    let mut s = Shake256::new(input);
    let mut out = vec![0u8; out_len];
    s.squeeze(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(v: &[u8]) -> String {
        v.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn shake256_known_vectors() {
        assert_eq!(
            hex(&shake256(b"", 32)),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
        assert_eq!(
            hex(&shake256(b"abc", 32)),
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        );
        // Multi-block absorb + multi-block squeeze consistency:
        // incremental reads equal one one-shot read.
        let msg: Vec<u8> = (0u8..200).collect();
        let mut s = Shake256::new(&msg);
        let mut inc = Vec::new();
        for _ in 0..10 {
            let mut chunk = [0u8; 30];
            s.squeeze(&mut chunk);
            inc.extend_from_slice(&chunk);
        }
        assert_eq!(inc, shake256(&msg, 300));
    }
}
