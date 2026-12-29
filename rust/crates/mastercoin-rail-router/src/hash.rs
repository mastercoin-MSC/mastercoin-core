//! std-only SHA-256, HMAC-SHA256, HKDF-SHA256, and BLAKE3.

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Clone)]
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.saturating_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.saturating_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

/// SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut i_pad = [0x36u8; 64];
    let mut o_pad = [0x5cu8; 64];
    for i in 0..64 {
        i_pad[i] ^= k_block[i];
        o_pad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&i_pad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&o_pad);
    outer.update(&inner_hash);
    outer.finalize()
}

/// HKDF-SHA256 extract.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    if salt.is_empty() {
        hmac_sha256(&[0u8; 32], ikm)
    } else {
        hmac_sha256(salt, ikm)
    }
}

/// HKDF-SHA256 expand. `out_len` must be in `1..=255*32`.
pub fn hkdf_expand(
    prk: &[u8; 32],
    info: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, crate::RouterError> {
    if out_len == 0 || out_len > 255 * 32 {
        return Err(crate::RouterError::DerivationFailed {
            reason: "HKDF expand length out of range".to_string(),
        });
    }
    let mut out = Vec::with_capacity(out_len);
    let mut prev = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < out_len {
        let mut block = Vec::with_capacity(prev.len() + info.len() + 1);
        block.extend_from_slice(&prev);
        block.extend_from_slice(info);
        block.push(counter);
        let t = hmac_sha256(prk, &block);
        prev = t.to_vec();
        let remain = out_len - out.len();
        out.extend_from_slice(&t[..remain.min(32)]);
        counter = counter.saturating_add(1);
        if counter == 0 {
            return Err(crate::RouterError::DerivationFailed {
                reason: "HKDF counter overflow".to_string(),
            });
        }
    }
    Ok(out)
}

const BLAKE3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const BLAKE3_MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const PARENT: u32 = 4;
const ROOT: u32 = 8;
const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;

fn blake3_g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(x);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(y);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn blake3_round(state: &mut [u32; 16], m: &[u32; 16]) {
    blake3_g(state, 0, 4, 8, 12, m[0], m[1]);
    blake3_g(state, 1, 5, 9, 13, m[2], m[3]);
    blake3_g(state, 2, 6, 10, 14, m[4], m[5]);
    blake3_g(state, 3, 7, 11, 15, m[6], m[7]);
    blake3_g(state, 0, 5, 10, 15, m[8], m[9]);
    blake3_g(state, 1, 6, 11, 12, m[10], m[11]);
    blake3_g(state, 2, 7, 8, 13, m[12], m[13]);
    blake3_g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn blake3_compress(
    cv: &[u32; 8],
    block: &[u8; 64],
    block_len: u32,
    counter: u64,
    flags: u32,
) -> [u32; 16] {
    let mut state = [0u32; 16];
    state[..8].copy_from_slice(cv);
    state[8..12].copy_from_slice(&BLAKE3_IV[..4]);
    state[12] = counter as u32;
    state[13] = (counter >> 32) as u32;
    state[14] = block_len;
    state[15] = flags;

    let mut msg = [0u32; 16];
    for i in 0..16 {
        msg[i] = u32::from_le_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }

    for _ in 0..7 {
        blake3_round(&mut state, &msg);
        let mut perm = [0u32; 16];
        for i in 0..16 {
            perm[i] = msg[BLAKE3_MSG_PERM[i]];
        }
        msg = perm;
    }

    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

fn words_to_bytes(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn first_8(state: &[u32; 16]) -> [u32; 8] {
    let mut cv = [0u32; 8];
    cv.copy_from_slice(&state[..8]);
    cv
}

fn pad_block(data: &[u8]) -> [u8; 64] {
    let mut block = [0u8; 64];
    let n = data.len().min(64);
    block[..n].copy_from_slice(&data[..n]);
    block
}

/// BLAKE3 hash of `data` (32-byte output).
pub fn blake3(data: &[u8]) -> [u8; 32] {
    if data.len() <= CHUNK_LEN {
        return blake3_single_chunk(data, 0, true);
    }

    let mut cvs: Vec<[u32; 8]> = Vec::new();
    let mut offset = 0usize;
    let mut chunk_index = 0u64;
    while offset < data.len() {
        let end = (offset + CHUNK_LEN).min(data.len());
        let chunk = &data[offset..end];
        let is_last = end == data.len();
        if is_last {
            // Last chunk is finalized with ROOT after the parent tree is reduced,
            // unless it is the only chunk (handled above).
            let cv = blake3_chunk_cv(chunk, chunk_index);
            cvs.push(cv);
            return blake3_reduce_and_root(&cvs, chunk, chunk_index);
        }
        cvs.push(blake3_chunk_cv(chunk, chunk_index));
        offset = end;
        chunk_index = chunk_index.saturating_add(1);
    }
    blake3_single_chunk(&[], 0, true)
}

fn blake3_single_chunk(chunk: &[u8], counter: u64, root: bool) -> [u8; 32] {
    let mut cv = BLAKE3_IV;
    let mut flags_base = 0u32;
    if chunk.is_empty() {
        let block = [0u8; 64];
        let mut flags = CHUNK_START | CHUNK_END;
        if root {
            flags |= ROOT;
        }
        let out = blake3_compress(&cv, &block, 0, counter, flags);
        return words_to_bytes(&first_8(&out));
    }

    let mut offset = 0usize;
    while offset < chunk.len() {
        let remaining = chunk.len() - offset;
        let take = remaining.min(BLOCK_LEN);
        let block = pad_block(&chunk[offset..offset + take]);
        let mut flags = flags_base;
        if offset == 0 {
            flags |= CHUNK_START;
        }
        let last = offset + take == chunk.len();
        if last {
            flags |= CHUNK_END;
            if root {
                flags |= ROOT;
            }
        }
        let out = blake3_compress(&cv, &block, take as u32, counter, flags);
        if last {
            return words_to_bytes(&first_8(&out));
        }
        cv = first_8(&out);
        flags_base = 0;
        offset += take;
    }
    words_to_bytes(&cv)
}

fn blake3_chunk_cv(chunk: &[u8], counter: u64) -> [u32; 8] {
    let digest = blake3_single_chunk(chunk, counter, false);
    let mut cv = [0u32; 8];
    for i in 0..8 {
        cv[i] = u32::from_le_bytes([
            digest[i * 4],
            digest[i * 4 + 1],
            digest[i * 4 + 2],
            digest[i * 4 + 3],
        ]);
    }
    cv
}

fn blake3_parent_cv(left: &[u32; 8], right: &[u32; 8], root: bool) -> [u32; 16] {
    let mut block = [0u8; 64];
    for i in 0..8 {
        block[i * 4..i * 4 + 4].copy_from_slice(&left[i].to_le_bytes());
        block[32 + i * 4..32 + i * 4 + 4].copy_from_slice(&right[i].to_le_bytes());
    }
    let mut flags = PARENT;
    if root {
        flags |= ROOT;
    }
    blake3_compress(&BLAKE3_IV, &block, BLOCK_LEN as u32, 0, flags)
}

fn blake3_reduce_and_root(cvs: &[[u32; 8]], last_chunk: &[u8], last_counter: u64) -> [u8; 32] {
    // Rebuild the tree: all but last chunk CVs are already in `cvs` including last chunk CV.
    // Official BLAKE3: non-root chunks produce CVs; parents merge; last node is ROOT.
    let mut stack: Vec<[u32; 8]> = Vec::new();
    let n = cvs.len();
    if n == 0 {
        return blake3_single_chunk(&[], 0, true);
    }
    // Push all complete chunk CVs except we recompute the last as a root-capable subtree.
    for (i, cv) in cvs.iter().enumerate().take(n.saturating_sub(1)) {
        let mut total = i + 1;
        stack.push(*cv);
        while total & 1 == 0 {
            let right = stack.pop().unwrap_or(BLAKE3_IV);
            let left = stack.pop().unwrap_or(BLAKE3_IV);
            let parent = blake3_parent_cv(&left, &right, false);
            stack.push(first_8(&parent));
            total >>= 1;
        }
    }

    // Hash last chunk without ROOT to get its CV, then merge as the final right-edge
    // and mark the last parent (or last chunk if alone) as ROOT.
    let last_cv = blake3_chunk_cv(last_chunk, last_counter);
    if stack.is_empty() {
        return blake3_single_chunk(last_chunk, last_counter, true);
    }
    stack.push(last_cv);
    while stack.len() > 1 {
        let right = stack.pop().unwrap_or(BLAKE3_IV);
        let left = stack.pop().unwrap_or(BLAKE3_IV);
        let is_root = stack.is_empty();
        let parent = blake3_parent_cv(&left, &right, is_root);
        if is_root {
            return words_to_bytes(&first_8(&parent));
        }
        stack.push(first_8(&parent));
    }
    // Single remaining CV should not happen if stack started non-empty and we pushed last.
    blake3_single_chunk(last_chunk, last_counter, true)
}

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];
const KECCAK_RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }
        let mut cur = state[1];
        for i in 0..24 {
            let j = KECCAK_PI[i];
            let tmp = state[j];
            state[j] = cur.rotate_left(KECCAK_RHO[i]);
            cur = tmp;
        }
        for y in 0..5 {
            let base = 5 * y;
            let t = [
                state[base],
                state[base + 1],
                state[base + 2],
                state[base + 3],
                state[base + 4],
            ];
            for x in 0..5 {
                state[base + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }
        state[0] ^= rc;
    }
}

/// Original Keccak-256 (rate 136, pad `0x01`) as used by Monero address checksums.
pub fn keccak256(input: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut pos = 0usize;
    while pos + RATE <= input.len() {
        for (i, lane_state) in state.iter_mut().enumerate().take(RATE / 8) {
            let off = pos + i * 8;
            let lane = u64::from_le_bytes([
                input[off],
                input[off + 1],
                input[off + 2],
                input[off + 3],
                input[off + 4],
                input[off + 5],
                input[off + 6],
                input[off + 7],
            ]);
            *lane_state ^= lane;
        }
        keccak_f1600(&mut state);
        pos += RATE;
    }
    let mut block = [0u8; RATE];
    let rem = &input[pos..];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] ^= 0x01;
    block[RATE - 1] ^= 0x80;
    for (i, lane_state) in state.iter_mut().enumerate().take(RATE / 8) {
        let off = i * 8;
        let lane = u64::from_le_bytes([
            block[off],
            block[off + 1],
            block[off + 2],
            block[off + 3],
            block[off + 4],
            block[off + 5],
            block[off + 6],
            block[off + 7],
        ]);
        *lane_state ^= lane;
    }
    keccak_f1600(&mut state);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

/// Lowercase hex encoding.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode lowercase or uppercase hex. Odd length or non-hex fails.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, crate::RouterError> {
    if s.len() % 2 != 0 {
        return Err(crate::RouterError::CanonicalEncoding {
            reason: "odd hex length".to_string(),
        });
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, crate::RouterError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(crate::RouterError::CanonicalEncoding {
            reason: "invalid hex digit".to_string(),
        }),
    }
}

/// Constant-time equality for 32-byte digests.
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_empty_and_abc() {
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn blake3_empty() {
        assert_eq!(
            hex_encode(&blake3(b"")),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }

    #[test]
    fn keccak256_matches_standard_vectors() {
        assert_eq!(
            hex_encode(&keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            hex_encode(&keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
    }

    #[test]
    fn hkdf_rfc5869_case1() {
        let ikm = [0x0bu8; 22];
        let salt = hex_decode("000102030405060708090a0b0c").expect("salt");
        let info = hex_decode("f0f1f2f3f4f5f6f7f8f9").expect("info");
        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(
            hex_encode(&prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let okm = hkdf_expand(&prk, &info, 42).expect("expand");
        assert_eq!(
            hex_encode(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }
}
