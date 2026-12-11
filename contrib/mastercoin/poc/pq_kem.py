"""Post-Quantum Hybrid KEM (FIPS 203 ML-KEM-768 + X25519) for Mastercoin Note Envelopes.

Provides immediate "harvest now, decrypt later" confidentiality for L2 shielded
notes, amounts, blindings, and memos, using only Python stdlib `hashlib`
(SHA3-256, SHA3-512, SHAKE128, SHAKE256) and `cryptography` X25519.

Wire sizes (ML-KEM-768, NIST FIPS 203):
  - Encapsulation key (ek): 1,184 bytes
  - Decapsulation key (dk): 2,400 bytes
  - Ciphertext (ct):        1,088 bytes
  - Hybrid KEM header:      1 (version=2) + 32 (X25519 eph pk) + 1,088 (ML-KEM-768 ct) = 1,121 bytes
  - Fixed-padded envelope:  1,121 + 12 (nonce) + 96 (padded AEAD ct) = 1,229 bytes
"""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import List, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

# ---------------------------------------------------------------------------
# FIPS 203 ML-KEM-768 Parameters
# ---------------------------------------------------------------------------
Q = 3329
N = 256
K = 3
ETA1 = 2
ETA2 = 2
DU = 10
DV = 4

MLKEM768_EK_BYTES = 384 * K + 32       # 1,184 bytes
MLKEM768_DK_BYTES = 768 * K + 96       # 2,400 bytes
MLKEM768_CT_BYTES = 32 * (DU * K + DV) # 1,088 bytes
MLKEM768_SS_BYTES = 32

ENVELOPE_VERSION_CLASSICAL = 1
ENVELOPE_VERSION_HYBRID_PQ = 2


def _bit_rev_7(x: int) -> int:
    r = 0
    for _ in range(7):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


ZETAS = [pow(17, _bit_rev_7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _bit_rev_7(i) + 1, Q) for i in range(128)]
INV_128_MOD_Q = 3303  # 128 * 3303 ≡ 1 (mod 3329)


def _ntt(f: List[int]) -> List[int]:
    a = list(f)
    k = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[k]
            k += 1
            for j in range(start, start + length):
                t = (zeta * a[j + length]) % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
        length >>= 1
    return a


def _inv_ntt(f: List[int]) -> List[int]:
    a = list(f)
    k = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[k]
            k -= 1
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = (zeta * (a[j + length] - t)) % Q
        length <<= 1
    return [(x * INV_128_MOD_Q) % Q for x in a]


def _multiply_ntts(f: List[int], g: List[int]) -> List[int]:
    h = [0] * N
    for i in range(128):
        a0, a1 = f[2 * i], f[2 * i + 1]
        b0, b1 = g[2 * i], g[2 * i + 1]
        gamma = GAMMAS[i]
        h[2 * i] = (a0 * b0 + a1 * b1 * gamma) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _poly_add(a: List[int], b: List[int]) -> List[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def _poly_sub(a: List[int], b: List[int]) -> List[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def _compress(x: int, d: int) -> int:
    return (((x << d) + (Q // 2)) // Q) & ((1 << d) - 1)


def _decompress(y: int, d: int) -> int:
    return ((y * Q) + (1 << (d - 1))) >> d


def _byte_encode(f: List[int], d: int) -> bytes:
    mask = (1 << d) - 1
    bit_buf = 0
    bit_len = 0
    out = bytearray()
    for coeff in f:
        bit_buf |= (coeff & mask) << bit_len
        bit_len += d
        while bit_len >= 8:
            out.append(bit_buf & 0xFF)
            bit_buf >>= 8
            bit_len -= 8
    return bytes(out)


def _byte_decode(b: bytes, d: int) -> List[int]:
    mod = Q if d == 12 else (1 << d)
    mask = (1 << d) - 1
    out: List[int] = []
    bit_buf = 0
    bit_len = 0
    for byte in b:
        bit_buf |= byte << bit_len
        bit_len += 8
        while bit_len >= d and len(out) < N:
            out.append((bit_buf & mask) % mod)
            bit_buf >>= d
            bit_len -= d
    return out


def _sample_ntt(rho: bytes, j_byte: int, i_byte: int) -> List[int]:
    # Request enough XOF bytes for 256 rejections (expected ~460 bytes, 840 is ample)
    stream = hashlib.shake_128(rho + bytes([j_byte, i_byte])).digest(840)
    a: List[int] = []
    pos = 0
    while len(a) < N:
        if pos + 3 > len(stream):
            # Extend if astronomically unlucky
            stream = hashlib.shake_128(rho + bytes([j_byte, i_byte])).digest(len(stream) + 420)
        b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        d1 = b0 + 256 * (b1 & 0x0F)
        d2 = (b1 >> 4) + 16 * b2
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < N:
            a.append(d2)
    return a


def _sample_poly_cbd2(sigma: bytes, nonce: int) -> List[int]:
    buf = hashlib.shake_256(sigma + bytes([nonce])).digest(64 * ETA1)
    f = [0] * N
    for i in range(N):
        bit_idx = 4 * i
        byte = buf[bit_idx >> 3]
        shift = bit_idx & 7
        bits = (byte >> shift) & 0x0F
        x = (bits & 1) + ((bits >> 1) & 1)
        y = ((bits >> 2) & 1) + ((bits >> 3) & 1)
        f[i] = (x - y) % Q
    return f


def _kpke_keygen(d: bytes) -> Tuple[bytes, bytes]:
    g = hashlib.sha3_512(d + bytes([K])).digest()
    rho, sigma = g[:32], g[32:]
    a_hat = [[_sample_ntt(rho, j, i) for j in range(K)] for i in range(K)]

    s = [_sample_poly_cbd2(sigma, i) for i in range(K)]
    e = [_sample_poly_cbd2(sigma, K + i) for i in range(K)]
    s_hat = [_ntt(p) for p in s]
    e_hat = [_ntt(p) for p in e]

    t_hat: List[List[int]] = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = _poly_add(acc, _multiply_ntts(a_hat[i][j], s_hat[j]))
        t_hat.append(_poly_add(acc, e_hat[i]))

    ek_pke = b"".join(_byte_encode(p, 12) for p in t_hat) + rho
    dk_pke = b"".join(_byte_encode(p, 12) for p in s_hat)
    return ek_pke, dk_pke


def _kpke_encrypt(ek_pke: bytes, m: bytes, r_seed: bytes) -> bytes:
    t_hat = [_byte_decode(ek_pke[384 * i : 384 * (i + 1)], 12) for i in range(K)]
    rho = ek_pke[384 * K : 384 * K + 32]
    a_hat_t = [[_sample_ntt(rho, i, j) for j in range(K)] for i in range(K)]

    r_vec = [_sample_poly_cbd2(r_seed, i) for i in range(K)]
    e1 = [_sample_poly_cbd2(r_seed, K + i) for i in range(K)]
    e2 = _sample_poly_cbd2(r_seed, 2 * K)
    r_hat = [_ntt(p) for p in r_vec]

    u: List[List[int]] = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = _poly_add(acc, _multiply_ntts(a_hat_t[i][j], r_hat[j]))
        u.append(_poly_add(_inv_ntt(acc), e1[i]))

    mu = [_decompress(bit, 1) for bit in _byte_decode(m, 1)]
    v_acc = [0] * N
    for i in range(K):
        v_acc = _poly_add(v_acc, _multiply_ntts(t_hat[i], r_hat[i]))
    v = _poly_add(_poly_add(_inv_ntt(v_acc), e2), mu)

    c1 = b"".join(_byte_encode([_compress(c, DU) for c in poly], DU) for poly in u)
    c2 = _byte_encode([_compress(c, DV) for c in v], DV)
    return c1 + c2


def _kpke_decrypt(dk_pke: bytes, ct: bytes) -> bytes:
    c1_len = 32 * DU * K
    c1, c2 = ct[:c1_len], ct[c1_len:]
    u = [
        [_decompress(c, DU) for c in _byte_decode(c1[32 * DU * i : 32 * DU * (i + 1)], DU)]
        for i in range(K)
    ]
    v = [_decompress(c, DV) for c in _byte_decode(c2, DV)]
    s_hat = [_byte_decode(dk_pke[384 * i : 384 * (i + 1)], 12) for i in range(K)]
    u_hat = [_ntt(p) for p in u]

    acc = [0] * N
    for i in range(K):
        acc = _poly_add(acc, _multiply_ntts(s_hat[i], u_hat[i]))
    w = _poly_sub(v, _inv_ntt(acc))
    return _byte_encode([_compress(c, 1) for c in w], 1)


def mlkem768_keygen(seed_d: Optional[bytes] = None, seed_z: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """FIPS 203 ML-KEM-768 KeyGen -> (ek: 1184B, dk: 2400B)."""
    d = seed_d if seed_d is not None else os.urandom(32)
    z = seed_z if seed_z is not None else os.urandom(32)
    ek_pke, dk_pke = _kpke_keygen(d)
    h_ek = hashlib.sha3_256(ek_pke).digest()
    dk = dk_pke + ek_pke + h_ek + z
    return ek_pke, dk


def mlkem768_encaps(ek: bytes, m: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """FIPS 203 ML-KEM-768 Encaps -> (shared_secret: 32B, ciphertext: 1088B)."""
    if len(ek) != MLKEM768_EK_BYTES:
        raise ValueError(f"Invalid ML-KEM-768 ek length: {len(ek)}")
    msg = m if m is not None else os.urandom(32)
    kr = hashlib.sha3_512(msg + hashlib.sha3_256(ek).digest()).digest()
    k_shared, r_seed = kr[:32], kr[32:]
    ct = _kpke_encrypt(ek, msg, r_seed)
    return k_shared, ct


def mlkem768_decaps(dk: bytes, ct: bytes) -> bytes:
    """FIPS 203 ML-KEM-768 Decaps with implicit rejection -> shared_secret: 32B."""
    if len(dk) != MLKEM768_DK_BYTES:
        raise ValueError(f"Invalid ML-KEM-768 dk length: {len(dk)}")
    if len(ct) != MLKEM768_CT_BYTES:
        raise ValueError(f"Invalid ML-KEM-768 ct length: {len(ct)}")
    dk_pke = dk[: 384 * K]
    ek_pke = dk[384 * K : 768 * K + 32]
    h_ek = dk[768 * K + 32 : 768 * K + 64]
    z = dk[768 * K + 64 : 768 * K + 96]

    m_prime = _kpke_decrypt(dk_pke, ct)
    kr_prime = hashlib.sha3_512(m_prime + h_ek).digest()
    k_prime, r_prime = kr_prime[:32], kr_prime[32:]
    k_bar = hashlib.shake_256(z + ct).digest(32)
    ct_prime = _kpke_encrypt(ek_pke, m_prime, r_prime)
    return k_prime if hmac.compare_digest(ct, ct_prime) else k_bar


# ---------------------------------------------------------------------------
# Hybrid PQ KEM: X25519 + ML-KEM-768
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class HybridPQPublicKey:
    x25519_pk: bytes    # 32 bytes
    mlkem768_ek: bytes  # 1,184 bytes


@dataclass(frozen=True)
class HybridPQSecretKey:
    x25519_sk: bytes    # 32 bytes
    x25519_pk: bytes    # 32 bytes
    mlkem768_dk: bytes  # 2,400 bytes
    mlkem768_ek: bytes  # 1,184 bytes

    def public_key(self) -> HybridPQPublicKey:
        return HybridPQPublicKey(x25519_pk=self.x25519_pk, mlkem768_ek=self.mlkem768_ek)


def derive_hybrid_pq_keypair(seed: bytes) -> HybridPQSecretKey:
    """Deterministically derive a Hybrid X25519 + ML-KEM-768 view keypair from a wallet seed."""
    x_seed = hashlib.sha3_256(b"Mastercoin:HybridKEM:X25519:v1" + seed).digest()
    x_priv = X25519PrivateKey.from_private_bytes(x_seed)
    x_sk = x_priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    x_pk = x_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    d_seed = hashlib.sha3_256(b"Mastercoin:HybridKEM:MLKEM768:d:v1" + seed).digest()
    z_seed = hashlib.sha3_256(b"Mastercoin:HybridKEM:MLKEM768:z:v1" + seed).digest()
    ek, dk = mlkem768_keygen(seed_d=d_seed, seed_z=z_seed)
    return HybridPQSecretKey(x25519_sk=x_sk, x25519_pk=x_pk, mlkem768_dk=dk, mlkem768_ek=ek)


def _combine_hybrid_secret(
    ss_mlkem: bytes,
    ss_x25519: bytes,
    mlkem_ct: bytes,
    eph_x25519_pk: bytes,
    recipient_x25519_pk: bytes,
) -> bytes:
    return hashlib.sha3_256(
        b"Mastercoin:HybridKEM:X25519-MLKEM768:v1"
        + ss_mlkem
        + ss_x25519
        + mlkem_ct
        + eph_x25519_pk
        + recipient_x25519_pk
    ).digest()


def hybrid_encaps(recipient: HybridPQPublicKey) -> Tuple[bytes, bytes, bytes]:
    """Encapsulate a 32-byte hybrid shared secret -> (ss_hybrid, eph_x25519_pk, mlkem_ct)."""
    eph_priv = X25519PrivateKey.generate()
    eph_pk = eph_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ss_x25519 = eph_priv.exchange(X25519PublicKey.from_public_bytes(recipient.x25519_pk))
    ss_mlkem, mlkem_ct = mlkem768_encaps(recipient.mlkem768_ek)
    ss_hybrid = _combine_hybrid_secret(
        ss_mlkem, ss_x25519, mlkem_ct, eph_pk, recipient.x25519_pk
    )
    return ss_hybrid, eph_pk, mlkem_ct


def hybrid_decaps(
    secret: HybridPQSecretKey,
    eph_x25519_pk: bytes,
    mlkem_ct: bytes,
) -> bytes:
    """Decapsulate a 32-byte hybrid shared secret using the Hybrid PQ view key."""
    x_priv = X25519PrivateKey.from_private_bytes(secret.x25519_sk)
    ss_x25519 = x_priv.exchange(X25519PublicKey.from_public_bytes(eph_x25519_pk))
    ss_mlkem = mlkem768_decaps(secret.mlkem768_dk, mlkem_ct)
    return _combine_hybrid_secret(
        ss_mlkem, ss_x25519, mlkem_ct, eph_x25519_pk, secret.x25519_pk
    )
