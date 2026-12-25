"""Pure-Python secp256k1, BIP340 Schnorr, BIP341 Taproot/NUMS, RFC6979 ECDSA, and hash primitives.

Zero external dependencies beyond Python 3.12 stdlib. Strictly deterministic for reproducible
adversarial tests; never used with mainnet funds or real secrets.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Optional, Tuple

# secp256k1 domain parameters
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

# Canonical BIP 341 NUMS point H = lift_x(SHA256(0x04 || Gx || Gy))
BIP341_NUMS_X = bytes.fromhex(
    "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
)
NUMS_DERIVATION_TAG = "MastercoinVaultNUMS"

AffinePoint = Optional[Tuple[int, int]]
JacobianPoint = Tuple[int, int, int]

G: Tuple[int, int] = (GX, GY)
_TAG_CACHE: dict[str, bytes] = {}


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def ripemd160(data: bytes) -> bytes:
    h = hashlib.new("ripemd160")
    h.update(data)
    return h.digest()


def hash160(data: bytes) -> bytes:
    return ripemd160(sha256(data))


def tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = _TAG_CACHE.get(tag)
    if tag_hash is None:
        tag_hash = hashlib.sha256(tag.encode("utf-8")).digest()
        _TAG_CACHE[tag] = tag_hash
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def compact_size(n: int) -> bytes:
    if n < 0:
        raise ValueError("compact_size requires non-negative integer")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


# ---------------------------------------------------------------------------
# secp256k1 arithmetic (Jacobian coordinates)
# ---------------------------------------------------------------------------

def _j_double(pt: JacobianPoint) -> JacobianPoint:
    x1, y1, z1 = pt
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    y1_sq = (y1 * y1) % P
    s = (4 * x1 * y1_sq) % P
    m = (3 * x1 * x1) % P
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % P
    z3 = (2 * y1 * z1) % P
    return (x3, y3, z3)


def _j_add(p1: JacobianPoint, p2: JacobianPoint) -> JacobianPoint:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1_sq = (z1 * z1) % P
    z2_sq = (z2 * z2) % P
    u1 = (x1 * z2_sq) % P
    u2 = (x2 * z1_sq) % P
    s1 = (y1 * z2 * z2_sq) % P
    s2 = (y2 * z1 * z1_sq) % P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _j_double(p1)
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    h_sq = (h * h) % P
    h_cu = (h * h_sq) % P
    u1_h_sq = (u1 * h_sq) % P
    x3 = (r * r - h_cu - 2 * u1_h_sq) % P
    y3 = (r * (u1_h_sq - x3) - s1 * h_cu) % P
    z3 = (h * z1 * z2) % P
    return (x3, y3, z3)


def _to_affine(pt: JacobianPoint) -> AffinePoint:
    x, y, z = pt
    if z == 0:
        return None
    z_inv = pow(z, P - 2, P)
    z_inv_sq = (z_inv * z_inv) % P
    return ((x * z_inv_sq) % P, (y * z_inv_sq * z_inv) % P)


def point_add(p1: AffinePoint, p2: AffinePoint) -> AffinePoint:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    return _to_affine(_j_add((p1[0], p1[1], 1), (p2[0], p2[1], 1)))


def point_mul(pt: AffinePoint, k: int) -> AffinePoint:
    if pt is None:
        return None
    k %= N
    if k == 0:
        return None
    acc: JacobianPoint = (0, 1, 0)
    addend: JacobianPoint = (pt[0], pt[1], 1)
    while k:
        if k & 1:
            acc = _j_add(acc, addend)
        addend = _j_double(addend)
        k >>= 1
    return _to_affine(acc)


def is_on_curve(pt: AffinePoint) -> bool:
    if pt is None:
        return False
    x, y = pt
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - (x * x * x + 7)) % P == 0


def has_even_y(pt: Tuple[int, int]) -> bool:
    return (pt[1] & 1) == 0


def lift_x(x_bytes: bytes) -> AffinePoint:
    if len(x_bytes) != 32:
        return None
    x = int.from_bytes(x_bytes, "big")
    if x >= P:
        return None
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y * y) % P != y_sq:
        return None
    return (x, y if (y & 1) == 0 else P - y)


def compress_point(pt: Tuple[int, int]) -> bytes:
    prefix = b"\x02" if (pt[1] & 1) == 0 else b"\x03"
    return prefix + pt[0].to_bytes(32, "big")


def decompress_point(pub: bytes) -> AffinePoint:
    if len(pub) == 33 and pub[0] in (2, 3):
        pt = lift_x(pub[1:])
        if pt is None:
            return None
        x, y = pt
        if (y & 1) != (pub[0] & 1):
            y = P - y
        return (x, y)
    if len(pub) == 65 and pub[0] == 4:
        x = int.from_bytes(pub[1:33], "big")
        y = int.from_bytes(pub[33:65], "big")
        pt = (x, y)
        return pt if is_on_curve(pt) else None
    return None


def xonly_bytes(pt: Tuple[int, int]) -> bytes:
    return pt[0].to_bytes(32, "big")


@dataclass(frozen=True)
class KeyPair:
    """Deterministic simulation keypair supporting P2WPKH, P2WSH, and P2TR."""

    seckey: int
    point: Tuple[int, int]
    label: str = ""

    @classmethod
    def from_secret_bytes(cls, secret32: bytes, label: str = "") -> "KeyPair":
        if len(secret32) != 32:
            raise ValueError("secret key must be 32 bytes")
        d = int.from_bytes(secret32, "big")
        if not (1 <= d < N):
            raise ValueError("secret key out of range [1, N-1]")
        pt = point_mul(G, d)
        assert pt is not None
        return cls(seckey=d, point=pt, label=label)

    @classmethod
    def from_seed(cls, seed_label: str) -> "KeyPair":
        """Deterministic key derivation for simulation/testing only."""
        h = sha256(b"max-btc-protocol-sim-key:" + seed_label.encode("utf-8"))
        d = (int.from_bytes(h, "big") % (N - 1)) + 1
        return cls.from_secret_bytes(d.to_bytes(32, "big"), label=seed_label)

    @property
    def pubkey_compressed(self) -> bytes:
        return compress_point(self.point)

    @property
    def pubkey_xonly(self) -> bytes:
        return xonly_bytes(self.point)

    @property
    def pubkey_hash160(self) -> bytes:
        return hash160(self.pubkey_compressed)


# ---------------------------------------------------------------------------
# BIP 340 Schnorr
# ---------------------------------------------------------------------------

def schnorr_sign(msg32: bytes, seckey: int, aux_rand32: bytes = b"\x00" * 32) -> bytes:
    if len(msg32) != 32 or len(aux_rand32) != 32:
        raise ValueError("BIP340 message and aux_rand must be 32 bytes")
    if not (1 <= seckey < N):
        raise ValueError("seckey out of range")
    pt = point_mul(G, seckey)
    assert pt is not None
    d = seckey if has_even_y(pt) else N - seckey
    t = d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux_rand32), "big")
    rand = tagged_hash(
        "BIP0340/nonce",
        t.to_bytes(32, "big") + xonly_bytes(pt) + msg32,
    )
    k0 = int.from_bytes(rand, "big") % N
    if k0 == 0:
        raise RuntimeError("nonce generation failed")
    r_pt = point_mul(G, k0)
    assert r_pt is not None
    k = k0 if has_even_y(r_pt) else N - k0
    e = (
        int.from_bytes(
            tagged_hash("BIP0340/challenge", xonly_bytes(r_pt) + xonly_bytes(pt) + msg32),
            "big",
        )
        % N
    )
    sig = xonly_bytes(r_pt) + ((k + e * d) % N).to_bytes(32, "big")
    if not schnorr_verify(msg32, xonly_bytes(pt), sig):
        raise RuntimeError("self-verification of BIP340 signature failed")
    return sig


def schnorr_verify(msg32: bytes, pubkey_xonly: bytes, sig64: bytes) -> bool:
    if len(msg32) != 32 or len(pubkey_xonly) != 32 or len(sig64) != 64:
        return False
    pt = lift_x(pubkey_xonly)
    if pt is None:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if r >= P or s >= N:
        return False
    e = (
        int.from_bytes(
            tagged_hash("BIP0340/challenge", sig64[:32] + pubkey_xonly + msg32),
            "big",
        )
        % N
    )
    r_pt = point_add(point_mul(G, s), point_mul(pt, (N - e) % N))
    if r_pt is None or not has_even_y(r_pt) or r_pt[0] != r:
        return False
    return True


# ---------------------------------------------------------------------------
# BIP 341 Taproot helpers & provable NUMS derivation
# ---------------------------------------------------------------------------

def derive_nums_pubkey(seed: Optional[bytes] = None) -> bytes:
    h_pt = lift_x(BIP341_NUMS_X)
    assert h_pt is not None
    if seed is None:
        return BIP341_NUMS_X
    r = int.from_bytes(tagged_hash(NUMS_DERIVATION_TAG, seed), "big") % N
    if r == 0:
        raise ValueError("degenerate NUMS seed")
    tweaked = point_add(h_pt, point_mul(G, r))
    assert tweaked is not None
    return xonly_bytes(tweaked)


def tapleaf_hash(script: bytes, leaf_version: int = 0xC0) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + compact_size(len(script)) + script)


def tapbranch_hash(left: bytes, right: bytes) -> bytes:
    if left <= right:
        return tagged_hash("TapBranch", left + right)
    return tagged_hash("TapBranch", right + left)


def taptweak_pubkey(
    internal_xonly: bytes, merkle_root: Optional[bytes] = None
) -> Tuple[bytes, int]:
    p_pt = lift_x(internal_xonly)
    if p_pt is None:
        raise ValueError("invalid x-only internal pubkey")
    tweak_bytes = internal_xonly + (merkle_root if merkle_root is not None else b"")
    t = int.from_bytes(tagged_hash("TapTweak", tweak_bytes), "big")
    if t >= N:
        raise ValueError("TapTweak >= N")
    q_pt = point_add(p_pt, point_mul(G, t))
    if q_pt is None:
        raise ValueError("tweaked pubkey is point at infinity")
    return xonly_bytes(q_pt), (q_pt[1] & 1)


# ---------------------------------------------------------------------------
# RFC 6979 deterministic low-S strict-DER & 64-byte compact ECDSA
# ---------------------------------------------------------------------------

def _rfc6979_nonce(msg32: bytes, seckey: int) -> int:
    x = seckey.to_bytes(32, "big")
    h1 = (int.from_bytes(msg32, "big") % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _der_encode_int(val: int) -> bytes:
    b = val.to_bytes((val.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def _der_decode_sig(der: bytes) -> Optional[Tuple[int, int]]:
    if len(der) < 8 or len(der) > 72:
        return None
    if der[0] != 0x30 or der[1] != len(der) - 2 or der[2] != 0x02:
        return None
    r_len = der[3]
    if r_len == 0 or 4 + r_len + 2 > len(der):
        return None
    r_bytes = der[4 : 4 + r_len]
    if (r_bytes[0] & 0x80) or (r_len > 1 and r_bytes[0] == 0 and not (r_bytes[1] & 0x80)):
        return None
    pos = 4 + r_len
    if der[pos] != 0x02:
        return None
    s_len = der[pos + 1]
    if s_len == 0 or pos + 2 + s_len != len(der):
        return None
    s_bytes = der[pos + 2 :]
    if (s_bytes[0] & 0x80) or (s_len > 1 and s_bytes[0] == 0 and not (s_bytes[1] & 0x80)):
        return None
    return int.from_bytes(r_bytes, "big"), int.from_bytes(s_bytes, "big")


def ecdsa_sign_rs(msg32: bytes, seckey: int) -> Tuple[int, int]:
    if len(msg32) != 32:
        raise ValueError("ECDSA digest must be 32 bytes")
    if not (1 <= seckey < N):
        raise ValueError("seckey out of range")
    z = int.from_bytes(msg32, "big")
    k = _rfc6979_nonce(msg32, seckey)
    r_pt = point_mul(G, k)
    assert r_pt is not None
    r = r_pt[0] % N
    if r == 0:
        raise RuntimeError("degenerate ECDSA r == 0")
    s = (pow(k, N - 2, N) * (z + r * seckey)) % N
    if s == 0:
        raise RuntimeError("degenerate ECDSA s == 0")
    if s > N // 2:
        s = N - s
    return r, s


def ecdsa_sign_der(msg32: bytes, seckey: int) -> bytes:
    r, s = ecdsa_sign_rs(msg32, seckey)
    body = _der_encode_int(r) + _der_encode_int(s)
    return b"\x30" + bytes([len(body)]) + body


def ecdsa_sign_compact(msg32: bytes, seckey: int) -> bytes:
    r, s = ecdsa_sign_rs(msg32, seckey)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def ecdsa_verify_rs(msg32: bytes, pubkey: bytes, r: int, s: int, require_low_s: bool = True) -> bool:
    if len(msg32) != 32:
        return False
    pt = decompress_point(pubkey)
    if pt is None:
        return False
    if not (1 <= r < N and 1 <= s < N):
        return False
    if require_low_s and s > N // 2:
        return False
    z = int.from_bytes(msg32, "big")
    s_inv = pow(s, N - 2, N)
    res = point_add(point_mul(G, (z * s_inv) % N), point_mul(pt, (r * s_inv) % N))
    return res is not None and (res[0] % N) == r


def ecdsa_verify_der(msg32: bytes, pubkey: bytes, der_sig: bytes, require_low_s: bool = True) -> bool:
    parsed = _der_decode_sig(der_sig)
    if parsed is None:
        return False
    return ecdsa_verify_rs(msg32, pubkey, parsed[0], parsed[1], require_low_s=require_low_s)


def ecdsa_verify_compact(msg32: bytes, pubkey: bytes, sig64: bytes, require_low_s: bool = True) -> bool:
    if len(sig64) != 64:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    return ecdsa_verify_rs(msg32, pubkey, r, s, require_low_s=require_low_s)
