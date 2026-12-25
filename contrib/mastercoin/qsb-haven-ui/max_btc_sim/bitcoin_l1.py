"""Bitcoin L1 transactions, weight/vsize math, BIP143/BIP341 sighashes, Script VM, and Taproot envelopes.

Supports:
- SegWit v0 P2WPKH, P2WSH, and nested P2SH-P2WSH (for #65 PQSB-SegWit)
- SegWit v1 P2TR key-path & BIP 342 Tapscript (including #767 Taproot witness envelopes)
- BIP 65 CLTV, BIP 68/112 CSV, BIP 146/147 NULLDUMMY/NULLFAIL, BIP 431 P2A anchor (51024e73)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Sequence, Tuple

from .crypto_l1 import (
    compact_size,
    ecdsa_verify_der,
    hash160,
    hash256,
    ripemd160,
    schnorr_verify,
    sha256,
    tagged_hash,
    tapbranch_hash,
    tapleaf_hash,
    taptweak_pubkey,
)

# Standardness / policy limits
MAX_STANDARD_TX_WEIGHT = 400_000
MAX_SCRIPT_ELEMENT_SIZE = 520
DUST_LIMIT_SATS = 546

# Sighash constants
SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01
SIGHASH_NONE = 0x02
SIGHASH_SINGLE = 0x03
SIGHASH_ANYONECANPAY = 0x80

# BIP 68 / CSV constants
SEQUENCE_LOCKTIME_DISABLE_FLAG = 1 << 31
SEQUENCE_LOCKTIME_TYPE_FLAG = 1 << 22
SEQUENCE_LOCKTIME_MASK = 0x0000FFFF
SEQUENCE_FINAL = 0xFFFFFFFF
SEQUENCE_ENABLE_LOCKTIME = 0xFFFFFFFE

# BIP 431 Pay-to-Anchor (P2A, 0-sat ephemeral CPFP anchor)
P2A_SCRIPT_PUBKEY = bytes.fromhex("51024e73")

# Script opcodes
OP_0 = 0x00
OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D
OP_PUSHDATA4 = 0x4E
OP_1NEGATE = 0x4F
OP_1 = 0x51
OP_16 = 0x60

OP_NOP = 0x61
OP_IF = 0x63
OP_NOTIF = 0x64
OP_ELSE = 0x67
OP_ENDIF = 0x68
OP_VERIFY = 0x69
OP_RETURN = 0x6A
OP_DROP = 0x75
OP_DUP = 0x76
OP_OVER = 0x78
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_NUMEQUAL = 0x9C
OP_NUMEQUALVERIFY = 0x9D
OP_RIPEMD160 = 0xA6
OP_SHA256 = 0xA8
OP_HASH160 = 0xA9
OP_CODESEPARATOR = 0xAB
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CHECKMULTISIG = 0xAE
OP_CHECKMULTISIGVERIFY = 0xAF
OP_CHECKLOCKTIMEVERIFY = 0xB1
OP_CHECKSEQUENCEVERIFY = 0xB2
OP_CHECKSIGADD = 0xBA


def encode_script_num(value: int) -> bytes:
    if value == 0:
        return b""
    neg = value < 0
    abs_val = -value if neg else value
    out = bytearray()
    while abs_val:
        out.append(abs_val & 0xFF)
        abs_val >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


def decode_script_num(data: bytes, max_len: int = 4, require_minimal: bool = True) -> int:
    if len(data) > max_len:
        raise ValueError(f"CScriptNum overflow: {len(data)} > {max_len}")
    if len(data) == 0:
        return 0
    if require_minimal and (data[-1] & 0x7F) == 0:
        if len(data) <= 1 or (data[-2] & 0x80) == 0:
            raise ValueError("non-minimal CScriptNum encoding")
    neg = bool(data[-1] & 0x80)
    mag = bytearray(data)
    mag[-1] &= 0x7F
    val = int.from_bytes(mag, "little")
    return -val if neg else val


def push_bytes(data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return bytes([OP_0])
    if n == 1 and 1 <= data[0] <= 16:
        return bytes([OP_1 - 1 + data[0]])
    if n == 1 and data[0] == 0x81:
        return bytes([OP_1NEGATE])
    if n <= 75:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([OP_PUSHDATA1, n]) + data
    if n <= 0xFFFF:
        return bytes([OP_PUSHDATA2]) + n.to_bytes(2, "little") + data
    return bytes([OP_PUSHDATA4]) + n.to_bytes(4, "little") + data


def push_bytes_raw_slice(data: bytes) -> bytes:
    """Canonical minimal push for 1..=520 byte Taproot envelope slices (mirrors mastercoin-private-sender)."""
    n = len(data)
    if not (1 <= n <= MAX_SCRIPT_ELEMENT_SIZE):
        raise ValueError(f"slice length {n} out of 1..=520 range")
    if n <= 75:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([OP_PUSHDATA1, n]) + data
    return bytes([OP_PUSHDATA2]) + n.to_bytes(2, "little") + data


def push_int(val: int) -> bytes:
    if val == -1:
        return bytes([OP_1NEGATE])
    if val == 0:
        return bytes([OP_0])
    if 1 <= val <= 16:
        return bytes([OP_1 - 1 + val])
    return push_bytes(encode_script_num(val))


def make_p2wpkh_script_pubkey(pubkey_hash20: bytes) -> bytes:
    if len(pubkey_hash20) != 20:
        raise ValueError("P2WPKH hash must be 20 bytes")
    return bytes([OP_0, 20]) + pubkey_hash20


def make_p2wsh_script_pubkey(witness_script: bytes) -> bytes:
    return bytes([OP_0, 32]) + sha256(witness_script)


def make_p2sh_script_pubkey(redeem_script: bytes) -> bytes:
    return bytes([OP_HASH160, 20]) + hash160(redeem_script) + bytes([OP_EQUAL])


def make_p2sh_p2wsh_pair(witness_script: bytes) -> Tuple[bytes, bytes]:
    """Return (script_pubkey, redeem_script) for BIP 141 nested P2SH-P2WSH."""
    redeem_script = make_p2wsh_script_pubkey(witness_script)
    script_pubkey = make_p2sh_script_pubkey(redeem_script)
    return script_pubkey, redeem_script


def make_p2tr_script_pubkey(output_xonly: bytes) -> bytes:
    if len(output_xonly) != 32:
        raise ValueError("P2TR output key must be 32 bytes")
    return bytes([OP_1, 32]) + output_xonly


def make_op_return_script(payload: bytes) -> bytes:
    return bytes([OP_RETURN]) + push_bytes(payload)


def build_taproot_carrier_leaf(wire: bytes, xonly: bytes) -> bytes:
    """Canonical #767 tapscript carrier leaf: OP_0 OP_IF <520B slices> OP_ENDIF <xonly> OP_CHECKSIG."""
    if not wire:
        raise ValueError("carrier wire must be non-empty")
    if len(xonly) != 32:
        raise ValueError("xonly pubkey must be 32 bytes")
    parts = [bytes([OP_0, OP_IF])]
    for off in range(0, len(wire), MAX_SCRIPT_ELEMENT_SIZE):
        parts.append(push_bytes_raw_slice(wire[off : off + MAX_SCRIPT_ELEMENT_SIZE]))
    parts.append(bytes([OP_ENDIF, 0x20]))
    parts.append(xonly)
    parts.append(bytes([OP_CHECKSIG]))
    return b"".join(parts)


def extract_taproot_carrier_wire(leaf: bytes) -> Tuple[bytes, bytes]:
    """Strict canonical extractor mirroring mastercoin-private-sender and src/omnicore/privatetransfer.cpp."""
    if len(leaf) < 39 or leaf[0] != OP_0 or leaf[1] != OP_IF:
        raise ValueError("leaf does not start with OP_0 OP_IF")
    pos = 2
    slices: List[bytes] = []
    while True:
        if pos >= len(leaf):
            raise ValueError("unterminated envelope")
        b = leaf[pos]
        if b == OP_ENDIF:
            pos += 1
            break
        if 1 <= b <= 75:
            length, hdr = b, 1
        elif b == OP_PUSHDATA1:
            if pos + 1 >= len(leaf):
                raise ValueError("truncated OP_PUSHDATA1")
            length, hdr = leaf[pos + 1], 2
            if length < 76:
                raise ValueError("non-minimal OP_PUSHDATA1")
        elif b == OP_PUSHDATA2:
            if pos + 2 >= len(leaf):
                raise ValueError("truncated OP_PUSHDATA2")
            length = leaf[pos + 1] | (leaf[pos + 2] << 8)
            hdr = 3
            if length < 256:
                raise ValueError("non-minimal OP_PUSHDATA2")
        else:
            raise ValueError("extra opcode inside carrier envelope")
        if length == 0 or length > MAX_SCRIPT_ELEMENT_SIZE:
            raise ValueError("wire slice length out of range")
        start = pos + hdr
        end = start + length
        if end > len(leaf):
            raise ValueError("truncated slice data")
        slices.append(leaf[start:end])
        pos = end
    if not slices:
        raise ValueError("empty carrier envelope")
    for s in slices[:-1]:
        if len(s) != MAX_SCRIPT_ELEMENT_SIZE:
            raise ValueError("non-final wire slice is not 520 bytes")
    if pos + 34 != len(leaf) or leaf[pos] != 0x20 or leaf[pos + 33] != OP_CHECKSIG:
        raise ValueError("leaf does not end with <32-byte xonly> OP_CHECKSIG")
    xonly = leaf[pos + 1 : pos + 33]
    return b"".join(slices), xonly


@dataclass(frozen=True)
class OutPoint:
    txid_hex: str
    vout: int

    def serialize(self) -> bytes:
        txid_le = bytes.fromhex(self.txid_hex)[::-1]
        if len(txid_le) != 32:
            raise ValueError("txid must be 32 bytes")
        return txid_le + self.vout.to_bytes(4, "little")

    def __str__(self) -> str:
        return f"{self.txid_hex}:{self.vout}"


@dataclass
class TxIn:
    prevout: OutPoint
    script_sig: bytes = b""
    sequence: int = SEQUENCE_ENABLE_LOCKTIME
    witness: List[bytes] = field(default_factory=list)

    def serialize_base(self) -> bytes:
        return (
            self.prevout.serialize()
            + compact_size(len(self.script_sig))
            + self.script_sig
            + self.sequence.to_bytes(4, "little")
        )

    def serialize_witness(self) -> bytes:
        parts = [compact_size(len(self.witness))]
        for item in self.witness:
            parts.append(compact_size(len(item)) + item)
        return b"".join(parts)


@dataclass(frozen=True)
class TxOut:
    value_sats: int
    script_pubkey: bytes

    def serialize(self) -> bytes:
        if self.value_sats < 0:
            raise ValueError("output value must be non-negative")
        return (
            self.value_sats.to_bytes(8, "little")
            + compact_size(len(self.script_pubkey))
            + self.script_pubkey
        )


@dataclass
class Transaction:
    version: int = 2
    vin: List[TxIn] = field(default_factory=list)
    vout: List[TxOut] = field(default_factory=list)
    locktime: int = 0

    def has_witness(self) -> bool:
        return any(len(inp.witness) > 0 for inp in self.vin)

    def serialize_no_witness(self) -> bytes:
        parts = [
            self.version.to_bytes(4, "little"),
            compact_size(len(self.vin)),
            *(inp.serialize_base() for inp in self.vin),
            compact_size(len(self.vout)),
            *(out.serialize() for out in self.vout),
            self.locktime.to_bytes(4, "little"),
        ]
        return b"".join(parts)

    def serialize(self) -> bytes:
        if not self.has_witness():
            return self.serialize_no_witness()
        parts = [
            self.version.to_bytes(4, "little"),
            b"\x00\x01",
            compact_size(len(self.vin)),
            *(inp.serialize_base() for inp in self.vin),
            compact_size(len(self.vout)),
            *(out.serialize() for out in self.vout),
            *(inp.serialize_witness() for inp in self.vin),
            self.locktime.to_bytes(4, "little"),
        ]
        return b"".join(parts)

    @property
    def txid(self) -> str:
        return hash256(self.serialize_no_witness())[::-1].hex()

    @property
    def base_size(self) -> int:
        return len(self.serialize_no_witness())

    @property
    def total_size(self) -> int:
        return len(self.serialize())

    @property
    def witness_bytes(self) -> int:
        return self.total_size - self.base_size

    @property
    def weight(self) -> int:
        return self.base_size * 3 + self.total_size

    @property
    def vsize(self) -> int:
        return (self.weight + 3) // 4

    def fee_at_rate(self, sat_per_vb: int) -> int:
        return self.vsize * sat_per_vb


def sighash_segwit_v0(
    tx: Transaction,
    input_index: int,
    script_code: bytes,
    amount_sats: int,
    sighash_type: int = SIGHASH_ALL,
) -> bytes:
    anyone_can_pay = bool(sighash_type & SIGHASH_ANYONECANPAY)
    base_type = sighash_type & 0x1F

    hash_prevouts = (
        b"\x00" * 32
        if anyone_can_pay
        else hash256(b"".join(inp.prevout.serialize() for inp in tx.vin))
    )
    hash_sequence = (
        b"\x00" * 32
        if (anyone_can_pay or base_type in (SIGHASH_SINGLE, SIGHASH_NONE))
        else hash256(b"".join(inp.sequence.to_bytes(4, "little") for inp in tx.vin))
    )
    if base_type not in (SIGHASH_SINGLE, SIGHASH_NONE):
        hash_outputs = hash256(b"".join(out.serialize() for out in tx.vout))
    elif base_type == SIGHASH_SINGLE and input_index < len(tx.vout):
        hash_outputs = hash256(tx.vout[input_index].serialize())
    else:
        hash_outputs = b"\x00" * 32

    inp = tx.vin[input_index]
    preimage = b"".join(
        [
            tx.version.to_bytes(4, "little"),
            hash_prevouts,
            hash_sequence,
            inp.prevout.serialize(),
            compact_size(len(script_code)) + script_code,
            amount_sats.to_bytes(8, "little"),
            inp.sequence.to_bytes(4, "little"),
            hash_outputs,
            tx.locktime.to_bytes(4, "little"),
            sighash_type.to_bytes(4, "little"),
        ]
    )
    return hash256(preimage)


def p2wpkh_script_code(pubkey_hash20: bytes) -> bytes:
    """BIP 143 scriptCode for P2WPKH: OP_DUP OP_HASH160 <20-byte hash> OP_EQUALVERIFY OP_CHECKSIG."""
    return bytes([OP_DUP, OP_HASH160, 20]) + pubkey_hash20 + bytes([OP_EQUALVERIFY, OP_CHECKSIG])


def sighash_taproot(
    tx: Transaction,
    input_index: int,
    spent_outputs: Sequence[TxOut],
    sighash_type: int = SIGHASH_DEFAULT,
    tapleaf_hash_bytes: Optional[bytes] = None,
    codesep_pos: int = 0xFFFFFFFF,
    annex: Optional[bytes] = None,
) -> bytes:
    if len(spent_outputs) != len(tx.vin):
        raise ValueError("spent_outputs length must match tx.vin length")
    if sighash_type not in (
        SIGHASH_DEFAULT,
        SIGHASH_ALL,
        SIGHASH_NONE,
        SIGHASH_SINGLE,
        SIGHASH_ALL | SIGHASH_ANYONECANPAY,
        SIGHASH_NONE | SIGHASH_ANYONECANPAY,
        SIGHASH_SINGLE | SIGHASH_ANYONECANPAY,
    ):
        raise ValueError(f"invalid Taproot sighash_type: {sighash_type:#x}")

    anyone_can_pay = bool(sighash_type & SIGHASH_ANYONECANPAY)
    output_type = SIGHASH_ALL if sighash_type == SIGHASH_DEFAULT else (sighash_type & 0x03)
    ext_flag = 1 if tapleaf_hash_bytes is not None else 0
    annex_present = 1 if annex is not None else 0
    spend_type = (ext_flag << 1) | annex_present

    parts: List[bytes] = [
        b"\x00",
        bytes([sighash_type]),
        tx.version.to_bytes(4, "little"),
        tx.locktime.to_bytes(4, "little"),
    ]
    if not anyone_can_pay:
        parts.append(sha256(b"".join(inp.prevout.serialize() for inp in tx.vin)))
        parts.append(sha256(b"".join(o.value_sats.to_bytes(8, "little") for o in spent_outputs)))
        parts.append(
            sha256(
                b"".join(compact_size(len(o.script_pubkey)) + o.script_pubkey for o in spent_outputs)
            )
        )
        parts.append(sha256(b"".join(inp.sequence.to_bytes(4, "little") for inp in tx.vin)))

    parts.append(bytes([spend_type]))
    if anyone_can_pay:
        inp = tx.vin[input_index]
        spent = spent_outputs[input_index]
        parts.append(inp.prevout.serialize())
        parts.append(spent.value_sats.to_bytes(8, "little"))
        parts.append(compact_size(len(spent.script_pubkey)) + spent.script_pubkey)
        parts.append(inp.sequence.to_bytes(4, "little"))
    else:
        parts.append(input_index.to_bytes(4, "little"))

    if annex is not None:
        parts.append(sha256(compact_size(len(annex)) + annex))

    if output_type == SIGHASH_ALL:
        parts.append(sha256(b"".join(out.serialize() for out in tx.vout)))
    elif output_type == SIGHASH_SINGLE:
        if input_index >= len(tx.vout):
            raise ValueError("SIGHASH_SINGLE without corresponding output")
        parts.append(sha256(tx.vout[input_index].serialize()))

    if ext_flag == 1:
        assert tapleaf_hash_bytes is not None and len(tapleaf_hash_bytes) == 32
        parts.append(tapleaf_hash_bytes)
        parts.append(b"\x00")
        parts.append(codesep_pos.to_bytes(4, "little"))

    return tagged_hash("TapSighash", b"".join(parts))


# ---------------------------------------------------------------------------
# Bitcoin Script VM (P2WPKH, P2WSH, P2SH-P2WSH, P2TR key-path & script-path)
# ---------------------------------------------------------------------------

class ScriptError(Exception):
    """Raised when script or transaction spend verification fails."""


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    reason: str
    spend_path: str = ""
    tapleaf_hash_hex: Optional[str] = None


def cast_to_bool(item: bytes) -> bool:
    for i, b in enumerate(item):
        if b != 0:
            if i == len(item) - 1 and b == 0x80:
                return False
            return True
    return False


def parse_script_with_offsets(script: bytes) -> List[Tuple[int, Optional[bytes], int]]:
    """Tokenize Bitcoin Script into (opcode, pushdata_or_None, end_byte_offset)."""
    tokens: List[Tuple[int, Optional[bytes], int]] = []
    i = 0
    n = len(script)
    while i < n:
        op = script[i]
        i += 1
        if 1 <= op <= 75:
            if i + op > n:
                raise ScriptError("truncated pushdata")
            tokens.append((op, script[i : i + op], i + op))
            i += op
        elif op == OP_PUSHDATA1:
            if i + 1 > n:
                raise ScriptError("truncated OP_PUSHDATA1 length")
            length = script[i]
            i += 1
            if i + length > n:
                raise ScriptError("truncated OP_PUSHDATA1 payload")
            tokens.append((op, script[i : i + length], i + length))
            i += length
        elif op == OP_PUSHDATA2:
            if i + 2 > n:
                raise ScriptError("truncated OP_PUSHDATA2 length")
            length = int.from_bytes(script[i : i + 2], "little")
            i += 2
            if i + length > n:
                raise ScriptError("truncated OP_PUSHDATA2 payload")
            tokens.append((op, script[i : i + length], i + length))
            i += length
        elif op == OP_PUSHDATA4:
            if i + 4 > n:
                raise ScriptError("truncated OP_PUSHDATA4 length")
            length = int.from_bytes(script[i : i + 4], "little")
            i += 4
            if i + length > n:
                raise ScriptError("truncated OP_PUSHDATA4 payload")
            tokens.append((op, script[i : i + length], i + length))
            i += length
        else:
            tokens.append((op, None, i))
    return tokens


def _check_bip65_cltv(locktime_arg: int, tx: Transaction, input_index: int) -> None:
    if locktime_arg < 0:
        raise ScriptError("CLTV negative locktime")
    if (tx.locktime < 500_000_000 and locktime_arg >= 500_000_000) or (
        tx.locktime >= 500_000_000 and locktime_arg < 500_000_000
    ):
        raise ScriptError("CLTV locktime type mismatch")
    if locktime_arg > tx.locktime:
        raise ScriptError(f"CLTV unsatisfied: required {locktime_arg} > tx.locktime {tx.locktime}")
    if tx.vin[input_index].sequence == SEQUENCE_FINAL:
        raise ScriptError("CLTV unsatisfied: input sequence is final")


def _check_bip112_csv(seq_arg: int, tx: Transaction, input_index: int) -> None:
    if seq_arg < 0:
        raise ScriptError("CSV negative sequence")
    if seq_arg & SEQUENCE_LOCKTIME_DISABLE_FLAG:
        return
    if tx.version < 2:
        raise ScriptError("CSV requires tx.version >= 2")
    tx_seq = tx.vin[input_index].sequence
    if tx_seq & SEQUENCE_LOCKTIME_DISABLE_FLAG:
        raise ScriptError("CSV unsatisfied: input sequence disables relative locktime")
    if (seq_arg & SEQUENCE_LOCKTIME_TYPE_FLAG) != (tx_seq & SEQUENCE_LOCKTIME_TYPE_FLAG):
        raise ScriptError("CSV type mismatch")
    if (seq_arg & SEQUENCE_LOCKTIME_MASK) > (tx_seq & SEQUENCE_LOCKTIME_MASK):
        raise ScriptError(
            f"CSV unsatisfied: required {seq_arg & SEQUENCE_LOCKTIME_MASK} > input {tx_seq & SEQUENCE_LOCKTIME_MASK}"
        )


def _check_tx_chain_locktimes(
    tx: Transaction,
    input_index: int,
    current_height: int,
    prevout_confirm_heights: Optional[Sequence[int]],
    current_mtp: Optional[int] = None,
) -> None:
    if any(inp.sequence != SEQUENCE_FINAL for inp in tx.vin):
        if 0 < tx.locktime < 500_000_000:
            if tx.locktime > current_height:
                raise ScriptError(f"nLockTime {tx.locktime} > current_height {current_height}")
        elif tx.locktime >= 500_000_000 and current_mtp is not None:
            if tx.locktime > current_mtp:
                raise ScriptError(f"nLockTime {tx.locktime} > current_mtp {current_mtp}")
    if tx.version >= 2:
        seq = tx.vin[input_index].sequence
        if (seq & SEQUENCE_LOCKTIME_DISABLE_FLAG) == 0:
            if seq & SEQUENCE_LOCKTIME_TYPE_FLAG:
                raise ScriptError("time-based BIP68 not enabled in simulator")
            rel_blocks = seq & SEQUENCE_LOCKTIME_MASK
            if prevout_confirm_heights is not None:
                age = current_height - prevout_confirm_heights[input_index]
                if age < rel_blocks:
                    raise ScriptError(f"BIP68 unsatisfied: age {age} < required {rel_blocks} blocks")


def _verify_tapscript_sig(
    sig: bytes,
    pubkey: bytes,
    tx: Transaction,
    input_index: int,
    spent_outputs: Sequence[TxOut],
    leaf_hash: bytes,
) -> bool:
    if len(sig) == 0:
        return False
    if len(pubkey) != 32:
        raise ScriptError("Tapscript pubkey must be 32-byte x-only")
    if len(sig) == 64:
        sighash_type, raw_sig = SIGHASH_DEFAULT, sig
    elif len(sig) == 65:
        sighash_type, raw_sig = sig[-1], sig[:-1]
        if sighash_type == SIGHASH_DEFAULT:
            raise ScriptError("explicit SIGHASH_DEFAULT byte forbidden in BIP341")
    else:
        raise ScriptError(f"invalid Tapscript signature length: {len(sig)}")
    digest = sighash_taproot(tx, input_index, spent_outputs, sighash_type, leaf_hash)
    if not schnorr_verify(digest, pubkey, raw_sig):
        raise ScriptError("BIP342 invalid non-empty Schnorr signature")
    return True


def _verify_segwit_v0_sig(
    sig_with_ht: bytes,
    pubkey: bytes,
    tx: Transaction,
    input_index: int,
    script_code: bytes,
    amount_sats: int,
) -> bool:
    if len(sig_with_ht) == 0:
        return False
    sighash_type = sig_with_ht[-1]
    der_sig = sig_with_ht[:-1]
    digest = sighash_segwit_v0(tx, input_index, script_code, amount_sats, sighash_type)
    return ecdsa_verify_der(digest, pubkey, der_sig, require_low_s=True)


def _eval_script(
    script: bytes,
    initial_stack: Sequence[bytes],
    tx: Transaction,
    input_index: int,
    spent_outputs: Sequence[TxOut],
    is_tapscript: bool,
    leaf_hash: Optional[bytes] = None,
) -> List[bytes]:
    tokens = parse_script_with_offsets(script)
    stack: List[bytes] = list(initial_stack)
    cond_stack: List[bool] = []
    codesep_offset = 0

    def executing() -> bool:
        return all(cond_stack)

    for op, data, end_off in tokens:
        if op == OP_IF:
            if executing():
                if not stack:
                    raise ScriptError("OP_IF on empty stack")
                top = stack.pop()
                if is_tapscript and top not in (b"", b"\x01"):
                    raise ScriptError("BIP342 MINIMALIF violation")
                cond_stack.append(cast_to_bool(top))
            else:
                cond_stack.append(False)
            continue
        if op == OP_NOTIF:
            if executing():
                if not stack:
                    raise ScriptError("OP_NOTIF on empty stack")
                top = stack.pop()
                if is_tapscript and top not in (b"", b"\x01"):
                    raise ScriptError("BIP342 MINIMALIF violation")
                cond_stack.append(not cast_to_bool(top))
            else:
                cond_stack.append(False)
            continue
        if op == OP_ELSE:
            if not cond_stack:
                raise ScriptError("unbalanced OP_ELSE")
            cond_stack[-1] = not cond_stack[-1]
            continue
        if op == OP_ENDIF:
            if not cond_stack:
                raise ScriptError("unbalanced OP_ENDIF")
            cond_stack.pop()
            continue

        if not executing():
            continue

        if data is not None:
            stack.append(data)
        elif op == OP_0:
            stack.append(b"")
        elif op == OP_1NEGATE:
            stack.append(encode_script_num(-1))
        elif OP_1 <= op <= OP_16:
            stack.append(encode_script_num(op - OP_1 + 1))
        elif op == OP_NOP:
            pass
        elif op == OP_RETURN:
            raise ScriptError("OP_RETURN executed")
        elif op == OP_DROP:
            if not stack:
                raise ScriptError("OP_DROP underflow")
            stack.pop()
        elif op == OP_DUP:
            if not stack:
                raise ScriptError("OP_DUP underflow")
            stack.append(stack[-1])
        elif op == OP_OVER:
            if len(stack) < 2:
                raise ScriptError("OP_OVER underflow")
            stack.append(stack[-2])
        elif op == OP_VERIFY:
            if not stack or not cast_to_bool(stack.pop()):
                raise ScriptError("OP_VERIFY failed")
        elif op == OP_EQUAL:
            if len(stack) < 2:
                raise ScriptError("OP_EQUAL underflow")
            b, a = stack.pop(), stack.pop()
            stack.append(b"\x01" if a == b else b"")
        elif op == OP_EQUALVERIFY:
            if len(stack) < 2:
                raise ScriptError("OP_EQUALVERIFY underflow")
            b, a = stack.pop(), stack.pop()
            if a != b:
                raise ScriptError("OP_EQUALVERIFY failed")
        elif op == OP_NUMEQUAL:
            if len(stack) < 2:
                raise ScriptError("OP_NUMEQUAL underflow")
            b, a = decode_script_num(stack.pop()), decode_script_num(stack.pop())
            stack.append(b"\x01" if a == b else b"")
        elif op == OP_NUMEQUALVERIFY:
            if len(stack) < 2:
                raise ScriptError("OP_NUMEQUALVERIFY underflow")
            b, a = decode_script_num(stack.pop()), decode_script_num(stack.pop())
            if a != b:
                raise ScriptError(f"OP_NUMEQUALVERIFY failed: {a} != {b}")
        elif op == OP_RIPEMD160:
            if not stack:
                raise ScriptError("OP_RIPEMD160 underflow")
            stack.append(ripemd160(stack.pop()))
        elif op == OP_SHA256:
            if not stack:
                raise ScriptError("OP_SHA256 underflow")
            stack.append(sha256(stack.pop()))
        elif op == OP_HASH160:
            if not stack:
                raise ScriptError("OP_HASH160 underflow")
            stack.append(hash160(stack.pop()))
        elif op == OP_CODESEPARATOR:
            codesep_offset = end_off
        elif op == OP_CHECKLOCKTIMEVERIFY:
            if not stack:
                raise ScriptError("OP_CLTV underflow")
            _check_bip65_cltv(decode_script_num(stack[-1], max_len=5), tx, input_index)
        elif op == OP_CHECKSEQUENCEVERIFY:
            if not stack:
                raise ScriptError("OP_CSV underflow")
            _check_bip112_csv(decode_script_num(stack[-1], max_len=5), tx, input_index)
        elif op in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
            if len(stack) < 2:
                raise ScriptError("OP_CHECKSIG underflow")
            pubkey, sig = stack.pop(), stack.pop()
            if is_tapscript:
                assert leaf_hash is not None
                ok = _verify_tapscript_sig(sig, pubkey, tx, input_index, spent_outputs, leaf_hash)
            else:
                sc = script[codesep_offset:]
                ok = _verify_segwit_v0_sig(
                    sig, pubkey, tx, input_index, sc, spent_outputs[input_index].value_sats
                )
                if not ok and len(sig) > 0:
                    raise ScriptError("NULLFAIL: non-empty invalid SegWit v0 signature")
            if op == OP_CHECKSIGVERIFY:
                if not ok:
                    raise ScriptError("OP_CHECKSIGVERIFY failed")
            else:
                stack.append(b"\x01" if ok else b"")
        elif op == OP_CHECKSIGADD:
            if not is_tapscript:
                raise ScriptError("OP_CHECKSIGADD only valid in BIP342 Tapscript")
            if len(stack) < 3:
                raise ScriptError("OP_CHECKSIGADD underflow")
            pubkey = stack.pop()
            n_val = decode_script_num(stack.pop())
            sig = stack.pop()
            assert leaf_hash is not None
            ok = _verify_tapscript_sig(sig, pubkey, tx, input_index, spent_outputs, leaf_hash)
            stack.append(encode_script_num(n_val + (1 if ok else 0)))
        elif op in (OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY):
            if is_tapscript:
                raise ScriptError("OP_CHECKMULTISIG disabled in BIP342 Tapscript")
            if not stack:
                raise ScriptError("OP_CHECKMULTISIG missing key count")
            n_keys = decode_script_num(stack.pop())
            if n_keys < 0 or n_keys > 20 or len(stack) < n_keys:
                raise ScriptError("OP_CHECKMULTISIG invalid key count")
            pubkeys = [stack.pop() for _ in range(n_keys)]
            if not stack:
                raise ScriptError("OP_CHECKMULTISIG missing sig count")
            n_sigs = decode_script_num(stack.pop())
            if n_sigs < 0 or n_sigs > n_keys or len(stack) < n_sigs + 1:
                raise ScriptError("OP_CHECKMULTISIG invalid sig count")
            sigs = [stack.pop() for _ in range(n_sigs)]
            dummy = stack.pop()
            if dummy != b"":
                raise ScriptError("BIP147 NULLDUMMY violation")
            sc = script[codesep_offset:]
            si = ki = 0
            success = True
            while si < n_sigs:
                if n_keys - ki < n_sigs - si:
                    success = False
                    break
                if _verify_segwit_v0_sig(
                    sigs[si], pubkeys[ki], tx, input_index, sc, spent_outputs[input_index].value_sats
                ):
                    si += 1
                ki += 1
            if not success and any(len(s) > 0 for s in sigs):
                raise ScriptError("NULLFAIL: non-empty invalid signature in OP_CHECKMULTISIG")
            if op == OP_CHECKMULTISIGVERIFY:
                if not success:
                    raise ScriptError("OP_CHECKMULTISIGVERIFY failed")
            else:
                stack.append(b"\x01" if success else b"")
        else:
            raise ScriptError(f"unsupported opcode: 0x{op:02x}")

    if cond_stack:
        raise ScriptError("unclosed OP_IF/OP_NOTIF block")
    return stack


def verify_input_spend(
    tx: Transaction,
    input_index: int,
    spent_outputs: Sequence[TxOut],
    current_height: int = 100_000,
    prevout_confirm_heights: Optional[Sequence[int]] = None,
    current_mtp: Optional[int] = None,
) -> VerifyResult:
    try:
        if input_index < 0 or input_index >= len(tx.vin):
            raise ScriptError("input_index out of range")
        if len(spent_outputs) != len(tx.vin):
            raise ScriptError("spent_outputs length mismatch")

        inp = tx.vin[input_index]
        spent = spent_outputs[input_index]
        spk = spent.script_pubkey

        _check_tx_chain_locktimes(
            tx, input_index, current_height, prevout_confirm_heights, current_mtp=current_mtp
        )

        # P2WPKH: OP_0 <20-byte hash160>
        if len(spk) == 22 and spk[0] == OP_0 and spk[1] == 20:
            if inp.script_sig != b"":
                raise ScriptError("P2WPKH must have empty scriptSig")
            if len(inp.witness) != 2:
                raise ScriptError("P2WPKH witness must have exactly 2 items")
            sig, pubkey = inp.witness[0], inp.witness[1]
            if hash160(pubkey) != spk[2:22]:
                raise ScriptError("P2WPKH pubkey hash mismatch")
            sc = p2wpkh_script_code(spk[2:22])
            if not _verify_segwit_v0_sig(sig, pubkey, tx, input_index, sc, spent.value_sats):
                raise ScriptError("P2WPKH ECDSA verification failed")
            return VerifyResult(ok=True, reason="ok", spend_path="p2wpkh")

        # Native P2WSH: OP_0 <32-byte sha256(witnessScript)>
        if len(spk) == 34 and spk[0] == OP_0 and spk[1] == 32:
            if inp.script_sig != b"":
                raise ScriptError("native P2WSH must have empty scriptSig")
            if not inp.witness:
                raise ScriptError("P2WSH empty witness")
            witness_script = inp.witness[-1]
            if sha256(witness_script) != spk[2:34]:
                raise ScriptError("P2WSH witnessScript SHA256 mismatch")
            final_stack = _eval_script(
                witness_script, inp.witness[:-1], tx, input_index, spent_outputs, is_tapscript=False
            )
            if len(final_stack) != 1 or not cast_to_bool(final_stack[0]):
                raise ScriptError("P2WSH cleanstack / truthiness failed")
            return VerifyResult(ok=True, reason="ok", spend_path="p2wsh")

        # Nested P2SH-P2WSH: OP_HASH160 <20-byte hash160(redeemScript)> OP_EQUAL
        if len(spk) == 23 and spk[0] == OP_HASH160 and spk[1] == 20 and spk[22] == OP_EQUAL:
            # scriptSig must be a single push of redeemScript = OP_0 <32-byte sha256(witnessScript)>
            if len(inp.script_sig) != 35 or inp.script_sig[0] != 34:
                raise ScriptError("P2SH-P2WSH scriptSig must push 34-byte redeemScript")
            redeem = inp.script_sig[1:]
            if redeem[0] != OP_0 or redeem[1] != 32:
                raise ScriptError("P2SH-P2WSH redeemScript is not a v0 P2WSH program")
            if hash160(redeem) != spk[2:22]:
                raise ScriptError("P2SH-P2WSH redeemScript HASH160 mismatch")
            if not inp.witness:
                raise ScriptError("P2SH-P2WSH empty witness")
            witness_script = inp.witness[-1]
            if sha256(witness_script) != redeem[2:34]:
                raise ScriptError("P2SH-P2WSH witnessScript SHA256 mismatch")
            final_stack = _eval_script(
                witness_script, inp.witness[:-1], tx, input_index, spent_outputs, is_tapscript=False
            )
            if len(final_stack) != 1 or not cast_to_bool(final_stack[0]):
                raise ScriptError("P2SH-P2WSH cleanstack / truthiness failed")
            return VerifyResult(ok=True, reason="ok", spend_path="p2sh-p2wsh")

        # SegWit v1 P2TR: OP_1 <32-byte x-only output key>
        if len(spk) == 34 and spk[0] == OP_1 and spk[1] == 32:
            if inp.script_sig != b"":
                raise ScriptError("P2TR must have empty scriptSig")
            output_key = spk[2:34]
            witness = list(inp.witness)
            if not witness:
                raise ScriptError("P2TR empty witness")
            if len(witness) >= 2 and len(witness[-1]) > 0 and witness[-1][0] == 0x50:
                witness.pop()
            if len(witness) == 1:
                sig = witness[0]
                if len(sig) == 64:
                    sighash_type, raw_sig = SIGHASH_DEFAULT, sig
                elif len(sig) == 65:
                    sighash_type, raw_sig = sig[-1], sig[:-1]
                    if sighash_type == SIGHASH_DEFAULT:
                        raise ScriptError("explicit SIGHASH_DEFAULT forbidden")
                else:
                    raise ScriptError("invalid key-path Schnorr signature length")
                digest = sighash_taproot(tx, input_index, spent_outputs, sighash_type, None)
                if not schnorr_verify(digest, output_key, raw_sig):
                    raise ScriptError("P2TR key-path Schnorr verification failed")
                return VerifyResult(ok=True, reason="ok", spend_path="p2tr-keypath")

            control_block = witness[-1]
            tapscript = witness[-2]
            init_stack = witness[:-2]
            if len(control_block) < 33 or (len(control_block) - 33) % 32 != 0:
                raise ScriptError("invalid Taproot control block length")
            leaf_version = control_block[0] & 0xFE
            parity = control_block[0] & 0x01
            internal_key = control_block[1:33]
            if leaf_version != 0xC0:
                raise ScriptError(f"unsupported tapleaf version 0x{leaf_version:02x}")
            leaf_h = tapleaf_hash(tapscript, leaf_version)
            k = leaf_h
            for off in range(33, len(control_block), 32):
                k = tapbranch_hash(k, control_block[off : off + 32])
            expected_q, expected_parity = taptweak_pubkey(internal_key, k)
            if expected_q != output_key or expected_parity != parity:
                raise ScriptError("P2TR control block Merkle commitment mismatch")
            final_stack = _eval_script(
                tapscript, init_stack, tx, input_index, spent_outputs, is_tapscript=True, leaf_hash=leaf_h
            )
            if len(final_stack) != 1 or not cast_to_bool(final_stack[0]):
                raise ScriptError("P2TR Tapscript cleanstack / truthiness failed")
            return VerifyResult(
                ok=True, reason="ok", spend_path="p2tr-scriptpath", tapleaf_hash_hex=leaf_h.hex()
            )

        raise ScriptError(f"unsupported scriptPubKey format ({len(spk)} bytes)")
    except ScriptError as exc:
        return VerifyResult(ok=False, reason=str(exc))


def verify_transaction(
    tx: Transaction,
    spent_outputs: Sequence[TxOut],
    current_height: int = 100_000,
    prevout_confirm_heights: Optional[Sequence[int]] = None,
    current_mtp: Optional[int] = None,
) -> VerifyResult:
    if not tx.vin:
        return VerifyResult(ok=False, reason="transaction has no inputs")
    if not tx.vout:
        return VerifyResult(ok=False, reason="transaction has no outputs")
    total_in = sum(o.value_sats for o in spent_outputs)
    total_out = sum(o.value_sats for o in tx.vout)
    if total_out > total_in:
        return VerifyResult(ok=False, reason=f"outputs ({total_out}) exceed inputs ({total_in})")
    last_res = VerifyResult(ok=True, reason="ok")
    for idx in range(len(tx.vin)):
        res = verify_input_spend(
            tx, idx, spent_outputs, current_height, prevout_confirm_heights, current_mtp=current_mtp
        )
        if not res.ok:
            return VerifyResult(ok=False, reason=f"input {idx}: {res.reason}")
        last_res = res
    return last_res
