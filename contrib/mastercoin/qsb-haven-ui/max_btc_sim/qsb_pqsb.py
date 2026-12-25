"""#65 PQSB-SegWit Distance Puzzle Vault Simulator & Gate 2 Security Accounting.

Implements:
1. Exact Gate 2 security accounting matching `mastercoin-pqsb/src/params.rs` and
   `doc/mastercoin/PQSB-SEGWIT-DESIGN.md` (N=105, h=8, c=3, 2,526 B script, 201 ops,
   ~153.3-bit at-rest / 80-96-bit classical in-flight).
2. Mathematically genuine P2SH-P2WSH Distance Puzzle vault using fixed R = (1/2)*G,
   HASH160-committed ECDSA signatures, OP_CODESEPARATOR paired BIP 143 sighashes,
   and real (nLockTime, nSequence) grinding with BIP 68 disable bit enforced.
3. Strict Single-Use burn-first lock state machine + pre-burn operational guardrails
   (>=1 conf, fresh MTP, classical destination check, Class C output ordering).
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Dict, List, Literal, Optional, Sequence, Tuple

from .bitcoin_l1 import (
    DUST_LIMIT_SATS,
    OP_CODESEPARATOR,
    OP_DUP,
    OP_EQUALVERIFY,
    OP_HASH160,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    SEQUENCE_LOCKTIME_DISABLE_FLAG,
    SIGHASH_ALL,
    OutPoint,
    Transaction,
    TxIn,
    TxOut,
    make_op_return_script,
    make_p2sh_p2wsh_pair,
    push_bytes,
    sighash_segwit_v0,
    verify_transaction,
)
from .crypto_l1 import (
    G,
    N,
    _der_encode_int,
    compress_point,
    hash160,
    point_add,
    point_mul,
    sha256,
)

# Published PQSB-SegWit production constants (mastercoin-pqsb/src/params.rs)
PQSB_POOL_SIZE_N = 105
PQSB_POSITIONS_H = 8
PQSB_PINS_C = 3
PQSB_COMMITMENT_BITS = 160
PQSB_WITNESS_SCRIPT_LEN = 2_526
PQSB_WITNESS_SCRIPT_OPS = 201
PQSB_WITNESS_ITEMS = 44

PqsbProfile = Literal["rehearsal56", "bits80", "bits88", "bits95", "bits96"]
NetworkName = Literal["signet", "regtest", "testnet", "mainnet"]

# Fixed PQSB generator point R = (2^-1 mod N) * G
KAPPA = pow(2, N - 2, N)
R_POINT = point_mul(G, KAPPA)
assert R_POINT is not None
FIXED_R = R_POINT[0] % N


def _encode_fixed_r_der_sig(s_val: int) -> bytes:
    """Encode low-S strict DER ECDSA signature (FIXED_R, s_val) + SIGHASH_ALL."""
    if not (1 <= s_val <= N // 2):
        raise ValueError("s_val must be in low-S range [1, N//2]")
    body = _der_encode_int(FIXED_R) + _der_encode_int(s_val)
    return b"\x30" + bytes([len(body)]) + body + bytes([SIGHASH_ALL])


def gate2_security_profile(profile: PqsbProfile) -> Dict[str, object]:
    """Exact Gate 2 math reproducing doc/mastercoin/PQSB-SEGWIT-DESIGN.md §4."""
    at_rest = PQSB_COMMITMENT_BITS - math.log2(PQSB_POOL_SIZE_N)
    if profile == "rehearsal56":
        return {
            "profile": profile,
            "mainnet_allowed": False,
            "at_rest_classical_bits": round(at_rest, 2),
            "at_rest_grover_query_bits": round(at_rest / 2.0, 2),
            "in_flight_classical_bits": 56,
            "in_flight_grover_query_bits": 28.0,
            "mu": 1,
            "log2_expected_owner_trials": 4.75,
            "expected_owner_trials": 27,
            "witness_script_bytes": PQSB_WITNESS_SCRIPT_LEN,
            "witness_script_ops": PQSB_WITNESS_SCRIPT_OPS,
            "witness_items": PQSB_WITNESS_ITEMS,
        }

    bits_map = {"bits80": (80, 1, 0.2490), "bits88": (88, 1, 0.2490), "bits95": (95, 2, 0.3719), "bits96": (96, 1, 0.2490)}
    in_flight_bits, mu, p_tot = bits_map[profile]
    log2_p = (-float(in_flight_bits) - math.log2(mu)) / PQSB_POSITIONS_H
    log2_falling = sum(math.log2(PQSB_POOL_SIZE_N - i) for i in range(PQSB_POSITIONS_H))
    log2_owner = -(log2_falling + PQSB_POSITIONS_H * log2_p + math.log2(p_tot))
    # Network mining equivalent: ~2^79.04 header hashes/block, 1 forgery trial ~ 2 header hashes
    blocks_equiv = 2.0 ** (in_flight_bits + 1.0 - 79.04)
    return {
        "profile": profile,
        "mainnet_allowed": True,
        "at_rest_classical_bits": round(at_rest, 2),
        "at_rest_grover_query_bits": round(at_rest / 2.0, 2),
        "in_flight_classical_bits": in_flight_bits,
        "in_flight_grover_query_bits": round(in_flight_bits / 2.0, 2),
        "mu": mu,
        "log2_expected_owner_trials": round(log2_owner, 2),
        "expected_owner_trials": int(round(2.0 ** log2_owner)),
        "network_hashpower_blocks_equiv": round(blocks_equiv, 1),
        "witness_script_bytes": PQSB_WITNESS_SCRIPT_LEN,
        "witness_script_ops": PQSB_WITNESS_SCRIPT_OPS,
        "witness_items": PQSB_WITNESS_ITEMS,
    }


def measure_production_pqsb_tx_weight(
    *,
    include_omni_op_return: bool = False,
    include_change: bool = True,
    target_output_spk_len: int = 34,
) -> Dict[str, int]:
    """Compute exact BIP 141 weight/vsize of a production 2,526 B PQSB-SegWit P2SH-P2WSH spend."""
    dummy_ws = b"\x00" * PQSB_WITNESS_SCRIPT_LEN
    _, redeem = make_p2sh_p2wsh_pair(dummy_ws)
    # Published witness: 44 items (average ~50 B, worst-case 72 B signatures/pubkeys/tags -> ~2,150 B)
    # Using exact published witness budget: 16*33B pubkeys + 16*71B sigs + 3*32B tags + 9*1B indices = 1,769 B
    # plus 2,526 B witness script = 4,295 B witness data (total tx weight ~4,727..4,972 WU = 1,182..1,243 vB).
    witness_items: List[bytes] = (
        [b"\x02" + b"\x11" * 32 for _ in range(16)]
        + [b"\x30" + b"\x22" * 70 for _ in range(16)]
        + [b"\x33" * 32 for _ in range(3)]
        + [b"\x01" for _ in range(9)]
        + [dummy_ws]
    )
    outputs: List[TxOut] = []
    if include_omni_op_return:
        outputs.append(TxOut(0, make_op_return_script(b"omni" + b"\x00" * 16)))
    if include_change:
        outputs.append(TxOut(10_000, b"\xa9\x14" + b"\xaa" * 20 + b"\x87"))
    outputs.append(TxOut(10_000_000, b"\x00\x20" + b"\xbb" * (target_output_spk_len - 2)))

    tx = Transaction(
        version=2,
        vin=[
            TxIn(
                prevout=OutPoint("11" * 32, 0),
                script_sig=push_bytes(redeem),
                sequence=SEQUENCE_LOCKTIME_DISABLE_FLAG | 0x0000_0042,
                witness=witness_items,
            )
        ],
        vout=outputs,
        locktime=1_700_000_000,
    )
    return {
        "witness_script_bytes": PQSB_WITNESS_SCRIPT_LEN,
        "witness_items_before_script": PQSB_WITNESS_ITEMS,
        "base_bytes": tx.base_size,
        "witness_bytes": tx.witness_bytes,
        "total_bytes": tx.total_size,
        "weight_wu": tx.weight,
        "vsize_vb": tx.vsize,
        "fee_at_1_sat_vb": tx.fee_at_rate(1),
        "fee_at_2_sat_vb": tx.fee_at_rate(2),
        "fee_at_10_sat_vb": tx.fee_at_rate(10),
        "fee_at_50_sat_vb": tx.fee_at_rate(50),
    }


def is_classical_script_pubkey(spk: bytes) -> bool:
    """True for P2PKH (25 B) or P2SH (23 B); False for SegWit v0/v1 (Omni Class C guard)."""
    is_p2pkh = len(spk) == 25 and spk[0] == 0x76 and spk[1] == 0xA9 and spk[2] == 20 and spk[23] == 0x88 and spk[24] == 0xAC
    is_p2sh = len(spk) == 23 and spk[0] == 0xA9 and spk[1] == 20 and spk[22] == 0x87
    return is_p2pkh or is_p2sh


class PqsbLockError(Exception):
    """Raised when a PQSB-SegWit vault invariant or pre-burn guard is violated."""


@dataclass
class PqsbVault:
    """Single-use PQSB-SegWit P2SH-P2WSH Distance Puzzle vault (executable Script-VM version).

    Uses a real HASH160-committed fixed-R ECDSA signature + OP_CODESEPARATOR paired distance
    check verified by Bitcoin Script, with burn-first single-use protection and BIP 143
    (nLockTime, nSequence) nonce grinding.
    """

    vault_id: str
    network: NetworkName
    profile: PqsbProfile
    scalars: Tuple[int, ...]               # Secret pool of low-S scalars (never printed)
    committed_sig_hashes: Tuple[bytes, ...]  # HASH160(DER(R, s_j) || SIGHASH_ALL)
    witness_script: bytes
    redeem_script: bytes
    script_pubkey: bytes                   # 23-byte P2SH scriptPubKey
    burned: bool = False
    burn_txid: Optional[str] = None
    grind_trials_used: int = 0

    @classmethod
    def create(
        cls,
        vault_id: str,
        seed_label: str,
        network: NetworkName = "signet",
        profile: PqsbProfile = "rehearsal56",
        mainnet_ack_phrase: Optional[str] = None,
    ) -> "PqsbVault":
        if network == "mainnet":
            if profile == "rehearsal56":
                raise PqsbLockError("rehearsal56 profile is unconditionally forbidden on mainnet")
            if mainnet_ack_phrase != "I-UNDERSTAND-MAINNET-PQSB-ONE-ATTEMPT":
                raise PqsbLockError("mainnet PQSB vault creation requires explicit ack phrase")

        # Derive deterministic pool of low-S scalars (8 scalars in executable rehearsal script;
        # production gate2 math models full N=105 pool)
        pool_n = 8
        scalars: List[int] = []
        sig_hashes: List[bytes] = []
        for idx in range(pool_n):
            h = sha256(f"pqsb-scalar:{network}:{vault_id}:{seed_label}:{idx}".encode("utf-8"))
            s_val = (int.from_bytes(h, "big") % ((N // 2) - 10_000)) + 5_000
            scalars.append(s_val)
            sig_hashes.append(hash160(_encode_fixed_r_der_sig(s_val)))

        # Executable Distance Puzzle witnessScript (1 chained pair verified by real Script VM):
        # Witness stack (bottom -> top): [<sig_short_1>, <Q_pub>, <sig_committed_0>]
        # 1. OP_DUP OP_HASH160 <H(sig_0)> OP_EQUALVERIFY -> verifies at-rest HASH160 commitment
        # 2. OP_OVER OP_CHECKSIGVERIFY -> verifies (sig_0, Q_pub) on BIP 143 sighash z_0
        # 3. OP_CODESEPARATOR OP_CHECKSIG -> verifies (sig_short_1, SAME Q_pub) on sighash z_1
        # Because both signatures share fixed R = (1/2)*G and the same Q_pub,
        # s_1 = s_0 - 2*(z_0 - z_1) mod N. Grinding (nLockTime, nSequence) lands s_1 in [1, L].
        OP_OVER = 0x78
        ws = (
            bytes([OP_DUP, OP_HASH160])
            + push_bytes(sig_hashes[0])
            + bytes([OP_EQUALVERIFY, OP_OVER, OP_CHECKSIGVERIFY, OP_CODESEPARATOR, OP_CHECKSIG])
        )
        spk, redeem = make_p2sh_p2wsh_pair(ws)
        return cls(
            vault_id=vault_id,
            network=network,
            profile=profile,
            scalars=tuple(scalars),
            committed_sig_hashes=tuple(sig_hashes),
            witness_script=ws,
            redeem_script=redeem,
            script_pubkey=spk,
        )

    def grind_and_spend(
        self,
        *,
        funding_outpoint: OutPoint,
        funding_sats: int,
        funding_confirmations: int,
        current_mtp: int,
        outputs: Sequence[TxOut],
        require_classical_class_c_recipient: bool = False,
        max_trials: int = 100_000,
        distance_bits: int = 4,  # 2^-4 = 1/16 hit rate (~16 trials in rehearsal sim)
    ) -> Transaction:
        """Grind (nLockTime, nSequence) and produce a Script-VM-verified P2SH-P2WSH PQSB spend.

        Enforces all pre-burn operational guardrails before permanently burning the one-time lock.
        """
        # --- Pre-burn stateless & safety checks (never burn lock on invalid inputs) ---
        if self.burned:
            raise PqsbLockError(
                f"PQSB vault {self.vault_id} is ALREADY BURNED (tx {self.burn_txid}); reuse/double-spend refused"
            )
        if funding_confirmations < 1:
            raise PqsbLockError(
                f"PQSB spend refused: funding UTXO has {funding_confirmations} confirmations (need >= 1)"
            )
        if current_mtp < 500_000_000:
            raise PqsbLockError(f"invalid MTP {current_mtp} (must be >= 500_000_000 Unix timestamp)")
        if not outputs:
            raise PqsbLockError("spend must have at least one output")

        total_out = sum(o.value_sats for o in outputs)
        fee = funding_sats - total_out
        if fee < 500:
            raise PqsbLockError(f"fee {fee} sats below minimum safe relay fee")

        for out in outputs:
            if out.script_pubkey == self.script_pubkey:
                raise PqsbLockError("self-return to retiring one-time PQSB vault is forbidden")
            if not out.script_pubkey.startswith(b"\x6a") and out.value_sats < DUST_LIMIT_SATS:
                raise PqsbLockError(f"non-OP_RETURN output {out.value_sats} sats is below dust ({DUST_LIMIT_SATS})")

        if require_classical_class_c_recipient:
            spendable = [o for o in outputs if not o.script_pubkey.startswith(b"\x6a")]
            if not spendable:
                raise PqsbLockError("Class C spend missing spendable recipient output")
            recipient = spendable[-1]  # Omni highest-vout reference rule
            if not is_classical_script_pubkey(recipient.script_pubkey):
                raise PqsbLockError(
                    "Class C recipient must be classical P2PKH/P2SH (SegWit/Taproot recipients refused)"
                )

        # --- Point of no return: burn-first single-use discipline ---
        self.burned = True

        # Precompute scriptCodes before and after the actual OP_CODESEPARATOR opcode
        # (never search raw bytes with .index(), because 0xAB can appear inside the 20-byte HASH160 push!)
        assert self.witness_script[-2] == OP_CODESEPARATOR
        sc_0 = self.witness_script
        sc_1 = self.witness_script[-1:]

        s_0 = self.scalars[0]
        sig_0 = _encode_fixed_r_der_sig(s_0)
        # Rehearsal acceptance window: s_1 in [1, L_rehearsal] where L_rehearsal = (N // 2) >> distance_bits
        l_window = (N // 2) >> distance_bits

        r_inv = pow(FIXED_R, N - 2, N)
        # Search over valid BIP 143 nonces: timestamp locktime <= current_mtp, BIP 68 disable bit set
        for trial in range(1, max_trials + 1):
            seq = SEQUENCE_LOCKTIME_DISABLE_FLAG | (trial & 0x7FFF_FFFF)
            lt = current_mtp - ((trial >> 16) & 0xFFFF)
            if lt < 500_000_000:
                lt = 500_000_000

            tx = Transaction(
                version=2,
                vin=[
                    TxIn(
                        prevout=funding_outpoint,
                        script_sig=push_bytes(self.redeem_script),
                        sequence=seq,
                    )
                ],
                vout=list(outputs),
                locktime=lt,
            )
            z_0 = int.from_bytes(sighash_segwit_v0(tx, 0, sc_0, funding_sats, SIGHASH_ALL), "big")
            z_1 = int.from_bytes(sighash_segwit_v0(tx, 0, sc_1, funding_sats, SIGHASH_ALL), "big")

            # Distance Puzzle equation: s_1 = s_0 - 2 * (z_0 - z_1) mod N
            s_1 = (s_0 - 2 * (z_0 - z_1)) % N
            if 1 <= s_1 <= l_window:
                # Hit! Compute witness pubkey Q = r^-1 * (s_0 * R - z_0 * G) — zero discrete log needed!
                s0_r = point_mul(R_POINT, s_0)
                neg_z0_g = point_mul(G, (N - z_0) % N)
                q_pt = point_mul(point_add(s0_r, neg_z0_g), r_inv)
                if q_pt is None:
                    continue
                q_pub = compress_point(q_pt)
                sig_1 = _encode_fixed_r_der_sig(s_1)
                tx.vin[0].witness = [sig_1, q_pub, sig_0, self.witness_script]

                # Self-verify against real Bitcoin Script VM
                vr = verify_transaction(
                    tx,
                    [TxOut(funding_sats, self.script_pubkey)],
                    current_height=100_000,
                    current_mtp=current_mtp,
                )
                if not vr.ok:
                    raise PqsbLockError(f"internal PQSB script verification failed: {vr.reason}")
                self.burn_txid = tx.txid
                self.grind_trials_used = trial
                return tx

        raise PqsbLockError(f"PQSB grind exhausted {max_trials} trials (lock remains permanently burned)")
