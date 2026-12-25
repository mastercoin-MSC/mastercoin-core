"""#38 / #428 Hardened Tail-Factored P2WSH Oracle-Free BTC Bond Vault.

Builds and signs the hardened P2WSH vault (327 B tail-factored witnessScript, 251 B U_arb/U_iss,
zero public keys exposed on-chain at rest, counterparty SIGHASH_ALL pre-signatures on L2/L3/U2,
P2A CPFP anchors on pre-signed hops) with Max-Out Quantum Hygiene:
- Strictly enforces fresh per-tranche keypairs (zero cross-tranche pubkey reuse), so spending
  one 0.1 BTC tranche never exposes public keys of any resting tranche on-chain.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Literal, Optional, Sequence, Set, Tuple

from .bitcoin_l1 import (
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKMULTISIG,
    OP_CHECKMULTISIGVERIFY,
    OP_CHECKSEQUENCEVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_ELSE,
    OP_ENDIF,
    OP_EQUALVERIFY,
    OP_IF,
    OP_SHA256,
    P2A_SCRIPT_PUBKEY,
    SEQUENCE_ENABLE_LOCKTIME,
    SIGHASH_ALL,
    OutPoint,
    Transaction,
    TxIn,
    TxOut,
    make_p2wsh_script_pubkey,
    push_bytes,
    push_int,
    sighash_segwit_v0,
    verify_transaction,
)
from .crypto_l1 import KeyPair, ecdsa_sign_der, sha256

DEFAULT_D_UNVAULT = 144        # ~1 day (L3 issuer unvault CSV)
DEFAULT_D_ARB = 1008           # ~1 week (L2 arbiter-only unvault CSV)
DEFAULT_D_WIND = 26_280        # ~6 months (L4 wind-down CLTV)
DEFAULT_TRANCHE_SATS = 10_000_000  # 0.1 BTC
DEFAULT_PRESIGNED_FEE_SATS = 500   # Base fee on pre-signed hops (CPFP via P2A)


@dataclass(frozen=True)
class TrancheKeySet:
    """Fresh per-tranche private/public keys (quantum hygiene: never reused across tranches)."""

    tranche_label: str
    issuer: KeyPair
    arbiters: Tuple[KeyPair, ...]
    arbiter_threshold: int
    watchtower: KeyPair

    @classmethod
    def derive(cls, tranche_label: str, m: int = 3, k: int = 5) -> "TrancheKeySet":
        if not (2 <= m <= k <= 15):
            raise ValueError(f"invalid m-of-k: {m}-of-{k}")
        issuer = KeyPair.from_seed(f"{tranche_label}:issuer")
        arbiters = tuple(KeyPair.from_seed(f"{tranche_label}:arbiter-{i}") for i in range(k))
        watchtower = KeyPair.from_seed(f"{tranche_label}:watchtower")
        return cls(
            tranche_label=tranche_label,
            issuer=issuer,
            arbiters=arbiters,
            arbiter_threshold=m,
            watchtower=watchtower,
        )

    def roles(self) -> "VaultRoles":
        return VaultRoles(
            issuer_pub=self.issuer.pubkey_compressed,
            arbiter_pubs=tuple(a.pubkey_compressed for a in self.arbiters),
            arbiter_threshold=self.arbiter_threshold,
            watchtower_pub=self.watchtower.pubkey_compressed,
        )


@dataclass(frozen=True)
class VaultRoles:
    issuer_pub: bytes
    arbiter_pubs: Tuple[bytes, ...]
    arbiter_threshold: int
    watchtower_pub: bytes

    def __post_init__(self) -> None:
        all_pubs = [self.issuer_pub, self.watchtower_pub, *self.arbiter_pubs]
        for p in all_pubs:
            if len(p) != 33 or p[0] not in (2, 3):
                raise ValueError("all role pubkeys must be 33-byte compressed SEC keys")
        if not (2 <= self.arbiter_threshold <= len(self.arbiter_pubs) <= 15):
            raise ValueError("invalid arbiter threshold bounds")
        if len(set(p[1:] for p in all_pubs)) != len(all_pubs):
            raise ValueError("issuer, arbiters, and watchtower must be pairwise distinct")

    @property
    def m(self) -> int:
        return self.arbiter_threshold

    @property
    def k(self) -> int:
        return len(self.arbiter_pubs)

    def all_pubkeys(self) -> Tuple[bytes, ...]:
        return (self.issuer_pub, self.watchtower_pub, *self.arbiter_pubs)


def _p2wsh_m_of_k(comp_keys: Sequence[bytes], m: int) -> bytes:
    parts = [push_int(m)]
    for key in comp_keys:
        parts.append(push_bytes(key))
    parts.append(push_int(len(comp_keys)))
    parts.append(bytes([OP_CHECKMULTISIG]))
    return b"".join(parts)


@dataclass(frozen=True)
class UnvaultSpec:
    kind: Literal["arb", "iss"]
    csv_delay: int
    witness_script: bytes
    script_pubkey: bytes


@dataclass(frozen=True)
class HardenedP2wshVault:
    """Tail-factored 327-byte P2WSH bond vault (zero pubkeys on-chain at rest)."""

    tranche_id: str
    roles: VaultRoles
    funding_height: int
    expiry_height: int
    d_unvault: int
    d_arb: int
    d_wind: int
    h_arb: bytes
    h_iss: bytes
    witness_script: bytes
    script_pubkey: bytes
    u_arb: UnvaultSpec
    u_iss: UnvaultSpec

    @classmethod
    def build(
        cls,
        tranche_id: str,
        roles: VaultRoles,
        funding_height: int,
        h_arb: bytes,
        h_iss: bytes,
        d_unvault: int = DEFAULT_D_UNVAULT,
        d_arb: int = DEFAULT_D_ARB,
        d_wind: int = DEFAULT_D_WIND,
    ) -> "HardenedP2wshVault":
        if len(h_arb) != 32 or len(h_iss) != 32:
            raise ValueError("h_arb and h_iss must be 32-byte SHA256 hashes")
        if h_arb == h_iss:
            raise ValueError("h_arb and h_iss must be distinct")
        if not (0 < d_unvault <= d_arb < d_wind and d_arb <= 0xFFFF):
            raise ValueError("invalid timelock bounds")

        expiry_height = funding_height + d_wind

        # Tail-factored 327 B main witnessScript (shares I + m-of-k(A) across L1, L2, L3):
        # IF IF IF <L2: SHA256 <h_arb> EQUALVERIFY> ELSE <L3: SHA256 <h_iss> EQUALVERIFY> ENDIF ENDIF
        #   <I> CHECKSIGVERIFY <m> <A1..Ak> <k> CHECKMULTISIG
        # ELSE
        #   <expiry> CLTV DROP <I> CHECKSIG
        # ENDIF
        shared_tail = (
            push_bytes(roles.issuer_pub)
            + bytes([OP_CHECKSIGVERIFY])
            + _p2wsh_m_of_k(roles.arbiter_pubs, roles.m)
        )
        l2_prefix = bytes([OP_SHA256]) + push_bytes(h_arb) + bytes([OP_EQUALVERIFY])
        l3_prefix = bytes([OP_SHA256]) + push_bytes(h_iss) + bytes([OP_EQUALVERIFY])
        l4_body = (
            push_int(expiry_height)
            + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP])
            + push_bytes(roles.issuer_pub)
            + bytes([OP_CHECKSIG])
        )
        ws = (
            bytes([OP_IF, OP_IF, OP_IF])
            + l2_prefix
            + bytes([OP_ELSE])
            + l3_prefix
            + bytes([OP_ENDIF, OP_ENDIF])
            + shared_tail
            + bytes([OP_ELSE])
            + l4_body
            + bytes([OP_ENDIF])
        )

        # Tail-factored 251 B U_arb: IF <D_arb> CSV DROP ELSE <W> CSVFY <I> CSVFY ENDIF <m-of-k(A)>
        u_arb_ws = (
            bytes([OP_IF])
            + push_int(d_arb)
            + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP, OP_ELSE])
            + push_bytes(roles.watchtower_pub)
            + bytes([OP_CHECKSIGVERIFY])
            + push_bytes(roles.issuer_pub)
            + bytes([OP_CHECKSIGVERIFY, OP_ENDIF])
            + _p2wsh_m_of_k(roles.arbiter_pubs, roles.m)
        )
        # Tail-factored 251 B U_iss: IF <D_unvault> CSV DROP ELSE <W> CSVFY <m-of-k(A) VERIFY> ENDIF <I> CSIG
        u_iss_ws = (
            bytes([OP_IF])
            + push_int(d_unvault)
            + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP, OP_ELSE])
            + push_bytes(roles.watchtower_pub)
            + bytes([OP_CHECKSIGVERIFY])
            + _p2wsh_m_of_k(roles.arbiter_pubs, roles.m)[:-1]
            + bytes([OP_CHECKMULTISIGVERIFY, OP_ENDIF])
            + push_bytes(roles.issuer_pub)
            + bytes([OP_CHECKSIG])
        )

        return cls(
            tranche_id=tranche_id,
            roles=roles,
            funding_height=funding_height,
            expiry_height=expiry_height,
            d_unvault=d_unvault,
            d_arb=d_arb,
            d_wind=d_wind,
            h_arb=h_arb,
            h_iss=h_iss,
            witness_script=ws,
            script_pubkey=make_p2wsh_script_pubkey(ws),
            u_arb=UnvaultSpec("arb", d_arb, u_arb_ws, make_p2wsh_script_pubkey(u_arb_ws)),
            u_iss=UnvaultSpec("iss", d_unvault, u_iss_ws, make_p2wsh_script_pubkey(u_iss_ws)),
        )


@dataclass(frozen=True)
class PresignedPackage:
    """Counterparty pre-signatures exchanged at tranche creation (zero key-deletion trust)."""

    tx_stage_arb: Transaction
    tx_stage_iss: Transaction
    tx_claw_arb_partial: Transaction   # Pre-signed by I + m-of-k(A); W adds sig_W at veto
    tx_claw_iss_partial: Transaction   # Pre-signed by I + m-of-k(A); W adds sig_W at veto
    clawback_target_vault: HardenedP2wshVault
    clawback_target_keys: TrancheKeySet


def _sign_p2wsh(tx: Transaction, input_index: int, ws: bytes, amount_sats: int, key: KeyPair) -> bytes:
    digest = sighash_segwit_v0(tx, input_index, ws, amount_sats, SIGHASH_ALL)
    return ecdsa_sign_der(digest, key.seckey) + bytes([SIGHASH_ALL])


def build_l1_coop_spend(
    vault: HardenedP2wshVault,
    prevout: OutPoint,
    amount_sats: int,
    outputs: Sequence[TxOut],
    issuer_key: KeyPair,
    arbiter_keys: Sequence[KeyPair],
) -> Transaction:
    """Build L1 COOP spend (I + m-of-k(A)). Witness: [b'', sig_A1..sig_Am, sig_I, b'', b'\\x01', ws]."""
    tx = Transaction(
        version=2,
        vin=[TxIn(prevout=prevout, sequence=SEQUENCE_ENABLE_LOCKTIME)],
        vout=list(outputs),
    )
    arb_sigs = [_sign_p2wsh(tx, 0, vault.witness_script, amount_sats, k) for k in arbiter_keys]
    iss_sig = _sign_p2wsh(tx, 0, vault.witness_script, amount_sats, issuer_key)
    tx.vin[0].witness = [b"", *arb_sigs, iss_sig, b"", b"\x01", vault.witness_script]
    return tx


def build_l2_stage_spend(
    vault: HardenedP2wshVault,
    prevout: OutPoint,
    amount_sats: int,
    p_arb: bytes,
    issuer_key: KeyPair,
    arbiter_keys: Sequence[KeyPair],
    fee_sats: int = DEFAULT_PRESIGNED_FEE_SATS,
    override_outputs: Optional[Sequence[TxOut]] = None,
) -> Transaction:
    """Build L2 TxStage_arb (H(p_arb) + I + m-of-k(A) -> U_arb + P2A)."""
    vout = (
        list(override_outputs)
        if override_outputs is not None
        else [TxOut(amount_sats - fee_sats, vault.u_arb.script_pubkey), TxOut(0, P2A_SCRIPT_PUBKEY)]
    )
    tx = Transaction(
        version=2,
        vin=[TxIn(prevout=prevout, sequence=SEQUENCE_ENABLE_LOCKTIME)],
        vout=vout,
    )
    arb_sigs = [_sign_p2wsh(tx, 0, vault.witness_script, amount_sats, k) for k in arbiter_keys]
    iss_sig = _sign_p2wsh(tx, 0, vault.witness_script, amount_sats, issuer_key)
    tx.vin[0].witness = [b"", *arb_sigs, iss_sig, p_arb, b"\x01", b"\x01", b"\x01", vault.witness_script]
    return tx


def build_l3_stage_spend(
    vault: HardenedP2wshVault,
    prevout: OutPoint,
    amount_sats: int,
    p_iss: bytes,
    issuer_key: KeyPair,
    arbiter_keys: Sequence[KeyPair],
    fee_sats: int = DEFAULT_PRESIGNED_FEE_SATS,
    override_outputs: Optional[Sequence[TxOut]] = None,
) -> Transaction:
    """Build L3 TxStage_iss (H(p_iss) + I + m-of-k(A) -> U_iss + P2A)."""
    vout = (
        list(override_outputs)
        if override_outputs is not None
        else [TxOut(amount_sats - fee_sats, vault.u_iss.script_pubkey), TxOut(0, P2A_SCRIPT_PUBKEY)]
    )
    tx = Transaction(
        version=2,
        vin=[TxIn(prevout=prevout, sequence=SEQUENCE_ENABLE_LOCKTIME)],
        vout=vout,
    )
    arb_sigs = [_sign_p2wsh(tx, 0, vault.witness_script, amount_sats, k) for k in arbiter_keys]
    iss_sig = _sign_p2wsh(tx, 0, vault.witness_script, amount_sats, issuer_key)
    tx.vin[0].witness = [b"", *arb_sigs, iss_sig, p_iss, b"", b"\x01", b"\x01", vault.witness_script]
    return tx


def build_l4_winddown_spend(
    vault: HardenedP2wshVault,
    prevout: OutPoint,
    amount_sats: int,
    outputs: Sequence[TxOut],
    issuer_key: KeyPair,
    locktime: Optional[int] = None,
) -> Transaction:
    """Build L4 CLTV wind-down spend (locktime >= expiry_height + I)."""
    tx = Transaction(
        version=2,
        vin=[TxIn(prevout=prevout, sequence=SEQUENCE_ENABLE_LOCKTIME)],
        vout=list(outputs),
        locktime=vault.expiry_height if locktime is None else locktime,
    )
    iss_sig = _sign_p2wsh(tx, 0, vault.witness_script, amount_sats, issuer_key)
    tx.vin[0].witness = [iss_sig, b"", vault.witness_script]
    return tx


def build_u1_release_spend(
    unvault: UnvaultSpec,
    prevout: OutPoint,
    amount_sats: int,
    outputs: Sequence[TxOut],
    signers: Sequence[KeyPair],
    csv_sequence: Optional[int] = None,
) -> Transaction:
    """Build U1 CSV release spend from U_arb (m-of-k(A)) or U_iss (I)."""
    seq = unvault.csv_delay if csv_sequence is None else csv_sequence
    tx = Transaction(
        version=2,
        vin=[TxIn(prevout=prevout, sequence=seq)],
        vout=list(outputs),
    )
    if unvault.kind == "arb":
        arb_sigs = [_sign_p2wsh(tx, 0, unvault.witness_script, amount_sats, k) for k in signers]
        tx.vin[0].witness = [b"", *arb_sigs, b"\x01", unvault.witness_script]
    else:
        iss_sig = _sign_p2wsh(tx, 0, unvault.witness_script, amount_sats, signers[0])
        tx.vin[0].witness = [iss_sig, b"\x01", unvault.witness_script]
    return tx


def build_u2_clawback_spend(
    unvault: UnvaultSpec,
    prevout: OutPoint,
    amount_sats: int,
    target_vault_spk: bytes,
    issuer_key: KeyPair,
    arbiter_keys: Sequence[KeyPair],
    watchtower_key: Optional[KeyPair],
    fee_sats: int = DEFAULT_PRESIGNED_FEE_SATS,
    include_p2a: bool = True,
) -> Transaction:
    """Build U2 hardened clawback spend (W + I + m-of-k(A) -> FreshVault + P2A)."""
    vout = [TxOut(amount_sats - fee_sats, target_vault_spk)]
    if include_p2a:
        vout.append(TxOut(0, P2A_SCRIPT_PUBKEY))
    tx = Transaction(
        version=2,
        vin=[TxIn(prevout=prevout, sequence=SEQUENCE_ENABLE_LOCKTIME)],
        vout=vout,
    )
    arb_sigs = [_sign_p2wsh(tx, 0, unvault.witness_script, amount_sats, k) for k in arbiter_keys]
    iss_sig = _sign_p2wsh(tx, 0, unvault.witness_script, amount_sats, issuer_key)
    w_sig = (
        _sign_p2wsh(tx, 0, unvault.witness_script, amount_sats, watchtower_key)
        if watchtower_key is not None
        else b""
    )
    if unvault.kind == "arb":
        # U_arb ELSE: <W> CSVFY <I> CSVFY ENDIF <m-of-k(A)>
        tx.vin[0].witness = [b"", *arb_sigs, iss_sig, w_sig, b"", unvault.witness_script]
    else:
        # U_iss ELSE: <W> CSVFY <m-of-k(A) VERIFY> ENDIF <I> CSIG
        tx.vin[0].witness = [iss_sig, b"", *arb_sigs, w_sig, b"", unvault.witness_script]
    return tx


def finalize_watchtower_clawback(
    unvault: UnvaultSpec,
    partial_tx: Transaction,
    amount_sats: int,
    watchtower_key: KeyPair,
) -> Transaction:
    """Watchtower W adds sig_W offline of I/A to the pre-signed TxClaw."""
    tx = Transaction(
        version=partial_tx.version,
        vin=[
            TxIn(
                prevout=partial_tx.vin[0].prevout,
                script_sig=partial_tx.vin[0].script_sig,
                sequence=partial_tx.vin[0].sequence,
                witness=list(partial_tx.vin[0].witness),
            )
        ],
        vout=list(partial_tx.vout),
        locktime=partial_tx.locktime,
    )
    w_sig = _sign_p2wsh(tx, 0, unvault.witness_script, amount_sats, watchtower_key)
    # w_sig occupies witness[-3] in both U_arb and U_iss ELSE branches
    tx.vin[0].witness[-3] = w_sig
    return tx


def create_presigned_package(
    vault: HardenedP2wshVault,
    keys: TrancheKeySet,
    funding_outpoint: OutPoint,
    amount_sats: int,
    p_arb: bytes,
    p_iss: bytes,
    clawback_height: int,
    fee_sats: int = DEFAULT_PRESIGNED_FEE_SATS,
) -> PresignedPackage:
    """Create the full counterparty pre-signed staging + clawback transaction graph."""
    arb_quorum = keys.arbiters[: keys.arbiter_threshold]
    tx_stage_arb = build_l2_stage_spend(
        vault, funding_outpoint, amount_sats, p_arb, keys.issuer, arb_quorum, fee_sats=fee_sats
    )
    tx_stage_iss = build_l3_stage_spend(
        vault, funding_outpoint, amount_sats, p_iss, keys.issuer, arb_quorum, fee_sats=fee_sats
    )

    # Freshly keyed clawback destination vault (zero key reuse with original tranche!)
    fresh_keys = TrancheKeySet.derive(
        f"{vault.tranche_id}:clawback-target", m=keys.arbiter_threshold, k=len(keys.arbiters)
    )
    h_arb_fresh = sha256(f"p_arb:{vault.tranche_id}:clawback".encode())
    h_iss_fresh = sha256(f"p_iss:{vault.tranche_id}:clawback".encode())
    fresh_vault = HardenedP2wshVault.build(
        tranche_id=f"{vault.tranche_id}-clawback",
        roles=fresh_keys.roles(),
        funding_height=clawback_height,
        h_arb=h_arb_fresh,
        h_iss=h_iss_fresh,
        d_unvault=vault.d_unvault,
        d_arb=vault.d_arb,
        d_wind=vault.d_wind,
    )

    u_value = amount_sats - fee_sats
    tx_claw_arb_partial = build_u2_clawback_spend(
        vault.u_arb,
        OutPoint(tx_stage_arb.txid, 0),
        u_value,
        fresh_vault.script_pubkey,
        keys.issuer,
        arb_quorum,
        watchtower_key=None,
        fee_sats=fee_sats,
    )
    tx_claw_iss_partial = build_u2_clawback_spend(
        vault.u_iss,
        OutPoint(tx_stage_iss.txid, 0),
        u_value,
        fresh_vault.script_pubkey,
        keys.issuer,
        arb_quorum,
        watchtower_key=None,
        fee_sats=fee_sats,
    )
    return PresignedPackage(
        tx_stage_arb=tx_stage_arb,
        tx_stage_iss=tx_stage_iss,
        tx_claw_arb_partial=tx_claw_arb_partial,
        tx_claw_iss_partial=tx_claw_iss_partial,
        clawback_target_vault=fresh_vault,
        clawback_target_keys=fresh_keys,
    )


def verify_vault_commitment(
    vault: HardenedP2wshVault,
    onchain_spk: bytes,
    seen_preimage_hashes: Set[bytes],
    seen_pubkeys: Set[bytes],
    enforce_fresh_pubkeys: bool = True,
) -> Tuple[bool, str]:
    """Deterministic parser commitment check for P2WSH bond vaults."""
    expected = HardenedP2wshVault.build(
        tranche_id=vault.tranche_id,
        roles=vault.roles,
        funding_height=vault.funding_height,
        h_arb=vault.h_arb,
        h_iss=vault.h_iss,
        d_unvault=vault.d_unvault,
        d_arb=vault.d_arb,
        d_wind=vault.d_wind,
    )
    if expected.script_pubkey != onchain_spk or expected.witness_script != vault.witness_script:
        return False, "P2WSH scriptPubKey / witnessScript commitment mismatch"
    if vault.h_arb in seen_preimage_hashes or vault.h_iss in seen_preimage_hashes:
        return False, "preimage hash reuse across tranches rejected"
    if enforce_fresh_pubkeys:
        for pk in vault.roles.all_pubkeys():
            if pk in seen_pubkeys:
                return False, "cross-tranche pubkey reuse rejected (quantum at-rest hygiene violation)"
    return True, "ok"
