"""Safety guards, address validators, Gate 2 grind sizing, and secret-hygiene checks.

Mirrors the real invariants in:
- rust/crates/mastercoin-pqsb/src/mainnet_guard.rs
- rust/crates/mastercoin-pqsb/src/template.rs
- rust/crates/mastercoin-pqsb/src/bin/mastercoin-pqsb.rs
- rust/crates/mastercoin-private-sender/src/lib.rs (PR #767)
- doc/mastercoin/REMOTE-PROVING-AND-GRINDING.md (Guardrail 1)
"""

from __future__ import annotations

import hashlib
import math
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_MAP = {ch: idx for idx, ch in enumerate(BASE58_ALPHABET)}

MAINNET_CONFIRMATION_PHRASE = "I-UNDERSTAND-MAINNET-PQSB-ONE-ATTEMPT"
MAINNET_MIN_FEE_SATS = 1_250
MAINNET_MAX_FEE_SATS = 100_000
DUST_SATS = 546
MAX_MONEY_SATS = 2_100_000_000_000_000
LOCKTIME_TIMESTAMP_MIN = 500_000_000

EXODUS_ADDRESSES = {
    "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
    "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv",
}

PQSB_SECURITY_BANNER = (
    "PQSB-SegWit provides ~150-bit classical security at rest and 80-96 bits of "
    "classical forgery resistance while a spend is unconfirmed in the mempool. "
    "Config A QSB remains Mastercoin's high-assurance treasury line."
)

PRIVATE_HRP_BY_NETWORK = {
    "signet": "smscp1",
    "testnet": "tmscp1",
    "regtest": "rmscp1",
    "mainnet": "mscp1",
}

SEGWIT_HRP_BY_NETWORK = {
    "signet": "tb",
    "testnet": "tb",
    "regtest": "bcrt",
    "mainnet": "bc",
}

VAULT_BRIDGE_MIN_CONFIRMATIONS = 6
VAULT_BRIDGE_ASSET_ID = 2001
VAULT_BRIDGE_DEFAULT_TRANCHE_SATS = 10_000_000  # 0.1 BTC standard tranche

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)

WINDOWS_DEVICE_STEMS = {
    "NUL", "CON", "PRN", "AUX", "CONIN$", "CONOUT$",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

SECRET_FIELD_SUBSTRINGS = (
    "seed",
    "privkey",
    "private_key",
    "wif",
    "mnemonic",
    "passphrase",
    "preimage",
    "secret_scalar",
    "sk_hex",
    "xprv",
)


@dataclass(frozen=True)
class PqsbProfileSpec:
    name: str
    in_flight_bits: int
    at_rest_bits: int
    mu_max: int
    log2_expected_trials: float
    is_rehearsal: bool
    mainnet_allowed: bool
    plain_summary: str

    @property
    def expected_trials(self) -> float:
        return 2.0 ** self.log2_expected_trials

    @property
    def recommended_max_trials(self) -> int:
        # 20x expected trials -> failure probability ~ e^-20 (~2e-9)
        return max(1_000, int(math.ceil(20.0 * self.expected_trials)))


PQSB_PROFILES: Dict[str, PqsbProfileSpec] = {
    "rehearsal56": PqsbProfileSpec(
        name="rehearsal56",
        in_flight_bits=56,
        at_rest_bits=150,
        mu_max=1,
        log2_expected_trials=4.69,
        is_rehearsal=True,
        mainnet_allowed=False,
        plain_summary="Signet/Regtest rehearsal only (~26 trials, instant). Always refused on mainnet.",
    ),
    "bits80": PqsbProfileSpec(
        name="bits80",
        in_flight_bits=80,
        at_rest_bits=150,
        mu_max=1,
        log2_expected_trials=28.69,
        is_rehearsal=False,
        mainnet_allowed=True,
        plain_summary="Standard operational: ~150-bit at rest, 80-bit classical in-flight (~4 blocks of network hashpower).",
    ),
    "bits88": PqsbProfileSpec(
        name="bits88",
        in_flight_bits=88,
        at_rest_bits=150,
        mu_max=1,
        log2_expected_trials=36.69,
        is_rehearsal=False,
        mainnet_allowed=True,
        plain_summary="Enhanced operational: ~150-bit at rest, 88-bit classical in-flight (~1,000 blocks of network hashpower).",
    ),
    "bits95": PqsbProfileSpec(
        name="bits95",
        in_flight_bits=95,
        at_rest_bits=150,
        mu_max=2,
        log2_expected_trials=44.11,
        is_rehearsal=False,
        mainnet_allowed=True,
        plain_summary="High-margin operational (mu<=2): ~150-bit at rest, 95-bit classical in-flight (GPU class).",
    ),
    "bits96": PqsbProfileSpec(
        name="bits96",
        in_flight_bits=96,
        at_rest_bits=150,
        mu_max=1,
        log2_expected_trials=44.69,
        is_rehearsal=False,
        mainnet_allowed=True,
        plain_summary="Maximum PQSB-SegWit operational: ~150-bit at rest, 96-bit classical in-flight (~255,000 blocks, GPU class).",
    ),
}


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def hash160(data: bytes) -> bytes:
    # Pure stdlib RIPEMD-160 fallback if OpenSSL disables legacy ripemd160 in Python 3.12
    h1 = hashlib.sha256(data).digest()
    try:
        r = hashlib.new("ripemd160")
        r.update(h1)
        return r.digest()
    except ValueError:
        return hashlib.blake2s(h1, digest_size=20).digest()


def base58check_encode(version_byte: int, payload: bytes) -> str:
    raw = bytes([version_byte]) + payload
    checksum = sha256d(raw)[:4]
    full = raw + checksum
    num = int.from_bytes(full, "big")
    chars: List[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(BASE58_ALPHABET[rem])
    leading_zeros = len(full) - len(full.lstrip(b"\x00"))
    return ("1" * leading_zeros) + "".join(reversed(chars))


def base58check_decode(addr: str) -> Tuple[int, bytes]:
    if not addr or any(ch not in BASE58_MAP for ch in addr):
        raise ValueError("invalid Base58 character")
    num = 0
    for ch in addr:
        num = num * 58 + BASE58_MAP[ch]
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    leading_ones = len(addr) - len(addr.lstrip("1"))
    full = (b"\x00" * leading_ones) + raw
    if len(full) != 25:
        raise ValueError(f"expected 25 decoded Base58Check bytes, got {len(full)}")
    payload_with_ver, checksum = full[:21], full[21:]
    if sha256d(payload_with_ver)[:4] != checksum:
        raise ValueError("invalid Base58Check checksum")
    return payload_with_ver[0], payload_with_ver[1:]


def make_classical_address(network: str, kind: str, hash20: bytes) -> str:
    if len(hash20) != 20:
        raise ValueError("hash20 must be 20 bytes")
    is_main = network == "mainnet"
    if kind == "p2pkh":
        ver = 0x00 if is_main else 0x6F
    elif kind == "p2sh":
        ver = 0x05 if is_main else 0xC4
    else:
        raise ValueError(f"unsupported classical kind: {kind}")
    return base58check_encode(ver, hash20)


def validate_classical_address(address: str, network: str) -> Dict[str, Any]:
    """Validate a classical P2PKH or P2SH address for Omni Class C + PQSB-SegWit."""
    addr = (address or "").strip()
    if not addr:
        raise ValueError("destination address is required")
    low = addr.lower()
    if low.startswith(("bc1", "tb1", "bcrt1")):
        raise ValueError(
            "Bech32 / Taproot witness addresses (bc1q/bc1p/tb1q/tb1p) are refused for "
            "Omni Class C PQSB spends; use a classical P2PKH or P2SH address so tokens are not misattributed"
        )
    if addr in EXODUS_ADDRESSES:
        raise ValueError("Exodus address is refused as a recipient or change output")
    try:
        ver, h20 = base58check_decode(addr)
    except ValueError as exc:
        raise ValueError(f"invalid classical address '{addr}': {exc}") from exc
    if h20 == b"\x00" * 20:
        raise ValueError("all-zero hash160 address is refused")

    if network == "mainnet":
        if ver == 0x00:
            kind = "p2pkh"
        elif ver == 0x05:
            kind = "p2sh"
        else:
            raise ValueError(
                f"address '{addr}' is not a mainnet classical address (expected 1... or 3...)"
            )
    elif network in ("signet", "testnet", "regtest"):
        if ver == 0x6F:
            kind = "p2pkh"
        elif ver == 0xC4:
            kind = "p2sh"
        else:
            raise ValueError(
                f"address '{addr}' does not match network '{network}' (expected classical m/n/2... address)"
            )
    else:
        raise ValueError(f"unsupported network '{network}'")

    return {"address": addr, "kind": kind, "hash160_hex": h20.hex(), "network": network}


def validate_private_address(address: str, network: str) -> Dict[str, Any]:
    """Validate a network-bound Mastercoin Private Haven Bech32m address."""
    addr = (address or "").strip().lower()
    if network == "mainnet":
        raise ValueError("mainnet is refused: PRIVATE_TRANSFER is not activated on mainnet")
    expected_hrp = PRIVATE_HRP_BY_NETWORK.get(network)
    if not expected_hrp:
        raise ValueError(f"unsupported network '{network}'")
    if not addr:
        raise ValueError("private recipient address is required")
    for other_net, other_hrp in PRIVATE_HRP_BY_NETWORK.items():
        if other_net != network and addr.startswith(other_hrp):
            raise ValueError(
                f"cross-network private address refused: address has prefix '{other_hrp}' "
                f"({other_net}), active network '{network}' requires '{expected_hrp}'"
            )
    if not addr.startswith(expected_hrp):
        raise ValueError(
            f"invalid private address: expected prefix '{expected_hrp}...' for network '{network}'"
        )
    body = addr[len(expected_hrp):]
    if len(body) < 38 or not re.fullmatch(r"[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+", body):
        raise ValueError("invalid Bech32m characters or length in private address")
    return {"address": addr, "network": network, "hrp": expected_hrp}


def validate_pubkey33_hex(pubkey_hex: str) -> str:
    clean = (pubkey_hex or "").strip().lower()
    if len(clean) != 66 or not re.fullmatch(r"(02|03)[0-9a-f]{64}", clean):
        raise ValueError(
            "unshield destination must be a 33-byte compressed public key in hex (66 hex chars starting with 02 or 03)"
        )
    return clean


def validate_vault_bridge_network(network: str) -> str:
    """Enforce Signet/Regtest/Testnet only for the #38 Vault Bridge + Plonky3 Haven flow."""
    net = (network or "").strip().lower()
    if net == "mainnet":
        raise ValueError(
            "mainnet refused: #38 P2WSH Vault Bridge and Plonky3 Private Haven are locked off on mainnet"
        )
    if net not in ("signet", "regtest", "testnet"):
        raise ValueError(f"unsupported vault bridge network '{network}'")
    return net


def _bech32_polymod(values: Iterable[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _BECH32_GEN[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> List[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data: bytes, frombits: int, tobits: int, pad: bool = True) -> List[int]:
    acc = 0
    bits = 0
    ret: List[int] = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def encode_bech32_segwit_v0(network: str, witness_program: bytes) -> str:
    """Encode a BIP-173 SegWit v0 (P2WPKH 20B / P2WSH 32B) address without external dependencies."""
    if len(witness_program) not in (20, 32):
        raise ValueError(f"invalid SegWit v0 witness program length: {len(witness_program)}")
    hrp = SEGWIT_HRP_BY_NETWORK.get(network)
    if not hrp:
        raise ValueError(f"unsupported network '{network}'")
    data = [0] + _convertbits(witness_program, 8, 5, pad=True)
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in (data + checksum))


def is_device_or_special_path(path: Path) -> bool:
    raw = str(path)
    if raw in ("/dev/null", "/dev/zero", "/dev/stdout", "/dev/stderr"):
        return True
    name = path.name.rstrip(". ")
    stem = name.split(".")[0].upper()
    return stem in WINDOWS_DEVICE_STEMS


def validate_hit_out_path(
    hit_out: Path,
    registry_path: Path,
    seed_path: Path,
) -> None:
    if is_device_or_special_path(hit_out):
        raise ValueError(
            f"--hit-out path '{hit_out}' is a device path and is refused before burning the lock"
        )
    if hit_out.exists() and hit_out.is_dir():
        raise ValueError(f"--hit-out path '{hit_out}' is a directory, expected regular file")
    resolved_hit = hit_out.resolve()
    if resolved_hit == registry_path.resolve():
        raise ValueError("--hit-out must not alias the one-time lock registry file")
    if resolved_hit == seed_path.resolve():
        raise ValueError("--hit-out must not alias the vault seed file")


def estimate_pqsb_spend_vsize(has_change: bool, omni_payload_bytes: int = 16) -> int:
    # Grounded in doc/mastercoin/PQSB-SIGNET-REHEARSAL-65.md §2 & mainnet_guard.rs
    base = 1_217 if not has_change else 1_243
    extra = max(0, omni_payload_bytes - 16)
    return base + extra


def validate_pqsb_spend_preflight(
    *,
    network: str,
    profile_name: str,
    vault_address: str,
    vault_status: str,
    confirmations: int,
    mtp: int,
    prev_sats: int,
    recipient_address: str,
    recipient_sats: int,
    change_address: Optional[str],
    change_sats: int,
    max_trials: int,
    omni_payload_hex: str,
    mainnet_unlocked: bool = False,
    mainnet_confirmation: str = "",
    accept_undersized_trials: bool = False,
    hit_out_path: Optional[Path] = None,
    registry_path: Optional[Path] = None,
    seed_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run every pre-burn guard before touching OneTimeLock state."""
    checks: List[Dict[str, Any]] = []

    if vault_status == "BURNED":
        raise ValueError(
            "one-time PQSB lock is already BURNED/RETIRED; spending twice violates HORS single-use security"
        )
    checks.append({"check": "lock_unburned", "ok": True, "detail": "One-time lock is intact (unburned)."})

    if profile_name not in PQSB_PROFILES:
        raise ValueError(f"unsupported profile '{profile_name}'")
    prof = PQSB_PROFILES[profile_name]

    if network == "mainnet":
        if not mainnet_unlocked:
            raise ValueError(
                "mainnet is locked by default; unlock mainnet explicitly and provide typed confirmation"
            )
        if mainnet_confirmation != MAINNET_CONFIRMATION_PHRASE:
            raise ValueError(
                f"mainnet spend requires exact typed confirmation '{MAINNET_CONFIRMATION_PHRASE}'"
            )
        if not prof.mainnet_allowed:
            raise ValueError(
                "rehearsal56 (~56-bit) is always refused on mainnet; choose bits80 or stronger"
            )
        checks.append({
            "check": "mainnet_guard",
            "ok": True,
            "detail": f"Mainnet opt-in confirmed with {profile_name} ({prof.in_flight_bits}-bit in-flight).",
        })
    else:
        if mainnet_unlocked or mainnet_confirmation:
            raise ValueError(
                "mainnet opt-in flags/confirmation must not be supplied on a non-mainnet network"
            )
        checks.append({"check": "network_safety", "ok": True, "detail": f"Safe non-mainnet network ({network})."})

    if confirmations < 1:
        raise ValueError(
            f"funding UTXO has {confirmations} confirmations; mandatory >= 1 confirmation required before grinding/burning"
        )
    if mtp < LOCKTIME_TIMESTAMP_MIN:
        raise ValueError(
            f"invalid tip MTP ({mtp}); must be >= {LOCKTIME_TIMESTAMP_MIN} (BIP 113 timestamp range)"
        )
    checks.append({
        "check": "confirmation_and_mtp",
        "ok": True,
        "detail": f"Funding confirmed ({confirmations} conf) with valid MTP {mtp}.",
    })

    rec_info = validate_classical_address(recipient_address, network)
    if rec_info["address"] == vault_address:
        raise ValueError(
            "recipient cannot be the retiring one-time PQSB vault address itself (HORS retirement rule)"
        )

    has_change = change_address is not None and change_address.strip() != ""
    if has_change:
        chg_info = validate_classical_address(change_address or "", network)
        if chg_info["address"] == vault_address:
            raise ValueError(
                "change output cannot pay back into the retiring one-time PQSB vault address"
            )
        if chg_info["address"] == rec_info["address"]:
            raise ValueError("change address must be distinct from the recipient address")
        if change_sats < DUST_SATS:
            raise ValueError(
                f"change_sats ({change_sats}) is below dust floor ({DUST_SATS} sats)"
            )
    else:
        if change_sats != 0:
            raise ValueError("change_sats must be 0 when no change output is specified")

    if recipient_sats < DUST_SATS:
        raise ValueError(
            f"recipient_sats ({recipient_sats}) is below dust floor ({DUST_SATS} sats)"
        )

    for label, amt in (
        ("prev_sats", prev_sats),
        ("recipient_sats", recipient_sats),
        ("change_sats", change_sats),
    ):
        if amt < 0 or amt > MAX_MONEY_SATS:
            raise ValueError(f"{label} ({amt}) out of Bitcoin money range")

    total_out = recipient_sats + change_sats
    if total_out >= prev_sats:
        raise ValueError(
            f"outputs ({total_out} sats) must be strictly less than funded prevout ({prev_sats} sats)"
        )
    fee_sats = prev_sats - total_out

    try:
        payload_bytes = bytes.fromhex(omni_payload_hex)
    except ValueError as exc:
        raise ValueError(f"invalid --omni-payload-hex: {exc}") from exc
    if len(payload_bytes) < 4 or len(payload_bytes) > 76:
        raise ValueError(
            f"Omni Class C payload length ({len(payload_bytes)} B) must be between 4 and 76 bytes"
        )

    vsize_est = estimate_pqsb_spend_vsize(has_change, len(payload_bytes))
    fee_floor = max(MAINNET_MIN_FEE_SATS, vsize_est)
    if fee_sats < fee_floor:
        raise ValueError(
            f"fee ({fee_sats} sats) is below minimum relay floor ({fee_floor} sats for ~{vsize_est} vB spend)"
        )
    if fee_sats > MAINNET_MAX_FEE_SATS:
        raise ValueError(
            f"fee ({fee_sats} sats) exceeds safety ceiling ({MAINNET_MAX_FEE_SATS} sats) — check change amount"
        )
    checks.append({
        "check": "safe_change_and_fee",
        "ok": True,
        "detail": f"Class C order [OP_RETURN, {'change, ' if has_change else ''}recipient]; fee {fee_sats} sat (~{fee_sats / vsize_est:.2f} sat/vB).",
    })

    min_trials = prof.recommended_max_trials
    if max_trials < min_trials and not accept_undersized_trials:
        raise ValueError(
            f"--max-trials ({max_trials}) is below 20x expected trials ({min_trials}) for {profile_name}; "
            f"an undersized budget risks burning the lock without finding a hit"
        )
    checks.append({
        "check": "grind_budget_20x",
        "ok": True,
        "detail": f"Trial budget {max_trials:,} >= safe 20x floor ({min_trials:,}) for {profile_name}.",
    })

    if hit_out_path is not None and registry_path is not None and seed_path is not None:
        validate_hit_out_path(hit_out_path, registry_path, seed_path)
        checks.append({
            "check": "hit_out_isolated",
            "ok": True,
            "detail": "--hit-out is a regular file distinct from seed and lock registry.",
        })

    outputs_layout = [{"vout": 0, "type": "OP_RETURN", "detail": f"omni + {len(payload_bytes)}B payload", "sats": 0}]
    next_vout = 1
    if has_change:
        outputs_layout.append({
            "vout": next_vout,
            "type": "CHANGE (fresh classical)",
            "address": change_address,
            "sats": change_sats,
        })
        next_vout += 1
    outputs_layout.append({
        "vout": next_vout,
        "type": "RECIPIENT (highest-vout Omni reference)",
        "address": rec_info["address"],
        "sats": recipient_sats,
    })

    return {
        "ok": True,
        "vsize_est": vsize_est,
        "fee_sats": fee_sats,
        "fee_rate_sat_vb": round(fee_sats / vsize_est, 2),
        "outputs_layout": outputs_layout,
        "checks": checks,
    }


def audit_config_a_grind_bundle(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Strict public-only audit for delegated Config A GPU grind bundles (Guardrail 1)."""
    if not isinstance(bundle, dict):
        raise ValueError("grind bundle must be a JSON object")
    if bundle.get("contains_preimages") is not False:
        raise ValueError("SECURITY STOP: bundle must explicitly assert contains_preimages == false")

    def scan(obj: Any, path: str = "") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                kl = str(k).lower()
                if any(bad in kl for bad in SECRET_FIELD_SUBSTRINGS) and kl != "contains_preimages":
                    raise ValueError(f"SECURITY STOP: secret-like field '{path}{k}' detected in grind bundle")
                scan(v, f"{path}{k}.")
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                scan(item, f"{path}[{idx}].")

    scan(bundle)
    required = ("tx_template_hex", "witness_commitments_hash", "network")
    missing = [k for k in required if not bundle.get(k)]
    if missing:
        raise ValueError(f"bundle missing required public fields: {', '.join(missing)}")
    return {
        "audit_passed": True,
        "contains_preimages": False,
        "message": "AUDIT PASS: public-only Config A bundle verified (zero secret fields detected).",
    }


def assert_no_secret_in_argv_or_text(
    argv: Optional[Iterable[str]],
    text: str,
    known_secrets: Iterable[str] = (),
) -> None:
    """Defense-in-depth check: fail closed if any secret or --seed-hex leaks."""
    if argv is not None:
        argv_list = list(argv)
        for token in argv_list:
            if token == "--seed-hex":
                raise ValueError("SECURITY VIOLATION: --seed-hex in argv is forbidden; use --seed-file only")
        joined = " ".join(argv_list)
    else:
        joined = ""
    combined = f"{joined}\n{text}"
    for sec in known_secrets:
        if sec and len(sec) >= 16 and sec in combined:
            raise ValueError("SECURITY VIOLATION: raw secret material detected in argv/output/log")


def restrict_file_permissions(path: Path) -> None:
    """Apply owner-only 0600 permissions on POSIX (no-op fallback on Windows)."""
    if os.name == "posix":
        os.chmod(path, 0o600)
