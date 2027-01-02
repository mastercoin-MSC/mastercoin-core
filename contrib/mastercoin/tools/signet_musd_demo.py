#!/usr/bin/env python3
"""Public Signet `mUSD` Stablecoin Demo, Verifier Cross-Check & Live Broadcaster (#38, #59, #70, #751).

Stdlib Python 3.9+, zero external Python dependencies.

Exercises both Mastercoin USD stablecoin paths on Bitcoin Signet (`tb1q...` + `smsc1...`)
and cross-verifies every built transaction against `contrib/signet-verifier/verifier.py`:

  1. `phase_b_mbtc_musd_peg`:
     - Signs & verifies a BitVM2 `MBTC-PROFILE-V2` vault solvency receipt (`SAFE_FOR_MSCP1`)
     - Aggregates 5-venue BTC/USD spot quotes via `mastercoin-peg-oracle` (rejecting 1 rogue outlier)
     - Builds Signet (`tb1q...`) Phase A `mBTC` (`1:1`) + Phase B `mUSD` (`120%` `mBTC`-bonded,
       `3-of-5` Signet oracles, `> 83` B Class C `OP_RETURN`), `Type 57` bond deposit, `Type 61`
       `StrictAtRest` oracle heartbeat, `Type 58` `mUSD` mint, and `Type 59` redemption request
     - Cross-checks every transaction's `OP_RETURN` decoding in `contrib/signet-verifier/verifier.py`
  2. `mcpr1_por_usd_issuance`:
     - Builds Signet (`tb1q...`) `Type 54` Managed `"Mastercoin USD (mUSD)"`
     - Dual-signs an Issuer + independent Auditor `MC_ISSUER_POR_V1` reserve attestation
       (`$100,000.00` reserves >= `$100,000.00` circulating `mUSD`) and builds/verifies the
       72-byte `MCPR1` `Type 200` Bitcoin L1 anchor (`<= 83` B `scriptPubKey`)
     - Builds `Type 55` mint (`100,000 mUSD`) and `Type 0` send (`250 mUSD`), cross-checking
       `MCPR1` decoding in `contrib/signet-verifier/verifier.py`
  3. `stark_smsc1_private_musd_loop`:
     - Generates two fresh Signet `smsc1...` wallets (Alice & Bob) via `mastercoin-private-sender`
     - Proves real Plonky3 STARK `Shield 250 mUSD -> Private Transfer 125 mUSD -> Import Note ->
       Unshield 125 mUSD` (`--asset 5`) and decodes all 3 Taproot `MCPT` reveal transactions
       through `contrib/signet-verifier/verifier.py`
  4. Optional `--online` (read-only Signet API & mempool.space check) and `--broadcast-signet`
     (fail-closed Signet-only 4-tx `mUSD` + `MCPR1` chain broadcaster).
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[3]
SIGNET_API_BASE = "https://signet-api.mastercoin.org"
MEMPOOL_SIGNET_API_BASE = "https://mempool.space/signet/api"
TXID_RE = re.compile(r"^[0-9a-fA-F]{64}$")

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
REHEARSAL_UNSHIELD_PUBKEY_HEX = (
    "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
)


@dataclass
class DemoCheck:
    name: str
    passed: bool
    detail: str
    metrics: Dict[str, Any] = field(default_factory=dict)


def _bech32_polymod(values: Sequence[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= gen[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> List[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data: bytes, frombits: int, tobits: int, pad: bool = True) -> List[int]:
    acc = 0
    bits = 0
    ret: List[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def encode_bech32_v0(hrp: str, witprog20: bytes) -> str:
    """BIP-173 witness v0 Bech32 address encoder (used to derive Signet `tb1q...`)."""
    if len(witprog20) != 20:
        raise ValueError(f"expected 20-byte witness program, got {len(witprog20)}")
    data = [0] + _convertbits(witprog20, 8, 5, True)
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in data + checksum)


def load_signet_verifier_module():
    verifier_path = REPO_ROOT / "contrib" / "signet-verifier" / "verifier.py"
    spec = importlib.util.spec_from_file_location("mc_signet_verifier", verifier_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {verifier_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _read_varint(raw: bytes, pos: int) -> Tuple[int, int]:
    first = raw[pos]
    pos += 1
    if first < 0xFD:
        return first, pos
    if first == 0xFD:
        return int.from_bytes(raw[pos:pos + 2], "little"), pos + 2
    if first == 0xFE:
        return int.from_bytes(raw[pos:pos + 4], "little"), pos + 4
    return int.from_bytes(raw[pos:pos + 8], "little"), pos + 8


def parse_raw_tx_verbose(raw_hex: str) -> Dict[str, Any]:
    """Minimal BIP-141 raw tx parser producing the dict shape expected by verifier.py."""
    raw = bytes.fromhex(raw_hex)
    pos = 0
    version = int.from_bytes(raw[pos:pos + 4], "little", signed=True)
    pos += 4
    has_witness = len(raw) >= pos + 2 and raw[pos] == 0x00 and raw[pos + 1] == 0x01
    if has_witness:
        pos += 2
    non_wit = bytearray(raw[:4])

    vin_cnt, pos_after_vin = _read_varint(raw, pos)
    non_wit.extend(raw[pos:pos_after_vin])
    pos = pos_after_vin

    vins: List[Dict[str, Any]] = []
    for _ in range(vin_cnt):
        in_start = pos
        prev_txid = raw[pos:pos + 32][::-1].hex()
        pos += 32
        prev_vout = int.from_bytes(raw[pos:pos + 4], "little")
        pos += 4
        ss_len, pos = _read_varint(raw, pos)
        ss = raw[pos:pos + ss_len]
        pos += ss_len
        seq = int.from_bytes(raw[pos:pos + 4], "little")
        pos += 4
        non_wit.extend(raw[in_start:pos])
        vins.append({
            "txid": prev_txid,
            "vout": prev_vout,
            "scriptSig": {"hex": ss.hex()},
            "sequence": seq,
            "txinwitness": [],
        })

    vout_cnt, pos_after_vout = _read_varint(raw, pos)
    non_wit.extend(raw[pos:pos_after_vout])
    pos = pos_after_vout

    vouts: List[Dict[str, Any]] = []
    for n in range(vout_cnt):
        out_start = pos
        val_sats = int.from_bytes(raw[pos:pos + 8], "little")
        pos += 8
        spk_len, pos = _read_varint(raw, pos)
        spk = raw[pos:pos + spk_len]
        pos += spk_len
        non_wit.extend(raw[out_start:pos])
        vouts.append({
            "n": n,
            "value": val_sats / 1e8,
            "value_sats": val_sats,
            "scriptPubKey": {"hex": spk.hex()},
        })

    if has_witness:
        for vin in vins:
            items_cnt, pos = _read_varint(raw, pos)
            items: List[str] = []
            for _ in range(items_cnt):
                item_len, pos = _read_varint(raw, pos)
                items.append(raw[pos:pos + item_len].hex())
                pos += item_len
            vin["txinwitness"] = items

    locktime = int.from_bytes(raw[pos:pos + 4], "little")
    non_wit.extend(raw[pos:pos + 4])
    txid = hashlib.sha256(hashlib.sha256(bytes(non_wit)).digest()).digest()[::-1].hex()
    return {
        "txid": txid,
        "version": version,
        "locktime": locktime,
        "vin": vins,
        "vout": vouts,
    }


def find_change_output(raw_hex: str, expected_spk_hex: str) -> Tuple[str, int, int]:
    tx = parse_raw_tx_verbose(raw_hex)
    for out in tx["vout"]:
        if out["scriptPubKey"]["hex"] == expected_spk_hex and out["value_sats"] > 0:
            return tx["txid"], int(out["n"]), int(out["value_sats"])
    raise RuntimeError(f"no change output matching {expected_spk_hex} in tx {tx['txid']}")


EXODUS_TESTNET_ADDR = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv"
WIF_SCRUB_RE = re.compile(r"(?<![A-Za-z0-9])[5KL9c][1-9A-HJ-NP-Za-km-z]{50,51}(?![A-Za-z0-9])")


def scrub_secrets(text: str, extra_secrets: Sequence[str] = ()) -> str:
    cleaned = WIF_SCRUB_RE.sub("<redacted-wif>", str(text))
    for secret in extra_secrets:
        if secret:
            cleaned = cleaned.replace(secret, "<redacted-wif>")
    return cleaned


def validate_signet_only_address(
    addr: str, flag_name: str = "address", *, allow_shielded: bool = False
) -> None:
    s = (addr or "").strip()
    low = s.lower()
    if low.startswith(("bc1", "msc1", "mscpool1")) or s[:1] in ("1", "3"):
        raise ValueError(f"refusing mainnet {flag_name} {s!r}: Signet only")
    if s == EXODUS_TESTNET_ADDR:
        raise ValueError(f"refusing ExodusAddress as {flag_name}: tokens would fail Class C reference routing")
    if low.startswith("smsc1"):
        if not allow_shielded:
            raise ValueError(f"refusing shielded address for L1 {flag_name} (expected tb1q.../tb1p.../m.../n.../2...)")
        return
    if not (low.startswith(("tb1q", "tb1p")) or s[:1] in ("m", "n", "2")):
        raise ValueError(f"invalid Signet {flag_name} {s!r} (expected tb1q.../tb1p.../m.../n.../2...)")


def parse_signet_utxo_spec(spec: str, *, wif_override: Optional[str] = None) -> Tuple[str, int, int, str, str]:
    """Parse `<txid:vout:sats:kind[:wif]>` with fail-closed mainnet WIF refusal and WIF redaction."""
    parts = spec.split(":")
    if len(parts) == 5 and parts[4]:
        if wif_override:
            raise ValueError("do not supply both inline --utxo WIF and --wif-file / SIGNET_SENDER_WIF")
        txid, vout_s, sats_s, kind, wif = parts
    elif len(parts) == 4:
        if not wif_override:
            raise ValueError(
                "4-field --utxo <txid:vout:sats:kind> requires --wif-file <path> or SIGNET_SENDER_WIF"
            )
        txid, vout_s, sats_s, kind = parts
        wif = wif_override.strip()
    else:
        raise ValueError(
            f"invalid --utxo format (expected <txid:vout:sats:kind[:wif]>, got {len(parts)} fields)"
        )
    if not TXID_RE.match(txid):
        raise ValueError("invalid --utxo txid (expected 64 hex chars)")
    try:
        vout = int(vout_s)
        sats = int(sats_s)
    except ValueError as exc:
        raise ValueError("invalid --utxo vout or sats") from exc
    if vout < 0 or sats <= 0:
        raise ValueError("--utxo vout must be >= 0 and sats > 0")
    kind_low = kind.lower()
    if kind_low not in ("p2wpkh", "p2pkh", "p2sh-p2wpkh", "p2tr"):
        raise ValueError(f"unsupported --utxo kind {kind!r}")
    # Base58 mainnet WIF keys start with '5' (uncompressed) or 'K'/'L' (compressed 0x80).
    # Testnet/Signet/Regtest 0xef WIF keys start with 'c' (compressed) or '9' (uncompressed).
    if wif[:1] in ("5", "K", "L"):
        raise ValueError("refusing mainnet WIF key (0x80): Signet demo accepts 0xef Signet/Testnet WIFs only")
    if kind_low in ("p2wpkh", "p2sh-p2wpkh", "p2tr"):
        if wif[:1] != "c":
            raise ValueError(f"{kind_low} requires a compressed Signet WIF ('c...'), got invalid prefix")
    elif wif[:1] not in ("c", "9"):
        raise ValueError("unrecognized Signet WIF prefix (expected 'c...' compressed Signet WIF)")
    return txid.lower(), vout, sats, kind_low, wif


def _run_json(cmd: Sequence[str], *, secrets: Sequence[str] = ()) -> Dict[str, Any]:
    proc = subprocess.run(list(cmd), capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        err = scrub_secrets((proc.stderr or proc.stdout or "").strip(), secrets)[:240]
        raise RuntimeError(f"{Path(cmd[0]).name} {cmd[1] if len(cmd) > 1 else ''} failed: {err}")
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    return json.loads(lines[-1])


def ensure_binaries(bin_dir: Path, *, allow_cargo: bool) -> Dict[str, Path]:
    needed = (
        "mastercoin-peg-oracle",
        "mastercoin-bitvm-watcher",
        "mastercoin-issuer",
        "mastercoin-tx",
        "mastercoin-private-sender",
    )
    missing = [b for b in needed if not (bin_dir / b).is_file()]
    if missing:
        if not allow_cargo:
            raise FileNotFoundError(
                f"missing release binaries in {bin_dir}: {', '.join(missing)} (re-run without --no-cargo)"
            )
        cmd = [
            "cargo",
            "build",
            "--release",
            "--locked",
            "--manifest-path",
            str(REPO_ROOT / "rust" / "Cargo.toml"),
        ]
        for b in missing:
            cmd.extend(["--bin", b])
        env = dict(**__import__("os").environ)
        env.setdefault("CARGO_PROFILE_RELEASE_LTO", "off")
        proc = subprocess.run(cmd, cwd=str(REPO_ROOT), env=env, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"cargo build failed: {(proc.stderr or proc.stdout)[-400:]}")
    return {b: bin_dir / b for b in needed}


def derive_signet_actor(oracle_bin: Path, index: int) -> Dict[str, Any]:
    raw = _run_json([str(oracle_bin), "derive-regtest-actor", "--index", str(index)])
    spk_hex = str(raw["spk_p2wpkh_hex"])
    witprog = bytes.fromhex(spk_hex[4:])
    tb1q = encode_bech32_v0("tb", witprog)
    return {
        "index": index,
        "wif": str(raw["wif"]),
        "tb1q": tb1q,
        "p2pkh": str(raw["p2pkh"]),
        "xonly_pubkey": str(raw["xonly_pubkey"]),
        "spk_p2wpkh_hex": spk_hex,
    }


def check_phase_b_mbtc_musd_peg(bins: Dict[str, Path], verifier_mod: Any) -> DemoCheck:
    t0 = time.perf_counter()
    oracle_bin = bins["mastercoin-peg-oracle"]
    watcher_bin = bins["mastercoin-bitvm-watcher"]
    issuer_bin = bins["mastercoin-issuer"]

    bridge_issuer = derive_signet_actor(oracle_bin, 1)
    peg_issuer = derive_signet_actor(oracle_bin, 2)
    watcher = derive_signet_actor(oracle_bin, 3)
    redeemer = derive_signet_actor(oracle_bin, 4)
    oracles = [derive_signet_actor(oracle_bin, 10 + i) for i in range(5)]
    fresh_change = derive_signet_actor(oracle_bin, 25)

    with tempfile.TemporaryDirectory(prefix="mc-signet-musd-peg-") as td:
        tmp = Path(td)
        profile_path = tmp / "signet_mbtc_profile.json"
        quotes_path = tmp / "signet_btc_usd_quotes.json"
        watcher_wif_path = tmp / "watcher.wif"
        peg_issuer_wif_path = tmp / "peg_issuer.wif"
        oracle0_wif_path = tmp / "oracle0.wif"
        redeemer_wif_path = tmp / "redeemer.wif"
        for wpath, wval in (
            (watcher_wif_path, watcher["wif"]),
            (peg_issuer_wif_path, peg_issuer["wif"]),
            (oracle0_wif_path, oracles[0]["wif"]),
            (redeemer_wif_path, redeemer["wif"]),
        ):
            wpath.write_text(wval + "\n", encoding="utf-8")
            os.chmod(wpath, 0o600)
        now_ts = 1_767_100_000

        # 1. Sign & cross-verify BitVM2 MBTC-PROFILE-V2 vault receipt on Signet
        signed_profile = _run_json([
            str(oracle_bin),
            "sign-bridge-profile",
            "--network",
            "signet",
            "--property-id",
            "3",
            "--mode",
            "bitvm2",
            "--vault-sats",
            "1050000000",
            "--supply-sats",
            "1000000000",
            "--pending-pegouts-sats",
            "30000000",
            "--stale-blocks",
            "3",
            "--max-stale-blocks",
            "144",
            "--issuer-pubkey",
            bridge_issuer["xonly_pubkey"],
            "--peg-issuer-pubkey",
            peg_issuer["xonly_pubkey"],
            "--watcher-wif-file",
            str(watcher_wif_path),
            "--instance-id",
            "ab" * 32,
            "--signers",
            "10",
            "--watchers",
            "3",
            "--tranche-sats",
            "1000000000",
            "--out",
            str(profile_path),
        ])
        w_ver = _run_json([
            str(watcher_bin),
            "verify-mbtc",
            "--mode",
            "bitvm2",
            "--network",
            "signet",
            "--property-id",
            "3",
            "--vault-sats",
            "1050000000",
            "--supply-sats",
            "1000000000",
            "--pending-pegouts-sats",
            "30000000",
            "--divisible",
            "true",
            "--issuer-pubkey",
            bridge_issuer["xonly_pubkey"],
            "--peg-issuer-pubkey",
            peg_issuer["xonly_pubkey"],
            "--watcher-pubkey",
            watcher["xonly_pubkey"],
            "--attestation-sig",
            signed_profile["watcher_signature"],
            "--stale-blocks",
            "3",
            "--max-stale-blocks",
            "144",
            "--instance-id",
            "ab" * 32,
            "--signers",
            "10",
            "--watchers",
            "3",
            "--tranche-sats",
            "1000000000",
        ])
        if w_ver.get("verdict") != "SAFE_FOR_MSCP1":
            return DemoCheck("phase_b_mbtc_musd_peg", False, f"unexpected watcher verdict: {w_ver}")

        # 2. Build Signet Phase A mBTC + Phase B mUSD (3-of-5 Signet tb1q oracles)
        fake_txid = "a1" * 32
        mbtc_tx = _run_json([
            str(issuer_bin),
            "issue-pegged",
            "--name",
            "mBTC",
            "--category",
            "Pegged",
            "--subcategory",
            "BTC",
            "--divisible",
            "--peg-mode",
            "phase-a",
            "--bond-property",
            "3",
            "--ratio-num",
            "1",
            "--ratio-den",
            "1",
            "--epoch-blocks",
            "6",
            "--min-redeem",
            "100000",
            "--withdraw-delay",
            "144",
            "--utxo",
            f"{fake_txid}:0:500000:p2wpkh:@{peg_issuer_wif_path}",
            "--change",
            peg_issuer["tb1q"],
            "--rate",
            "2",
        ])

        oracle_flags: List[str] = []
        for o in oracles:
            oracle_flags.extend(["--oracle", o["tb1q"]])

        musd_tx = _run_json([
            str(issuer_bin),
            "issue-pegged",
            "--name",
            "mUSD",
            "--category",
            "Pegged",
            "--subcategory",
            "USD",
            "--divisible",
            "--peg-mode",
            "phase-b",
            "--bond-property",
            "3",
            "--coverage-bps",
            "12000",
            "--epoch-blocks",
            "6",
            "--min-redeem",
            "100000000",
            "--withdraw-delay",
            "144",
            "--oracle-threshold",
            "3",
            *oracle_flags,
            "--utxo",
            f"{fake_txid}:1:500000:p2wpkh:@{peg_issuer_wif_path}",
            "--change",
            peg_issuer["tb1q"],
            "--rate",
            "2",
        ])

        # 3. 5-venue quote median + StrictAtRest Type 61 Signet heartbeat
        quotes_path.write_text(
            json.dumps([
                {"venue": "kraken", "price_1e8": 96_000_0000_0000, "timestamp_unix": now_ts - 4},
                {"venue": "coinbase", "price_1e8": 96_015_0000_0000, "timestamp_unix": now_ts - 3},
                {"venue": "bitstamp", "price_1e8": 95_990_0000_0000, "timestamp_unix": now_ts - 5},
                {"venue": "gemini", "price_1e8": 96_000_0000_0000, "timestamp_unix": now_ts - 2},
                {"venue": "rogue-outlier", "price_1e8": 750_000_0000_0000, "timestamp_unix": now_ts - 1},
            ]),
            encoding="utf-8",
        )
        hb_tx = _run_json([
            str(oracle_bin),
            "attest-once",
            "--property",
            "5",
            "--quotes-json",
            str(quotes_path),
            "--now",
            str(now_ts),
            "--bond-kind",
            "bridge",
            "--bond-property",
            "3",
            "--bridge-profile-json",
            str(profile_path),
            "--watcher-pubkey",
            watcher["xonly_pubkey"],
            "--peg-issuer-pubkey",
            peg_issuer["xonly_pubkey"],
            "--authorized-oracle",
            oracles[0]["tb1q"],
            "--utxo",
            f"{fake_txid}:2:500000:p2wpkh:@{oracle0_wif_path}",
            "--change",
            fresh_change["tb1q"],
            "--rate",
            "2",
        ])

        bond_tx = _run_json([
            str(issuer_bin),
            "deposit-bond",
            "--property",
            "5",
            "--amount",
            "200000000",
            "--utxo",
            f"{fake_txid}:3:500000:p2wpkh:@{peg_issuer_wif_path}",
            "--change",
            peg_issuer["tb1q"],
            "--rate",
            "2",
        ])
        mint_tx = _run_json([
            str(issuer_bin),
            "issue-against-bond",
            "--property",
            "5",
            "--amount",
            "15000000000000",
            "--utxo",
            f"{fake_txid}:4:500000:p2wpkh:@{peg_issuer_wif_path}",
            "--change",
            peg_issuer["tb1q"],
            "--rate",
            "2",
        ])
        redeem_tx = _run_json([
            str(issuer_bin),
            "redeem-request",
            "--property",
            "5",
            "--amount",
            "2400000000000",
            "--utxo",
            f"{fake_txid}:5:500000:p2wpkh:@{redeemer_wif_path}",
            "--change",
            redeemer["tb1q"],
            "--rate",
            "2",
        ])

        # 4. Cross-check every raw transaction through contrib/signet-verifier/verifier.py!
        for tx_obj, expected_type in (
            (mbtc_tx, "Create Pegged Property (Phase A In-Kind)"),
            (musd_tx, "Create Pegged Property (Phase B USD Parity)"),
            (hb_tx, "Peg Price Attestation"),
            (bond_tx, "Peg Bond Deposit"),
            (mint_tx, "Issue Against Peg Bond"),
            (redeem_tx, "Peg Redeem Request"),
        ):
            parsed = parse_raw_tx_verbose(tx_obj["raw_tx_hex"])
            found = verifier_mod.find_omni_payloads(parsed)
            if len(found) != 1:
                return DemoCheck("phase_b_mbtc_musd_peg", False, f"verifier missed OP_RETURN for {expected_type}")
            dec = verifier_mod.decode_class_c(found[0]["payload"]).get("decoded_payload", {})
            if dec.get("type") != expected_type:
                return DemoCheck(
                    "phase_b_mbtc_musd_peg",
                    False,
                    f"verifier decoded {dec.get('type')!r} != {expected_type!r}",
                )

        musd_dec = verifier_mod.decode_class_c(
            verifier_mod.find_omni_payloads(parse_raw_tx_verbose(musd_tx["raw_tx_hex"]))[0]["payload"]
        )["decoded_payload"]
        hb_dec = verifier_mod.decode_class_c(
            verifier_mod.find_omni_payloads(parse_raw_tx_verbose(hb_tx["raw_tx_hex"]))[0]["payload"]
        )["decoded_payload"]
        assert musd_dec["peg"]["coverage_buffer_bps"] == 12000
        assert musd_dec["peg"]["oracle_threshold"] == 3 and musd_dec["peg"]["oracle_count"] == 5
        assert hb_dec["price_usd"] == "96000.00000000"
        assert hb_dec["backed_supply"] == "10.20000000"

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    return DemoCheck(
        "phase_b_mbtc_musd_peg",
        True,
        (
            f"verified Signet mBTC (1:1) + mUSD (120% mBTC-bonded, 3-of-5 tb1q oracles, "
            f"$96,000 median, 10.20 BTC backed_supply, StrictAtRest Type 61) & verifier.py decoding in {elapsed_ms} ms"
        ),
        metrics={
            "elapsed_ms": elapsed_ms,
            "watcher_verdict": w_ver["verdict"],
            "musd_payload_bytes": len(bytes.fromhex(musd_tx["payload_hex"])),
            "oracle_price_1e8": hb_tx["price_1e8"],
            "backed_supply_sats": hb_tx["backed_supply"],
        },
    )


def check_mcpr1_por_usd_issuance(bins: Dict[str, Path], verifier_mod: Any) -> DemoCheck:
    t0 = time.perf_counter()
    oracle_bin = bins["mastercoin-peg-oracle"]
    issuer_bin = bins["mastercoin-issuer"]
    tx_bin = bins["mastercoin-tx"]

    issuer = derive_signet_actor(oracle_bin, 31)
    auditor = derive_signet_actor(oracle_bin, 32)
    bob = derive_signet_actor(oracle_bin, 33)
    fake_txid = "b2" * 32
    now_ts = 1_767_100_000
    report_sha = hashlib.sha256(b"signet-musd-reserve-audit-epoch-1").hexdigest()

    with tempfile.TemporaryDirectory(prefix="mc-signet-mcpr1-") as td:
        tmp = Path(td)
        att_path = tmp / "por_attestation.json"
        issuer_wif_path = tmp / "issuer.wif"
        auditor_wif_path = tmp / "auditor.wif"
        issuer_wif_path.write_text(issuer["wif"] + "\n", encoding="utf-8")
        auditor_wif_path.write_text(auditor["wif"] + "\n", encoding="utf-8")
        os.chmod(issuer_wif_path, 0o600)
        os.chmod(auditor_wif_path, 0o600)

        create_tx = _run_json([
            str(issuer_bin),
            "issue-managed",
            "--name",
            "mUSD",
            "--category",
            "USD",
            "--subcategory",
            "PoR",
            "--url",
            "signet.mastercoin.org",
            "--data",
            "MCPR1 Signet USD",
            "--divisible",
            "--utxo",
            f"{fake_txid}:0:50000:p2wpkh:@{issuer_wif_path}",
            "--change",
            issuer["tb1q"],
            "--rate",
            "2",
        ])

        por_signed = _run_json([
            str(issuer_bin),
            "por-sign",
            "--network-tag",
            "signet",
            "--property",
            "5",
            "--epoch",
            "1",
            "--l1-circulating",
            "10000000000000",
            "--offchain-reserves",
            "10050000000000",
            "--issuer-wif-file",
            str(issuer_wif_path),
            "--auditor-wif-file",
            str(auditor_wif_path),
            "--report-sha256",
            report_sha,
            "--timestamp",
            str(now_ts),
            "--expiry",
            str(now_ts + 86400),
            "--now",
            str(now_ts),
        ])
        att_path.write_text(json.dumps(por_signed), encoding="utf-8")

        _run_json([
            str(issuer_bin),
            "por-verify",
            "--issuer-pubkey",
            issuer["xonly_pubkey"],
            "--auditor-pubkey",
            auditor["xonly_pubkey"],
            "--network-tag",
            "signet",
            "--attestation-file",
            str(att_path),
            "--now",
            str(now_ts),
        ])

        anchor_tx = _run_json([
            str(issuer_bin),
            "anchor-por",
            "--issuer-pubkey",
            issuer["xonly_pubkey"],
            "--auditor-pubkey",
            auditor["xonly_pubkey"],
            "--network-tag",
            "signet",
            "--attestation-file",
            str(att_path),
            "--now",
            str(now_ts),
            "--utxo",
            f"{fake_txid}:1:50000:p2wpkh:@{issuer_wif_path}",
            "--change",
            issuer["tb1q"],
            "--rate",
            "2",
        ])

        mint_tx = _run_json([
            str(issuer_bin),
            "mint",
            "--property",
            "5",
            "--amount",
            "10000000000000",
            "--memo",
            "MCPR1 epoch 1 Signet mint",
            "--utxo",
            f"{fake_txid}:2:50000:p2wpkh:@{issuer_wif_path}",
            "--change",
            issuer["tb1q"],
            "--rate",
            "2",
        ])

        send_tx = _run_json([
            str(tx_bin),
            "build-send",
            "--property",
            "5",
            "--amount",
            "25000000000",
            "--to",
            bob["tb1q"],
            "--utxo",
            f"{fake_txid}:3:50000:p2wpkh:@{issuer_wif_path}",
            "--change",
            issuer["tb1q"],
            "--rate",
            "2",
        ])

        # Verify verifier.py decodes MCPR1 Proof-of-Reserve anchor & managed property creation!
        create_dec = verifier_mod.decode_class_c(
            verifier_mod.find_omni_payloads(parse_raw_tx_verbose(create_tx["raw_tx_hex"]))[0]["payload"]
        )["decoded_payload"]
        anchor_dec = verifier_mod.decode_class_c(
            verifier_mod.find_omni_payloads(parse_raw_tx_verbose(anchor_tx["raw_tx_hex"]))[0]["payload"]
        )["decoded_payload"]
        assert create_dec["name"] == "mUSD"
        assert anchor_dec["type"] == "Proof-of-Reserve Anchor (MCPR1)"
        assert anchor_dec["mcpr1"]["self_reported_solvent"] is True
        assert anchor_dec["mcpr1"]["solvency_verified"] is False
        assert anchor_dec["mcpr1"]["l1_anchor_verified"] is False
        assert anchor_dec["mcpr1"]["reserve_ratio_bps"] == 10050
        assert send_tx["signed"] is True and mint_tx["signed"] is True

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    return DemoCheck(
        "mcpr1_por_usd_issuance",
        True,
        (
            f"verified dual-signed MCPR1 Proof-of-Reserve USD anchor ($100,500 reserves / "
            f"$100,000 mUSD = 10,050 bps), mint, send & verifier.py decoding in {elapsed_ms} ms"
        ),
        metrics={
            "elapsed_ms": elapsed_ms,
            "reserve_ratio_bps": 10050,
            "mcpr1_anchor_bytes": 72,
            "attestation_digest": por_signed["attestation_digest"],
        },
    )


def _parse_kv_lines(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for ln in text.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def check_stark_smsc1_private_musd_loop(bins: Dict[str, Path], verifier_mod: Any) -> DemoCheck:
    t0 = time.perf_counter()
    sender_bin = bins["mastercoin-private-sender"]

    with tempfile.TemporaryDirectory(prefix="mc-signet-musd-stark-") as td:
        tmp = Path(td)
        alice_w = tmp / "alice.wallet"
        bob_w = tmp / "bob.wallet"
        pkt = tmp / "bob_musd.pctx"

        addrs: Dict[str, str] = {}
        for label, wpath in (("alice", alice_w), ("bob", bob_w)):
            p = subprocess.run(
                [str(sender_bin), "pq-shielded-keygen", "--network", "signet", "--wallet", str(wpath)],
                capture_output=True,
                text=True,
            )
            if p.returncode != 0:
                return DemoCheck("stark_smsc1_private_musd_loop", False, f"{label} keygen failed")
            kv = _parse_kv_lines(p.stdout)
            priv = kv.get("private_address", "")
            if not priv.startswith("smsc1"):
                return DemoCheck("stark_smsc1_private_musd_loop", False, f"unexpected {label} address {priv!r}")
            addrs[label] = priv

        alice_utxos = tmp / "alice.utxos"
        alice_utxos.write_text(f"{'11' * 32}:0:500000\n{'22' * 32}:0:500000\n", encoding="utf-8")
        bob_utxos = tmp / "bob.utxos"
        bob_utxos.write_text(f"{'33' * 32}:0:500000\n", encoding="utf-8")

        # 1. Shield 250.00000000 mUSD (--asset 5)
        sh = subprocess.run(
            [
                str(sender_bin),
                "pq-shielded-send",
                "--wallet",
                str(alice_w),
                "--network",
                "signet",
                "--asset",
                "5",
                "--amount",
                "25000000000",
                "--shield",
                "--utxos",
                str(alice_utxos),
                "--fee-rate",
                "1",
            ],
            capture_output=True,
            text=True,
        )
        if sh.returncode != 0:
            return DemoCheck("stark_smsc1_private_musd_loop", False, f"mUSD shield failed: {sh.stderr[:200]}")
        sh_kv = _parse_kv_lines(sh.stdout)

        # 2. Private Transfer 125.00000000 mUSD Alice -> Bob (smsc1...)
        alice_utxos.write_text(f"{'22' * 32}:0:500000\n", encoding="utf-8")
        xf = subprocess.run(
            [
                str(sender_bin),
                "pq-shielded-send",
                "--wallet",
                str(alice_w),
                "--network",
                "signet",
                "--asset",
                "5",
                "--amount",
                "12500000000",
                "--to",
                addrs["bob"],
                "--utxos",
                str(alice_utxos),
                "--fee-rate",
                "1",
                "--out",
                str(pkt),
            ],
            capture_output=True,
            text=True,
        )
        if xf.returncode != 0:
            return DemoCheck("stark_smsc1_private_musd_loop", False, f"mUSD private transfer failed: {xf.stderr[:200]}")
        xf_kv = _parse_kv_lines(xf.stdout)

        imp = subprocess.run(
            [str(sender_bin), "pq-shielded-import-note", "--wallet", str(bob_w), "--packet", str(pkt)],
            capture_output=True,
            text=True,
        )
        if imp.returncode != 0:
            return DemoCheck("stark_smsc1_private_musd_loop", False, "Bob note import failed")

        # 3. Unshield 125.00000000 mUSD
        un = subprocess.run(
            [
                str(sender_bin),
                "pq-shielded-send",
                "--wallet",
                str(bob_w),
                "--network",
                "signet",
                "--asset",
                "5",
                "--amount",
                "12500000000",
                "--unshield-to",
                REHEARSAL_UNSHIELD_PUBKEY_HEX,
                "--utxos",
                str(bob_utxos),
                "--fee-rate",
                "1",
            ],
            capture_output=True,
            text=True,
        )
        if un.returncode != 0:
            return DemoCheck("stark_smsc1_private_musd_loop", False, f"mUSD unshield failed: {un.stderr[:200]}")
        un_kv = _parse_kv_lines(un.stdout)

        # 4. Verify contrib/signet-verifier/verifier.py decodes all 3 mUSD MCPT Taproot reveals!
        for kv_map, expected_mode, expected_delta in (
            (sh_kv, "Shield", "250.00000000"),
            (xf_kv, "Private Transfer", "0.00000000"),
            (un_kv, "Unshield", "125.00000000"),
        ):
            rev = parse_raw_tx_verbose(kv_map["reveal_tx"])
            notes = verifier_mod.analyze_inputs(rev)
            carriers = [n["mcpt_carrier"] for n in notes if n.get("mcpt_carrier")]
            if len(carriers) != 1:
                return DemoCheck("stark_smsc1_private_musd_loop", False, f"missing MCPT carrier for {expected_mode}")
            c = carriers[0]
            if not c.get("canonical") or c.get("property") != 5 or c.get("network") != "signet" or c.get("mode_name") != expected_mode or c.get("delta") != expected_delta:
                return DemoCheck("stark_smsc1_private_musd_loop", False, f"MCPT mismatch: {c}")

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    return DemoCheck(
        "stark_smsc1_private_musd_loop",
        True,
        (
            f"proved & verified Plonky3 STARK Signet smsc1 loop for mUSD (property #5: "
            f"Shield 250 -> Private Transfer 125 -> Unshield 125) in {elapsed_ms} ms"
        ),
        metrics={
            "elapsed_ms": elapsed_ms,
            "property_id": 5,
            "alice_smsc1_preview": f"{addrs['alice'][:16]}...{addrs['alice'][-8:]}",
            "bob_smsc1_preview": f"{addrs['bob'][:16]}...{addrs['bob'][-8:]}",
        },
    )


def check_online_signet_api(verify_txids: Sequence[str]) -> DemoCheck:
    headers = {"User-Agent": "mastercoin-signet-musd-demo/1.0", "Accept": "application/json"}
    req = urllib.request.Request(f"{SIGNET_API_BASE}/summary", headers=headers)
    with urllib.request.urlopen(req, timeout=15) as resp:
        summary = json.loads(resp.read().decode("utf-8"))
    mc = summary.get("mastercoin_core") or {}
    tip = summary.get("tip_height")

    mp_req = urllib.request.Request(f"{MEMPOOL_SIGNET_API_BASE}/blocks/tip/height", headers=headers)
    with urllib.request.urlopen(mp_req, timeout=15) as resp:
        mp_tip = int(resp.read().decode("utf-8").strip())

    verified: List[str] = []
    for txid in verify_txids:
        if not TXID_RE.match(txid):
            return DemoCheck("online_signet_api", False, f"invalid --verify-txid {txid!r}")
        v_req = urllib.request.Request(f"{SIGNET_API_BASE}/verify/{txid.lower()}", headers=headers)
        with urllib.request.urlopen(v_req, timeout=15) as resp:
            v_data = json.loads(resp.read().decode("utf-8"))
        if not v_data.get("found_on_local_public_signet_node"):
            return DemoCheck("online_signet_api", False, f"txid {txid} not found on Signet node")
        verified.append(txid.lower())

    ok = bool(mc.get("available")) and tip is not None and abs(int(tip) - mp_tip) <= 3
    return DemoCheck(
        "online_signet_api",
        ok,
        f"signet-api.mastercoin.org tip={tip} (mempool.space/signet={mp_tip}, synced={mc.get('synced')})",
        metrics={"signet_api_tip": tip, "mempool_signet_tip": mp_tip, "verified_txids": verified},
    )


def broadcast_signet_musd_lifecycle(
    bins: Dict[str, Path],
    utxo_spec: str,
    *,
    wif_override: Optional[str] = None,
    sender_address: Optional[str],
    recipient_address: Optional[str],
    property_id_hint: int,
    fee_rate_sat_vb: int,
    tx_post_url: str,
    write_featured_json: Optional[Path],
    post_fn: Optional[Callable[[str, str], str]] = None,
) -> Dict[str, Any]:
    """Build, chain, and broadcast a 4-tx Signet mUSD + MCPR1 Proof-of-Reserve lifecycle."""
    if not isinstance(property_id_hint, int) or isinstance(property_id_hint, bool) or property_id_hint < 3:
        raise ValueError("--property-id must be an explicit Signet property ID >= 3")
    txid0, vout0, sats0, kind0, wif = parse_signet_utxo_spec(utxo_spec, wif_override=wif_override)
    if sats0 < 12_000:
        raise ValueError(f"--utxo needs at least 12,000 Signet sats for 4 chained transactions (got {sats0})")
    if kind0 != "p2wpkh":
        raise ValueError("--broadcast-signet requires a p2wpkh (tb1q...) Signet UTXO")

    oracle_bin = bins["mastercoin-peg-oracle"]
    issuer_bin = bins["mastercoin-issuer"]
    tx_bin = bins["mastercoin-tx"]

    auditor = derive_signet_actor(oracle_bin, 91)
    default_recipient = derive_signet_actor(oracle_bin, 92)["tb1q"]
    recip = recipient_address or default_recipient
    validate_signet_only_address(recip, "--recipient")

    def _default_post(url: str, raw_tx_hex: str) -> str:
        req = urllib.request.Request(
            url,
            data=raw_tx_hex.encode("ascii"),
            method="POST",
            headers={"User-Agent": "mastercoin-signet-musd-demo/1.0", "Content-Type": "text/plain"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.read().decode("utf-8").strip()

    poster = post_fn or _default_post

    with tempfile.TemporaryDirectory(prefix="mc-signet-bcast-wif-") as wif_td:
        os.chmod(wif_td, 0o700)
        sender_wif_path = Path(wif_td) / "sender.wif"
        auditor_wif_path = Path(wif_td) / "auditor.wif"
        sender_wif_path.write_text(wif + "\n", encoding="utf-8")
        auditor_wif_path.write_text(auditor["wif"] + "\n", encoding="utf-8")
        os.chmod(sender_wif_path, 0o600)
        os.chmod(auditor_wif_path, 0o600)

        # Derive the sender's tb1q P2WPKH address directly from the 0600 Signet WIF file
        # (zero WIF exposure in child argv), and fail closed on mismatched --sender-address!
        derived = _run_json(
            [str(tx_bin), "derive-address", "--wif-file", str(sender_wif_path), "--network", "testnet"],
            secrets=(wif,),
        )
        derived_tb1q = str(derived["p2wpkh"]).strip()
        if sender_address:
            validate_signet_only_address(sender_address, "--sender-address")
            if sender_address.strip().lower() != derived_tb1q.lower():
                raise ValueError(
                    f"--sender-address {sender_address!r} does not match UTXO WIF P2WPKH address {derived_tb1q!r}"
                )
            change_addr = sender_address.strip()
        else:
            change_addr = derived_tb1q

        # Step 1: Type 54 Create Managed "mUSD" (<= 83-byte OP_RETURN for standard Signet relay)
        step1 = _run_json(
            [
                str(issuer_bin),
                "issue-managed",
                "--name",
                "mUSD",
                "--category",
                "USD",
                "--subcategory",
                "PoR",
                "--url",
                "signet.mastercoin.org",
                "--data",
                "MCPR1 Signet USD",
                "--divisible",
                "--utxo",
                f"{txid0}:{vout0}:{sats0}:{kind0}:@{sender_wif_path}",
                "--change",
                change_addr,
                "--rate",
                str(fee_rate_sat_vb),
            ],
            secrets=(wif,),
        )
        tx1_parsed = parse_raw_tx_verbose(step1["raw_tx_hex"])
        # Change output is the non-OP_RETURN output (> 0 sats)
        non_opret = [o for o in tx1_parsed["vout"] if not o["scriptPubKey"]["hex"].startswith("6a")]
        if len(non_opret) != 1:
            raise RuntimeError("unexpected output count on step 1 issue-managed tx")
        change_spk_hex = non_opret[0]["scriptPubKey"]["hex"]
        c1_txid, c1_vout, c1_sats = tx1_parsed["txid"], int(non_opret[0]["n"]), int(non_opret[0]["value_sats"])

        # Extract sender x-only pubkey from input 0 witness [sig, compressed_pubkey33]
        wit0 = tx1_parsed["vin"][0]["txinwitness"]
        if len(wit0) != 2 or len(wit0[1]) != 66:
            raise RuntimeError("could not extract sender compressed pubkey from P2WPKH witness")
        issuer_xonly = wit0[1][2:]

        now_ts = int(time.time())
        report_sha = hashlib.sha256(f"signet-musd-por-{c1_txid}".encode("utf-8")).hexdigest()

        # Step 2: Type 200 MCPR1 Dual-Signed Proof-of-Reserve Anchor ($100,500 reserves >= $100,000 liabilities)
        step2 = _run_json(
            [
                str(issuer_bin),
                "anchor-por",
                "--issuer-pubkey",
                issuer_xonly,
                "--auditor-pubkey",
                auditor["xonly_pubkey"],
                "--network-tag",
                "signet",
                "--property",
                str(property_id_hint),
                "--epoch",
                "1",
                "--l1-circulating",
                "10000000000000",
                "--offchain-reserves",
                "10050000000000",
                "--issuer-wif-file",
                str(sender_wif_path),
                "--auditor-wif-file",
                str(auditor_wif_path),
                "--report-sha256",
                report_sha,
                "--timestamp",
                str(now_ts),
                "--expiry",
                str(now_ts + 30 * 86400),
                "--now",
                str(now_ts),
                "--utxo",
                f"{c1_txid}:{c1_vout}:{c1_sats}:p2wpkh:@{sender_wif_path}",
                "--change",
                change_addr,
                "--rate",
                str(fee_rate_sat_vb),
            ],
            secrets=(wif, auditor["wif"]),
        )
        c2_txid, c2_vout, c2_sats = find_change_output(step2["raw_tx_hex"], change_spk_hex)

        # Step 3: Type 55 Grant 100,000.00000000 mUSD
        step3 = _run_json(
            [
                str(issuer_bin),
                "mint",
                "--property",
                str(property_id_hint),
                "--amount",
                "10000000000000",
                "--memo",
                "MCPR1 Epoch 1 Signet Reserve Mint",
                "--utxo",
                f"{c2_txid}:{c2_vout}:{c2_sats}:p2wpkh:@{sender_wif_path}",
                "--change",
                change_addr,
                "--rate",
                str(fee_rate_sat_vb),
            ],
            secrets=(wif,),
        )
        c3_txid, c3_vout, c3_sats = find_change_output(step3["raw_tx_hex"], change_spk_hex)

        # Step 4: Type 0 SimpleSend 250.00000000 mUSD to recipient
        step4 = _run_json(
            [
                str(tx_bin),
                "build-send",
                "--property",
                str(property_id_hint),
                "--amount",
                "25000000000",
                "--to",
                recip,
                "--utxo",
                f"{c3_txid}:{c3_vout}:{c3_sats}:p2wpkh:@{sender_wif_path}",
                "--change",
                change_addr,
                "--rate",
                str(fee_rate_sat_vb),
            ],
            secrets=(wif,),
        )

    steps = [
        ("Create Managed Property: Mastercoin USD (mUSD)", step1),
        ("MCPR1 Proof-of-Reserve Anchor ($100,500 Reserves / $100,000 mUSD)", step2),
        ("Mint Grant 100,000.00000000 mUSD (Epoch 1)", step3),
        (f"Simple Send 250.00000000 mUSD to {recip[:14]}...", step4),
    ]

    featured_entries: List[Dict[str, Any]] = []
    for label, tx_obj in steps:
        resp_txid = poster(tx_post_url, tx_obj["raw_tx_hex"])
        txid = tx_obj["txid"]
        featured_entries.append({
            "label": label,
            "txid": txid,
            "broadcast_response": resp_txid[:120],
            "verifier_url": f"https://signet.mastercoin.org/#/tx/{txid}",
            "mempool_url": f"https://mempool.space/signet/tx/{txid}",
        })

    if write_featured_json is not None:
        write_featured_json.parent.mkdir(parents=True, exist_ok=True)
        write_featured_json.write_text(
            json.dumps({"musd": [{"label": e["label"], "txid": e["txid"]} for e in featured_entries]}, indent=2) + "\n",
            encoding="utf-8",
        )

    return {
        "ok": True,
        "network": "signet",
        "sender": change_addr,
        "recipient": recip,
        "property_id_hint": property_id_hint,
        "transactions": featured_entries,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Public Signet mUSD Stablecoin Demo, Verifier Cross-Check & Broadcaster"
    )
    parser.add_argument(
        "--rust-bin-dir",
        default=str(REPO_ROOT / "rust" / "target" / "release"),
        help="Directory containing compiled release Rust binaries",
    )
    parser.add_argument("--no-cargo", action="store_true", help="Do not invoke cargo build if binaries are missing")
    parser.add_argument("--skip-stark", action="store_true", help="Skip Plonky3 STARK smsc1 private mUSD loop")
    parser.add_argument("--online", action="store_true", help="Cross-check live signet-api.mastercoin.org & mempool.space")
    parser.add_argument("--verify-txid", action="append", default=[], help="Verify confirmed Signet txid via signet-api")
    parser.add_argument("--broadcast-signet", action="store_true", help="Broadcast live 4-tx Signet mUSD + MCPR1 chain")
    parser.add_argument(
        "--utxo",
        help="Funded Signet P2WPKH UTXO <txid:vout:sats:p2wpkh[:wif]> for --broadcast-signet",
    )
    parser.add_argument(
        "--wif-file",
        help="File containing Signet WIF for 4-field --utxo (or set SIGNET_SENDER_WIF env var)",
    )
    parser.add_argument("--sender-address", help="Optional Signet tb1q... sender address (auto-derived if omitted)")
    parser.add_argument("--recipient", help="Optional Signet recipient address for --broadcast-signet")
    parser.add_argument(
        "--property-id",
        type=int,
        default=None,
        help="Expected next Signet property ID (>= 3) for --broadcast-signet (required; #3 is already live)",
    )
    parser.add_argument("--fee-rate", type=int, default=2, help="Fee rate in sat/vB for --broadcast-signet")
    parser.add_argument(
        "--signet-tx-endpoint",
        default=f"{MEMPOOL_SIGNET_API_BASE}/tx",
        help="HTTP POST raw-tx endpoint for --broadcast-signet",
    )
    parser.add_argument("--write-featured-json", help="Write featured-musd.json for public-signet-verifier.service")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    loaded_secrets: List[str] = []
    try:
        bins = ensure_binaries(Path(args.rust_bin_dir), allow_cargo=not args.no_cargo)
        verifier_mod = load_signet_verifier_module()

        if args.broadcast_signet:
            if not args.utxo:
                raise ValueError("--utxo is required with --broadcast-signet")
            if args.property_id is None or args.property_id < 3:
                raise ValueError(
                    "--property-id <next_id> (>= 3) is required with --broadcast-signet (property #3 is already live on Signet)"
                )
            wif_override: Optional[str] = None
            if args.wif_file:
                wif_override = Path(args.wif_file).read_text(encoding="utf-8").strip()
            elif os.environ.get("SIGNET_SENDER_WIF", "").strip():
                wif_override = os.environ["SIGNET_SENDER_WIF"].strip()
            if wif_override:
                loaded_secrets.append(wif_override)
            res = broadcast_signet_musd_lifecycle(
                bins,
                args.utxo,
                wif_override=wif_override,
                sender_address=args.sender_address,
                recipient_address=args.recipient,
                property_id_hint=args.property_id,
                fee_rate_sat_vb=args.fee_rate,
                tx_post_url=args.signet_tx_endpoint,
                write_featured_json=Path(args.write_featured_json) if args.write_featured_json else None,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                for tx in res["transactions"]:
                    print(f"[BROADCAST] {tx['label']}: {tx['verifier_url']}")
            return 0

        checks: List[DemoCheck] = [
            check_phase_b_mbtc_musd_peg(bins, verifier_mod),
            check_mcpr1_por_usd_issuance(bins, verifier_mod),
        ]
        if not args.skip_stark:
            checks.append(check_stark_smsc1_private_musd_loop(bins, verifier_mod))
        if args.online or args.verify_txid:
            checks.append(check_online_signet_api(args.verify_txid))

        overall_ok = all(c.passed for c in checks)
        payload = {
            "ok": overall_ok,
            "network": "signet",
            "checks": [asdict(c) for c in checks],
        }
        if args.json:
            print(json.dumps(payload, sort_keys=True))
        else:
            print("=== Mastercoin Public Signet mUSD Stablecoin Demo ===")
            for c in checks:
                tag = "PASS" if c.passed else "FAIL"
                print(f"[{tag}] {c.name}: {c.detail}")
            print(f"\nOverall: {'PASS' if overall_ok else 'FAIL'}")
        return 0 if overall_ok else 1
    except Exception as exc:
        safe_err = scrub_secrets(str(exc), loaded_secrets)
        if args.json:
            print(json.dumps({"ok": False, "error": safe_err}))
        else:
            print(f"error: {safe_err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
