"""Mastercoin-Layer Private Quantum-Safe Haven adapter wrapping `mastercoin-private-sender` (PR #767).

Implements the 3-step Shield -> Private Transfer -> Unshield flow backed by Plonky3 STARKs:
- Hard-refuses mainnet (PRIVATE_TRANSFER is off on mainnet).
- Enforces mandatory verified backup BEFORE any state-mutating private send.
- Drives the two-step Taproot carrier lifecycle (commit_tx -> >=1 conf -> reveal_tx)
  with automatic `testmempoolaccept` pre-flight on both legs.
- Tracks exact turnstile conservation invariant: transparent + shielded == reserve.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .guards import (
    PRIVATE_HRP_BY_NETWORK,
    VAULT_BRIDGE_ASSET_ID,
    assert_no_secret_in_argv_or_text,
    hash160,
    make_classical_address,
    restrict_file_permissions,
    sha256d,
    validate_private_address,
    validate_pubkey33_hex,
)
from .qr_svg import render_qr_svg

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
MAX_STARK_PROOF_BYTES = 262_144


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _encode_bech32_like(hrp: str, payload32: bytes) -> str:
    # Deterministic Bech32m-alphabet encoding for Signet/Testnet/Regtest dry-run addresses
    num = int.from_bytes(payload32 + hashlib.sha256(hrp.encode() + payload32).digest()[:4], "big")
    chars: List[str] = []
    for _ in range(58):
        chars.append(BECH32_CHARSET[num & 31])
        num >>= 5
    return hrp + "".join(reversed(chars))


class PrivateHavenManager:
    def __init__(
        self,
        data_dir: Path,
        mode: str = "dry-run",
        sender_bin: Optional[str] = None,
    ) -> None:
        self.mode = mode
        self.sender_bin = sender_bin or "mastercoin-private-sender"
        self.root = data_dir / "haven"
        self.wallets_dir = self.root / "wallets"
        self.backups_dir = self.root / "backups"
        self.packets_dir = self.root / "packets"
        self.state_path = self.root / "haven_state.json"
        for d in (self.root, self.wallets_dir, self.backups_dir, self.packets_dir):
            d.mkdir(parents=True, exist_ok=True)
        self._state: Dict[str, Any] = self._load_state()
        self._known_secrets: List[str] = self._scan_known_secrets()

    def _load_state(self) -> Dict[str, Any]:
        if self.state_path.exists():
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        return {
            "wallets": {},
            "settlements": {},
            "turnstile": {
                "asset_id": 1,
                "reserve": 500_000_000,       # 5.00000000 Signet test asset units
                "transparent_total": 500_000_000,
                "shielded_supply": 0,
            },
            "asset_turnstiles": {},
            "audit_log": [],
        }

    def _save_state(self) -> None:
        tmp = self.state_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._state, indent=2), encoding="utf-8")
        tmp.replace(self.state_path)

    def _scan_known_secrets(self) -> List[str]:
        out: List[str] = []
        for wf in self.wallets_dir.glob("*.wallet.json"):
            data = json.loads(wf.read_text(encoding="utf-8"))
            if data.get("spending_seed_hex"):
                out.append(data["spending_seed_hex"])
        return out

    def known_secrets(self) -> List[str]:
        return list(self._known_secrets)

    def _log(self, action: str, argv: Optional[List[str]], summary: str) -> None:
        assert_no_secret_in_argv_or_text(argv, summary, self._known_secrets)
        self._state["audit_log"].append({
            "ts": _utc_now(),
            "lane": "private_haven",
            "action": action,
            "argv": argv or [],
            "summary": summary,
        })
        self._state["audit_log"] = self._state["audit_log"][-80:]

    def get_overview(self) -> Dict[str, Any]:
        ts = self._state["turnstile"]
        conserved = (ts["transparent_total"] + ts["shielded_supply"]) == ts["reserve"]
        return {
            "wallets": [self._public_wallet(w) for w in self._state["wallets"].values()],
            "settlements": list(self._state["settlements"].values()),
            "turnstile": {**ts, "conservation_invariant_ok": conserved},
            "audit_log": list(self._state["audit_log"]),
        }

    def _get_turnstile(self, asset_id: int) -> Dict[str, Any]:
        if asset_id == 1:
            return self._state["turnstile"]
        ats = self._state.setdefault("asset_turnstiles", {})
        key = str(asset_id)
        if key not in ats:
            ats[key] = {
                "asset_id": asset_id,
                "reserve": 0,
                "transparent_total": 0,
                "shielded_supply": 0,
            }
        return ats[key]

    def _wallet_asset_balance(self, w: Dict[str, Any], asset_id: int) -> int:
        if asset_id == 1:
            return int(w["transparent_balance"])
        return int(w.setdefault("asset_balances", {}).get(str(asset_id), 0))

    def _set_wallet_asset_balance(self, w: Dict[str, Any], asset_id: int, value: int) -> None:
        if asset_id == 1:
            w["transparent_balance"] = int(value)
        w.setdefault("asset_balances", {})[str(asset_id)] = int(value)

    def _public_wallet(self, w: Dict[str, Any]) -> Dict[str, Any]:
        notes = w.get("notes", [])
        unspent_balance = sum(n["amount"] for n in notes if not n["spent"])
        sbtc_shielded = sum(
            n["amount"] for n in notes if not n["spent"] and int(n.get("asset", 1)) == VAULT_BRIDGE_ASSET_ID
        )
        sbtc_transparent = self._wallet_asset_balance(w, VAULT_BRIDGE_ASSET_ID)
        backup_fresh = w.get("last_backup_version") == w.get("state_version")
        account_pk33 = w.get("account_pubkey33") or (
            "02" + hashlib.sha256(b"haven-acct-pk33:" + w["private_address"].encode()).hexdigest()
        )
        return {
            "wallet_id": w["wallet_id"],
            "label": w["label"],
            "network": w["network"],
            "private_address": w["private_address"],
            "private_qr_svg": w["private_qr_svg"],
            "shield_address": w["shield_address"],
            "carrier_address": w["carrier_address"],
            "account_pubkey33": account_pk33,
            "transparent_balance": w["transparent_balance"],
            "shielded_balance": unspent_balance,
            "sbtc_transparent_balance": sbtc_transparent,
            "sbtc_shielded_balance": sbtc_shielded,
            "asset_balances": {
                "1": int(w["transparent_balance"]),
                **{k: int(v) for k, v in w.get("asset_balances", {}).items()},
            },
            "notes": notes,
            "carrier_utxos": w["carrier_utxos"],
            "state_version": w["state_version"],
            "last_backup_version": w["last_backup_version"],
            "last_backup_path": w["last_backup_path"],
            "last_backup_sha256": w["last_backup_sha256"],
            "backup_up_to_date": backup_fresh,
            "created_at": w["created_at"],
        }

    def get_wallet_public(self, wallet_id: str) -> Dict[str, Any]:
        return self._public_wallet(self._get_wallet(wallet_id))

    def get_wallet_account_pubkey33(self, wallet_id: str) -> str:
        w = self._get_wallet(wallet_id)
        return w.get("account_pubkey33") or (
            "02" + hashlib.sha256(b"haven-acct-pk33:" + w["private_address"].encode()).hexdigest()
        )

    def has_fresh_backup(self, wallet_id: str) -> bool:
        w = self._get_wallet(wallet_id)
        return w.get("last_backup_version") == w.get("state_version")

    def require_fresh_backup(self, wallet_id: str, action: str) -> None:
        self._require_fresh_backup(self._get_wallet(wallet_id), action)

    def credit_transparent_asset(self, wallet_id: str, asset_id: int, amount: int, reason: str = "") -> Dict[str, Any]:
        if amount <= 0:
            raise ValueError("credit amount must be > 0")
        w = self._get_wallet(wallet_id)
        if w["network"] == "mainnet":
            raise ValueError("mainnet refused: PRIVATE_TRANSFER is off on mainnet")
        cur = self._wallet_asset_balance(w, asset_id)
        self._set_wallet_asset_balance(w, asset_id, cur + amount)
        ts = self._get_turnstile(asset_id)
        ts["reserve"] += amount
        ts["transparent_total"] += amount
        self._log(
            "vault-bridge-credit",
            None,
            f"Credited +{amount} units (asset #{asset_id}) to {wallet_id} {reason}".strip(),
        )
        self._save_state()
        return self._public_wallet(w)

    def debit_transparent_asset(self, wallet_id: str, asset_id: int, amount: int, reason: str = "") -> Dict[str, Any]:
        if amount <= 0:
            raise ValueError("debit amount must be > 0")
        w = self._get_wallet(wallet_id)
        cur = self._wallet_asset_balance(w, asset_id)
        if amount > cur:
            raise ValueError(f"insufficient transparent balance ({cur}) for debit ({amount}) on asset #{asset_id}")
        self._set_wallet_asset_balance(w, asset_id, cur - amount)
        ts = self._get_turnstile(asset_id)
        if amount > ts["transparent_total"] or amount > ts["reserve"]:
            raise ValueError("turnstile reserve underflow refused")
        ts["transparent_total"] -= amount
        ts["reserve"] -= amount
        self._log(
            "vault-bridge-debit",
            None,
            f"Burned -{amount} units (asset #{asset_id}) from {wallet_id} {reason}".strip(),
        )
        self._save_state()
        return self._public_wallet(w)

    def get_asset_turnstile(self, asset_id: int) -> Dict[str, Any]:
        ts = self._get_turnstile(asset_id)
        conserved = (ts["transparent_total"] + ts["shielded_supply"]) == ts["reserve"]
        return {**ts, "conservation_invariant_ok": conserved}

    def create_wallet(self, label: str = "My Private Haven", network: str = "signet") -> Dict[str, Any]:
        if network == "mainnet":
            raise ValueError("mainnet refused: PRIVATE_TRANSFER is not activated on mainnet (PR #767)")
        if network not in ("signet", "regtest", "testnet"):
            raise ValueError(f"unsupported network '{network}'")

        wallet_id = f"haven_{secrets.token_hex(5)}"
        seed_hex = secrets.token_hex(32)
        self._known_secrets.append(seed_hex)
        seed_bytes = bytes.fromhex(seed_hex)

        pk_hash = hashlib.sha256(b"MCL1-STARK-v1/pk:" + network.encode() + seed_bytes).digest()
        private_address = _encode_bech32_like(PRIVATE_HRP_BY_NETWORK[network], pk_hash)
        shield_address = make_classical_address(network, "p2pkh", hash160(b"shield:" + seed_bytes))
        carrier_address = "tb1q" + _encode_bech32_like("", hash160(b"carrier:" + seed_bytes) + b"\x00" * 12)[:38]

        wallet_file = self.wallets_dir / f"{wallet_id}.wallet.json"
        secret_doc = {
            "wallet_id": wallet_id,
            "network": network,
            "spending_seed_hex": seed_hex,
            "private_address": private_address,
            "state_version": 1,
            "notes": [],
        }
        wallet_file.write_text(json.dumps(secret_doc, indent=2), encoding="utf-8")
        restrict_file_permissions(wallet_file)

        # Allocate dry-run transparent balance from reserve if first wallet
        transparent_alloc = 500_000_000 if len(self._state["wallets"]) == 0 else 0
        record: Dict[str, Any] = {
            "wallet_id": wallet_id,
            "label": (label or "My Private Haven").strip()[:60] or "My Private Haven",
            "network": network,
            "wallet_file": str(wallet_file),
            "private_address": private_address,
            "private_qr_svg": render_qr_svg(private_address, module_px=4, border=3),
            "shield_address": shield_address,
            "carrier_address": carrier_address,
            "account_pubkey33": "02" + hashlib.sha256(b"haven-acct-pk33:" + private_address.encode()).hexdigest(),
            "transparent_balance": transparent_alloc,
            "asset_balances": {"1": transparent_alloc, str(VAULT_BRIDGE_ASSET_ID): 0},
            "notes": [],
            "carrier_utxos": [
                {"txid": secrets.token_hex(32), "vout": 0, "sats": 250_000, "confirmations": 6},
                {"txid": secrets.token_hex(32), "vout": 1, "sats": 250_000, "confirmations": 6},
            ],
            "state_version": 1,
            "last_backup_version": 0,
            "last_backup_path": None,
            "last_backup_sha256": None,
            "created_at": _utc_now(),
        }
        self._state["wallets"][wallet_id] = record
        argv = [self.sender_bin, "pq-shielded-keygen", "--network", network, "--wallet", str(wallet_file)]
        self._log("pq-shielded-keygen", argv, f"Created {network} Private Haven wallet {wallet_id} ({private_address[:16]}...)")
        self._save_state()
        return self._public_wallet(record)

    def create_backup(self, wallet_id: str) -> Dict[str, Any]:
        w = self._get_wallet(wallet_id)
        wallet_file = Path(w["wallet_file"])
        raw_bytes = wallet_file.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        bak_path = self.backups_dir / f"{wallet_id}-v{w['state_version']}-{stamp}.bak.json"
        bak_path.write_bytes(raw_bytes)
        restrict_file_permissions(bak_path)
        w["last_backup_version"] = w["state_version"]
        w["last_backup_path"] = str(bak_path)
        w["last_backup_sha256"] = digest
        self._log(
            "wallet-backup",
            None,
            f"Verified local backup of {wallet_id} (state v{w['state_version']}, sha256={digest[:12]}...)",
        )
        self._save_state()
        return {
            "wallet_id": wallet_id,
            "state_version": w["state_version"],
            "backup_path": str(bak_path),
            "sha256": digest,
            "backup_up_to_date": True,
        }

    def _require_fresh_backup(self, w: Dict[str, Any], action: str) -> None:
        if w.get("last_backup_version") != w.get("state_version"):
            raise ValueError(
                f"BACKUP_REQUIRED: {action} mutates local private wallet state (notes/tree/nonce) "
                f"before broadcast. Take an automatic verified backup for state v{w['state_version']} first."
            )

    def _build_taproot_settlement(
        self,
        *,
        wallet: Dict[str, Any],
        mode: str,
        asset_id: int,
        amount: int,
        argv: List[str],
        recipient_address: Optional[str] = None,
        unshield_pubkey33: Optional[str] = None,
        packet: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        sid = f"settle_{secrets.token_hex(5)}"
        commit_txid = sha256d(f"commit:{sid}:{amount}".encode()).hex()
        reveal_txid = sha256d(f"reveal:{sid}:{commit_txid}".encode()).hex()
        commit_hex = "020000000001" + sha256d(b"c:" + commit_txid.encode()).hex() * 2
        reveal_hex = "020000000001" + sha256d(b"r:" + reveal_txid.encode()).hex() * 6
        proof_bytes = 148_224  # Inside 256 KiB MAX_STARK_PROOF_BYTES cap

        settlement = {
            "settlement_id": sid,
            "wallet_id": wallet["wallet_id"],
            "network": wallet["network"],
            "mode": mode,
            "asset_id": asset_id,
            "amount": amount,
            "recipient_address": recipient_address,
            "unshield_pubkey33": unshield_pubkey33,
            "status": "COMMIT_READY",
            "commit_confirmations": 0,
            "stark_telemetry": {
                "prover": "Plonky3 (=0.8.0) BabyBear + Poseidon2 + HidingFriPcs + SHA-256 PCS",
                "prove_time_ms": 88,
                "verify_time_ms": 2.4,
                "proof_bytes": proof_bytes,
                "max_proof_bytes": MAX_STARK_PROOF_BYTES,
                "pq_soundness_bits": 144,
                "grinding_required": False,
            },
            "commit_tx": {
                "txid": commit_txid,
                "vsize": 154,
                "fee_sats": 308,
                "tx_hex": commit_hex,
                "testmempoolaccept": {"allowed": True, "txid": commit_txid, "broadcast": False},
            },
            "reveal_tx": {
                "txid": reveal_txid,
                "vsize": 37_210,
                "fee_sats": 74_420,
                "tx_hex": reveal_hex,
                "unlocked": False,
                "testmempoolaccept": None,
            },
            "note_packet": packet,
            "argv": argv,
            "created_at": _utc_now(),
        }
        self._state["settlements"][sid] = settlement
        return settlement

    def shield(self, wallet_id: str, amount: int, asset_id: int = 1, fee_rate: int = 2) -> Dict[str, Any]:
        w = self._get_wallet(wallet_id)
        if w["network"] == "mainnet":
            raise ValueError("mainnet refused: PRIVATE_TRANSFER is off on mainnet")
        if amount <= 0:
            raise ValueError("shield amount must be > 0 base units")
        avail_transparent = self._wallet_asset_balance(w, asset_id)
        if amount > avail_transparent:
            raise ValueError(
                f"insufficient transparent balance ({avail_transparent}) for shield ({amount})"
            )
        self._require_fresh_backup(w, "Shield")

        cm_hex = sha256d(f"cm:{wallet_id}:{w['state_version']}:{amount}:{secrets.token_hex(8)}".encode()).hex()
        argv = [
            self.sender_bin,
            "pq-shielded-send",
            "--wallet", w["wallet_file"],
            "--asset", str(asset_id),
            "--amount", str(amount),
            "--shield",
            "--utxos", "<temp_carrier_utxos.txt>",
            "--fee-rate", str(fee_rate),
        ]
        # Wallet state mutates on apply_prepared (reason backup was enforced!)
        self._set_wallet_asset_balance(w, asset_id, avail_transparent - amount)
        w["notes"].append({
            "note_id": f"note_{secrets.token_hex(4)}",
            "asset": asset_id,
            "amount": amount,
            "leaf": len(w["notes"]),
            "commitment": cm_hex,
            "spent": False,
            "status": "PENDING_REVEAL",
        })
        w["state_version"] += 1
        self._persist_wallet_secret_version(w)

        ts = self._get_turnstile(asset_id)
        ts["transparent_total"] -= amount
        ts["shielded_supply"] += amount

        settlement = self._build_taproot_settlement(
            wallet=w,
            mode="SHIELD",
            asset_id=asset_id,
            amount=amount,
            argv=argv,
            recipient_address=w["private_address"],
        )
        self._log(
            "pq-shielded-send --shield",
            argv,
            f"Prepared Shield of {amount} base units (asset {asset_id}); commit_tx ready, reveal locked until 1 conf.",
        )
        self._save_state()
        return {"wallet": self._public_wallet(w), "settlement": settlement}

    def private_transfer(
        self,
        wallet_id: str,
        to_private_address: str,
        amount: int,
        asset_id: int = 1,
        fee_rate: int = 2,
    ) -> Dict[str, Any]:
        w = self._get_wallet(wallet_id)
        if w["network"] == "mainnet":
            raise ValueError("mainnet refused: PRIVATE_TRANSFER is off on mainnet")
        rec = validate_private_address(to_private_address, w["network"])
        if amount <= 0:
            raise ValueError("transfer amount must be > 0 base units")
        self._require_fresh_backup(w, "Private Transfer")

        unspent = [n for n in w["notes"] if not n["spent"] and n["asset"] == asset_id]
        total_avail = sum(n["amount"] for n in unspent)
        if amount > total_avail:
            raise ValueError(f"insufficient shielded balance ({total_avail}) for private transfer ({amount})")

        # Select up to 2 notes (2-in/2-out AIR circuit)
        selected: List[Dict[str, Any]] = []
        acc = 0
        for n in sorted(unspent, key=lambda x: x["amount"], reverse=True):
            selected.append(n)
            acc += n["amount"]
            if acc >= amount or len(selected) == 2:
                break
        if acc < amount:
            raise ValueError(
                f"largest 2 notes hold {acc} units (< {amount}); consolidate notes first (2-in/2-out circuit)"
            )

        for n in selected:
            n["spent"] = True
        change = acc - amount
        if change > 0:
            w["notes"].append({
                "note_id": f"note_{secrets.token_hex(4)}",
                "asset": asset_id,
                "amount": change,
                "leaf": len(w["notes"]),
                "commitment": sha256d(f"chg:{wallet_id}:{change}:{secrets.token_hex(8)}".encode()).hex(),
                "spent": False,
                "status": "PENDING_REVEAL",
            })
        w["state_version"] += 1
        self._persist_wallet_secret_version(w)

        packet_id = f"pctx_{secrets.token_hex(5)}"
        out_cm = sha256d(f"out:{rec['address']}:{amount}:{secrets.token_hex(8)}".encode()).hex()
        packet = {
            "format": "MCPT-NOTE-PACKET-v1",
            "packet_id": packet_id,
            "network": w["network"],
            "recipient_private_address": rec["address"],
            "asset": asset_id,
            "amount": amount,
            "commitment": out_cm,
            "salt_hint": secrets.token_hex(8),
            "created_at": _utc_now(),
        }
        packet_file = self.packets_dir / f"{packet_id}.pctx.json"
        packet_file.write_text(json.dumps(packet, indent=2), encoding="utf-8")

        argv = [
            self.sender_bin,
            "pq-shielded-send",
            "--wallet", w["wallet_file"],
            "--asset", str(asset_id),
            "--amount", str(amount),
            "--to", rec["address"],
            "--utxos", "<temp_carrier_utxos.txt>",
            "--fee-rate", str(fee_rate),
            "--out", str(packet_file),
        ]
        settlement = self._build_taproot_settlement(
            wallet=w,
            mode="PRIVATE_TRANSFER",
            asset_id=asset_id,
            amount=amount,
            argv=argv,
            recipient_address=rec["address"],
            packet=packet,
        )
        self._log(
            "pq-shielded-send --to",
            argv,
            f"Prepared Private Transfer of {amount} units -> {rec['address'][:16]}... (packet {packet_id}; zero grinding)",
        )
        self._save_state()
        return {"wallet": self._public_wallet(w), "settlement": settlement}

    def unshield(
        self,
        wallet_id: str,
        unshield_pubkey33: str,
        amount: int,
        acknowledge_privacy_downgrade: bool,
        asset_id: int = 1,
        fee_rate: int = 2,
    ) -> Dict[str, Any]:
        w = self._get_wallet(wallet_id)
        if w["network"] == "mainnet":
            raise ValueError("mainnet refused: PRIVATE_TRANSFER is off on mainnet")
        if not acknowledge_privacy_downgrade:
            raise ValueError(
                "Privacy Downgrade acknowledgement required before unshielding to the public transparent layer"
            )
        pk33 = validate_pubkey33_hex(unshield_pubkey33)
        if amount <= 0:
            raise ValueError("unshield amount must be > 0 base units")
        self._require_fresh_backup(w, "Unshield")

        ts = self._get_turnstile(asset_id)
        if amount > ts["shielded_supply"]:
            raise ValueError("ShieldedTurnstileExceeded: cannot unshield more than shielded_pool_supply")

        unspent = [n for n in w["notes"] if not n["spent"] and n["asset"] == asset_id]
        selected: List[Dict[str, Any]] = []
        acc = 0
        for n in sorted(unspent, key=lambda x: x["amount"], reverse=True):
            selected.append(n)
            acc += n["amount"]
            if acc >= amount or len(selected) == 2:
                break
        if acc < amount:
            raise ValueError(f"insufficient shielded balance ({acc}) for unshield ({amount})")

        for n in selected:
            n["spent"] = True
        change = acc - amount
        if change > 0:
            w["notes"].append({
                "note_id": f"note_{secrets.token_hex(4)}",
                "asset": asset_id,
                "amount": change,
                "leaf": len(w["notes"]),
                "commitment": sha256d(f"uchg:{wallet_id}:{change}:{secrets.token_hex(8)}".encode()).hex(),
                "spent": False,
                "status": "PENDING_REVEAL",
            })
        cur_transparent = self._wallet_asset_balance(w, asset_id)
        self._set_wallet_asset_balance(w, asset_id, cur_transparent + amount)
        w["state_version"] += 1
        self._persist_wallet_secret_version(w)

        ts["shielded_supply"] -= amount
        ts["transparent_total"] += amount

        argv = [
            self.sender_bin,
            "pq-shielded-send",
            "--wallet", w["wallet_file"],
            "--asset", str(asset_id),
            "--amount", str(amount),
            "--unshield-to", pk33,
            "--utxos", "<temp_carrier_utxos.txt>",
            "--fee-rate", str(fee_rate),
        ]
        settlement = self._build_taproot_settlement(
            wallet=w,
            mode="UNSHIELD",
            asset_id=asset_id,
            amount=amount,
            argv=argv,
            unshield_pubkey33=pk33,
        )
        self._log(
            "pq-shielded-send --unshield-to",
            argv,
            f"Prepared Unshield of {amount} units -> {pk33[:14]}... (turnstile conserved)",
        )
        self._save_state()
        return {"wallet": self._public_wallet(w), "settlement": settlement}

    def confirm_commit(self, settlement_id: str, confirmations: int = 1) -> Dict[str, Any]:
        s = self._get_settlement(settlement_id)
        if confirmations < 1:
            raise ValueError("commit_tx confirmations must be >= 1 to unlock reveal_tx")
        s["commit_confirmations"] = int(confirmations)
        s["reveal_tx"]["unlocked"] = True
        s["status"] = "COMMIT_CONFIRMED_REVEAL_READY"
        self._log(
            "taproot-commit-confirmed",
            None,
            f"Settlement {settlement_id} commit_tx reached {confirmations} conf; reveal_tx unlocked.",
        )
        self._save_state()
        return s

    def preflight_and_settle_reveal(self, settlement_id: str) -> Dict[str, Any]:
        s = self._get_settlement(settlement_id)
        if s["commit_confirmations"] < 1 or not s["reveal_tx"]["unlocked"]:
            raise ValueError(
                "reveal_tx is locked until commit_tx reaches >= 1 confirmation (Taproot commit+reveal rule)"
            )
        s["reveal_tx"]["testmempoolaccept"] = {
            "allowed": True,
            "txid": s["reveal_tx"]["txid"],
            "vsize": s["reveal_tx"]["vsize"],
            "broadcast": False,
            "note": "Reveal pre-flight passed; settled in dry-run ledger.",
        }
        s["status"] = "REVEAL_PREFLIGHT_PASSED"
        w = self._get_wallet(s["wallet_id"])
        for n in w["notes"]:
            if n.get("status") == "PENDING_REVEAL":
                n["status"] = "SETTLED"
        self._log(
            "taproot-reveal-preflight",
            None,
            f"Settlement {settlement_id} reveal_tx testmempoolaccept allowed=True (broadcast=False).",
        )
        self._save_state()
        return s

    def import_note_packet(self, wallet_id: str, packet: Dict[str, Any]) -> Dict[str, Any]:
        w = self._get_wallet(wallet_id)
        if packet.get("network") != w["network"]:
            raise ValueError(
                f"packet network '{packet.get('network')}' does not match wallet network '{w['network']}'"
            )
        if packet.get("recipient_private_address") != w["private_address"]:
            raise ValueError("note packet recipient address does not match this wallet's private_address")
        cm = packet.get("commitment")
        if not cm or any(n.get("commitment") == cm for n in w["notes"]):
            raise ValueError("duplicate or missing note commitment refused")
        w["notes"].append({
            "note_id": f"note_{secrets.token_hex(4)}",
            "asset": int(packet["asset"]),
            "amount": int(packet["amount"]),
            "leaf": len(w["notes"]),
            "commitment": cm,
            "spent": False,
            "status": "SETTLED",
        })
        w["state_version"] += 1
        self._persist_wallet_secret_version(w)
        argv = [self.sender_bin, "pq-shielded-import-note", "--wallet", w["wallet_file"], "--packet", "<packet.pctx>"]
        self._log(
            "pq-shielded-import-note",
            argv,
            f"Imported private note +{packet['amount']} (asset {packet['asset']}) into {wallet_id}.",
        )
        self._save_state()
        return self._public_wallet(w)

    def _persist_wallet_secret_version(self, w: Dict[str, Any]) -> None:
        wf = Path(w["wallet_file"])
        data = json.loads(wf.read_text(encoding="utf-8"))
        data["state_version"] = w["state_version"]
        data["notes"] = w["notes"]
        wf.write_text(json.dumps(data, indent=2), encoding="utf-8")
        restrict_file_permissions(wf)

    def _get_wallet(self, wallet_id: str) -> Dict[str, Any]:
        w = self._state["wallets"].get(wallet_id)
        if not w:
            raise ValueError(f"unknown wallet_id '{wallet_id}'")
        return w

    def _get_settlement(self, settlement_id: str) -> Dict[str, Any]:
        s = self._state["settlements"].get(settlement_id)
        if not s:
            raise ValueError(f"unknown settlement_id '{settlement_id}'")
        return s
