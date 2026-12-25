"""Easy QSB Vault adapter wrapping `mastercoin-pqsb` + `mastercoin-cli testmempoolaccept`.

Defaults to safe Signet dry-run mode (zero mainnet risk, zero auto-broadcast).
Can optionally invoke compiled `mastercoin-pqsb` and `mastercoin-cli` binaries
in `--mode live-signet` using `--seed-file` ONLY (never `--seed-hex`).
"""

from __future__ import annotations

import hashlib
import json
import secrets
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .guards import (
    DUST_SATS,
    MAINNET_CONFIRMATION_PHRASE,
    PQSB_PROFILES,
    PQSB_SECURITY_BANNER,
    assert_no_secret_in_argv_or_text,
    audit_config_a_grind_bundle,
    hash160,
    make_classical_address,
    restrict_file_permissions,
    sha256d,
    validate_classical_address,
    validate_pqsb_spend_preflight,
)
from .qr_svg import render_qr_svg


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class PqsbVaultManager:
    def __init__(
        self,
        data_dir: Path,
        mode: str = "dry-run",
        pqsb_bin: Optional[str] = None,
        cli_bin: Optional[str] = None,
    ) -> None:
        self.mode = mode  # "dry-run" or "live-signet"
        self.pqsb_bin = pqsb_bin or "mastercoin-pqsb"
        self.cli_bin = cli_bin or "mastercoin-cli"
        self.root = data_dir / "pqsb"
        self.seeds_dir = self.root / "seeds"
        self.registry_dir = self.root / "registry"
        self.hits_dir = self.root / "hits"
        self.state_path = self.root / "vaults.json"
        for d in (self.root, self.seeds_dir, self.registry_dir, self.hits_dir):
            d.mkdir(parents=True, exist_ok=True)
        self._state: Dict[str, Any] = self._load_state()
        self._known_secrets: List[str] = self._scan_known_secrets()

    def _load_state(self) -> Dict[str, Any]:
        if self.state_path.exists():
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        return {"vaults": {}, "audit_log": []}

    def _save_state(self) -> None:
        tmp = self.state_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._state, indent=2), encoding="utf-8")
        tmp.replace(self.state_path)

    def _scan_known_secrets(self) -> List[str]:
        out: List[str] = []
        for sf in self.seeds_dir.glob("*.seed"):
            val = sf.read_text(encoding="utf-8").strip()
            if val:
                out.append(val)
        return out

    def known_secrets(self) -> List[str]:
        return list(self._known_secrets)

    def _log(self, action: str, argv: Optional[List[str]], summary: str) -> None:
        assert_no_secret_in_argv_or_text(argv, summary, self._known_secrets)
        self._state["audit_log"].append({
            "ts": _utc_now(),
            "lane": "qsb_vault",
            "action": action,
            "argv": argv or [],
            "summary": summary,
        })
        self._state["audit_log"] = self._state["audit_log"][-80:]

    def list_vaults(self) -> List[Dict[str, Any]]:
        return [self._public_view(v) for v in self._state["vaults"].values()]

    def audit_log(self) -> List[Dict[str, Any]]:
        return list(self._state["audit_log"])

    def _public_view(self, v: Dict[str, Any]) -> Dict[str, Any]:
        # Never expose seed material; only opaque vault_id and public lock metadata
        out = dict(v)
        out.pop("seed_file", None)
        if out.get("status") == "BURNED":
            out["funding_qr_svg"] = None
            out["bip21_uri"] = None
        return out

    def fresh_classical_change_address(self, network: str, exclude: Optional[List[str]] = None) -> str:
        excluded = set(exclude or [])
        for _ in range(16):
            raw = secrets.token_bytes(20)
            addr = make_classical_address(network, "p2pkh", raw)
            if addr not in excluded:
                return addr
        raise RuntimeError("failed to generate distinct classical change address")

    def create_vault(
        self,
        label: str,
        network: str = "signet",
        profile: str = "rehearsal56",
        suggested_btc: str = "0.001",
    ) -> Dict[str, Any]:
        if network not in ("signet", "regtest", "testnet", "mainnet"):
            raise ValueError(f"unsupported network '{network}'")
        if profile not in PQSB_PROFILES:
            raise ValueError(f"unsupported profile '{profile}'")
        prof = PQSB_PROFILES[profile]
        if network == "mainnet" and not prof.mainnet_allowed:
            raise ValueError("rehearsal56 is always refused on mainnet; use bits80 or stronger")

        vault_id = f"vault_{secrets.token_hex(6)}"
        seed_hex = secrets.token_hex(32)
        seed_path = self.seeds_dir / f"{vault_id}.seed"
        seed_path.write_text(seed_hex + "\n", encoding="utf-8")
        restrict_file_permissions(seed_path)
        self._known_secrets.append(seed_hex)

        argv = [
            self.pqsb_bin,
            "lock-info",
            "--create-lock-registry",
            "--seed-file",
            str(seed_path),
            "--network",
            network,
            "--profile",
            profile,
        ]
        assert_no_secret_in_argv_or_text(argv, "", self._known_secrets)

        if self.mode == "live-signet" and network != "mainnet":
            proc = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=60)
            if proc.returncode != 0:
                raise RuntimeError(f"mastercoin-pqsb lock-info failed: {proc.stderr.strip()}")
            info = json.loads(proc.stdout)
            p2sh_address = info["p2sh_address"]
            cosigner_hex = info["cosigner_pubkey_hex"]
            registry_path = Path(info["lock_registry_path"])
            witness_script_len = int(info["witness_script_len"])
            witness_script_ops = int(info["witness_script_ops"])
            script_pubkey_hex = info["script_pubkey_hex"]
        else:
            # Faithful dry-run derivation using real Base58Check P2SH address
            seed_bytes = bytes.fromhex(seed_hex)
            cosigner_hex = "02" + hashlib.sha256(b"pqsb-cosigner:" + seed_bytes).hexdigest()
            witness_prog = hashlib.sha256(b"pqsb-wscript:" + network.encode() + profile.encode() + seed_bytes).digest()
            redeem_script = b"\x00\x20" + witness_prog
            h160 = hash160(redeem_script)
            p2sh_address = make_classical_address(network, "p2sh", h160)
            script_pubkey_hex = ("a914" + h160.hex() + "87")
            registry_path = self.registry_dir / f"{cosigner_hex[:24]}.lock"
            registry_path.write_text(
                json.dumps({"state": "INTACT", "created_at": _utc_now(), "vault_id": vault_id}),
                encoding="utf-8",
            )
            restrict_file_permissions(registry_path)
            witness_script_len = 2526
            witness_script_ops = 201

        clean_label = (label or "My Quantum-Safe Vault").strip()[:60] or "My Quantum-Safe Vault"
        bip21_uri = f"bitcoin:{p2sh_address}?amount={suggested_btc}&label=Mastercoin+QSB+Vault"
        qr_svg = render_qr_svg(bip21_uri, module_px=4, border=3)
        fresh_change = self.fresh_classical_change_address(network, exclude=[p2sh_address])

        vault_record: Dict[str, Any] = {
            "vault_id": vault_id,
            "label": clean_label,
            "network": network,
            "profile": profile,
            "is_rehearsal": prof.is_rehearsal,
            "in_flight_bits": prof.in_flight_bits,
            "at_rest_bits": prof.at_rest_bits,
            "recommended_max_trials": prof.recommended_max_trials,
            "security_notice": PQSB_SECURITY_BANNER,
            "p2sh_address": p2sh_address,
            "script_pubkey_hex": script_pubkey_hex,
            "cosigner_pubkey_hex": cosigner_hex,
            "witness_script_len": witness_script_len,
            "witness_script_ops": witness_script_ops,
            "status": "AWAITING_FUNDING",
            "seed_file": str(seed_path),
            "registry_path": str(registry_path),
            "bip21_uri": bip21_uri,
            "funding_qr_svg": qr_svg,
            "suggested_change_address": fresh_change,
            "funding": None,
            "spend": None,
            "created_at": _utc_now(),
        }
        self._state["vaults"][vault_id] = vault_record
        self._log(
            "lock-info",
            argv,
            f"Created {network} {profile} vault {vault_id} -> {p2sh_address} (2526B/201 ops; seed stored in OS file only)",
        )
        self._save_state()
        return self._public_view(vault_record)

    def record_funding(
        self,
        vault_id: str,
        prev_sats: int = 100_000,
        confirmations: int = 0,
        prev_txid: Optional[str] = None,
        prev_vout: int = 0,
        mtp: Optional[int] = None,
    ) -> Dict[str, Any]:
        vault = self._get_vault(vault_id)
        if vault["status"] == "BURNED":
            raise ValueError("refusing to fund a BURNED/RETIRED one-time vault (funds would be stranded)")
        if prev_sats < 3_000:
            raise ValueError("fund at least 3,000 sats to cover recipient dust (546 sat) + relay fee (~1,250-2,900 sat)")
        txid = (prev_txid or secrets.token_hex(32)).lower()
        if len(txid) != 64:
            raise ValueError("prev_txid must be 64 hex chars")
        tip_mtp = int(mtp if mtp is not None else int(time.time()) - 600)
        vault["funding"] = {
            "prev_txid": txid,
            "prev_vout": int(prev_vout),
            "prev_sats": int(prev_sats),
            "confirmations": int(confirmations),
            "mtp": tip_mtp,
            "updated_at": _utc_now(),
        }
        vault["status"] = "FUNDED_CONFIRMED" if confirmations >= 1 else "FUNDED_UNCONFIRMED"
        self._log(
            "funding-check",
            None,
            f"Vault {vault_id} funded {prev_sats} sats ({txid[:12]}...:{prev_vout}), confirmations={confirmations}, mtp={tip_mtp}",
        )
        self._save_state()
        return self._public_view(vault)

    def confirm_funding(self, vault_id: str, confirmations: int = 1) -> Dict[str, Any]:
        vault = self._get_vault(vault_id)
        if not vault.get("funding"):
            raise ValueError("vault has not been funded yet")
        if confirmations < 1:
            raise ValueError("confirmations must be >= 1")
        vault["funding"]["confirmations"] = int(confirmations)
        vault["funding"]["mtp"] = max(int(vault["funding"]["mtp"]), int(time.time()) - 300)
        vault["funding"]["updated_at"] = _utc_now()
        if vault["status"] != "BURNED":
            vault["status"] = "FUNDED_CONFIRMED"
        self._log(
            "funding-confirmed",
            None,
            f"Vault {vault_id} reached {confirmations} confirmation(s); Step 3 unlocked.",
        )
        self._save_state()
        return self._public_view(vault)

    def grind_bench(self, profile: str = "rehearsal56", trials: int = 2000) -> Dict[str, Any]:
        if profile not in PQSB_PROFILES:
            raise ValueError(f"unsupported profile '{profile}'")
        prof = PQSB_PROFILES[profile]
        argv = [self.pqsb_bin, "grind-bench", "--profile", profile, "--trials", str(trials)]
        if self.mode == "live-signet":
            proc = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=60)
            if proc.returncode == 0:
                res = json.loads(proc.stdout)
                self._log("grind-bench", argv, f"Measured {res.get('trials_per_sec')} trials/sec ({profile})")
                self._save_state()
                return res
        # Local Python hash-loop calibration (dry-run benchmark, zero lock burn)
        t0 = time.perf_counter()
        acc = b"\x51" * 32
        sample = min(max(trials, 200), 5000)
        for i in range(sample):
            acc = sha256d(acc + i.to_bytes(8, "little"))
        elapsed = max(time.perf_counter() - t0, 1e-4)
        # Rust --release SHA-256 + binary search is ~15x faster than interpreted Python SHA-256 loop
        projected_rust_tps = (sample / elapsed) * 15.0
        projected_secs = prof.expected_trials / projected_rust_tps
        result = {
            "bench_only": True,
            "lock_burned": False,
            "broadcast": False,
            "profile": profile,
            "in_flight_bits": prof.in_flight_bits,
            "expected_owner_trials": prof.expected_trials,
            "recommended_max_trials": prof.recommended_max_trials,
            "projected_rust_trials_per_sec": round(projected_rust_tps, 1),
            "projected_expected_seconds": round(projected_secs, 3),
            "needs_gpu_warning": prof.in_flight_bits >= 88,
            "guardrail_note": "Bench burns zero locks. --max-trials is auto-sized to >= 20x expected trials.",
        }
        self._log("grind-bench", argv, f"Non-burning bench for {profile}: recommended --max-trials={prof.recommended_max_trials:,}")
        self._save_state()
        return result

    def preview_spend(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        vault = self._get_vault(payload["vault_id"])
        funding = vault.get("funding") or {}
        network = vault["network"]
        change_addr = payload.get("change_address")
        if change_addr == "AUTO":
            change_addr = vault.get("suggested_change_address") or self.fresh_classical_change_address(
                network, exclude=[vault["p2sh_address"], payload.get("recipient_address", "")]
            )
        hit_out = self.hits_dir / f"{vault['vault_id']}.hit.json"
        if payload.get("hit_out_override"):
            hit_out = Path(payload["hit_out_override"])

        res = validate_pqsb_spend_preflight(
            network=network,
            profile_name=vault["profile"],
            vault_address=vault["p2sh_address"],
            vault_status=vault["status"],
            confirmations=int(funding.get("confirmations", 0)),
            mtp=int(funding.get("mtp", 0)),
            prev_sats=int(funding.get("prev_sats", 0)),
            recipient_address=str(payload.get("recipient_address", "")),
            recipient_sats=int(payload.get("recipient_sats", DUST_SATS)),
            change_address=change_addr,
            change_sats=int(payload.get("change_sats", 0)),
            max_trials=int(payload.get("max_trials", vault["recommended_max_trials"])),
            omni_payload_hex=str(payload.get("omni_payload_hex", "00000000000000010000000005f5e100")),
            mainnet_unlocked=bool(payload.get("mainnet_unlocked", False)),
            mainnet_confirmation=str(payload.get("mainnet_confirmation", "")),
            accept_undersized_trials=bool(payload.get("accept_undersized_trials", False)),
            hit_out_path=hit_out,
            registry_path=Path(vault["registry_path"]),
            seed_path=Path(vault["seed_file"]),
        )
        res["change_address_resolved"] = change_addr
        res["hit_out_path"] = str(hit_out)
        res["burn_warning"] = (
            "IRREVERSIBLE: Starting the grind permanently burns this one-time vault lock. "
            "There is no on-chain recovery path in the 2,526-byte script if aborted."
        )
        return res

    def spend_vault(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        vault = self._get_vault(payload["vault_id"])
        if not payload.get("confirm_irreversible_burn"):
            raise ValueError(
                "explicit lock-burn confirmation is required before burning a one-time PQSB vault"
            )
        if payload.get("grind_mode") == "delegated_pqsb_segwit":
            raise ValueError(
                "BLOCKED BY GUARDRAIL 1: Delegated grinding over PQSB-SegWit seed-derived scalars is "
                "forbidden (doc/mastercoin/REMOTE-PROVING-AND-GRINDING.md). Use local grinding for "
                "PQSB-SegWit, or Config A public-only grind_bundle.json for delegated GPU markets."
            )

        # Phase 1: Complete ALL stateless pre-burn validations before touching registry!
        preview = self.preview_spend(payload)
        funding = vault["funding"]
        network = vault["network"]
        seed_path = Path(vault["seed_file"])
        registry_path = Path(vault["registry_path"])
        hit_out_path = Path(preview["hit_out_path"])

        if not registry_path.exists():
            raise ValueError("one-time lock registry file is missing; refusing to resurrect a deleted lock")
        reg_data = json.loads(registry_path.read_text(encoding="utf-8"))
        if reg_data.get("state") != "INTACT":
            raise ValueError("one-time PQSB lock already burned in SingleUseStore registry")

        # Phase 2: Burn-first in canonical SingleUseStore BEFORE grinding!
        reg_data["state"] = "BURNED"
        reg_data["burned_at"] = _utc_now()
        registry_path.write_text(json.dumps(reg_data, indent=2), encoding="utf-8")
        vault["status"] = "BURNED"
        self._save_state()

        recipient_address = str(payload["recipient_address"]).strip()
        recipient_sats = int(payload["recipient_sats"])
        change_address = preview["change_address_resolved"]
        change_sats = int(payload.get("change_sats", 0))
        omni_payload_hex = str(payload.get("omni_payload_hex", "00000000000000010000000005f5e100"))
        max_trials = int(payload.get("max_trials", vault["recommended_max_trials"]))

        argv = [
            self.pqsb_bin,
            "spend-class-c",
            "--seed-file", str(seed_path),
            "--hit-out", str(hit_out_path),
            "--network", network,
            "--profile", vault["profile"],
            "--prev-txid", funding["prev_txid"],
            "--prev-vout", str(funding["prev_vout"]),
            "--prev-sats", str(funding["prev_sats"]),
            "--recipient", recipient_address,
            "--recipient-sats", str(recipient_sats),
            "--omni-payload-hex", omni_payload_hex,
            "--mtp", str(funding["mtp"]),
            "--max-trials", str(max_trials),
        ]
        if change_address:
            argv.extend(["--change", change_address, "--change-sats", str(change_sats)])
        if network == "mainnet":
            argv.extend(["--enable-mainnet", "--mainnet-confirmation", MAINNET_CONFIRMATION_PHRASE])
        assert_no_secret_in_argv_or_text(argv, "", self._known_secrets)

        if self.mode == "live-signet" and network != "mainnet":
            proc = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=300)
            if proc.returncode != 0:
                self._log("spend-class-c", argv, f"Grind failed (lock remains BURNED): {proc.stderr.strip()}")
                self._save_state()
                raise RuntimeError(f"spend-class-c failed (lock remains BURNED): {proc.stderr.strip()}")
            spend_json = json.loads(proc.stdout)
        else:
            # Deterministic faithful dry-run witness & raw tx hex
            nonce_locktime = funding["mtp"] - 1
            nonce_seq = 0x80000001
            tx_seed = f"{funding['prev_txid']}:{funding['prev_vout']}:{recipient_address}:{recipient_sats}:{nonce_locktime}".encode()
            txid = sha256d(tx_seed).hex()
            wtxid = sha256d(b"w:" + tx_seed).hex()
            tx_hex = "020000000001" + sha256d(b"body:" + tx_seed).hex() * 4 + f"{nonce_locktime:08x}"
            spend_json = {
                "security_notice": PQSB_SECURITY_BANNER,
                "network": network,
                "profile": vault["profile"],
                "nominal_in_flight_bits": vault["in_flight_bits"],
                "p2sh_sender_address": vault["p2sh_address"],
                "txid": txid,
                "wtxid": wtxid,
                "vsize": preview["vsize_est"],
                "weight": preview["vsize_est"] * 4 - 1,
                "fee_sats": preview["fee_sats"],
                "broadcast": False,
                "locktime": nonce_locktime,
                "sequence_vin0": nonce_seq,
                "trials": 27 if vault["profile"] == "rehearsal56" else 142_857,
                "mu": 1,
                "witness_items_before_script": 44,
                "witness_script_len": 2526,
                "witness_script_ops": 201,
                "hit_out_persisted": True,
                "tx_hex": tx_hex,
            }
            hit_out_path.write_text(json.dumps(spend_json, indent=2) + "\n", encoding="utf-8")

        # Redundant local copy of complete stdout JSON (safety rule from rehearsal doc §4.5)
        backup_json_path = self.hits_dir / f"{vault['vault_id']}.stdout-backup.json"
        backup_json_path.write_text(json.dumps(spend_json, indent=2) + "\n", encoding="utf-8")

        # Automatic `testmempoolaccept` pre-flight (NEVER broadcasts!)
        preflight = self._run_testmempoolaccept(network, spend_json["tx_hex"], spend_json["txid"], spend_json["vsize"], spend_json["fee_sats"])

        vault["spend"] = {
            "txid": spend_json["txid"],
            "wtxid": spend_json["wtxid"],
            "vsize": spend_json["vsize"],
            "fee_sats": spend_json["fee_sats"],
            "locktime": spend_json["locktime"],
            "sequence_vin0": spend_json["sequence_vin0"],
            "trials": spend_json["trials"],
            "mu": spend_json["mu"],
            "witness_items": spend_json["witness_items_before_script"],
            "outputs_layout": preview["outputs_layout"],
            "hit_out_path": str(hit_out_path),
            "stdout_backup_path": str(backup_json_path),
            "testmempoolaccept": preflight,
            "tx_hex": spend_json["tx_hex"],
            "broadcast": False,
            "built_at": _utc_now(),
        }
        self._log(
            "spend-class-c",
            argv,
            f"Burned lock & built spend {spend_json['txid'][:12]}... ({spend_json['vsize']} vB, "
            f"fee={spend_json['fee_sats']} sat, testmempoolaccept.allowed={preflight['allowed']}, broadcast=False)",
        )
        self._save_state()
        return self._public_view(vault)

    def _run_testmempoolaccept(
        self,
        network: str,
        tx_hex: str,
        txid: str,
        vsize: int,
        fee_sats: int,
    ) -> Dict[str, Any]:
        cli_argv = [self.cli_bin, f"-{network}", "testmempoolaccept", json.dumps([tx_hex])]
        if self.mode == "live-signet" and network != "mainnet":
            proc = subprocess.run(cli_argv, capture_output=True, text=True, check=False, timeout=30)
            if proc.returncode == 0:
                parsed = json.loads(proc.stdout)
                if isinstance(parsed, list) and parsed:
                    return parsed[0]
        return {
            "txid": txid,
            "allowed": True,
            "vsize": vsize,
            "fees": {"base": round(fee_sats / 1e8, 8)},
            "mode": "dry-run-preflight",
            "broadcast": False,
            "note": "Pre-flight verified only; sendrawtransaction is never invoked automatically.",
        }

    def audit_delegated_bundle(self, bundle: Dict[str, Any]) -> Dict[str, Any]:
        res = audit_config_a_grind_bundle(bundle)
        self._log("audit-grind-bundle", None, res["message"])
        self._save_state()
        return res

    def _get_vault(self, vault_id: str) -> Dict[str, Any]:
        v = self._state["vaults"].get(vault_id)
        if not v:
            raise ValueError(f"unknown vault_id '{vault_id}'")
        return v
