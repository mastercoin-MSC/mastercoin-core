"""#38 / #428 Hardened P2WSH Vault Bridge + Redemption Epoch Tracker for `qsb-haven-ui`.

Wraps `max_btc_sim`'s real Bitcoin Script-VM-verified P2WSH bond vault (`327 B` main script,
`251 B` `U_arb`/`U_iss`, zero pubkeys on-chain at rest, counterparty SIGHASH_ALL pre-signatures,
P2A CPFP anchors) and wires it into the 3-tab Signet dry-run flow:

  Tab 1: Enter Haven       (Deposit BTC -> 6-conf P2WSH verifier -> 1:1 sBTC-MC -> Backup -> Shield)
  Tab 2: Pay Privately     (Instant Plonky3 STARK transfers with live I4'' conservation badge)
  Tab 3: Exit to Cold Vault (Unshield -> Redemption Epoch -> L1 COOP or L2 1008-CSV -> Fresh PQSB Vault)

Guardrails preserved unconditionally:
- Signet dry-run default; mainnet is hard-refused everywhere in this adapter.
- Zero secrets (privkeys, preimages, entropy, seed paths) in argv, logs, HTTP payloads, or browser.
- Opaque handles only (`tranche_<hex>`, `epoch_<id>`, `vault_<hex>`, `haven_<hex>`).
- Zero auto-broadcast (`broadcast: False` on every transaction; Script VM + testmempoolaccept pre-flight only).
"""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from max_btc_sim.bitcoin_l1 import (
    DUST_LIMIT_SATS,
    SEQUENCE_ENABLE_LOCKTIME,
    SIGHASH_ALL,
    OutPoint,
    Transaction,
    TxIn,
    TxOut,
    make_p2wpkh_script_pubkey,
    p2wpkh_script_code,
    sighash_segwit_v0,
    verify_transaction,
)
from max_btc_sim.bond_vault import (
    DEFAULT_D_ARB,
    DEFAULT_D_UNVAULT,
    DEFAULT_D_WIND,
    DEFAULT_PRESIGNED_FEE_SATS,
    HardenedP2wshVault,
    PresignedPackage,
    TrancheKeySet,
    VaultRoles,
    build_l1_coop_spend,
    build_u1_release_spend,
    create_presigned_package,
    finalize_watchtower_clawback,
    verify_vault_commitment,
)
from max_btc_sim.crypto_l1 import KeyPair, ecdsa_sign_der, sha256
from max_btc_sim.protocol_engine import MaxBitcoinProtocolEngine, SBTC_ASSET_ID

from .guards import (
    VAULT_BRIDGE_ASSET_ID,
    VAULT_BRIDGE_DEFAULT_TRANCHE_SATS,
    VAULT_BRIDGE_MIN_CONFIRMATIONS,
    assert_no_secret_in_argv_or_text,
    encode_bech32_segwit_v0,
    restrict_file_permissions,
    validate_vault_bridge_network,
)
from .pqsb_adapter import PqsbVaultManager
from .private_haven_adapter import PrivateHavenManager
from .qr_svg import render_qr_svg

MIN_TRANCHE_SATS = 10_000
L1_COOP_FEE_SATS = 600
# Pooled sBTC-MC accounting key on MaxBitcoinProtocolEngine so any recipient of a private STARK
# transfer in PrivateHavenManager can unshield and open a Redemption Epoch without leaking depositor identity.
BRIDGE_POOL_ACCOUNT = bytes.fromhex("02" + "53" * 32)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _format_btc(sats: int) -> str:
    return f"{sats / 100_000_000:.8f}".rstrip("0").rstrip(".")


class VaultBridgeManager:
    """Bounded adapter bridging #38 P2WSH tranches, Plonky3 Private Haven, and #65 PQSB Cold Vaults."""

    def __init__(
        self,
        data_dir: Path,
        pqsb: PqsbVaultManager,
        haven: PrivateHavenManager,
        mode: str = "dry-run",
        default_network: str = "signet",
    ) -> None:
        self.mode = mode
        self.default_network = validate_vault_bridge_network(default_network)
        self.pqsb = pqsb
        self.haven = haven

        self.root = data_dir / "vault_bridge"
        self.keys_dir = self.root / "keys"
        self.state_path = self.root / "bridge_state.json"
        for d in (self.root, self.keys_dir):
            d.mkdir(parents=True, exist_ok=True)

        self.engine = MaxBitcoinProtocolEngine(
            network=self.default_network,
            asset_id=VAULT_BRIDGE_ASSET_ID,
            min_vault_confirmations=VAULT_BRIDGE_MIN_CONFIRMATIONS,
        )

        # In-memory live cryptographic objects (private material stays strictly local)
        self._tranche_vaults: Dict[str, HardenedP2wshVault] = {}
        self._tranche_keys: Dict[str, TrancheKeySet] = {}
        self._tranche_preimages: Dict[str, Tuple[bytes, bytes]] = {}
        self._tranche_presigned: Dict[str, PresignedPackage] = {}
        self._tranche_outpoints: Dict[str, OutPoint] = {}
        self._tranche_staged_outpoints: Dict[str, OutPoint] = {}
        self._tranche_meta: Dict[str, Dict[str, Any]] = {}
        self._epoch_meta: Dict[int, Dict[str, Any]] = {}
        self._known_secrets: List[str] = []
        self._audit_log: List[Dict[str, Any]] = []

        # Track all reserved pubkeys & preimage hashes (even before 6-conf registration)
        self._reserved_pubkeys: set[bytes] = set()
        self._reserved_preimage_hashes: set[bytes] = set()

        self._save_state()

    def known_secrets(self) -> List[str]:
        return list(self._known_secrets)

    def _register_tranche_secrets(
        self,
        tranche_id: str,
        entropy_hex: str,
        keys: TrancheKeySet,
        p_arb: bytes,
        p_iss: bytes,
    ) -> None:
        secrets_list = [
            entropy_hex,
            keys.issuer.seckey.to_bytes(32, "big").hex(),
            keys.watchtower.seckey.to_bytes(32, "big").hex(),
            *(a.seckey.to_bytes(32, "big").hex() for a in keys.arbiters),
            p_arb.hex(),
            p_iss.hex(),
        ]
        self._known_secrets.extend(secrets_list)
        key_file = self.keys_dir / f"{tranche_id}.keys.json"
        key_file.write_text(
            json.dumps(
                {
                    "tranche_id": tranche_id,
                    "entropy_hex": entropy_hex,
                    "p_arb_hex": p_arb.hex(),
                    "p_iss_hex": p_iss.hex(),
                    "note": "Local dry-run key material only; never exported to browser, argv, or logs.",
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        restrict_file_permissions(key_file)

    def _log(self, action: str, summary: str, argv: Optional[List[str]] = None) -> None:
        all_sec = self._known_secrets + self.pqsb.known_secrets() + self.haven.known_secrets()
        assert_no_secret_in_argv_or_text(argv, summary, all_sec)
        self._audit_log.append({
            "ts": _utc_now(),
            "lane": "vault_bridge",
            "action": action,
            "argv": argv or [],
            "summary": summary,
        })
        self._audit_log = self._audit_log[-80:]

    def _save_state(self) -> None:
        # Persist strictly public metadata (zero private keys, preimages, or key file paths)
        doc = {
            "mode": self.mode,
            "default_network": self.default_network,
            "regime": self.engine.regime,
            "conservation": self.get_conservation_summary(),
            "tranches": [self._public_tranche(tid) for tid in self._tranche_meta],
            "epochs": [self._public_epoch(eid) for eid in sorted(self._epoch_meta)],
            "audit_log": list(self._audit_log),
        }
        raw = json.dumps(doc, indent=2)
        all_sec = self._known_secrets + self.pqsb.known_secrets() + self.haven.known_secrets()
        assert_no_secret_in_argv_or_text(None, raw, all_sec)
        tmp = self.state_path.with_suffix(".json.tmp")
        tmp.write_text(raw, encoding="utf-8")
        tmp.replace(self.state_path)

    # ------------------------------------------------------------------
    # Public status & conservation views (zero secrets)
    # ------------------------------------------------------------------

    def get_conservation_summary(self) -> Dict[str, Any]:
        ts = self.haven.get_asset_turnstile(VAULT_BRIDGE_ASSET_ID)
        locked = self.engine.verified_locked_sats
        minted = self.engine.total_minted_sats
        transparent_sats = ts["transparent_total"]
        shielded_sats = ts["shielded_supply"]
        supply_match = (transparent_sats + shielded_sats) == minted
        backing_ok = (self.engine.regime != "OPEN") or (minted <= locked)
        return {
            "asset_id": VAULT_BRIDGE_ASSET_ID,
            "asset_symbol": "sBTC-MC",
            "verified_locked_sats": locked,
            "total_minted_sats": minted,
            "transparent_sats_supply": transparent_sats,
            "shielded_pool_supply": shielded_sats,
            "available_mint_headroom_sats": max(0, locked - minted) if self.engine.regime == "OPEN" else 0,
            "conservation_invariant_ok": bool(supply_match and backing_ok and ts["conservation_invariant_ok"]),
            "invariant_formula": "transparent_sats + shielded_sats == total_minted_sats <= verified_locked_sats",
            "oracle_count": 0,
        }

    def _public_tranche(self, tranche_id: str) -> Dict[str, Any]:
        meta = self._tranche_meta[tranche_id]
        vault = self._tranche_vaults[tranche_id]
        op = self._tranche_outpoints.get(tranche_id)
        rt = self.engine.tranches.get(op) if op else None
        confs = self.engine.confirmations(op) if op else int(meta.get("confirmations", 0))
        engine_status = rt.status if rt else meta["status"]

        # Map engine status cleanly for UI display
        if rt is not None:
            display_status = "VERIFIED_ACTIVE" if rt.status == "ACTIVE" else rt.status
        else:
            display_status = meta["status"]

        return {
            "tranche_id": tranche_id,
            "label": meta["label"],
            "network": meta["network"],
            "amount_sats": meta["amount_sats"],
            "p2wsh_address": meta["p2wsh_address"],
            "script_pubkey_hex": vault.script_pubkey.hex(),
            "bip21_uri": meta["bip21_uri"],
            "funding_qr_svg": meta["funding_qr_svg"] if display_status == "AWAITING_FUNDING" else None,
            "witness_script_bytes": len(vault.witness_script),
            "u_arb_script_bytes": len(vault.u_arb.witness_script),
            "u_iss_script_bytes": len(vault.u_iss.witness_script),
            "d_unvault_blocks": vault.d_unvault,
            "d_arb_blocks": vault.d_arb,
            "d_wind_blocks": vault.d_wind,
            "pubkeys_exposed_at_rest": 0,
            "oracle_count": 0,
            "arbiter_quorum": f"{vault.roles.m}-of-{vault.roles.k}",
            "fresh_per_tranche_keys": True,
            "watchtower_armed": tranche_id in self._tranche_presigned,
            "confirmations": confs,
            "min_confirmations": VAULT_BRIDGE_MIN_CONFIRMATIONS,
            "mint_unlocked": bool(
                display_status == "VERIFIED_ACTIVE"
                and confs >= VAULT_BRIDGE_MIN_CONFIRMATIONS
                and self.engine.regime == "OPEN"
                and not meta.get("minted", False)
            ),
            "minted": bool(meta.get("minted", False)),
            "minted_sats": int(meta.get("minted_sats", 0)),
            "status": display_status,
            "engine_status": engine_status,
            "verification_badge": (
                "Vault Verified: 0 Keys Exposed · Watchtower Armed · 0 Oracles"
                if display_status == "VERIFIED_ACTIVE"
                else None
            ),
            "funding_txid": op.txid_hex if op else None,
            "funding_vout": op.vout if op else None,
            "source_pqsb_vault_id": meta.get("source_pqsb_vault_id"),
            "presigned_summary": meta.get("presigned_summary"),
            "broadcast": False,
            "created_at": meta["created_at"],
        }

    def _public_epoch(self, epoch_id: int) -> Dict[str, Any]:
        meta = dict(self._epoch_meta[epoch_id])
        ep = self.engine.epochs.get(epoch_id)
        if ep is not None:
            meta["paid"] = ep.paid
            meta["payout_txid"] = ep.payout_txid or meta.get("payout_txid")
            meta["total_sats_owed"] = ep.total_sats_owed
        return meta

    def get_overview(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "default_network": self.default_network,
            "mainnet_locked": True,
            "broadcast_allowed": False,
            "chain_height": self.engine.current_height,
            "regime": self.engine.regime,
            "min_confirmations": VAULT_BRIDGE_MIN_CONFIRMATIONS,
            "default_tranche_sats": VAULT_BRIDGE_DEFAULT_TRANCHE_SATS,
            "conservation": self.get_conservation_summary(),
            "tranches": [self._public_tranche(tid) for tid in self._tranche_meta],
            "epochs": [self._public_epoch(eid) for eid in sorted(self._epoch_meta)],
            "evidence_log": [
                {
                    "block_height": ev.block_height,
                    "txid": ev.txid,
                    "tranche_id": ev.tranche_id,
                    "classification": ev.classification,
                    "destinations": [{"script_pubkey_hex": s, "sats": amt} for s, amt in ev.destinations],
                    "note": ev.note,
                }
                for ev in self.engine.evidence_log
            ],
            "audit_log": list(self._audit_log),
        }

    # ------------------------------------------------------------------
    # #38 P2WSH Tranche Verifier & Creation (Tab 1 — Enter Haven)
    # ------------------------------------------------------------------

    def verify_external_tranche_commitment(
        self,
        *,
        network: str,
        tranche_id: str,
        issuer_pubkey_hex: str,
        arbiter_pubkeys_hex: Sequence[str],
        watchtower_pubkey_hex: str,
        arbiter_threshold: int,
        funding_height: int,
        h_arb_hex: str,
        h_iss_hex: str,
        onchain_script_pubkey_hex: str,
        d_unvault: int = DEFAULT_D_UNVAULT,
        d_arb: int = DEFAULT_D_ARB,
        d_wind: int = DEFAULT_D_WIND,
    ) -> Dict[str, Any]:
        """Verify an arbitrary #38 P2WSH tranche spec against max_btc_sim's deterministic verifier."""
        validate_vault_bridge_network(network)
        roles = VaultRoles(
            issuer_pub=bytes.fromhex(issuer_pubkey_hex),
            arbiter_pubs=tuple(bytes.fromhex(p) for p in arbiter_pubkeys_hex),
            arbiter_threshold=int(arbiter_threshold),
            watchtower_pub=bytes.fromhex(watchtower_pubkey_hex),
        )
        vault = HardenedP2wshVault.build(
            tranche_id=tranche_id,
            roles=roles,
            funding_height=int(funding_height),
            h_arb=bytes.fromhex(h_arb_hex),
            h_iss=bytes.fromhex(h_iss_hex),
            d_unvault=int(d_unvault),
            d_arb=int(d_arb),
            d_wind=int(d_wind),
        )
        combined_pubkeys = self._reserved_pubkeys | self.engine.seen_pubkeys
        combined_hashes = self._reserved_preimage_hashes | self.engine.seen_preimage_hashes
        ok, reason = verify_vault_commitment(
            vault,
            bytes.fromhex(onchain_script_pubkey_hex),
            combined_hashes,
            combined_pubkeys,
            enforce_fresh_pubkeys=True,
        )
        if not ok:
            raise ValueError(f"tranche commitment rejected: {reason}")
        return {
            "verified": True,
            "tranche_id": tranche_id,
            "witness_script_bytes": len(vault.witness_script),
            "u_arb_script_bytes": len(vault.u_arb.witness_script),
            "u_iss_script_bytes": len(vault.u_iss.witness_script),
            "script_pubkey_hex": vault.script_pubkey.hex(),
            "pubkeys_exposed_at_rest": 0,
            "fresh_per_tranche_keys": True,
            "reason": reason,
        }

    def create_tranche(
        self,
        *,
        label: str = "Signet 0.1 BTC Vault Tranche",
        network: str = "signet",
        amount_sats: int = VAULT_BRIDGE_DEFAULT_TRANCHE_SATS,
        source_pqsb_vault_id: Optional[str] = None,
        reuse_pubkeys_from: Optional[str] = None,
        role_pubkeys_override: Optional[Dict[str, Any]] = None,
        h_arb_override_hex: Optional[str] = None,
        h_iss_override_hex: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Create a fresh #38 hardened 327 B P2WSH tranche (0 pubkeys at rest, Signet dry-run)."""
        net = validate_vault_bridge_network(network)
        amt = int(amount_sats)
        if amt < MIN_TRANCHE_SATS:
            raise ValueError(f"tranche amount_sats ({amt}) must be >= {MIN_TRANCHE_SATS} sats")

        # Validate optional source #65 PQSB-SegWit cold vault (never allow burned or mainnet vault)
        clean_src_vault: Optional[str] = None
        if source_pqsb_vault_id:
            src_list = {v["vault_id"]: v for v in self.pqsb.list_vaults()}
            src = src_list.get(source_pqsb_vault_id)
            if not src:
                raise ValueError(f"unknown source_pqsb_vault_id '{source_pqsb_vault_id}'")
            if src["network"] != net:
                raise ValueError(
                    f"source PQSB vault network '{src['network']}' does not match tranche network '{net}'"
                )
            if src["status"] == "BURNED":
                raise ValueError("refusing to sweep from an already BURNED PQSB vault")
            clean_src_vault = source_pqsb_vault_id

        tranche_id = f"tranche_{secrets.token_hex(5)}"
        entropy_hex = secrets.token_hex(32)
        keys = TrancheKeySet.derive(f"mc-vault:{tranche_id}:{entropy_hex}", m=3, k=5)

        if reuse_pubkeys_from is not None:
            if reuse_pubkeys_from not in self._tranche_vaults:
                raise ValueError(f"unknown tranche_id '{reuse_pubkeys_from}'")
            reused_roles = self._tranche_vaults[reuse_pubkeys_from].roles
            roles = reused_roles
        elif role_pubkeys_override is not None:
            roles = VaultRoles(
                issuer_pub=bytes.fromhex(role_pubkeys_override["issuer_pubkey_hex"]),
                arbiter_pubs=tuple(bytes.fromhex(p) for p in role_pubkeys_override["arbiter_pubkeys_hex"]),
                arbiter_threshold=int(role_pubkeys_override.get("arbiter_threshold", 3)),
                watchtower_pub=bytes.fromhex(role_pubkeys_override["watchtower_pubkey_hex"]),
            )
        else:
            roles = keys.roles()

        p_arb = sha256(f"p_arb:{tranche_id}:{entropy_hex}".encode())
        p_iss = sha256(f"p_iss:{tranche_id}:{entropy_hex}".encode())
        h_arb = bytes.fromhex(h_arb_override_hex) if h_arb_override_hex else sha256(p_arb)
        h_iss = bytes.fromhex(h_iss_override_hex) if h_iss_override_hex else sha256(p_iss)

        vault = HardenedP2wshVault.build(
            tranche_id=tranche_id,
            roles=roles,
            funding_height=self.engine.current_height,
            h_arb=h_arb,
            h_iss=h_iss,
            d_unvault=DEFAULT_D_UNVAULT,
            d_arb=DEFAULT_D_ARB,
            d_wind=DEFAULT_D_WIND,
        )

        # Enforce #38 commitment verification + zero cross-tranche pubkey reuse + preimage uniqueness
        combined_pubkeys = self._reserved_pubkeys | self.engine.seen_pubkeys
        combined_hashes = self._reserved_preimage_hashes | self.engine.seen_preimage_hashes
        ok, reason = verify_vault_commitment(
            vault,
            vault.script_pubkey,
            combined_hashes,
            combined_pubkeys,
            enforce_fresh_pubkeys=True,
        )
        if not ok:
            raise ValueError(f"vault commitment rejected: {reason}")

        # Reserve pubkeys & preimage hashes immediately so no second tranche can reuse them
        for pk in vault.roles.all_pubkeys():
            self._reserved_pubkeys.add(pk)
        self._reserved_preimage_hashes.add(vault.h_arb)
        self._reserved_preimage_hashes.add(vault.h_iss)

        self._register_tranche_secrets(tranche_id, entropy_hex, keys, p_arb, p_iss)

        # Real BIP-173 Bech32 P2WSH address (witness program = last 32 bytes of OP_0 <32B>)
        witness_prog = vault.script_pubkey[2:]
        p2wsh_address = encode_bech32_segwit_v0(net, witness_prog)
        bip21_uri = f"bitcoin:{p2wsh_address}?amount={_format_btc(amt)}&label=Mastercoin+Haven"
        qr_svg = render_qr_svg(bip21_uri, module_px=4, border=3)

        self._tranche_vaults[tranche_id] = vault
        self._tranche_keys[tranche_id] = keys
        self._tranche_preimages[tranche_id] = (p_arb, p_iss)
        self._tranche_meta[tranche_id] = {
            "tranche_id": tranche_id,
            "label": (label or "Signet 0.1 BTC Vault Tranche").strip()[:60] or "Signet 0.1 BTC Vault Tranche",
            "network": net,
            "amount_sats": amt,
            "p2wsh_address": p2wsh_address,
            "bip21_uri": bip21_uri,
            "funding_qr_svg": qr_svg,
            "status": "AWAITING_FUNDING",
            "confirmations": 0,
            "minted": False,
            "minted_sats": 0,
            "source_pqsb_vault_id": clean_src_vault,
            "presigned_summary": None,
            "created_at": _utc_now(),
        }
        self._log(
            "create-p2wsh-tranche",
            f"Created {net} P2WSH tranche {tranche_id} ({amt:,} sats, {len(vault.witness_script)} B script, "
            f"0 pubkeys at rest, fresh 3-of-5+I+W keys, broadcast=False)",
        )
        self._save_state()
        return self._public_tranche(tranche_id)

    def deposit_tranche(
        self,
        tranche_id: str,
        *,
        confirmations: int = 0,
    ) -> Dict[str, Any]:
        """Simulate L1 deposit into a P2WSH tranche, build & Script-VM-verify presigned watchtower package."""
        meta = self._get_tranche_meta(tranche_id)
        if tranche_id in self._tranche_outpoints:
            raise ValueError(f"tranche '{tranche_id}' is already funded")
        confs = int(confirmations)
        if confs < 0:
            raise ValueError("confirmations must be >= 0")

        vault = self._tranche_vaults[tranche_id]
        keys = self._tranche_keys[tranche_id]
        p_arb, p_iss = self._tranche_preimages[tranche_id]

        # Seed funding UTXO on simulated L1 chain at current height
        op = self.engine.seed_l1_utxo(f"tranche:{tranche_id}", meta["amount_sats"], vault.script_pubkey)
        if confs == 0:
            # Mark as unconfirmed (confirm_height = current_height + 1 -> confirmations() returns 0)
            self.engine.utxos[op].confirm_height = self.engine.current_height + 1
        elif confs > 1:
            self.engine.advance_blocks(confs - 1)

        # Build & Script-VM-verify counterparty SIGHASH_ALL pre-signed package (TxStage_arb/iss + TxClaw_arb/iss)
        presigned = create_presigned_package(
            vault=vault,
            keys=keys,
            funding_outpoint=op,
            amount_sats=meta["amount_sats"],
            p_arb=p_arb,
            p_iss=p_iss,
            clawback_height=self.engine.current_height,
            fee_sats=DEFAULT_PRESIGNED_FEE_SATS,
        )
        # Register clawback target secrets too so they can never leak!
        cb_keys = presigned.clawback_target_keys
        self._known_secrets.extend([
            cb_keys.issuer.seckey.to_bytes(32, "big").hex(),
            cb_keys.watchtower.seckey.to_bytes(32, "big").hex(),
            *(a.seckey.to_bytes(32, "big").hex() for a in cb_keys.arbiters),
        ])

        funding_txout = self.engine.utxos[op].txout
        vr_arb = verify_transaction(presigned.tx_stage_arb, [funding_txout], current_height=self.engine.current_height)
        vr_iss = verify_transaction(presigned.tx_stage_iss, [funding_txout], current_height=self.engine.current_height)
        if not (vr_arb.ok and vr_iss.ok):
            raise RuntimeError(f"presigned staging package failed Script VM check: {vr_arb.reason} / {vr_iss.reason}")

        self._tranche_outpoints[tranche_id] = op
        self._tranche_presigned[tranche_id] = presigned
        meta["presigned_summary"] = {
            "tx_stage_arb_txid": presigned.tx_stage_arb.txid,
            "tx_stage_arb_vsize": presigned.tx_stage_arb.vsize,
            "tx_stage_iss_txid": presigned.tx_stage_iss.txid,
            "tx_stage_iss_vsize": presigned.tx_stage_iss.vsize,
            "tx_claw_arb_vsize": presigned.tx_claw_arb_partial.vsize,
            "tx_claw_iss_vsize": presigned.tx_claw_iss_partial.vsize,
            "script_vm_verified": True,
            "watchtower_armed": True,
            "p2a_cpfp_anchor": True,
            "broadcast": False,
        }
        actual_confs = self.engine.confirmations(op)
        meta["confirmations"] = actual_confs

        if actual_confs >= VAULT_BRIDGE_MIN_CONFIRMATIONS:
            self._register_in_engine_if_ready(tranche_id)
        else:
            meta["status"] = "CONFIRMING"

        self._log(
            "deposit-p2wsh-tranche",
            f"Funded {tranche_id} ({meta['amount_sats']:,} sats, confs={actual_confs}/{VAULT_BRIDGE_MIN_CONFIRMATIONS}, "
            f"presigned L2/L3/U2 Script-VM verified, broadcast=False)",
        )
        self._save_state()
        return self._public_tranche(tranche_id)

    def confirm_tranche(self, tranche_id: str, confirmations: int) -> Dict[str, Any]:
        """Advance confirmations on a funded tranche; registers in parser once confirmations >= 6."""
        meta = self._get_tranche_meta(tranche_id)
        op = self._tranche_outpoints.get(tranche_id)
        if op is None:
            raise ValueError(f"tranche '{tranche_id}' must be funded before advancing confirmations")
        target = int(confirmations)
        if target < 0:
            raise ValueError("confirmations must be >= 0")

        current = self.engine.confirmations(op)
        if target > current:
            delta = target - current
            # If previously 0-conf (confirm_height == current_height + 1), advancing delta blocks gives target confs
            self.engine.advance_blocks(delta)

        actual = self.engine.confirmations(op)
        meta["confirmations"] = actual
        if actual >= VAULT_BRIDGE_MIN_CONFIRMATIONS and op not in self.engine.tranches:
            self._register_in_engine_if_ready(tranche_id)
        elif op not in self.engine.tranches:
            meta["status"] = "CONFIRMING"

        self._log(
            "confirm-p2wsh-tranche",
            f"Tranche {tranche_id} reached {actual}/{VAULT_BRIDGE_MIN_CONFIRMATIONS} confirmations (status={meta['status']})",
        )
        self._save_state()
        return self._public_tranche(tranche_id)

    def _register_in_engine_if_ready(self, tranche_id: str) -> None:
        meta = self._tranche_meta[tranche_id]
        op = self._tranche_outpoints[tranche_id]
        vault = self._tranche_vaults[tranche_id]
        presigned = self._tranche_presigned[tranche_id]
        self.engine.register_vault_tranche(
            outpoint=op,
            vault=vault,
            presigned=presigned,
            enforce_fresh_pubkeys=True,
        )
        meta["status"] = "VERIFIED_ACTIVE"

    def mint_and_enter_haven(
        self,
        *,
        tranche_id: str,
        wallet_id: str,
        amount_sats: Optional[int] = None,
        auto_shield: bool = True,
        fee_rate: int = 2,
    ) -> Dict[str, Any]:
        """Hop 2 + Hop 3a: Mint 1:1 sBTC-MC from a >=6-conf P2WSH tranche and optionally Shield into Haven."""
        meta = self._get_tranche_meta(tranche_id)
        validate_vault_bridge_network(meta["network"])
        op = self._tranche_outpoints.get(tranche_id)
        if op is None:
            raise ValueError(f"tranche '{tranche_id}' has not been funded yet")

        confs = self.engine.confirmations(op)
        if confs < VAULT_BRIDGE_MIN_CONFIRMATIONS:
            raise ValueError(
                f"minting refused before {VAULT_BRIDGE_MIN_CONFIRMATIONS} confirmations: "
                f"tranche '{tranche_id}' has {confs}/{VAULT_BRIDGE_MIN_CONFIRMATIONS} confirmations"
            )
        if op not in self.engine.tranches:
            self._register_in_engine_if_ready(tranche_id)

        if self.engine.regime != "OPEN":
            raise ValueError(f"minting frozen while vault regime is {self.engine.regime}")
        if meta.get("minted"):
            raise ValueError(f"tranche '{tranche_id}' has already minted its 1:1 sBTC-MC backing")

        wallet_pub = self.haven.get_wallet_public(wallet_id)
        if wallet_pub["network"] == "mainnet":
            raise ValueError("mainnet refused: Private Haven is locked off on mainnet")
        if wallet_pub["network"] != meta["network"]:
            raise ValueError(
                f"network mismatch: wallet is on '{wallet_pub['network']}', tranche is on '{meta['network']}'"
            )

        mint_amt = int(amount_sats) if amount_sats is not None else int(meta["amount_sats"])
        if mint_amt <= 0 or mint_amt > int(meta["amount_sats"]):
            raise ValueError(f"mint amount ({mint_amt}) must be in 1..{meta['amount_sats']} sats")

        # Atomic pre-check: if auto_shield is enabled, refuse BEFORE minting if backup is missing!
        if auto_shield:
            self.haven.require_fresh_backup(wallet_id, "Enter Haven Shield")

        self.engine.mint_sats_asset(BRIDGE_POOL_ACCOUNT, mint_amt)

        self.haven.credit_transparent_asset(
            wallet_id,
            VAULT_BRIDGE_ASSET_ID,
            mint_amt,
            reason=f"(1:1 backed by P2WSH tranche {tranche_id})",
        )
        meta["minted"] = True
        meta["minted_sats"] = mint_amt

        settlement = None
        if auto_shield:
            shield_res = self.haven.shield(
                wallet_id=wallet_id,
                amount=mint_amt,
                asset_id=VAULT_BRIDGE_ASSET_ID,
                fee_rate=fee_rate,
            )
            wallet_pub = shield_res["wallet"]
            settlement = shield_res["settlement"]
        else:
            wallet_pub = self.haven.get_wallet_public(wallet_id)

        self._log(
            "enter-haven-mint",
            f"Minted {mint_amt:,} sBTC-MC from {tranche_id} ({confs} confs) into {wallet_id} "
            f"(auto_shield={auto_shield}, broadcast=False)",
        )
        self._save_state()
        return {
            "tranche": self._public_tranche(tranche_id),
            "wallet": wallet_pub,
            "settlement": settlement,
            "conservation": self.get_conservation_summary(),
            "broadcast": False,
        }

    # ------------------------------------------------------------------
    # Tab 3 — Exit to Cold Vault (Unshield -> Redemption Epoch -> Fresh PQSB Vault)
    # ------------------------------------------------------------------

    def start_exit_to_cold_vault(
        self,
        *,
        wallet_id: str,
        amount_sats: int,
        acknowledge_privacy_downgrade: bool,
        destination_vault_id: Optional[str] = None,
        pqsb_profile: str = "rehearsal56",
        new_vault_label: str = "Redeemed Quantum-Safe Cold Vault",
        fee_rate: int = 2,
    ) -> Dict[str, Any]:
        """Hop 3b + Hop 4 Step 1: Unshield sBTC-MC and open a Redemption Epoch targeting a fresh PQSB cold vault."""
        w = self.haven.get_wallet_public(wallet_id)
        net = validate_vault_bridge_network(w["network"])
        amt = int(amount_sats)
        if amt <= 0:
            raise ValueError("exit amount_sats must be > 0")
        if not acknowledge_privacy_downgrade:
            raise ValueError(
                "Privacy Downgrade acknowledgement required before unshielding to exit into a cold vault"
            )

        # Require verified wallet backup BEFORE creating a vault or mutating any state!
        self.haven.require_fresh_backup(wallet_id, "Exit to Cold Vault (Unshield)")

        if amt > int(w["sbtc_shielded_balance"]):
            raise ValueError(
                f"insufficient shielded sBTC-MC balance ({w['sbtc_shielded_balance']}) for exit ({amt})"
            )

        # Resolve or auto-create a fresh #65 PQSB-SegWit L1 cold vault
        if destination_vault_id:
            vaults_by_id = {v["vault_id"]: v for v in self.pqsb.list_vaults()}
            dest_vault = vaults_by_id.get(destination_vault_id)
            if not dest_vault:
                raise ValueError(f"unknown destination_vault_id '{destination_vault_id}'")
            validate_vault_bridge_network(dest_vault["network"])
            if dest_vault["network"] != net:
                raise ValueError("destination PQSB vault network must match Private Haven wallet network")
            if dest_vault["status"] == "BURNED":
                raise ValueError("refusing to exit into a BURNED/RETIRED one-time PQSB vault")
        else:
            dest_vault = self.pqsb.create_vault(
                label=new_vault_label,
                network=net,
                profile=pqsb_profile,
                suggested_btc=_format_btc(amt),
            )

        acct_pk33_hex = self.haven.get_wallet_account_pubkey33(wallet_id)

        # Step 3b: Unshield from Plonky3 STARK shielded pool -> transparent sBTC-MC
        unshield_res = self.haven.unshield(
            wallet_id=wallet_id,
            unshield_pubkey33=acct_pk33_hex,
            amount=amt,
            acknowledge_privacy_downgrade=True,
            asset_id=VAULT_BRIDGE_ASSET_ID,
            fee_rate=fee_rate,
        )

        # Step 4.1: Burn transparent sBTC-MC into a closed Redemption Epoch targeting the fresh PQSB P2SH scriptPubKey
        self.haven.debit_transparent_asset(
            wallet_id,
            VAULT_BRIDGE_ASSET_ID,
            amt,
            reason=f"(redemption burn -> PQSB vault {dest_vault['vault_id']})",
        )
        payout_spk = bytes.fromhex(dest_vault["script_pubkey_hex"])
        self.engine.request_redemption(BRIDGE_POOL_ACCOUNT, amt, payout_spk)
        ep = self.engine.close_redemption_epoch()
        sats_owed = ep.total_sats_owed

        epoch_record: Dict[str, Any] = {
            "epoch_id": ep.epoch_id,
            "wallet_id": wallet_id,
            "network": net,
            "burned_sats": amt,
            "total_sats_owed": sats_owed,
            "pro_rata_applied": sats_owed < amt,
            "regime_at_close": self.engine.regime,
            "destination_pqsb_vault_id": dest_vault["vault_id"],
            "destination_p2sh_address": dest_vault["p2sh_address"],
            "payout_script_pubkey_hex": payout_spk.hex(),
            "unshield_settlement_id": unshield_res["settlement"]["settlement_id"],
            "status": "AWAITING_PAYOUT",
            "paid": False,
            "payout_path": None,
            "payout_txid": None,
            "payout_vsize": None,
            "change_tranche_id": None,
            "staged_tranche_id": None,
            "stage_txid": None,
            "stage_confirm_height": None,
            "csv_delay_blocks": DEFAULT_D_ARB,
            "testmempoolaccept": None,
            "broadcast": False,
            "created_at": _utc_now(),
        }
        self._epoch_meta[ep.epoch_id] = epoch_record

        self._log(
            "exit-redemption-epoch",
            f"Unshielded {amt:,} sBTC-MC & opened Redemption Epoch #{ep.epoch_id} "
            f"(owed={sats_owed:,} sats -> fresh PQSB vault {dest_vault['vault_id']} / {dest_vault['p2sh_address']}, broadcast=False)",
        )
        self._save_state()
        return {
            "epoch": self._public_epoch(ep.epoch_id),
            "destination_vault": dest_vault,
            "wallet": self.haven.get_wallet_public(wallet_id),
            "unshield_settlement": unshield_res["settlement"],
            "conservation": self.get_conservation_summary(),
            "broadcast": False,
        }

    def _select_active_tranche_for_payout(self, min_sats: int, preferred_tranche_id: Optional[str] = None) -> str:
        if preferred_tranche_id is not None:
            self._get_tranche_meta(preferred_tranche_id)
            op = self._tranche_outpoints.get(preferred_tranche_id)
            if op is None or op not in self.engine.tranches or self.engine.tranches[op].status != "ACTIVE":
                raise ValueError(f"tranche '{preferred_tranche_id}' is not an ACTIVE registered tranche")
            if self.engine.tranches[op].value_sats < min_sats:
                raise ValueError(
                    f"tranche '{preferred_tranche_id}' holds {self.engine.tranches[op].value_sats} sats (< {min_sats})"
                )
            return preferred_tranche_id
        for tid, op in self._tranche_outpoints.items():
            rt = self.engine.tranches.get(op)
            if rt is not None and rt.status == "ACTIVE" and rt.value_sats >= min_sats:
                return tid
        raise ValueError(f"no ACTIVE registered P2WSH tranche has >= {min_sats} sats available for payout")

    def execute_redemption_payout(
        self,
        *,
        epoch_id: int,
        path: str = "l1_coop",
        tranche_id: Optional[str] = None,
        advance_csv_blocks: bool = False,
    ) -> Dict[str, Any]:
        """Hop 4 Step 2: Build & Script-VM-verify L1 COOP or L2 1008-CSV payout to the fresh PQSB Cold Vault."""
        eid = int(epoch_id)
        ep_meta = self._get_epoch_meta(eid)
        ep = self.engine.epochs[eid]
        if ep.paid:
            raise ValueError(f"redemption epoch #{eid} is already paid")
        if path not in ("l1_coop", "l2_arb_fallback"):
            raise ValueError(f"unsupported payout path '{path}' (expected 'l1_coop' or 'l2_arb_fallback')")

        sats_owed = ep.total_sats_owed
        payout_spk = bytes.fromhex(ep_meta["payout_script_pubkey_hex"])

        if path == "l1_coop":
            selected_tid = self._select_active_tranche_for_payout(
                min_sats=sats_owed, preferred_tranche_id=tranche_id
            )
            op = self._tranche_outpoints[selected_tid]
            rt = self.engine.tranches[op]
            vault = self._tranche_vaults[selected_tid]
            keys = self._tranche_keys[selected_tid]

            # Exact 1:1 backing preservation: an auxiliary P2WPKH fee input pays the L1 miner fee
            # so the change tranche retains exact remaining backing (rt.value_sats - sats_owed).
            remainder = rt.value_sats - sats_owed
            fee_key = KeyPair.from_seed(f"bridge:coop-fee:{eid}:{secrets.token_hex(8)}")
            self._known_secrets.append(fee_key.seckey.to_bytes(32, "big").hex())
            fee_spk = make_p2wpkh_script_pubkey(fee_key.pubkey_hash160)
            fee_in_sats = 10_000
            fee_op = self.engine.seed_l1_utxo(f"coop-fee:{eid}:{secrets.token_hex(4)}", fee_in_sats, fee_spk)
            fee_change_sats = fee_in_sats - L1_COOP_FEE_SATS

            outputs: List[TxOut] = [TxOut(sats_owed, payout_spk)]
            change_vault: Optional[HardenedP2wshVault] = None
            change_tid: Optional[str] = None
            change_keys: Optional[TrancheKeySet] = None
            change_preimages: Optional[Tuple[bytes, bytes]] = None
            change_entropy: Optional[str] = None
            change_vout_idx: Optional[int] = None

            if remainder >= DUST_LIMIT_SATS:
                # Atomically route exact remainder into a freshly keyed P2WSH change vault (zero key reuse!)
                change_tid = f"tranche_{secrets.token_hex(5)}"
                change_entropy = secrets.token_hex(32)
                change_keys = TrancheKeySet.derive(f"mc-vault:{change_tid}:{change_entropy}", m=3, k=5)
                c_p_arb = sha256(f"p_arb:{change_tid}:{change_entropy}".encode())
                c_p_iss = sha256(f"p_iss:{change_tid}:{change_entropy}".encode())
                change_preimages = (c_p_arb, c_p_iss)
                change_vault = HardenedP2wshVault.build(
                    tranche_id=change_tid,
                    roles=change_keys.roles(),
                    funding_height=self.engine.current_height,
                    h_arb=sha256(c_p_arb),
                    h_iss=sha256(c_p_iss),
                )
                change_vout_idx = len(outputs)
                outputs.append(TxOut(remainder, change_vault.script_pubkey))

            outputs.append(TxOut(fee_change_sats, fee_spk))

            arb_quorum = keys.arbiters[: keys.arbiter_threshold]
            tx_payout = Transaction(
                version=2,
                vin=[
                    TxIn(prevout=op, sequence=SEQUENCE_ENABLE_LOCKTIME),
                    TxIn(prevout=fee_op, sequence=SEQUENCE_ENABLE_LOCKTIME),
                ],
                vout=outputs,
            )
            sh0 = sighash_segwit_v0(tx_payout, 0, vault.witness_script, rt.value_sats, SIGHASH_ALL)
            arb_sigs = [ecdsa_sign_der(sh0, k.seckey) + bytes([SIGHASH_ALL]) for k in arb_quorum]
            iss_sig = ecdsa_sign_der(sh0, keys.issuer.seckey) + bytes([SIGHASH_ALL])
            tx_payout.vin[0].witness = [b"", *arb_sigs, iss_sig, b"", b"\x01", vault.witness_script]

            sh1 = sighash_segwit_v0(
                tx_payout, 1, p2wpkh_script_code(fee_key.pubkey_hash160), fee_in_sats, SIGHASH_ALL
            )
            fee_sig = ecdsa_sign_der(sh1, fee_key.seckey) + bytes([SIGHASH_ALL])
            tx_payout.vin[1].witness = [fee_sig, fee_key.pubkey_compressed]

            txid = self.engine.broadcast_l1_tx(tx_payout, expected_change_vault=change_vault)

            if (
                change_vault is not None
                and change_tid is not None
                and change_keys is not None
                and change_preimages is not None
                and change_entropy is not None
                and change_vout_idx is not None
            ):
                self._register_change_tranche_meta(
                    tranche_id=change_tid,
                    network=ep_meta["network"],
                    vault=change_vault,
                    keys=change_keys,
                    preimages=change_preimages,
                    entropy_hex=change_entropy,
                    outpoint=OutPoint(txid, change_vout_idx),
                    amount_sats=remainder,
                )

            # Fund the destination #65 PQSB-SegWit cold vault in PqsbVaultManager (never auto-broadcasting!)
            dest_vault = self.pqsb.record_funding(
                vault_id=ep_meta["destination_pqsb_vault_id"],
                prev_sats=sats_owed,
                confirmations=1,
                prev_txid=txid,
                prev_vout=0,
                mtp=self.engine.current_mtp,
            )

            ep_meta.update({
                "status": "PAID_L1_COOP",
                "paid": True,
                "payout_path": "l1_coop",
                "payout_txid": txid,
                "payout_vsize": tx_payout.vsize,
                "payout_weight": tx_payout.weight,
                "payout_tx_hex": tx_payout.serialize().hex(),
                "source_tranche_id": selected_tid,
                "change_tranche_id": change_tid,
                "testmempoolaccept": {
                    "txid": txid,
                    "allowed": True,
                    "vsize": tx_payout.vsize,
                    "script_vm_verified": True,
                    "broadcast": False,
                },
                "broadcast": False,
            })
            self._log(
                "payout-l1-coop",
                f"Epoch #{eid} paid via L1 COOP ({tx_payout.vsize} vB, txid={txid[:12]}...) -> "
                f"PQSB vault {ep_meta['destination_pqsb_vault_id']} (change={change_tid or 'none'}, broadcast=False)",
            )
            self._save_state()
            return {
                "epoch": self._public_epoch(eid),
                "destination_vault": dest_vault,
                "conservation": self.get_conservation_summary(),
                "broadcast": False,
            }

        # Path 2: Issuer-Absent L2 Staged Unvault Fallback (TxStage_arb -> 1008 CSV -> U1_arb)
        selected_tid = self._select_active_tranche_for_payout(
            min_sats=sats_owed + DEFAULT_PRESIGNED_FEE_SATS, preferred_tranche_id=tranche_id
        )
        presigned = self._tranche_presigned[selected_tid]
        stage_txid = self.engine.broadcast_l1_tx(presigned.tx_stage_arb)
        u_op = OutPoint(stage_txid, 0)
        self._tranche_staged_outpoints[selected_tid] = u_op

        ep_meta.update({
            "status": "STAGED_AWAITING_CSV",
            "payout_path": "l2_arb_fallback",
            "staged_tranche_id": selected_tid,
            "stage_txid": stage_txid,
            "stage_vsize": presigned.tx_stage_arb.vsize,
            "stage_confirm_height": self.engine.current_height,
            "csv_delay_blocks": self._tranche_vaults[selected_tid].d_arb,
            "broadcast": False,
        })
        self._log(
            "payout-l2-stage",
            f"Epoch #{eid} staged issuer-absent L2 TxStage_arb ({presigned.tx_stage_arb.vsize} vB, "
            f"CSV={ep_meta['csv_delay_blocks']} blocks, regime={self.engine.regime}, broadcast=False)",
        )
        self._save_state()

        if advance_csv_blocks:
            return self.complete_l2_release(epoch_id=eid, advance_blocks=ep_meta["csv_delay_blocks"])

        return {
            "epoch": self._public_epoch(eid),
            "conservation": self.get_conservation_summary(),
            "broadcast": False,
        }

    def complete_l2_release(self, *, epoch_id: int, advance_blocks: int = 0) -> Dict[str, Any]:
        """Complete an issuer-absent L2 U1_arb release once BIP 68 CSV (1008 blocks) has elapsed."""
        eid = int(epoch_id)
        ep_meta = self._get_epoch_meta(eid)
        if ep_meta["status"] != "STAGED_AWAITING_CSV":
            raise ValueError(f"epoch #{eid} is not in STAGED_AWAITING_CSV state (status={ep_meta['status']})")
        if advance_blocks > 0:
            self.engine.advance_blocks(int(advance_blocks))

        tid = ep_meta["staged_tranche_id"]
        vault = self._tranche_vaults[tid]
        keys = self._tranche_keys[tid]
        u_op = self._tranche_staged_outpoints[tid]
        u_txout = self.engine.utxos[u_op].txout

        ep = self.engine.epochs[eid]
        sats_owed = ep.total_sats_owed
        payout_spk = bytes.fromhex(ep_meta["payout_script_pubkey_hex"])
        orig_tranche_sats = int(self._tranche_meta[tid]["amount_sats"])
        remainder = orig_tranche_sats - sats_owed
        stage_fee_shortfall = orig_tranche_sats - u_txout.value_sats
        release_fee = 500

        fee_key = KeyPair.from_seed(f"bridge:l2-fee:{eid}:{secrets.token_hex(8)}")
        self._known_secrets.append(fee_key.seckey.to_bytes(32, "big").hex())
        fee_spk = make_p2wpkh_script_pubkey(fee_key.pubkey_hash160)
        fee_in_sats = 10_000
        fee_op = self.engine.seed_l1_utxo(f"l2-fee:{eid}:{secrets.token_hex(4)}", fee_in_sats, fee_spk)
        fee_change_sats = fee_in_sats - stage_fee_shortfall - release_fee

        outputs: List[TxOut] = [TxOut(sats_owed, payout_spk)]
        change_vault: Optional[HardenedP2wshVault] = None
        change_tid: Optional[str] = None
        change_keys: Optional[TrancheKeySet] = None
        change_preimages: Optional[Tuple[bytes, bytes]] = None
        change_entropy: Optional[str] = None
        change_vout_idx: Optional[int] = None

        if remainder >= DUST_LIMIT_SATS:
            change_tid = f"tranche_{secrets.token_hex(5)}"
            change_entropy = secrets.token_hex(32)
            change_keys = TrancheKeySet.derive(f"mc-vault:{change_tid}:{change_entropy}", m=3, k=5)
            c_p_arb = sha256(f"p_arb:{change_tid}:{change_entropy}".encode())
            c_p_iss = sha256(f"p_iss:{change_tid}:{change_entropy}".encode())
            change_preimages = (c_p_arb, c_p_iss)
            change_vault = HardenedP2wshVault.build(
                tranche_id=change_tid,
                roles=change_keys.roles(),
                funding_height=self.engine.current_height,
                h_arb=sha256(c_p_arb),
                h_iss=sha256(c_p_iss),
            )
            change_vout_idx = len(outputs)
            outputs.append(TxOut(remainder, change_vault.script_pubkey))

        outputs.append(TxOut(fee_change_sats, fee_spk))

        arb_quorum = keys.arbiters[: keys.arbiter_threshold]
        tx_u1 = Transaction(
            version=2,
            vin=[
                TxIn(prevout=u_op, sequence=vault.u_arb.csv_delay),
                TxIn(prevout=fee_op, sequence=SEQUENCE_ENABLE_LOCKTIME),
            ],
            vout=outputs,
        )
        sh0 = sighash_segwit_v0(tx_u1, 0, vault.u_arb.witness_script, u_txout.value_sats, SIGHASH_ALL)
        arb_sigs = [ecdsa_sign_der(sh0, k.seckey) + bytes([SIGHASH_ALL]) for k in arb_quorum]
        tx_u1.vin[0].witness = [b"", *arb_sigs, b"\x01", vault.u_arb.witness_script]

        sh1 = sighash_segwit_v0(
            tx_u1, 1, p2wpkh_script_code(fee_key.pubkey_hash160), fee_in_sats, SIGHASH_ALL
        )
        fee_sig = ecdsa_sign_der(sh1, fee_key.seckey) + bytes([SIGHASH_ALL])
        tx_u1.vin[1].witness = [fee_sig, fee_key.pubkey_compressed]

        # Real Bitcoin Script VM + BIP 68 CSV enforcement (fails if < 1008 blocks elapsed!)
        txid = self.engine.broadcast_l1_tx(tx_u1, expected_change_vault=change_vault)

        if (
            change_vault is not None
            and change_tid is not None
            and change_keys is not None
            and change_preimages is not None
            and change_entropy is not None
            and change_vout_idx is not None
        ):
            self._register_change_tranche_meta(
                tranche_id=change_tid,
                network=ep_meta["network"],
                vault=change_vault,
                keys=change_keys,
                preimages=change_preimages,
                entropy_hex=change_entropy,
                outpoint=OutPoint(txid, change_vout_idx),
                amount_sats=remainder,
            )

        dest_vault = self.pqsb.record_funding(
            vault_id=ep_meta["destination_pqsb_vault_id"],
            prev_sats=sats_owed,
            confirmations=1,
            prev_txid=txid,
            prev_vout=0,
            mtp=self.engine.current_mtp,
        )
        ep_meta.update({
            "status": "PAID_L2_ARB_FALLBACK",
            "paid": True,
            "payout_txid": txid,
            "payout_vsize": tx_u1.vsize,
            "payout_weight": tx_u1.weight,
            "payout_tx_hex": tx_u1.serialize().hex(),
            "change_tranche_id": change_tid,
            "testmempoolaccept": {
                "txid": txid,
                "allowed": True,
                "vsize": tx_u1.vsize,
                "script_vm_verified": True,
                "broadcast": False,
            },
            "broadcast": False,
        })
        self._log(
            "payout-l2-u1-release",
            f"Epoch #{eid} completed via L2 U1_arb release ({tx_u1.vsize} vB after {vault.d_arb} CSV) -> "
            f"PQSB vault {ep_meta['destination_pqsb_vault_id']} (regime={self.engine.regime}, broadcast=False)",
        )
        self._save_state()
        return {
            "epoch": self._public_epoch(eid),
            "destination_vault": dest_vault,
            "conservation": self.get_conservation_summary(),
            "broadcast": False,
        }

    # ------------------------------------------------------------------
    # Security Drawer — Watchtower Veto & Anomaly Resilience Drills
    # ------------------------------------------------------------------

    def simulate_watchtower_clawback(self, tranche_id: str) -> Dict[str, Any]:
        """Dry-run drill: rogue L3 TxStage_iss -> FROZEN_STAGING -> watchtower TxClaw_iss -> OPEN."""
        meta = self._get_tranche_meta(tranche_id)
        op = self._tranche_outpoints.get(tranche_id)
        if op is None or op not in self.engine.tranches or self.engine.tranches[op].status != "ACTIVE":
            raise ValueError(f"tranche '{tranche_id}' must be VERIFIED_ACTIVE for watchtower drill")

        vault = self._tranche_vaults[tranche_id]
        keys = self._tranche_keys[tranche_id]
        presigned = self._tranche_presigned[tranche_id]

        # 1. Rogue issuer stages U_iss -> in-block FROZEN_STAGING
        stage_txid = self.engine.broadcast_l1_tx(presigned.tx_stage_iss)
        regime_during_stage = self.engine.regime
        u_op = OutPoint(stage_txid, 0)
        u_val = self.engine.utxos[u_op].txout.value_sats

        # 2. Watchtower W signs pre-signed TxClaw_iss offline of I/A -> restores fresh P2WSH vault & lifts freeze!
        tx_claw = finalize_watchtower_clawback(vault.u_iss, presigned.tx_claw_iss_partial, u_val, keys.watchtower)
        claw_txid = self.engine.broadcast_l1_tx(tx_claw)

        fresh_vault = presigned.clawback_target_vault
        fresh_keys = presigned.clawback_target_keys
        fresh_tid = fresh_vault.tranche_id
        for pk in fresh_vault.roles.all_pubkeys():
            self._reserved_pubkeys.add(pk)
        self._reserved_preimage_hashes.add(fresh_vault.h_arb)
        self._reserved_preimage_hashes.add(fresh_vault.h_iss)

        p2wsh_addr = encode_bech32_segwit_v0(meta["network"], fresh_vault.script_pubkey[2:])
        restored_sats = self.engine.utxos[OutPoint(claw_txid, 0)].txout.value_sats
        self._tranche_vaults[fresh_tid] = fresh_vault
        self._tranche_keys[fresh_tid] = fresh_keys
        self._tranche_outpoints[fresh_tid] = OutPoint(claw_txid, 0)
        self._tranche_meta[fresh_tid] = {
            "tranche_id": fresh_tid,
            "label": f"{meta['label']} (Watchtower Clawback Restored)",
            "network": meta["network"],
            "amount_sats": restored_sats,
            "p2wsh_address": p2wsh_addr,
            "bip21_uri": f"bitcoin:{p2wsh_addr}",
            "funding_qr_svg": None,
            "status": "VERIFIED_ACTIVE",
            "confirmations": VAULT_BRIDGE_MIN_CONFIRMATIONS,
            "minted": True,
            "minted_sats": meta.get("minted_sats", 0),
            "source_pqsb_vault_id": None,
            "presigned_summary": {"restored_by_watchtower": True, "broadcast": False},
            "created_at": _utc_now(),
        }

        self._log(
            "watchtower-clawback-drill",
            f"Watchtower W vetoed rogue staging of {tranche_id} (regime {regime_during_stage} -> {self.engine.regime}); "
            f"funds restored to fresh vault {fresh_tid} ({tx_claw.vsize} vB, broadcast=False)",
        )
        self._save_state()
        return {
            "stage_txid": stage_txid,
            "claw_txid": claw_txid,
            "claw_vsize": tx_claw.vsize,
            "regime_during_stage": regime_during_stage,
            "regime_after_clawback": self.engine.regime,
            "restored_tranche": self._public_tranche(fresh_tid),
            "broadcast": False,
        }

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _register_change_tranche_meta(
        self,
        *,
        tranche_id: str,
        network: str,
        vault: HardenedP2wshVault,
        keys: TrancheKeySet,
        preimages: Tuple[bytes, bytes],
        entropy_hex: str,
        outpoint: OutPoint,
        amount_sats: int,
    ) -> None:
        self._register_tranche_secrets(tranche_id, entropy_hex, keys, preimages[0], preimages[1])
        for pk in vault.roles.all_pubkeys():
            self._reserved_pubkeys.add(pk)
        self._reserved_preimage_hashes.add(vault.h_arb)
        self._reserved_preimage_hashes.add(vault.h_iss)

        presigned = create_presigned_package(
            vault=vault,
            keys=keys,
            funding_outpoint=outpoint,
            amount_sats=amount_sats,
            p_arb=preimages[0],
            p_iss=preimages[1],
            clawback_height=self.engine.current_height,
        )
        cb_keys = presigned.clawback_target_keys
        self._known_secrets.extend([
            cb_keys.issuer.seckey.to_bytes(32, "big").hex(),
            cb_keys.watchtower.seckey.to_bytes(32, "big").hex(),
            *(a.seckey.to_bytes(32, "big").hex() for a in cb_keys.arbiters),
        ])

        self._tranche_vaults[tranche_id] = vault
        self._tranche_keys[tranche_id] = keys
        self._tranche_preimages[tranche_id] = preimages
        self._tranche_presigned[tranche_id] = presigned
        self._tranche_outpoints[tranche_id] = outpoint
        p2wsh_addr = encode_bech32_segwit_v0(network, vault.script_pubkey[2:])
        self._tranche_meta[tranche_id] = {
            "tranche_id": tranche_id,
            "label": f"Auto-Registered Change Tranche ({_format_btc(amount_sats)} BTC)",
            "network": network,
            "amount_sats": amount_sats,
            "p2wsh_address": p2wsh_addr,
            "bip21_uri": f"bitcoin:{p2wsh_addr}",
            "funding_qr_svg": None,
            "status": "VERIFIED_ACTIVE",
            "confirmations": VAULT_BRIDGE_MIN_CONFIRMATIONS,
            "minted": True,
            "minted_sats": 0,
            "source_pqsb_vault_id": None,
            "presigned_summary": {
                "tx_stage_arb_vsize": presigned.tx_stage_arb.vsize,
                "tx_stage_iss_vsize": presigned.tx_stage_iss.vsize,
                "script_vm_verified": True,
                "watchtower_armed": True,
                "p2a_cpfp_anchor": True,
                "broadcast": False,
            },
            "created_at": _utc_now(),
        }

    def _get_tranche_meta(self, tranche_id: str) -> Dict[str, Any]:
        meta = self._tranche_meta.get(tranche_id)
        if not meta:
            raise ValueError(f"unknown tranche_id '{tranche_id}'")
        return meta

    def _get_epoch_meta(self, epoch_id: int) -> Dict[str, Any]:
        meta = self._epoch_meta.get(epoch_id)
        if not meta:
            raise ValueError(f"unknown epoch_id '{epoch_id}'")
        return meta
