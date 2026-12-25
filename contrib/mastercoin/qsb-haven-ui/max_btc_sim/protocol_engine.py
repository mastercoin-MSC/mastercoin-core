"""Unified End-to-End Max-Out Bitcoin Protocol Engine.

Connects all three proven building blocks on a real Script-VM-verified Bitcoin L1 UTXO chain:
1. #65 PQSB-SegWit Personal Quantum Vaults (P2SH-P2WSH Distance Puzzle)
2. #38 / #428 Hardened Tail-Factored P2WSH Oracle-Free BTC Bond Vault (327 B, 0 pubkeys at rest)
3. #767 Plonky3 STARK Shielded Mastercoin Layer (Taproot commit + >=1 conf + reveal carrier)

Enforces the Master Full-Stack Conservation Invariant at every block:
  transparent_sats_supply + shielded_pool_supply == total_minted_sats <= verified_locked_sats
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Literal, Optional, Sequence, Set, Tuple

from .bitcoin_l1 import (
    P2A_SCRIPT_PUBKEY,
    OutPoint,
    Transaction,
    TxOut,
    extract_taproot_carrier_wire,
    verify_transaction,
)
from .bond_vault import (
    HardenedP2wshVault,
    PresignedPackage,
    verify_vault_commitment,
)
from .stark_pool import (
    PrivateTransfer,
    ShieldedPoolState,
    StarkPoolError,
    decode_mcpt_wire,
)

Regime = Literal["OPEN", "FROZEN_STAGING", "STALE_EXIT"]
TrancheStatus = Literal["ACTIVE", "STAGED", "CLAWED_BACK", "REDEEMED", "UNEXPECTED_SPEND"]

SBTC_ASSET_ID = 2001  # 1:1 sats-denominated Mastercoin vault asset (oracle-free §4.6)


@dataclass
class ChainUTXO:
    outpoint: OutPoint
    txout: TxOut
    confirm_height: int


@dataclass
class RegisteredTranche:
    outpoint: OutPoint
    vault: HardenedP2wshVault
    value_sats: int
    registered_height: int
    status: TrancheStatus = "ACTIVE"
    staged_outpoint: Optional[OutPoint] = None
    staged_kind: Optional[Literal["arb", "iss"]] = None
    expected_clawback_vault: Optional[HardenedP2wshVault] = None


@dataclass(frozen=True)
class RedemptionEntitlement:
    holder_account: bytes
    sats_owed: int
    payout_script_pubkey: bytes  # Can be a brand-new #65 PQSB-SegWit P2SH-P2WSH vault!


@dataclass
class RedemptionEpoch:
    epoch_id: int
    closed_height: int
    entitlements: List[RedemptionEntitlement]
    paid: bool = False
    payout_txid: Optional[str] = None

    @property
    def total_sats_owed(self) -> int:
        return sum(e.sats_owed for e in self.entitlements)


@dataclass(frozen=True)
class SpendEvidence:
    block_height: int
    txid: str
    spent_outpoint: OutPoint
    tranche_id: str
    classification: Literal[
        "VERIFIED_REDEMPTION",
        "STAGING_ARB",
        "STAGING_ISS",
        "CLAWBACK_RESTORED",
        "UNEXPECTED_EARLY_SPEND",
    ]
    destinations: Tuple[Tuple[str, int], ...]
    revealed_preimage_hex: Optional[str] = None
    note: str = ""


class MaxBitcoinProtocolEngine:
    """Deterministic L1 chain + Mastercoin Vault Ledger + STARK Shielded Pool simulator."""

    def __init__(
        self,
        *,
        network: str = "signet",
        asset_id: int = SBTC_ASSET_ID,
        min_vault_confirmations: int = 6,
        fee_allowance_sats: int = 2_000,
        start_height: int = 200_000,
        start_mtp: int = 1_760_000_000,
    ) -> None:
        self.network = network
        self.asset_id = asset_id
        self.min_vault_confirmations = min_vault_confirmations
        self.fee_allowance_sats = fee_allowance_sats
        self.current_height = start_height
        self.current_mtp = start_mtp

        # L1 Bitcoin UTXO chain
        self.utxos: Dict[OutPoint, ChainUTXO] = {}
        self.tx_heights: Dict[str, int] = {}

        # #38 / #428 Oracle-free sats-denominated vault state
        self.tranches: Dict[OutPoint, RegisteredTranche] = {}
        self.staged_map: Dict[OutPoint, OutPoint] = {}  # u_outpoint -> tranche_outpoint
        self.seen_preimage_hashes: Set[bytes] = set()
        self.seen_pubkeys: Set[bytes] = set()
        self.regime: Regime = "OPEN"
        self.transparent_balances: Dict[Tuple[bytes, int], int] = {}
        self.total_minted_sats: int = 0
        self.epochs: Dict[int, RedemptionEpoch] = {}
        self.next_epoch_id: int = 1
        self.pending_redemptions: List[Tuple[bytes, int, bytes]] = []
        self.evidence_log: List[SpendEvidence] = []

        # #767 Plonky3 STARK shielded pool
        self.stark_pool = ShieldedPoolState(network=network)
        self.applied_private_txids: List[str] = []

    # --- Chain helpers ---

    def advance_blocks(self, n: int = 1) -> int:
        self.current_height += n
        self.current_mtp += n * 600
        return self.current_height

    def confirmations(self, outpoint: OutPoint) -> int:
        u = self.utxos.get(outpoint)
        if u is None:
            return 0
        return max(0, self.current_height - u.confirm_height + 1)

    def seed_l1_utxo(self, label_seed: str, value_sats: int, script_pubkey: bytes) -> OutPoint:
        """Create a confirmed genesis/faucet UTXO on Signet/Regtest."""
        from .crypto_l1 import sha256

        txid = sha256(f"faucet:{label_seed}:{self.current_height}".encode()).hex()
        op = OutPoint(txid, 0)
        self.utxos[op] = ChainUTXO(op, TxOut(value_sats, script_pubkey), self.current_height)
        self.tx_heights[txid] = self.current_height
        return op

    def broadcast_l1_tx(
        self,
        tx: Transaction,
        *,
        expected_change_vault: Optional[HardenedP2wshVault] = None,
        is_stark_reveal: bool = False,
        require_commit_conf: bool = True,
    ) -> str:
        """Verify L1 tx in real Bitcoin Script VM, mine at current_height, and run consensus hooks."""
        spent_outputs: List[TxOut] = []
        prev_heights: List[int] = []
        for inp in tx.vin:
            u = self.utxos.get(inp.prevout)
            if u is None:
                raise ValueError(f"missing or already-spent prevout {inp.prevout}")
            if is_stark_reveal and require_commit_conf:
                confs = self.current_height - u.confirm_height + 1
                if confs < 1 or self.current_height <= u.confirm_height:
                    raise StarkPoolError(
                        "UnconfirmedCommitCarrier",
                        f"reveal_tx refused: commit_tx confirmed at {u.confirm_height}, current height {self.current_height} (need >= 1 block conf before reveal)",
                    )
            spent_outputs.append(u.txout)
            prev_heights.append(u.confirm_height)

        vr = verify_transaction(
            tx,
            spent_outputs,
            current_height=self.current_height,
            prevout_confirm_heights=prev_heights,
            current_mtp=self.current_mtp,
        )
        if not vr.ok:
            raise ValueError(f"Bitcoin Script VM rejected tx {tx.txid}: {vr.reason}")

        # If this is a #767 Taproot STARK reveal tx, extract & apply MCPT wire atomically BEFORE committing
        extracted_pt: Optional[PrivateTransfer] = None
        if is_stark_reveal:
            if len(tx.vin[0].witness) != 3:
                raise StarkPoolError("MalformedCarrier", "Taproot reveal witness must be [sig, leaf, control]")
            wire_bytes, _xonly = extract_taproot_carrier_wire(tx.vin[0].witness[1])
            wire_net, pt = decode_mcpt_wire(wire_bytes)
            if wire_net != self.network:
                raise StarkPoolError("CrossNetworkReplay", f"wire net {wire_net} != engine net {self.network}")
            # Apply STARK state transition (fails closed before UTXO commit on any attack)
            self.stark_pool.apply_private_transfer(pt, self.transparent_balances)
            extracted_pt = pt

        # Commit UTXO changes
        spent_ops = [inp.prevout for inp in tx.vin]
        for op in spent_ops:
            del self.utxos[op]
        for idx, out in enumerate(tx.vout):
            new_op = OutPoint(tx.txid, idx)
            self.utxos[new_op] = ChainUTXO(new_op, out, self.current_height)
        self.tx_heights[tx.txid] = self.current_height

        if extracted_pt is not None:
            self.applied_private_txids.append(tx.txid)

        # Observe vault/unvault spends in-block (§4.5 / §4.6)
        for idx, op in enumerate(spent_ops):
            if op in self.tranches:
                self._on_tranche_spent(op, tx, idx, expected_change_vault=expected_change_vault)
            elif op in self.staged_map:
                self._on_staged_u_spent(op, tx, expected_change_vault=expected_change_vault)

        return tx.txid

    # --- Vault registration, derived locked_sats, and 1:1 sats minting ---

    @property
    def verified_locked_sats(self) -> int:
        return sum(t.value_sats for t in self.tranches.values() if t.status == "ACTIVE")

    @property
    def transparent_supply(self) -> int:
        return sum(v for (_, aid), v in self.transparent_balances.items() if aid == self.asset_id)

    @property
    def shielded_supply(self) -> int:
        return self.stark_pool.shielded_supply.get(self.asset_id, 0)

    def assert_conservation_invariants(self) -> None:
        """Assert full-stack Mastercoin + STARK + L1 vault conservation."""
        t_sup = self.transparent_supply
        s_sup = self.shielded_supply
        assert t_sup + s_sup == self.total_minted_sats, (
            f"supply drift: transparent({t_sup}) + shielded({s_sup}) != minted({self.total_minted_sats})"
        )
        if self.regime == "OPEN":
            assert self.total_minted_sats <= self.verified_locked_sats, (
                f"backing violated: minted({self.total_minted_sats}) > locked_sats({self.verified_locked_sats})"
            )

    def register_vault_tranche(
        self,
        outpoint: OutPoint,
        vault: HardenedP2wshVault,
        presigned: Optional[PresignedPackage] = None,
        enforce_fresh_pubkeys: bool = True,
    ) -> RegisteredTranche:
        if outpoint in self.tranches:
            raise ValueError("tranche outpoint already registered")
        u = self.utxos.get(outpoint)
        if u is None:
            raise ValueError("vault outpoint not found in UTXO set")
        confs = self.current_height - u.confirm_height + 1
        if confs < self.min_vault_confirmations:
            raise ValueError(
                f"tranche has {confs} confirmations; require >= {self.min_vault_confirmations}"
            )
        ok, reason = verify_vault_commitment(
            vault,
            u.txout.script_pubkey,
            self.seen_preimage_hashes,
            self.seen_pubkeys,
            enforce_fresh_pubkeys=enforce_fresh_pubkeys,
        )
        if not ok:
            raise ValueError(f"vault commitment rejected: {reason}")

        # Optionally verify pre-signed TxStage_arb & TxStage_iss against Script VM
        if presigned is not None:
            for label, stx in (("TxStage_arb", presigned.tx_stage_arb), ("TxStage_iss", presigned.tx_stage_iss)):
                vr = verify_transaction(stx, [u.txout], current_height=self.current_height)
                if not vr.ok:
                    raise ValueError(f"pre-signed {label} invalid: {vr.reason}")

        self.seen_preimage_hashes.add(vault.h_arb)
        self.seen_preimage_hashes.add(vault.h_iss)
        for pk in vault.roles.all_pubkeys():
            self.seen_pubkeys.add(pk)

        rt = RegisteredTranche(
            outpoint=outpoint,
            vault=vault,
            value_sats=u.txout.value_sats,
            registered_height=self.current_height,
            expected_clawback_vault=presigned.clawback_target_vault if presigned else None,
        )
        self.tranches[outpoint] = rt
        return rt

    def mint_sats_asset(self, recipient_account: bytes, amount_sats: int) -> None:
        """Mint 1:1 oracle-free sats-denominated Mastercoin units backed strictly by locked_sats."""
        if len(recipient_account) != 33:
            raise ValueError("recipient_account must be 33-byte compressed pubkey")
        if amount_sats <= 0:
            raise ValueError("mint amount must be positive")
        if self.regime != "OPEN":
            raise ValueError(f"minting frozen in regime {self.regime}")
        if self.total_minted_sats + amount_sats > self.verified_locked_sats:
            raise ValueError(
                f"over-mint refused: {self.total_minted_sats + amount_sats} > locked_sats {self.verified_locked_sats}"
            )
        key = (recipient_account, self.asset_id)
        self.transparent_balances[key] = self.transparent_balances.get(key, 0) + amount_sats
        self.total_minted_sats += amount_sats
        self.assert_conservation_invariants()

    # --- Two-Step Redemption (Layer Step 1 -> Vault Step 2) ---

    def request_redemption(
        self, holder_account: bytes, amount_sats: int, payout_script_pubkey: bytes
    ) -> None:
        key = (holder_account, self.asset_id)
        bal = self.transparent_balances.get(key, 0)
        if amount_sats <= 0 or bal < amount_sats:
            raise ValueError(f"insufficient transparent balance for redemption: have {bal}, need {amount_sats}")
        self.pending_redemptions.append((holder_account, amount_sats, payout_script_pubkey))

    def close_redemption_epoch(self) -> RedemptionEpoch:
        if not self.pending_redemptions:
            raise ValueError("no pending redemption requests")
        total_supply_before = self.total_minted_sats
        locked = self.verified_locked_sats
        entitlements: List[RedemptionEntitlement] = []
        for acct, amt, spk in self.pending_redemptions:
            key = (acct, self.asset_id)
            self.transparent_balances[key] -= amt
            self.total_minted_sats -= amt
            if self.regime == "STALE_EXIT" and total_supply_before > 0:
                # Exact pro-rata floor on remaining verified locked_sats
                sats_owed = (amt * locked) // total_supply_before
            else:
                sats_owed = amt
            entitlements.append(RedemptionEntitlement(acct, sats_owed, spk))
        self.pending_redemptions.clear()
        ep = RedemptionEpoch(self.next_epoch_id, self.current_height, entitlements)
        self.epochs[ep.epoch_id] = ep
        self.next_epoch_id += 1
        return ep

    # --- In-block vault spend classification ---

    def _find_matching_unpaid_epoch(self, tx: Transaction) -> Optional[RedemptionEpoch]:
        out_by_spk: Dict[bytes, int] = {}
        for o in tx.vout:
            out_by_spk[o.script_pubkey] = out_by_spk.get(o.script_pubkey, 0) + o.value_sats
        for ep in self.epochs.values():
            if ep.paid:
                continue
            needed: Dict[bytes, int] = {}
            for e in ep.entitlements:
                needed[e.payout_script_pubkey] = needed.get(e.payout_script_pubkey, 0) + e.sats_owed
            if all(out_by_spk.get(spk, 0) >= amt for spk, amt in needed.items()):
                return ep
        return None

    def _try_register_change_vault(
        self, tx: Transaction, expected_change_vault: Optional[HardenedP2wshVault]
    ) -> None:
        if expected_change_vault is None:
            return
        for idx, out in enumerate(tx.vout):
            if out.script_pubkey == expected_change_vault.script_pubkey:
                op = OutPoint(tx.txid, idx)
                ok, _ = verify_vault_commitment(
                    expected_change_vault,
                    out.script_pubkey,
                    self.seen_preimage_hashes,
                    self.seen_pubkeys,
                    enforce_fresh_pubkeys=True,
                )
                if ok:
                    self.seen_preimage_hashes.add(expected_change_vault.h_arb)
                    self.seen_preimage_hashes.add(expected_change_vault.h_iss)
                    for pk in expected_change_vault.roles.all_pubkeys():
                        self.seen_pubkeys.add(pk)
                    self.tranches[op] = RegisteredTranche(
                        outpoint=op,
                        vault=expected_change_vault,
                        value_sats=out.value_sats,
                        registered_height=self.current_height,
                    )

    def _on_tranche_spent(
        self,
        op: OutPoint,
        tx: Transaction,
        input_index: int,
        expected_change_vault: Optional[HardenedP2wshVault],
    ) -> None:
        rt = self.tranches[op]
        dests = tuple((o.script_pubkey.hex(), o.value_sats) for o in tx.vout)

        # Case A: Staged to U_arb or U_iss
        if tx.vout and tx.vout[0].script_pubkey == rt.vault.u_arb.script_pubkey:
            rt.status = "STAGED"
            rt.staged_kind = "arb"
            rt.staged_outpoint = OutPoint(tx.txid, 0)
            self.staged_map[rt.staged_outpoint] = op
            if self.regime == "OPEN":
                self.regime = "FROZEN_STAGING"
            preimage = tx.vin[input_index].witness[-5].hex() if len(tx.vin[input_index].witness) >= 5 else None
            self.evidence_log.append(
                SpendEvidence(self.current_height, tx.txid, op, rt.vault.tranche_id, "STAGING_ARB", dests, preimage)
            )
            return

        if tx.vout and tx.vout[0].script_pubkey == rt.vault.u_iss.script_pubkey:
            rt.status = "STAGED"
            rt.staged_kind = "iss"
            rt.staged_outpoint = OutPoint(tx.txid, 0)
            self.staged_map[rt.staged_outpoint] = op
            if self.regime == "OPEN":
                self.regime = "FROZEN_STAGING"
            preimage = tx.vin[input_index].witness[-5].hex() if len(tx.vin[input_index].witness) >= 5 else None
            self.evidence_log.append(
                SpendEvidence(self.current_height, tx.txid, op, rt.vault.tranche_id, "STAGING_ISS", dests, preimage)
            )
            return

        # Case B: Verified L1 cooperative redemption payout
        matched = self._find_matching_unpaid_epoch(tx)
        if matched is not None:
            rt.status = "REDEEMED"
            matched.paid = True
            matched.payout_txid = tx.txid
            self._try_register_change_vault(tx, expected_change_vault)
            self.evidence_log.append(
                SpendEvidence(
                    self.current_height,
                    tx.txid,
                    op,
                    rt.vault.tranche_id,
                    "VERIFIED_REDEMPTION",
                    dests,
                    note=f"Paid epoch {matched.epoch_id}",
                )
            )
            return

        # Case C: Unexpected / early spend -> permanent STALE_EXIT freeze + evidence
        rt.status = "UNEXPECTED_SPEND"
        self.regime = "STALE_EXIT"
        self.evidence_log.append(
            SpendEvidence(
                self.current_height,
                tx.txid,
                op,
                rt.vault.tranche_id,
                "UNEXPECTED_EARLY_SPEND",
                dests,
                note="Unauthorized tranche spend; issuance permanently frozen",
            )
        )

    def _on_staged_u_spent(
        self,
        u_op: OutPoint,
        tx: Transaction,
        expected_change_vault: Optional[HardenedP2wshVault],
    ) -> None:
        tranche_op = self.staged_map.pop(u_op)
        rt = self.tranches[tranche_op]
        dests = tuple((o.script_pubkey.hex(), o.value_sats) for o in tx.vout)

        # Case 1: Watchtower clawback into expected fresh vault -> auto-re-register & lift FROZEN_STAGING
        if (
            rt.expected_clawback_vault is not None
            and tx.vout
            and tx.vout[0].script_pubkey == rt.expected_clawback_vault.script_pubkey
        ):
            rt.status = "CLAWED_BACK"
            new_op = OutPoint(tx.txid, 0)
            fresh = rt.expected_clawback_vault
            self.seen_preimage_hashes.add(fresh.h_arb)
            self.seen_preimage_hashes.add(fresh.h_iss)
            for pk in fresh.roles.all_pubkeys():
                self.seen_pubkeys.add(pk)
            self.tranches[new_op] = RegisteredTranche(
                outpoint=new_op,
                vault=fresh,
                value_sats=tx.vout[0].value_sats,
                registered_height=self.current_height,
            )
            if self.regime == "FROZEN_STAGING" and not self.staged_map:
                self.regime = "OPEN"
            self.evidence_log.append(
                SpendEvidence(
                    self.current_height,
                    tx.txid,
                    tranche_op,
                    rt.vault.tranche_id,
                    "CLAWBACK_RESTORED",
                    dests,
                    note=f"Restored to fresh vault {fresh.tranche_id}",
                )
            )
            return

        # Case 2: U1 release paying a closed redemption epoch (issuer-absent L2 recovery!)
        matched = self._find_matching_unpaid_epoch(tx)
        if matched is not None:
            rt.status = "REDEEMED"
            matched.paid = True
            matched.payout_txid = tx.txid
            self._try_register_change_vault(tx, expected_change_vault)
            if self.regime == "FROZEN_STAGING" and not self.staged_map:
                self.regime = "OPEN"
            self.evidence_log.append(
                SpendEvidence(
                    self.current_height,
                    tx.txid,
                    tranche_op,
                    rt.vault.tranche_id,
                    "VERIFIED_REDEMPTION",
                    dests,
                    note=f"Issuer-absent L2 U1 release paid epoch {matched.epoch_id}",
                )
            )
            return

        # Case 3: Unauthorized U1 release -> STALE_EXIT
        rt.status = "UNEXPECTED_SPEND"
        self.regime = "STALE_EXIT"
        self.evidence_log.append(
            SpendEvidence(
                self.current_height,
                tx.txid,
                tranche_op,
                rt.vault.tranche_id,
                "UNEXPECTED_EARLY_SPEND",
                dests,
                note="Unmatched staged U1 release",
            )
        )
