"""2-of-3 Omni multisig bridge and federated shielded pool server.

EXPERIMENTAL PROTOTYPE — NOT FOR MAINNET USE.
Runs outside omnicored with zero consensus changes:
  - Uses ordinary Omni Class C simple sends into and out of a 2-of-3 P2SH
    bridge address.
  - Holds the shielded note commitment list, encrypted envelopes, and spent
    nullifier set in a federation process attested by 3 operator keys (2-of-3
    quorum).
  - Supports halting individual operators to demonstrate the pooled-custody
    liveness failure mode (2-of-3 stopped => peg-out cannot sign or confirm).
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Dict, List, Optional, Set, Tuple

from . import crypto


# ---------------------------------------------------------------------------
# Minimal JSON-RPC client for omnicored (no external deps)
# ---------------------------------------------------------------------------
class OmniRPCError(RuntimeError):
    def __init__(self, code: int, message: str):
        super().__init__(f"RPC error {code}: {message}")
        self.code = code
        self.message = message


class OmniRPC:
    def __init__(self, url: str, user: str, password: str, timeout: int = 30):
        self.url = url
        self.timeout = timeout
        auth = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        self._headers = {
            "Content-Type": "application/json",
            "Authorization": f"Basic {auth}",
        }
        self._req_id = 0

    def call(self, method: str, *params: Any) -> Any:
        self._req_id += 1
        body = json.dumps(
            {"jsonrpc": "1.0", "id": self._req_id, "method": method, "params": list(params)}
        ).encode("utf-8")
        req = urllib.request.Request(self.url, data=body, headers=self._headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                err_obj = json.loads(raw).get("error")
                if err_obj:
                    raise OmniRPCError(err_obj.get("code", exc.code), err_obj.get("message", raw))
            except json.JSONDecodeError:
                pass
            raise OmniRPCError(exc.code, raw)
        if data.get("error"):
            err = data["error"]
            raise OmniRPCError(err.get("code", -1), err.get("message", str(err)))
        return data["result"]


# ---------------------------------------------------------------------------
# Federation Operator & Pool State
# ---------------------------------------------------------------------------
@dataclass
class Operator:
    operator_id: str
    pubkey_hex: str
    privkey_wif: str
    attest_sk: int
    attest_pk: bytes
    online: bool = True

    def attest(self, state_root: bytes) -> Optional[bytes]:
        """Sign a state root attestation if online (Schnorr over secp256k1)."""
        if not self.online:
            return None
        sig = crypto.prove_schnorr(self.attest_sk, b"Mastercoin:OpAttest:" + state_root)
        return sig.serialize()


@dataclass
class NoteRecord:
    index: int
    commitment: bytes          # 33-byte Pedersen C
    note_pk: bytes             # 33-byte stealth P
    envelope: crypto.EncryptedEnvelope
    created_at: float
    source: str                # "pegin:<txid>" or "transfer:<seq>"


@dataclass
class PoolEvent:
    seq: int
    kind: str                  # "pegin" | "transfer" | "pegout"
    timestamp: float
    txid: Optional[str]        # Bitcoin/Omni txid for pegin/pegout; None for in-pool transfer
    note_indices: List[int]
    nullifier_hex: Optional[str]
    public_amount: int         # >0 for pegin/pegout; 0 for in-pool transfer
    state_root_hex: str
    operator_attestations: Dict[str, str]  # operator_id -> sig hex
    transfer_obj: Optional[crypto.ShieldedTransfer] = None


def omni_amount_to_units(amount_str: str, divisible: bool = True) -> int:
    d = Decimal(amount_str)
    if divisible:
        return int((d * Decimal("100000000")).to_integral_exact())
    return int(d.to_integral_exact())


def units_to_omni_amount(units: int, divisible: bool = True) -> str:
    if divisible:
        return f"{Decimal(units) / Decimal('100000000'):.8f}"
    return str(units)


class FederationPool:
    """Federated 2-of-3 shielded note pool pegged to an Omni property."""

    def __init__(
        self,
        rpc: OmniRPC,
        property_id: int,
        divisible: bool,
        bridge_address: str,
        redeem_script: str,
        script_pubkey: str,
        operators: List[Operator],
        quorum: int = 2,
    ):
        self.rpc = rpc
        self.property_id = property_id
        self.divisible = divisible
        self.bridge_address = bridge_address
        self.redeem_script = redeem_script
        self.script_pubkey = script_pubkey
        self.operators = operators
        self.quorum = quorum

        self.notes: List[NoteRecord] = []
        self.nullifiers: Set[bytes] = set()
        self.claimed_pegins: Set[str] = set()
        self.frozen_addresses: Set[str] = set()
        self.events: List[PoolEvent] = []
        self.total_pegged_in: int = 0
        self.total_pegged_out: int = 0
        self.epoch_id: int = 0
        self._staged_transfers: List[crypto.ShieldedTransfer] = []
        self._staged_nullifiers: Set[bytes] = set()
        self.pegout_round_id: int = 0
        self._staged_pegouts: List[crypto.ShieldedTransfer] = []
        self._staged_pegout_nullifiers: Set[bytes] = set()
        # Standard fixed exit denominations (1, 5, 10, 50 divisible tokens) for L1 amount decorrelation
        self.standard_exit_denoms: Set[int] = {
            100_000_000,
            500_000_000,
            1_000_000_000,
            5_000_000_000,
        }

        # Auto-discover compiled Rust verifier for ~20x faster live verification
        from pathlib import Path
        candidate = (
            Path(__file__).resolve().parents[1]
            / "poc-rs"
            / "target"
            / "release"
            / "mastercoin-shielded"
        )
        self.rust_verifier_bin: Optional[str] = str(candidate) if candidate.is_file() else None

    def _verify_transfer(self, tx: crypto.ShieldedTransfer) -> Tuple[bool, str]:
        """Verify a ShieldedTransfer using the Rust verifier if built, else Python."""
        if self.rust_verifier_bin:
            import subprocess
            payload = bytearray(struct.pack(">I", len(self.notes)))
            for n in self.notes:
                payload.extend(n.commitment)
                payload.extend(n.note_pk)
            tx_bytes = tx.serialize()
            payload.extend(struct.pack(">I", len(tx_bytes)))
            payload.extend(tx_bytes)
            proc = subprocess.run(
                [self.rust_verifier_bin, "verify-tx"],
                input=bytes(payload),
                capture_output=True,
                check=False,
            )
            if proc.returncode == 0:
                return True, "ok (rust)"
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            return False, err or "rust verify-tx failed"
        return crypto.verify_shielded_transfer(self.ring_snapshot(), tx)

    def live_operators(self) -> List[Operator]:
        return [op for op in self.operators if op.online]

    def ring_snapshot(self) -> List[Tuple[crypto.Point, crypto.Point]]:
        return [
            (crypto.bytes_to_point(n.commitment), crypto.bytes_to_point(n.note_pk))
            for n in self.notes
        ]

    def compute_state_root(self) -> bytes:
        h = hashlib.sha256()
        h.update(b"Mastercoin:PoolRoot:v1")
        h.update(struct.pack(">IQQ", self.property_id, self.total_pegged_in, self.total_pegged_out))
        for n in self.notes:
            h.update(n.commitment)
            h.update(n.note_pk)
        for nf in sorted(self.nullifiers):
            h.update(nf)
        return h.digest()

    def _collect_attestations(self, state_root: bytes) -> Dict[str, str]:
        sigs: Dict[str, str] = {}
        for op in self.operators:
            sig = op.attest(state_root)
            if sig is not None:
                sigs[op.operator_id] = sig.hex()
        if len(sigs) < self.quorum:
            raise RuntimeError(
                f"Federation quorum unavailable: {len(sigs)}/{self.quorum} operators online"
            )
        return sigs

    def process_pegin(
        self,
        txid: str,
        recipient: crypto.ShieldedAddress,
        memo: bytes = b"pegin",
    ) -> Tuple[PoolEvent, Dict[str, Any]]:
        """Verify an on-chain Omni simple send to the 2-of-3 bridge and mint a shielded note."""
        if txid in self.claimed_pegins:
            raise ValueError(f"Peg-in tx {txid} already claimed")

        omni_tx = self.rpc.call("omni_gettransaction", txid)
        if not omni_tx.get("valid"):
            raise ValueError(f"Omni tx {txid} is not valid: {omni_tx.get('invalidreason')}")
        if omni_tx.get("type_int") != 0:
            raise ValueError(f"Expected Simple Send (type 0), got {omni_tx.get('type_int')}")
        if omni_tx.get("propertyid") != self.property_id:
            raise ValueError(
                f"Wrong property {omni_tx.get('propertyid')} != {self.property_id}"
            )
        if omni_tx.get("referenceaddress") != self.bridge_address:
            raise ValueError(
                f"Tx {txid} referenceaddress {omni_tx.get('referenceaddress')} != bridge {self.bridge_address}"
            )
        if omni_tx.get("confirmations", 0) < 1:
            raise ValueError(f"Peg-in tx {txid} has 0 confirmations")

        units = omni_amount_to_units(omni_tx["amount"], self.divisible)
        if units <= 0:
            raise ValueError("Peg-in amount must be positive")

        if len(self.live_operators()) < self.quorum:
            raise RuntimeError("Federation quorum unavailable for peg-in")

        c_out, p_out, _blinding, env = crypto.derive_stealth_output(
            recipient=recipient,
            amount=units,
            asset_id=self.property_id,
            memo=memo,
        )
        idx = len(self.notes)
        rec = NoteRecord(
            index=idx,
            commitment=crypto.point_to_bytes(c_out),
            note_pk=crypto.point_to_bytes(p_out),
            envelope=env,
            created_at=time.time(),
            source=f"pegin:{txid}",
        )
        self.notes.append(rec)
        self.claimed_pegins.add(txid)
        self.total_pegged_in += units

        root = self.compute_state_root()
        attestations = self._collect_attestations(root)
        ev = PoolEvent(
            seq=len(self.events),
            kind="pegin",
            timestamp=time.time(),
            txid=txid,
            note_indices=[idx],
            nullifier_hex=None,
            public_amount=units,
            state_root_hex=root.hex(),
            operator_attestations=attestations,
        )
        self.events.append(ev)
        return ev, omni_tx

    def submit_shielded_transfer(self, tx: crypto.ShieldedTransfer) -> PoolEvent:
        """Verify and accept an unpublished in-pool shielded transfer (0 vB, 0 sat)."""
        if tx.exit_amount != 0 or tx.exit_address:
            raise ValueError("Use submit_pegout for transfers with exit_amount > 0")
        if tx.nullifier in self.nullifiers:
            raise ValueError("Double-spend rejected: nullifier already spent")

        ok, reason = self._verify_transfer(tx)
        if not ok:
            raise ValueError(f"Invalid shielded transfer proof: {reason}")

        if len(self.live_operators()) < self.quorum:
            raise RuntimeError("Federation quorum unavailable for in-pool transfer")

        self.nullifiers.add(tx.nullifier)
        new_indices: List[int] = []
        seq = len(self.events)
        for out in tx.outputs:
            idx = len(self.notes)
            self.notes.append(
                NoteRecord(
                    index=idx,
                    commitment=out.commitment,
                    note_pk=out.note_pk,
                    envelope=out.envelope,
                    created_at=time.time(),
                    source=f"transfer:{seq}",
                )
            )
            new_indices.append(idx)

        root = self.compute_state_root()
        attestations = self._collect_attestations(root)
        ev = PoolEvent(
            seq=seq,
            kind="transfer",
            timestamp=time.time(),
            txid=None,
            note_indices=new_indices,
            nullifier_hex=tx.nullifier.hex(),
            public_amount=0,
            state_root_hex=root.hex(),
            operator_attestations=attestations,
            transfer_obj=tx,
        )
        self.events.append(ev)
        return ev

    def stage_transfer(self, tx: crypto.ShieldedTransfer) -> int:
        """Verify and queue an in-pool transfer into the current epoch staging buffer.

        Prevents timing/order correlation by holding outputs until flush_epoch()
        shuffles all outputs across the batch. Rejects intra-epoch double-spends.
        """
        if tx.exit_amount != 0 or tx.exit_address:
            raise ValueError("Epoch staging supports in-pool transfers only")
        if tx.nullifier in self.nullifiers or tx.nullifier in self._staged_nullifiers:
            raise ValueError("Double-spend rejected: nullifier already spent or staged")

        ok, reason = self._verify_transfer(tx)
        if not ok:
            raise ValueError(f"Invalid shielded transfer proof: {reason}")

        self._staged_transfers.append(tx)
        self._staged_nullifiers.add(tx.nullifier)
        return len(self._staged_transfers)

    def flush_epoch(self) -> Dict[str, Any]:
        """Cryptographically shuffle all staged transfers and outputs, then commit the epoch."""
        if not self._staged_transfers:
            return {"epoch_id": self.epoch_id, "committed_transfers": 0, "new_notes": 0}
        if len(self.live_operators()) < self.quorum:
            raise RuntimeError("Federation quorum unavailable for epoch flush")

        import secrets
        rng = secrets.SystemRandom()

        batch = list(self._staged_transfers)
        self._staged_transfers.clear()
        self._staged_nullifiers.clear()

        # Shuffle transfer order and independently shuffle all output notes across the epoch
        rng.shuffle(batch)
        all_outputs: List[crypto.ShieldedOutput] = []
        for tx in batch:
            self.nullifiers.add(tx.nullifier)
            all_outputs.extend(tx.outputs)
        rng.shuffle(all_outputs)

        self.epoch_id += 1
        new_indices: List[int] = []
        for out in all_outputs:
            idx = len(self.notes)
            self.notes.append(
                NoteRecord(
                    index=idx,
                    commitment=out.commitment,
                    note_pk=out.note_pk,
                    envelope=out.envelope,
                    created_at=time.time(),
                    source=f"epoch:{self.epoch_id}",
                )
            )
            new_indices.append(idx)

        root = self.compute_state_root()
        attestations = self._collect_attestations(root)
        return {
            "epoch_id": self.epoch_id,
            "committed_transfers": len(batch),
            "new_notes": len(new_indices),
            "note_indices": new_indices,
            "state_root": root.hex(),
            "operator_attestations": attestations,
        }

    def _select_bridge_utxo(self) -> Dict[str, Any]:
        utxos = self.rpc.call("listunspent", 1, 9999999, [self.bridge_address])
        if not utxos:
            raise RuntimeError(f"No confirmed BTC UTXO available at bridge {self.bridge_address}")
        utxos.sort(key=lambda u: Decimal(str(u["amount"])), reverse=True)
        return utxos[0]

    def submit_pegout(
        self,
        tx: crypto.ShieldedTransfer,
        btc_fee_sats: int = 500,
    ) -> Tuple[PoolEvent, str, Dict[str, Any]]:
        """Verify a shielded burn proof and co-sign a 2-of-3 Omni simple-send peg-out."""
        if tx.exit_amount <= 0 or not tx.exit_address:
            raise ValueError("Peg-out requires exit_amount > 0 and exit_address")
        if tx.nullifier in self.nullifiers:
            raise ValueError("Double-spend rejected: nullifier already spent")

        # Enforce issuer freeze: refuse peg-out to a frozen destination address
        # without freezing the bridge reserve address itself.
        dest_bal = self.rpc.call("omni_getbalance", tx.exit_address, self.property_id)
        if Decimal(str(dest_bal.get("frozen", "0"))) > 0 or tx.exit_address in self.frozen_addresses:
            raise PermissionError(
                f"Peg-out refused: destination Omni address {tx.exit_address} is frozen by issuer"
            )

        ok, reason = self._verify_transfer(tx)
        if not ok:
            raise ValueError(f"Invalid peg-out proof: {reason}")

        # Build the raw Omni Class C simple send from the 2-of-3 bridge address
        utxo = self._select_bridge_utxo()
        amount_str = units_to_omni_amount(tx.exit_amount, self.divisible)
        payload = self.rpc.call("omni_createpayload_simplesend", self.property_id, amount_str)
        raw = self.rpc.call(
            "createrawtransaction",
            [{"txid": utxo["txid"], "vout": utxo["vout"]}],
            {},
        )
        raw = self.rpc.call("omni_createrawtx_opreturn", raw, payload)
        raw = self.rpc.call("omni_createrawtx_reference", raw, tx.exit_address)
        fee_btc = float(Decimal(btc_fee_sats) / Decimal("100000000"))
        prevtx = [
            {
                "txid": utxo["txid"],
                "vout": utxo["vout"],
                "scriptPubKey": utxo["scriptPubKey"],
                "redeemScript": self.redeem_script,
                "value": float(utxo["amount"]),
                "amount": float(utxo["amount"]),
            }
        ]
        raw = self.rpc.call("omni_createrawtx_change", raw, prevtx, self.bridge_address, fee_btc)

        # Each live operator independently signs with its own private key
        current_hex = raw
        signed_count = 0
        complete = False
        for op in self.live_operators():
            res = self.rpc.call(
                "signrawtransactionwithkey",
                current_hex,
                [op.privkey_wif],
                prevtx,
            )
            current_hex = res["hex"]
            signed_count += 1
            if res.get("complete"):
                complete = True
                break

        if not complete or signed_count < self.quorum:
            raise RuntimeError(
                f"Peg-out signing incomplete: {signed_count}/{self.quorum} operators signed; "
                f"2-of-3 bridge reserve cannot move"
            )

        pegout_txid = self.rpc.call("sendrawtransaction", current_hex)
        decoded = self.rpc.call("decoderawtransaction", current_hex)

        # Commit pool state transition after successful broadcast
        self.nullifiers.add(tx.nullifier)
        new_indices: List[int] = []
        seq = len(self.events)
        for out in tx.outputs:
            idx = len(self.notes)
            self.notes.append(
                NoteRecord(
                    index=idx,
                    commitment=out.commitment,
                    note_pk=out.note_pk,
                    envelope=out.envelope,
                    created_at=time.time(),
                    source=f"pegout:{pegout_txid}",
                )
            )
            new_indices.append(idx)

        self.total_pegged_out += tx.exit_amount
        root = self.compute_state_root()
        attestations = self._collect_attestations(root)
        ev = PoolEvent(
            seq=seq,
            kind="pegout",
            timestamp=time.time(),
            txid=pegout_txid,
            note_indices=new_indices,
            nullifier_hex=tx.nullifier.hex(),
            public_amount=tx.exit_amount,
            state_root_hex=root.hex(),
            operator_attestations=attestations,
            transfer_obj=tx,
        )
        self.events.append(ev)
        return ev, current_hex, decoded

    def stage_pegout(
        self,
        tx: crypto.ShieldedTransfer,
        enforce_standard_denom: bool = True,
    ) -> int:
        """Stage a peg-out into a delayed, shuffled exit round for L1 decorrelation.

        Enforces:
          - Standard fixed exit denomination (when enforce_standard_denom=True)
            so unique peg-out amounts cannot be correlated with peg-in amounts.
          - Issuer freeze check on destination Omni address.
          - Valid shielded burn proof + no intra-round double-spend.
        """
        if tx.exit_amount <= 0 or not tx.exit_address:
            raise ValueError("Peg-out requires exit_amount > 0 and exit_address")
        if enforce_standard_denom and tx.exit_amount not in self.standard_exit_denoms:
            raise ValueError(
                f"Non-standard exit denomination {tx.exit_amount}; "
                f"allowed: {sorted(self.standard_exit_denoms)}"
            )
        if (
            tx.nullifier in self.nullifiers
            or tx.nullifier in self._staged_nullifiers
            or tx.nullifier in self._staged_pegout_nullifiers
        ):
            raise ValueError("Double-spend rejected: nullifier already spent or staged")

        if self.rpc is not None:
            dest_bal = self.rpc.call("omni_getbalance", tx.exit_address, self.property_id)
            if Decimal(str(dest_bal.get("frozen", "0"))) > 0:
                raise PermissionError(
                    f"Peg-out refused: destination Omni address {tx.exit_address} is frozen by issuer"
                )
        if tx.exit_address in self.frozen_addresses:
            raise PermissionError(
                f"Peg-out refused: destination Omni address {tx.exit_address} is frozen by issuer"
            )

        ok, reason = self._verify_transfer(tx)
        if not ok:
            raise ValueError(f"Invalid peg-out proof: {reason}")

        self._staged_pegouts.append(tx)
        self._staged_pegout_nullifiers.add(tx.nullifier)
        return len(self._staged_pegouts)

    def flush_pegout_round(
        self,
        min_batch_size: int = 2,
        btc_fee_sats: int = 600,
    ) -> Dict[str, Any]:
        """Execute a shuffled L1 peg-out batch round once min_batch_size exits are queued."""
        if len(self._staged_pegouts) < min_batch_size:
            raise ValueError(
                f"Peg-out round requires at least {min_batch_size} queued exits "
                f"(currently {len(self._staged_pegouts)}) to preserve L1 anonymity"
            )
        if len(self.live_operators()) < self.quorum:
            raise RuntimeError("Federation quorum unavailable for peg-out round")

        import secrets
        rng = secrets.SystemRandom()

        batch = list(self._staged_pegouts)
        self._staged_pegouts.clear()
        self._staged_pegout_nullifiers.clear()
        rng.shuffle(batch)

        self.pegout_round_id += 1
        executed: List[Dict[str, Any]] = []
        for tx in batch:
            if self.rpc is not None:
                ev, _, dec = self.submit_pegout(tx, btc_fee_sats=btc_fee_sats)
                executed.append(
                    {
                        "txid": ev.txid,
                        "vsize_vb": dec["vsize"],
                        "exit_amount": tx.exit_amount,
                        "exit_address": tx.exit_address,
                    }
                )
            else:
                # Dry-run / HTTP unit-test mode without live omnicored RPC
                self.nullifiers.add(tx.nullifier)
                for out in tx.outputs:
                    idx = len(self.notes)
                    self.notes.append(
                        NoteRecord(
                            index=idx,
                            commitment=out.commitment,
                            note_pk=out.note_pk,
                            envelope=out.envelope,
                            created_at=time.time(),
                            source=f"pegout-round:{self.pegout_round_id}",
                        )
                    )
                self.total_pegged_out += tx.exit_amount
                executed.append(
                    {
                        "txid": f"sim-round{self.pegout_round_id}-{len(executed)}",
                        "vsize_vb": 400,
                        "exit_amount": tx.exit_amount,
                        "exit_address": tx.exit_address,
                    }
                )

        root = self.compute_state_root()
        return {
            "pegout_round_id": self.pegout_round_id,
            "count": len(executed),
            "exits": executed,
            "state_root": root.hex(),
        }

    def build_presigned_refund(
        self,
        escrow_utxo: Dict[str, Any],
        escrow_address: str,
        escrow_redeem_script: str,
        refund_omni_address: str,
        amount_units: int,
        locktime_height: int,
        btc_fee_sats: int = 600,
    ) -> Tuple[str, Dict[str, Any]]:
        """Pre-sign a timelocked (nLockTime) Omni simple-send refund with 2-of-3 operators.

        Once signed at deposit time, the depositor can unilaterally broadcast this
        transaction after locktime_height even if 2 of 3 operators later halt.
        """
        amount_str = units_to_omni_amount(amount_units, self.divisible)
        payload = self.rpc.call("omni_createpayload_simplesend", self.property_id, amount_str)
        raw = self.rpc.call(
            "createrawtransaction",
            [{"txid": escrow_utxo["txid"], "vout": escrow_utxo["vout"], "sequence": 0xFFFFFFFE}],
            {},
            locktime_height,
        )
        raw = self.rpc.call("omni_createrawtx_opreturn", raw, payload)
        raw = self.rpc.call("omni_createrawtx_reference", raw, refund_omni_address)
        fee_btc = float(Decimal(btc_fee_sats) / Decimal("100000000"))
        prevtx = [
            {
                "txid": escrow_utxo["txid"],
                "vout": escrow_utxo["vout"],
                "scriptPubKey": escrow_utxo["scriptPubKey"],
                "redeemScript": escrow_redeem_script,
                "value": float(escrow_utxo["amount"]),
                "amount": float(escrow_utxo["amount"]),
            }
        ]
        raw = self.rpc.call("omni_createrawtx_change", raw, prevtx, escrow_address, fee_btc)

        current_hex = raw
        signed_count = 0
        complete = False
        for op in self.live_operators():
            res = self.rpc.call(
                "signrawtransactionwithkey",
                current_hex,
                [op.privkey_wif],
                prevtx,
            )
            current_hex = res["hex"]
            signed_count += 1
            if res.get("complete"):
                complete = True
                break
        if not complete or signed_count < self.quorum:
            raise RuntimeError("Could not pre-sign refund: quorum unavailable")
        decoded = self.rpc.call("decoderawtransaction", current_hex)
        return current_hex, decoded

    def serialize_transcript(self) -> bytes:
        """Serialize the full pool log in the binary format consumed by Rust replay-pool."""
        out = bytearray()
        out.extend(struct.pack(">II", self.property_id, len(self.events)))
        for ev in self.events:
            if ev.kind == "pegin":
                out.append(0)
                out.extend(struct.pack(">QH", ev.public_amount, len(ev.note_indices)))
                for idx in ev.note_indices:
                    rec = self.notes[idx]
                    out.extend(rec.commitment)
                    out.extend(rec.note_pk)
            elif ev.kind in ("transfer", "pegout"):
                assert ev.transfer_obj is not None
                out.append(1 if ev.kind == "transfer" else 2)
                tx_bytes = ev.transfer_obj.serialize()
                out.extend(struct.pack(">I", len(tx_bytes)))
                out.extend(tx_bytes)
            else:
                raise ValueError(f"Unknown event kind: {ev.kind}")
        return bytes(out)


def independent_replay_verify(pool: FederationPool) -> Tuple[bool, str, str]:
    """Independent stateless verifier that replays the full pool event log from genesis.

    Confirms:
      - Every shielded transfer / peg-out ZK proof verifies against the exact
        ring snapshot at that point in the log.
      - No nullifier is ever reused.
      - Reconstructed state root matches the pool's final state root.
      - Total pegged out never exceeds total pegged in.
    """
    notes: List[Tuple[crypto.Point, crypto.Point]] = []
    nullifiers: Set[bytes] = set()
    pegged_in = 0
    pegged_out = 0

    for ev in pool.events:
        if ev.kind == "pegin":
            pegged_in += ev.public_amount
            for idx in ev.note_indices:
                rec = pool.notes[idx]
                notes.append(
                    (crypto.bytes_to_point(rec.commitment), crypto.bytes_to_point(rec.note_pk))
                )
        elif ev.kind in ("transfer", "pegout"):
            tx = ev.transfer_obj
            if tx is None:
                return False, f"event {ev.seq} missing transfer_obj", ""
            if tx.nullifier in nullifiers:
                return False, f"event {ev.seq} reuses nullifier", ""
            ok, reason = crypto.verify_shielded_transfer(notes, tx)
            if not ok:
                return False, f"event {ev.seq} proof failed: {reason}", ""
            nullifiers.add(tx.nullifier)
            for out in tx.outputs:
                notes.append(
                    (crypto.bytes_to_point(out.commitment), crypto.bytes_to_point(out.note_pk))
                )
            if ev.kind == "pegout":
                pegged_out += tx.exit_amount
        else:
            return False, f"unknown event kind {ev.kind}", ""

    if pegged_out > pegged_in:
        return False, f"supply violation: pegged_out={pegged_out} > pegged_in={pegged_in}", ""

    # Recompute root
    h = hashlib.sha256()
    h.update(b"Mastercoin:PoolRoot:v1")
    h.update(struct.pack(">IQQ", pool.property_id, pegged_in, pegged_out))
    for c_pt, p_pt in notes:
        h.update(crypto.point_to_bytes(c_pt))
        h.update(crypto.point_to_bytes(p_pt))
    for nf in sorted(nullifiers):
        h.update(nf)
    replayed_root = h.digest().hex()
    expected_root = pool.compute_state_root().hex()
    if replayed_root != expected_root:
        return False, f"root mismatch: {replayed_root} != {expected_root}", replayed_root
    return True, "ok", replayed_root
