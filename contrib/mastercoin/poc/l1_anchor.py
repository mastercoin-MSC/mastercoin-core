"""Live L1 40-Byte OP_RETURN Checkpoint Anchoring & Anti-Equivocation Verifier (Milestone 4).

Anchors quorum-signed Mastercoin shielded pool state roots directly onto Bitcoin/Omni L1
(Signet, Testnet, Regtest, or Mainnet) using standard `OP_RETURN` outputs:

  ScriptPubKey (42 bytes): 0x6a (OP_RETURN) || 0x28 (PUSHBYTES_40) || payload (40 bytes)
  Payload      (40 bytes): b"MSC1" (4 B) || epoch (u32 BE, 4 B) || state_root (32 B)

Strictly within Omni Core's default `MAX_OP_RETURN_RELAY = 83` bytes (zero consensus or
mempool policy changes required).
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .bridge import OmniRPC
from .v2 import CHECKPOINT_MAGIC, CHECKPOINT_PAYLOAD_LEN, PoolCheckpoint

OP_RETURN_OPCODE = 0x6A
MAX_OP_RETURN_RELAY = 83


class EquivocationError(RuntimeError):
    """Raised when two conflicting state roots are anchored on L1 for the same epoch."""


def build_opreturn_script(checkpoint: PoolCheckpoint) -> bytes:
    """Build the 42-byte Bitcoin OP_RETURN scriptPubKey for a 40-byte MSC1 checkpoint."""
    payload = checkpoint.encode_opreturn_payload()
    if len(payload) != CHECKPOINT_PAYLOAD_LEN:
        raise ValueError(f"Expected {CHECKPOINT_PAYLOAD_LEN}-byte payload, got {len(payload)}")
    script = bytes([OP_RETURN_OPCODE, len(payload)]) + payload
    if len(script) > MAX_OP_RETURN_RELAY:
        raise ValueError(f"Script {len(script)} B exceeds MAX_OP_RETURN_RELAY ({MAX_OP_RETURN_RELAY})")
    return script


def parse_opreturn_script(script: bytes) -> Optional[Tuple[int, bytes]]:
    """Parse an MSC1 OP_RETURN scriptPubKey -> (epoch, state_root_32B) or None if not MSC1."""
    if len(script) != 2 + CHECKPOINT_PAYLOAD_LEN:
        return None
    if script[0] != OP_RETURN_OPCODE or script[1] != CHECKPOINT_PAYLOAD_LEN:
        return None
    payload = script[2:]
    if payload[:4] != CHECKPOINT_MAGIC:
        return None
    return PoolCheckpoint.decode_opreturn_payload(payload)


@dataclass(frozen=True)
class AnchoredCheckpoint:
    txid: str
    block_height: int
    epoch: int
    state_root: bytes


class L1CheckpointAnchorer:
    """Broadcasts 40-byte MSC1 OP_RETURN checkpoints to Bitcoin/Omni Core via JSON-RPC."""

    def __init__(self, rpc: OmniRPC) -> None:
        self.rpc = rpc

    def broadcast_checkpoint(
        self,
        checkpoint: PoolCheckpoint,
        operator_pubkeys: Dict[str, bytes],
        quorum: int,
        fee_rate_btc_per_kvb: Optional[float] = None,
    ) -> Tuple[str, str]:
        """Verify M-of-N quorum on `checkpoint`, build an OP_RETURN tx, sign, and broadcast.

        Returns `(txid, opreturn_payload_hex)`.
        """
        if not checkpoint.verify_quorum(operator_pubkeys, quorum):
            raise PermissionError("Refusing to anchor checkpoint without valid M-of-N quorum")

        payload_hex = checkpoint.encode_opreturn_payload().hex()
        # Standard Bitcoin Core `createrawtransaction` accepts {"data": "<hex>"} for OP_RETURN
        raw_unsigned = self.rpc.call("createrawtransaction", [], [{"data": payload_hex}])
        fund_opts: Dict[str, Any] = {}
        if fee_rate_btc_per_kvb is not None:
            fund_opts["feeRate"] = fee_rate_btc_per_kvb
        funded = self.rpc.call("fundrawtransaction", raw_unsigned, fund_opts)
        signed = self.rpc.call("signrawtransactionwithwallet", funded["hex"])
        if not signed.get("complete"):
            raise RuntimeError(f"Failed to sign L1 anchor transaction: {signed}")
        txid = self.rpc.call("sendrawtransaction", signed["hex"])
        return txid, payload_hex


class L1AnchorVerifier:
    """Tracks anchored MSC1 checkpoints from L1 transactions and detects equivocation."""

    def __init__(self) -> None:
        self.anchored_by_epoch: Dict[int, AnchoredCheckpoint] = {}

    def ingest_decoded_tx(
        self,
        decoded_tx: Dict[str, Any],
        block_height: int = 0,
    ) -> List[AnchoredCheckpoint]:
        """Inspect all vouts of a decoded Bitcoin transaction for MSC1 OP_RETURN anchors."""
        found: List[AnchoredCheckpoint] = []
        txid = str(decoded_tx.get("txid", ""))
        for vout in decoded_tx.get("vout", []):
            spk = vout.get("scriptPubKey", {})
            hex_str = spk.get("hex", "")
            if not hex_str:
                continue
            parsed = parse_opreturn_script(bytes.fromhex(hex_str))
            if parsed is None:
                continue
            epoch, state_root = parsed
            existing = self.anchored_by_epoch.get(epoch)
            if existing is not None and existing.state_root != state_root:
                raise EquivocationError(
                    f"Federation equivocation detected at epoch {epoch}: "
                    f"anchored {existing.state_root.hex()} (tx {existing.txid}) != "
                    f"conflicting {state_root.hex()} (tx {txid})"
                )
            rec = AnchoredCheckpoint(
                txid=txid,
                block_height=block_height,
                epoch=epoch,
                state_root=state_root,
            )
            self.anchored_by_epoch[epoch] = rec
            found.append(rec)
        return found

    def verify_checkpoint_matches_l1(self, checkpoint: PoolCheckpoint) -> bool:
        """Return True iff `checkpoint.epoch` is anchored on L1 with the exact same state_root."""
        rec = self.anchored_by_epoch.get(checkpoint.epoch)
        return rec is not None and rec.state_root == checkpoint.state_root


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Anchor or verify a 40-byte Mastercoin MSC1 OP_RETURN checkpoint on Signet/Regtest."
    )
    parser.add_argument("--rpc-url", default="http://127.0.0.1:38332", help="Bitcoin/Omni Core RPC URL")
    parser.add_argument("--rpc-user", required=True)
    parser.add_argument("--rpc-password", required=True)
    parser.add_argument("--verify-txid", help="Verify an already-broadcast L1 anchor txid")
    args = parser.parse_args(argv)

    rpc = OmniRPC(args.rpc_url, args.rpc_user, args.rpc_password)
    if args.verify_txid:
        decoded = rpc.call("getrawtransaction", args.verify_txid, True)
        verifier = L1AnchorVerifier()
        anchors = verifier.ingest_decoded_tx(decoded)
        print(
            json.dumps(
                [
                    {
                        "txid": a.txid,
                        "epoch": a.epoch,
                        "state_root": a.state_root.hex(),
                    }
                    for a in anchors
                ],
                indent=2,
            )
        )
        return 0 if anchors else 1
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
