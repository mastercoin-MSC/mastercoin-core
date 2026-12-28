"""Weight-verified Scan-to-Refund return intake processor.

Validates a carrier drop-off against the expected parcel weight within
tolerance +/- max(25 g, 5%), runs serialized PropertyVault inspection
hooks, and issues automatic instant-refund authorization receipts.
"""
from __future__ import annotations

import hashlib
import json

from hub_node import HubError, HubState

MIN_TOLERANCE_G = 25
TOLERANCE_FRACTION = 0.05

# Serialized PropertyVault inspection hooks: serial -> callable(record) -> bool
INSPECTION_HOOKS = {}


def register_inspection_hook(serial: str, hook) -> None:
    INSPECTION_HOOKS[serial] = hook


def weight_tolerance_g(expected_weight_g: int) -> float:
    return max(MIN_TOLERANCE_G, TOLERANCE_FRACTION * expected_weight_g)


def process_return(state: HubState, sku: str, serial: str, expected_weight_g: int,
                   actual_weight_g: int, refund_amount_cents: int,
                   received_at: str) -> dict:
    """Validate one return drop-off; on success record + return a receipt."""
    if expected_weight_g <= 0 or actual_weight_g <= 0:
        raise HubError("weights must be positive")
    if refund_amount_cents < 0:
        raise HubError("refund_amount_cents must be >= 0")
    diff = abs(actual_weight_g - expected_weight_g)
    tol = weight_tolerance_g(expected_weight_g)
    receipt = {
        "sku": sku, "serial": serial,
        "expected_weight_g": expected_weight_g, "actual_weight_g": actual_weight_g,
        "weight_diff_g": diff, "tolerance_g": tol,
        "refund_amount_cents": int(refund_amount_cents), "received_at": received_at,
    }
    if diff > tol:
        receipt.update({"status": "rejected_weight_mismatch", "refund_authorized": False})
        state.record_return(receipt)
        return receipt
    hook = INSPECTION_HOOKS.get(serial)
    if hook is not None and not hook(receipt):
        receipt.update({"status": "held_inspection", "refund_authorized": False})
        state.record_return(receipt)
        return receipt
    digest = hashlib.sha256(
        json.dumps(receipt, sort_keys=True).encode()).hexdigest()[:16]
    receipt.update({"status": "refund_authorized", "refund_authorized": True,
                    "receipt_id": f"RMA-{digest}"})
    state.record_return(receipt)
    return receipt
