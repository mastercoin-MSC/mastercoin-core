"""Weight-verified Scan-to-Refund return intake processor.

Validates a carrier drop-off against the expected parcel weight within
exact integer tolerance +/- max(25 g, ceil(5%)) matching
`fulfillment_routing.rs:284-290`, runs thread-safe serialized PropertyVault
inspection hooks, enforces hub registration and duplicate-return anti-replay,
and issues domain-separated HMAC-SHA256 authenticated return receipts.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import re
import struct
import threading

from hub_node import (
    MAX_RETURNS,
    MAX_STRING_LEN,
    PRIME_MAX_OMNI_ATOMIC,
    PRIME_MAX_UNIT_WEIGHT_GRAMS,
    HubError,
    HubState,
    validate_pubkey,
    validate_safe_string,
    validate_serial,
    validate_sku,
    validate_strict_bool,
    validate_strict_int,
)

MIN_TOLERANCE_G = 25
TOLERANCE_BPS = 500
BPS_DENOMINATOR = 10_000

RETURN_RECEIPT_VERSION = 1
RETURN_RECEIPT_MAC_DOMAIN = b"Mastercoin/HubReturnReceipt/v1\0"
RETURN_RECEIPT_ID_DOMAIN = b"Mastercoin/HubReturnReceiptId/v1\0"
MIN_RECEIPT_MAC_KEY_BYTES = 32
MAX_INSPECTION_HOOKS = 4096

_HEX_RE = re.compile(r"\A[0-9a-fA-F]+\Z", re.ASCII)
_MAC_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_VALID_STATUSES = frozenset(
    ("refund_authorized", "rejected_weight_mismatch", "held_inspection")
)


class InspectionHookRegistry:
    """Thread-safe, bounded registry for serialized PropertyVault inspection hooks."""

    def __init__(self, max_hooks: int = MAX_INSPECTION_HOOKS):
        self._lock = threading.RLock()
        self._hooks: dict[str, object] = {}
        self._max_hooks = max(1, int(max_hooks))

    def register(self, serial: str, hook) -> None:
        serial = validate_serial(serial)
        if not callable(hook):
            raise HubError("inspection hook must be callable")
        with self._lock:
            if serial not in self._hooks and len(self._hooks) >= self._max_hooks:
                raise HubError(f"inspection hook registry capacity exceeded ({self._max_hooks})")
            self._hooks[serial] = hook

    def unregister(self, serial: str) -> None:
        serial = validate_serial(serial)
        with self._lock:
            self._hooks.pop(serial, None)

    def get(self, serial: str):
        with self._lock:
            return self._hooks.get(serial)

    def clear(self) -> None:
        with self._lock:
            self._hooks.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._hooks)


DEFAULT_INSPECTION_HOOKS = InspectionHookRegistry()


def register_inspection_hook(serial: str, hook) -> None:
    """Register a PropertyVault inspection hook in the thread-safe default registry."""
    DEFAULT_INSPECTION_HOOKS.register(serial, hook)


def clear_inspection_hooks() -> None:
    """Clear all hooks in the thread-safe default registry."""
    DEFAULT_INSPECTION_HOOKS.clear()


def weight_tolerance_g(expected_weight_g: int) -> int:
    """Exact integer tolerance matching fulfillment_routing.rs:
    max(25, ceil(expected_weight_g * 500 / 10_000)).
    """
    expected = validate_strict_int(
        expected_weight_g,
        "expected_weight_g",
        min_val=1,
        max_val=PRIME_MAX_UNIT_WEIGHT_GRAMS,
    )
    pct_tol = (expected * TOLERANCE_BPS + (BPS_DENOMINATOR - 1)) // BPS_DENOMINATOR
    return max(MIN_TOLERANCE_G, pct_tol)


def _normalize_mac_key(receipt_mac_key: bytes | bytearray | str) -> bytes:
    if isinstance(receipt_mac_key, (bytes, bytearray)):
        key_bytes = bytes(receipt_mac_key)
    elif isinstance(receipt_mac_key, str):
        if len(receipt_mac_key) % 2 != 0 or not _HEX_RE.match(receipt_mac_key):
            raise HubError("receipt_mac_key hex string must be valid even-length ASCII hex")
        key_bytes = bytes.fromhex(receipt_mac_key)
    else:
        raise HubError("receipt_mac_key must be bytes or hex string")
    if len(key_bytes) < MIN_RECEIPT_MAC_KEY_BYTES:
        raise HubError(
            f"receipt_mac_key must be at least {MIN_RECEIPT_MAC_KEY_BYTES} bytes"
        )
    return key_bytes


def _push_lp_str(buf: bytearray, value: str) -> None:
    encoded = value.encode("utf-8")
    buf.extend(struct.pack(">I", len(encoded)))
    buf.extend(encoded)


def _encode_receipt_core(receipt: dict, domain: bytes, *, include_receipt_id: bool) -> bytes:
    version = validate_strict_int(
        receipt.get("receipt_version"), "receipt_version", min_val=1, max_val=255
    )
    hub_pubkey = validate_pubkey(receipt.get("hub_operator_pubkey"))
    sku = validate_sku(receipt.get("sku"))
    serial = validate_serial(receipt.get("serial"))
    expected_weight_g = validate_strict_int(
        receipt.get("expected_weight_g"),
        "expected_weight_g",
        min_val=1,
        max_val=PRIME_MAX_UNIT_WEIGHT_GRAMS,
    )
    actual_weight_g = validate_strict_int(
        receipt.get("actual_weight_g"),
        "actual_weight_g",
        min_val=1,
        max_val=PRIME_MAX_UNIT_WEIGHT_GRAMS,
    )
    weight_diff_g = validate_strict_int(
        receipt.get("weight_diff_g"),
        "weight_diff_g",
        min_val=0,
        max_val=PRIME_MAX_UNIT_WEIGHT_GRAMS,
    )
    tolerance_g = validate_strict_int(
        receipt.get("tolerance_g"),
        "tolerance_g",
        min_val=MIN_TOLERANCE_G,
        max_val=PRIME_MAX_UNIT_WEIGHT_GRAMS,
    )
    refund_amount_cents = validate_strict_int(
        receipt.get("refund_amount_cents"),
        "refund_amount_cents",
        min_val=1,
        max_val=PRIME_MAX_OMNI_ATOMIC,
    )
    received_at = validate_safe_string(
        receipt.get("received_at"), "received_at", max_len=MAX_STRING_LEN, allow_empty=True
    )
    status = receipt.get("status")
    if not isinstance(status, str) or status not in _VALID_STATUSES:
        raise HubError("invalid receipt status")
    refund_authorized = validate_strict_bool(
        receipt.get("refund_authorized"), "refund_authorized"
    )

    buf = bytearray()
    buf.extend(domain)
    buf.append(version)
    _push_lp_str(buf, hub_pubkey)
    _push_lp_str(buf, sku)
    _push_lp_str(buf, serial)
    buf.extend(struct.pack(">QQQQQ", expected_weight_g, actual_weight_g, weight_diff_g, tolerance_g, refund_amount_cents))
    _push_lp_str(buf, received_at)
    _push_lp_str(buf, status)
    buf.append(1 if refund_authorized else 0)
    if include_receipt_id:
        receipt_id = receipt.get("receipt_id")
        if receipt_id is None:
            buf.append(0)
        else:
            validate_safe_string(receipt_id, "receipt_id", max_len=MAX_STRING_LEN)
            buf.append(1)
            _push_lp_str(buf, receipt_id)
    return bytes(buf)


def compute_return_receipt_mac(receipt: dict, receipt_mac_key: bytes | bytearray | str) -> str:
    """Compute domain-separated HMAC-SHA256 hex digest over a return receipt."""
    key_bytes = _normalize_mac_key(receipt_mac_key)
    preimage = _encode_receipt_core(receipt, RETURN_RECEIPT_MAC_DOMAIN, include_receipt_id=True)
    return hmac.new(key_bytes, preimage, hashlib.sha256).hexdigest()


def verify_return_receipt(receipt: dict, receipt_mac_key: bytes | bytearray | str) -> bool:
    """Verify an authenticated return receipt in constant time using hmac.compare_digest."""
    key_bytes = _normalize_mac_key(receipt_mac_key)
    if not isinstance(receipt, dict):
        return False
    if receipt.get("authenticated") is not True:
        return False
    if receipt.get("mac_alg") != "HMAC-SHA256":
        return False
    provided_mac = receipt.get("receipt_mac")
    if not isinstance(provided_mac, str) or not _MAC_HEX_RE.match(provided_mac):
        return False
    try:
        preimage = _encode_receipt_core(receipt, RETURN_RECEIPT_MAC_DOMAIN, include_receipt_id=True)
    except HubError:
        return False
    expected_mac = hmac.new(key_bytes, preimage, hashlib.sha256).hexdigest()
    return hmac.compare_digest(provided_mac.encode("ascii"), expected_mac.encode("ascii"))


def process_return(
    state: HubState,
    sku: str,
    serial: str,
    expected_weight_g: int,
    actual_weight_g: int,
    refund_amount_cents: int,
    received_at: str,
    *,
    receipt_mac_key: bytes | bytearray | str | None = None,
    require_mac_key: bool = False,
    hooks: InspectionHookRegistry | None = None,
) -> dict:
    """Validate one return drop-off; atomically record + return a receipt."""
    sku = validate_sku(sku)
    serial = validate_serial(serial)
    expected_weight_g = validate_strict_int(
        expected_weight_g,
        "expected_weight_g",
        min_val=1,
        max_val=PRIME_MAX_UNIT_WEIGHT_GRAMS,
    )
    actual_weight_g = validate_strict_int(
        actual_weight_g,
        "actual_weight_g",
        min_val=1,
        max_val=PRIME_MAX_UNIT_WEIGHT_GRAMS,
    )
    refund_amount_cents = validate_strict_int(
        refund_amount_cents,
        "refund_amount_cents",
        min_val=1,
        max_val=PRIME_MAX_OMNI_ATOMIC,
    )
    received_at = validate_safe_string(
        received_at, "received_at", max_len=MAX_STRING_LEN, allow_empty=True
    )

    key_bytes: bytes | None = None
    if receipt_mac_key is not None:
        key_bytes = _normalize_mac_key(receipt_mac_key)
    elif require_mac_key:
        raise HubError("receipt_mac_key is required")

    hook_registry = hooks if hooks is not None else DEFAULT_INSPECTION_HOOKS
    diff = abs(actual_weight_g - expected_weight_g)
    tol = weight_tolerance_g(expected_weight_g)

    with state._lock:
        hub = state.data.get("hub")
        if hub is None:
            raise HubError("hub not registered")
        hub_pubkey = validate_pubkey(hub.get("operator_pubkey"))
        if state.has_return(sku, serial):
            raise HubError(f"duplicate return for sku={sku} serial={serial}")
        if len(state.data["returns"]) >= MAX_RETURNS:
            raise HubError(f"returns log capacity exceeded ({MAX_RETURNS})")

        receipt: dict = {
            "receipt_version": RETURN_RECEIPT_VERSION,
            "hub_operator_pubkey": hub_pubkey,
            "sku": sku,
            "serial": serial,
            "expected_weight_g": expected_weight_g,
            "actual_weight_g": actual_weight_g,
            "weight_diff_g": diff,
            "tolerance_g": tol,
            "refund_amount_cents": refund_amount_cents,
            "received_at": received_at,
            "receipt_id": None,
        }

        if diff > tol:
            receipt["status"] = "rejected_weight_mismatch"
            receipt["refund_authorized"] = False
        else:
            hook = hook_registry.get(serial)
            if hook is not None and hook(copy.deepcopy(receipt)) is not True:
                receipt["status"] = "held_inspection"
                receipt["refund_authorized"] = False
            else:
                receipt["status"] = "refund_authorized"
                receipt["refund_authorized"] = True
                id_preimage = _encode_receipt_core(
                    receipt, RETURN_RECEIPT_ID_DOMAIN, include_receipt_id=False
                )
                digest = hashlib.sha256(id_preimage).hexdigest()[:16]
                receipt["receipt_id"] = f"RMA-{digest}"

        if key_bytes is not None:
            mac_preimage = _encode_receipt_core(
                receipt, RETURN_RECEIPT_MAC_DOMAIN, include_receipt_id=True
            )
            receipt["authenticated"] = True
            receipt["mac_alg"] = "HMAC-SHA256"
            receipt["receipt_mac"] = hmac.new(
                key_bytes, mac_preimage, hashlib.sha256
            ).hexdigest()
        else:
            receipt["authenticated"] = False
            receipt["mac_alg"] = None
            receipt["receipt_mac"] = None

        return state.record_return(receipt)
