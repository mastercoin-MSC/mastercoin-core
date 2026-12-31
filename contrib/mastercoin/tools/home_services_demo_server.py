#!/usr/bin/env python3
"""Mastercoin home-services demo server (stdlib only, experimental).

Serves web/home-services-demo/ and drives the real `mastercoin-home-demo`
CLI through subprocess argument arrays (never a shell). Demo keys are
generated with the CLI `keygen` command into a private data directory
outside the repo; private keys are never returned or logged.

Run:
  cargo build --release --manifest-path rust/Cargo.toml --bin mastercoin-home-demo
  python3 contrib/mastercoin/tools/home_services_demo_server.py \
      --bin rust/target/release/mastercoin-home-demo

Experimental, Signet only, not audited, no real funds. Never broadcasts
unless started with explicit --signet-rpc/--signet-wallet options (see
--help); even then it only broadcasts a single Omni Class C DCAN anchor
transaction from the operator's dedicated Signet wallet.
"""
from __future__ import annotations

import argparse
import base64
from decimal import Decimal, InvalidOperation
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

MAX_BODY = 1_100_000
MAX_DOC = 262_144
MAX_TEXT = 65_536
SIGNET_API = "https://signet-api.mastercoin.org"
SIGNET_USER_AGENT = "mastercoin-home-demo"
REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}$")
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
CAT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _-]{0,63}$")
TXID_RE = re.compile(r"^[0-9a-f]{64}$")
HOST_RE = re.compile(r"^(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]+)?$")
STATIC = {
    "/": "installation.html",
    "/installation.html": "installation.html",
    "/installation.js": "installation.js",
    "/index.html": "index.html",
    "/app.js": "app.js",
    "/docvault.js": "docvault.js",
    "/theme.css": "theme.css",
}
CTYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
          ".css": "text/css; charset=utf-8"}
MAX_ANCHOR_FEE_SATS = 5000
ANCHOR_RATE_LIMIT_SEC = 30
ANCHOR_BINDING_DOMAIN = b"mastercoin-home-demo-anchor-binding/v1"
COMBINED_PROFILE = "mastercoin-installation-passport/v1"
ANCHOR_CHANGE_LABEL = "mastercoin-home-demo-anchor"
# What the Signet anchor covers (shown in the UI and README, verbatim):
ANCHOR_COVERS = (
    "The single 75-byte Omni Class C DCAN in the Signet transaction "
    "(profile mastercoin-installation-passport/v1) commits on-chain to "
    "BOTH documents: its Merkle tree is built over the signed warranty/"
    "ownership passport chain_hashes (every warranty registration/claim "
    "and ownership transfer recorded at broadcast time) plus, as the "
    "final leaf, a domain-separated salted commitment recomputed from "
    "the actual installation record bytes. An independent verifier with "
    "the passport, the record file and its salt can recompute that root "
    "from the transaction alone (mastercoin-home-demo verify "
    "--record-file/--record-salt) and prove both were anchored. Changing "
    "the record, issuing a warranty, or transferring ownership changes "
    "the committed root and makes the old anchor stale. The transaction "
    "does not prove anything else, and it contains no document bytes.")


def anchor_binding(anchor: dict, record_commitment: str) -> str:
    """Smallest compatible binding: passport DCAN fields + record commitment."""
    def _b(hexstr):
        try:
            return bytes.fromhex(hexstr or "")
        except ValueError:
            return b""
    pre = ANCHOR_BINDING_DOMAIN + b"\x00"
    pre += _b(anchor.get("merkle_root"))
    pre += _b(anchor.get("profile_digest"))
    pre += int(anchor.get("epoch_seq") or 0).to_bytes(8, "big")
    pre += int(anchor.get("entry_count") or 0).to_bytes(4, "big")
    pre += _b(record_commitment)
    return hashlib.sha256(pre).hexdigest()


def _reject_json_constant(value):
    raise ValueError(f"invalid JSON constant: {value}")


def _strict_json_loads(text):
    return json.loads(text, parse_constant=_reject_json_constant)


def _is_confirmed(confirmations) -> bool:
    if isinstance(confirmations, bool) or not isinstance(confirmations, (int, float)):
        return False
    try:
        return math.isfinite(confirmations) and confirmations >= 1
    except (TypeError, ValueError, OverflowError):
        return False


def _ensure_private_data_dir(path: Path) -> Path:
    """Create/require a private data dir: no symlinks, owner-only (0700)."""
    p = Path(path)
    if p.is_symlink():
        raise CliError(f"data directory must not be a symlink: {p}")
    if p.exists():
        if not p.is_dir():
            raise CliError(f"data directory is not a directory: {p}")
    else:
        p.mkdir(parents=True, exist_ok=True, mode=0o700)
    if p.is_symlink():
        raise CliError(f"data directory must not be a symlink: {p}")
    if os.name == "posix":
        st = p.stat()
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise CliError(f"data directory is not owned by the current user: {p}")
        try:
            os.chmod(p, 0o700)
        except OSError:
            raise CliError(f"could not set private permissions on data directory: {p}") from None
        if p.stat().st_mode & 0o777 != 0o700:
            raise CliError(f"data directory must have mode 0700: {p}")
    return p


def op_return_data_hex(anchor: dict) -> str:
    """73-byte pushed data ('omni'||type||DCAN) from an anchor-payload dict."""
    script_hex = (anchor or {}).get("op_return_hex") or ""
    try:
        script = bytes.fromhex(script_hex)
    except ValueError:
        script = b""
    if len(script) == 75 and script[:2] == b"\x6a\x49":
        return script[2:].hex()
    dcan_hex = (anchor or {}).get("dcan_payload_hex") or ""
    try:
        dcan = bytes.fromhex(dcan_hex)
    except ValueError:
        dcan = b""
    if len(dcan) == 65:
        return (b"omni" + b"\x00\x00\x00\xc8" + dcan).hex()
    raise CliError("anchor payload has no usable OP_RETURN/DCAN data")


def _tx_output_scripts(data) -> list[bytes]:
    if not isinstance(data, dict):
        return []
    scripts: list[bytes] = []
    outs = data.get("outputs") or data.get("vout") or []
    if isinstance(outs, list):
        for o in outs:
            if not isinstance(o, dict):
                continue
            hx = None
            for k in ("script_hex", "scriptpubkey_hex", "scriptpubkey", "hex"):
                if isinstance(o.get(k), str):
                    hx = o[k]; break
            if hx is None and isinstance(o.get("scriptPubKey"), dict):
                hx = o["scriptPubKey"].get("hex")
            elif hx is None and isinstance(o.get("scriptPubKey"), str):
                hx = o["scriptPubKey"]
            if isinstance(hx, str) and hx.strip():
                try:
                    scripts.append(bytes.fromhex(hx.strip()))
                except ValueError:
                    pass
    return scripts


def _op_return_pushes(script: bytes):
    """Pushes of a push-only OP_RETURN script, or None if malformed."""
    if len(script) < 2 or script[0] != 0x6A:
        return None
    pos, pushes = 1, []
    while pos < len(script):
        op = script[pos]; pos += 1
        if op <= 75:
            if pos + op > len(script):
                return None
            pushes.append(script[pos:pos + op]); pos += op
        elif op == 0x4C:
            if pos + 1 > len(script):
                return None
            ln = script[pos]; pos += 1
            if pos + ln > len(script):
                return None
            pushes.append(script[pos:pos + ln]); pos += ln
        elif op == 0x4D:
            if pos + 2 > len(script):
                return None
            ln = int.from_bytes(script[pos:pos + 2], "little"); pos += 2
            if pos + ln > len(script):
                return None
            pushes.append(script[pos:pos + ln]); pos += ln
        elif op == 0x4E:
            if pos + 4 > len(script):
                return None
            ln = int.from_bytes(script[pos:pos + 4], "little"); pos += 4
            if pos + ln > len(script):
                return None
            pushes.append(script[pos:pos + ln]); pos += ln
        elif op <= 0x60:
            continue
        else:
            return None
    return pushes


# Cap matching the Rust Class C reassembly (MAX_PACKETS * PACKET_SIZE).
_MAX_CLASS_C_PAYLOAD = 7905


def _reassemble_class_c(data):
    """Reassemble the Omni Class C payload across all outputs.

    Mirrors DuctorL1Anchor::from_transaction / doc_vault_anchor:
    every OP_RETURN output whose first push starts with b"omni"
    contributes first_push[4:] plus its remaining pushes, in order.
    Returns (omni_payload_after_marker, first_omni_script) or None.
    """
    parts: list[bytes] = []
    first_script = None
    total = 0
    for script in _tx_output_scripts(data):
        if not script or script[0] != 0x6A:
            continue
        pushes = _op_return_pushes(script)
        if not pushes:
            continue
        first = pushes[0]
        if len(first) < 4 or not first.startswith(b"omni"):
            continue
        if first_script is None:
            first_script = script
        chunks = [first[4:], *pushes[1:]]
        for chunk in chunks:
            if not chunk:
                continue
            take = min(len(chunk), _MAX_CLASS_C_PAYLOAD - total)
            if take <= 0:
                break
            parts.append(chunk[:take]); total += take
    if first_script is None:
        return None
    return b"".join(parts), first_script


def extract_op_return_hex(data) -> str | None:
    reassembled = _reassemble_class_c(data)
    if reassembled is None:
        return None
    omni, _first = reassembled
    if len(omni) != 69 or omni[:2] != b"\x00\x00" or omni[2:4] != b"\x00\xc8":
        return None
    dcan = omni[4:]
    if len(dcan) != 65 or dcan[:4] != b"DCAN" or dcan[4] != 1:
        return None
    # Canonical single-push 75-byte script for the CLI verifier.
    return (b"\x6a\x49" + b"omni" + omni).hex()


def _sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def doc_commitment(record_bytes: bytes, salt: bytes) -> dict:
    """Reuse doc_vault_anchor encoding when importable (same formula)."""
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import doc_vault_anchor as dv  # noqa: PLC0415
        out = dv.commit_for(record_bytes, salt, 1)
        return {"file_sha256": out["file_sha256"], "salt_hex": out["salt_hex"],
                "commitment": out["commitment"], "merkle_root": out["merkle_root"],
                "profile": out["profile"], "profile_digest": out["profile_digest"],
                "dcan_hex": out["dcan_hex"], "op_return_hex": out["op_return_hex"]}
    except Exception:
        fh = _sha256(record_bytes)
        commitment = _sha256(b"mastercoin-doc-vault/v1" + b"\x00" + fh + salt)
        root = _sha256(b"\x00sj-chain-hash-v1\n" + commitment.hex().encode())
        pd = _sha256(b"mastercoin-doc-vault/v1")[:16]
        dcan = (b"DCAN" + bytes([1]) + (1).to_bytes(8, "big") + (1).to_bytes(4, "big")
                + root + pd)
        script = b"\x6a\x49" + b"omni" + b"\x00\x00\x00\xc8" + dcan
        return {"file_sha256": fh.hex(), "salt_hex": salt.hex(),
                "commitment": commitment.hex(), "merkle_root": root.hex(),
                "profile": "mastercoin-doc-vault/v1", "profile_digest": pd.hex(),
                "dcan_hex": dcan.hex(), "op_return_hex": script.hex()}


def decode_dcan_from_api_tx(data) -> dict | None:
    """Extract a DCAN anchor from a Signet API tx JSON (generic profile)."""
    reassembled = _reassemble_class_c(data)
    if reassembled is None:
        return None
    omni, _first = reassembled
    if len(omni) != 69 or omni[:4] != b"\x00\x00\x00\xc8":
        return None
    dcan = omni[4:]
    if len(dcan) != 65 or dcan[:4] != b"DCAN" or dcan[4] != 1:
        return None
    return {"merkle_root": dcan[17:49].hex(),
            "profile_digest": dcan[49:65].hex(),
            "epoch_seq": int.from_bytes(dcan[5:13], "big"),
            "entry_count": int.from_bytes(dcan[13:17], "big")}


class CliError(RuntimeError):
    pass


class SignetLookupError(RuntimeError):
    """Public Signet API lookup failed (not a 404 / not-found result)."""


class RpcError(RuntimeError):
    def __init__(self, code, message):
        super().__init__(f"RPC error {code}: {str(message)[:300]}")
        self.code = code


class SignetRpcClient:
    """Bitcoin Core JSON-RPC via cookie file (or user/pass). Never logs secrets."""

    def __init__(self, url: str, wallet: str = "", cookie_file=None,
                 rpc_user: str = "", rpc_password: str = "", timeout: int = 30):
        self.url = (url or "").rstrip("/")
        self.wallet = wallet or ""
        self.cookie_file = Path(cookie_file) if cookie_file else None
        self._user = rpc_user or ""
        self._password = rpc_password or ""
        self.timeout = timeout
        self._id = 0

    def _auth_header(self) -> str:
        user, password = self._user, self._password
        if self.cookie_file is not None:
            text = self.cookie_file.read_text(encoding="utf-8").strip()
            user, _, password = text.partition(":")
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        return f"Basic {token}"

    def call(self, method: str, params=None, wallet: bool = False):
        from urllib.parse import quote as _q
        url = self.url
        if wallet and self.wallet:
            url = f"{self.url}/wallet/{_q(self.wallet, safe='')}"
        self._id += 1
        body = json.dumps({"jsonrpc": "1.0", "id": self._id,
                           "method": method, "params": params or []}).encode()
        req = urllib.request.Request(
            url, data=body, method="POST",
            headers={"Authorization": self._auth_header(),
                     "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = _strict_json_loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            try:
                data = json.loads(e.read().decode(errors="replace"))
            except Exception:
                raise RpcError(e.code, "RPC HTTP error") from None
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise RpcError(-1, f"RPC connection failed ({type(e).__name__})") from None
        if isinstance(data, dict) and data.get("error"):
            err = data["error"] or {}
            raise RpcError(err.get("code", -1), err.get("message", "RPC error"))
        return data.get("result") if isinstance(data, dict) else None


class DemoApp:
    def __init__(self, bin_path: Path, data_dir: Path, web_dir: Path, token: str | None = None,
                 signet_rpc=None, allow_regtest: bool = False,
                 anchor_fee_cap_sats: int = MAX_ANCHOR_FEE_SATS,
                 anchor_rate_limit_sec: int = ANCHOR_RATE_LIMIT_SEC,
                 signet_fetcher=None):
        self.bin = Path(bin_path)
        self.data_dir = Path(data_dir)
        self.web_dir = Path(web_dir)
        self.token = token or secrets.token_urlsafe(32)
        self.signet_rpc = signet_rpc
        self.allow_regtest = allow_regtest
        self.anchor_fee_cap_sats = int(anchor_fee_cap_sats)
        self.anchor_rate_limit_sec = int(anchor_rate_limit_sec)
        self.signet_fetcher = signet_fetcher
        self.lock = threading.RLock()
        _ensure_private_data_dir(self.data_dir)
        (self.data_dir / "inst").mkdir(exist_ok=True)

    @property
    def signet_enabled(self) -> bool:
        return self.signet_rpc is not None

    # -- CLI ---------------------------------------------------------------
    def cli(self, args: list[str]) -> dict:
        if not self.bin.is_file():
            raise CliError(f"mastercoin-home-demo binary not found: {self.bin} "
                           "(build: cargo build --release --manifest-path "
                           "rust/Cargo.toml --bin mastercoin-home-demo)")
        p = subprocess.run([str(self.bin), *[str(a) for a in args]],
                           capture_output=True, text=True, timeout=30)
        if p.returncode != 0:
            raise CliError((p.stderr or "CLI failed").strip()[:500])
        out = (p.stdout or "").strip()
        if not out:
            return {}
        try:
            return json.loads(out.splitlines()[-1])
        except (ValueError, IndexError):
            return {"raw": out}

    def keygen_pubkey(self, key_path: Path) -> str:
        # keygen prints the bare pubkey (not JSON); key file stays private.
        key_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.bin.is_file():
            raise CliError(f"mastercoin-home-demo binary not found: {self.bin}")
        p = subprocess.run([str(self.bin), "keygen", "--out", str(key_path)],
                           capture_output=True, text=True, timeout=30)
        if p.returncode != 0:
            raise CliError((p.stderr or "keygen failed").strip()[:500])
        pub = (p.stdout or "").strip()
        if not re.fullmatch(r"[0-9a-f]{66}", pub):
            raise CliError("keygen returned no pubkey")
        return pub

    # -- state ---------------------------------------------------------------
    def _inst_dir(self, inst_id: str) -> Path:
        if not ID_RE.match(inst_id or ""):
            raise CliError("unknown installation")
        return self.data_dir / "inst" / inst_id

    def _load_meta(self, inst_id: str) -> dict:
        f = self._inst_dir(inst_id) / "meta.json"
        if not f.is_file():
            raise CliError("unknown installation")
        return json.loads(f.read_text(encoding="utf-8"))

    def _save_meta(self, meta: dict) -> None:
        d = self._inst_dir(meta["id"])
        d.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(d), prefix=".meta.json.",
                                        suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(json.dumps(meta, indent=2))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_name, d / "meta.json")
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def list_installations(self) -> list[dict]:
        with self.lock:
            return self._list_installations_locked()

    def _list_installations_locked(self) -> list[dict]:
        out = []
        base = self.data_dir / "inst"
        if base.is_dir():
            for d in sorted(base.iterdir()):
                mf = d / "meta.json"
                if mf.is_file():
                    try:
                        out.append(self.public_view(json.loads(mf.read_text(encoding="utf-8"))))
                    except (ValueError, CliError):
                        continue
        return out

    def _record_salt(self, meta: dict) -> bytes:
        rec = meta.get("record") or {}
        salt_hex = rec.get("salt_hex") or ""
        if not isinstance(salt_hex, str) or not salt_hex:
            raise CliError("installation record salt is missing; cannot verify anchor")
        try:
            salt = bytes.fromhex(salt_hex)
        except ValueError:
            raise CliError("installation record salt is corrupt; cannot verify anchor") from None
        if len(salt) != 32:
            raise CliError("installation record salt is corrupt; cannot verify anchor")
        return salt

    def _record_bytes(self, d: Path) -> bytes:
        rb = d / "record.bin"
        if not rb.is_file():
            raise CliError("installation record file (record.bin) is missing; "
                           "cannot verify anchor")
        try:
            return rb.read_bytes()
        except OSError:
            raise CliError("installation record file (record.bin) is unreadable; "
                           "cannot verify anchor") from None

    def _current_record_commitment(self, meta: dict, d: Path) -> str:
        # Fail closed: always recompute from the actual record bytes and
        # salt. Never fall back to the stored commitment, which an attacker
        # or a corrupt meta.json could otherwise substitute.
        salt = self._record_salt(meta)
        cur = doc_commitment(self._record_bytes(d), salt)
        commitment = cur.get("commitment") or ""
        if not commitment:
            raise CliError("installation record commitment could not be recomputed")
        return commitment

    def _combined_cli_verify(self, meta: dict, d: Path, op_hex: str) -> None:
        """CLI verify of passport + actual record bytes against an OP_RETURN.

        Raises CliError on any mismatch, missing/corrupt record, wrong
        salt, altered passport, or a passport-only (downgraded) anchor.
        """
        salt_hex = (meta.get("record") or {}).get("salt_hex") or ""
        self._current_record_commitment(meta, d)  # fail closed before the CLI
        att = d / "attestation.json"
        self.cli(["export", "--passport", str(d / "passport.json"), "--out", str(att)])
        self.cli(["verify", "--attestation", str(att), "--op-return", op_hex,
                  "--record-file", str(d / "record.bin"), "--record-salt", salt_hex])

    def _anchor_state(self, meta: dict, anchor, record_commitment: str) -> dict:
        stored = meta.get("signet_anchor") if isinstance(meta.get("signet_anchor"), dict) else None
        if not stored or not anchor:
            return {"status": "not anchored", "label": "not anchored",
                    "txid": (stored or {}).get("txid", "") if stored else (meta.get("anchor_txid") or ""),
                    "binding": anchor_binding(anchor, record_commitment) if anchor else "",
                    "stored": stored}
        binding = anchor_binding(anchor, record_commitment)
        current = (
            stored.get("merkle_root") == anchor.get("merkle_root")
            and stored.get("profile_digest") == anchor.get("profile_digest")
            and stored.get("epoch_seq") == anchor.get("epoch_seq")
            and stored.get("entry_count") == anchor.get("entry_count")
            and stored.get("record_commitment") == record_commitment
            and stored.get("binding") == binding)
        if not current:
            return {"status": "stale", "label": "stale (state changed since anchor)",
                    "txid": stored.get("txid", ""), "binding": binding, "stored": stored}
        if stored.get("confirmed") and meta.get("anchored") is not False:
            return {"status": "confirmed", "label": "anchored (Signet, confirmed)",
                    "txid": stored.get("txid", ""), "binding": binding, "stored": stored}
        if stored.get("broadcast_accepted") is True:
            return {"status": "pending", "label": "pending (broadcast accepted, awaiting confirmation)",
                    "txid": stored.get("txid", ""), "binding": binding, "stored": stored}
        # A signed transaction was persisted but the node never accepted a
        # broadcast of it (or the outcome is unknown). Do not call that
        # broadcast or pending.
        return {"status": "unbroadcast",
                "label": "signed transaction created, not broadcast "
                         "(node has not accepted it; retry reuses the same transaction)",
                "txid": stored.get("txid", ""), "binding": binding, "stored": stored}

    def public_view(self, meta: dict) -> dict:
        d = self._inst_dir(meta["id"])
        passport = {}
        pf = d / "passport.json"
        if pf.is_file():
            try:
                passport = json.loads(pf.read_text(encoding="utf-8"))
            except ValueError:
                passport = {}
        # Recompute from the actual record bytes first (fail closed).
        record_commitment = self._current_record_commitment(meta, d)
        anchor = None
        if passport:
            salt_hex = (meta.get("record") or {}).get("salt_hex") or ""
            anchor = self.cli(["anchor-payload", "--passport", str(pf), "--epoch-seq", "1",
                               "--record-file", str(d / "record.bin"),
                               "--record-salt", salt_hex])
        state = self._anchor_state(meta, anchor, record_commitment)
        confirmed = state["status"] == "confirmed"
        return {
            "id": meta["id"], "property_ref": meta["property_ref"],
            "owner_pubkey": passport.get("owner_pubkey", meta.get("owner_pubkey", "")),
            "warranties": passport.get("warranties", []),
            "transfers": passport.get("transfers", []),
            "transfer_count": passport.get("transfer_count", 0),
            "record": meta.get("record", {}),
            "record_commitment": record_commitment,
            "anchor_payload": anchor,
            "anchor_txid": state["txid"] or meta.get("anchor_txid") or "",
            "anchored": confirmed,
            "anchor_status": state["status"],
            "anchor_label": state["label"],
            "anchor_binding": state["binding"],
            "anchor_broadcast_accepted": bool(
                (state.get("stored") or {}).get("broadcast_accepted") is True),
            "anchor_last_broadcast_error": (
                (state.get("stored") or {}).get("last_broadcast_error") or ""),
            "anchor_covers": ANCHOR_COVERS,
            "signet_enabled": self.signet_enabled,
            "anchor_fee_cap_sats": self.anchor_fee_cap_sats,
        }

    def detail(self, inst_id: str) -> dict:
        with self.lock:
            return self.public_view(self._load_meta(inst_id))

    # -- actions ---------------------------------------------------------------
    def create(self, body: dict) -> dict:
        ref = body.get("property_ref")
        if not isinstance(ref, str) or not REF_RE.match(ref.strip()):
            raise CliError("bad property_ref")
        record_bytes = self._doc_bytes(body, "doc_b64", "record_text")
        with self.lock:
            inst_id = secrets.token_hex(8)
            d = self._inst_dir(inst_id)
            (d / "keys").mkdir(parents=True, exist_ok=True)
            issuer_pk = self.keygen_pubkey(d / "keys" / "issuer.key")
            owner_pk = self.keygen_pubkey(d / "keys" / "owner-0.key")
            (d / "record.bin").write_bytes(record_bytes)
            self.cli(["passport-create", "--passport", str(d / "passport.json"),
                      "--property-ref", ref.strip(), "--owner-pubkey", owner_pk])
            salt = secrets.token_bytes(32)
            meta = {"id": inst_id, "property_ref": ref.strip(),
                    "owner_pubkey": owner_pk, "issuer_pubkey": issuer_pk,
                    "owner_index": 0, "anchor_txid": "", "anchored": False,
                    "record": doc_commitment(record_bytes, salt)}
            self._save_meta(meta)
            return self.public_view(meta)

    def _doc_bytes(self, body: dict, b64_key: str, text_key: str) -> bytes:
        b64 = body.get(b64_key)
        if isinstance(b64, str) and b64:
            try:
                raw = base64.b64decode(b64, validate=True)
            except ValueError:
                raise CliError(f"bad {b64_key}") from None
            if len(raw) > MAX_DOC:
                raise CliError("document too large")
            return raw
        text = body.get(text_key)
        if isinstance(text, str) and text:
            raw = text.encode("utf-8")
            if len(raw) > MAX_TEXT:
                raise CliError("text too large")
            return raw
        raise CliError(f"need {b64_key} or {text_key}")

    def issue_warranty(self, inst_id: str, body: dict) -> dict:
        wid = body.get("warranty_id")
        cat = body.get("category")
        transferable = body.get("transferable")
        if not isinstance(wid, str) or not ID_RE.match(wid):
            raise CliError("bad warranty_id")
        if not isinstance(cat, str) or not CAT_RE.match(cat.strip()):
            raise CliError("bad category")
        if not isinstance(transferable, bool):
            raise CliError("transferable must be boolean")
        terms = self._doc_bytes(body, "terms_b64", "terms_text")
        with self.lock:
            meta = self._load_meta(inst_id)
            d = self._inst_dir(inst_id)
            terms_file = d / f"terms-{wid}.bin"
            terms_file.write_bytes(terms)
            now = int(time.time())
            self.cli(["warranty-issue", "--passport", str(d / "passport.json"),
                      "--issuer-key", str(d / "keys" / "issuer.key"),
                      "--warranty-id", wid, "--category", cat.strip(),
                      "--start", str(now), "--expires", str(now + 5 * 365 * 86400),
                      "--transferable", "true" if transferable else "false",
                      "--terms-file", str(terms_file)])
            meta["anchored"] = False  # passport changed; prior anchor is stale
            self._save_meta(meta)
            view = self.public_view(meta)
            view["terms_sha256"] = hashlib.sha256(terms).hexdigest()
            return view

    def transfer(self, inst_id: str) -> dict:
        with self.lock:
            meta = self._load_meta(inst_id)
            d = self._inst_dir(inst_id)
            cur_idx = int(meta.get("owner_index", 0))
            new_idx = cur_idx + 1
            new_pk = self.keygen_pubkey(d / "keys" / f"owner-{new_idx}.key")
            result = self.cli(["warranty-transfer", "--passport", str(d / "passport.json"),
                               "--owner-key", str(d / "keys" / f"owner-{cur_idx}.key"),
                               "--new-owner-pubkey", new_pk,
                               "--sale-unix", str(int(time.time()))])
            meta["owner_index"] = new_idx
            meta["owner_pubkey"] = new_pk
            meta["anchored"] = False  # chain changed; anchor is stale
            self._save_meta(meta)
            view = self.public_view(meta)
            view["transfer_result"] = result
            return view

    def verify(self, inst_id: str) -> dict:
        with self.lock:
            self._load_meta(inst_id)
            d = self._inst_dir(inst_id)
            att = d / "attestation.json"
            self.cli(["export", "--passport", str(d / "passport.json"), "--out", str(att)])
            result = self.cli(["verify", "--attestation", str(att)])
            view = self.detail(inst_id)
            view["verification"] = result
            return view

    def anchor_check(self, inst_id: str, body: dict, fetcher=None) -> dict:
        txid = body.get("txid")
        if not isinstance(txid, str) or not TXID_RE.match(txid.strip().lower()):
            raise CliError("bad txid (need 64 hex)")
        txid = txid.strip().lower()
        with self.lock:
            meta = self._load_meta(inst_id)
            view = self.public_view(meta)
            expected = view.get("anchor_payload") or {}
            fetch = fetcher or self.signet_fetcher or self._fetch_signet_tx
            data, lookup_error = self._invoke_fetcher(fetch, txid)
            if lookup_error is not None:
                view["anchor_check"] = f"LOOKUP ERROR: {lookup_error}"
                view["anchor_lookup_error"] = lookup_error
                return view
            if data is None:
                return {**view, "anchor_check": "TX NOT FOUND", "anchored": False,
                        "anchor_status": "not anchored",
                        "anchor_label": "not anchored"}
            anchor = decode_dcan_from_api_tx(data)
            conf = data.get("confirmations") if isinstance(data, dict) else None
            if anchor is None:
                outcome = "NOT AN ANCHOR"
            elif not _is_confirmed(conf):
                outcome = "NOT CONFIRMED"
            elif (anchor.get("merkle_root") != expected.get("merkle_root")
                  or anchor.get("profile_digest") != expected.get("profile_digest")
                  or anchor.get("epoch_seq") != expected.get("epoch_seq")
                  or anchor.get("entry_count") != expected.get("entry_count")
                  or expected.get("profile") != COMBINED_PROFILE):
                outcome = "MISMATCH"
            else:
                # Same combined verification as automatic confirmation:
                # recompute passport + record from actual bytes via the CLI.
                op_hex = extract_op_return_hex(data)
                if not op_hex:
                    outcome = "NOT AN ANCHOR"
                else:
                    try:
                        self._combined_cli_verify(meta, self._inst_dir(inst_id), op_hex)
                        outcome = "MATCH"
                    except CliError:
                        outcome = "MISMATCH"
            if outcome == "MATCH":
                meta["anchor_txid"] = txid
                meta["anchored"] = True
                rec_commit = view.get("record_commitment") or ""
                prev = meta.get("signet_anchor") or {}
                meta["signet_anchor"] = {
                    "txid": txid, "raw_tx_hex": prev.get("raw_tx_hex", ""),
                    "merkle_root": expected.get("merkle_root"),
                    "profile_digest": expected.get("profile_digest"),
                    "epoch_seq": expected.get("epoch_seq"),
                    "entry_count": expected.get("entry_count"),
                    "record_commitment": rec_commit,
                    "binding": anchor_binding(expected, rec_commit),
                    "confirmed": True, "source": "manual",
                    "broadcast_accepted": True,
                    "last_broadcast_error": "",
                    "last_broadcast_at": prev.get("last_broadcast_at", 0),
                    "broadcast_attempts": prev.get("broadcast_attempts", 0)}
                self._save_meta(meta)
            view = self.public_view(meta)
            view["anchor_check"] = outcome
            return view

    # -- Signet broadcast (only when operator enabled RPC) --------------------
    def _is_wallet_address(self, addr: str) -> bool:
        try:
            info = self.signet_rpc.call("getaddressinfo", [addr], wallet=True)
        except Exception:
            return False
        if not isinstance(info, dict) or info.get("ismine") is not True:
            return False
        return not any(info.get(k) for k in
                       ("iswatchonly", "watchonly", "is_watchonly", "watch_only"))

    def _anchor_change_address_file(self) -> Path:
        wallet = str(getattr(self.signet_rpc, "wallet", "") or "")
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", wallet).strip("._") or "default"
        digest = hashlib.sha256(wallet.encode()).hexdigest()[:12]
        return self.data_dir / f"signet_anchor_change_address-{safe}-{digest}.txt"

    def _anchor_change_address(self) -> str:
        """Stable change address verified as owned by the active wallet."""
        f = self._anchor_change_address_file()
        try:
            saved = f.read_text(encoding="utf-8").strip()
        except OSError:
            saved = ""
        if saved and self._is_wallet_address(saved):
            return saved
        addr = ""
        labeled = self.signet_rpc.call(
            "getaddressesbylabel", [ANCHOR_CHANGE_LABEL], wallet=True)
        if isinstance(labeled, dict):
            for cand in sorted(str(k) for k in labeled.keys()):
                if self._is_wallet_address(cand):
                    addr = cand
                    break
        if not addr:
            got = self.signet_rpc.call(
                "getnewaddress", [ANCHOR_CHANGE_LABEL], wallet=True)
            if not isinstance(got, str) or not got.strip():
                raise CliError("wallet did not return a change address")
            addr = got.strip()
            if not self._is_wallet_address(addr):
                raise CliError("wallet change address is not owned by the active wallet")
        try:
            _ensure_private_data_dir(self.data_dir)
            f.write_text(addr + "\n", encoding="utf-8")
        except OSError:
            raise CliError("could not persist the wallet change address") from None
        return addr

    def anchor_broadcast(self, inst_id: str) -> dict:
        if not self.signet_enabled:
            raise CliError("Signet anchoring is disabled (start server with "
                           "--signet-rpc and --signet-wallet to enable)")
        with self.lock:
            meta = self._load_meta(inst_id)
            d = self._inst_dir(inst_id)
            view0 = self.public_view(meta)
            expected = view0.get("anchor_payload") or {}
            if not expected.get("merkle_root"):
                raise CliError("no anchor payload for this installation")
            if expected.get("profile") != COMBINED_PROFILE:
                raise CliError("anchor payload is not the combined "
                               "installation+passport profile; refusing to broadcast")
            record_commitment = view0.get("record_commitment") or ""
            binding = anchor_binding(expected, record_commitment)
            stored = meta.get("signet_anchor") if isinstance(meta.get("signet_anchor"), dict) else None
            # Already confirmed for exactly this passport+record: return the
            # existing state without any new RPC call or rebroadcast.
            if (stored and view0.get("anchor_status") == "confirmed"
                    and stored.get("binding") == binding
                    and stored.get("record_commitment") == record_commitment
                    and stored.get("txid")):
                view = self.public_view(meta)
                view["anchor_broadcast"] = "ALREADY CONFIRMED"
                return view
            same = bool(stored and stored.get("binding") == binding
                        and stored.get("merkle_root") == expected.get("merkle_root")
                        and stored.get("record_commitment") == record_commitment
                        and stored.get("raw_tx_hex") and stored.get("txid"))
            if not same:
                info = self.signet_rpc.call("getblockchaininfo", [])
                chain = (info or {}).get("chain") if isinstance(info, dict) else None
                allowed = {"signet", "regtest"} if self.allow_regtest else {"signet"}
                if chain not in allowed:
                    raise CliError(f"refusing to broadcast: node chain is {chain!r}, need signet")
                data_hex = op_return_data_hex(expected)
                expected_script = "6a49" + data_hex
                if len(bytes.fromhex(expected_script)) != 75:
                    raise CliError("anchor OP_RETURN is not the 75-byte Class C script")
                change_address = self._anchor_change_address()
                # Deterministic output order: OP_RETURN first (position 0),
                # wallet change second (changePosition 1) to the stable
                # change address owned by the dedicated wallet.
                created = self.signet_rpc.call(
                    "walletcreatefundedpsbt",
                    [[], [{"data": data_hex}], 0,
                     {"feeRate": 0.00001, "changeAddress": change_address,
                      "changePosition": 1}], wallet=True)
                if not isinstance(created, dict) or not created.get("psbt"):
                    raise CliError("wallet did not return a funded PSBT")
                if "changepos" in created and created.get("changepos") != 1:
                    raise CliError("wallet did not place change at the deterministic position")
                try:
                    fee_sats = int((Decimal(str(created.get("fee"))) * Decimal(100_000_000)).to_integral_value())
                except (InvalidOperation, ValueError, TypeError):
                    raise CliError("wallet returned an unparsable fee") from None
                if fee_sats < 0 or fee_sats > self.anchor_fee_cap_sats:
                    raise CliError(f"refusing to sign: fee {fee_sats} sats exceeds cap "
                                   f"{self.anchor_fee_cap_sats} sats")
                processed = self.signet_rpc.call(
                    "walletprocesspsbt", [created["psbt"], True, "DEFAULT", False, True], wallet=True)
                if not isinstance(processed, dict) or not processed.get("complete"):
                    raise CliError("wallet did not produce a fully signed transaction")
                raw_hex = processed.get("hex")
                if not raw_hex:
                    psbt2 = processed.get("psbt")
                    if not psbt2:
                        raise CliError("wallet did not produce a fully signed transaction")
                    finalized = self.signet_rpc.call("finalizepsbt", [psbt2])
                    if not isinstance(finalized, dict) or not finalized.get("complete") or not finalized.get("hex"):
                        raise CliError("wallet did not produce a fully signed transaction")
                    raw_hex = finalized["hex"]
                decoded = self.signet_rpc.call("decoderawtransaction", [raw_hex])
                txid = (decoded or {}).get("txid") if isinstance(decoded, dict) else None
                if not isinstance(txid, str) or not TXID_RE.match(txid.lower()):
                    raise CliError("node did not return a valid txid for the signed transaction")
                txid = txid.lower()
                # Relayability / Class C shape check before broadcast.
                scripts = []
                for o in (decoded.get("vout") or []):
                    if isinstance(o, dict):
                        spk = o.get("scriptPubKey") or {}
                        hx = spk.get("hex") if isinstance(spk, dict) else None
                        if isinstance(hx, str):
                            scripts.append(hx.lower())
                vouts = decoded.get("vout") or []
                change_ok = False
                if len(vouts) > 1 and isinstance(vouts[1], dict):
                    spk1 = vouts[1].get("scriptPubKey") or {}
                    if isinstance(spk1, dict):
                        addrs = []
                        if isinstance(spk1.get("address"), str):
                            addrs.append(spk1["address"])
                        if isinstance(spk1.get("addresses"), list):
                            addrs.extend(a for a in spk1["addresses"] if isinstance(a, str))
                        change_ok = change_address in addrs
                if not change_ok:
                    raise CliError("signed transaction change does not pay the verified wallet change address")
                if scripts.count(expected_script.lower()) != 1:
                    raise CliError("signed transaction does not contain exactly one "
                                   "75-byte Omni Class C OP_RETURN anchor")
                if sum(1 for s in scripts if s.startswith("6a")) != 1:
                    raise CliError("signed transaction contains an unexpected OP_RETURN")
                test = self.signet_rpc.call("testmempoolaccept", [[raw_hex]])
                if not (isinstance(test, list) and test and isinstance(test[0], dict)
                        and test[0].get("allowed") is True):
                    raise CliError("node mempool would not accept the anchor transaction")
                # Persist signed tx + txid BEFORE broadcast (crash-safe idempotency).
                stored = {"txid": txid, "raw_tx_hex": raw_hex,
                          "merkle_root": expected.get("merkle_root"),
                          "profile_digest": expected.get("profile_digest"),
                          "epoch_seq": expected.get("epoch_seq"),
                          "entry_count": expected.get("entry_count"),
                          "record_commitment": record_commitment,
                          "binding": binding, "confirmed": False, "source": "broadcast",
                          "broadcast_accepted": False, "last_broadcast_error": "",
                          "fee_sats": fee_sats, "last_broadcast_at": 0,
                          "broadcast_attempts": 0, "created_at": int(time.time())}
                meta["signet_anchor"] = stored
                meta["anchor_txid"] = txid
                meta["anchored"] = False
                self._save_meta(meta)
            # Rate-limit broadcasts; retry always reuses the same raw tx.
            now = int(time.time())
            last = int(stored.get("last_broadcast_at") or 0)
            if last and now - last < self.anchor_rate_limit_sec:
                view = self.public_view(meta)
                view["anchor_broadcast"] = "RATE LIMITED (retry reuses same transaction)"
                return view
            stored["last_broadcast_at"] = now
            stored["broadcast_attempts"] = int(stored.get("broadcast_attempts") or 0) + 1
            meta["signet_anchor"] = stored
            self._save_meta(meta)  # persist attempt before broadcast
            try:
                sent = self.signet_rpc.call("sendrawtransaction", [stored["raw_tx_hex"]])
                if not (isinstance(sent, str) and sent.lower() == stored["txid"]):
                    # The node did not confirm acceptance of our txid.
                    stored["broadcast_accepted"] = False
                    stored["last_broadcast_error"] = "broadcast returned a mismatched txid"
                    meta["signet_anchor"] = stored
                    self._save_meta(meta)
                    view = self.public_view(self._load_meta(inst_id))
                    view["anchor_broadcast"] = ("BROADCAST FAILED: node did not accept the "
                                                "transaction (mismatched txid; same transaction "
                                                "kept for retry)")
                    return view
                outcome = "BROADCAST"
            except RpcError as e:
                msg = str(e).lower()
                if any(s in msg for s in ("already in block", "already known",
                                          "txn-already-in-mempool", "already in mempool")):
                    outcome = "ALREADY KNOWN"
                else:
                    stored["broadcast_accepted"] = False
                    stored["last_broadcast_error"] = str(e)[:200]
                    meta["signet_anchor"] = stored
                    self._save_meta(meta)
                    view = self.public_view(self._load_meta(inst_id))
                    view["anchor_broadcast"] = f"BROADCAST FAILED (same transaction kept for retry): {str(e)[:200]}"
                    return view
            except Exception as e:  # timeout etc: acceptance is unknown, not broadcast
                stored["broadcast_accepted"] = False
                stored["last_broadcast_error"] = f"broadcast outcome unknown ({type(e).__name__})"
                meta["signet_anchor"] = stored
                self._save_meta(meta)
                view = self.public_view(self._load_meta(inst_id))
                view["anchor_broadcast"] = f"BROADCAST UNKNOWN (same transaction kept for retry): {type(e).__name__}"
                return view
            # Only now has the node accepted the broadcast.
            stored["broadcast_accepted"] = True
            stored["last_broadcast_error"] = ""
            meta["signet_anchor"] = stored
            self._save_meta(meta)
            view = self.public_view(self._load_meta(inst_id))
            view["anchor_broadcast"] = outcome
            return view

    def anchor_status(self, inst_id: str, fetcher=None) -> dict:
        with self.lock:
            meta = self._load_meta(inst_id)
            d = self._inst_dir(inst_id)
            view = self.public_view(meta)
            if view.get("anchor_status") in ("not anchored", "stale"):
                view["anchor_check"] = ("NOT AN ANCHOR" if view.get("anchor_status") == "not anchored"
                                        else "STALE")
                return view
            txid = view.get("anchor_txid") or ""
            if not TXID_RE.match(txid.lower()):
                view["anchor_check"] = "NOT AN ANCHOR"
                return view
            fetch = fetcher or self.signet_fetcher or self._fetch_signet_tx
            data, lookup_error = self._invoke_fetcher(fetch, txid)
            if lookup_error is not None:
                view["anchor_check"] = f"LOOKUP ERROR: {lookup_error}"
                view["anchor_lookup_error"] = lookup_error
                return view
            if data is None:
                view["anchor_check"] = "TX NOT FOUND"
                return view
            expected = view.get("anchor_payload") or {}
            anchor = decode_dcan_from_api_tx(data)
            conf = data.get("confirmations") if isinstance(data, dict) else None
            if anchor is None:
                outcome = "NOT AN ANCHOR"
            elif not _is_confirmed(conf):
                outcome = "NOT CONFIRMED"
            elif (anchor.get("merkle_root") != expected.get("merkle_root")
                  or anchor.get("profile_digest") != expected.get("profile_digest")
                  or anchor.get("epoch_seq") != expected.get("epoch_seq")
                  or anchor.get("entry_count") != expected.get("entry_count")
                  or expected.get("profile") != COMBINED_PROFILE):
                outcome = "MISMATCH"
            else:
                # Combined verification: recompute passport + record from
                # actual bytes via the CLI against the tx OP_RETURN.
                stored = meta.get("signet_anchor") or {}
                if (stored.get("record_commitment") != (view.get("record_commitment") or "")
                        or stored.get("binding") != view.get("anchor_binding")):
                    outcome = "MISMATCH"
                else:
                    op_hex = extract_op_return_hex(data)
                    if not op_hex:
                        outcome = "NOT AN ANCHOR"
                    else:
                        try:
                            self._combined_cli_verify(meta, d, op_hex)
                            outcome = "MATCH"
                        except CliError:
                            outcome = "MISMATCH"
            if outcome == "MATCH":
                stored = dict(meta.get("signet_anchor") or {})
                stored["confirmed"] = True
                stored["broadcast_accepted"] = True
                stored["last_broadcast_error"] = ""
                meta["signet_anchor"] = stored
                meta["anchor_txid"] = txid
                meta["anchored"] = True
                self._save_meta(meta)
            view = self.public_view(meta)
            view["anchor_check"] = outcome
            return view

    @staticmethod
    def _invoke_fetcher(fetch, txid: str):
        """Run a tx fetcher, distinguishing not-found from lookup errors.

        Returns (data, None) on success, (None, None) only for a genuine
        not-found (fetcher returned None, or HTTP 404), and
        (None, message) for any other HTTP, network or JSON failure.
        """
        try:
            return fetch(txid), None
        except SignetLookupError as e:
            return None, str(e) or "Signet lookup failed"
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None, None
            return None, f"Signet lookup failed (HTTP {e.code})"
        except (urllib.error.URLError, OSError, ValueError) as e:
            return None, f"Signet lookup failed ({type(e).__name__})"

    @staticmethod
    def _fetch_signet_tx(txid: str):
        req = urllib.request.Request(f"{SIGNET_API}/tx/{txid}",
                                     headers={"Accept": "application/json",
                                              "User-Agent": SIGNET_USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise SignetLookupError(
                f"Signet API returned HTTP {e.code}") from None
        except (urllib.error.URLError, OSError) as e:
            raise SignetLookupError(
                f"Signet API request failed ({type(e).__name__})") from None
        try:
            return _strict_json_loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise SignetLookupError(
                "Signet API returned invalid JSON") from None

    # -- HTTP routing (testable without sockets) ------------------------------
    def handle(self, method: str, raw_path: str, headers: dict, body: bytes = b""):
        host = (headers.get("host") or "").lower()
        origin = headers.get("origin")
        path = urlparse(raw_path).path
        if not HOST_RE.match(host):
            return self._json(403, {"error": "bad host"})
        if path in STATIC and method == "GET":
            f = self.web_dir / STATIC[path]
            if not f.is_file():
                return self._json(404, {"error": "not found"})
            ctype = CTYPES.get(f.suffix, "application/octet-stream")
            return 200, {"Content-Type": ctype}, f.read_bytes()
        if path == "/api/bootstrap" and method == "GET":
            return self._json(200, {"token": self.token, "signet_enabled": self.signet_enabled,
                                    "anchor_fee_cap_sats": self.anchor_fee_cap_sats,
                                    "anchor_covers": ANCHOR_COVERS,
                                    "installations": self.list_installations()})
        if path.startswith("/api/"):
            if method == "POST":
                if origin is not None and not self._origin_ok(origin, host):
                    return self._json(403, {"error": "bad origin"})
                if not hmac.compare_digest(headers.get("x-demo-token") or "", self.token):
                    return self._json(403, {"error": "bad token"})
                if len(body) > MAX_BODY:
                    return self._json(413, {"error": "body too large"})
            try:
                payload = json.loads(body.decode("utf-8")) if body else {}
            except (ValueError, UnicodeDecodeError):
                return self._json(400, {"error": "bad JSON"})
            if not isinstance(payload, dict):
                return self._json(400, {"error": "bad JSON"})
            try:
                if method == "GET" and path == "/api/installations":
                    return self._json(200, {"installations": self.list_installations()})
                m = re.fullmatch(r"/api/installations/([A-Za-z0-9_-]+)", path)
                if m and method == "GET":
                    return self._json(200, self.detail(m.group(1)))
                if method == "POST" and path == "/api/installations":
                    return self._json(201, self.create(payload))
                m = re.fullmatch(r"/api/installations/([A-Za-z0-9_-]+)/(warranty|transfer|verify|anchor-check|anchor|anchor-status)", path)
                if m and method == "POST":
                    iid, action = m.group(1), m.group(2)
                    if action == "warranty":
                        return self._json(200, self.issue_warranty(iid, payload))
                    if action == "transfer":
                        return self._json(200, self.transfer(iid))
                    if action == "verify":
                        return self._json(200, self.verify(iid))
                    if action == "anchor":
                        return self._json(200, self.anchor_broadcast(iid))
                    if action == "anchor-status":
                        return self._json(200, self.anchor_status(iid))
                    return self._json(200, self.anchor_check(iid, payload))
                return self._json(404, {"error": "not found"})
            except CliError as e:
                return self._json(400, {"error": str(e)})
        return self._json(404, {"error": "not found"})

    @staticmethod
    def _origin_ok(origin: str, host: str) -> bool:
        try:
            o = urlparse(origin)
        except ValueError:
            return False
        return o.scheme == "http" and o.netloc.lower() == host.lower()

    @staticmethod
    def _json(status: int, obj: dict):
        return status, {"Content-Type": "application/json"}, \
            json.dumps(obj).encode("utf-8")


def make_handler(app: DemoApp):
    class Handler(BaseHTTPRequestHandler):
        def _respond(self, status, hdrs, out, close=False):
            if close:
                self.close_connection = True
            self.send_response(status)
            for k, v in hdrs.items():
                self.send_header(k, v)
            if close:
                self.send_header("Connection", "close")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            if out:
                self.wfile.write(out)

        def _go(self, method):
            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                length = 0
            else:
                if not re.fullmatch(r"-?[0-9]+", raw_length.strip()):
                    status, hdrs, out = app._json(
                        400, {"error": "bad content-length"})
                    self._respond(status, hdrs, out, close=True)
                    return
                length = int(raw_length.strip())
                if length < 0:
                    status, hdrs, out = app._json(
                        400, {"error": "bad content-length"})
                    self._respond(status, hdrs, out, close=True)
                    return
            if length > MAX_BODY:
                status, hdrs, out = app._json(413, {"error": "body too large"})
                self._respond(status, hdrs, out, close=True)
                return
            body = self.rfile.read(length) if length else b""
            status, hdrs, out = app.handle(
                method, self.path,
                {k.lower(): v for k, v in self.headers.items()}, body)
            self._respond(status, hdrs, out)

        def do_GET(self):
            self._go("GET")

        def do_POST(self):
            self._go("POST")

        def log_message(self, fmt, *args):  # never log keys/bodies
            sys.stderr.write("home-demo %s\n" % (fmt % args))

    return Handler


def main() -> int:
    ap = argparse.ArgumentParser(description="Mastercoin home-services demo server")
    ap.add_argument("--bin", required=True, help="path to mastercoin-home-demo binary")
    ap.add_argument("--port", type=int, default=8734)
    ap.add_argument("--data-dir", default=None,
                    help="private data dir outside the repo "
                         "(default: <system temp>/mastercoin-home-demo-data)")
    ap.add_argument("--signet-rpc", default=None,
                    help="Bitcoin Core JSON-RPC URL, e.g. http://127.0.0.1:38332 "
                         "(enables Anchor to Signet only together with --signet-wallet)")
    ap.add_argument("--signet-wallet", default=None,
                    help="name of a dedicated operator-created Signet wallet")
    ap.add_argument("--signet-cookie-file", default=None,
                    help="path to Bitcoin Core .cookie file (preferred auth)")
    ap.add_argument("--signet-rpc-user", default=None)
    ap.add_argument("--signet-rpc-password", default=None,
                    help="RPC password (prefer --signet-cookie-file; never logged)")
    ap.add_argument("--anchor-fee-cap-sats", type=int, default=MAX_ANCHOR_FEE_SATS)
    ap.add_argument("--anchor-rate-limit-sec", type=int, default=ANCHOR_RATE_LIMIT_SEC)
    args = ap.parse_args()
    repo = Path(__file__).resolve().parents[3]
    web_dir = repo / "web" / "home-services-demo"
    import tempfile
    data_dir = Path(args.data_dir) if args.data_dir else \
        Path(tempfile.gettempdir()) / "mastercoin-home-demo-data"
    signet_rpc = None
    if args.signet_rpc or args.signet_wallet:
        if not (args.signet_rpc and args.signet_wallet):
            ap.error("--signet-rpc and --signet-wallet must be given together")
        if not (args.signet_cookie_file or (args.signet_rpc_user and args.signet_rpc_password)):
            ap.error("Signet anchoring needs --signet-cookie-file (preferred) "
                     "or --signet-rpc-user/--signet-rpc-password")
        signet_rpc = SignetRpcClient(args.signet_rpc, args.signet_wallet,
                                     args.signet_cookie_file,
                                     args.signet_rpc_user or "", args.signet_rpc_password or "")
    app = DemoApp(Path(args.bin), data_dir, web_dir, signet_rpc=signet_rpc,
                  anchor_fee_cap_sats=args.anchor_fee_cap_sats,
                  anchor_rate_limit_sec=args.anchor_rate_limit_sec)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(app))
    print(f"Mastercoin home-services demo: http://127.0.0.1:{args.port}/ "
          f"(data: {data_dir})")
    print("Experimental, Signet only, not audited, no real funds.")
    print("Signet anchoring: " + ("ENABLED (dedicated wallet, fee cap "
          f"{args.anchor_fee_cap_sats} sats)" if signet_rpc else "disabled"))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
