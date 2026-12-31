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

Experimental, Signet only, not audited, no real funds. Never broadcasts.
"""
from __future__ import annotations

import argparse
import base64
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
MAX_INSTALLATIONS = 100
SIGNET_API = "https://signet-api.mastercoin.org"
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


def _dcan_from_omni(omni: bytes) -> dict | None:
    if len(omni) != 69 or omni[:2] != b"\x00\x00" or omni[2:4] != b"\x00\xc8":
        return None
    dcan = omni[4:]
    if len(dcan) != 65 or dcan[:4] != b"DCAN" or dcan[4] != 1:
        return None
    return {"merkle_root": dcan[17:49].hex(),
            "profile_digest": dcan[49:65].hex(),
            "epoch_seq": int.from_bytes(dcan[5:13], "big"),
            "entry_count": int.from_bytes(dcan[13:17], "big")}


def decode_dcan_from_api_tx(data) -> dict | None:
    """Extract a DCAN anchor from a Signet API tx JSON (generic profile).

    Omni Class C concatenates every ``omni``-tagged OP_RETURN output (and
    every push within one), matching `doc_vault_anchor` and the Rust CLI;
    also accepts raw tx hex and pre-extracted Class C payloads.
    """
    if not isinstance(data, dict):
        return None
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import doc_vault_anchor as dv
    except Exception:
        dv = None
    scripts: list[bytes] = []
    for raw_key in ("raw_hex", "raw_tx_hex", "hex"):
        raw = data.get(raw_key)
        if isinstance(raw, str) and raw.strip() and dv is not None:
            try:
                scripts.extend(dv.tx_output_scripts(bytes.fromhex(raw.strip())))
            except (ValueError, IndexError, OverflowError):
                pass
            break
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
    if scripts and dv is not None:
        parts: list[bytes] = []
        found = False
        for script in scripts:
            if not script or script[0] != 0x6A:
                continue
            try:
                pushes = dv._op_return_pushes(script)
            except ValueError:
                return None
            if not pushes:
                continue
            first = pushes[0]
            if len(first) < 4 or not first.startswith(b"omni"):
                continue
            found = True
            parts.append(first[4:])
            parts.extend(pushes[1:])
        if found:
            return _dcan_from_omni(b"".join(parts))
    # Pre-extracted Class C payloads (payload = bytes after the "omni" tag).
    payloads = None
    mc = data.get("mastercoin")
    if isinstance(mc, dict):
        payloads = mc.get("omni_class_c_payloads")
    if payloads is None:
        payloads = data.get("omni_class_c_payloads")
    if isinstance(payloads, list) and payloads:
        blob = b""
        for item in payloads:
            hx = item.get("payload") if isinstance(item, dict) else item
            if not isinstance(hx, str):
                return None
            try:
                blob += bytes.fromhex(hx)
            except ValueError:
                return None
        return _dcan_from_omni(blob)
    return None


class CliError(RuntimeError):
    pass


class DemoApp:
    def __init__(self, bin_path: Path, data_dir: Path, web_dir: Path, token: str | None = None):
        self.bin = Path(bin_path)
        self.data_dir = Path(data_dir)
        self.web_dir = Path(web_dir)
        self.token = token or secrets.token_urlsafe(32)
        self.lock = threading.RLock()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.data_dir, 0o700)
        except OSError:
            pass
        (self.data_dir / "inst").mkdir(exist_ok=True)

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

    def public_view(self, meta: dict) -> dict:
        d = self._inst_dir(meta["id"])
        passport = {}
        pf = d / "passport.json"
        if pf.is_file():
            try:
                passport = json.loads(pf.read_text(encoding="utf-8"))
            except ValueError:
                passport = {}
        anchor = None
        if passport:
            try:
                anchor = self.cli(["anchor-payload", "--passport", str(pf), "--epoch-seq", "1"])
            except CliError:
                anchor = None
        return {
            "id": meta["id"], "property_ref": meta["property_ref"],
            "owner_pubkey": passport.get("owner_pubkey", meta.get("owner_pubkey", "")),
            "warranties": passport.get("warranties", []),
            "transfers": passport.get("transfers", []),
            "transfer_count": passport.get("transfer_count", 0),
            "record": {k: v for k, v in meta.get("record", {}).items()
                       if k != "salt_hex"},
            "anchor_payload": anchor,
            "anchor_txid": meta.get("anchor_txid") or "",
            "anchored": bool(meta.get("anchored")),
            "anchor_label": ("anchored (Signet, confirmed)" if meta.get("anchored")
                             else "not anchored"),
        }

    def detail(self, inst_id: str) -> dict:
        return self.public_view(self._load_meta(inst_id))

    # -- actions ---------------------------------------------------------------
    def create(self, body: dict) -> dict:
        ref = body.get("property_ref")
        if not isinstance(ref, str) or not REF_RE.match(ref.strip()):
            raise CliError("bad property_ref")
        record_bytes = self._doc_bytes(body, "doc_b64", "record_text")
        with self.lock:
            base = self.data_dir / "inst"
            existing = [d for d in base.iterdir() if d.is_dir()] if base.is_dir() else []
            if len(existing) >= MAX_INSTALLATIONS:
                raise CliError("installation cap reached")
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
            meta["anchored"] = False  # chain changed; anchor is stale
            meta["anchor_txid"] = ""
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
            pending = d / "keys" / f"owner-{new_idx}.key.pending-{secrets.token_hex(4)}"
            final_key = d / "keys" / f"owner-{new_idx}.key"
            try:
                new_pk = self.keygen_pubkey(pending)
                result = self.cli(["warranty-transfer", "--passport", str(d / "passport.json"),
                                   "--owner-key", str(d / "keys" / f"owner-{cur_idx}.key"),
                                   "--new-owner-pubkey", new_pk,
                                   "--sale-unix", str(int(time.time()))])
            except BaseException:
                try:
                    pending.unlink()
                except OSError:
                    pass
                raise
            os.replace(pending, final_key)
            meta["owner_index"] = new_idx
            meta["owner_pubkey"] = new_pk
            meta["anchored"] = False  # chain changed; anchor is stale
            meta["anchor_txid"] = ""
            self._save_meta(meta)
            view = self.public_view(meta)
            view["transfer_result"] = result
            return view

    def verify(self, inst_id: str) -> dict:
        with self.lock:
            meta = self._load_meta(inst_id)
            d = self._inst_dir(inst_id)
            record_file = d / "record.bin"
            expected_sha = (meta.get("record") or {}).get("file_sha256")
            actual_sha = (hashlib.sha256(record_file.read_bytes()).hexdigest()
                          if record_file.is_file() else None)
            if not expected_sha or actual_sha != expected_sha:
                raise CliError("installation record does not match committed digest")
            att = d / "attestation.json"
            self.cli(["export", "--passport", str(d / "passport.json"), "--out", str(att)])
            result = self.cli(["verify", "--attestation", str(att)])
            result = {**result, "record_sha256": actual_sha, "record_ok": True}
            if meta.get("anchored") and meta.get("anchor_txid"):
                result["anchored"] = True
                result["anchor_txid"] = meta["anchor_txid"]
            view = self.detail(inst_id)
            view["verification"] = result
            return view

    def anchor_check(self, inst_id: str, body: dict, fetcher=None) -> dict:
        txid = body.get("txid")
        if not isinstance(txid, str) or not TXID_RE.match(txid.strip().lower()):
            raise CliError("bad txid (need 64 hex)")
        txid = txid.strip().lower()
        # Load expected state under the lock, fetch outside it (network I/O
        # must not block other requests), then re-acquire to persist.
        with self.lock:
            meta = self._load_meta(inst_id)
            view = self.public_view(meta)
            expected = view.get("anchor_payload") or {}
        fetch = fetcher or self._fetch_signet_tx
        data = fetch(txid)
        if data is None:
            return {**view, "anchor_check": "TX NOT FOUND", "anchored": False,
                    "anchor_label": "not anchored"}
        anchor = decode_dcan_from_api_tx(data)
        conf = data.get("confirmations") if isinstance(data, dict) else None
        with self.lock:
            meta = self._load_meta(inst_id)
            if anchor is None:
                outcome = "NOT AN ANCHOR"
            elif (not isinstance(conf, (int, float)) or isinstance(conf, bool)
                    or (isinstance(conf, float) and not math.isfinite(conf)) or conf < 1):
                outcome = "NOT CONFIRMED"
            elif (anchor.get("merkle_root") != expected.get("merkle_root")
                  or anchor.get("profile_digest") != expected.get("profile_digest")
                  or anchor.get("epoch_seq") != expected.get("epoch_seq")
                  or anchor.get("entry_count") != expected.get("entry_count")):
                outcome = "MISMATCH"
            else:
                outcome = "MATCH"
            if outcome == "MATCH":
                meta["anchor_txid"] = txid
                meta["anchored"] = True
                self._save_meta(meta)
            view = self.public_view(meta)
            view["anchor_check"] = outcome
            return view

    @staticmethod
    def _fetch_signet_tx(txid: str):
        req = urllib.request.Request(f"{SIGNET_API}/tx/{txid}",
                                     headers={"Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                def _reject_const(v):
                    raise ValueError(f"non-finite constant {v}")
                return json.loads(resp.read().decode("utf-8"),
                                  parse_constant=_reject_const)
        except (urllib.error.URLError, urllib.error.HTTPError, ValueError, OSError):
            return None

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
            with self.lock:
                installs = self.list_installations()
            return self._json(200, {"token": self.token,
                                    "installations": installs})
        if path.startswith("/api/"):
            if method == "POST":
                if origin is not None and not self._origin_ok(origin, host):
                    return self._json(403, {"error": "bad origin"})
                if not hmac.compare_digest(headers.get("x-demo-token") or "", self.token):
                    return self._json(403, {"error": "bad token"})
                if len(body) > MAX_BODY:
                    return self._json(413, {"error": "body too large"})
            try:
                def _reject_const(v):
                    raise ValueError(f"non-finite constant {v}")
                payload = json.loads(body.decode("utf-8"),
                                       parse_constant=_reject_const) if body else {}
            except (ValueError, UnicodeDecodeError):
                return self._json(400, {"error": "bad JSON"})
            if not isinstance(payload, dict):
                return self._json(400, {"error": "bad JSON"})
            try:
                if method == "GET" and path == "/api/installations":
                    with self.lock:
                        return self._json(200, {"installations": self.list_installations()})
                m = re.fullmatch(r"/api/installations/([A-Za-z0-9_-]+)", path)
                if m and method == "GET":
                    with self.lock:
                        return self._json(200, self.detail(m.group(1)))
                if method == "POST" and path == "/api/installations":
                    return self._json(201, self.create(payload))
                m = re.fullmatch(r"/api/installations/([A-Za-z0-9_-]+)/(warranty|transfer|verify|anchor-check)", path)
                if m and method == "POST":
                    iid, action = m.group(1), m.group(2)
                    if action == "warranty":
                        return self._json(200, self.issue_warranty(iid, payload))
                    if action == "transfer":
                        return self._json(200, self.transfer(iid))
                    if action == "verify":
                        return self._json(200, self.verify(iid))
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
        hdrs = {"Content-Type": "application/json",
                "Content-Security-Policy": "default-src 'self'",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Cache-Control": "no-store"}
        return status, hdrs, json.dumps(obj).encode("utf-8")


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
    args = ap.parse_args()
    repo = Path(__file__).resolve().parents[3]
    web_dir = repo / "web" / "home-services-demo"
    import tempfile
    data_dir = Path(args.data_dir) if args.data_dir else \
        Path(tempfile.gettempdir()) / "mastercoin-home-demo-data"
    app = DemoApp(Path(args.bin), data_dir, web_dir)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(app))
    print(f"Mastercoin home-services demo: http://127.0.0.1:{args.port}/ "
          f"(data: {data_dir})")
    print("Experimental, Signet only, not audited, no real funds.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())

