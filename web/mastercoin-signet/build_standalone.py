#!/usr/bin/env python3
"""Bundle web/mastercoin-signet/public into a single self-contained HTML file.

Produces web/mastercoin-signet/dist/index.html for single-file serving by
public-signet-verifier.service on vo-lenovo (zero external asset requests
other than live JSON calls to https://signet-api.mastercoin.org).
"""

from __future__ import annotations

import base64
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
PUB = ROOT / "public"
DIST = ROOT / "dist"


def build_standalone() -> str:
    html = (PUB / "index.html").read_text(encoding="utf-8")
    css = (PUB / "styles.css").read_text(encoding="utf-8")
    js = (PUB / "app.js").read_text(encoding="utf-8")
    logo_b64 = base64.b64encode((PUB / "logo.svg").read_bytes()).decode("ascii")
    fav_b64 = base64.b64encode((PUB / "favicon.svg").read_bytes()).decode("ascii")

    # Relax CSP for inline style/script in standalone single-file mode only
    html = html.replace(
        "script-src 'self'; style-src 'self';",
        "script-src 'unsafe-inline'; style-src 'unsafe-inline';",
    )
    html = html.replace(
        '<link rel="icon" href="/favicon.svg" type="image/svg+xml" />',
        f'<link rel="icon" href="data:image/svg+xml;base64,{fav_b64}" type="image/svg+xml" />',
    )
    html = html.replace(
        '<link rel="stylesheet" href="/styles.css" />',
        f"<style>\n{css}\n  </style>",
    )
    html = html.replace(
        'src="/logo.svg"',
        f'src="data:image/svg+xml;base64,{logo_b64}"',
    )
    html = html.replace(
        '<script src="/app.js" defer></script>',
        f"<script>\n{js}\n  </script>",
    )
    return html


def main() -> int:
    out_path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else DIST / "index.html"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(build_standalone(), encoding="utf-8")
    print(f"Wrote {out_path} ({out_path.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
