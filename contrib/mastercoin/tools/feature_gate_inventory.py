#!/usr/bin/env python3
"""Feature-gate inventory for mastercoin-core (Ductor #189 pattern).

Parses src/omnicore/rules.h and src/omnicore/rules.cpp and emits an
authoritative inventory of every consensus feature gate: the gate's
activation parameter (a CConsensusParams *_BLOCK field), the FEATURE_*
id that flips it via ActivateFeature() (if any), and its mainnet /
testnet / regtest activation heights as written in the per-network
constructors. NEVER_ACTIVATED_BLOCK / std::numeric_limits<int>::max()
values are reported explicitly as NEVER (INT_MAX).

Anything the parser cannot read confidently is listed under UNPARSED
with its source location instead of being guessed.

Usage:
    feature_gate_inventory.py [--repo-root DIR]            # JSON to stdout
    feature_gate_inventory.py --markdown                   # FEATURE-GATES.md
    feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md
                                                           # exit 1 on drift
Stdlib only.
"""
import argparse
import json
import re
import sys
from pathlib import Path

NEVER_TOKENS = {"NEVER_ACTIVATED_BLOCK", "std::numeric_limits<int>::max()"}
NETWORKS = ("mainnet", "testnet", "regtest")
CTOR_CLASS = {
    "mainnet": "CMainConsensusParams",
    "testnet": "CTestNetConsensusParams",
    "regtest": "CRegTestConsensusParams",
}


def _lines(text):
    return text.splitlines()


def parse_feature_constants(header_text):
    """FEATURE_* constants in rules.h, with their //! description."""
    features = {}
    lines = _lines(header_text)
    desc = None
    for i, line in enumerate(lines, start=1):
        m = re.match(r"\s*//!\s*(.*)", line)
        if m:
            desc = m.group(1).strip()
            continue
        m = re.match(r"\s*const\s+uint16_t\s+(FEATURE_[A-Z0-9_]+)\s*=\s*(\d+)\s*;", line)
        if m:
            features[m.group(1)] = {
                "constant": m.group(1),
                "id": int(m.group(2)),
                "description": desc or "",
                "location": f"src/omnicore/rules.h:{i}",
            }
            desc = None
    return features


def parse_gate_fields(header_text):
    """CConsensusParams fields that act as activation gates (*_BLOCK, plus
    the NONFUNGIBLETOKEN_ISSUER_DATA feature field)."""
    fields = {}
    lines = _lines(header_text)
    in_class = False
    desc = None
    for i, line in enumerate(lines, start=1):
        if re.match(r"class\s+CConsensusParams\b", line):
            in_class = True
            continue
        if in_class and re.match(r"};", line):
            break
        if not in_class:
            continue
        m = re.match(r"\s*//!\s*(.*)", line)
        if m:
            desc = (desc + " " + m.group(1).strip()) if desc else m.group(1).strip()
            continue
        m = re.match(r"\s*int\s+([A-Z0-9_]+)\s*;", line)
        if m:
            name = m.group(1)
            if _is_gate(name):
                fields[name] = {
                    "parameter": name,
                    "description": desc or "",
                    "location": f"src/omnicore/rules.h:{i}",
                }
            desc = None
    return fields


# *_BLOCK fields that are NOT feature gates: the Exodus crowdsale bounds.
NON_GATE_FIELDS = {"GENESIS_BLOCK", "LAST_EXODUS_BLOCK"}


def _is_gate(name):
    return (name.endswith("_BLOCK") or name == "NONFUNGIBLETOKEN_ISSUER_DATA") \
        and name not in NON_GATE_FIELDS


def _ctor_body(cpp_text, class_name):
    """Return (body_text, start_line) of a constructor, brace-matched.
    start_line is the 1-based line of the '{' that opens the body."""
    m = re.search(re.escape(class_name) + r"::" + re.escape(class_name) + r"\s*\(\)\s*\{", cpp_text)
    if not m:
        return None, None
    start = m.end()  # just past '{'
    depth = 1
    pos = start
    while pos < len(cpp_text) and depth:
        if cpp_text[pos] == "{":
            depth += 1
        elif cpp_text[pos] == "}":
            depth -= 1
        pos += 1
    start_line = cpp_text[: m.end()].count("\n") + 1
    return cpp_text[start : pos - 1], start_line


def parse_assignments(cpp_text):
    """Per-network constructor assignments: {network: {param: entry}}."""
    out = {}
    unparsed = []
    for network, cls in CTOR_CLASS.items():
        body, start_line = _ctor_body(cpp_text, cls)
        assigns = {}
        if body is None:
            unparsed.append({"item": cls, "reason": "constructor not found",
                             "location": "src/omnicore/rules.cpp"})
            out[network] = assigns
            continue
        for offset, line in enumerate(body.splitlines()):
            lineno = start_line + offset  # approximate: ctor signature line + offset
            m = re.match(r"\s*([A-Z][A-Z0-9_]*)\s*=\s*(.+?)\s*;", line)
            if not m:
                continue
            param, raw = m.group(1), m.group(2).strip()
            if not _is_gate(param):
                continue
            if raw in NEVER_TOKENS:
                assigns[param] = {"value": None, "raw": raw, "never": True,
                                  "location": f"src/omnicore/rules.cpp:{lineno}"}
            elif re.fullmatch(r"-?\d+", raw):
                assigns[param] = {"value": int(raw), "raw": raw, "never": False,
                                  "location": f"src/omnicore/rules.cpp:{lineno}"}
            else:
                unparsed.append({"item": param, "network": network,
                                 "reason": f"unrecognized assignment expression: {raw}",
                                 "location": f"src/omnicore/rules.cpp:{lineno}"})
        out[network] = assigns
    return out, unparsed


def parse_activation_map(cpp_text):
    """FEATURE_* -> parameter, from the ActivateFeature() switch."""
    start = cpp_text.find("bool ActivateFeature(")
    end = cpp_text.find("bool DeactivateFeature(")
    mapping = {}
    if start < 0:
        return mapping
    body = cpp_text[start:end if end > start else None]
    for mm in re.finditer(
            r"case\s+(FEATURE_[A-Z0-9_]+):\s*\n\s*MutableConsensusParams\(\)\.([A-Z0-9_]+)\s*=", body):
        line = cpp_text[: start + mm.start()].count("\n") + 1
        mapping[mm.group(1)] = {"parameter": mm.group(2),
                                "location": f"src/omnicore/rules.cpp:{line}"}
    return mapping


def build_inventory(repo_root):
    h_path = Path(repo_root) / "src/omnicore/rules.h"
    c_path = Path(repo_root) / "src/omnicore/rules.cpp"
    header = h_path.read_text(encoding="utf-8")
    cpp = c_path.read_text(encoding="utf-8")
    features = parse_feature_constants(header)
    fields = parse_gate_fields(header)
    assigns, unparsed = parse_assignments(cpp)
    act_map = parse_activation_map(cpp)

    param_to_feature = {v["parameter"]: k for k, v in act_map.items()}
    gates = []
    for param in sorted(fields):
        entry = dict(fields[param])
        feat_const = param_to_feature.get(param)
        entry["feature"] = (
            {"constant": feat_const, "id": features[feat_const]["id"],
             "activation_location": act_map[feat_const]["location"]}
            if feat_const in features else None)
        heights = {}
        for network in NETWORKS:
            a = assigns[network].get(param)
            if a is None:
                heights[network] = None
                unparsed.append({"item": param, "network": network,
                                 "reason": "gate field has no assignment in this constructor",
                                 "location": fields[param]["location"]})
            else:
                heights[network] = a
        entry["heights"] = heights
        gates.append(entry)

    for const, feat in sorted(features.items()):
        if const not in act_map:
            unparsed.append({"item": const,
                             "reason": "FEATURE_* constant has no case in ActivateFeature()",
                             "location": feat["location"]})

    return {
        "generated_by": "contrib/mastercoin/tools/feature_gate_inventory.py",
        "sources": ["src/omnicore/rules.h", "src/omnicore/rules.cpp"],
        "never_sentinel": "NEVER_ACTIVATED_BLOCK = std::numeric_limits<int>::max() (INT_MAX)",
        "gate_count": len(gates),
        "gates": gates,
        "unparsed": unparsed,
    }


def _height_cell(h):
    if h is None:
        return "UNPARSED"
    if h["never"]:
        return "NEVER (INT_MAX)"
    return str(h["value"])


def render_markdown(inv):
    out = []
    out.append("# Mastercoin feature gates — generated inventory")
    out.append("")
    out.append("Generated by `contrib/mastercoin/tools/feature_gate_inventory.py` from")
    out.append("`src/omnicore/rules.h` and `src/omnicore/rules.cpp`. Do not edit by hand:")
    out.append("regenerate with `--markdown`, and verify with `--check` (the drift-detection")
    out.append("half of the operator-config inventory pattern adopted from Ductor PR #189 —")
    out.append("see doc/mastercoin/DUCTOR-ADOPTION.md).")
    out.append("")
    out.append(f"Gate count: {inv['gate_count']}. `NEVER (INT_MAX)` means the gate is set to")
    out.append("`NEVER_ACTIVATED_BLOCK` (`std::numeric_limits<int>::max()`) on that network:")
    out.append("the feature cannot activate at any real block height there unless a feature-")
    out.append("activation transaction (or a code change) sets a real height.")
    out.append("")
    out.append("| Gate (activation parameter) | Feature | Mainnet | Testnet | Regtest | Source |")
    out.append("|---|---|---|---|---|---|")
    for g in inv["gates"]:
        feat = "—"
        if g["feature"]:
            feat = f"{g['feature']['constant']} ({g['feature']['id']})"
        out.append("| {p} | {f} | {a} | {b} | {c} | {s} |".format(
            p=g["parameter"], f=feat,
            a=_height_cell(g["heights"]["mainnet"]),
            b=_height_cell(g["heights"]["testnet"]),
            c=_height_cell(g["heights"]["regtest"]),
            s=g["location"]))
    out.append("")
    out.append("## UNPARSED")
    out.append("")
    if inv["unparsed"]:
        out.append("These definitions could not be parsed confidently and are listed")
        out.append("rather than guessed:")
        out.append("")
        for u in inv["unparsed"]:
            net = f" ({u['network']})" if "network" in u else ""
            out.append(f"- `{u['item']}`{net}: {u['reason']} — {u['location']}")
    else:
        out.append("None. Every gate definition was parsed confidently.")
    out.append("")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[3]))
    ap.add_argument("--markdown", action="store_true")
    ap.add_argument("--check", metavar="PATH",
                    help="compare generated markdown against PATH; exit 1 on drift")
    args = ap.parse_args(argv)
    inv = build_inventory(args.repo_root)
    if args.check:
        generated = render_markdown(inv)
        try:
            committed = Path(args.check).read_text(encoding="utf-8")
        except OSError as e:
            print(f"check: cannot read {args.check}: {e}", file=sys.stderr)
            return 2
        if committed.rstrip("\n") == generated.rstrip("\n"):
            print(f"check: {args.check} is in sync ({inv['gate_count']} gates)")
            return 0
        print(f"check: DRIFT — {args.check} differs from the generated inventory",
              file=sys.stderr)
        import difflib
        for line in difflib.unified_diff(committed.splitlines(), generated.splitlines(),
                                         fromfile=str(args.check), tofile="generated",
                                         lineterm=""):
            print(line, file=sys.stderr)
        return 1
    if args.markdown:
        print(render_markdown(inv))
    else:
        json.dump(inv, sys.stdout, indent=2)
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
