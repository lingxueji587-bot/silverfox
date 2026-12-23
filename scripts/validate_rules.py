#!/usr/bin/env python3
"""Validate YARA / Sigma / Suricata rules and the STIX bundle.

Exit code 0 when everything passes, 1 when any check fails. Intended for CI
(`.github/workflows/ci.yml`) and local pre-commit use.
"""
from __future__ import annotations

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ERRORS: list[str] = []


def err(msg: str) -> None:
    ERRORS.append(msg)


# --------------------------------------------------------------------------- #
# YARA
# --------------------------------------------------------------------------- #
def validate_yara() -> int:
    files = sorted((ROOT / "rules" / "yara").glob("*.yar"))
    if not files:
        err("rules/yara: no .yar files")
        return 0
    seen: set[str] = set()
    total = 0
    for f in files:
        src = f.read_text(encoding="utf-8")
        names = re.findall(r"^\s*rule\s+([A-Za-z0-9_]+)", src, re.M)
        total += len(names)
        for n in names:
            if n in seen:
                err(f"{f.name}: duplicate rule name {n}")
            seen.add(n)
        blocks = re.split(r"(?m)^\s*rule\s+", src)[1:]
        for b in blocks:
            name = b.split("{", 1)[0].strip()
            # Stop at the line starting with `strings:` / `condition:`, not at
            # any occurrence of the word (descriptions may contain "strings:").
            head = re.split(r"(?m)^\s*(?:strings|condition)\s*:", b, maxsplit=1)[0]
            for key in ("description", "author", "license"):
                if not re.search(rf"\b{key}\s*=", head):
                    err(f"{f.name}:{name}: missing meta '{key}'")
    try:
        import yara  # type: ignore
    except ImportError:
        err("yara-python is not installed; cannot compile rules")
        return total
    for f in files:
        try:
            yara.compile(filepath=str(f))
        except yara.SyntaxError as e:  # type: ignore[attr-defined]
            err(f"{f.name}: compile error: {e}")
        except Exception as e:  # noqa: BLE001
            err(f"{f.name}: compile error: {e}")
    return total


# --------------------------------------------------------------------------- #
# Sigma
# --------------------------------------------------------------------------- #
def validate_sigma() -> int:
    try:
        import yaml  # type: ignore
    except ImportError:
        err("PyYAML is not installed; cannot parse Sigma rules")
        return 0
    files = sorted((ROOT / "rules" / "sigma").glob("*.yml"))
    if not files:
        err("rules/sigma: no .yml files")
        return 0
    ids: set[str] = set()
    n = 0
    for f in files:
        try:
            d = yaml.safe_load(f.read_text(encoding="utf-8"))
        except Exception as e:  # noqa: BLE001
            err(f"{f.name}: YAML parse error: {e}")
            continue
        if not isinstance(d, dict):
            err(f"{f.name}: top level is not a mapping")
            continue
        n += 1
        for k in ("title", "id", "status", "description", "logsource", "detection", "level"):
            if k not in d or d[k] in (None, ""):
                err(f"{f.name}: missing '{k}'")
        ident = str(d.get("id", ""))
        if ident in ids:
            err(f"{f.name}: duplicate id {ident}")
        ids.add(ident)
        det = d.get("detection")
        if not isinstance(det, dict) or "condition" not in det:
            err(f"{f.name}: detection.condition missing")
        tags = d.get("tags") or []
        if not any(str(t).startswith("attack.") for t in tags):
            err(f"{f.name}: no ATT&CK tag")
    return n


# --------------------------------------------------------------------------- #
# Suricata
# --------------------------------------------------------------------------- #
def validate_suricata() -> int:
    files = sorted((ROOT / "rules" / "suricata").glob("*.rules"))
    total = 0
    for f in files:
        sids: set[str] = set()
        for lineno, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if not (s.startswith("alert ")):
                err(f"{f.name}:{lineno}: not an alert rule")
                continue
            total += 1
            m = re.search(r"\bsid:(\d+);", s)
            if not m:
                err(f"{f.name}:{lineno}: missing sid")
            else:
                if m.group(1) in sids:
                    err(f"{f.name}:{lineno}: duplicate sid {m.group(1)}")
                sids.add(m.group(1))
            if s.count("(") != s.count(")"):
                err(f"{f.name}:{lineno}: unbalanced parentheses")
            if not s.endswith(")"):
                err(f"{f.name}:{lineno}: rule does not end with ')'")
    if not files:
        err("rules/suricata: no .rules files")
    return total


# --------------------------------------------------------------------------- #
# STIX
# --------------------------------------------------------------------------- #
def validate_stix() -> int:
    p = ROOT / "iocs" / "stix" / "silverfox.stix.json"
    if not p.exists():
        err("iocs/stix/silverfox.stix.json missing")
        return 0
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        err(f"STIX JSON parse error: {e}")
        return 0
    if d.get("type") != "bundle":
        err("STIX: not a bundle")
    objs = d.get("objects") or []
    if not objs:
        err("STIX: empty bundle")
    ids: set[str] = set()
    for o in objs:
        if not isinstance(o, dict):
            err("STIX: object is not a dict")
            continue
        if "type" not in o or "id" not in o:
            err(f"STIX: object missing type/id: {str(o)[:80]}")
            continue
        if o["id"] in ids:
            err(f"STIX: duplicate id {o['id']}")
        ids.add(o["id"])
        if o["type"] == "indicator" and not o.get("pattern"):
            err(f"STIX: indicator {o['id']} has no pattern")
    return len(objs)


def main() -> int:
    yara_n = validate_yara()
    sigma_n = validate_sigma()
    suricata_n = validate_suricata()
    stix_n = validate_stix()
    print(
        f"yara={yara_n} sigma={sigma_n} suricata={suricata_n} stix_objects={stix_n} "
        f"errors={len(ERRORS)}"
    )
    for e in ERRORS:
        print("  ERROR:", e)
    return 0 if not ERRORS else 1


if __name__ == "__main__":
    sys.exit(main())
