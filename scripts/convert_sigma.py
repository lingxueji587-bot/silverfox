#!/usr/bin/env python3
"""Convert the Sigma rules in rules/sigma/ into platform queries.

Requires sigma-cli plus backends (see .github/workflows/ci.yml for the
pinned install command). Output folders:

  detections/splunk/<name>.spl        Splunk SPL (pipeline: splunk_windows)
  detections/defender-xdr/<name>.kql  Microsoft Defender XDR KQL (pipeline: microsoft_xdr)
  detections/elastic-eql/<name>.eql   Elastic EQL (pipeline: ecs_windows)

Usage:
  python scripts/convert_sigma.py            # write files
  python scripts/convert_sigma.py --check    # compare with committed files
"""
from __future__ import annotations

import argparse
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules" / "sigma"
OUT_DIR = ROOT / "detections"

TARGETS = [
    # (target, extra args, output folder, file extension)
    ("splunk", ["-p", "splunk_windows"], "splunk", ".spl"),
    ("kusto", ["-p", "microsoft_xdr"], "defender-xdr", ".kql"),
    ("eql", ["-p", "ecs_windows"], "elastic-eql", ".eql"),
]


def find_sigma() -> list[str] | None:
    exe = shutil.which("sigma")
    if exe:
        return [exe]
    here = pathlib.Path(sys.executable).resolve().parent
    for cand in (here / "Scripts" / "sigma.exe", here / "sigma"):
        if cand.exists():
            return [str(cand)]
    return None


def convert(sigma_cmd: list[str], rule: pathlib.Path, target: str, extra: list[str]) -> str:
    p = subprocess.run(
        [*sigma_cmd, "convert", "-t", target, *extra, str(rule)],
        capture_output=True, text=True,
    )
    if p.returncode != 0:
        raise RuntimeError(
            f"sigma convert failed for {rule.name} -> {target}:\n{p.stderr.strip()}"
        )
    body = p.stdout.replace("\r\n", "\n").rstrip() + "\n"
    header = f"// generated from rules/sigma/{rule.name} by scripts/convert_sigma.py\n"
    if target == "splunk":
        header = header.replace("//", "`")
    return header + body


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="only verify committed files are up to date")
    ap.add_argument("--out", default=str(OUT_DIR))
    args = ap.parse_args(argv)

    sigma_cmd = find_sigma()
    if not sigma_cmd:
        print("[-] sigma CLI not found (pip install sigma-cli)", file=sys.stderr)
        return 2

    out_root = pathlib.Path(args.out)
    rules = sorted(RULES_DIR.glob("*.yml"))
    if not rules:
        print("[-] no Sigma rules found", file=sys.stderr)
        return 2

    generated: dict[pathlib.Path, str] = {}
    for rule in rules:
        for target, extra, folder, ext in TARGETS:
            text = convert(sigma_cmd, rule, target, extra)
            generated[out_root / folder / (rule.stem + ext)] = text

    if args.check:
        stale = []
        for path, text in generated.items():
            if not path.exists():
                stale.append(f"missing {path.relative_to(ROOT)}")
                continue
            cur = path.read_text(encoding="utf-8").replace("\r\n", "\n").rstrip() + "\n"
            if cur != text:
                stale.append(f"differs {path.relative_to(ROOT)}")
        if stale:
            print("[-] conversion outputs are stale:")
            for s in stale:
                print("   ", s)
            print("    run: python scripts/convert_sigma.py")
            return 1
        print(f"[+] {len(generated)} generated files are up to date")
        return 0

    for path, text in generated.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    print(f"[+] wrote {len(generated)} files under {out_root}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
