#!/usr/bin/env python3
"""Build a deterministic release zip + manifest for the silverfox rule pack.

Output (default under ./dist):
  silverfox-detections-v<version>.zip
  manifest.json

The zip is byte-reproducible: entries sorted, fixed timestamps, no
compression differences between runs on the same Python/ zlib.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
VERSION = "0.1.0"
FIXED_DT = (2026, 1, 1, 0, 0, 0)
SKIP_DIRS = {"__pycache__", ".git", ".github", "dist"}

INCLUDE_DIRS = ["rules", "detections", "iocs", "extractor", "docs"]
INCLUDE_FILES = ["README.md", "LICENSE"]


def collect() -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for d in INCLUDE_DIRS:
        base = ROOT / d
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if p.is_dir() or any(part in SKIP_DIRS for part in p.parts):
                continue
            files.append(p)
    for f in INCLUDE_FILES:
        p = ROOT / f
        if p.exists():
            files.append(p)
    return sorted(set(files), key=lambda p: p.relative_to(ROOT).as_posix())


def sha256_file(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "dist"))
    ap.add_argument("--version", default=VERSION)
    args = ap.parse_args(argv)

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    files = collect()
    zip_name = f"silverfox-detections-v{args.version}.zip"
    zip_path = out / zip_name

    entries = []
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in files:
            rel = p.relative_to(ROOT).as_posix()
            data = p.read_bytes()
            zi = zipfile.ZipInfo(rel, FIXED_DT)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            z.writestr(zi, data)
            entries.append({"path": rel, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)})

    manifest = {
        "name": "silverfox-detections",
        "version": args.version,
        "generated_from": "github.com/lingxueji587-bot/silverfox",
        "files": entries,
        "zip": {
            "file": zip_name,
            "sha256": sha256_file(zip_path),
            "size": zip_path.stat().st_size,
        },
    }
    (out / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    print(f"[+] {zip_path} ({zip_path.stat().st_size} B, {len(entries)} files)")
    print(f"[+] {out / 'manifest.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
