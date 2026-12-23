#!/usr/bin/env python3
"""SilverFox / ValleyRAT loader-chain artifact extractor (v0.1.0).

Decodes artifacts recovered from the SilverFox (ValleyRAT) loader chain.
The tool only transforms bytes you supply - no malware is embedded.

Supported artifact types (see docs/technical-report.md):
  host-tail   RC4 payload appended after marker 2D C4 BA CE 4F 6A FC EB
  image-tail  payload hidden at the tail of image.png with 5-byte metadata
  fdat        DWORD-chain XOR configuration table (URLs / file names)
  ehost       HKCU\\Software\\Micrkusite ehost* value  [DWORD len][XOR(url, KEY32)]
  tad         /tad response body: XOR(body, KEY32) + 64-byte Ed25519 signature

Usage:
  python silverfox_extract.py host-tail  dpr8q2.exe --out tail.bin
  python silverfox_extract.py image-tail image.png  --out image.dll
  python silverfox_extract.py fdat       f.dat      --out f.dat.dec
  python silverfox_extract.py ehost      ehost.hex
  python silverfox_extract.py tad        tad.bin    --out payload.bin
  python silverfox_extract.py scan DIR            # try every file in DIR

The JSON summary is printed to stdout; --out writes the decoded payload.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

# --- constants recovered from the loader chain (see docs/technical-report.md) ---
HOST_TAIL_MARKER = bytes.fromhex("2dc4bace4f6afceb")
HOST_TAIL_KEY = b"NYGpuKKiU7?[0kt"

# 32-byte table reused as: C2 response XOR key, ehost value XOR key,
# and Ed25519 public key for the /tad signature.
KEY32 = bytes.fromhex(
    "0cab45c1ce622564c8c22cff925fa44d500d7627209e2f5479154463a9e26d9b"
)

# known SHA-256 of decoded artifacts from the reference chain (used by scan)
KNOWN_SHA256 = {
    "dpr8q2_tail_rc4.bin": "8d0379b49e1bef29fce65cf3313739ea818dbd90fa3f87775dd20c3ced6a7370",
    "image.dll": "310a1b9d63aef275c93b3387a2652ee2261dc1a8e4a8b4537dbe03dbae79b955",
    "f.dat.dec.bin": "9c90b94e087adc1ea481591144e122518a3815ac4eb4d74f45be5f7f06de7898",
}

IOC_RE = {
    "ipv4": re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "domain": re.compile(rb"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|cn|cc|io|top|xyz|info)\b", re.I),
    "url": re.compile(rb"https?://[^\s\"'<>\\]+", re.I),
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rc4(key: bytes, data: bytes) -> bytes:
    """Standard RC4 (KSA + PRGA). Used by the host tail payload."""
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for n, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[n] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def xor_key32(data: bytes) -> bytes:
    k = KEY32
    klen = len(k)
    return bytes(b ^ k[i % klen] for i, b in enumerate(data))


def iocs_from(data: bytes) -> dict:
    out = {}
    for name, rx in IOC_RE.items():
        hits = []
        for m in rx.findall(data):
            s = m.decode("latin-1").split("\x00")[0].strip(".,;:)")
            if name == "ipv4":
                parts = s.split(".")
                if any(int(p) > 255 for p in parts):
                    continue
            if s not in hits:
                hits.append(s)
        out[name] = hits[:200]
    return out


# --------------------------------------------------------------------------- #
# host-tail
# --------------------------------------------------------------------------- #
def decode_host_tail(data: bytes):
    """Find the marker and RC4-decrypt everything after marker+8.

    Returns a list of candidate dicts (one per marker occurrence)."""
    results = []
    start = 0
    while True:
        i = data.find(HOST_TAIL_MARKER, start)
        if i < 0:
            break
        body = data[i + len(HOST_TAIL_MARKER):]
        dec = rc4(HOST_TAIL_KEY, body)
        results.append(
            {
                "offset": i,
                "cipher_len": len(body),
                "payload": dec,
            }
        )
        start = i + 1
    return results


# --------------------------------------------------------------------------- #
# image-tail
# --------------------------------------------------------------------------- #
def decode_image_tail(data: bytes):
    """Decode payload hidden at the tail of an image.

    File layout: [cover][payload][u32 little-endian offset][u8 key]
    payload[i] = cipher[i] ^ ((key + i) & 0xFF)
    The 5-byte metadata is at the very end of the file."""
    if len(data) < 5:
        raise ValueError("file too small")
    offset = int.from_bytes(data[-5:-1], "little")
    key = data[-1]
    if offset < 0 or offset >= len(data) - 5:
        raise ValueError(f"bad offset {offset} (file len {len(data)})")
    body = bytearray(data[offset:-5])
    k = key
    for n in range(len(body)):
        body[n] ^= k
        k = (k + 1) & 0xFF
    return {
        "offset": offset,
        "key": key,
        "cipher_len": len(body),
        "payload": bytes(body),
    }


# --------------------------------------------------------------------------- #
# f.dat
# --------------------------------------------------------------------------- #
def decode_fdat(data: bytes):
    """DWORD-chain XOR: every DWORD is XORed with the last byte (file order)
    of the previous *ciphertext* DWORD; the first DWORD uses key 0.
    A trailing partial group is copied as-is."""
    out = bytearray()
    prev_last = 0
    i = 0
    while i + 4 <= len(data):
        group = data[i:i + 4]
        key = prev_last
        out += bytes(b ^ key for b in group)
        prev_last = group[3]
        i += 4
    out += data[i:]
    return {"payload": bytes(out), "groups": i // 4, "tail": len(data) - i}


# --------------------------------------------------------------------------- #
# ehost
# --------------------------------------------------------------------------- #
def decode_ehost(blob: bytes):
    """ehost* registry value: [DWORD len][XOR(url, KEY32)]."""
    if len(blob) < 4:
        raise ValueError("ehost blob too small")
    declared = int.from_bytes(blob[:4], "little")
    plain = xor_key32(blob[4:])
    text = plain[:declared].rstrip(b"\x00").decode("utf-8", "replace")
    return {"declared_len": declared, "url": text, "payload": plain[:declared]}


def encode_ehost(url: str) -> bytes:
    """Inverse helper (for lab use only)."""
    raw = url.encode()
    return len(raw).to_bytes(4, "little") + xor_key32(raw)


# --------------------------------------------------------------------------- #
# /tad
# --------------------------------------------------------------------------- #
def decode_tad(blob: bytes):
    """Response: XOR(body, KEY32) + 64-byte Ed25519 signature.

    The signature covers SHA-256(body) (per dynamic analysis). Verification is
    optional and needs the `cryptography` package."""
    if len(blob) <= 64:
        raise ValueError("tad blob too small")
    body = blob[:-64]
    sig = blob[-64:]
    payload = xor_key32(body)
    info = {
        "payload": payload,
        "body_len": len(body),
        "sig_len": len(sig),
        "signature_valid": None,
        "note": "signature verification needs `cryptography`",
    }
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )
    except Exception:  # pragma: no cover - optional dependency
        return info
    try:
        pub = Ed25519PublicKey.from_public_bytes(KEY32)
        pub.verify(sig, hashlib.sha256(body).digest())
        info["signature_valid"] = True
        info["note"] = "Ed25519 over SHA-256(body) OK"
    except Exception as exc:  # invalid signature / bad key
        info["signature_valid"] = False
        info["note"] = f"Ed25519 verification failed: {exc}"
    return info


# --------------------------------------------------------------------------- #
# assembly
# --------------------------------------------------------------------------- #
def analyse_file(path: Path) -> dict:
    """Guess the artifact type from the file content and decode it."""
    data = path.read_bytes()
    res = {"file": str(path), "size": len(data), "sha256": sha256(data)}
    types = []
    if HOST_TAIL_MARKER in data:
        cands = decode_host_tail(data)
        best = cands[0]
        types.append("host-tail")
        res["host_tail"] = {
            "marker_offsets": [c["offset"] for c in cands],
            "payload_size": best["cipher_len"],
            "payload_sha256": sha256(best["payload"]),
            "iocs": iocs_from(best["payload"]),
        }
    if len(data) >= 5:
        off = int.from_bytes(data[-5:-1], "little")
        if 0 < off < len(data) - 5:
            try:
                r = decode_image_tail(data)
                if r["payload"][:2] == b"MZ" or len(r["payload"]) > 1024:
                    types.append("image-tail")
                    res["image_tail"] = {
                        "offset": r["offset"],
                        "key": r["key"],
                        "payload_size": len(r["payload"]),
                        "payload_sha256": sha256(r["payload"]),
                        "is_pe": r["payload"][:2] == b"MZ",
                    }
            except ValueError:
                pass
    if len(data) % 4 == 0 and len(data) >= 16 and b"http" in decode_fdat(data)["payload"]:
        r = decode_fdat(data)
        types.append("fdat")
        res["fdat"] = {
            "payload_size": len(r["payload"]),
            "payload_sha256": sha256(r["payload"]),
            "iocs": iocs_from(r["payload"]),
        }
    res["types"] = types
    return res


def _write_out(args, payload: bytes):
    if args.out:
        Path(args.out).write_bytes(payload)
        print(f"[+] wrote {args.out} ({len(payload)} bytes)", file=sys.stderr)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="SilverFox loader-chain artifact extractor")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("host-tail", help="RC4 tail after marker in host exe")
    p.add_argument("file")
    p.add_argument("--out")

    p = sub.add_parser("image-tail", help="metadata XOR payload at image tail")
    p.add_argument("file")
    p.add_argument("--out")

    p = sub.add_parser("fdat", help="DWORD-chain XOR config table")
    p.add_argument("file")
    p.add_argument("--out")

    p = sub.add_parser("ehost", help="ehost registry blob (hex string or binary file)")
    p.add_argument("file")
    p.add_argument("--out")

    p = sub.add_parser("tad", help="/tad response body")
    p.add_argument("file")
    p.add_argument("--out")

    p = sub.add_parser("scan", help="try every file in a directory")
    p.add_argument("dir")

    args = ap.parse_args(argv)

    if args.cmd == "scan":
        out = [analyse_file(f) for f in sorted(Path(args.dir).iterdir()) if f.is_file()]
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    raw = Path(args.file).read_bytes()
    if args.cmd == "host-tail":
        cands = decode_host_tail(raw)
        if not cands:
            print("[-] marker not found", file=sys.stderr)
            return 2
        best = cands[0]
        payload = best["payload"]
        _write_out(args, payload)
        print(json.dumps({
            "marker_offsets": [c["offset"] for c in cands],
            "payload_size": len(payload),
            "payload_sha256": sha256(payload),
            "known_sha256_match": sha256(payload) == KNOWN_SHA256["dpr8q2_tail_rc4.bin"],
            "iocs": iocs_from(payload),
        }, ensure_ascii=False, indent=2))
    elif args.cmd == "image-tail":
        r = decode_image_tail(raw)
        _write_out(args, r["payload"])
        print(json.dumps({
            "offset": r["offset"], "key": r["key"],
            "payload_size": len(r["payload"]),
            "payload_sha256": sha256(r["payload"]),
            "is_pe": r["payload"][:2] == b"MZ",
            "known_sha256_match": sha256(r["payload"]) == KNOWN_SHA256["image.dll"],
        }, ensure_ascii=False, indent=2))
    elif args.cmd == "fdat":
        r = decode_fdat(raw)
        _write_out(args, r["payload"])
        print(json.dumps({
            "payload_size": len(r["payload"]),
            "payload_sha256": sha256(r["payload"]),
            "known_sha256_match": sha256(r["payload"]) == KNOWN_SHA256["f.dat.dec.bin"],
            "iocs": iocs_from(r["payload"]),
        }, ensure_ascii=False, indent=2))
    elif args.cmd == "ehost":
        blob = raw
        if all(c in b"0123456789abcdefABCDEF \r\n\t" for c in raw[:4096]):
            try:
                blob = bytes.fromhex(re.sub(r"\s+", "", raw.decode()))
            except ValueError:
                blob = raw
        r = decode_ehost(blob)
        _write_out(args, r["payload"])
        print(json.dumps({"declared_len": r["declared_len"], "url": r["url"]},
                         ensure_ascii=False, indent=2))
    elif args.cmd == "tad":
        r = decode_tad(raw)
        _write_out(args, r["payload"])
        summary = {k: v for k, v in r.items() if k != "payload"}
        summary["payload_size"] = len(r["payload"])
        summary["payload_sha256"] = sha256(r["payload"])
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
