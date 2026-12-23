#!/usr/bin/env python3
"""Round-trip tests for silverfox_extract.py (no real samples needed)."""
import importlib.util
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "silverfox_extract", HERE.parent / "silverfox_extract.py"
)
sx = importlib.util.module_from_spec(SPEC)
sys.modules["silverfox_extract"] = sx
SPEC.loader.exec_module(sx)


class TestRc4(unittest.TestCase):
    def test_known_vector(self):
        # RFC 6229 / classic test vector
        self.assertEqual(sx.rc4(b"Key", b"Plaintext").hex(), "bbf316e8d940af0ad3")


class TestHostTail(unittest.TestCase):
    def test_roundtrip(self):
        payload = b"stage2 loader" * 10
        data = b"MZ" + b"\x00" * 30 + sx.HOST_TAIL_MARKER + sx.rc4(sx.HOST_TAIL_KEY, payload)
        r = sx.decode_host_tail(data)
        self.assertEqual(len(r), 1)
        self.assertEqual(r[0]["payload"], payload)
        self.assertEqual(r[0]["offset"], 32)


class TestImageTail(unittest.TestCase):
    def test_roundtrip(self):
        cover = b"\x89PNG\r\n\x1a\n" + b"\x00" * 100
        payload = b"MZ" + bytes(range(256)) * 4
        key = 166
        cipher = bytes(b ^ ((key + i) & 0xFF) for i, b in enumerate(payload))
        data = cover + cipher + len(cover).to_bytes(4, "little") + bytes([key])
        r = sx.decode_image_tail(data)
        self.assertEqual(r["offset"], len(cover))
        self.assertEqual(r["key"], key)
        self.assertEqual(r["payload"], payload)


class TestFdat(unittest.TestCase):
    def test_roundtrip(self):
        plain = b"https://2027mz.oss-cn-hangzhou.aliyuncs.com/ooo.jpg\x00\x00" * 3
        plain += b"\x00" * ((4 - len(plain) % 4) % 4)
        # encode: every DWORD = plain ^ last byte (file order) of previous cipher DWORD
        out = bytearray()
        prev = 0
        for i in range(0, len(plain), 4):
            g = plain[i:i + 4]
            out += bytes(b ^ prev for b in g)
            prev = out[-1]
        r = sx.decode_fdat(bytes(out))
        self.assertEqual(r["payload"], plain)


class TestEhost(unittest.TestCase):
    def test_roundtrip(self):
        url = "https://2027mz.oss-cn-hangzhou.aliyuncs.com/tad"
        blob = sx.encode_ehost(url)
        r = sx.decode_ehost(blob)
        self.assertEqual(r["declared_len"], len(url))
        self.assertEqual(r["url"], url)


class TestTad(unittest.TestCase):
    def test_payload(self):
        body = b"hello tad payload"
        blob = sx.xor_key32(body) + b"\x11" * 64
        r = sx.decode_tad(blob)
        self.assertEqual(r["payload"], body)
        self.assertEqual(r["sig_len"], 64)


if __name__ == "__main__":
    unittest.main()
