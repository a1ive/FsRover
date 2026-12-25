# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline only. No executable, real drive or prior capture is required."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
import effects


def sample():
    page = bytearray(4096)
    for op in (2, 6, 0xC1):
        struct.pack_into("<I", page, op * 4, 1)
    struct.pack_into("<I", page, 0xC2 * 4, 0x00100000)  # scope with CSUPP clear
    struct.pack_into("<I", page, 1024 + 0xC2 * 4, 0x00020003)
    return page


class EffectsTest(unittest.TestCase):
    def test_fields(self):
        e = effects.entry(0x03F9001F)
        self.assertEqual(e["changes"], ["LBCC", "NCC", "NIC", "CCC"])
        self.assertEqual(e["CSE"], 1)
        self.assertTrue(e["UUID"])
        self.assertEqual(len(e["scope"]), 6)
        self.assertEqual(e["unparsed"], "00000000")
        e = effects.entry(0x80070021)
        self.assertEqual(e["unparsed"], "80000020")
        self.assertEqual(e["limit"], "unknown")

    def test_rejections(self):
        page = sample()
        for bad in (page[:-1], page + b"\0", bytes(4096), b"\xff" * 4096, page[:-1] + b"\1"):
            with self.assertRaises(ValueError):
                effects.decode(bad)

    def test_matrix(self):
        page = sample()
        target = dict(number=1, port=3, lpa=2, bus="nvme", model="test", firmware="fw", pci="0000:0000")
        header = "hd1 port=3 log=05 bytes=4096 ms=1.000"
        digest = hashlib.sha256(page).hexdigest().upper()
        rows = ["ACS 02 00000001 1 0 0 0 0 0", "ACS 06 00000001 1 0 0 0 0 0",
                "ACS C1 00000001 1 0 0 0 0 0", "ACS C2 00100000 0 0 0 0 0 0",
                "IOCS C2 00020003 1 1 0 0 0 2"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            disk = root / "hd1"
            disk.mkdir()
            (root / "plan.json").write_text(json.dumps({"targets": [target]}), encoding="utf-8-sig")
            (root / "hardware.log").write_text(f"{header} sha256={digest}\nFinished 1 disks, 0 failures\n")
            (disk / "sdk.txt").write_text("\n".join([header, *rows]))
            (disk / "effects.bin").write_bytes(page)
            r = effects.review(root)["hd1"]
            self.assertEqual(r["vendor_admin"], ["C1"])
            self.assertEqual(r["vendor_io"], ["C2"])
            self.assertEqual(r["ACS"]["D2"]["raw"], "00000000")
            self.assertEqual(r["IOCS"]["C2"]["limit"], "single per controller")
            (disk / "sdk.txt").write_text("\n".join([header, *rows[:-1]]))
            with self.assertRaisesRegex(ValueError, "SDK"):
                effects.review(root)
            page[0] ^= 1
            (disk / "effects.bin").write_bytes(page)
            with self.assertRaisesRegex(ValueError, "digest"):
                effects.review(root)


if __name__ == "__main__":
    unittest.main()
