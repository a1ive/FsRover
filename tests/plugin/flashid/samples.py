# SPDX-License-Identifier: GPL-3.0-or-later
"""Hand-labelled sparse pages. All offsets are bytes in the capture, starting at zero."""
from dataclasses import dataclass

# From the pinned nand_db.rs tests and README. Nonzero tails and the unknown ID
# are synthetic sentinels for accidental padding, truncation or string swapping.
M = bytes.fromhex("2CC30832EA30")
A = M + b"\xA5\x5A"
B = bytes.fromhex("89D3AC32C6000000")
C = bytes.fromhex("ECA1080200867E00")
D = bytes.fromhex("9BD5588D20000000")
U = bytes.fromhex("7611080203040506")
FF = b"\xff" * 8

# Manufacturer, cell, technology, page, technology basis. These annotations
# also apply to the six- and seven-byte forms in the sample set.
FIELDS = {
    0x2C: ("Micron", "TLC", "176L(B47R)", "Unknown", "DB ID[1..5]"),
    0x89: ("Intel", "QLC", "144L(N38A)", "Unknown", "DB ID[0..4]"),
    0xEC: ("Samsung", "TLC", "3dv6e-136L", "8k", "DB ID[5]"),
    0x9B: ("YMTC", "QLC", "3dv3-128L(x2-6070)", "16k", "DB ID[1..4] + generation rule ID[4]"),
    0x76: ("Unknown", "TLC", "Unknown", "Unknown", "Unknown"),
}


@dataclass
class Sample:
    kind: str
    size: int
    patches: dict
    controller: str
    rows: list  # (original slot or None, absolute offset, raw bytes)
    vid: int = 0
    ssvid: int = 0
    model: str = "Example"
    firmware: str = "A01"

    def capture(self):
        page = bytearray(self.size)
        for offset, data in self.patches.items():
            if offset < 0 or offset + len(data) > self.size:
                raise ValueError(self.kind)
            page[offset:offset + len(data)] = data
        return page

    def line(self, page):
        return f"{self.kind}\t{self.vid:x}\t{self.ssvid:x}\t{self.model}\t{self.firmware}\t{page.hex()}"


SAMPLES = [
    Sample("smi", 2048, {0x30: B, 0x38: FF, 0x48: A, 0x1e8: B, 0x1f0: b"SM2267XT"},
           "SM2267XT", [(0, 48, B), (3, 72, A), (55, 488, B)], 0x2646, firmware="2267ABROM:"),
    Sample("smi", 2048, {0x30: A, 0x38: U, 0x1f0: b"SM2262EN"},
           "SM2262EN", [(0, 48, A), (1, 56, U)], 0x10ec, 0x1dbe, "Example SM2262", "2262B1ROM:"),
    Sample("innogrit", 4096, {0x62e: b"\x36\x52", 0x24e: M, 0x254: FF[:6], 0x3c8: D[:6], 0x3ce: A},
           "IG5236", [(0, 590, M), (63, 968, D[:6])], 0x1dbe),
    Sample("innogrit", 4096, {0x62e: b"\x08\x52", 0x548: FF[:6], 0x602: C[:6], 0x608: B},
           "IG5208", [(31, 1538, C[:6])], ssvid=0x1dbe),
    Sample("phison", 4096, {4: b"PhIsOnNo", 32: b"PS5018-E18", 0x70: A, 0x80: A, 0xa0: B},
           "PS5018-E18", [(None, 112, A), (None, 128, A), (None, 160, B)], 0x1987),
    Sample("phison_banks", 8192, {0: b"PhIsOnNo", 32: b"PS3111", 4096: B, 7680: C},
           "PS3111", [(0, 4096, B), (7, 7680, C)], 0x1987),
    Sample("rtl1", 512, {0: A, 504: D}, "RTS5762/63", [(0, 0, A), (63, 504, D)], 0x10ec),
    Sample("rtl2", 512, {8: C}, "RTS5765/66/72", [(1, 8, C)], firmware="REALTEK_RL6817"),
    Sample("marvell", 1536, {0: b"DM1160-A", 512: B, 1016: A, 1024: D},
           "DM1160-A", [(0, 512, B), (63, 1016, A)]),
    Sample("maxio", 36864, {5: b",MAP1602", 4096: A, 36352: B},
           "MAP1602", [(0, 4096, A), (63, 36352, B)], ssvid=0x1e4b),
    Sample("tenafe", 4096, {0x50: D, 0x148: U, 0x150: A}, "Tenafe TC2200/TC2201",
           [(0, 80, D), (31, 328, U)], model="Merak Nvme Ssd Controller"),
    Sample("ata_identify", 512, {0x126: b"!", 0x127: A, 0x12f: b"?"},
           "SATA (from ATA IDENTIFY)", [(None, 295, A)]),
    Sample("smi_fid", 512, {0: B, 8: C}, "SM2259/XT (SMART FID)", [(None, 0, B)], firmware="SM2259AC-"),
    Sample("smi_r1", 512, {0: B, 8: FF, 120: A, 128: U}, "SM2259/XT (R1)", [(0, 0, B), (15, 120, A)]),
    Sample("smi_r5", 512, {0: D}, "SM2259/XT (R5)", [(0, 0, D)]),
    Sample("rtl_sata", 512, {0: C, 56: A, 64: B}, "Realtek SATA", [(0, 0, C), (7, 56, A)]),
    Sample("rtl_ext", 512, {0: A, 8: B}, "Realtek SATA (ext)", [(0, 0, A), (1, 8, B)], firmware="REALTEK_RL6531"),
    Sample("sandforce", 512, {0: B, 8: FF, 120: U}, "SandForce", [(0, 0, B), (15, 120, U)]),
    Sample("yeestor", 512, {0: A, 8: C}, "Yeestor/SiliconGo", [(0, 0, A), (1, 8, C)]),
    Sample("jm", 5120, {0: b",MA1102", 0x474: b"\x01" + FF * 3 + FF[:6] + b"\x11",
                       0x894: b"NAND", 4096: A, 4608: B},
           "MAS1102 (NAND)", [(0, 4096, A[:7]), (31, 4608, B[:7])]),
    Sample("jm", 4608, {0: b",MK8215", 0x450: FF * 3 + FF[:7] + b"\x03", 4096: A},
           "MAS0902", [(31, 4096, A[:7])]),
]
