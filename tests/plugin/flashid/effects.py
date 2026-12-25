# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline NVMe 05h review. Input is a completed effects.ps1 run."""
import argparse
import hashlib
import json
from pathlib import Path
import struct


# Windows SDK 10.0.26100.0 nvme.h, NVME_COMMAND_EFFECTS_DATA.
CHANGES = ("LBCC", "NCC", "NIC", "CCC")
SCOPES = ("namespace", "controller", "NVM set", "endurance group", "domain", "NVM subsystem")
LIMITS = {0: "none reported", 1: "single per namespace", 2: "single per controller"}
FOCUS = (0xC1, 0xC2, 0xD2, 0xF2)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def entry(word):
    cse = (word >> 16) & 7
    return {
        "raw": f"{word:08X}",
        "CSUPP": bool(word & 1),
        "changes": [name for bit, name in enumerate(CHANGES, 1) if word & (1 << bit)],
        "CSE": cse,
        "limit": LIMITS.get(cse, "unknown"),
        "UUID": bool(word & (1 << 19)),
        "scope": [name for bit, name in enumerate(SCOPES, 20) if word & (1 << bit)],
        "unparsed": f"{word & 0xFC00FFE0:08X}",
    }


def decode(page):
    require(len(page) == 4096, "expected one complete 05h page")
    require(not any(page[2048:]), "unexpected nonzero reserved area")
    tables = {}
    for name, offset in (("ACS", 0), ("IOCS", 1024)):
        words = struct.unpack_from("<256I", page, offset)
        tables[name] = {f"{op:02X}": entry(word) for op, word in enumerate(words)}
    for op in ("02", "06"):
        require(tables["ACS"][op]["CSUPP"], f"missing mandatory ACS {op}")
    return tables


def sdk_rows(tables):
    rows = []
    for op in tables["ACS"]:
        for name, entries in tables.items():
            e = entries[op]
            if e["raw"] != "00000000":
                flags = [int(e["CSUPP"]), *(int(n in e["changes"]) for n in CHANGES), e["CSE"]]
                rows.append(" ".join([name, op, e["raw"], *map(str, flags)]))
    return rows


def review(root):
    targets = json.loads((root / "plan.json").read_text(encoding="utf-8-sig"))["targets"]
    log = (root / "hardware.log").read_text(encoding="ascii").splitlines()
    count = len(targets)
    require(count and len(log) == count + 1 and log[-1] == f"Finished {count} disks, 0 failures",
            "incomplete capture")
    require(len({t["number"] for t in targets}) == count and len({t["port"] for t in targets}) == count,
            "duplicate target or controller port")
    result = {}
    for t, line in zip(targets, log):
        hd = f"hd{int(t['number'])}"
        require(t["bus"] == "nvme" and t["lpa"] & 2, f"{hd} invalid baseline")
        page = (root / hd / "effects.bin").read_bytes()
        digest = hashlib.sha256(page).hexdigest().upper()
        sdk = (root / hd / "sdk.txt").read_text(encoding="ascii").splitlines()
        require(sdk and sdk[0].startswith(f"{hd} port={t['port']} log=05 bytes=4096 ms=")
                and line == f"{sdk[0]} sha256={digest}", f"{hd} capture identity or digest mismatch")
        tables = decode(page)
        require(sdk[1:] == sdk_rows(tables), f"{hd} Windows SDK comparison failed")
        result[hd] = {
            "model": t["model"], "firmware": t["firmware"], "pci": t["pci"], "sha256": digest,
            "vendor_admin": [op for op, e in tables["ACS"].items() if op >= "C0" and e["CSUPP"]],
            "vendor_io": [op for op, e in tables["IOCS"].items() if op >= "80" and e["CSUPP"]],
            **{name: {op: e for op, e in entries.items() if e["raw"] != "00000000"
                      or (name == "ACS" and int(op, 16) in FOCUS)} for name, entries in tables.items()},
        }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--json", action="store_true", help="include all nonzero entries and focus ACS slots")
    args = parser.parse_args()
    result = review(args.root)
    if args.json:
        print(json.dumps(result, indent=2))
        return
    for hd, r in result.items():
        print(hd, r["pci"], r["model"], r["firmware"], r["sha256"][:16])
        print("  vendor admin", " ".join(r["vendor_admin"]) or "-", "  vendor I/O", " ".join(r["vendor_io"]) or "-")
        for op in sorted(set(r["vendor_admin"]) | {f"{n:02X}" for n in FOCUS}):
            e = r["ACS"][op]
            print(f"  ACS {op} {e['raw']} CSUPP={int(e['CSUPP'])} changes={','.join(e['changes']) or '-'}"
                  f" CSE={e['CSE']} scope={','.join(e['scope']) or '-'} UUID={int(e['UUID'])}"
                  f" unparsed={e['unparsed']}")


if __name__ == "__main__":
    main()
