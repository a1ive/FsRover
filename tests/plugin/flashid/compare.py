# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the manual corpus, optionally compare with the pinned Rust decoders."""
import argparse
from dataclasses import replace
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True
from samples import SAMPLES, FIELDS, U

HERE = Path(__file__).resolve().parent
REV = "418812745c144897491e3e57c731cc0ac81dbe27"


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def run(command, lines):
    result = subprocess.run(command, input="\n".join(lines) + "\n", stdout=subprocess.PIPE,
                            encoding="utf8", check=True, timeout=90)
    results = result.stdout.splitlines()
    check(len(lines) == len(results), (command, len(lines), len(results)))
    return results


def check_report(case, page, doc):
    records = doc["records"]
    fields = {}
    rows = []
    for entry in records:
        values = [v["value"] for v in entry["values"]]
        if entry["kind"] == "field":
            fields.setdefault(entry["label"], []).append(values[0])
        elif entry["kind"] == "row":
            check(entry["values"][1]["type"] == "bytes", "RP_BYTES")
            rows.append(values)
    for name, expected in [("Model", case.model), ("Firmware", case.firmware),
                           ("Controller", case.controller), ("ID records", str(len(case.rows))),
                           ("Valid banks", str(len(case.rows)) if case.rows[0][0] is not None else "Not provided")]:
        check(fields[name] == [expected], (case.kind, name, fields[name], expected))
    check(fields["Identification basis"][0] != "Unknown" and REV[:12] in fields["NAND database"][0], case)
    hints = fields.get("Candidate", [])
    check(len(hints) == len(fields.get("Evidence", [])) == int(fields["Metadata candidates"][0]), case)
    if case.model == "Example SM2262":
        check(hints == ["Realtek (by VID)", "SM2262EN", "Innogrit (by VID)"], fields)
        check(fields["Evidence"] == ["VID", "firmware prefix 2262B1ROM:, model contains SM22", "SSVID"], fields)
    check(len(rows) == len(case.rows), (case.kind, rows))
    for row, (slot, offset, raw) in zip(rows, case.rows):
        check(page[offset:offset+len(raw)] == raw, (case.kind, offset))
        expected = [str(slot) if slot is not None else "Not provided", raw.hex().upper(),
                    *FIELDS[raw[0]], str(offset)]
        check(row == expected, (case.kind, row, expected))
    return hints


def malformed():
    for bus, size in (("ata", 512), ("nvme", 4096)):
        for length in (size - 1, size + 1):
            yield "id_" + bus + "\t" + bytes(length).hex(), -10
    for case in SAMPLES:
        data = case.capture()
        for buf in (b"", data[:-1], data + b"\0"):
            yield case.line(buf), -10
    for name, offset, patch in [
            ("innogrit", 0x62e, b"\x99\x52"), ("phison", 4, b"X"),
            ("marvell", 0, b"DM1161"), ("smi", 0x1f0, b"SM22??"),
            ("yeestor", 0, U), ("maxio", 50, b",MAP1601"), ("jm", 20, b",MK8215"), ("jm", 0x475, b"\x01")]:
        case = next(x for x in SAMPLES if x.kind == name)
        page = case.capture()
        page[offset:offset+len(patch)] = patch
        yield case.line(page), -10
    for case in SAMPLES:
        if case.kind in ("sandforce", "rtl1", "ata_identify"):
            for fill in (0, 255):
                yield case.line(bytes([fill]) * 512), -3
        if case.kind == "ata_identify":
            # Unknown manufacturer at the embedded offset.
            yield case.line(bytes(295) + U + bytes(209)), -3


def reference_rows(case):
    # Only these documented transformations are allowed in the Rust output.
    rows = case.rows
    if case.kind == "smi":
        rows = [r for r in rows if r[2] != U]
    if case.kind == "phison":
        rows = [rows[0], rows[2]]  # duplicate ID collapsed
    if case.kind in ("smi_r1", "rtl_sata", "sandforce"):
        rows = rows[:1]  # first empty slot terminates the loop
    for i, (slot, _, raw) in enumerate(rows):
        index = i if slot is None or case.kind == "jm" else slot
        yield f"{index}:{raw.hex().upper().ljust(16, '0')}"


def db_inputs(src):
    # Exercise every byte key, ordered pattern and final-byte near miss.
    for k in range(256):
        yield bytes([k, 0, 4, 3, 0, 0])
        for vendor in (0xec, 0xad, 0x98, 0x45, 0x9b):
            yield bytes([vendor, 0xd5, k, k, k, k, 0, 0])
    for vendor in (0x2c, 0x89, 0xb5):
        for second in (5, 9):
            for bits in (0, 4, 8, 12):
                yield bytes([vendor, second, bits, 0, 0, 0])
    db = (src / "nand_db.rs").read_text(encoding="utf8")
    count = 0
    for name, body in re.findall(r"const (\w+_TABLE): .*? = &\[\n(.*?)\n\];", db, re.S):
        for off, pattern in re.findall(r', (\d+), \d+, &\[(.*?)\]', body):
            count += 1
            data = bytes(int(b, 16) for b in pattern.split(", "))
            prefixes = (0x9b,) if name == "YMTC_TABLE" else (0x2c, 0x89, 0xb5)
            for vendor in prefixes if int(off) else (None,):
                key = (bytes([vendor]) if vendor is not None else b"") + data
                yield key.ljust(8, b"\0")
                yield (key[:-1] + bytes([key[-1] ^ 1])).ljust(8, b"\0")
    check(count == 118, count)


def cases():
    yield from SAMPLES
    for prefix in ("2262ROM:", "2262B0ROM:", "2262BCROM:", "2262B2ROM:", "2262ROM",
                   "2265ABROM:", "2265", "REALTEK_RL6447", "REALTEK_RL6448"):
        yield replace(SAMPLES[0], vid=0, firmware=prefix)
    for prefix in ("SM2259AB-", "SM2259AC-", "SM2259AD-", "REALTEK_RL6468"):
        yield replace(next(s for s in SAMPLES if s.kind == "ata_identify"), firmware=prefix)


def metadata(saved):
    ata, nvme = bytearray(512), bytearray(4096)
    ata[46:54] = b"1F3X    "
    ata[54:62] = b"ENAT C  "
    nvme[:4] = bytes.fromhex("EC10BE1D")
    nvme[24:32] = b"Example "
    nvme[64:72] = b"FW\x01TEST "
    yield "id_ata\t" + ata.hex(), "0\t0\tNETAC\tF1X3"
    yield "id_nvme\t" + nvme.hex(), "4332\t7614\tExample\tFW TEST"
    if saved and (saved / "plan.json").is_file():
        targets = json.loads((saved / "plan.json").read_text(encoding="utf-8-sig"))["targets"]
        check(targets and len({t["number"] for t in targets}) == len(targets), "empty or duplicate targets")
        for disk in targets:
            bus = {"sata": "ata", "nvme": "nvme"}[disk["bus"]]
            hd = f"hd{int(disk['number'])}"
            page = (saved / hd / (bus + ".id")).read_bytes()
            check(len(page) == (512 if bus == "ata" else 4096), hd)
            vid, ssvid = (0, 0) if bus == "ata" else (
                int.from_bytes(page[:2], "little"), int.from_bytes(page[2:4], "little"))
            fields = f"{vid}\t{ssvid}\t{disk['model']}\t{disk['firmware']}"
            yield "id_" + bus + "\t" + page.hex(), fields
    elif saved:
        for bus in ("ata", "nvme"):
            page = (saved / (bus + ".id")).read_bytes()
            check(len(page) == (512 if bus == "ata" else 4096), bus)
            yield "id_" + bus + "\t" + page.hex(), None


def differential(src, exe, samples, lines, hints, ids):
    src = src.resolve()
    rev = subprocess.check_output(["git", "-C", src, "rev-parse", "HEAD"], text=True).strip()
    check(rev == REV, rev)
    with tempfile.TemporaryDirectory() as temp:
        archive = Path(temp) / "source.zip"
        subprocess.run(["git", "-C", src, "archive", "--format=zip", "-o", archive, REV,
                        "src/nand_db.rs", "src/detect.rs", "src/controllers", "src/nvme.rs", "src/ata.rs"], check=True)
        with zipfile.ZipFile(archive) as z:
            z.extractall(temp)
        folder = Path(temp) / "src"
        for bus, marker in (("ata", "pub struct AtaIdentify"), ("nvme", "pub struct ControllerInfo")):
            source = (folder / (bus + ".rs")).read_text(encoding="utf8")
            (folder / (bus + "_fields.rs")).write_text(source[source.index(marker):], encoding="utf8")
        keys = ["db\t" + data.hex() for data in db_inputs(folder)] + ids
        shutil.copyfile(HERE / "oracle.rs", folder / "oracle.rs")
        rust = folder / ("oracle.exe" if sys.platform == "win32" else "oracle")
        subprocess.run(["rustc", "--edition=2024", "oracle.rs", "-o", rust], cwd=folder, check=True)
        actual = run([rust], lines + keys)
    for case, candidates, output in zip(samples, hints, actual):
        name = case.controller
        if case.kind == "yeestor":
            name += " (DMA 0x5500)"
        expected = [candidates[0] if candidates else "", name, *reference_rows(case)]
        check(output.split("\t") == expected, (case.kind, output, expected))
    for key, native, rust in zip(keys, run([exe, "--stdin"], keys), actual[len(lines):]):
        check(native == rust, (key, native, rust))
    print(f"PASS Rust metadata and bank replay for {len(lines)} pages and {len(keys) - len(ids)} NAND vectors, {len(ids)} Identify pages")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--saved", type=Path, help="sanitized ata.id + nvme.id pair or a direct disk matrix root")
    parser.add_argument("--save", type=Path, help="save canonical output for cross-platform comparison")
    args = parser.parse_args()
    exe = args.exe.resolve()
    samples = list(cases())
    lines = [s.line(s.capture()) for s in samples]
    bad = list(malformed())
    results = run([exe, "--stdin"], lines + [line for line, _ in bad])
    hints = [check_report(s, s.capture(), json.loads(output)) for s, output in zip(samples, results)]
    for (line, status), output in zip(bad, results[len(lines):]):
        check(str(status) == output, (line[:40], status, output))
    print(f"PASS {len(lines)} labelled reports and {len(bad)} invalid or empty captures")
    ids, expected = zip(*metadata(args.saved))
    for result, fields in zip(run([exe, "--stdin"], list(ids)), expected):
        if fields is not None:
            check(result == fields, (result, fields))
        else:
            print("Saved Identify", result)
    if args.reference:
        differential(args.reference, exe, samples, lines, hints, list(ids))
    if args.save:
        args.save.write_bytes(("\n".join(results) + "\n").encode())


if __name__ == "__main__":
    main()
