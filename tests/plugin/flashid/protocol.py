# SPDX-License-Identifier: GPL-3.0-or-later
"""P5.7 offline protocol audit. This module has no device transport."""
import argparse
import binascii
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from compare import HERE, REV, check, run, check_report
from effects import review
from samples import Sample, A, B

# Hypotheses for synthetic replay only. No firmware is approved for device I/O.
CASES = (
    ("PS5021-E21T", "1BB1:5021", "Seagate ZP2048CM30002", "SUNSS000"),
    ("MAP1602", "1E4B:1602", "Predator SSD GM7 M.2 1TB", "SN08560"),
    ("MAP1202", "1DF5:1202", "kimtigo SSD 1TB", "SN14320"),
)


def sample(controller):
    if controller.startswith("PS"):
        return Sample("phison", 4096, {4: b"PhIsOnNo", 32: controller.encode(), 112: A, 160: B},
                      controller, [(None, 112, A), (None, 160, B)])
    return Sample("maxio", 36864, {5: b"," + controller.encode(), 4096: A, 36352: B},
                  controller, [(0, 4096, A), (63, 36352, B)])


def packet(op, size, cdw12, cdw13=0, payload=b""):
    # In-memory Windows SDK layout. Command starts at offset 80, sizeof(header) is 84.
    tx, rx = (size, 0) if payload else (0, size)
    header = struct.pack("<20I", 1, 84, 3, 0x80000000, 0, 0, 64, 64, tx, rx, 10, 144,
                         208 if tx else 0, 208 if rx else 0, 1, 0, 0, 0, 0, 0)
    command = bytearray(struct.pack("<B39x6I", op, size // 4, 0, cdw12, cdw13, 0, 0))
    if op == 0xD2:
        command[62:64] = binascii.crc_hqx(command[:60], 0).to_bytes(2, "big")
    return header + command + bytes(64) + (payload or bytes(size))


def requests(kind):
    if kind == "phison":
        yield packet(0xD2, 4096, 0x80)
        return
    check(kind == "maxio", kind)
    for slot in range(-1, 64):
        sub = 0x86 if slot == -1 else 0x36
        ch, ce = divmod(max(0, slot), 8)
        select = bytes([0xFF, 0xE5, sub, ch, ce]).ljust(512, b"\0")
        yield packet(0xC1, 512, 0x1234FF, 1, select)
        size = 4096 if slot == -1 else 512
        yield packet(0xC2, size, 0x123400 | sub, size // 512)


class Stop(Exception):
    pass


def play(case, page, effects, trace, fault=None):
    """Model a strict receiver using only synthetic data and in-memory completions."""
    needed = (0xD2,) if case.kind == "phison" else (0xC1, 0xC2)
    if any(effects.get(op) != 1 for op in needed):
        raise Stop("effects")
    received = bytearray()
    selected = None
    for i, pkt in enumerate(requests(case.kind), 1):
        problem = fault[1] if fault and i == fault[0] else None
        if problem in ("cancel", "changed"):
            raise Stop(problem)
        trace.append(pkt)
        if problem in ("timeout", "denied", "io"):
            raise Stop(problem)
        tx, rx = struct.unpack_from("<II", pkt, 32)
        reply = bytearray(pkt)
        struct.pack_into("<II", reply, 16, 1, 0)
        op = pkt[80]
        check(pkt[81:120] == bytes(39) and struct.unpack_from("<II", pkt, 120) == ((tx + rx) // 4, 0),
              "unexpected flags, NSID or DWORD lengths")
        if op == 0xC1:
            check(selected is None and tx == 512 and pkt[208:210] == b"\xff\xe5" and not any(pkt[213:]),
                  "invalid selector")
            sub, ch, ce = pkt[210:213]
            check(sub in (0x86, 0x36) and ch < 8 and ce < 8, "invalid channel or CE")
            selected = (sub, ch * 8 + ce)
        elif op == 0xC2:
            check(selected is not None, "unpaired read")
            sub, slot = selected
            check(pkt[128] == sub and rx == (4096 if sub == 0x86 else 512), "selector mismatch")
            # Model an outside selector changing the controller before the first bank read.
            if problem == "interleave":
                slot = 63
            start = 0 if sub == 0x86 else 4096 + slot * 512
            reply[208:] = page[start:start + rx]
            selected = None
        else:
            check(op == 0xD2 and rx == 4096 and not received, "unexpected command")
            reply[208:] = page[:rx]
        returned = len(reply)
        if problem == "sunss000":
            # Recorded completion fields only. Keep a valid-looking synthetic
            # payload behind the failed header to catch status-blind decoders.
            check(op == 0xD2 and returned == 4304 and rx == 4096 and not tx, "hd5 transfer shape")
            struct.pack_into("<II", reply, 16, 2, 0x0FDC)
        elif problem == "status":
            reply[16] = 2
        elif problem == "nvme":
            reply[20] = 1
        elif problem in ("zero", "short"):
            struct.pack_into("<I", reply, 32 if tx else 36, 0 if problem == "zero" else tx + rx - 1)
        elif problem == "offset":
            reply[48 if tx else 52] ^= 8
        elif problem == "count":
            returned -= 1
        if (reply[16:24] != struct.pack("<II", 1, 0) or reply[32:56] != pkt[32:56]
                or returned != len(pkt)):
            raise Stop("completion")
        if problem in ("late-cancel", "replaced"):
            raise Stop(problem)
        if not rx:
            continue
        data = reply[208:]
        if not received:
            if case.kind == "phison":
                models = re.findall(rb"PS(?:50|31)[!-~]*", data)
                if data.count(b"PhIsOnNo") != 1 or models != [case.controller.encode()]:
                    raise Stop("identity")
            elif re.findall(rb",MAP([0-9]+)", data) != [case.controller[3:].encode()]:
                raise Stop("identity")
        received += data
    check(len(received) == case.size, "incomplete fixture")
    return received


def expect_stop(case, page, table, n, reason, fault=None):
    trace = []
    try:
        play(case, page, table, trace, fault)
    except Stop as e:
        check(str(e) == reason and len(trace) == n, (fault, e, len(trace), n))
        return
    raise ValueError(("unexpected success", fault))


def simulation(case, table, exe):
    page = case.capture()
    trace = []
    complete = play(case, page, table, trace)
    phison = case.kind == "phison"
    check(len(trace) == (1 if phison else 130) and complete == page, case.kind)
    if phison:
        check(trace[0][140:144] == bytes.fromhex("0000BB2E"), "D2 CRC")
        check(hashlib.sha256(trace[0]).hexdigest() ==
              "260efe32dd15d219da6e649b2819b19be8f648fafe38e15028f47b1fd2cee535",
              "packet differs from the recorded hd5 request")
        expect_stop(case, page, table, 1, "completion", (1, "sunss000"))
        print("PASS SUNSS000 negative replay: status 2, NVMe 0x0FDC, no accepted page or retry")
    else:
        # A normal-looking reply with no slot echo is indistinguishable from the
        # correct bank. Document this limitation instead of claiming detection.
        mixed = play(case, page, table, [], (4, "interleave"))
        check(mixed[4096:4104] == B and mixed[36352:36360] == B, "interleave model")
        check(len(set(trace[3::2])) == 1, "bank reads unexpectedly encode a slot")
    empty = bytearray(page)
    empty[112 if phison else 4096:] = bytes(len(empty) - (112 if phison else 4096))
    blank_trace = []
    blank = play(case, empty, table, blank_trace)
    check(blank_trace == trace, "unexpected fallback")
    doc, status = run([exe, "--stdin"], [case.line(complete), case.line(blank)])
    check_report(case, page, json.loads(doc))
    check(status == "-3", "empty reply must not publish a report")

    for op in table:
        for value in (0, 2, 3, 5, 9, 17, 0x10001, 0x20001, 0x70001, 0x80001, 0x100001, 0x80000001):
            expect_stop(case, page, {**table, op: value}, 0, "effects")
    for marker in ([b"PS5018", b"PhIsOnNo"] if phison else [b",MAP1001", b",MAP16020"]):
        bad = bytearray(page)
        bad[64:64 + len(marker)] = marker
        expect_stop(case, bad, table, 1 if phison else 2, "identity")
    expect_stop(case, bytes(len(page)), table, 1 if phison else 2, "identity")

    completions = ("status", "nvme", "short", "zero", "offset", "count")
    faults = ("cancel", "changed", "late-cancel", "replaced", "denied", "timeout", "io") + completions
    for i in range(1, len(trace) + 1):
        for problem in faults:
            sent = i - int(problem in ("cancel", "changed"))
            reason = "completion" if problem in completions else problem
            expect_stop(case, page, table, sent, reason, (i, problem))
    print(f"PASS synthetic {case.controller}: {len(trace)} requests, {len(trace)*len(faults)} fault cases,"
          f" no fallback, packet SHA256 {hashlib.sha256(b''.join(trace)).hexdigest()}")
    return trace


def build_reference(src, tmp):
    # Extract only pure functions, the layout definitions and two controllers.
    def read(path):
        return subprocess.check_output(["git", "-C", src, "show", f"{REV}:src/{path}"], encoding="utf8")

    folder = tmp / "controllers"
    folder.mkdir()
    for name in ("phison.rs", "maxio.rs"):
        (folder / name).write_text(read("controllers/" + name), encoding="utf8")
    common = read("controllers/mod.rs")
    (folder / "mod.rs").write_text("pub mod phison;\npub mod maxio;\n" + common[common.index("#[derive"):],
                                   encoding="utf8")
    win = read("nvme/windows.rs")
    codec = win[win.index("const STORAGE_PROTOCOL_STRUCTURE_VERSION"):win.index("pub struct NvmeDevice")]
    check("DeviceIoControl" not in codec and "HANDLE" not in codec, "unexpected platform dependency")
    # Rust's repr(C) header assignment may copy indeterminate tail padding into
    # command bytes 1..3. Initialize before observing any bytes in this local
    # oracle. Do not mask those bytes in the comparison or modify the checkout.
    marker = "    command[0] = opcode;"
    check(codec.count(marker) == 1, "unexpected reference command encoder")
    codec = codec.replace(marker, "    command.fill(0);\n" + marker)
    (tmp / "packets.rs").write_text(codec, encoding="utf8")
    shutil.copyfile(HERE / "protocol_oracle.rs", tmp / "oracle.rs")
    exe = tmp / ("oracle.exe" if sys.platform == "win32" else "oracle")
    subprocess.run(["rustc", "--edition=2024", "oracle.rs", "-o", exe], cwd=tmp, check=True)
    return exe


def differential(oracle, case, trace):
    def rust(page, fail=0):
        result = subprocess.run([oracle, case.kind, str(fail)], input=page, stdout=subprocess.PIPE,
                                timeout=15, check=True).stdout.splitlines()
        return [bytes.fromhex(s.decode()) for s in result[:-1]], result[-1].decode()

    page = case.capture()
    actual, result = rust(page)
    phison = case.kind == "phison"
    expected = "OK " + case.controller + (" 0 1" if phison else " 0 63")
    check(actual == trace and result == expected, (case.controller, result, "packet mismatch"))
    if phison:
        page[112:] = bytes(4096 - 112)
        page += bytes(8 * 512)
        extra, status = rust(page)
        banks = [packet(0xD2, 512, 0x90 | (i << 8)) for i in range(8)]
        check(status == "OK " + case.controller, ("fallback status", status))
        check(len(extra) == 9, ("fallback count", len(extra)))
        for i, (actual, expected) in enumerate(zip(extra, trace + banks)):
            check(actual == expected, ("fallback packet", i, actual[80:144].hex(), expected[80:144].hex()))
        check(rust(page, 1) == (trace, "ERR"), "unexpected D2 retry")
        page[4] = 0
        check(rust(page) == (trace, "ERR"), "missing D2 signature check")
        print("PASS reference D2 system page, eight extra reads on empty IDs, missing signature")
    else:
        for fail in (1, 2):
            check(rust(page, fail) == (trace[:fail], "ERR"), "initial pair failure")
        # Fail the first bank read. The reference continues and labels slot 63 as 62.
        continued, status = rust(page, 4)
        check(continued == trace and status == "OK " + case.controller + " 62", "reference slot drift")
        print(f"PASS reference {case.controller} all pairs, first bank read failure shifts slot 63 to 62")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("flashcheck", type=Path)
    parser.add_argument("--effects", type=Path, help="use the reviewed P5.7 logs for opcode checks only")
    parser.add_argument("--reference", type=Path, help="compare packets with the pinned Rust code")
    parser.add_argument("--save", type=Path, help="new directory for synthetic request traces")
    args = parser.parse_args()
    if args.save:
        args.save.mkdir()
    records = review(args.effects) if args.effects else {}
    with tempfile.TemporaryDirectory() as temp:
        oracle = build_reference(args.reference.resolve(), Path(temp)) if args.reference else None
        for controller, pci, model, firmware in CASES:
            case = sample(controller)
            opcodes = (0xD2,) if case.kind == "phison" else (0xC1, 0xC2)
            table = {op: 1 for op in opcodes}
            if args.effects:
                match = [(hd, d) for hd, d in records.items()
                         if (d["pci"], d["model"], d["firmware"]) == (pci, model, firmware)]
                check(len(match) == 1, ("missing or ambiguous saved case", pci))
                hd, disk = match[0]
                table = {op: int(disk["ACS"][f"{op:02X}"]["raw"], 16) for op in opcodes}
                print(hd, model, firmware, "saved ACS", " ".join(f"{k:02X}={v:08X}" for k, v in table.items()))
            trace = simulation(case, table, args.flashcheck.resolve())
            if args.save:
                (args.save / (controller + ".hex")).write_text("".join(p.hex() + "\n" for p in trace), encoding="ascii")
            if oracle:
                differential(oracle, case, trace)
        if oracle:
            print("PASS Windows codec differential with explicit command zeroing in the temporary Rust copy")
            print("REPRODUCED reference acceptance of zero read length and short write length")
    print("Offline only. No hardware or vendor transport.")


if __name__ == "__main__":
    main()
