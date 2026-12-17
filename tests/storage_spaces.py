"""Synthetic multi-member Storage Spaces with a dosfstools FAT payload."""
import argparse
import hashlib
import itertools
from pathlib import Path
import struct
import subprocess
import tempfile
import uuid
import zlib

from fat_large import sparse_file

U = 1 << 28
DATA = 2 * U
STRIP = 4096
POOL = uuid.UUID("cde12345-4344-4278-9182-736455463728")
USER = uuid.UUID("11323344-1587-4c3b-af18-898887868584")
AUX = uuid.UUID("21323344-1587-4c3b-af18-898887868584")
STORES = uuid.UUID("31323344-1587-4c3b-af18-898887868584")
DEV = f"spaces/{POOL}/{USER}"
PAYLOAD = hashlib.shake_256(b"file contents for Storage Spaces").digest(133711)
HOLE = b"spanning an unallocated group" + bytes(98304)


def num(x):
    n = (x.bit_length() + 7) // 8
    return bytes([n]) + x.to_bytes(n, "big")


def identity(key, guid):
    return num(key) + num(3) + guid.bytes + struct.pack(">H", 3) + "abc".encode("utf-16be") + bytes(4)


def record(kind, version, body):
    return struct.pack(">BB4xH", kind, version, len(body)) + body


def space(key, guid, kind, layout, copies, columns, parity, size, parent=0, thin=False, version=17):
    size = size // U if version == 9 else size
    body = identity(key, guid) + bytes([kind]) + num(size) + num(int(bool(parent)))
    body += bytes([1 if thin else 2]) + num(U) + bytes({9: 3, 17: 5}.get(version, 4)) + num(0) + bytes([layout])
    body += num(parity) + num(copies) + num(1) + num(columns) + b"\x0c"
    body += bytes(6 if version >= 16 else 4) + num(parent) + bytes(4 if version >= 15 else int(version == 13))
    return record(3, version, body)


def extent(key, column, copy, drive, physical, group=0, version=6):
    body = num(0) + num(2) + bytes(3) + num(key) + num(group) + num(column)
    return record(4, version, body + num(copy) + num(0) + num(drive) + num(physical))


def header(sig, version, guid):
    h = bytearray(512)
    struct.pack_into(">8sHH4x16s", h, 0, sig, version, 512, guid.bytes)
    return h


def seal(h):
    struct.pack_into(">I", h, 12, zlib.crc32(h))
    return h


def database(guid, records, seq, pending=False):
    h = header(b"SDBC    ", 1, guid)
    slots = bytearray()
    # Interleave free slots and record fragments, including a trailing hole.
    for rec in records:
        first = 8 + len(slots) // 64
        parts = (len(rec) + 47) // 48
        for j in range(parts):
            slot = first + j * 2
            slots += struct.pack(">4sIIHH48s", b"SDBB", slot, first, j, parts, rec[48*j:48*j+48])
            slots += struct.pack(">4sI56x", b"SDBB", slot + 1)
    struct.pack_into(">III", h, 32, 65536, 64, 8 + len(slots) // 64)
    struct.pack_into(">H6xQQ", h, 48, 1 + pending, seq, seq + pending)
    return seal(h) + slots


def gpt(block):
    entries = bytearray(16384)
    tag = uuid.UUID("e75caf8f-f680-4cee-afa3-b001e56efc2d")
    struct.pack_into("<16s16sQQ", entries, 0, tag.bytes_le, USER.bytes_le,
                     (1 << 20)//block, ((1 << 20) + 5*U)//block - 1)
    h = bytearray(block)
    struct.pack_into("<8sII8xQ", h, 0, b"EFI PART", 0x10000, 92, 1)
    struct.pack_into("<QIII", h, 72, 2, 128, 128, zlib.crc32(entries))
    struct.pack_into("<I", h, 16, zlib.crc32(h[:92]))
    mbr = bytearray(block)
    mbr[450] = 0xee
    mbr[510:512] = b"\x55\xaa"
    return mbr + h + entries


def cache(new, fresh, encoding):
    data = bytearray(65536)
    struct.pack_into("<8s16sII16xQIIQIIQII", data, 0, b"SPCACHE", USER.bytes_le,
                     1, 96, 4096, 4096, 4, 24576, 4096, 2, 40960, 8192, 2)
    if not fresh:
        struct.pack_into("<8s16sII8xQ16xQII", data, 24576, b"SPCHECK", USER.bytes_le,
                         1, 80, 4, 80, 16, 1)
        struct.pack_into("<QIHH", data, 24576 + 80, 0, 0, 3, 0)
    bitmap = {1: b"\xff\xff", 2: b"\x10\x80", 3: b""}[encoding]
    for i, line in enumerate((0, 0xffffffff, 1)):
        # Checkpointed pages are physically out of order. Sequence 3 is obsolete.
        slot = i if fresh else (3, 2, 0)[i]
        seq = i + 1 if fresh else (3, 5, 6)[i]
        page = bytearray(4096)
        struct.pack_into("<8s16sIIIIQQ", page, 0, b"SPSLOT", USER.bytes_le, 1, 4096, 0, 0, seq, 1)
        struct.pack_into("<QIHH", page, 56, 0, line, encoding, len(bitmap))
        page[72:72+len(bitmap)] = bitmap
        if i == 2 and encoding != 3:
            # A second line covers just sectors 1 and 7 through 11 of a file row.
            bits = b"\x82\x0f" if encoding == 1 else struct.pack("<5H", 1, 0x8001, 5, 0x8005, 4)
            struct.pack_into("<Q", page, 48, 2)
            struct.pack_into("<QIHH", page, 80, 32768, 0, encoding, len(bits))
            page[96:96+len(bits)] = bits
            data[40960:49152] = b"\xee" * 8192
            for s in (1, 7, 8, 9, 10, 11):
                at = 40960 + 512*s
                data[at:at+512] = new[at-8192:at-7680]
        struct.pack_into("<I", page, 36, zlib.crc32(page))
        data[4096*(slot+1):4096*(slot+2)] = page
    data[49152:57344] = new[:8192]
    return data


def journal(new, wide):
    data = bytearray(65536)

    def put(sector, kind, n, value, column=0, offset=0):
        e = bytearray(n * 512)
        h = (96 + n * 2 + 7) & ~7
        struct.pack_into("<8sII16s8xQI4xIII", e, 0, b"SPACELOG", 1, 512, AUX.bytes,
                         sector, n, kind, 96, h)
        if kind == 2:
            struct.pack_into("<Q8xQQQ", e, 160, value, 120, 8, 48 if value == 2 else 8)
        else:
            struct.pack_into("<Q40xIIIIQQ", e, h, sector, 6, 512, len(value), column, offset, 0)
            e[512:512+len(value)] = value
        for i in range(n):
            tail = i * 512 + 510
            e[96+2*i:98+2*i] = e[tail:tail+2]
            e[tail:tail+2] = b"\xde\xad"
        data[sector*512:(sector+n)*512] = e

    put(0, 2, 8, 1)
    put(120, 2, 8, 2)
    put(8, 3, 9, bytes(4096))
    put(17, 3, 9, new[:4096])
    put(26, 3, 9, new[4096:8192], 1)
    put(35, 3, 2, new[8192:8704], 2, 0 if wide else 4096)
    # Two partially overlapping writes inside the file, with unaligned endpoints.
    row, col = (2, 2) if wide else (4, 2)
    put(37, 3, 9, new[32768:34768] + bytes(355), col, row * 4096)
    put(46, 3, 2, new[34767:35123], col, row * 4096 + 1999)
    put(48, 3, 9, bytes(4096))  # outside the active interval
    return data


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def times_x(piece):
    # For two data columns Q = D0 + X*D1. Plane 3 reduces to X + 1.
    result = bytearray()
    for i in range(0, len(piece), 512):
        a, b, c, d = struct.unpack_from("128s128s128s128s", piece, i)
        result += d + xor(a, d) + b + c
    return result


def build(root, source, mode, *, modern=False, thin=False, block=0, encoding=3, versions=(16, 5, 17, 6),
          partition=False, sector=9, tier=0, broken=None):
    pv, dv, sv, ev = versions
    mirror = mode in ("mirror", "three")
    parity = {"journal": 1, "cache": 1, "dual": 2, "wide": 2}.get(mode, 0)
    wide = mode == "wide"
    logged = mode in ("journal", "wide")
    k = 4 if wide else 2
    n = 3 if mode == "three" else k + parity
    drives = [uuid.UUID(int=i + 501) for i in range(n)]
    start = 1 << 20 if block else 0
    images = [root / f"member{i}.img" for i in range(n)]
    body = identity(1, POOL) + bytes([29 if modern else 20, sector, 12, 0, 0, 0])
    if pv >= 14:
        body += struct.pack(">Q", U)
    body += bytes(10 + (pv >= 15) + (pv >= 16)) + bytes(18)
    records = [record(1, pv, body)]
    for i, guid in enumerate(drives):
        disk = identity(10 + i, guid)[:-2] + b"\0\x02"
        if dv == 5:
            disk += bytes(2) + num(5) + num(3)
        else:
            disk += bytes(43) + num(5*U) + num(3*U) + bytes(int(dv == 8))
        records.append(record(2, dv, disk))
    records.append(space(100, USER, 2, 2 if mirror else 3 if parity else 1,
                         n if mirror else 1, 1 if mirror else n, n-1 if mirror else parity,
                         U if mirror else (4 if thin or broken == "gap" else k)*U, thin=thin, version=sv))
    for i in range(n):
        if i == 1 and broken == "column":
            continue
        drive = 10 if broken == "overlap" else 10 + i
        records.append(extent(100, 0 if mirror else i, i + 1 if mirror else 0, drive,
                              3 if broken == "bounds" else 0, version=ev))
    if mirror or parity:
        records.append(space(101, AUX, 6 if mirror else 3 if logged else 11,
                             2, 2, 1, 1, U, parent=100))
        if tier:
            owner = 103
            layer = identity(owner, STORES) + bytes(15 if tier == 4 else 16) + num(101) + bytes(4)
            records.append(record(6, tier, layer))
        else:
            owner = 101
        records.extend(extent(owner, 0, i, 10 + i, 1) for i in range(2))
    if modern:
        records.append(space(102, STORES, 1, 2, n, 1, n-1, U))
        records.extend(extent(102, 0, i, 10 + i, 2) for i in range(n))
    chunks = [bytearray() for _ in drives]
    base = bytearray(source)
    shift = 0
    if partition:
        # Split an actual file across the last allocated stripe and a hole.
        cut = (source.index(HOLE) + 32768) // 8192 * 8192
        assert not any(source[cut:]) and thin and mode == "simple"
        base = base[:cut]
        shift = 2*U - cut
        mbr = bytearray(512)
        struct.pack_into("<B3xII", mbr, 450, 1, shift // 512, len(source) // 512)
        mbr[510:512] = b"\x55\xaa"
    if parity:
        base[:8192] = bytes(8192)
        if logged:
            base[8192:8704] = bytes(512)
            base[32768:35123] = bytes(2355)
        elif encoding != 3:
            for s in (1, 7, 8, 9, 10, 11):
                at = 32768 + 512*s
                base[at:at+512] = bytes(512)
    if mirror:
        chunks = [base] * n
    else:
        for i in range(0, len(base), STRIP * k):
            pieces = [base[j:j+STRIP] for j in range(i, i+k*STRIP, STRIP)]
            x, y = pieces[:2]
            if wide:
                # K=4 uses (9, 1, 8, 2) in the polynomial basis.
                z, w = pieces[2:]
                pieces.append(xor(xor(x, y), xor(z, w)))
                q = times_x(times_x(times_x(xor(x, z))))
                pieces.append(xor(xor(q, times_x(w)), xor(x, y)))
            elif parity:
                pieces.append(xor(x, y))
            if parity == 2 and not wide:
                pieces.append(xor(x, times_x(y)))
            for j, piece in enumerate(pieces):
                chunks[(i // STRIP + j) % n] += piece
    for i, image in enumerate(images):
        with sparse_file(image, 5*U + 2*start) as f:
            def write(pos, data):
                f.seek(start + pos)
                f.write(data)
            if block:
                f.write(gpt(block))
            h = header(b"SPACEDB ", 2 if i % 2 else 3, POOL)
            h[16:32] = bytes(16)
            h[32:48] = POOL.bytes
            h[48:64] = drives[i].bytes
            h[65] = 1
            write(0, seal(h))
            write(4096, database(POOL, records if i % 2 else records[::-1], 10, i == 1))
            if partition and not i:
                write(DATA, mbr)
            write(DATA + shift // 2, chunks[i])
            if mirror and i < 2:
                drt = bytearray(b"SPACEDRT" + bytes(16))
                struct.pack_into("<I", drt, 20, zlib.crc32(drt))
                write(DATA + U, drt)
                write(DATA + 2*U - 8192, drt)
            if parity and i < 2:
                write(DATA + U, journal(source, wide) if logged else cache(source, modern, encoding))
            if modern:
                holders = record(7, 1, num(1) + num(9) + num(n) + b"".join(g.bytes for g in drives))
                stale = record(5, 5, num(2) + num(5) + num(0) + num(0) +
                               num(1 if mirror else 0) + num(0) + bytes([0, 1]))
                write(DATA + 2*U, database(USER, [holders, stale], 5))
                write(DATA + 2*U + (4 << 20), database(AUX, [holders], 4))
                if i == 0:
                    write(DATA, bytes(len(chunks[i])))
    return images


def run(cli, root, fat):
    def invoke(disks, *args):
        cmd = [cli, *(arg for d in disks for arg in ("-f", d)), *args]
        result = subprocess.run(cmd, capture_output=True, timeout=60)
        assert b"Sanitizer" not in result.stderr and b"runtime error:" not in result.stderr, result
        return result

    passed = 0

    def check(disks, good=True, device=DEV, filename="test.bin", expected=PAYLOAD):
        nonlocal passed
        dest = root / f"out-{passed}"
        dest.mkdir()
        result = invoke(disks, f"--extract=({device})/{filename}", "-o", dest)
        if good:
            assert result.returncode == 0, (disks, result.stdout, result.stderr)
            found, = dest.iterdir()
            assert hashlib.sha256(found.read_bytes()).digest() == hashlib.sha256(expected).digest()
        else:
            assert result.returncode == 1 and result.stderr.strip() and not list(dest.iterdir()), (disks, result)
        passed += 1

    def flip(disk, pos):
        with disk.open("r+b") as f:
            f.seek(pos)
            b = f.read(1)
            f.seek(pos)
            f.write(bytes([b[0] ^ 1]))

    def pool(mode, **options):
        folder = root / str(passed)
        folder.mkdir()
        return build(folder, fat, mode, **options)

    disks = pool("simple", thin=True, block=4096)
    listing = invoke(disks, "--list")
    assert listing.returncode == 0 and DEV.encode() in listing.stdout, (listing.stdout, listing.stderr)
    listing = invoke(disks, f"--list=({DEV})/")
    assert listing.returncode == 0 and b"test.bin" in listing.stdout.lower(), (listing.stdout, listing.stderr)
    check(disks[::-1])
    check(disks[:1], False)
    check(disks + disks[:1], False)
    flip(disks[0], 8192)
    check(disks, False)
    disks = pool("simple", thin=True, partition=True)
    assert (DEV + ",msdos1").encode() in invoke(disks, "--list").stdout
    check(disks, device=DEV + ",msdos1")
    check(disks, device=DEV + ",msdos1", filename="hole.bin", expected=HOLE)
    for versions in ((13, 5, 9, 5), (14, 7, 11, 6), (15, 8, 13, 5), (16, 7, 15, 6), (16, 8, 16, 6)):
        check(pool("simple", versions=versions))
    check(pool("simple", sector=12))
    for fault in ("overlap", "bounds", "gap", "column"):
        check(pool("simple", broken=fault, thin=fault == "column"), False)
    for tier in (4, 5):
        check(pool("cache", tier=tier))
    disks = pool("three")
    check(disks)
    check(disks[1:2])
    check(disks[2:], False)  # No copy of the auxiliary dirty-region table.
    flip(disks[2], DATA)
    check(disks, False)  # A two-to-one majority cannot decide freshness.
    disks = pool("mirror", block=512)
    check(disks)
    check(disks[:1])
    flip(disks[1], (1 << 20) + DATA)
    check(disks, False)
    flip(disks[1], (1 << 20) + DATA)
    for d in disks:
        flip(d, (1 << 20) + DATA + U + 16)
    check(disks, False)
    disks = pool("mirror")
    # A member with an older pool database cannot contribute stale data.
    flip(disks[1], DATA)
    with disks[1].open("r+b") as f:
        f.seek(4096)
        h = bytearray(f.read(512))
        struct.pack_into(">QQ", h, 56, 9, 10)
        h[12:16] = bytes(4)
        f.seek(4096)
        f.write(seal(h))
    check(disks)
    disks = pool("mirror", modern=True)
    check(disks)
    check(disks[:1], False)
    flip(disks[0], DATA + 2*U + 12)
    check(disks, False)
    disks = pool("mirror")
    flip(disks[1], 4096 + 512 + 16 + 4)  # same commit, different record
    check(disks, False)
    flip(disks[1], 4096 + 512 + 16 + 4)
    flip(disks[0], 4096 + 512)
    check(disks)
    # The sole newest header is intact but its slots are damaged.
    with disks[0].open("r+b") as f:
        f.seek(4096)
        h = bytearray(f.read(512))
        struct.pack_into(">QQ", h, 56, 11, 11)
        h[12:16] = bytes(4)
        f.seek(4096)
        f.write(seal(h))
    check(disks, False)
    for enc in (1, 2, 3):
        disks = pool("cache", encoding=enc)
        check(disks)
        for missing in disks:
            check([d for d in disks if d != missing])
        flip(disks[2], DATA + 123)
        check(disks, False)
    disks = pool("cache", modern=True)
    check(disks)
    for d in disks[:2]:
        flip(d, DATA + U + 4096 + 36)
    check(disks, False)
    disks = pool("journal")
    check(disks)
    check(disks[1:])
    for d in disks[:2]:
        flip(d, DATA + U + 4096 + 40)
    check(disks, False)
    disks = pool("dual")
    check(disks)
    for pair in itertools.combinations(disks, 2):
        check(pair, good=disks[0] in pair or disks[1] in pair)
    flip(disks[3], DATA + 55)
    check(disks, False)
    disks = pool("wide")
    check(disks)
    for pair in itertools.combinations(disks, 2):
        check([d for d in disks if d not in pair], good=pair != tuple(disks[:2]))
    print(f"PASS {passed} extraction cases, enumeration and listing. SHA-256 {hashlib.sha256(PAYLOAD).hexdigest()}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fat", required=True, type=Path)
    parser.add_argument("--prepare", action="store_true")
    parser.add_argument("--cli", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        if args.prepare:
            src = work / "test.bin"
            src.write_bytes(PAYLOAD)
            with args.fat.open("xb") as stream:
                stream.truncate(1440 * 1024)
            subprocess.run(["mkfs.fat", "-F", "12", args.fat], check=True)
            hole = work / "hole.bin"
            hole.write_bytes(HOLE)
            subprocess.run(["mcopy", "-i", args.fat, src, hole, "::"], check=True)
        if args.cli:
            run(args.cli.resolve(), work, args.fat.read_bytes())
