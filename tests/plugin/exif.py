"""Run in an x64 developer prompt after the Release build. See README.md."""
from fractions import Fraction
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tarfile
import urllib.request
import zlib

import exifread
from run import BUILD, ROOT, compile_host

OUT = ROOT / "build/p3-exif"
EXIF = "ianare/exif-samples/5332a9cf0220e9c6c93f88a187daa90808051e10"
PILLOW = "python-pillow/Pillow/3c41c095064200a02672d89cc5ff629eaf4b0d4f/Tests/images"
FILES = {
    f"{PILLOW}/exif.png": "eb58fc260f08b8c95857128316f72ec8008ca8b2d3901aa23eba7196ae716258",
    f"{PILLOW}/hopper_orientation_6.webp": "a3c459c87897317667a914d6d07ac57482258ef9baf9adf7bae17a411c65fd3c",
    f"{EXIF}/jpg/Canon_40D.jpg": "6bfdabd4fc33d112283c147acccc574e770bbe6fbdbc3d4da968ba7b606ecc2f",
    f"{EXIF}/jpg/gps/DSCN0010.jpg": "17307b1207eb6487d7908e9d154890b46e3d2e0192369cfd3f4c33d5a5af4035",
    f"{EXIF}/tiff/Arbitro.tiff": "26f4b11c45ad3e56a530d03967ff4627892b3264183b85fefba194ff1fe3e08e",
}


def real_inputs():
    samples = OUT / "samples"
    samples.mkdir(exist_ok=True)
    for key, digest in FILES.items():
        file = samples / Path(key).name
        if file.exists():
            data = file.read_bytes()
        else:
            url = f"https://raw.githubusercontent.com/{key}"
            with urllib.request.urlopen(url, timeout=30) as response:
                data = response.read(2**20)
        assert hashlib.sha256(data).hexdigest() == digest, key
        if not file.exists():
            file.write_bytes(data)
        yield file.name, data


def item(tag, kind, count, value):
    return struct.pack("<HHII", tag, kind, count, value)


def tiff(*entries, tail=b"", next_ifd=0):
    return (b"II*\0" + struct.pack("<IH", 8, len(entries)) + b"".join(entries)
            + struct.pack("<I", next_ifd) + tail)


def segment(kind, payload):
    return bytes([255, kind]) + struct.pack(">H", 2 + len(payload)) + payload


def png_chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def riff_chunk(kind, data):
    return kind + struct.pack("<I", len(data)) + data + bytes(len(data) % 2)


def webp(data):
    return b"RIFF" + struct.pack("<I", 4 + len(data)) + b"WEBP" + data


def fixtures():
    # Synthetic container envelopes, independent of any image decoder.
    meta = tiff(item(0x112, 3, 1, 6), item(0x10F, 2, 6, 38), tail=b"Rover\0")
    exif = b"Exif\0\0" + meta
    jpeg = b"\xff\xd8" + segment(225, b"http://ns.adobe.com/xap/1.0/\0")
    png = b"\x89PNG\r\n\x1a\n" + png_chunk(b"IDAT", bytes(100000))
    odd = riff_chunk(b"XMP ", b"odd")
    signed = tiff(item(0x9204, 10, 1, 26), tail=struct.pack("<ii", -2, 3))
    chain = b"II*\0\x08\0\0\0" + b"".join(struct.pack("<HI", 0, 14 + i*6) for i in range(10))
    good = {
        "xmp.jpg": jpeg + segment(225, exif) + b"\xff\xd9",
        "late.png": png + png_chunk(b"eXIf", meta) + png_chunk(b"IEND", b""),
        "odd.webp": webp(odd + riff_chunk(b"EXIF", meta)),
        "prefix.webp": webp(riff_chunk(b"EXIF", exif)),
        "renamed.bin": meta,
        "signed.tif": signed,
        "denom.tif": tiff(item(0x829A, 5, 1, 26), tail=struct.pack("<II", 1, 0)),
        "bytes.tif": tiff(item(0x927C, 7, 500, 26), tail=b"\xaa"*500),
        "ascii.tif": tiff(item(0x110, 2, 3, 0xFEFF)),
        "sub.tif": tiff(item(0x14A, 13, 1, 26), tail=tiff(item(0x112, 3, 1, 6))[8:]),
    }
    corrupt = {
        "eof.jpg": jpeg + b"\xff\xe1\x01\x00Exif",
        "escape.jpg": jpeg + segment(225, exif[:-6]) + b"Rover\0",
        "escape.png": png + png_chunk(b"eXIf", meta[:-6]) + bytes(24),
        "escape.webp": webp(riff_chunk(b"EXIF", meta[:-6]) + odd),
        "riff.webp": webp(odd + riff_chunk(b"EXIF", meta))[:-2],
        "cycle.tif": tiff(item(0x8769, 4, 1, 8)),
        "next.tif": tiff(next_ifd=8),
        "short.tif": meta[:16],
        "offset.tif": tiff(item(0x110, 2, 5, 0xFFFFFFFE)),
        "type.tif": tiff(item(0x110, 14, 1, 0)),
        "overflow.tif": tiff(item(0x920A, 5, 0xFFFFFFFF, 26)),
        "thumb.tif": tiff(item(0x201, 4, 1, 38), item(0x202, 4, 1, 512)),
    }
    limit = {"deep.tiff": chain, "count.tiff": meta[:8]+b"\xff\xff",
             "chunks.webp": webp(odd*4097)}
    empty = {"none.jpg": jpeg + b"\xff\xd9", "none.webp": webp(odd),
             "none.png": png + png_chunk(b"IEND", b""), "empty.tif": tiff(),
             "big.tif": b"II+\0" + bytes(12), "other.jpg": b"not a picture"}
    for status, cases in [(0, good), (-10, corrupt), (-8, limit), (-3, empty)]:
        for name, data in cases.items():
            yield name, (data, status)


def unpack(records):
    fields, tables = {}, {}
    for record in records:
        if record["kind"] == "field":
            fields[record["label"]] = record["values"][0]["value"]
        if record["kind"] == "table":
            rows = tables[record["label"]] = {}
        if record["kind"] == "row":
            values = record["values"]
            rows[int(values[0]["value"], 16)] = values
    return fields, tables


def check_reference(name, data, fields, tables):
    tags = exifread.process_file(io.BytesIO(data), details=False)
    if name.endswith(".png"):
        base = data.index(b"eXIf") + 4
    elif name.endswith(".tiff"):
        base = 0
    else:
        base = data.index(b"Exif\0\0") + 6
    assert fields["TIFF header"] == {"offset": str(base), "length": "8"}
    groups = {"Image": "IFD0", "EXIF": "Exif", "GPS": "GPS", "Thumbnail": "IFD1",
              "Interoperability": "Interoperability"}
    checked = 0
    for label, tag in tags.items():
        if not hasattr(tag, "tag"):
            continue
        group = groups[label.split()[0]]
        row = tables[group][tag.tag]
        assert row[5]["value"] == {"offset": str(base + tag.field_offset),
                                  "length": str(tag.field_length)}, (label, row[5], tag)
        val = row[4]["value"]
        if tag.field_type == 2 and tag.tag in (271, 272, 306, 0x9003, 0x9004):
            assert val == tag.values
        if tag.field_type in (3, 4, 9) and len(tag.values) == 1:
            assert int(val) == tag.values[0]
        if tag.field_type in (5, 10) and len(tag.values) <= 8:
            for part, ratio in zip(val.split(), tag.values, strict=True):
                assert Fraction(part) == Fraction(ratio.num, ratio.den)
        checked += 1
    if name.endswith((".png", ".webp")):
        assert checked == 1 and fields["Orientation"] == ("1" if name.endswith(".png") else "6")
    else:
        assert checked >= 10
    if name.endswith(".jpg"):
        assert fields["Model"] == str(tags["Image Model"])
        assert fields["DateTimeOriginal"] == str(tags["EXIF DateTimeOriginal"])
    if name == "Canon_40D.jpg":
        assert fields["JPEG data"] == {"offset": "1120", "length": "1378"}
    if name == "DSCN0010.jpg":
        for axis in ("Latitude", "Longitude"):
            d, m, s = map(float, tags["GPS GPS" + axis].values)
            assert abs(fields[axis+" (deg)"] - (d + m/60 + s/3600)) < 1e-10
    print(f"  {checked} tag ranges checked against ExifRead {exifread.__version__}")


def main():
    OUT.mkdir(exist_ok=True)
    compile_host("exif_host", OUT)
    real = dict(real_inputs())
    samples = {name: (data, 0) for name, data in real.items()}
    samples.update(fixtures())
    archive = OUT / "exif.tar"
    with tarfile.open(archive, "w") as tar:
        for name, (data, _) in samples.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
    cmd = [OUT / "exif_host.exe", BUILD / "plugins", archive, *samples]
    lines = subprocess.check_output(cmd, cwd=OUT, timeout=90).decode("utf8").splitlines()
    print("PASS short reads, unknown size, cancellation, IO, removal, report quota")
    results = {}
    for (name, (data, expected)), line in zip(samples.items(), lines, strict=True):
        status, reads, output = line.split(" ", 2)
        assert int(status) == expected, (name, status, expected)
        records = json.loads(output)["records"]
        assert bool(records) == (expected == 0)
        fields, tables = unpack(records)
        if name in real:
            assert all(v["severity"] == "normal" for r in records for v in r["values"])
            check_reference(name, data, fields, tables)
        elif name in ("xmp.jpg", "late.png", "odd.webp", "prefix.webp", "renamed.bin"):
            base = data.index(b"II*\0")
            for tag, offset, size, value in ((274, 18, 2, "6"), (271, 38, 6, "Rover")):
                row = tables["IFD0"][tag]
                assert row[4]["value"] == value and row[4]["severity"] == "normal"
                assert row[5]["value"] == {"offset": str(base + offset), "length": str(size)}
            assert int(reads) <= 5
        elif name in ("denom.tif", "bytes.tif", "ascii.tif"):
            row = next(iter(tables["IFD0"].values()))
            if name == "bytes.tif":
                assert row[4]["severity"] == "normal" and "preview" in row[2]["value"]
                assert row[4]["value"] == "AA"*256 and row[5]["value"]["length"] == "500"
            else:
                assert row[4]["severity"] == "warning"
        elif name == "signed.tif":
            assert tables["IFD0"][0x9204][4]["value"] == "-2/3"
        elif name == "sub.tif":
            assert tables["SubIFD"][274][4]["value"] == "6"
        results[name] = dict(status=expected, sha256=hashlib.sha256(data).hexdigest(),
                             reads=int(reads), records=records)
        print("PASS", name, status, "reads", reads)
    (OUT / "reports.json").write_text(json.dumps(results, indent=2), encoding="utf8")
    print("PASS", len(samples), "archive members")


if __name__ == "__main__":
    main()
