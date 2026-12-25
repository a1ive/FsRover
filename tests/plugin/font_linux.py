#!/usr/bin/env python3
"""Exercise the GTK backend and bundled isolated viewer without a display."""
import io
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


def add(archive, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    archive.addfile(info, io.BytesIO(data))


def main():
    font = Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")
    if not font.is_file():
        print("Install fonts-dejavu-core to test the bundled Font Viewer")
        return 77
    data = font.read_bytes()
    # Read numGlyphs from the trusted test font's maxp table independently.
    tables = struct.unpack_from(">H", data, 4)[0]
    offset = next(start for tag, _, start, _ in struct.iter_unpack(">4sIII", data[12:12 + tables * 16])
                  if tag == b"maxp")
    count = 1 + (struct.unpack_from(">H", data, offset + 4)[0] + 127) // 128
    inner = io.BytesIO()
    with tarfile.open(fileobj=inner, mode="w") as archive:
        add(archive, "sample.ttf", data)
        add(archive, "renamed.bin", data)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        with tarfile.open(path / "fonts.tar", "w") as archive:
            add(archive, "sample.ttf", data)
            add(archive, "no_extension", data)
            add(archive, "other.bin", b"not a font")
            add(archive, "short", data[:3])
            add(archive, "inner.tar", inner.getvalue())
            add(archive, "bad.otf", b"OTTO" + bytes(100))
            add(archive, "many.ttc", b"ttcf" + bytes(7) + b"A")
        (path / "cases.txt").write_text(
            f"sample (img0)/sample.ttf {count} 1\n"
            f"nested (loop0)/sample.ttf {count} 1\n"
            f"bare (img0)/no_extension {count} 1\n"
            f"renamed (loop0)/renamed.bin {count} 1\n"
            "other (img0)/other.bin -3 0\nshort (img0)/short -3 0\n"
            "bad (img0)/bad.otf -10 0\nmany (img0)/many.ttc -8 0\n"
            "absent (loop999)/sample.ttf -7 0\n", encoding="ascii")
        subprocess.run([sys.argv[1], path / "fonts.tar", path / "cases.txt"], check=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
