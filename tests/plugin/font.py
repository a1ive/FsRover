# SPDX-License-Identifier: GPL-3.0-or-later
"""Release x64, Python fonttools and Pillow. Keep system fonts and renders local."""
import argparse
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile

from fontTools.ttLib import TTCollection, TTFont
from PIL import Image
from run import BUILD, ROOT, compile_host

OUT = ROOT / "build/p8"
SYSTEM = Path(os.environ["WINDIR"]) / "Fonts"


def add(tar, name, data):
    entry = tarfile.TarInfo(name)
    entry.size = len(data)
    tar.addfile(entry, io.BytesIO(data))


def fixtures(otf):
    fonts = {}
    sources = [(SYSTEM / name) for name in ("arial.ttf", "wingding.ttf", "msyh.ttc",
               "mingliub.ttc", "NotoSansSC-VF.ttf", "seguiemj.ttf") if (SYSTEM / name).exists()]
    if otf:
        sources.append(otf)
    with tarfile.open(OUT / "fonts.tar", "w") as tar, (OUT / "cases.txt").open("w") as cases:
        for source in sources:
            data = source.read_bytes()
            name = source.name
            if source == otf:
                name = "cff.otf"
                assert "CFF " in TTFont(otf)
            collection = TTCollection(source).fonts if data.startswith(b"ttcf") else [TTFont(source)]
            add(tar, name, data)
            fonts[name] = collection
            print(name, len(data), hashlib.sha256(data).hexdigest(), flush=True)
        if otf:
            otc = TTCollection()
            otc.fonts = [TTFont(otf), TTFont(SYSTEM / "arial.ttf")]
            out = io.BytesIO()
            otc.save(out)
            add(tar, "mixed.otc", out.getvalue())
            fonts["mixed.otc"] = otc.fonts
        for name, collection in fonts.items():
            counts = [f["maxp"].numGlyphs for f in collection]
            pages = len(counts) + sum((n + 127) // 128 for n in counts)
            print(name, "(img0)/" + name, pages, len(counts), file=cases)
        inner = io.BytesIO()
        with tarfile.open(fileobj=inner, mode="w") as archive:
            add(archive, "arial.ttf", (SYSTEM / "arial.ttf").read_bytes())
        add(tar, "inner.tar", inner.getvalue())
        print("nested (loop0)/arial.ttf", 1 + (fonts["arial.ttf"][0]["maxp"].numGlyphs + 127) // 128, 1, file=cases)
        for name, data, status in [("wrong.ttf", b"wrong" * 8, -3), ("bad.otf", b"OTTO" + bytes(100), -10),
                                   ("many.ttc", b"ttcf" + bytes(7) + b"A", -8), ("short.ttf", b"abc", -10)]:
            add(tar, name, data)
            print(name, "(img0)/" + name, status, 0, file=cases)
        print("absent (loop999)/test.ttf -7 0", file=cases)
        # One byte above the file limit, constructed incrementally.
        entry = tarfile.TarInfo("over.ttf")
        entry.size = (128 << 20) + 1
        with (OUT / "limit.bin").open("w+b") as large:
            large.truncate(entry.size)
            tar.addfile(entry, large)
        print("over (img0)/over.ttf -8 0", file=cases)
    return fonts


def image(name, page):
    data = (OUT / f"{name}-{page}.bgra").read_bytes()
    im = Image.frombytes("RGBA", (864, 648), data, "raw", "BGRA")
    assert im.getextrema()[3] == (255, 255)
    im.save(OUT / f"{name}-{page}.png")
    return im.convert("L")


# Read the decimal and hexadecimal digits from the rendered 5x7 cell labels.
def digits(im, x, y, n):
    patterns = ("3e5149453e", "00427f4000", "6251494946", "2241494936", "1814127f10",
                "2745454539", "3c4a494930", "0171090503", "3649494936", "064949291e",
                "7e0909097e", "7f49494936", "3e41414122", "7f4141221c", "7f49494941", "7f09090901")
    result = ""
    for i in range(n):
        cols = bytes(sum(((im.getpixel((x + 6*i + dx, y + dy)) < 160) != (y < 56)) << dy for dy in range(7))
                     for dx in range(5))
        result += "0123456789ABCDEF"[patterns.index(cols.hex())]
    return result


def verify(fonts):
    for name, collection in fonts.items():
        for i in {0, len(collection) - 1}:
            im = image(name, i)
            assert im.crop((95, 60, 840, 630)).getextrema()[0] < 80
            count = str(collection[i]["maxp"].numGlyphs)
            fmt = "CFF" if "CFF " in collection[i] else "TRUETYPE"
            prefix = f"FACE {i+1}/{len(collection)}   {fmt}   "
            assert digits(im, 20 + len(prefix) * 6, 36, len(count)) == count
        grid = image(name, len(collection))
        font = collection[0]
        mapping = {}
        for code, glyph in sorted((font.getBestCmap() or {}).items()):
            mapping.setdefault(font.getGlyphID(glyph), code)
        for gid in range(min(font["maxp"].numGlyphs, 128)):
            x, y = 19 + gid % 16 * 52, 68 + gid // 16 * 70
            assert digits(grid, x + 6, y + 57, len(str(gid))) == str(gid)
            if gid in mapping and gid:
                value = f"{mapping[gid]:04X}"
                assert digits(grid, x + 12, y + 46, len(value)) == value, (name, gid, value)
        print("PASS", name, "FontTools glyph counts and first grid", flush=True)
    for index in (0, 1):
        assert image("nested", index).tobytes() == image("arial.ttf", index).tobytes()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--otf", type=Path, help="local OpenType font with CFF outlines")
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    fonts = fixtures(args.otf)
    if not args.skip_build:
        compile_host("font_host", OUT, bitmap=True)
    subprocess.run([OUT / "font_host.exe", BUILD / "plugins", OUT / "fonts.tar"],
                   cwd=OUT, check=True, timeout=120)
    verify(fonts)
