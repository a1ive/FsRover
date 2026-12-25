# SPDX-License-Identifier: GPL-3.0-or-later
"""Release EPUB plugin tests. Keep generated books, fonts and renders local."""
import argparse
import io
import os
import random
import tarfile
import warnings
import zipfile
from urllib.parse import unquote
from xml.etree import ElementTree
from pathlib import Path

import pymupdf
from PIL import Image, ImageDraw

from run import BUILD, ROOT, compile_host, run

OUT = ROOT / "build/p44"
CONTAINER = b"""<container xmlns="urn:oasis:names:tc:opendocument:xmlns:container" version="1.0">
<rootfiles><rootfile full-path="OPS/pkg/main.opf" media-type="application/oebps-package+xml"/></rootfiles></container>"""
OPF = """<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="id">
<metadata xmlns:dc="http://purl.org/dc/elements/1.1/">
<dc:title>Harbour &amp; Light</dc:title><dc:identifier id="id">urn:test:44</dc:identifier>
<dc:language>zh</dc:language></metadata>
<manifest>
<item id="two" href="../text/a.xhtml" media-type="application/xhtml+xml"/>
<item id="one" href="../text/z.xhtml" media-type="application/xhtml+xml"/>
<item id="three" href="../text/end%20page.xhtml" media-type="application/xhtml+xml"/>
<item id="toc" href="../nav.xhtml" properties="nav" media-type="application/xhtml+xml"/>
<item id="image" href="../art/sun.png" media-type="image/png"/>
<item id="style" href="../styles/main.css" media-type="text/css"/>
<item id="type" href="../fonts/face.ttf" media-type="font/ttf"/>
</manifest><spine><itemref idref="one"/><itemref idref="two"/><itemref idref="three"/></spine>
</package>"""
CSS = b"""@font-face {font-family:Harbour; src:url('../fonts/face.ttf')}
h1 {color:#055575;font-size:26px} p {line-height:1.6} .sample {font:24px Harbour}
body {margin:22px; background:#fffefa}"""
NAV = """<nav epub:type="toc"><ol>
<li><a href="text/z.xhtml">Morning 晨光</a></li>
<li><a href="text/a.xhtml#pier">The <span>Pier</span></a></li>
<li><a href="text/end%20page.xhtml">Night</a></li></ol></nav>"""


def page(body):
    return ("""<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops">
<head><title>Light</title><link rel="stylesheet" href="../styles/main.css"/></head>
<body>""" + body + "</body></html>").encode()


def book(entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("mimetype", "application/epub+zip")
        for path, data in entries.items():
            z.writestr(path, data, zipfile.ZIP_DEFLATED)
    return out.getvalue()


def fixtures(real):
    image = Image.new("RGB", (240, 92), "#c5e8ec")
    draw = ImageDraw.Draw(image)
    draw.ellipse((90, 15, 150, 75), fill="#fc9738")
    draw.rectangle((0, 62, 240, 92), fill="#055575")
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    body = """<h1>Morning 晨光</h1><p class="sample">Harbour 012345</p>
<img alt="Sun" src="../art/sun.png"/><p><a id="jump" href="./a.xhtml#pier">To the pier</a></p>"""
    data = {"META-INF/container.xml": CONTAINER, "OPS/pkg/main.opf": OPF,
            "OPS/text/a.xhtml": page('<h1 id="pier">The Pier</h1><p>Second chapter</p>'),
            "OPS/text/z.xhtml": page(body + "<p>Seagulls and waves</p>" * 70 + "<p>Low tide</p>"),
            "OPS/text/end page.xhtml": page("<h1>Night</h1>"),
            "OPS/nav.xhtml": page(NAV), "OPS/styles/main.css": CSS,
            "OPS/fonts/face.ttf": (Path(os.environ["WINDIR"]) / "Fonts/consola.ttf").read_bytes(),
            "OPS/art/sun.png": buf.getvalue(), "private.txt": b"UNLISTED"}
    original = book(data)
    (OUT / "harbour.epub").write_bytes(original)
    with tarfile.open(OUT / "books.tar", "w") as tar:
        def add(name, payload):
            e = tarfile.TarInfo(name + ".epub")
            e.size = len(payload)
            tar.addfile(e, io.BytesIO(payload))

        add("harbour", original)
        add("other", book(dict(data, **{"OPS/text/z.xhtml": page("<h1>OTHER</h1>")})))
        add("missing", book({"META-INF/container.xml": CONTAINER}))
        add("broken", original[:-35])
        add("escape", book({"../a": b"x"}))
        add("alias", book({"OPS//a": b"x"}))
        add("drm", book({"META-INF/encryption.xml": b"<encrypted/>"}))
        add("ratio", book({"large": bytes(1000000)}))
        add("count", book({str(n): b"" for n in range(4095)}))
        dup = io.BytesIO(original)
        with warnings.catch_warnings(), zipfile.ZipFile(dup, "a") as z:
            warnings.simplefilter("ignore", UserWarning)
            z.writestr("OPS/text/z.xhtml", "duplicate")
        add("duplicate", dup.getvalue())
        add("xxe", book({"META-INF/container.xml": b'<!DOCTYPE container [<!ENTITY a SYSTEM "file:///never">]>'
                         + CONTAINER.replace(b"<rootfiles>", b"<rootfiles>&a;")}))
        for name, replacement in [("traversal", "../../../bad.xhtml"), ("abs", "/OPS/text/z.xhtml")]:
            add(name, book({"META-INF/container.xml": CONTAINER,
                            "OPS/pkg/main.opf": OPF.replace("../text/a.xhtml", replacement)}))
        active = page("""<script>document.title='unsafe'</script><b>After script</b><a href="https://example.invalid/">remote</a>
<img src="//example.invalid/x"/><p onclick="alert(0)">Safe text</p>
<iframe src="file:///never"/><a href="javascript:alert(1)">Script</a>""")
        add("active", book(dict(data, **{"OPS/text/z.xhtml": active})))
        add("dtd", book(dict(data, **{"OPS/text/z.xhtml": b'<!DOCTYPE html SYSTEM "file:///never"><html/>'})))
        bad = bytearray(original)
        with zipfile.ZipFile(io.BytesIO(original)) as z:
            item = z.getinfo("OPS/text/z.xhtml")
            bad[item.header_offset + 30 + len(item.filename) + 3] ^= 127
        add("crc", bad)
        large = random.Random(44).randbytes(16384) * 832
        # Repeated input tests short fills and multiple output blocks per input.
        for name, value in [("big", large + large[:4 * 1024 * 1024]), ("total", large)]:
            raw = bytearray(book({"big": value} if name == "big" else {str(i): value for i in range(10)}))
            add(name, raw)
        extra = {f"OPS/art/{i}.png": large for i in range(2)}
        manifest = "".join(f'<item id="p{i}" href="../art/{i}.png" media-type="image/png"/>' for i in range(2))
        extra["OPS/pkg/main.opf"] = OPF.replace("</manifest>", manifest + "</manifest>")
        add("cache", book(data | extra))
        if real:
            add("moby", real.read_bytes())


def reference(real):
    with pymupdf.open(OUT / "harbour.epub") as doc:
        doc.layout(width=600, height=700, fontsize=14)
        assert doc.chapter_count == 3 and doc.metadata["title"] == "Harbour & Light"
        with zipfile.ZipFile(OUT / "harbour.epub") as bookfile:
            nav = ElementTree.fromstring(bookfile.read("OPS/nav.xhtml"))
            links = nav.findall(".//{*}a")
            assert ["".join(a.itertext()) for a in links] == ["Morning 晨光", "The Pier", "Night"]
            for i, a in enumerate(links):
                target = "OPS/" + unquote(a.attrib["href"])
                assert doc.resolve_link(target)[0] == doc.page_number_from_location((i, 0))
        for i, label in enumerate(("Morning", "The Pier", "Night")):
            p = doc.load_page((i, 0))
            text = p.get_text()
            print("MuPDF", i, text[:65].encode("utf8"), doc.chapter_page_count(i))
            assert label in text
            p.get_pixmap().save(OUT / f"reference-{i}.png")
            if not i:
                assert doc.chapter_page_count(i) > 1 and "晨光" in text and p.get_links()
                spans = [s for b in p.get_text("dict")["blocks"] if "lines" in b
                         for line in b["lines"] for s in line["spans"]]
                assert any("Consolas" in s["font"] for s in spans)
                assert any(s["color"] == 0x055575 for s in spans)
                assert any(b["type"] == 1 and b["width"] == 240 for b in p.get_text("dict")["blocks"])
                assert p.get_links()[0]["page"] == doc.chapter_page_count(0)
                print([(s["font"], hex(s["color"])) for s in spans[:6]], p.get_links())
        assert "Low tide" in doc.load_page((0, doc.chapter_page_count(0)-1)).get_text()
    if real:
        with pymupdf.open(real) as doc:
            print("MuPDF real spine", doc.chapter_count)
            for n in range(min(15, doc.chapter_count)):
                p = doc.load_page((n, 0))
                if "Ishmael" in p.get_text():
                    p.get_pixmap().save(OUT / "moby-reference.png")
                    assert n == 6 and doc.chapter_count == 144
                    print("Loomings", n + 1)
                    break
            else:
                raise AssertionError("missing chapter")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--real", type=Path, help="IDPF Moby-Dick sample")
    parser.add_argument("--desktop", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()
    OUT.mkdir(exist_ok=True)
    fixtures(args.real)
    reference(args.real)
    if not args.skip_build:
        compile_host("epub_host", OUT, web=True)
    run(OUT / "epub_host.exe", BUILD / "plugins", OUT / "books.tar",
        *(['desktop'] if args.desktop else []), *(['real'] if args.real else []), cwd=OUT)
