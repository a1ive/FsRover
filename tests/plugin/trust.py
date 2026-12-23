"""Build the native elevation probe and run the isolated token simulation."""
import hashlib
import os
import io
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile
import zipfile

from cert import fixtures as certificate_fixtures
from run import BUILD, ROOT, compile_host

OUT = ROOT / "build/plugin-trust"
OUT.mkdir(exist_ok=True)


def fixtures(base):
    exe = (BUILD / "FsRover.exe").read_bytes()
    for name in ("entropy", "pe", "exif", "cert", "pdf", "epub", "font"):
        package = base / "plugins" / name
        package.mkdir(parents=True)
        for file in (name + ".dll", "plugin.json"):
            data = (BUILD / "plugins" / name / file).read_bytes()
            assert hashlib.sha256(data).hexdigest().upper().encode() in exe
            (package / file).write_bytes(data)
    for case in ("image", "manifest", "extra", "foreign", "changed", "late"):
        package = base / case / ("other" if case == "foreign" else "entropy")
        shutil.copytree(base / "plugins/entropy", package)
    for file in ("image/entropy/entropy.dll", "manifest/entropy/plugin.json"):
        with (base / file).open("ab") as out:
            out.write(b" ")
    shutil.copyfile(base / "plugins/entropy/entropy.dll", base / "extra/entropy/private.dll")
    for name, file in (("cert", "cert.dll"), ("font", "font.dll"), ("pdf", "pdf.dll"), ("epub", "plugin.json")):
        package = base / ("changed-" + name) / name
        shutil.copytree(base / "plugins" / name, package)
        with (package / file).open("ab") as out:
            out.write(b" ")
    book = io.BytesIO()
    with zipfile.ZipFile(book, "w") as epub:
        epub.writestr("mimetype", "application/epub+zip")
        epub.writestr("META-INF/container.xml",
                      '<container xmlns="urn:oasis:names:tc:opendocument:xmlns:container">'
                      '<rootfiles><rootfile full-path="book.opf" media-type="application/oebps-package+xml"/>'
                      '</rootfiles></container>')
        epub.writestr("book.opf", '<package xmlns="http://www.idpf.org/2007/opf"><manifest>'
                      '<item id="p" href="page.xhtml" media-type="application/xhtml+xml"/>'
                      '</manifest><spine><itemref idref="p"/></spine></package>')
        epub.writestr("page.xhtml", '<html xmlns="http://www.w3.org/1999/xhtml"><body>Test</body></html>')
    with tarfile.open(base / "sample.tar", "w") as archive:
        archive.add(BUILD / "CliRover.exe", arcname="test.exe")
        archive.add(Path(os.environ["WINDIR"]) / "Fonts/arial.ttf", arcname="arial.ttf")
        data = struct.pack("<2sHIHHHIII", b"II", 42, 8, 1, 0x112, 3, 1, 6, 0)
        driver, signed, leaf, _ = certificate_fixtures()
        for name, content in (("test.sys", driver), ("test.p7b", signed), ("test.cer", leaf),
                              ("test.tif", data), ("test.pdf", b"%PDF-1.7\n"), ("test.epub", book.getvalue())):
            entry = tarfile.TarInfo(name)
            entry.size = len(content)
            archive.addfile(entry, io.BytesIO(content))


if __name__ == "__main__":
    compile_host("trust_host", OUT)
    simulation = OUT / "simulation"
    simulation.mkdir(exist_ok=True)
    compile_host("trust_host", simulation, replace_loader=True)
    base = Path(tempfile.mkdtemp(dir=OUT))
    fixtures(base)
    subprocess.run([simulation / "trust_host.exe", base], check=True, timeout=30)
    print("Real elevated probe (run from an administrator prompt):")
    print(f'& "{OUT / "trust_host.exe"}" "{base}"')
