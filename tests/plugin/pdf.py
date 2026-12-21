# SPDX-License-Identifier: GPL-3.0-or-later
"""Windows x64 PDF provider tests. See README.md for the visible desktop check."""
import argparse
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import threading
import time
from pypdf import PdfReader, PdfWriter
from reportlab.pdfgen.canvas import Canvas

from run import BUILD, ROOT, compile_host, run
from p4 import run as probe

OUT = ROOT / "build/p43"
LIMIT = 16 * 1024 * 1024


def samples():
    # The oversized page has a large media box, not a huge decoded bitmap.
    buf = io.BytesIO()
    page = Canvas(buf, pagesize=(600, 600), invariant=True)
    for n, (name, color) in enumerate([
        ("Harbour", "#1446a0"), ("Compass", "#af4626"),
        ("Prism", "#006456"), ("Atlas", "#5d3689")], 1):
        if n == 4:
            page.setPageSize((14400, 14400))
            page.scale(24, 24)
        page.setFillColor(color)
        page.rect(30, 30, 540, 540, fill=1, stroke=0)
        page.setFillColor("white")
        page.setFont("Helvetica-Bold", 42)
        page.drawString(75, 462, f"{n:02d}   {name}")
        page.setFont("Helvetica", 22)
        page.drawString(75, 395, f"FsRover   /   {name}   /   page {n}")
        page.setFillColor("#ffbe33")
        page.rect(75, 125, 215, 195, fill=1, stroke=0)
        page.setFillColor("#00b9ea")
        if n == 3:
            page.setFillAlpha(.5)
        page.circle(320, 191, 106, fill=1, stroke=0)
        page.showPage()
    page.save()
    book = PdfWriter(clone_from=PdfReader(buf))
    book.pages[1].rotate(90)
    # Separate files prevent fit-to-width from shrinking all other pages.
    atlas = PdfWriter()
    atlas.add_page(book.pages[3])
    atlas.write(OUT / "atlas.pdf")
    del book.pages[3]
    book.write(OUT / "pages.pdf")
    book.encrypt("rover")
    book.write(OUT / "locked.pdf")
    assert PdfReader(OUT / "locked.pdf").is_encrypted
    (OUT / "broken.pdf").write_bytes(b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog")
    (OUT / "wrong.pdf").write_bytes(b"renamed text, no PDF header")
    probe.pdf(OUT / "small.pdf", 1)
    probe.pdf(OUT / "over.pdf", 16)
    # P4.0's 16 MiB case counted only padding. Trim its last stream and
    # relocate xref so this document is exactly the supported maximum.
    data = (OUT / "over.pdf").read_bytes()
    extra = len(data) - LIMIT
    start = data.index(b"xref\n")
    end = data.index(b"\nendstream", data.index(b"8 0 obj"))
    data = (data[:end-extra] + data[end:]).replace(b"/Length 16777216", b"/Length %d" % (LIMIT-extra))
    data = data.replace(b"startxref\n%d" % start, b"startxref\n%d" % (start-extra))
    assert len(data) == LIMIT and len(PdfReader(io.BytesIO(data), strict=True).pages) == 2
    (OUT / "limit.pdf").write_bytes(data)
    with tarfile.open(OUT / "pdf.tar", "w") as archive:
        for name in ("pages", "atlas", "locked", "broken", "wrong", "small", "over", "limit"):
            archive.add(OUT / f"{name}.pdf", f"{name}.pdf")
        archive.add(OUT / "pages.pdf", "alias.bin")
    with tarfile.open(OUT / "other.tar", "w") as archive:
        archive.add(OUT / "small.pdf", "pages.pdf")
    if shutil.which("pdftoppm"):
        for name, prefix in [("pages", "reference"), ("atlas", "atlas-reference")]:
            run("pdftoppm", "-scale-to", "600", "-png", name + ".pdf", prefix, cwd=OUT)


def trial(folder, name, abort=False, remove=False):
    folder.mkdir()
    log = folder / "trace.log"
    with log.open("wb") as stream:
        proc = subprocess.Popen([OUT / "pdf_host.exe", BUILD / "plugins", OUT / "pdf.tar", name],
                                cwd=folder, stdout=stream, stderr=stream, env=probe.probe_env(folder))
    peaks, totals = {}, []
    stop = threading.Event()
    monitor = threading.Thread(target=probe.monitor, args=(proc.pid, stop, peaks, totals))
    monitor.start()
    try:
        hwnd = probe.start(proc, log)
        first = probe.wait_frame(proc, hwnd, folder, "first", 1, 20)
        turns = []
        for i, page in enumerate([2, 1, 2, 1]):
            time.sleep(.35)
            probe.user.PostMessageW(hwnd, 0x8000, page == 2, 0)
            turns.append(probe.wait_frame(proc, hwnd, folder, f"turn{i}", page, 5))
        if abort:
            proc.kill()
        else:
            probe.user.PostMessageW(hwnd, 0x8014 if remove else 0x10, 0, 0)
        code = proc.wait(25)
        assert not code or abort
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        stop.set()
        monitor.join()
        (folder / "memory.json").write_text(json.dumps(peaks, indent=2))
    rows = [line.split() for line in log.read_text().splitlines()]
    times = {r[1]: float(r[0]) for r in rows}
    guid = next(r[2] for r in rows if r[1] == "profile")
    assert re.fullmatch("[0-9a-f-]{36}", guid)
    profile = Path(os.environ["LOCALAPPDATA"]) / "FsRover-WebView2" / guid
    counts = [(float(r[0]), int(r[2])) for r in rows if r[1] == "source"]
    residue = probe.scan(folder, peaks, profile)
    size = (OUT / f"{name}.pdf").stat().st_size
    result = dict(name=folder.name, size=size, crash=abort, first_at=first,
                  cold_ms=round((first - times["start"]) * 1000, 1),
                  nav_ms=round((first - times["navigate"]) * 1000, 1),
                  open_ms=round((first - times["open"]) * 1000, 1),
                  first_bytes=max(n for t, n in counts if t <= first),
                  total_bytes=counts[-1][1], private_peak=max(totals), residue=residue,
                  requests=[r[2:] for r in rows if r[1] == "request"],
                  turns_ms=[round((end - float(r[0])) * 1000, 1) for end, r in
                            zip(turns, (r for r in rows if r[1] == "turn"), strict=True)])
    (folder / "result.json").write_text(json.dumps(result, indent=2))
    print(result, flush=True)
    assert any(r["kind"] == "browser" for r in peaks.values()) and not residue["live"]
    assert not residue["hits"] and not residue["unreadable"]
    assert any(row[1] == "document.pdf" for row in result["requests"])
    if not abort:
        assert not profile.exists() and "closed" in times
        assert ("removed" in times) == remove
    return result, profile


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--desktop", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()
    OUT.mkdir(exist_ok=True)
    samples()
    if not args.skip_build:
        compile_host("pdf_host", OUT, web=True)
    run(OUT / "pdf_host.exe", BUILD / "plugins", OUT / "pdf.tar", cwd=OUT)
    if args.desktop:
        evidence = OUT / time.strftime("%Y%m%d-%H%M%S")
        evidence.mkdir()
        _, stale = trial(evidence / "limit-abort", "limit", True)
        results = [trial(evidence / f"{name}-{i}", name, remove=(i == 2))[0]
                   for name in ("small", "limit") for i in range(3)]
        assert not stale.exists()
        probe.summarize(results)
