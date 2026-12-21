# SPDX-License-Identifier: GPL-3.0-or-later
"""Windows x64 P4.0 only. No FsRover, mounted media, or existing documents."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
from statistics import median
import subprocess
import sys
import threading
import time
import winreg

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[2] / "build/p4"
sys.path.insert(0, str(OUT / "deps"))

import psutil
from PIL import ImageGrab

user = ctypes.windll.user32
user.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
SDK = Path.home() / ".nuget/packages/microsoft.web.webview2/1.0.3650.58/build/native"
MARK = b"ROVER_P4_CANARY_9B8C1F05"
CLOCK = time.perf_counter


def compile_probe():
    subprocess.run(["cl", "/nologo", "/std:c++20", "/O2", "/MT", "/EHsc", "/W4", "/WX",
                    "/DUNICODE", "/D_UNICODE", "/external:W0", f"/external:I{SDK / 'include'}",
                    HERE / "probe.cpp", SDK / "x64/WebView2LoaderStatic.lib", "ole32.lib",
                    "user32.lib", "shell32.lib", "shlwapi.lib", "version.lib", "advapi32.lib",
                    "uuid.lib"], cwd=OUT, check=True)


def pdf(path, mib):
    # Keep the visual content identical. A private stream before the xref
    # separates the page objects from the trailer without a large decoded bitmap.
    with path.open("wb") as f:
        offsets = []

        def obj(data):
            offsets.append(f.tell())
            f.write(f"{len(offsets)} 0 obj\n".encode() + data + b"\nendobj\n")

        f.write(b"%PDF-1.7\n%" + MARK + b"\n")
        obj(b"<< /Type /Catalog /Pages 2 0 R /Probe 8 0 R >>")
        obj(b"<< /Type /Pages /Count 2 /Kids [3 0 R 4 0 R] >>")
        for i in (5, 6):
            obj(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 600] "
                b"/Resources << /Font << /F 7 0 R >> >> /Contents %d 0 R >>" % i)
        for color, label in [(b"0.08 0.36 0.82", b"ONE"), (b"0.91 0.32 0.08", b"TWO")]:
            content = (color + b" rg 30 30 540 540 re f 1 1 1 rg "
                       b"BT /F 34 Tf 86 370 Td (FsRover P4 - " + label + b") Tj ET\n")
            obj(b"<< /Length %d >>\nstream\n" % len(content) + content + b"endstream")
        obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        offsets.append(f.tell())
        block = MARK.ljust(1024, b".") * 1024
        f.write(b"8 0 obj\n<< /Length %d >>\nstream\n" % (mib * len(block)))
        for _ in range(mib):
            f.write(block)
        f.write(b"\nendstream\nendobj\n")
        xref = f.tell()
        f.write(b"xref\n0 9\n0000000000 65535 f \n")
        for pos in offsets:
            f.write(b"%010d 00000 n \n" % pos)
        f.write(b"trailer\n<< /Size 9 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % xref)


def fixtures(root):
    from docx import Document
    from openpyxl import Workbook
    from pptx import Presentation
    from pptx.util import Inches

    doc = Document()
    doc.add_heading("FsRover P4 DOCX", 0)
    doc.save(root / "sample.docx")
    book = Workbook()
    book.active["A1"] = "FsRover P4 XLSX"
    book.active.column_dimensions["A"].width = 32
    book.save(root / "sample.xlsx")
    slides = Presentation()
    slide = slides.slides.add_slide(slides.slide_layouts[6])
    slide.shapes.add_textbox(Inches(1), Inches(1), Inches(7), Inches(2)).text = "FsRover P4 PPTX"
    slides.save(root / "sample.pptx")
    (root / "sample.rtf").write_bytes(br"{\rtf1\ansi\fs42 FsRover P4 RTF\par}")
    pdf(root / "sample.pdf", 1)


def monitor(pid, stop, rows, totals):
    root = psutil.Process(pid)
    while not stop.is_set():
        try:
            procs = [root] + root.children(recursive=True)
        except psutil.Error:
            break
        private = 0
        for p in procs:
            try:
                m = p.memory_info()
                private += m.private
                if p.pid not in rows:
                    kind = next((x[7:] for x in p.cmdline() if x.startswith("--type=")),
                                "host" if p.pid == pid else "browser")
                    rows[p.pid] = dict(kind=kind, peak_ws=0, peak_private=0)
                r = rows[p.pid]
                r["peak_ws"] = max(r["peak_ws"], m.peak_wset)
                r["peak_private"] = max(r["peak_private"], m.private)
            except psutil.Error:
                pass
        totals.append(private)
        stop.wait(0.05)


def capture(hwnd):
    # PrintWindow omits the GPU surface. Sample only our visible popup.
    for x in range(65, 860, 79):
        for y in range(65, 900, 83):
            target = user.WindowFromPoint(ctypes.c_longlong(y << 32 | x))
            if user.GetAncestor(target, 2) != hwnd:
                raise RuntimeError("probe window obscured")
    return ImageGrab.grab(bbox=(60, 60, 860, 900)).convert("RGB")


def visible(image, page):
    # Require a band of page color, not a toolbar icon or navigation event.
    pixels = image.resize((20, 20))
    match = 0
    for x in range(5, 15):
        for y in range(8, 14):
            r, g, b = pixels.getpixel((x, y))
            match += (b > 150 and r < 90) if page == 1 else (r > 175 and b < 90)
    return match >= 46


def wait_frame(p, hwnd, folder, name, page, timeout):
    frame = None
    end = CLOCK() + timeout
    while p.poll() is None and CLOCK() < end:
        frame = capture(hwnd)
        at = CLOCK()
        if visible(frame, page):
            frame.save(folder / (name + ".png"))
            return at
        time.sleep(.025)
    if frame is not None:
        frame.save(folder / "last.png")
    raise RuntimeError(f"{folder}: no visible page {page}")


def start(p, log):
    end = CLOCK() + 8
    while p.poll() is None and CLOCK() < end:
        with log.open("rb") as f:
            m = re.search(rb"window (\d+)", f.read(128))
        if m:
            return int(m[1])
        time.sleep(.02)
    raise RuntimeError(f"failed to create window, see {log}")


def trial(folder, mode, path, crash=False):
    folder.mkdir()
    log = folder / "trace.log"
    with log.open("wb") as out:
        p = subprocess.Popen([OUT / "probe.exe", mode, path, folder / "profile"],
                             cwd=folder, stdout=out, stderr=out, env=probe_env(folder))
    peaks = {}
    totals = []
    stop = threading.Event()
    thread = threading.Thread(target=monitor, args=(p.pid, stop, peaks, totals))
    thread.start()
    try:
        hwnd = start(p, log)
        first = wait_frame(p, hwnd, folder, "first", 1, 45)
        turns = []
        for i, page in enumerate([2, 1, 2, 1]):
            time.sleep(.35)
            user.PostMessageW(hwnd, 0x8000, page == 2, 0)
            turns.append(wait_frame(p, hwnd, folder, f"turn{i}", page, 4))
        if crash:
            p.kill()
        else:
            user.PostMessageW(hwnd, 0x10, 0, 0)
        p.wait(10)
        if not crash and p.returncode:
            raise RuntimeError(f"unexpected exit {p.returncode}")
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        stop.set()
        thread.join()
        (folder / "memory.json").write_text(json.dumps(peaks, indent=2))
    trace = log.read_text().splitlines()
    events = [line.split() for line in trace]
    times = {row[1]: float(row[0]) for row in events}
    reads = [row for row in events if row[1] == "read"]
    if not reads or not totals or not any(r["kind"] == "browser" for r in peaks.values()):
        raise RuntimeError(f"incomplete instrumentation in {folder}")

    def ms(x):
        return round(x * 1000, 1)

    result = dict(name=folder.name, size=path.stat().st_size, cold_ms=ms(first - times["start"]),
                  nav_ms=ms(first - times["navigate"]), first_at=first,
                  first_bytes=sum(int(r[3]) for r in reads if float(r[0]) <= first),
                  total_bytes=sum(int(r[3]) for r in reads),
                  turns_ms=[ms(end - float(row[0])) for end, row in
                            zip(turns, (r for r in events if r[1] == "turn"), strict=True)],
                  requests=[row[4:] for row in events if row[1] == "request"])
    result.update(private_peak=max(totals), runtime=next(r[2] for r in events if r[1] == "runtime"),
                  crash=crash, residue=scan(folder, peaks))
    print(result, flush=True)
    (folder / "result.json").write_text(json.dumps(result, indent=2))
    return result


def handler_version(clsid):
    # Read the executable/DLL registered in the same (64-bit) view as the probe.
    import win32api

    for key in ("LocalServer32", "InprocServer32"):
        try:
            with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, f"CLSID\\{clsid}\\{key}") as reg:
                path = winreg.QueryValueEx(reg, "")[0]
            path = os.path.expandvars(path.strip('"'))
            fields = win32api.GetFileVersionInfo(path, "\\")
            version = []
            for name in ("FileVersionMS", "FileVersionLS"):
                version += [fields[name] >> 16, fields[name] & 65535]
            return {"server": Path(path).name, "version": ".".join(map(str, version))}
        except (OSError, win32api.error):
            continue
    return {}


def shell(root, ext, builtin=False):
    folder = root / ("rtf-builtin" if builtin else ext)
    folder.mkdir()
    log = folder / "trace.log"
    with log.open("wb") as out:
        p = subprocess.Popen([OUT / "probe.exe", "rtf" if builtin else "shell",
                              root / ("sample." + ext), "-"], cwd=folder, stdout=out, stderr=out)
    end = CLOCK() + 18
    status = "no frame"
    try:
        while p.poll() is None:
            data = log.read_text()
            if "do_preview 00000000" in data:
                hwnd = start(p, log)
                for i, delay in enumerate((.8, 2.2)):
                    time.sleep(delay)
                    capture(hwnd).save(folder / f"preview{i}.png")
                status = "inspect captures"
                user.PostMessageW(hwnd, 0x10, 0, 0)
                p.wait(8)
                break
            if CLOCK() > end:
                status = "timeout"
                break
            time.sleep(.05)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
    record = dict(status=status, exit_code=p.returncode)
    for line in log.read_text().splitlines():
        parts = line.strip().split(maxsplit=2)
        if len(parts) == 3 and parts[1] not in ("read", "window"):
            record[parts[1]] = parts[2]
    if "handler" in record:
        record.update(handler_version(record["handler"]))
    print(folder.name, record, flush=True)
    (folder / "result.json").write_text(json.dumps(record, indent=2))
    return record


def shell_suite(root):
    with (root / "injected.log").open("wb") as log:
        subprocess.run([OUT / "probe.exe", "inject", root / "sample.rtf", "-"],
                       stdout=log, stderr=log, timeout=10, check=True)
    fault = (root / "injected.log").read_text()
    if "activate 80080005" not in fault or "initialize" in fault:
        raise RuntimeError("injected activation failure was not isolated")
    records = {}
    for ext in ("p4nomatch", "rtf", "docx", "xlsx", "pptx", "pdf"):
        records[ext] = shell(root, ext)
    records["rtf-builtin"] = shell(root, "rtf", True)
    (root / "handlers.json").write_text(json.dumps(records, indent=2))
    if any(r["exit_code"] or r["status"] == "timeout" for r in records.values()):
        raise RuntimeError("Shell probe failed; inspect handlers.json")
    return records


def probe_env(folder):
    temp = folder / "temp"
    temp.mkdir()
    return dict(os.environ, TMP=str(temp), TEMP=str(temp))


def scan(folder, peaks, profile=None):
    # Wait for the observed process tree, without terminating shared processes.
    end = CLOCK() + 12
    while any(psutil.pid_exists(pid) for pid in peaks) and CLOCK() < end:
        time.sleep(.2)
    files = {}
    hits, unreadable = [], []
    for name in ("profile", "temp"):
        root = profile if name == "profile" and profile else folder / name
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            rel = str(Path(name) / path.relative_to(root))
            try:
                files[rel] = path.stat().st_size
                with path.open("rb") as f:
                    tail = b""
                    while data := f.read(1024 * 1024):
                        if MARK in tail + data:
                            hits.append(rel)
                            break
                        tail = data[-len(MARK):]
            except OSError:
                unreadable.append(rel)
    (folder / "files.json").write_text(json.dumps(files, indent=2))
    return dict(count=len(files), bytes=sum(files.values()), hits=hits,
                unreadable=unreadable, live=[pid for pid in peaks if psutil.pid_exists(pid)])


def summarize(results):
    # Keep abnormal termination separate from normal viewer timings.
    groups = {}
    for r in results:
        if not r["crash"]:
            groups.setdefault(r["name"].rsplit("-", 1)[0], []).append(r)
    print("case runs size_B first_B cold_ms nav_ms turn_ms peak_private_MiB")
    for key, rows in groups.items():
        print(key, len(rows), rows[0]["size"], median(r["first_bytes"] for r in rows),
              median(r["cold_ms"] for r in rows), median(r["nav_ms"] for r in rows),
              round(median(t for r in rows for t in r["turns_ms"]), 1),
              round(max(r["private_peak"] for r in rows) / 2**20))


def web_suite(root, repeats, sizes):
    folder = root / "control"
    folder.mkdir()
    with (folder / "trace.log").open("wb") as log:
        subprocess.run([OUT / "probe.exe", "control", root / "sample.pdf", folder / "profile"],
                       stdout=log, stderr=log, env=probe_env(folder), timeout=25, check=True)
    if "control pass" not in (folder / "trace.log").read_text():
        raise RuntimeError("explicit browser Range checks failed")
    results = []
    for size in sizes:
        if size == 500 and psutil.virtual_memory().available < 8 * 1024**3:
            raise RuntimeError("500 MiB trial needs more headroom; select smaller --sizes")
        path = root / ("sample.pdf" if size == 1 else f"large{size}.pdf")
        if size != 1:
            pdf(path, size)
        for i in range(repeats):
            modes = ("full", "range")
            for mode in (modes if i % 2 == 0 else reversed(modes)):
                results.append(trial(root / f"{size}-{mode}-{i}", mode, path))
        if size == 64:
            results.append(trial(root / "64-abort", "range", path, crash=True))
    (root / "web.json").write_text(json.dumps(results, indent=2))
    summarize(results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=["web", "shell", "both"], default="both")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--sizes", nargs="+", type=int, choices=[1, 16, 64, 500],
                        default=[1, 16, 64, 500])
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()
    if sys.maxsize <= 2**32 or args.repeats < 1 or ctypes.windll.shell32.IsUserAnAdmin():
        parser.error("use an unelevated x64 prompt and a positive repeat count")
    if user.GetSystemMetrics(0) < 860 or user.GetSystemMetrics(1) < 900:
        parser.error("primary screen too small")
    root = OUT / time.strftime("%Y%m%d-%H%M%S")
    root.mkdir(parents=True)
    print(root, flush=True)
    if not args.skip_build:
        compile_probe()
    if args.suite == "web":
        pdf(root / "sample.pdf", 1)
    else:
        fixtures(root)
    if args.suite != "shell":
        web_suite(root, args.repeats, dict.fromkeys(args.sizes))
    if args.suite != "web":
        shell_suite(root)
    with (root / "sha256.txt").open("w") as out:
        for path in sorted(root.iterdir()):
            if path.is_file() and path.suffix in (".pdf", ".docx", ".xlsx", ".pptx", ".rtf"):
                with path.open("rb") as f:
                    print(hashlib.file_digest(f, "sha256").hexdigest(), path.name, file=out)


if __name__ == "__main__":
    main()
