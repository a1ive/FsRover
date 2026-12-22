# SPDX-License-Identifier: GPL-3.0-or-later
"""P4.6 test images only. --desktop activates installed Office and PDF handlers."""
import argparse
import io
from pathlib import Path
import subprocess
import tarfile
import time

from run import ROOT, compile_host

OUT = ROOT / "build/p46"


def images(folder, desktop):
    if desktop:
        from p4.run import fixtures
        fixtures(folder)
    with tarfile.open(folder / "sample.tar", "w") as archive:
        if desktop:
            for ext in ("docx", "xlsx", "pptx", "pdf", "rtf"):
                archive.add(folder / f"sample.{ext}", f"docs/sample.{ext}")
        else:
            entry = tarfile.TarInfo("docs/sample.docx")
            entry.size = 2
            archive.addfile(entry, io.BytesIO(b"PK"))
        for name in ("same.pdf", "SAME.pdf"):
            archive.addfile(tarfile.TarInfo(name))
        for name, target in (("alias.docx", "docs/sample.docx"), ("link", "docs")):
            entry = tarfile.TarInfo(name)
            entry.type = tarfile.SYMTYPE
            entry.linkname = target
            archive.addfile(entry)
    with tarfile.open(folder / "other.tar", "w") as archive:
        entry = tarfile.TarInfo("docs/sample.docx")
        entry.size = 2
        archive.addfile(entry, io.BytesIO(b"XX"))


def capture(hwnd, path):
    import psutil
    import win32gui as gui
    import win32process
    from PIL import ImageGrab

    # Let the handler create its children before exercising SetRect.
    time.sleep(.7)
    gui.SetWindowPos(hwnd, -1, 42, 42, 805, 580, 0x4000)
    time.sleep(1.1)
    children = set()

    def child(h, _):
        if gui.IsWindowVisible(h):
            pid = win32process.GetWindowThreadProcessId(h)[1]
            children.add((pid, psutil.Process(pid).name(), gui.GetClassName(h)))

    gui.EnumChildWindows(hwnd, child, None)
    print(path.name, sorted(children), flush=True)
    # Successful DoPreview can precede the first paint. Require a visible,
    # non-blank client area, then inspect the saved content manually.
    for attempt in range(8):
        time.sleep(.3)
        if not gui.IsWindow(hwnd):
            break
        x, y, right, bottom = gui.GetWindowRect(hwnd)
        if any(gui.GetAncestor(gui.WindowFromPoint((a, b)), 2) != hwnd
               for a in range(x + 30, right - 20, 80)
               for b in range(y + 30, bottom - 20, 80)):
            print(path.name, "obscured", attempt, flush=True)
            continue
        frame = ImageGrab.grab(bbox=(x, y, right, bottom))
        low, high = frame.crop((24, 48, frame.width - 32, frame.height - 32)).convert("L").getextrema()
        if high - low > 60:
            frame.save(path)
            return True
        print(path.name, "waiting for content", attempt, flush=True)
    print("Blank or obscured preview", path, flush=True)
    return False



if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--desktop", action="store_true")
    args = parser.parse_args()
    OUT.mkdir(exist_ok=True)
    compile_host("mounted_host", OUT, shell=True)
    root = OUT / time.strftime("%Y%m%d-%H%M%S")
    root.mkdir()
    print(root, flush=True)
    images(root, args.desktop)
    command = [OUT / "mounted_host.exe", "sample.tar", "other.tar", "desktop" if args.desktop else "paths"]
    captured = True
    with subprocess.Popen(command, cwd=root, stdout=subprocess.PIPE, text=True) as process:
        for line in process.stdout:
            print(line.rstrip(), flush=True)
            if line.startswith("mounted "):
                backend = line.split()[2]
            if line.startswith("handler "):
                from p4.run import handler_version
                print(handler_version(line.split()[1]), flush=True)
            if line.startswith("before consent "):
                ext = Path(line.split()[2]).suffix[1:]
            if line.startswith("capture "):
                path = root / f"{backend}-{ext}.png"
                if path.exists():
                    path = root / f"{backend}-unmount.png"
                captured &= capture(int(line.split()[1], 16), path)
        if process.wait():
            raise SystemExit(process.returncode)
    if not captured:
        raise SystemExit("Missing visible content")
