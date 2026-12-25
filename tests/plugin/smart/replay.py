# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepare offline pairs for the legacy dialog and smartdb from independent disk captures."""
import argparse
import ctypes
import json
from pathlib import Path
import shutil
import subprocess


def pairs(root):
    targets = json.loads((root / "plan.json").read_text(encoding="utf-8-sig"))["targets"]
    ata, nvme = ([d for d in targets if d["bus"] == bus] for bus in ("sata", "nvme"))
    if not ata or not nvme:
        raise ValueError("Legacy replay needs at least one capture of each protocol")
    for i in range(max(len(ata), len(nvme))):
        a, b = ata[i % len(ata)], nvme[i % len(nvme)]
        yield root / f"pair-{a['number']}-{b['number']}", a, b


def run(root, smartdb):
    if ctypes.windll.shell32.IsUserAnAdmin():
        raise PermissionError("Run offline replay without elevation")
    for folder, a, b in pairs(root):
        folder.mkdir(exist_ok=True)
        print(folder.name, flush=True)
        for d, prefix, suffixes in ((a, "ata", ("id", "status", "data", "thr")), (b, "nvme", ("id", "data"))):
            for suffix in suffixes:
                shutil.copyfile(root / f"hd{d['number']}/{prefix}.{suffix}", folder / f"{prefix}.{suffix}")
        (folder / "targets.txt").write_text(
            f"{a['number']} {b['number']} {b['size'] // 1000000} {a['size']} {b['size']}\n", encoding="ascii")
        subprocess.run([smartdb, "--save-replay"], cwd=folder, check=True, timeout=60)
        subprocess.run([root / "legacy/legacy.exe"], cwd=folder, check=True, timeout=60)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("smartdb", type=Path)
    args = parser.parse_args()
    run(args.root.resolve(), args.smartdb.resolve())
