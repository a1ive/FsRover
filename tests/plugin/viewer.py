# SPDX-License-Identifier: GPL-3.0-or-later
"""P4.1, after Release x64 in a non-elevated x64 VS developer prompt."""
import argparse
import ctypes
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import zipfile

from run import ROOT, compile_host, sparse_tar

OUT = ROOT / "build/p41"
MEMBER = "EFI/BOOT/BOOTX64.EFI"


def fixtures(fat, seven):
    # Real FAT boot image; the oracle does not use Rover.
    data = subprocess.check_output([seven, "x", "-so", "-tFAT", fat, MEMBER.replace("/", "\\")])
    if not 2**20 < len(data) <= 2**21 or not data.startswith(b"MZ"):
        raise ValueError("expected a 1-2 MiB x64 boot application in the FAT image")
    (OUT / "reference.efi").write_bytes(data)
    with zipfile.ZipFile(OUT / "compressed.zip", "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("sample.bin", data * 5)
    with zipfile.ZipFile(OUT / "compressed.zip") as z:
        assert z.read("sample.bin") == data * 5
    # An old view must not gain access to replacement bytes under a reused name.
    with tarfile.open(OUT / "other.tar", "w") as t:
        entry = tarfile.TarInfo("sample.bin")
        entry.size = 4
        t.addfile(entry, io.BytesIO(b"NEXT"))
    sparse_tar(OUT / "big.tar")
    print("FAT", fat, hashlib.sha256(fat.read_bytes()).hexdigest(), flush=True)
    return data


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fat", type=Path, default=Path(os.environ["SystemRoot"]) /
                        "Boot/DVD/EFI/en-US/efisys.bin")
    parser.add_argument("--seven", type=Path, default=Path(os.environ["ProgramFiles"]) / "7-Zip/7z.exe")
    parser.add_argument("--mount", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()
    if ctypes.windll.shell32.IsUserAnAdmin():
        parser.error("run without elevation")
    OUT.mkdir(parents=True, exist_ok=True)
    if not args.skip_build:
        compile_host("viewer_host", OUT)
    data = fixtures(args.fat, args.seven)
    subprocess.run([OUT / "viewer_host.exe", args.fat.resolve(), OUT / "big.tar",
                    *(["--mount"] if args.mount else [])], cwd=OUT, check=True, timeout=90)
    for name, expected in (("fat", data), ("zip", data * 5)):
        actual = (OUT / f"{name}.out").read_bytes()
        assert actual == expected
        print("PASS", name, len(actual), hashlib.sha256(actual).hexdigest())
