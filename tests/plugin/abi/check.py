# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify stored modules before loading them. Never regenerate fixtures in CI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent


def check_archive():
    hashes = json.loads((HERE / "legacy/sha256.json").read_text(encoding="utf-8"))
    expected = {"device.c", "legacy/1.0/entropy.c", "legacy/1.1/pdf.c"}
    for minor in range(3):
        folder = f"legacy/1.{minor}/"
        expected.add(folder + "rover_plugin.h")
        expected.add(folder + "linux-x64.so")
        expected.update(folder + f"windows-{arch}.dll" for arch in ("x86", "x64", "arm64"))
    if set(hashes) != expected:
        raise SystemExit("Incomplete or unexpected ABI archive inventory")
    for name, digest in hashes.items():
        data = (HERE / name).read_bytes()
        if name.endswith((".h", ".c")):
            data = data.replace(b"\r\n", b"\n")
        if hashlib.sha256(data).hexdigest() != digest:
            raise SystemExit(f"ABI archive digest mismatch: {name}")


def audit(module, target, exports, linker):
    def output(*args):
        return subprocess.check_output(args, text=True, errors="replace", env=dict(os.environ, LC_ALL="C"))

    if os.name == "nt":
        cpu = {"windows-x64": "8664", "windows-x86": "14C", "windows-arm64": "AA64"}[target]
        headers = output(linker, "/dump", "/nologo", "/headers", module)
        if not re.search(rf"(?im)^\s*{cpu} machine ", headers):
            raise SystemExit(f"Wrong machine: {module}")
        table = output(linker, "/dump", "/nologo", "/exports", module)
        names = re.findall(r"(?im)^\s*\d+\s+[0-9a-f]+\s+[0-9a-f]+\s+(\S+)", table)
    else:
        header = module.read_bytes()[:20]
        if target != "linux-x64" or header[:6] != b"\x7fELF\x02\x01" or header[16:20] != b"\x03\x00\x3e\x00":
            raise SystemExit(f"Expected Linux x64 shared object: {module}")
        names = [s.split()[-1] for s in output("nm", "-D", "--defined-only", module).splitlines()]
    if names != exports:
        raise SystemExit(f"Unexpected exports for {module}: {names}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("target")
    parser.add_argument("--linker", type=Path)
    parser.add_argument("--modules", nargs=3, type=Path, required=True)
    parser.add_argument("--hosts", nargs=4, type=Path, required=True)
    parser.add_argument("--static-only", action="store_true")
    args = parser.parse_args()
    check_archive()
    baseline = json.loads((HERE / "baseline" / (args.target + ".json")).read_text(encoding="utf-8"))
    suffix = ".dll" if os.name == "nt" else ".so"
    archive = [HERE / "legacy" / f"1.{i}" / (args.target + suffix) for i in range(3)]
    for module in archive + args.modules:
        audit(module, args.target, baseline["exports"], args.linker)
    print(f"PASS {args.target} archive hashes, machine and exports", flush=True)
    if args.static_only:
        print("Cross build: no target code executed")
        return
    for host in args.hosts:
        for label, modules in (("archived", archive), ("current", args.modules)):
            print(f"{host.name} / {label}", flush=True)
            subprocess.run([host, label, *modules], check=True, timeout=15)


if __name__ == "__main__":
    main()
