# SPDX-License-Identifier: GPL-3.0-or-later
"""Consume the SDK ZIP from a fresh directory outside the repository."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from check import audit

ROOT = Path(__file__).resolve().parents[3]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target")
    parser.add_argument("--cmake", required=True)
    parser.add_argument("--generator", required=True)
    parser.add_argument("--platform")
    parser.add_argument("--linker")
    parser.add_argument("--static-only", action="store_true")
    parser.add_argument("--host")
    args = parser.parse_args()
    if not args.static_only and not args.host:
        parser.error("missing SDK test host")

    subprocess.run([sys.executable, ROOT / "scripts/package_sdk.py", "."], check=True)
    # MSBuild warns about incremental builds beneath %TEMP% (MSB8029).
    parent = os.environ.get("LOCALAPPDATA") if args.platform else None
    with TemporaryDirectory(prefix="Rover SDK ", dir=parent) as temp:
        work = Path(temp)
        with ZipFile("FsRover-Plugin-SDK-1.2.zip") as archive:
            archive.extractall(work)
        configure = [args.cmake, "-S", "examples", "-B", "out", "-G", args.generator,
                     "-DCMAKE_BUILD_TYPE=Release"]
        if args.platform:
            configure.extend(["-A", args.platform])
        subprocess.run(configure, cwd=work, check=True)
        subprocess.run([args.cmake, "--build", "out", "--config", "Release"], cwd=work, check=True)
        folder = work / "out/plugins/prefix"
        manifest = json.loads((folder / "plugin.json").read_text(encoding="utf-8"))
        module = "prefix." + ("dll" if args.platform else "so")
        if (manifest["target"] != args.target or manifest["module"] != module
                or manifest["schema"] != 1 or manifest["abi"] != {"major": 1, "min_minor": 0}):
            raise SystemExit("Unexpected SDK example manifest")
        baseline = json.loads((work / "baseline" / f"{args.target}.json").read_text(encoding="utf-8"))
        audit(folder / module, args.target, baseline["exports"], args.linker)
        if not args.static_only:
            subprocess.run([args.host, args.target], cwd=folder, check=True)


if __name__ == "__main__":
    main()
