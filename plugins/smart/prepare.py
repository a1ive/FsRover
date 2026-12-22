# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepare the four patched libsmartmon inputs without modifying the submodule."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
UPSTREAM = ROOT / "third_party" / "smartmontools"
REVISION = "2c2bd31b83800e2a1f654c0d0c6324bf4ef4910c"
FILES = ("include/smartmon/knowndrives.h", "lib/knowndrives.cpp",
         "lib/os_win32.cpp", "drivedb/drivedb.h")
PATCHES = ("0001-builtin-drivedb-only.patch", "0002-windows-plugin-adaptation.patch",
           "0003-drivedb-version.patch")


def prepare(output):
    if not (UPSTREAM / ".git").exists() or subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=UPSTREAM, text=True).strip() != REVISION:
        raise SystemExit("Missing or mismatched smartmontools checkout. From the repository root run "
                         "git submodule update --init -- plugins/smart/third_party/smartmontools")

    if output == UPSTREAM or UPSTREAM in output.parents:
        raise SystemExit("The output directory must be outside the smartmontools submodule")
    output.mkdir(parents=True, exist_ok=True)
    # Apply the whole series in a fresh directory. Git must not interpret
    # patch paths relative to a surrounding Rover checkout or its index.
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        work = Path(tmp)
        originals = {}
        for name in FILES:
            dest = work / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            originals[name] = (UPSTREAM / name).read_bytes().replace(b"\r\n", b"\n")
            dest.write_bytes(originals[name])
        subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "--no-index",
                        *(ROOT / "patches" / name for name in PATCHES)],
                       cwd=work, env=dict(os.environ, GIT_CEILING_DIRECTORIES=str(output)), check=True)

        # A skipped patch must not silently leave an upstream implementation active.
        for name in FILES:
            if (work / name).read_bytes() == originals[name]:
                raise SystemExit(f"Patch did not update {name}")

        # Do not invalidate compiler dependencies on every incremental build.
        for name in FILES:
            src, dest = work / name, output / name
            if dest.is_file() and src.read_bytes() == dest.read_bytes():
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            src.replace(dest)


if __name__ == "__main__":
    prepare(Path(sys.argv[1]).resolve())
