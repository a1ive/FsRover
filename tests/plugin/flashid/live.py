# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage the Windows x64 Flash ID check without elevation or device access."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys

here = Path(__file__).resolve().parent
root = here.parents[2]
build = root / "build/x64"
flash = root / "plugins/flashid"
sdk = root / "packages/Microsoft.Web.WebView2.1.0.3650.58/build/native"
out = Path(sys.argv[1]).resolve() / "tools"
out.mkdir(parents=True)
subprocess.run([
    "cl", "/nologo", "/MT", "/W4", "/WX", "/utf-8", "/std:c++20", "/EHsc",
    "/DUNICODE", "/D_UNICODE", f"/I{root / 'FsRover'}", f"/I{root / 'grub/rover'}",
    f"/I{root / 'sdk'}", here / "live.cpp", flash / "detect.cpp", flash / "transport/windows.cpp",
    build / "FsRover/FsRover.res", "/Felive.exe", "/link", "/ltcg", "/subsystem:console",
    *(p for p in sorted((build / "FsRover").glob("*.obj")) if p.stem != "plugindlg"),
    build / "grub.lib", build / "filetype.lib", "shell32.lib", "user32.lib", "gdi32.lib",
    "advapi32.lib", "ole32.lib", "uuid.lib", sdk / "x64/WebView2LoaderStatic.lib",
    "version.lib", "shlwapi.lib"], cwd=out, check=True)
shutil.copyfile(build / "CliRover.exe", out / "CliRover.exe")
package = out / "plugins/flashid"
package.mkdir(parents=True)
for name in ("plugin.json", "flashid.dll"):
    source = build / "plugins/flashid" / name
    pin = hashlib.sha256(source.read_bytes()).hexdigest().upper().encode()
    for exe in (out / "live.exe", out / "CliRover.exe", build / "FsRover.exe"):
        if pin not in exe.read_bytes():
            raise ValueError(f"{exe} missing pin for {name}")
    shutil.copyfile(source, package / name)
