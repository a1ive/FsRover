"""Build the interactive x64 integration probe. Never elevate or query devices automatically."""
import hashlib
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BUILD = ROOT / "build/x64"
OUT = ROOT / "build/p52/live"
SDK = ROOT / "packages/Microsoft.Web.WebView2.1.0.3650.58/build/native"
OUT.mkdir(exist_ok=True, parents=True)


def sample(i):
    return hashlib.sha256(str(i).encode()).digest() * 128


def verify(path):
    digest = hashlib.sha256()
    for i in range(2048):
        data = (path / f"sample/{i:04}.bin").read_bytes()
        if data != sample(i):
            raise ValueError(f"extraction mismatch {i}")
        digest.update(data)
    print("PASS 2048 extracted files SHA256", digest.hexdigest())


if __name__ == "__main__":
    if len(sys.argv) == 2:
        verify(Path(sys.argv[1]))
        sys.exit(0)
    subprocess.run(["cl", "/nologo", "/MT", "/W4", "/WX", "/utf-8", "/std:c++20", "/EHsc",
                    "/DUNICODE", "/D_UNICODE", f"/I{ROOT / 'FsRover'}", f"/I{ROOT / 'grub/rover'}",
                    HERE / "live.cpp", BUILD / "FsRover/FsRover.res", "/Felive.exe", "/link",
                    "/ltcg", "/subsystem:console",
                    *(p for p in sorted((BUILD / "FsRover").glob("*.obj")) if p.stem != "plugindlg"),
                    BUILD / "grub.lib", BUILD / "filetype.lib", "shell32.lib", "user32.lib", "gdi32.lib",
                    "advapi32.lib", "ole32.lib", "uuid.lib", SDK / "x64/WebView2LoaderStatic.lib",
                    "version.lib", "shlwapi.lib"], cwd=OUT, check=True)
    package = OUT / "plugins/smart"
    package.mkdir(parents=True, exist_ok=True)
    for f in ("smart.dll", "plugin.json"):
        src = BUILD / "plugins/smart" / f
        if hashlib.sha256(src.read_bytes()).hexdigest().upper().encode() not in (OUT / "live.exe").read_bytes():
            raise ValueError("build Rover.slnx with FSROVER_BUNDLE_SMART=1 first")
        shutil.copyfile(src, package / f)
    with tarfile.open(OUT / "sample.tar", "w") as tar:
        for i in range(2048):
            data = sample(i)
            item = tarfile.TarInfo(f"sample/{i:04}.bin")
            item.size = len(data)
            tar.addfile(item, io.BytesIO(data))
