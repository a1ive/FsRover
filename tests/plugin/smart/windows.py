"""Run after a Release x64 build, from a VS x64 developer prompt."""
import hashlib
import io
import json
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BUILD = ROOT / "build/x64"
ADMIN = "--admin-off" not in sys.argv
FLASH = "--flashid" in sys.argv
OUT = ROOT / ("build/p56" if FLASH else "build/p53") / ("gui" if ADMIN else "admin-off")
PACKAGE = OUT / "plugins/smart"
PACKAGE.mkdir(exist_ok=True, parents=True)
SDK = ROOT / "packages/Microsoft.Web.WebView2.1.0.3650.58/build/native"


def run(*args):
    subprocess.run(args, cwd=OUT, check=True, timeout=180)


flags = ["cl", "/nologo", "/MT", "/W4", "/WX", "/utf-8", "/std:c++20", "/EHsc",
         "/DUNICODE", "/D_UNICODE", f"/DFSROVER_ENABLE_ADMIN_FEATURES={int(ADMIN)}",
         f"/I{ROOT / 'sdk'}", f"/I{ROOT / 'FsRover'}", f"/I{ROOT / 'grub/rover'}"]
run(*flags, "/LD", HERE / "device_fixture.cpp", "/Feplugins/smart/smart.dll")
template = (ROOT / "plugins/smart/plugin.json.in").read_text()
manifest = json.loads(template.replace("@SMART_TARGET@", "windows-x64")
                      .replace("@SMART_MODULE@", "smart.dll").replace("@SMART_MINOR@", "0"))
manifest["handlers"][0]["buses"] = ["nvme"]
(PACKAGE / "plugin.json").write_text(json.dumps(manifest))
# Only the isolated probe trusts the fixtures. Pin a DLL without the entry
# point separately so the test reaches export validation after hashing.
matrix = Path(tempfile.mkdtemp(dir=OUT))
entropy = matrix / "valid/entropy"
shutil.copytree(BUILD / "plugins/entropy", entropy)
shutil.copytree(PACKAGE, matrix / "valid/smart")
noentry = matrix / "export/noentry"
noentry.mkdir(parents=True)
shutil.copyfile(PACKAGE / "plugin.json", noentry / "plugin.json")
run("cl", "/nologo", "/MT", "/W4", "/WX", "/LD", HERE.parent / "dependency.c",
    f"/Fe{noentry / 'smart.dll'}", "/link", "/implib:noentry.lib")
for case in ("manifest", "image", "missing", "late"):
    directory = matrix / case / "smart"
    shutil.copytree(PACKAGE, directory)
    if case == "missing":
        (directory / "smart.dll").unlink()
    elif case != "late":
        with (directory / ("plugin.json" if case == "manifest" else "smart.dll")).open("ab") as f:
            f.write(b" ")
with tarfile.open(matrix / "sample.tar", "w") as tar:
    entry = tarfile.TarInfo("sample.bin")
    entry.size = 4096
    tar.addfile(entry, io.BytesIO(bytes(range(256)) * 16))
trusted = [(PACKAGE, "smart.dll"), (entropy, "entropy.dll"), (noentry, "smart.dll")]
if FLASH:
    flags.append("/DTEST_FLASHID")
    flash = matrix / "both/flashid"
    flash.mkdir(parents=True)
    shutil.copyfile(ROOT / "build/p56/x64/Release/flash_sim.dll", flash / "flashid.dll")
    shutil.copyfile(ROOT / "build/p56/x64/plugins/flashid/plugin.json", flash / "plugin.json")
    shutil.copytree(PACKAGE, matrix / "both/smart")
    shutil.copytree(flash, matrix / "alone/flashid")
    shutil.copytree(flash, matrix / "tamper/flashid")
    with (matrix / "tamper/flashid/flashid.dll").open("ab") as f:
        f.write(b"x")
    trusted.append((flash, "flashid.dll"))
with (OUT / "bundled_plugins.inc").open("w") as f:
    for directory, module in trusted:
        for file in (module, "plugin.json"):
            digest = hashlib.sha256((directory / file).read_bytes()).hexdigest()
            f.write(f'{{ L"{directory.name}", L"{file}", "{digest}" }},\n')
run(*flags, f"/I{OUT}", HERE / "windows.cpp", BUILD / "FsRover/FsRover.res",
    "/Fedevice_test.exe", "/link", "/ltcg", "/subsystem:console",
    *(p for p in sorted((BUILD / "FsRover").glob("*.obj"))
      if p.stem not in ("pluginhost", "plugindevice", "plugindlg") and not (FLASH and p.stem == "smartdlg")),
    BUILD / "grub.lib", BUILD / "filetype.lib", "shell32.lib", "user32.lib", "gdi32.lib",
    "advapi32.lib", "ole32.lib", "uuid.lib", SDK / "x64/WebView2LoaderStatic.lib",
    "version.lib", "shlwapi.lib")
run(OUT / "device_test.exe", "--no-plugins", "--file", matrix / "sample.tar")
