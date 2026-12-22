"""Run after a Release x64 build, from a VS x64 developer prompt."""
import hashlib
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BUILD = ROOT / "build/x64"
OUT = ROOT / "build/p51/gui"
PACKAGE = OUT / "plugins/smart"
PACKAGE.mkdir(exist_ok=True, parents=True)
SDK = ROOT / "packages/Microsoft.Web.WebView2.1.0.3650.58/build/native"


def run(*args):
    subprocess.run(args, cwd=OUT, check=True, timeout=180)


flags = ["cl", "/nologo", "/MT", "/W4", "/WX", "/utf-8", "/std:c++20", "/EHsc",
         "/DUNICODE", "/D_UNICODE", f"/I{ROOT / 'sdk'}", f"/I{ROOT / 'FsRover'}"]
run(*flags, "/LD", HERE / "device_fixture.cpp", "/Feplugins/smart/smart.dll")
template = (ROOT / "plugins/smart/plugin.json.in").read_text()
(PACKAGE / "plugin.json").write_text(template.replace("@SMART_TARGET@", "windows-x64")
                                    .replace("@SMART_MODULE@", "smart.dll").replace("@SMART_MINOR@", "0"))
# Generate an isolated two-file allowlist. The test package never enters the product directory.
with (OUT / "bundled_plugins.inc").open("w") as f:
    for file in ("smart.dll", "plugin.json"):
        digest = hashlib.sha256((PACKAGE / file).read_bytes()).hexdigest()
        f.write(f'{{ L"smart", L"{file}", "{digest}" }},\n')
run(*flags, f"/I{OUT}", HERE / "windows.cpp", BUILD / "FsRover/FsRover.res",
    "/Fedevice_test.exe", "/link", "/ltcg", "/subsystem:console",
    *(p for p in sorted((BUILD / "FsRover").glob("*.obj"))
      if p.stem not in ("pluginhost", "plugindevice", "plugindlg")),
    BUILD / "grub.lib", BUILD / "filetype.lib", "shell32.lib", "user32.lib", "gdi32.lib",
    "advapi32.lib", "ole32.lib", "uuid.lib", SDK / "x64/WebView2LoaderStatic.lib",
    "version.lib", "shlwapi.lib")
run(OUT / "device_test.exe")
