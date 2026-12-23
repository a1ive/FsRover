# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage a Windows build or verify and zip an already staged artifact."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {"x64": (0x8664, "libcdi.dll"), "x86": (0x14C, "libcdix86.dll"),
           "ARM64": (0xAA64, "libcdiaa64.dll")}
LICENSES = {"COPYING": "smartmontools/COPYING", "AUTHORS": "smartmontools/doc/AUTHORS",
            "BSD_LICENSE": "BSD_LICENSE", "Linux-syscall-note": "Linux-syscall-note"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def machine(data):
    require(data[:2] == b"MZ", "missing DOS header")
    offset = int.from_bytes(data[60:64], "little")
    require(data[offset:offset + 4] == b"PE\0\0", "missing PE header")
    return int.from_bytes(data[offset + 4:offset + 6], "little")


def layout(arch, admin, smart, cdi):
    files = ["FsRover.exe", "CliRover.exe", "LICENSE", "THIRD_PARTY_NOTICES.txt"]
    plugins = ["entropy", "pe", "exif", "cert", "epub", "font"]
    files.extend(["licenses/freetype/LICENSE.TXT", "licenses/freetype/GPLv2.TXT"])
    if arch == "x64":
        plugins.append("pdf")
    if admin and smart:
        plugins.append("smart")
        files.extend(f"licenses/smartmontools/{name}" for name in LICENSES)
    if admin and cdi:
        files.append(TARGETS[arch][1])
    for name in plugins:
        files.extend([f"plugins/{name}/plugin.json", f"plugins/{name}/{name}.dll"])
    return files, plugins


def stage(build, dest, arch, admin, smart):
    cdi = TARGETS[arch][1]
    include = (build / cdi).is_file()
    require(admin or not include, "stale libcdi in disabled build")
    files, _ = layout(arch, admin, smart, include)
    if not admin or not smart:
        for folder in ("plugins/smart", "licenses/smartmontools"):
            require(not any((build / folder).glob("*")), f"stale {folder} in disabled build")
    else:
        for name, source in LICENSES.items():
            require((build / "licenses/smartmontools" / name).read_bytes() ==
                    (ROOT / "plugins/smart/third_party" / source).read_bytes(), f"wrong {name}")
    for name in ("LICENSE.TXT", "docs/GPLv2.TXT"):
        require((build / "licenses/freetype" / Path(name).name).read_bytes() ==
                (ROOT / "plugins/font/third_party/freetype" / name).read_bytes(), f"wrong {name}")
    # Bind each digest to its package and filename before leaving the build tree.
    pins = (build / "FsRover/bundled_plugins.inc").read_text(encoding="utf-8-sig").splitlines()
    cli_pins = (build / "CliRover/bundled_plugins.inc").read_text(encoding="utf-8-sig").splitlines()
    expected = []
    for name in files:
        if name.startswith("plugins/"):
            _, plugin, filename = name.split("/")
            digest = hashlib.sha256((build / name).read_bytes()).hexdigest().upper()
            expected.append(f'{{ L"{plugin}", L"{filename}", "{digest}" }},')
    require(sorted(pins) == sorted(expected), "bundled plugin table differs from deployment")
    expected_cli = [line for line in expected if not line.startswith(('{ L"pdf"', '{ L"epub"', '{ L"font"'))]
    require(sorted(cli_pins) == sorted(expected_cli), "CLI plugin table differs from deployment")
    require(not dest.exists() or not any(dest.iterdir()), "use a fresh staging directory")
    for name in files:
        src = ROOT if name in ("LICENSE", "THIRD_PARTY_NOTICES.txt") else build
        (dest / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src / name, dest / name)


def verify(folder, arch, admin, smart):
    expected, cdi = TARGETS[arch]
    files, plugins = layout(arch, admin, smart, (folder / cdi).is_file())
    actual = {p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()}
    require(actual == set(files), f"unexpected or missing files: {actual ^ set(files)}")
    host = (folder / "FsRover.exe").read_bytes()
    cli = (folder / "CliRover.exe").read_bytes()
    for name in files:
        data = (folder / name).read_bytes()
        require(data, f"empty {name}")
        if name.endswith((".dll", ".exe")):
            require(machine(data) == expected, f"wrong architecture: {name}")
        if name.startswith("plugins/"):
            digest = hashlib.sha256(data).hexdigest().upper().encode()
            require(digest in host, f"untrusted {name}")
            if name.split("/")[1] not in ("pdf", "epub", "font"):
                require(digest in cli, f"untrusted CLI plugin {name}")
    for name in plugins:
        doc = json.loads((folder / "plugins" / name / "plugin.json").read_text(encoding="utf-8-sig"))
        require(doc["target"] == "windows-" + arch.lower() and doc["module"] == name + ".dll",
                f"invalid manifest: {name}")
        if name == "cert":
            handlers = doc["handlers"]
            require(doc["id"] == "org.fsrover.cert" and len(handlers) == 3 and
                    {h["id"] for h in handlers if h["kind"] == "inspector"} ==
                    {"x509", "pkcs7", "authenticode"}, "invalid certificate inspector manifest")
    return files


def package(folder, output, arch, admin, smart):
    files = verify(folder, arch, admin, smart)
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as z:
        for name in files:
            z.write(folder / name, name)
    with tempfile.TemporaryDirectory() as temp, zipfile.ZipFile(output) as z:
        z.extractall(temp)
        verify(Path(temp), arch, admin, smart)
        for name in files:
            require((Path(temp) / name).read_bytes() == (folder / name).read_bytes(), name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=TARGETS)
    parser.add_argument("folder", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--stage", type=Path, metavar="BUILD")
    mode.add_argument("--zip", type=Path)
    parser.add_argument("--no-admin", action="store_true")
    parser.add_argument("--no-smart", action="store_true")
    args = parser.parse_args()
    options = (args.arch, not args.no_admin, not args.no_smart)
    if args.stage:
        stage(args.stage, args.folder, *options)
        verify(args.folder, *options)
    else:
        package(args.folder, args.zip, *options)
    print("Verified", args.zip or args.folder)
