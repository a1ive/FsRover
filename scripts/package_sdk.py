# SPDX-License-Identifier: GPL-3.0-or-later
"""Package only the public SDK, independently of any product build."""
import argparse
from pathlib import Path
import re
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
VERSION = "1.2"
ARCHIVE = f"FsRover-Plugin-SDK-{VERSION}.zip"
FILES = (
    "rover_plugin.h", "README.md", "ABI.md", "MANIFEST.md", "COMPATIBILITY.md", "CHANGELOG.md",
    "examples/CMakeLists.txt", "examples/plugin.json.in", "examples/prefix.c",
)
TARGETS = ("windows-x86", "windows-x64", "windows-arm64", "linux-x64")


def package(directory):
    files = {name: ROOT / "sdk" / name for name in FILES}
    files["LICENSE"] = ROOT / "LICENSE"
    for target in TARGETS:
        name = f"baseline/{target}.json"
        files[name] = ROOT / "tests/plugin/abi" / name

    header = files["rover_plugin.h"].read_text(encoding="utf-8")
    current = re.search(r"^#define RP_ABI_CURRENT RP_ABI_(\d+)_(\d+)$", header, re.M)
    if not current or ".".join(current.groups()) != VERSION:
        raise SystemExit("SDK release version differs from RP_ABI_CURRENT")

    directory.mkdir(parents=True, exist_ok=True)
    path = directory / ARCHIVE
    # Fixed timestamps, permissions and line endings across checkout platforms.
    # Store this small text-only archive without a dependency on zlib versions.
    with ZipFile(path, "w") as archive:
        for name, source in sorted(files.items()):
            data = source.read_text(encoding="utf-8")
            if source.suffix in (".c", ".h"):
                data = data.replace("\n", "\r\n")
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data.encode("utf-8"))
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    print(package(parser.parse_args().directory))
