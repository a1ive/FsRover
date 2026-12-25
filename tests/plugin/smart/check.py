"""Check one independent Release package. No devices or host installation needed."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def require(value, message):
    if not value:
        raise SystemExit(message)


def output(*command):
    return subprocess.check_output(command, text=True, errors="replace",
                                   env=dict(os.environ, LC_ALL="C"))


def audit(module, target):
    if os.name == "nt":
        header = output("dumpbin", "/nologo", "/headers", module)
        dump = output("dumpbin", "/nologo", "/exports", "/dependents", module)
        cpu = {"windows-x64": "8664", "windows-x86": "14C", "windows-arm64": "AA64"}[target]
        require(re.search(rf"(?im)^\s*{cpu} machine ", header), "wrong machine")
        exports = re.findall(r"(?im)^\s*\d+\s+[0-9a-f]+\s+[0-9a-f]+\s+(\S+)", dump)
        deps = re.findall(r"(?im)^\s+([\w.-]+\.dll)\s*$", dump)
        allowed = {"advapi32.dll", "kernel32.dll", "ole32.dll", "oleaut32.dll", "user32.dll"}
    else:
        require(target == "linux-x64" and module.read_bytes()[:5] == b"\x7fELF\x02",
                "expected Linux ELF64")
        require("X86-64" in output("readelf", "-h", module), "wrong machine")
        exports = [line.split()[-1] for line in output("nm", "-D", "--defined-only", module).splitlines()]
        deps = re.findall(r"\(NEEDED\).*?\[(.*?)\]", output("readelf", "-d", module))
        allowed = {"libstdc++.so.6", "libm.so.6", "libgcc_s.so.1", "libc.so.6"}
    print(f"{target} {module.stat().st_size} bytes, exports={exports}, dependencies={deps}", flush=True)
    require(exports == ["rover_plugin_init"], "unexpected export table")
    require(deps and set(map(str.lower, deps)) <= allowed, "unexpected dependency")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("target", choices=("windows-x86", "windows-x64", "windows-arm64", "linux-x64"))
    parser.add_argument("--static-only", action="store_true", help="cross-build, do not load the module")
    args = parser.parse_args()
    package = args.build / "plugins" / "smart"
    filename = "smart.dll" if os.name == "nt" else "smart.so"
    require({p.name for p in package.iterdir()} == {"plugin.json", filename}, "unexpected package files")
    manifest = json.loads((package / "plugin.json").read_text(encoding="utf-8"))
    require(manifest == {
        "schema": 1, "id": "org.fsrover.smart", "name": "SMART", "version": "0.1.0",
        "target": args.target, "module": filename, "abi": {"major": 1, "min_minor": 0 if os.name == "nt" else 2},
        "handlers": [{"id": "health", "name": "SMART", "kind": "device_tool",
                      "device_kinds": ["physical"]}],
    }, "unexpected manifest")
    module = package / filename
    require(0 < module.stat().st_size <= 16 * 1024 * 1024, "module outside package size limit")
    audit(module, args.target)
    if args.static_only:
        return

    # Keep the build tree, user profile and system database untouched.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        plugin = root / "plugins" / "smart"
        shutil.copytree(package, plugin)
        home = root / "home"
        home.mkdir()
        env = dict(os.environ, HOME=str(home), USERPROFILE=str(home), XDG_CONFIG_HOME=str(home))
        suffix = ".exe" if os.name == "nt" else ""
        programs = [shutil.copy2(args.build / (name + suffix), root) for name in ("smartcheck", "smartdb")]
        for label, content in (
            ("clean", None),
            ("override", '{ "External", ".*", "", "", "-v 9,raw48,EXTERNAL" },\n'),
            ("malformed", "not a drive table\n"),
        ):
            print(label, flush=True)
            if content:
                for location in (root, plugin, home):
                    for name in ("drivedb.h", "drivedb-add.h", "smart_drivedb.h"):
                        (location / name).write_text(content, encoding="ascii")
            for program in programs:
                subprocess.run([program], cwd=root, env=env, check=True, timeout=30)


if __name__ == "__main__":
    main()
