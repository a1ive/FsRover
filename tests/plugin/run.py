"""Run after Release x64 in an x64 VS developer prompt, without elevation."""
import argparse
import ctypes
import io
import json
import msvcrt
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUILD = ROOT / "build/x64"
OUT = ROOT / "build/p1"
OUT.mkdir(exist_ok=True)


def run(*cmd, cwd=OUT):
    subprocess.run(cmd, cwd=cwd, check=True, timeout=180)


def compile_probes():
    flags = ["cl", "/nologo", "/MT", "/W4", "/WX", "/utf-8", f"/I{ROOT / 'sdk'}"]
    run(*flags, "/LD", HERE / "dependency.c", "/Fep1_dependency.dll")
    # A code-bearing PE, since the loader can map foreign resource-only DLLs.
    x86 = Path(shutil.which("cl")).parent.parent / "x86/cl.exe"
    run(x86, "/nologo", "/c", "/Zl", "/GS-", "/Foforeign.obj", HERE / "dependency.c")
    run("link", "/nologo", "/dll", "/noentry", "/machine:x86", "/out:foreign.dll", "foreign.obj")
    for name, options in (("sample.c", ["/TC", "/std:clatest"]),
                          ("sample.cpp", ["/TP", "/std:c++20", "/EHsc"]),
                          ("missing", ["/TC", "/std:clatest", "/DMISSING_DEP"])):
        run(*flags, "/LD", *options, HERE / "inspector.c", f"/Fe{name}.dll")
        exports = subprocess.check_output(["dumpbin", "/exports", OUT / f"{name}.dll"])
        assert b" rover_plugin_init" in exports
    compile_host("host", OUT)


SDK = ROOT / "packages/Microsoft.Web.WebView2.1.0.3650.58/build/native"


def compile_host(name, out, *, replace_loader=False, web=False, shell=False, bitmap=False):
    run("cl", "/nologo", "/MT", "/W4", "/WX", "/utf-8", "/std:c++20", "/EHsc",
        f"/I{ROOT / 'FsRover'}", f"/I{ROOT / 'grub/rover'}", HERE / f"{name}.cpp",
        *([f"/I{SDK / 'include'}", "/DUNICODE", "/D_UNICODE"] if web else []),
        *(["/DUNICODE", "/D_UNICODE", BUILD / "FsRover/FsRover.res"] if shell or bitmap else []),
        *([f"/I{BUILD / 'FsRover'}", "/DTEST_TOKEN"] if replace_loader else []),
        f"/Fe{name}.exe", "/link", "/ltcg", "/subsystem:console",
        *(p for p in sorted((BUILD / "FsRover").glob("*.obj"))
          if (not replace_loader or p.name != "pluginhost.obj") and (not web or p.name != "webview.obj")
          and (not shell or p.name != "shellview.obj") and (not bitmap or p.name != "bitmapview.obj")),
        BUILD / "grub.lib", BUILD / "filetype.lib",
        "shell32.lib", "user32.lib", "gdi32.lib", "advapi32.lib", "ole32.lib", "uuid.lib",
        SDK / "x64/WebView2LoaderStatic.lib",
        "version.lib", "shlwapi.lib", cwd=out)


def images():
    with tarfile.open(OUT / "sample.tar", "w") as archive:
        data = bytes(range(256)) * 4097 + b"tail"
        entry = tarfile.TarInfo("sample.bin")
        entry.size = len(data)
        archive.addfile(entry, io.BytesIO(data))
        archive.add(HERE / "inspector.c", arcname="example.txt")
    with tarfile.open(OUT / "sample.tar") as archive:
        (OUT / "reference.bin").write_bytes(archive.extractfile("sample.bin").read())
    sparse_tar(OUT / "big.tar")


def sparse_tar(path):
    with path.open("wb") as f:
        returned = ctypes.c_ulong()
        handle = ctypes.c_void_p(msvcrt.get_osfhandle(f.fileno()))
        if not ctypes.windll.kernel32.DeviceIoControl(handle, 0x900C4, None, 0, None, 0,
                                                       ctypes.byref(returned), None):
            raise ctypes.WinError()
        tail = b"past four GiB"
        entry = tarfile.TarInfo("large.bin")
        entry.size = 2**32 + 13 + len(tail)
        f.write(entry.tobuf(format=tarfile.USTAR_FORMAT))
        f.seek(512 + entry.size - len(tail))
        f.write(tail + bytes(2048))


def fixtures(root):
    def package(name, source="sample.c.dll", **fields):
        folder = root / name
        folder.mkdir()
        shutil.copyfile(OUT / source, folder / "test.dll")
        manifest = dict(schema=1, id=name, name=name, version="1", target="windows-x64",
                        abi=dict(major=1, min_minor=0), module="test.dll",
                        handlers=[dict(id="sample", kind="inspector", name="Sample")])
        manifest.update(fields)
        path = folder / "plugin.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        return path

    package("sample.c")
    package("sample.cpp", "sample.cpp.dll")
    package("entry", "p1_dependency.dll")
    # Real x86 PE presented as x64. Loader must reject it before initialization.
    package("x86", "foreign.dll")
    package("missing", "missing.dll")
    package("wrong", target="windows-x86")
    package("dup1", id="dup")
    package("dup2", id="dup")
    package("bad").write_text('{"schema":1,}', encoding="utf-8")
    package("duplicate").write_text('{"id":1,"\\u0069d":2}', encoding="utf-8")
    package("escape", module="../test.dll")
    package("absolute", module="C:\\test.dll")
    package("new", abi=dict(major=1, min_minor=3))
    package("oversize").write_bytes(b"x" * 65537)
    package("invalid").write_bytes(b"\xff")
    package("viewer", handlers=[dict(id="pages", name="Pages", kind="viewer")])
    package("handlers", handlers=[dict(id="x", name="Sample", kind="inspector")] * 2)
    package("signature", handlers=[dict(id="x", name="Sample", kind="inspector",
                                        signatures=[dict(offset=65535, hex="1234")])])
    return 12


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mount", action="store_true", help="use a free WinFsp drive letter")
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()
    if not args.skip_build:
        compile_probes()
    images()
    with tempfile.TemporaryDirectory(dir=OUT) as temp:
        root = Path(temp)
        rejected = fixtures(root)
        run(OUT / "host.exe", root, OUT / "sample.tar", OUT / "big.tar", OUT / "reference.bin",
            str(rejected), *(["--mount"] if args.mount else []))
