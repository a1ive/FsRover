"""Build the native elevation probe and run the isolated token simulation."""
import hashlib
import io
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile

from run import BUILD, ROOT, compile_host

OUT = ROOT / "build/plugin-trust"
OUT.mkdir(exist_ok=True)


def fixtures(base):
    exe = (BUILD / "FsRover.exe").read_bytes()
    for name in ("entropy", "pe", "exif"):
        package = base / "plugins" / name
        package.mkdir(parents=True)
        for file in (name + ".dll", "plugin.json"):
            data = (BUILD / "plugins" / name / file).read_bytes()
            assert hashlib.sha256(data).hexdigest().upper().encode() in exe
            (package / file).write_bytes(data)
    for case in ("image", "manifest", "extra", "foreign", "changed", "late"):
        package = base / case / ("other" if case == "foreign" else "entropy")
        shutil.copytree(base / "plugins/entropy", package)
    for file in ("image/entropy/entropy.dll", "manifest/entropy/plugin.json"):
        with (base / file).open("ab") as out:
            out.write(b" ")
    shutil.copyfile(base / "plugins/entropy/entropy.dll", base / "extra/entropy/private.dll")
    web = base / "web/provider"
    web.mkdir(parents=True)
    (web / "plugin.json").write_text(
        '{"schema":1,"abi":{"major":1,"min_minor":1},"id":"org.test.web","name":"Web","version":"1",'
        '"target":"windows-x64","module":"web.dll","handlers":[{"id":"page","name":"Page","kind":"web_viewer"}]}',
        encoding="utf-8")
    with tarfile.open(base / "sample.tar", "w") as archive:
        archive.add(BUILD / "CliRover.exe", arcname="test.exe")
        data = struct.pack("<2sHIHHHIII", b"II", 42, 8, 1, 0x112, 3, 1, 6, 0)
        entry = tarfile.TarInfo("test.tif")
        entry.size = len(data)
        archive.addfile(entry, io.BytesIO(data))


if __name__ == "__main__":
    compile_host("trust_host", OUT)
    simulation = OUT / "simulation"
    simulation.mkdir(exist_ok=True)
    compile_host("trust_host", simulation, replace_loader=True)
    base = Path(tempfile.mkdtemp(dir=OUT))
    fixtures(base)
    subprocess.run([simulation / "trust_host.exe", base], check=True, timeout=30)
    print("Real elevated probe (run from an administrator prompt):")
    print(f'& "{OUT / "trust_host.exe"}" "{base}"')
