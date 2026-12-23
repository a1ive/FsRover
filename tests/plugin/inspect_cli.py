# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise installed CliRover/LinuxRover with no physical I/O or elevation."""
import argparse
import hashlib
import io
import json
import math
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile

ENTROPY = "org.fsrover.entropy/file"
PE = "org.fsrover.pe/image"
EXIF = "org.fsrover.exif/metadata"
SMART = "org.fsrover.smart/health"
FLASH = "org.fsrover.flashid/identify"


def archive(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    return buf.getvalue()


def run(cli, *args, success=True):
    result = subprocess.run([cli, *args], capture_output=True, timeout=30)
    if success:
        assert result.returncode == 0 and not result.stderr, (args, result)
        return result.stdout
    assert result.returncode > 0 and not result.stdout and result.stderr, (args, result)
    return result.returncode


def check_linux_manifests(cli):
    # Explicit --inspect requests bypass extension matching.
    for name in ("pe", "cert"):
        template = Path(__file__).resolve().parents[2] / "plugins" / name / "plugin.json.in"
        expected = json.loads(template.read_text(encoding="utf-8"))
        expected.update(target="linux-x64", module=f"{name}.so")
        manifest = cli.parent / "plugins" / name / "plugin.json"
        assert json.loads(manifest.read_text(encoding="utf-8")) == expected, manifest


def check(cli, work):
    if cli.suffix != ".exe":
        check_linux_manifests(cli)
    sample = work / "sample.tar"
    tiff = struct.pack("<2sHIHHHIII", b"II", 42, 8, 1, 0x112, 3, 1, 6, 0)
    sample.write_bytes(archive({"inner.tar": archive({"one.tif": tiff}),
                                "data": bytes(range(256)) * 8193, "bad.exe": b"MZ"}))
    image = ["-f", sample]
    data = ["--inspect", ENTROPY, "(img0)/data"]
    result = json.loads(run(cli, *image, *data, "--json"))
    assert [r["values"][0]["value"] for r in result["records"] if r["kind"] == "field"] == [
        str(256 * 8193), 8]
    assert b"Bytes read" in run(cli, *image, *data)
    nested = json.loads(run(cli, *image, "--loop=(img0)/inner.tar", "--inspect=" + EXIF,
                            "--json", "(loop0)/one.tif"))
    assert any(v["type"] == "range" for r in nested["records"] for v in r["values"])
    for args in [
        [*data, "--no-plugins"], ["--json", "-l"], [*data, "--json", "-l"], [*data, "--inspect", ENTROPY],
        [*data, "--json", "--json"], ["--inspect", ENTROPY, "--json"],
        ["--inspect", PE, "(img0)/bad.exe"], ["--inspect", PE, "(img0)/data"],
        ["--inspect", ENTROPY, "(img0)/missing"], ["--inspect", ENTROPY, "(img0)0+"],
        ["--inspect", "org.fsrover.pdf/document", "(img0)/data"],
        ["--inspect", "org.fsrover.missing/file", "(img0)/data"],
        [*data, "--allow-device=org.fsrover.smart"],
        ["--inspect", SMART, "(img0)"], ["--inspect", FLASH, "(img0)"],
        ["--inspect", SMART, "--allow-device=org.fsrover.smart", "(img0)"],
    ]:
        run(cli, *image, *args, *([] if "--json" in args else ["--json"]), success=False)
    if cli.suffix != ".exe":
        run(cli, *image, *data, "--json", "--mount=img0", success=False)
    for handler, other in [(SMART, FLASH), (FLASH, SMART)]:
        for approval, name in [(other, "(hd0)"), (handler, "(hd0,gpt1)"), (handler, "/dev/sda")]:
            run(cli, "--inspect", handler, "--json", "--allow-device=" + approval.split("/")[0],
                name, success=False)

    # Isolate mutations from installed artifacts and any concurrent test.
    copy = work / cli.name
    shutil.copy2(cli, copy)
    assert b"data" in run(copy, *image, "-l", "(img0)/")
    assert b"data" in run(copy, *image, "--no-plugins", "-l", "(img0)/")
    run(copy, *image, *data, "--json", success=False)
    package = work / "plugins/entropy"
    shutil.copytree(cli.parent / "plugins/entropy", package)
    assert json.loads(run(copy, *image, *data, "--json")) == result
    for file in [package / "plugin.json", package / ("entropy.dll" if cli.suffix == ".exe" else "entropy.so")]:
        original = file.read_bytes()
        file.write_bytes(original + b" ")
        run(copy, *image, *data, "--json", success=False)
        file.write_bytes(original)
    print("PASS text, typed JSON, nested stream, failures, authorization and package integrity")


def real(cli, work, directory, output):
    # UEFI-Shell-2.2-25H1-RELEASE.iso and a 7-Zip extraction of that same image.
    iso = directory / "shell.iso"
    nested = work / "nested.tar"
    nested.write_bytes(archive({"shell.iso": iso.read_bytes()}))
    results = {"iso": hashlib.sha256(iso.read_bytes()).hexdigest()}
    for member in ["efi/boot/bootx64.efi", "Mosby_ia32.efi", "Mosby_aa64.efi"]:
        raw = (directory / "independent" / member).read_bytes()
        fields = {"sha256": hashlib.sha256(raw).hexdigest()}
        for handler in (PE, "org.fsrover.pe/directories", ENTROPY):
            args = ["--inspect", handler, "--json"]
            direct = json.loads(run(cli, "-f", iso, *args, "(img0)/" + member))
            loop = json.loads(run(cli, "-f", nested, "-p", "(img0)/shell.iso", *args, "(loop0)/" + member))
            assert direct == loop
            fields[handler] = direct
            for row in direct["records"]:
                for v in row["values"]:
                    if v["type"] == "range":
                        assert int(v["value"]["offset"]) + int(v["value"]["length"]) <= len(raw)
        pe = struct.unpack_from("<I", raw, 60)[0]
        assert raw[pe:pe + 4] == b"PE\0\0"
        values = {r["label"]: r["values"][0]["value"] for r in fields[PE]["records"] if r["kind"] == "field"}
        assert int(values["Signature + COFF"]["offset"]) == pe
        assert int(values["Machine"]) == struct.unpack_from("<H", raw, pe + 4)[0]
        assert int(values["Section table"]["offset"]) == pe + 24 + struct.unpack_from("<H", raw, pe + 20)[0]
        entropy = fields[ENTROPY]["records"][-1]["values"][0]
        freq = [raw.count(i) / len(raw) for i in range(256)]
        expected = -sum(p * math.log2(p) for p in freq if p)
        assert math.isclose(entropy["value"], expected, abs_tol=1e-12, rel_tol=0)
        # Different platform libm implementations can differ by a few ulps.
        entropy["value"] = round(entropy["value"], 12)
        results[member] = fields
    for path in ("README.txt", "missing.efi"):
        results[path] = run(cli, "-f", iso, "--inspect", PE, "--json", "(img0)/" + path, success=False)
    output.write_bytes(json.dumps(results, sort_keys=True, indent=2).encode())
    print("PASS ISO and nested ISO, three PE architectures, ranges, Shannon entropy and failures")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("cli", type=Path)
    parser.add_argument("--real", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        check(args.cli.resolve(), Path(folder))
        if args.real:
            assert args.output
            real(args.cli.resolve(), Path(folder), args.real, args.output)
