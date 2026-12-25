"""Run in an unelevated VS x64 developer prompt after a Release x64 solution build."""
import argparse
from collections import Counter
import hashlib
import io
import json
import math
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

from run import BUILD, ROOT, compile_host

OUT = ROOT / "build/p2"
ARCHIVE = OUT / "entropy.tar"
NUPKG = ROOT / "packages/YY.NuGet.Import.Helper.1.0.2/YY.NuGet.Import.Helper.1.0.2.nupkg"


def generate():
    with tarfile.open(ARCHIVE, "w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in (
            ("empty.bin", b""),
            ("zero.bin", bytes(1024 * 1024 + 3)),
            ("uniform.bin", bytes(range(256)) * 4096),
            ("skew.bin", b"AAAB" * 65537),
            ("CliRover.exe", (BUILD / "CliRover.exe").read_bytes()),
        ):
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
        # Leave a large member for interactive cancellation. No large heap allocation.
        with tempfile.TemporaryFile(dir=OUT) as source:
            entry = tarfile.TarInfo("large.bin")
            entry.size = 256 * 1024 * 1024
            source.truncate(entry.size)
            source.seek(0)
            archive.addfile(entry, source)


def expected(source):
    counts = Counter()
    digest = hashlib.sha256()
    while block := source.read(1024 * 1024):
        counts.update(block)
        digest.update(block)
    size = sum(counts.values())
    # Equivalent form using natural logarithms and independent archive extraction.
    bits = None if not size else (
        math.log(size) - math.fsum(n * math.log(n) for n in counts.values()) / size
    ) / math.log(2)
    return size, bits, digest.hexdigest()


def check(plugins, archive, name, source):
    result = json.loads(subprocess.check_output(
        [OUT / "entropy_host.exe", plugins, archive, name], timeout=60))
    size, bits, digest = expected(source)
    assert result["bytes"] == size, (name, result)
    assert result["reads"] == (size + 1048575) // 1048576, (name, result)
    if bits is None:
        assert result["entropy"] is None
    else:
        assert math.isclose(result["entropy"], bits, abs_tol=1e-12, rel_tol=0), (name, result, bits)
    result.update(archive=archive.name, file=name, sha256=digest, reference=bits)
    print(json.dumps(result), flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    if not args.skip_build:
        compile_host("entropy_host", OUT)
    generate()
    results = []
    with tempfile.TemporaryDirectory(dir=OUT) as temp:
        plugins = OUT / temp
        package = plugins / "entropy"
        package.mkdir()
        for file in ["entropy.dll", "plugin.json"]:
            shutil.copyfile(BUILD / "plugins/entropy" / file, package / file)
        for mode in ["--inject", "--cancel"]:
            subprocess.run([OUT / "entropy_host.exe", plugins, ARCHIVE, mode], timeout=30, check=True)
        with tarfile.open(ARCHIVE) as tar:
            for name in tar.getnames():
                with tar.extractfile(name) as source:
                    results.append(check(plugins, ARCHIVE, name, source))
        with zipfile.ZipFile(NUPKG) as package:
            name = "YY.NuGet.Import.Helper.nuspec"
            with package.open(name) as source:
                results.append(check(plugins, NUPKG, name, source))
    (OUT / "measurements.json").write_text(json.dumps(results, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
