# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the bundled certificate inspectors over TAR members via the real parser."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import shutil
import struct
import tempfile

from inspect_cli import archive, run

ROOT = Path(__file__).resolve().parents[2]
DRIVERS = ROOT / "FsRover/dokan/prebuilt"


def fixtures():
    # Pinned offsets in the checked-in x64 Dokan driver, independent of Rover.
    image = (DRIVERS / "x64/dokan2.sys").read_bytes()
    assert struct.unpack_from("<II", image, 400) == (388096, 10400)
    return image, image[388104:398496], image[388245:389898], image[389898:391774]


def pem(label, der):
    return b"-----BEGIN " + label + b"-----\n" + base64.encodebytes(der) + b"-----END " + label + b"-----"


def fields(doc, label):
    return [r["values"][0]["value"] for r in doc if r["label"] == label and r["kind"] == "field"]


def package_checks(cli, sample):
    handler = ["-f", sample, "--inspect", "org.fsrover.cert/x509", "(img0)/leaf.der", "--json"]
    assert run(cli, *handler, "--no-plugins", success=False) in (1, 2)
    # Only mutate an isolated copy. A missing or changed package must not
    # disable ordinary browsing, or publish a partial certificate report.
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / cli.name
        shutil.copy2(cli, copy)
        package = copy.parent / "plugins/cert"
        module = "cert.dll" if cli.suffix.lower() == ".exe" else "cert.so"

        def rejected():
            assert run(copy, *handler, success=False) == 1
            assert b"leaf.der" in run(copy, "-f", sample, "-l", "(img0)/")

        rejected()
        shutil.copytree(cli.parent / "plugins/cert", package)
        assert {p.name for p in package.iterdir()} == {"plugin.json", module}
        for filename in ("plugin.json", module):
            file = package / filename
            original = file.read_bytes()
            file.unlink()
            rejected()
            file.write_bytes(original + b" ")
            rejected()
            file.write_bytes(original)
            assert fields(json.loads(run(copy, *handler))["records"], "Total Certificates") == ["1"]
    print("PASS disabled, missing and modified certificate packages, listing and recovery")


def gtk_checks(host, work, cases, snapshots):
    nested = work / "nested.tar"
    names = ("bundle.pem", "signed.p7b", "x64.sys", "leaf.der")
    members = {name: cases[name] for name in (*names, "bad.pem", "too-many.sys")}
    nested.write_bytes(archive({"inner.tar": archive(members)}))
    results = run(host, nested).splitlines()
    for name, raw in zip(names, results, strict=True):
        assert json.loads(raw)["records"] == snapshots[name], name
    print("PASS GTK backend and CLI report equality, nesting, cancel, failures, detach and reopen")


def check(cli, work, gtk=None):
    image, signed, leaf, ca = fixtures()
    assert hashlib.sha256(leaf).hexdigest().startswith("a8bd8c7c3673e469")
    one, two = pem(b"CERTIFICATE", leaf), pem(b"CERTIFICATE", ca)
    key = b"-----BEGIN PRIVATE KEY-----\nDO_NOT_DECODE_OR_DISPLAY\n-----END PRIVATE KEY-----"
    mixed = key + b"\n" + one + b"\r\n" + two
    cases = {"leaf.der": leaf, "bundle.pem": mixed, "data.bin": ca, "signed.p7b": signed,
             "block.pem": pem(b"PKCS7", signed), "bad.cer": leaf[:-1], "extra.der": leaf + b"\0",
             "secret.pem": key, "wrong.der": signed, "truncated.p7s": signed[:-10],
             "bad.pem": one + b"\n" + two[:-1], "padding.pem": one.replace(b"MI", b"=I", 1),
             "limit.pem": (one + b"\n") * 257, "unknown.der": b"\x30\x80\x30\x00",
             "large.der": leaf + bytes(16 * 1024 * 1024), "plain.exe": b"plain"}
    # Put the end of "-----BEGIN " on either side of the probe boundary,
    # then place the entire marker beyond it. Keep real DER payloads.
    offsets = (65525, 65526, 65536, 65537)
    for offset in offsets:
        comment = b"#" * (offset - 1) + b"\n"
        cases[f"x509-{offset}.pem"] = comment + one
        cases[f"pkcs7-{offset}.pem"] = comment + cases["block.pem"]
    cases["plain.pem"] = b"# no certificate\n" * 4096
    for arch in ("x64", "x86", "ARM64"):
        cases[arch + ".sys"] = (DRIVERS / arch / "dokan2.sys").read_bytes()

    def patch(offset, value):
        return image[:offset] + struct.pack("<I", value) + image[offset + 4:]

    cases.update({"empty.sys": image[:400] + bytes(8) + image[408:388096],
                  "short.sys": image[:-1], "small.sys": patch(388096, 7),
                  "bad.sys": patch(388096, 0xffffffff), "overlap.sys": patch(400, 4096),
                  "unaligned.sys": patch(400, 388097), "too-many.sys": patch(404, 10400 * 33) + image[388096:] * 32,
                  "multi.sys": patch(404, 20800) + image[388096:],
                  "unknown.sys": patch(388100, 0x00090200)})
    sample = work / "cert.tar"
    sample.write_bytes(archive(cases))
    snapshots = {}

    def inspect(handler, name, ok=True):
        args = ["-f", sample, "--inspect", "org.fsrover.cert/" + handler, "(img0)/" + name]
        raw = run(cli, *args, "--json", success=ok)
        if not ok:
            assert raw == 1, (name, raw)
            return
        assert b"DO_NOT_DECODE" not in raw
        doc = json.loads(raw)["records"]
        assert fields(doc, "Verification") == ["Not performed"]
        snapshots[name] = doc
        for row in doc:
            for cell in row["values"]:
                if cell["type"] == "range":
                    v = cell["value"]
                    assert 0 < int(v["length"]) <= len(cases[name]) - int(v["offset"])
        return doc

    der = inspect("x509", "leaf.der")
    assert fields(der, "SHA-256") == [hashlib.sha256(leaf).hexdigest().upper()]
    assert fields(der, "SHA-1") == [hashlib.sha1(leaf).hexdigest().upper()]
    assert fields(der, "Key Bits") == ["2048"]
    assert fields(der, "Not Before") == ["1752698901"]
    assert fields(der, "CN")[0] == "Microsoft Windows Hardware Compatibility Publisher"
    assert fields(der, "Certificate DER") == [{"offset": "0", "length": str(len(leaf))}]
    text = run(cli, "-f", sample, "--inspect", "org.fsrover.cert/x509", "(img0)/leaf.der")
    assert b"2025-07-16 20:48:21 UTC" in text
    inspect("x509", "data.bin")
    bundle = inspect("x509", "bundle.pem")
    assert fields(bundle, "Total Certificates") == ["2"]
    assert fields(bundle, "Certificate #1") == ["Certificate #2"]
    assert fields(bundle, "PEM Range") == [{"offset": str(mixed.index(block)), "length": str(len(block))}
                                           for block in (one, two)]
    assert not fields(bundle, "Certificate DER")
    assert fields(bundle, "SHA-256")[0] == fields(der, "SHA-256")[0]
    for name in ("signed.p7b", "block.pem"):
        doc = inspect("pkcs7", name)
        assert fields(doc, "Embedded Certificates") == ["2", "2"]
        assert fields(doc, "Matching Certificate") == ["1", "3"]
        assert fields(doc, "Timestamp (unverified)") == ["1759092393"]
        if name.endswith("pem"):
            assert not fields(doc, "Signature Bytes")
    for handler, block in (("x509", one), ("pkcs7", cases["block.pem"])):
        for offset in offsets:
            doc = inspect(handler, f"{handler}-{offset}.pem")
            assert fields(doc, "PEM Range") == [{"offset": str(offset), "length": str(len(block))}]
            if handler == "x509":
                assert fields(doc, "SHA-256") == fields(der, "SHA-256")
            else:
                assert fields(doc, "Matching Certificate") == fields(snapshots["block.pem"], "Matching Certificate")
    for name, offset in (("x64.sys", 388096), ("x86.sys", 344064), ("ARM64.sys", 397824)):
        doc = inspect("authenticode", name)
        assert fields(doc, "Certificate Table") == [{"offset": str(offset), "length": "10400"}]
        assert fields(doc, "Total Certificates") == ["4"]
        assert fields(doc, "Signer Count") == ["1", "1"]
        assert fields(doc, "File Digest Algorithm")[0].startswith("SHA-256")
        for v, sha in zip(fields(doc, "Certificate DER"), fields(doc, "SHA-256"), strict=True):
            p, n = int(v["offset"]), int(v["length"])
            assert hashlib.sha256(cases[name][p:p+n]).hexdigest().upper() == sha
    assert fields(inspect("authenticode", "empty.sys"), "Total Certificates") == ["0"]
    assert fields(inspect("authenticode", "unknown.sys"), "Decoding")[0].startswith("Unsupported")
    assert fields(inspect("authenticode", "multi.sys"), "Table Entries") == ["2"]
    for name in cases.keys() - snapshots.keys():
        handler = ("authenticode" if name.endswith((".sys", ".exe")) else
                   "pkcs7" if name.endswith(".p7s") else "x509")
        inspect(handler, name, False)
    package_checks(cli, sample)
    if gtk:
        gtk_checks(gtk, work, cases, snapshots)
    (work / "leaf.der").write_bytes(leaf)
    (work / "reports.json").write_text(json.dumps(snapshots, sort_keys=True), encoding="utf8")
    print(f"PASS {len(cases)} TAR members, signed drivers, PEM, ranges, time, limits and malformed input")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--gtk", type=Path, help="path to cert_gtk_check")
    args = parser.parse_args()
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        check(args.cli.resolve(), args.out, args.gtk)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            check(args.cli.resolve(), Path(tmp), args.gtk)
