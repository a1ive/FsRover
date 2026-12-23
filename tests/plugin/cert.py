# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the bundled certificate inspectors over TAR members via the real parser."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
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


def check(cli, work):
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
    (work / "leaf.der").write_bytes(leaf)
    (work / "reports.json").write_text(json.dumps(snapshots, sort_keys=True), encoding="utf8")
    print(f"PASS {len(cases)} TAR members, signed drivers, PEM, ranges, time, limits and malformed input")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        check(args.cli.resolve(), args.out)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            check(args.cli.resolve(), Path(tmp))
