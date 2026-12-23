# SPDX-License-Identifier: GPL-3.0-or-later
"""Optional independent certificate fixtures. Requires cryptography >= 43."""
import argparse
import datetime as dt
from ipaddress import ip_address
import json
import tarfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs7

from cert import fields
from inspect_cli import archive, run


def create():
    cases = {}
    for i, key in enumerate((ec.generate_private_key(ec.SECP256R1()), rsa.generate_private_key(65537, 2048))):
        dn = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "测试, example"),
                        x509.NameAttribute(x509.NameOID.ORGANIZATIONAL_UNIT_NAME, "First"),
                        x509.NameAttribute(x509.NameOID.ORGANIZATIONAL_UNIT_NAME, "Second")])
        first = dt.datetime(1998 if not i else 2050, 3, 14, tzinfo=dt.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(dn).issuer_name(dn).public_key(key.public_key())
                .serial_number(0x80ff).not_valid_before(first).not_valid_after(first + dt.timedelta(days=10))
                .add_extension(x509.BasicConstraints(True, 2), True)
                .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, None, None), True)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.invalid"),
                               x509.IPAddress(ip_address("192.0.2.1")), x509.IPAddress(ip_address("2001:db8::1")),
                               x509.UniformResourceIdentifier("https://example.invalid/path")]), False)
                .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4.5.6"), b"\x05\x00"), True)
                .sign(key, hashes.SHA256()))
        cases[f"{i}.crt"] = cert.public_bytes(ser.Encoding.DER)
        cases[f"{i}.p7c"] = pkcs7.serialize_certificates([cert], ser.Encoding.DER)
        cases[f"{i}.p7s"] = (pkcs7.PKCS7SignatureBuilder().set_data(b"Rover test")
                             .add_signer(cert, key, hashes.SHA256())
                             .sign(ser.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature]))
    return archive(cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("sample", type=Path)
    args = parser.parse_args()
    if not args.sample.exists():
        args.sample.write_bytes(create())
    reports = {}
    with tarfile.open(args.sample) as tar:
        for i in range(2):
            der = tar.extractfile(f"{i}.crt").read()
            cert = x509.load_der_x509_certificate(der)
            for suffix in ("crt", "p7c", "p7s"):
                member = f"{i}.{suffix}"
                handler = "x509" if suffix == "crt" else "pkcs7"
                doc = json.loads(run(args.cli.resolve(), "-f", args.sample, "--inspect",
                                     "org.fsrover.cert/" + handler, "(img0)/" + member, "--json"))["records"]
                reports[member] = doc
                assert fields(doc, "SHA-256") == [cert.fingerprint(hashes.SHA256()).hex().upper()]
                assert fields(doc, "Not Before") == [str(int(cert.not_valid_before_utc.timestamp()))]
                assert fields(doc, "Serial Number") == [f"{cert.serial_number:X}"]
                assert fields(doc, "Key Bits") == [str(cert.public_key().key_size)]
                assert fields(doc, "OU") == ["First", "Second"] * 2
                assert fields(doc, "CN")[0] == "测试\\, example"
                now = dt.datetime.now(dt.timezone.utc)
                state = ("Expired" if now > cert.not_valid_after_utc else
                         "Not yet valid" if now < cert.not_valid_before_utc else "Within date range")
                assert fields(doc, "Validity (host clock)") == [state]
                assert fields(doc, "DNS") == ["example.invalid"]
                assert list(map(ip_address, fields(doc, "IP"))) == [ip_address("192.0.2.1"), ip_address("2001:db8::1")]
                assert fields(doc, "Key Usage") == ["Digital Signature", "Certificate Signing", "CRL Signing"]
                assert fields(doc, "Path Length") == ["2"]
                assert any(r["label"] == "Decoding" and r["values"][0]["severity"] == "warning" for r in doc)
                if suffix != "crt":
                    assert fields(doc, "Signer Count") == ["1" if suffix == "p7s" else "0"]
                if suffix == "p7s":
                    assert fields(doc, "Matching Certificate") == ["1"]
    args.sample.with_suffix("." + args.cli.stem + ".json").write_text(json.dumps(reports), encoding="utf8")
    print("PASS EC/RSA, expired and future validity, Unicode, SAN, KU, critical extension, P7C and detached P7S")
