"""Compare the shipping PE handlers and host JSON with pefile on logical TAR members."""
import hashlib
import io
import json
import struct
import subprocess
import tarfile

import pefile
from run import ROOT, BUILD, compile_host

OUT = ROOT / "build/p3"


def span(offset, length):
    return {"offset": str(offset), "length": str(length)}


def compare(data, image, directories):
    pe = pefile.PE(data=data, fast_load=True)
    fh, opt = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    fields = {r["label"]: r["values"][0]["value"] for r in image if r["kind"] == "field"}
    assert fields == {
        "Format": "PE32+" if opt.Magic == 0x20B else "PE32",
        "Signature + COFF": span(pe.DOS_HEADER.e_lfanew, 24),
        "Architecture": {0x14C: "x86", 0x8664: "x64"}[fh.Machine],
        "Machine": str(fh.Machine), "NumberOfSections": str(fh.NumberOfSections),
        "TimeDateStamp": str(fh.TimeDateStamp), "Characteristics": str(fh.Characteristics),
        "OptionalHeader": span(opt.get_file_offset(), fh.SizeOfOptionalHeader),
        "ImageBase": str(opt.ImageBase), "AddressOfEntryPoint (RVA)": str(opt.AddressOfEntryPoint),
        "SizeOfImage": str(opt.SizeOfImage), "SizeOfHeaders": str(opt.SizeOfHeaders),
        "Subsystem": str(opt.Subsystem),
        "Section table": span(pe.sections[0].get_file_offset(), len(pe.sections) * 40),
    }
    assert image[1]["depth"] == 1 and image[2]["depth"] == 2
    rows = [r["values"] for r in image if r["kind"] == "row"]
    for row, s in zip(rows, pe.sections, strict=True):
        raw = span(s.PointerToRawData, s.SizeOfRawData) if s.SizeOfRawData else "-"
        assert [v["value"] for v in row] == [
            s.Name.split(b"\0")[0].decode(), str(s.VirtualAddress), str(s.Misc_VirtualSize),
            str(s.SizeOfRawData), raw, str(s.Characteristics)]
        assert row[3]["type"] == "size" and row[4]["type"] == ("range" if raw != "-" else "text")
    assert directories[1]["values"][0]["value"] == str(opt.NumberOfRvaAndSizes)
    rows = [r["values"] for r in directories if r["kind"] == "row"]
    for i, (row, directory) in enumerate(zip(rows, opt.DATA_DIRECTORY, strict=True)):
        assert [v["value"] for v in row[1:]] == [
            "File offset" if i == 4 else "RVA", str(directory.VirtualAddress), str(directory.Size),
            span(directory.get_file_offset(), 8)]


def archive(path, files):
    with tarfile.open(path, "w") as tar:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))


def main():
    OUT.mkdir(exist_ok=True)
    compile_host("pe_host", OUT)
    real = {"cli.exe": (BUILD / "CliRover.exe").read_bytes(),
            "gui32.dll": (ROOT / "build/Win32/plugins/entropy/entropy.dll").read_bytes(),
            "renamed.bin": (BUILD / "plugins/pe/pe.dll").read_bytes()}
    data = real["cli.exe"]
    pe = pefile.PE(data=data, fast_load=True)
    coff, opt = pe.FILE_HEADER.get_file_offset(), pe.OPTIONAL_HEADER.get_file_offset()
    section = pe.sections[0].get_file_offset()

    def patch(offset, value, fmt="<I"):
        out = bytearray(data)
        struct.pack_into(fmt, out, offset, value)
        return bytes(out)

    bad = {"plain.exe": (b"plain text", -3), "empty.bin": (b"", -3),
           "tiny.exe": (b"MZ", -10), "short.exe": (data[:section + 10], -10),
           "tail.exe": (data[:section + 400], -10),
           "nt.exe": (patch(60, 0xFFFFFFFE), -10),
           "overlap.exe": (patch(section + 20, 1), -10),
           "raw.exe": (patch(section + 20, 0xFFFFFFFE), -10),
           "sections.exe": (patch(coff + 2, 97, "<H"), -8),
           "optional.exe": (patch(coff + 16, 4097, "<H"), -8),
           "count.exe": (patch(opt + 108, 0xFFFFFFFF), -8),
           "small.exe": (patch(coff + 16, 112, "<H"), -10)}
    warning = patch(opt + 112 + 8, 0xFFFFFFFF)
    samples = {**real, **{k: v[0] for k, v in bad.items()}, "warn.exe": warning,
               "none.exe": patch(opt + 108, 0), "odd.exe": patch(section + 20, 0x403),
               "bss.exe": patch(section + 16, 0), "name.exe": patch(section, 0xFF, "<B")}
    archive(OUT / "pe.tar", samples)
    archive(OUT / "replacement.tar", {"cli.exe": b"XX"})
    cmd = [OUT / "pe_host.exe", BUILD / "plugins", OUT / "pe.tar", OUT / "replacement.tar", *samples]
    output = subprocess.check_output(cmd, cwd=OUT, timeout=90).decode("utf8")
    lines = iter(output.strip().splitlines())
    fields = json.loads(next(lines))["records"]
    assert fields[0]["label"] == 'a"b\n\\'
    assert [r["values"][0]["value"] for r in fields] == [
        str(2**64 - 1), str(-(2**63)), str(-(2**63)), 1.2345678901234567, "008AFF"]
    assert fields[-1]["values"][0]["severity"] == "error"
    assert next(lines) == ""
    print("PASS typed JSON, escaping, invalid UTF-8, limits, source replacement")
    results = {}
    for name, data in samples.items():
        reports = []
        for handler in ("image", "directories"):
            status, payload = next(lines).split(" ", 1)
            assert int(status) == bad.get(name, (None, 0))[1], (name, handler, status)
            records = json.loads(payload)["records"]
            if int(status):
                assert not records
            else:
                assert records[0]["label"] == name
            reports.append(records)
        image, directories = reports
        if name in real:
            compare(data, image, directories)
        if name in ("bss.exe", "name.exe"):
            row = next(r["values"] for r in image if r["kind"] == "row")
            if name == "bss.exe":
                assert row[4]["type"] == "text" and row[4]["value"] == "-"
            else:
                assert row[0]["severity"] == "warning" and row[0]["type"] == "bytes"
                assert bytes.fromhex(row[0]["value"]) == data[section:section+8]
        if name == "warn.exe":
            assert directories[4]["values"][2]["severity"] == "warning"
        if name == "none.exe":
            assert directories[-1]["kind"] == "table" and len(directories) == 3
        results[name] = dict(sha256=hashlib.sha256(data).hexdigest(), status=int(status),
                             image=image, directories=directories)
        print("PASS", name, status, results[name]["sha256"] if name in real else "")
    assert not list(lines)
    (OUT / "reports.json").write_text(json.dumps(results, indent=2), encoding="utf8")
    print("PASS pefile", pefile.__version__, "both handlers on", len(samples), "members")


if __name__ == "__main__":
    main()
