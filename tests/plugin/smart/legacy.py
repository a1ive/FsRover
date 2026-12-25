# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline comparison only. Build a throwaway copy of the libcdi 9.9.5 reference."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUT = Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else ROOT / "build/p54/legacy"
SOURCE = OUT / "src"
REF = ROOT / "ref/libcdi"


def prepare():
    version = (REF / "version.h").read_text(encoding="utf-8-sig")
    for key, number in zip(("MAJOR", "MINOR", "MICRO"), (9, 9, 5)):
        if f"LIBCDI_{key}_VERSION {number}\n" not in version:
            raise ValueError("Expected the reviewed libcdi 9.9.5 reference")
    shutil.copytree(REF, SOURCE, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns(".git", ".vs", "x64", "*.user"))
    project = SOURCE / "libcdi.vcxproj"
    xml = project.read_text(encoding="utf-8-sig")
    xml = xml.replace("..\\packages\\", str(ROOT / "packages") + "\\")
    project.write_text(xml, encoding="utf-8-sig")
    cpp = SOURCE / "AtaSmart.cpp"
    s = cpp.read_text(encoding="utf-8-sig")
    # The replacements assume this exact implementation after newline normalization.
    if hashlib.sha256(s.encode()).hexdigest() != "876164ad0ccad8b266beca46cbb2fd61233a8d9050681f0dca72540e36c9b09d":
        raise ValueError("Review the changed AtaSmart.cpp before using offline replay")
    replacements = {
        "Init": """
    IDENTIFY_DEVICE ata = {}, nvme = {};
    int a, b;
    DWORD mb;
    FILE *meta = nullptr;
    if (fopen_s(&meta, "targets.txt", "r") || fscanf_s(meta, "%d %d %lu", &a, &b, &mb) != 3)
        abort();
    fclose(meta);
    Replay("ata.id", &ata, 512);
    Replay("nvme.id", &nvme, 4096);
    m_bNVMeStorageQuery = TRUE;
    if (!AddDisk(a, -1, -1, -1, 0xa0, CMD_TYPE_PHYSICAL_DRIVE, &ata)
        || !AddDiskNVMe(b, -1, -1, -1, 0, CMD_TYPE_NVME_STORAGE_QUERY, &nvme, &mb))
        abort();""",
        "GetSmartAttributePd": 'Replay("ata.data", asi->SmartReadData, 512); return FillSmartData(asi);',
        "GetSmartThresholdPd": 'Replay("ata.thr", asi->SmartReadThreshold, 512); return FillSmartThreshold(asi);',
        "GetSmartAttributeNVMeStorageQuery": """
    Replay("nvme.data", asi->SmartReadData, 512);
    BYTE id[4096];
    Replay("nvme.id", id, sizeof(id));
    asi->IsNvmeThresholdSupported = IsNVMeTemperatureThresholdDefined(id);
    asi->IsNvmeThermalManagementSupported = IsNVMeThermalManagementTemperatureDefined(id);
    return TRUE;""",
        "GetNvMeIdentifyControllerData": 'Replay("nvme.id", outBuffer, 4096); return TRUE;',
        "ControlSmartStatusPd": "abort();",
        "WakeUp": "abort();",
    }
    for name, body in replacements.items():
        start = s.index("\n{", s.index("CAtaSmart::" + name + "("))
        end = s.index("\n}", start)
        s = s[:start] + "\n{\n\t" + body.replace("    ", "\t") + s[end:]
    # Device access must be impossible even if another code path is taken.
    s = s.replace("GetTransferModePCIe(asi.CurrentTransferMode, asi.MaxTransferMode, "
                  "GetPCIeSlotSpeed(physicalDriveId, true));", "{}")
    marker = "CAtaSmart::CAtaSmart()"
    s = s.replace(marker, """
extern "C" __declspec(dllexport) int rover_offline_only() { return 1; }
static void Replay(const char *path, void *dst, size_t length)
{
	FILE *f = nullptr;
	if (fopen_s(&f, path, "rb") || fread(dst, 1, length, f) != length || fgetc(f) != EOF)
		abort();
	fclose(f);
}
static HANDLE StopOpen(...) { abort(); }
static BOOL StopIo(...) { abort(); }
#define CreateFileW StopOpen
#define DeviceIoControl StopIo
""" + marker)
    cpp.write_bytes(s.replace("\n", "\r\n").encode("utf-8-sig"))
    subprocess.run(["msbuild", project, "/nr:false", "/p:Configuration=Release", "/p:Platform=x64",
                    "/p:TargetName=offline-cdi", f"/p:OutDir={OUT}\\", f"/p:IntDir={OUT}\\obj\\",
                    "/v:minimal"], check=True)


def dialog():
    build = ROOT / "build/x64"
    sdk = ROOT / "packages/Microsoft.Web.WebView2.1.0.3650.58/build/native"
    shutil.copyfile(OUT / "offline-cdi.dll", OUT / "libcdi.dll")
    subprocess.run(["cl", "/nologo", "/MT", "/W4", "/WX", "/utf-8", "/std:c++20", "/EHsc",
                    "/DUNICODE", "/D_UNICODE", f"/I{ROOT / 'FsRover'}", f"/I{ROOT / 'grub/rover'}",
                    HERE / "legacy.cpp", build / "FsRover/FsRover.res", "/Felegacy.exe", "/link",
                    "/ltcg", "/subsystem:console",
                    *(p for p in sorted((build / "FsRover").glob("*.obj")) if p.stem != "smartdlg"),
                    build / "grub.lib", build / "filetype.lib", "shell32.lib", "user32.lib", "gdi32.lib",
                    "advapi32.lib", "ole32.lib", "uuid.lib", sdk / "x64/WebView2LoaderStatic.lib",
                    "version.lib", "shlwapi.lib"], cwd=OUT, check=True)


if __name__ == "__main__":
    prepare()
    dialog()
