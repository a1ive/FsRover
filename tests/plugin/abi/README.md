# Plugin ABI regression

The `plugin-abi` test covers the frozen 1.x prefixes. It runs without the GUI,
administrator access, physical devices, a Git history or a network connection.
The fixtures are for testing only. No install or package step includes them.

## Run locally

Use a VS 2026 developer PowerShell with CMake and Python 3.10 or newer.
From the repository root on an x64 Windows builder, run

```powershell
foreach ($platform in 'x64','Win32','ARM64') {
    $out = "build/plugin-abi/$platform"
    $staticOnly = if ($platform -eq 'ARM64') { 'ON' } else { 'OFF' }
    cmake -S tests/plugin/abi -B $out -G "Visual Studio 18 2026" -A $platform "-DABI_STATIC_ONLY=$staticOnly"
    if ($LASTEXITCODE) { throw "Configure failed on $platform" }
    cmake --build $out --config Release --parallel
    if ($LASTEXITCODE) { throw "Compile failed on $platform" }
    ctest --test-dir $out -C Release --verbose --no-tests=error
    if ($LASTEXITCODE) { throw "ABI test failed on $platform" }
}
```

On a native ARM64 system set `ABI_STATIC_ONLY=OFF` to enable loading.
The cross build compiles the layout assertions, hosts and modules, then checks
the PE machine and export tables without running any ARM64 code.

Linux x64 builds with testing enabled include the test in CTest. Alternatively,
run the standalone suite with CMake, C and C++ compilers, Python and binutils.

```sh
cmake -S tests/plugin/abi -B build/plugin-abi/linux -DCMAKE_BUILD_TYPE=Release
cmake --build build/plugin-abi/linux --parallel
ctest --test-dir build/plugin-abi/linux -V --no-tests=error
```

## SDK release check

The `plugin-sdk` test runs [package_sdk.py](../../../scripts/package_sdk.py)
and leaves `FsRover-Plugin-SDK-1.2.zip` in the ABI test build directory.
It extracts the ZIP outside the checkout, builds the [example](../../../sdk/README.md)
using only the extracted SDK, then verifies the generated manifest, machine
and exports. Native runs use the product manifest reader and isolated parser
with a synthetic stream. They cover empty input, short reads, unknown size, the 16-byte
limit, report bytes and range, and an I/O failure with no partial report.
This requires the same parser restrictions as the product (AppContainer on
Windows or sealed memory files, Landlock and seccomp on Linux).

Windows tag builds publish the tested x64 job's target-independent ZIP
alongside the three application archives. The release notes include its
SHA-256. Retain the actual release assets for future compatibility tests.

## Coverage

The four [baselines](baseline/) record the target, export names, structure sizes
and alignments. Each field has a pair of byte counts `[offset, size]`.
The measurements come from the 1.2 SDK at `a2df233` and match the pre-change
default layouts at `a013d0a`. [layout.py](layout.py) generates assertions from
these files in the build tree. It never updates a baseline. C and C++ each
compile the 19 structures and 136 fields including nested union members
under default packing and limits of 1, 2, 4, 8 and 16 bytes. The surrounding
packing must survive inclusion of the SDK. [contract.h](contract.h) checks
field types, constants, version prefixes and exact function signatures.
MSVC x86 uses `/Gz` for these checks to make a missing `__cdecl` visible.

[compatibility.cpp](compatibility.cpp) builds three callers against the archived
headers and one against the current SDK and product registration code. Each
caller loads the archived modules and another set compiled against the working
SDK. Each column below is exercised twice per row, yielding 18 successful runs
and 6 required refusals on each runnable target.

| Caller | 1.0 Entropy | 1.1 PDF | 1.2 Device |
|---|---|---|---|
| 1.0 | Inspect | Reject | Reject |
| 1.1 | Inspect | Read | Reject |
| 1.2 | Inspect | Read | Locate |
| Current | Inspect | Read | Locate |

The inspector reports 8 bits per byte on a uniform stream. The PDF provider
retains the stream, returns an entry and resource, reads a byte range and
releases the stream. The current PDF build also checks that failed opens
clear the view, bad IDs and offset overflow clear the read count, and EOF
succeeds with zero bytes. Archived modules retain their original behavior.
The device module checks a simulated locator with a 64-bit sequence above
`UINT32_MAX` and rejects a short prefix. No hardware or browser is needed.
The callers also check incompatible majors, small buffers and untouched
caller tails. The current caller exercises initialization failure, malformed
tables, enumeration failure and shutdown ownership.

## Archive provenance

These are independent test builds, made before the first stable SDK release.
All sources are GPL-3.0-or-later. The historical callers are compiled from
source each run. The stored DLLs and shared objects are loaded directly.

| Directory | Header revision | Module source |
|---|---|---|
| [1.0](legacy/1.0/) | `f423226` | `plugins/entropy/entropy.c` from `fe7e770` |
| [1.1](legacy/1.1/) | `7351ee3` | `plugins/pdf/pdf.c` from `b1adc15` |
| [1.2](legacy/1.2/) | `5e19058` | [device.c](device.c), a test-only DeviceTool |

The archive uses MSVC 19.52, Windows SDK 10.0.26100 and GCC 15.2 on Ubuntu
x86-64. The example commands below rebuild a separate copy for comparison.
Run them in an empty build directory with absolute paths to the archived
header directory and corresponding source. Use the VS prompt for the intended
target. Record compiler versions and flags when adding a new snapshot.

```powershell
cl /std:clatest /MT /utf-8 /O2 /W4 /WX "/I$headers" /LD $source /Feprobe.dll /link /Brepro
```

```sh
gcc -std=c17 -O2 -Wall -Werror -fPIC -shared -fvisibility=hidden -I"$headers" "$source" -lm -o probe.so
```

[check.py](check.py) verifies [SHA-256 digests](legacy/sha256.json) before
loading any module. Text hashes use LF and binary hashes use the exact bytes.
The export list must contain only `rover_plugin_init`. Treat the archive and
its hashes as one reviewed change. Hashes detect accidental drift and do not
authenticate a contributor. Keep old snapshots intact. When extending the SDK,
review changes to the layout and contract, append new fixtures and expand the
expected matrix. Retain actual release binaries once available.
