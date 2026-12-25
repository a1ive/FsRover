# SSD Flash ID checks

## P5.6 standalone module and host

Run the [CMake builds](#build) with a fresh `build/p56` directory in place
of `build/p55`. Each supported target produces `plugins/flashid` with a
manifest and a module. To build and check the optional Windows package,
run these commands from a VS x64 developer PowerShell.

~~~powershell
foreach ($arch in 'x64','x86','ARM64') {
    msbuild Rover.slnx /m /nr:false /p:Configuration=Release /p:Platform=$arch /p:FSROVER_BUNDLE_FLASHID=1
    if ($LASTEXITCODE) { throw "Build failed for $arch" }
    $platform = if ($arch -eq 'x86') { 'Win32' } else { $arch }
    python tests/plugin/flashid/audit.py "build/$platform/p56" "windows-$($arch.ToLower())"
    if ($LASTEXITCODE) { throw "Audit failed for $arch" }
}
python tests/plugin/smart/windows.py --flashid
~~~

The independent Windows project is plugins/flashid/flashid.vcxproj.
The solution option defaults to 0, requires admin features and is
independent of FSROVER_BUNDLE_SMART. Check both SHA-256 entries in
`build/<platform>/FsRover/bundled_plugins.inc` against the deployed files.
Check licenses/flashid/LICENSE separately. Rebuild with SMART disabled,
then admin features disabled, then default options. Disabled packages
must disappear from the deployment and trust table.

For Linux x64 use the separate host, outside the product CLI and GTK.

~~~sh
python3 tests/plugin/flashid/audit.py build/p56/linux linux-x64
ctest --test-dir build/p56/linux -V -R flash_host
~~~

[device.cpp](device.cpp) loads the actual production module for ABI and
rejected-bus checks. Then it loads a separate test module built from the
same entry point and platform transport with the OS calls intercepted
by [simulated.cpp](simulated.cpp). The test checks each command, prints
the request sequence and verifies closure and request counts. Linux
uses temporary sysfs trees and substitutes the final device open.
Windows checks synchronous ATA and deferred NVMe timeout cancellation.
Cases include wrong disk, reused identity, denied access, VMD, bridge,
rotating media, cancellation, transport exceptions, short or failed transfers,
invalid checksum, near-match model and firmware, empty ID and unsupported
NVMe. The only
positive pair is Synthetic SATA / TEST0001 with 2C68044AA9010203 at 295.
Optional local replay reads a sanitized 512-byte ata.id in the host's
working directory, expected to be unsupported. Never commit raw captures.

[Windows integration](windows.h) extends the SMART dialog test. It pins
test DLLs only in an isolated x64 executable. The normal UI is modal.
The harness nests two real report windows to force contention, blocks a
SMART call, checks a second namespace and both directions of legacy
exclusion, closes during the call and checks busy until release. The
legacy callbacks are inert. It reads the Flash ID and offset from the
list control on open and refresh, then changes the instance GUID.
It also tests missing, disabled and tampered packages. The token, storage
responses and removal are simulated. These checks perform no live drive
commands. Check the positive Identify result only with the synthetic
profile. Keep live unsupported-device checks separate from this test.

## P5.6 Windows x64 direct SSD check

This check covers the [unsupported device path](../../../plugin.md#device-diagnostics).
Use a fresh private output directory and the x64 Release solution with
`FSROVER_BUNDLE_FLASHID=1`. In a non-elevated VS x64 developer prompt,
verify disk numbers on the current machine and set `$ssdNumbers` to an
explicit array of the selected direct SSD numbers.

~~~powershell
Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,MediaType,BusType
python tests/plugin/flashid/live.py build/p56-direct
./tests/plugin/flashid/matrix.ps1 -Root build/p56-direct -Numbers $ssdNumbers
~~~

Check the printed targets and staged files. The plan binds disk number,
hashed UniqueId, bus, capacity, model, firmware and tool hashes. Keep the
plan and tools private and trusted. Hashes detect drift only. From an
elevated PowerShell prompt in the same checkout run this step once.

~~~powershell
./tests/plugin/flashid/matrix.ps1 -Root build/p56-direct -Run
~~~

[live.py](live.py) verifies the manifest and DLL pins in both products
and the test executable. Only Flash ID is staged. [matrix.ps1](matrix.ps1)
rechecks SSD identity around each program. [live.cpp](live.cpp) provides
a whole-disk menu target and authorization to the Release dialog code.
It first calls the production transport once and validates the returned
identity. The physical device module then runs for dialog open, refresh
and a separate CliRover invocation. Each action requests one standard
Identify. The GUI must show the specific post-Identify unsupported detail,
zero groups and disabled JSON export. CLI must exit 1 with the same detail,
status -3 and empty stdout. Generic rejection fails the test.

The saved page is zero-filled except for ATA bytes 0–1, 46–93, 295–302,
434–435 and a regenerated checksum if signed, or NVMe bytes 0–3, 24–71,
73–75 (controller vendor OUI), 80–83, 261, 264 and 516–519. Serial, WWN and
the NVMe vendor-specific area are omitted. Treat an all-zero OUI as
unavailable. The retained fields can still identify hardware. Keep the
pages, plan and diagnostic logs private.

After the [standalone build](#build), replay the matrix without elevation.
The optional Rust comparison below accepts the same directory.

~~~powershell
python tests/plugin/flashid/compare.py build/p55/x64/Release/flashcheck.exe --saved build/p56-direct
~~~

Review hardware.log and the per-disk cli.err files. Collect PCI VID:DID
separately from the Windows disk parent. NVMe Identify supplies VID and
SSVID. Neither the test nor the product reads the Command Effects Log
or issues vendor commands. Restore the default solution build after testing.

## P5.7 NVMe Command Effects Log

The standalone [collector](effects.cpp) requests only the standard 05h
log. It is separate from the product and the P5.6 test. No vendor
passthrough, probing, SMART or Identify is included. The script uses a
previously reviewed P5.6 plan and saved NVMe Identify pages to check
the target identity and LPA bit 1. Keep both directories private.

Use an empty output directory. From an ordinary x64 VS developer
PowerShell prompt, verify the disk list and set `$nvmeNumbers`
to an array of the selected direct stornvme SSD numbers from that plan.

~~~powershell
Get-Disk | Select-Object Number,BusType,FriendlyName,FirmwareVersion,Size
New-Item -ItemType Directory build/p57-effects
cl.exe /nologo /W4 /WX /EHsc /MT /O2 /std:c++20 /utf-8 /Fo:build/p57-effects/effects.obj /Fe:build/p57-effects/effects.exe tests/plugin/flashid/effects.cpp advapi32.lib uuid.lib
./tests/plugin/flashid/effects.ps1 -Root build/p57-effects -Baseline build/p56-direct -Numbers $nvmeNumbers
~~~

Review the printed disk numbers, PCI IDs, models, firmware and ports.
The manifest and hashes detect drift. Use trusted local files only.
From an elevated PowerShell prompt in the same checkout run once.

~~~powershell
./tests/plugin/flashid/effects.ps1 -Root build/p57-effects -Run
~~~

Each explicit target gets one adapter protocol property query for the
complete 4096-byte page at offset zero. The private handle uses zero
desired access. Verify the whole disk GUID, NVMe adapter, port and driver
around the query. A timeout cancels and drains the outstanding operation.
There is no retry or alternate command. The measured time covers the
Windows query only. The driver may serve cached data.

Replay the files without elevation on Windows or Linux.

~~~powershell
python tests/plugin/flashid/effects.py build/p57-effects
python tests/plugin/flashid/effects.py build/p57-effects --json
python tests/plugin/flashid/test_effects.py
~~~

[effects.py](effects.py) checks the run summary, per-disk SHA-256, page
length, reserved tail and mandatory Get Log Page and Identify entries.
It checks all nonzero words and their low five flags and CSE against the
Windows SDK bitfields in sdk.txt. JSON retains all nonzero entries and
the C1, C2, D2 and F2 admin slots even when absent. Scope and UUID follow
Windows SDK 10.0.26100.0. Unparsed bits remain visible. See the
[layout](https://learn.microsoft.com/en-us/windows/win32/api/nvme/ns-nvme-nvme_command_effects_log)
and [effects](https://learn.microsoft.com/en-us/windows/win32/api/nvme/ns-nvme-nvme_command_effects_data).
An opcode declaration says nothing about specific subcommands, payloads
or handshake safety. Only synthetic offline cases run under CTest.

## P5.7 offline vendor protocol audit

[protocol.py](protocol.py) models the Phison system page and Maxio
selection/read sequence entirely in memory. After the [standalone build](#build),
run the synthetic cases without elevation, saved disk logs or a device.
CTest runs the same cases as `flashid_protocol` when Python is available.

~~~powershell
python tests/plugin/flashid/protocol.py build/p55/x64/Release/flashcheck.exe
~~~

The optional Rust comparison uses the [reference checkout](#reference-comparison).
Use a new output directory for `--save`. Each line of a `.hex` file contains
one simulated request. Compare the traces across platforms.

~~~sh
python3 tests/plugin/flashid/protocol.py build/p55/linux/flashcheck \
  --reference ref/ssd-flash-id --save build/p55/linux/traces
~~~

To substitute reviewed command support flags, append `--effects DIRECTORY`
with the output of the [05h collector](#p57-nvme-command-effects-log).
The script requires exactly one matching PCI ID, model and firmware tuple
for every case in `CASES`. Missing or ambiguous matches fail the check.
Keep the output private. Even the synthetic run can print labels from
recorded cases. Replies remain synthetic and the test never authorizes
live commands.

[protocol_oracle.rs](protocol_oracle.rs) uses the two pinned controller
files, common result types and the in-memory Windows packet codec from
commit 418812745c144897491e3e57c731cc0ac81dbe27. It omits the OS calls,
probe and adapter retry. The script zeroes the 64-byte command in a
temporary Rust copy before assigning fields. The original repr(C) header
assignment can leave command bytes 1 through 3 indeterminate due to
trailing padding. Compare all bytes including flags and CID. The oracle
also reproduces acceptance of incomplete transfers by the reference
validator, the extra eight Phison reads and Maxio slot renumbering on
a skipped read.

The strict simulation stops on cancellation, identity change, timeout,
access failure, bad status, offsets or transfer lengths. It rejects
unreviewed effects before the first packet, checks controller markers
before any bank requests, and never follows an empty Phison page with
bank reads. For Maxio the simulated selector controls the next reply.
Changing that selector externally can silently substitute another slot.
This is a counterexample under a shared-state assumption. Neither the
state scope nor side effects are established for real firmware.

### Negative completion replay

Run the protocol test above with its default synthetic inputs. Check that
the simulated D2 request matches the fixture hash. The failure case pairs
a non-success completion with a full transfer length and a valid-looking
payload. The decoder must reject it before parsing any data, without a
retry or a bank read. The positive case uses a synthetic reply.

## P5.5 offline checks

Run from the repository root. [Decoder inputs and provenance](../../../plugins/flashid/README.rover.md)
describe the fixed layouts. No hardware, elevated privileges, Rust or
reference checkout are needed for the C++ build. Set `-DBUILD_TESTING=OFF`
to omit test programs and the simulated module. The C++ test uses the real Rover report builder.
If Python 3.8+ is available at configure time, CTest also runs the annotated
samples. No additional Python packages are required.

## Build

Use a VS 2026 developer PowerShell with CMake on PATH.

```powershell
foreach ($arch in 'x64','Win32','ARM64') {
    $out = "build/p55/$arch"
    cmake -S plugins/flashid -B $out -G "Visual Studio 18 2026" -A $arch
    if ($LASTEXITCODE) { throw "Configure failed for $arch" }
    cmake --build $out --config Release --parallel
    if ($LASTEXITCODE) { throw "Build failed for $arch" }
    if ($arch -ne 'ARM64') {
        ctest --test-dir $out -C Release --output-on-failure
        if ($LASTEXITCODE) { throw "Tests failed for $arch" }
        python tests/plugin/flashid/compare.py "$out/Release/flashcheck.exe" --save "$out/reports.jsonl"
        if ($LASTEXITCODE) { throw "Replay failed for $arch" }
    }
}
```

Run ARM64 tests on a native machine. Linux x64 uses the same C++ sources.

```sh
cmake -S plugins/flashid -B build/p55/linux -DCMAKE_BUILD_TYPE=Release
cmake --build build/p55/linux --parallel
ctest --test-dir build/p55/linux --output-on-failure
python3 tests/plugin/flashid/compare.py build/p55/linux/flashcheck --save build/p55/linux/reports.jsonl
```

The saved JSON lines include ordered reports and numeric rejection codes.
Compare their SHA-256 across platforms. The output should be byte identical.
For ASan and UBSan use a separate Linux Debug directory with
`-DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all"`.

## Reference comparison

The optional oracle needs Git and rustc with edition 2024 and let-chain
support. Use a checkout of [ssd-flash-id](https://github.com/DeSitterUniverse/ssd-flash-id/tree/418812745c144897491e3e57c731cc0ac81dbe27)
at that revision in `ref/ssd-flash-id`.

```sh
python3 tests/plugin/flashid/compare.py build/p55/linux/flashcheck --reference ref/ssd-flash-id
```

[compare.py](compare.py) exports the pinned Git objects to a temporary directory
and includes the pure Identify functions separately from the OS backends.
[oracle.rs](oracle.rs) links the original metadata, controller and NAND
decoders against an in-memory reader. Setup and write calls are inert.
Empty earlier replies select the recorded secondary layout where necessary.
The reference CLI, platform modules, real probes and Cargo are never run.
Optionally append `--saved DIRECTORY` to compare Identify metadata from
a sanitized `ata.id` (512 bytes) and `nvme.id` (4,096 bytes) pair or a
[direct SSD matrix](#p56-windows-x64-direct-ssd-check) with `plan.json`.
Keep captures and the resulting output private.

## Corpus and expected differences

[samples.py](samples.py) stores synthetic zero-filled captures with explicit
byte patches, expected offsets, lengths, controller names, slots and NAND
fields. There are no serial numbers or raw physical flash captures here.
The Intel ID comes from the upstream README, Micron from the IG5236 test,
and Samsung and YMTC from nand_db.rs tests. Unknown codes, conflicting
metadata, nonzero tail bytes, holes and boundary markers are constructed.
For example, the 5236 page has entries at 590 and 968, an erased slot at
596 and a decoy beyond slot 63. The ATA fixture brackets its 8-byte ID at
295 with distinct bytes. Test inputs with altered lengths or signatures
are rejected before publishing any records.

Both implementations must match the annotations. The Rust database run
checks every manufacturer byte, all byte keys for five vendor codes,
special cell encodings, all 118 ordered patterns and last-byte near misses.
The following differences are checked explicitly.

- Rust selects the first metadata match. Rover keeps all candidate families
  and merges their supporting clues. A firmware match never selects a layout.
- Innogrit and JM retain 6 and 7 bytes respectively. The reference zero-pads
  to 8 and numbers only active JM entries. Rover preserves the lookup index.
- Rust filters unknown SMI manufacturer codes and stops at the first empty
  slot on several SATA paths. Rover retains unknown IDs in confirmed SMI
  tables and scans the remaining bounded slots. Unconfirmed embedded ATA
  and Phison offsets and Realtek NVMe keep their manufacturer filters.
- Rust deduplicates embedded Phison IDs and assigns synthetic numbers.
  Rover retains observations at their original offsets and leaves Bank
  unspecified, also for single ATA and SMI FID records. Yeestor omits the
  reference DMA address suffix because the page alone does not encode it.
- Missing signatures, conflicting model markers and unknown Innogrit DIDs
  are rejected without guessing another layout. No comparison here
  establishes command safety, actual hardware compatibility or physical
  topology.
