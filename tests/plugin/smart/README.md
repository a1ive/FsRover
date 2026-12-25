# P5.0–P5.4 SMART and DeviceTool checks

Run from the repository root. Standalone test output stays outside the GUI's
plugin directory. The module registers `org.fsrover.smart/health`. The default
tests need neither elevation nor physical disk access. Only the explicit
live test below issues disk queries. The existing libcdi viewer is separate.

## Initialize the dependency

Use Git and Python 3.8 or newer. Clone with `--recurse-submodules`, or
run this from an existing checkout before building SMART or the default Windows solution
and after the recorded submodule revision changes.

```sh
git submodule update --init -- plugins/smart/third_party/smartmontools
```

The build checks the revision and applies the [local patches](../../../plugins/smart/patches/)
to intermediate files. Run `git -C plugins/smart/third_party/smartmontools status --short`
afterwards to check that the upstream checkout remains clean. Windows builds with
`FSROVER_BUNDLE_SMART=0` or `FSROVER_ENABLE_ADMIN_FEATURES=0` and the
regular LinuxRover build skip the dependency.

## Windows

Use a VS 2026 developer PowerShell with MSBuild, dumpbin and Python 3 on PATH.
The standalone VC projects use Win32 for the x86 build.

```powershell
foreach ($platform in 'x64','Win32','ARM64') {
    MSBuild.exe /m /nr:false /p:Configuration=Release /p:Platform=$platform tests/plugin/smart/smartcheck.vcxproj
    if ($LASTEXITCODE) { throw "Build failed on $platform" }
}
python tests/plugin/smart/check.py build/x64/p50 windows-x64
python tests/plugin/smart/check.py build/Win32/p50 windows-x86
python tests/plugin/smart/check.py build/ARM64/p50 windows-arm64 --static-only
```

Omit `--static-only` on a native ARM64 system. To build just the library
and module, use `plugins/smart/smart.vcxproj` instead of the test project.

### Windows DeviceTool dialog

Build the normal Release x64 solution and run the following from a
non-elevated x64 VS developer PowerShell.

```powershell
python tests/plugin/smart/windows.py
```

The harness uses the Release resources and objects, recompiling the loader,
device checks and dialogs into a test executable. Only its token query, DOS
mapping, drive open and storage metadata calls use synthetic replies. It
compiles a fixture DLL with its own digest list under `build/p53/gui`.
Keep this package out of the product directory. Its manifest allows only
NVMe. Verified SCSI and SAS targets must return `RP_E_UNSUPPORTED` before
the DLL is loaded. The NVMe target reaches the fixture's `run` callback.
The test drives the plugin manager, both trust prompts, diagnostics
submenu dispatch and report dialog.
It checks serial calls, expired and cross-thread handles, duplicate refresh,
failed refresh, cancellation, close, selection changes, removal, disk number
reuse, exit and unloading. It sets the extraction flag without running an
extraction. The test needs a desktop session.

The default Release solution builds the real read-only package.
Check the two SMART entries in
`build/x64/FsRover/bundled_plugins.inc`. Repeat with
`/p:FSROVER_ENABLE_ADMIN_FEATURES=0` and check both entries and the
copied package files disappear. MSBuild can leave the empty `plugins/smart`
output folder behind. Remove it if empty to avoid a missing-package warning.
Rebuild with defaults before product tests.

## Linux x86-64

```sh
cmake -S plugins/smart -B build/p50/linux-build -DCMAKE_BUILD_TYPE=Release
cmake --build build/p50/linux-build --parallel
ctest --test-dir build/p50/linux-build --output-on-failure
python3 tests/plugin/smart/check.py build/p50/linux-build linux-x64
```

The package audit uses binutils. For a file-access trace, run each executable
under `strace -e trace=%file,ioctl` from the build directory. Check that
neither looks up external drive tables or accesses disk device nodes.
Set `BUILD_TESTING=OFF` at configure time for just the library and module.

Both hosts offer ABI 1.2. The Linux manifest requires 1.2 for device
location. On Windows SMART uses the 1.0 prefix. `device_host` checks version
and buffer boundaries, the Linux locator, simulated node reuse and NVMe controller
mapping using temporary sysfs fixtures. To load an original P5.0 Linux
module as well, run `./device_host /absolute/path/to/old/smart.so` from the
build directory with the trusted old build. No GTK or CLI host is involved.

## P5.2 protocol and live checks

[protocols.cpp](protocols.cpp) runs inside smartdb on all runnable targets.
It links the same decoders as the module and uses the host report builder.
The replay checks the command order, vendor presets and unknown attributes,
missing thresholds, warnings, full 128-bit values, short and corrupt responses,
access denial, report budget, unsupported buses and cancellation.
The Windows dialog fixture also checks that changing the displayed base
leaves both the task and the simulated device-open count unchanged.

For the **optional live test**, build the default Release x64 solution,
then run `python tests/plugin/smart/live.py`
from the developer prompt. This prepares `build/p52/live` with a TAR fixture,
the verified product DLL and a test executable linked to the Release GUI
objects and resources. The executable compiles the dialog source into the
test so it can drive the controls. It does not patch OS calls. Use a fresh
output directory for each run. With no arguments it only tests extraction.

1. Identify one direct SATA and one direct NVMe disk and verify their numbers
   and byte capacities. Use trusted, local build outputs. Using an elevated
   prompt, run the same pinned upstream smartctl with `-q noserial -j -i -H -A`
   on each explicit target. Use `-d ata` and the matching Windows
   `/dev/sdX:a` for ATA pass-through only, and `-d nvme /dev/pdN` for NVMe.
   Save UTF-8 JSON as `build/p52/hdN-before.json` for each number N.
2. In `build/p52/live`, run `live.exe SATA_NUMBER SATA_BYTES NVME_NUMBER NVME_BYTES`
   with the four decimal values. This harness supplies the selected whole
   disk entries and explicit session approval. GRUB sees just the TAR.
   The real diagnostics submenu and report dialog open, switch columns,
   refresh, then cancel the next refresh while the backend extracts 2,048 files.
   The two snapshots per disk are saved as TSV without serial numbers.
   Check the output for the extraction state on each action.
3. Repeat the same smartctl reads into `hdN-after.json`. From the repository
   root run `python tests/plugin/smart/compare.py build/p52 SATA_NUMBER NVME_NUMBER`
   and `python tests/plugin/smart/live.py build/p52/live/extracted`. The comparison
   expects the P5.2 reference layout, full six-byte ATA raw values, stable
   counters and a temperature within the two samples. Inspect differences
   for composite formats, different sampling times or busy drives. The file
   check compares every extracted byte and prints a combined SHA-256.

## P5.3 bridge review and failure tests

No USB hardware or administrator token is needed. See the
[bridge decisions and CDBs](../../../plugins/smart/bridges.md) for the
pinned upstream references. The existing smartdb checks include the
[offline translators](bridges.cpp) on every runnable platform. The trace
prints VID/PID and bcdDevice in hex (ffffffff means absent), followed by
the eight expected requests. The test SCSI target has no operating system
backend. smartcheck also calls the real module with unsupported bus names.
The independent Linux device_host test covers USB/UAS ancestry and
conflicting transport hints before any block device is opened.

The Windows test above also exercises failure handling. To test the
admin feature switch, build and run the matching probe for each setting
from an x64 VS developer PowerShell. The last build restores the default
SMART package.

```powershell
MSBuild.exe /m /nr:false /p:Configuration=Release /p:Platform=x64 /p:FSROVER_ENABLE_ADMIN_FEATURES=0 Rover.slnx
python tests/plugin/smart/windows.py --admin-off
MSBuild.exe /m /nr:false /p:Configuration=Release /p:Platform=x64 Rover.slnx
python tests/plugin/smart/windows.py
```

- The test parses `--file` and `--no-plugins`, starts the real backend
  without physical disks and verifies a TAR listing and all 4,096 bytes
  of a test file. A failed token query blocks package approval. The plugin opt-out skips
  discovery. Where inspectors are allowed it runs the actual
  Entropy DLL. Ordinary privileges, no host disks, disabled admin features
  and missing device approval all keep SMART inactive.
- Isolated packages cover modified JSON, a modified or missing DLL, a
  change between discovery and approval, and a separately hash-pinned
  DLL missing `rover_plugin_init`. The last case checks the loader's
  export failure after the digest check. Each case repeats browsing and
  inspection. Only metadata calls on the simulated selected disk are
  allowed. USB, adapter mismatch and access denial stop before DLL load.
- A test DLL waits on an event to model an uninterruptible read. Changing
  permission, failing a single token query or simulating removal invalidates
  late results. The dialog also tests same-number replacement and exit.
  Exit must keep the DLL mapped and delay the owner's close message until
  the event is released. The test does not reproduce physical hot-unplug
  or kernel driver timing.

## P5.4 distribution and same-disk comparison

Repeat the Release solution build on x64, x86 (output Win32) and ARM64
for the defaults, `FSROVER_ENABLE_ADMIN_FEATURES=0`, `FSROVER_EMBED_DOKAN=0`
and both zero. Use the same output tree to check incremental cleanup.
For each combination run both commands below before the next build, with
the matching architecture, build directory and a fresh staging directory.

```powershell
python scripts/package_windows.py x64 build/p54/stage-x64 --stage build/x64
python scripts/package_windows.py x64 build/p54/stage-x64 --zip build/p54/Rover-x64.zip
```

Pass `--no-admin` to both commands when admin features are off. The Dokan
setting does not affect the package layout. Also test an admin build with
`/p:FSROVER_BUNDLE_SMART=0` and `--no-smart`. Simulate absent legacy input
without moving binaries using `/p:LibcdiRuntimeSource=missing\libcdix86.dll`
on x86. Only the matching legacy DLL is optional. Restore defaults afterwards.

Staging compares the deployed packages against the generated host table
and checks the four smartmontools notices against their sources. ZIP creation
checks the exact file list, PE machine types, manifest targets, module names
and hashes embedded in FsRover.exe, then extracts and checks every byte.
Keep test executables, captures, PDBs and private libraries out of the ZIP.

### Optional x64 hardware and offline checks

Use trusted local outputs and a fresh `build/p54/live`. The following checks
are specific to a healthy SATA SSD with six-byte raw attributes and 512-byte
logical sectors, and a healthy NVMe SSD with stable counters. Keep the
captures private. The tools remove known serial fields but vendor data can
contain identifiers.

1. In a non-elevated developer shell run `python tests/plugin/smart/live.py --comparison`.
   This builds the P5.2 harness and a separate capture program. Repeat the
   explicit P5.2 procedure above using `build/p54` in place of `build/p52`.
   Between the first smartctl reads and live.exe run
   `capture.exe SATA_NUMBER SATA_BYTES NVME_NUMBER NVME_BYTES` from the live
   directory with exactly the same approved arguments. It uses the product
   read transport to save ATA Identify, return status, data, thresholds,
   NVMe Identify Controller and health log 02. No libcdi is needed.
2. Return to a **non-elevated** developer shell. With the local 9.9.5 reference
   in `ref/libcdi` and the VS MFC tools, run `python tests/plugin/smart/legacy.py`
   from the root. It builds a private copy with enumeration and I/O replaced
   by replay. The legacy driver checks a test-only export before calling Init.
   Never use the production DLL for this test. Its initial scan can reach
   unrelated disks and its retry path can attempt SMART enable.
3. From `build/p54/live` run `..\legacy\legacy.exe` and
   `..\..\x64\p50\smartdb.exe --capture` after building smartcheck. The latter
   checks the captured NVMe temperature and synthetic adjacent Kelvin values.
   From the repository root run
   `python tests/plugin/smart/compare.py build/p54 SATA_NUMBER NVME_NUMBER --replay`
   and `python tests/plugin/smart/live.py build/p54/live/extracted`.
   The comparator checks both GUI snapshots, verifies raw bytes independently
   and checks legacy refresh against open. It reports temperature differences
   and exits unsuccessfully if outside the smartctl interval, even when all
   stable fields match. Investigate vendor-specific units separately.
4. Record first visible report and single refresh per disk. The GUI harness
   polls every 15 ms. The measurements include message dispatch and rendering
   while extracting. Report selected target counts separately from handle
   opens. Legacy timings measure cached replay and UI work only. Hardware
   coverage for other buses and a real legacy scan remain separate gates.

### Windows x64 multi-disk comparison

Use a fresh private directory on a trusted local fixed drive. Build Release
x64 and prepare the offline libcdi reference described above. Build smartctl
separately from the [pinned sources](../../../plugins/smart/README.rover.md).
The [comparator](compare.py) requires `version_info` to be `pre-8.0-667`.
Keep the staged directory and plan private until testing finishes.
The tests need direct SATA and NVMe examples with 512-byte logical sectors.
The reference ATA names support disk numbers 0 through 25.

In a normal VS developer prompt set `$root` to the fresh directory,
`$smartctl` to the reviewed executable and `$numbers` to an explicit array
of verified whole disk numbers. Check the plan against Get-Disk before
elevating. Do not reuse a previous machine's disk numbers.

```powershell
python tests/plugin/smart/live.py --comparison "$root/tools"
python tests/plugin/smart/legacy.py "$root/legacy"
Copy-Item -LiteralPath build/x64/CliRover.exe,$smartctl -Destination "$root/tools"
.\tests\plugin\smart\matrix.ps1 -Root $root -Numbers $numbers
```

In an elevated Windows PowerShell prompt from the repository root, set
`$root` to the same path and run only the following command.

```powershell
.\tests\plugin\smart\matrix.ps1 -Root $root -Run
```

The script checks staged hashes and rechecks number, hashed UniqueId,
model, firmware, bus and size. It runs sequentially, bracketing a separate
raw capture, product CliRover JSON and the Release GUI harness with two
smartctl reads. Each GUI run uses a fresh TAR extraction and two displayed
snapshots. Review `hardware.log` for errors and extraction overlap.
The harness supplies the selected disk entry and session approval. It
does not exercise manual selection in the main tree. Known serial fields
are removed. All captures and the plan should still be kept private.

Back in the normal prompt, run offline checks only.

```powershell
python tests/plugin/smart/replay.py $root build/x64/p50/smartdb.exe
python tests/plugin/smart/compare.py $root --matrix --advisories
foreach ($n in $numbers) { python tests/plugin/smart/live.py "$root/hd$n/extracted" }
```

The legacy dialog requires pairs. The replay helper cycles the smaller
set of saved pages to cover each disk, with no extra hardware reads.
`smartdb --save-replay` writes both decoded reports alongside the input
pages. The comparator checks each distinct disk once. For supported vendor
presets with seven-byte composite attributes, validate the six ATA raw
bytes separately and compare the extra byte with the saved page. Stable
values must match. For active disks the comparator checks the interval
between the two reference reads for NVMe counters, the supported composite
attributes and ATA 193, 241 and 242.
For changing ATA temperature rows 190 and 194, one whole reference row
must match. Temperatures outside the sampled range still fail. The
`--advisories` option also checks HDD counts, row states, JSON severity
and supported SSD estimates against the snapshots. Omit it for archived
captures predating these fields. The libcdi comparison reports the HDD
caution separately from the normalized thresholds. The comparator targets passing
SMART status and complete vendor pages. It does not classify disk health.

## Evidence

- `smartcheck` includes only the public SDK and platform headers. It loads the
  actual module dynamically, rejects incompatible ABI and short structures,
  checks ABI 1.0, 1.1 and 1.2 hosts without optional services, checks the
  descriptor and rejection without device services, and repeats shutdown and unload.
- `smartdb` links the same private static archive separately. It checks
  normalized, synthetic ATA identities for a Samsung 870 EVO preset and
  an unmatched model with DEFAULT attributes. It also runs the upstream
  preset and regex validation across the entire table. These checks need
  no test-only exports or special device queries in the module.
- `check.py` verifies the two-file package, target, manifest, 16 MiB limit,
  single export and direct dependencies. On a runnable target it repeats
  both programs in a temporary directory without overrides, with a catch-all
  preset and with malformed database files beside the executables, in the
  plugin directory and in a temporary profile. System configuration stays
  untouched. A cross-build audit alone does not establish loadability.
- For the product boundary, inspect `dumpbin /dependents` for the two
  Windows executables and `readelf -d` for LinuxRover. Neither smart nor
  libsmartmon should be a required dependency. The GUI loader, real media
  and permissions are outside P5.0.

See [source provenance and build configuration](../../../plugins/smart/README.rover.md).
