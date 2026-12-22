# P5.0–P5.3 SMART and DeviceTool checks

Run from the repository root. The output is deliberately outside the GUI's
plugin directory. The module registers `org.fsrover.smart/health`. The default
tests need neither elevation nor physical disk access. Only the explicit
live test below issues disk queries. The existing libcdi viewer is separate.

## Initialize the dependency

Use Git and Python 3.8 or newer. Clone with `--recurse-submodules`, or
run this from an existing checkout before building the standalone plugin
and after the recorded submodule revision changes.

```sh
git submodule update --init -- plugins/smart/third_party/smartmontools
```

The build checks the revision and applies the [local patches](../../../plugins/smart/patches/)
to intermediate files. Run `git -C plugins/smart/third_party/smartmontools status --short`
afterwards to check that the upstream checkout remains clean. The regular
product build does not require this submodule.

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
Keep this package out of the product directory. The test drives the plugin
manager, both trust prompts, diagnostics submenu dispatch and report dialog.
It checks serial calls, expired and cross-thread handles, duplicate refresh,
failed refresh, cancellation, close, selection changes, removal, disk number
reuse, exit and unloading. It sets the extraction flag without running an
extraction. The test needs a desktop session.

For the real read-only package, add `/p:FSROVER_BUNDLE_SMART=1`
to the Release solution build. Check the two SMART entries in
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

The Linux manifest requires ABI 1.2. The Windows host remains at 1.1 and
SMART uses the 1.0 prefix there. `device_host` checks version and buffer
boundaries, the Linux locator, simulated node reuse and NVMe controller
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

For the **optional live test**, build Release x64 with
`/p:FSROVER_BUNDLE_SMART=1`, then run `python tests/plugin/smart/live.py`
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
from an x64 VS developer PowerShell. The last build restores the opt-in
SMART package.

```powershell
MSBuild.exe /m /nr:false /p:Configuration=Release /p:Platform=x64 /p:FSROVER_BUNDLE_SMART=1 /p:FSROVER_ENABLE_ADMIN_FEATURES=0 Rover.slnx
python tests/plugin/smart/windows.py --admin-off
MSBuild.exe /m /nr:false /p:Configuration=Release /p:Platform=x64 /p:FSROVER_BUNDLE_SMART=1 Rover.slnx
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
