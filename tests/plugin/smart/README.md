# P5.0 and P5.1 SMART and DeviceTool checks

Run from the repository root. The output is deliberately outside the GUI's
plugin directory. The module registers `org.fsrover.smart/health` and returns
`RP_E_UNSUPPORTED` for every diagnostic request. No elevation or disk access
is required. The product still uses libcdi.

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
compiles a fixture DLL with its own digest list under `build/p51/gui`.
Keep this package out of the product directory. The test drives the plugin
manager, both trust prompts, diagnostics submenu dispatch and report dialog.
It checks serial calls, expired and cross-thread handles, duplicate refresh,
failed refresh, cancellation, close, selection changes, removal, disk number
reuse, exit and unloading. It sets the extraction flag without running an
extraction. The test needs a desktop session.

For the real registration-only package, add `/p:FSROVER_BUNDLE_SMART=1`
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

## Evidence

- `smartcheck` includes only the public SDK and platform headers. It loads the
  actual module dynamically, rejects incompatible ABI and short structures,
  checks ABI 1.0, 1.1 and 1.2 hosts without optional services, checks the
  descriptor and unsupported action, and repeats shutdown and unload.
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
