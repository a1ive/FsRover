# P5.0 independent SMART checks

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

## Evidence

- `smartcheck` includes only the public SDK and platform headers. It loads the
  actual module dynamically, rejects incompatible ABI and short structures,
  negotiates with 1.0 and 1.1 hosts without optional services, checks the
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
