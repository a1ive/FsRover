# SSD Flash ID checks

## P5.6 standalone module and host

Run the CMake builds below with a fresh build/p56 directory in place of
build/p55. Each supported target produces plugins/flashid with exactly a
manifest and a module. In a VS x64 developer prompt run the following
commands after building the solution with the optional package.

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
build/<platform>/FsRover/bundled_plugins.inc against the deployed files.
Check licenses/flashid/LICENSE separately. Rebuild with SMART disabled,
then admin features disabled, then default options. Disabled packages
must disappear from the deployment and trust table. P5.6 does not
change the release ZIP workflow.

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
invalid checksum,
near-match model and firmware, empty ID, and unsupported NVMe. The only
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
commands. On confirmed hardware compare the same eight raw Identify bytes
and displayed ID on open and refresh, recording model, firmware and
topology without serial numbers. No matching production hardware has
been confirmed.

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

The optional oracle needs Git, rustc with edition 2024 and let-chain support
(tested with 1.93.1), and a local checkout at the recorded commit.

```sh
python3 tests/plugin/flashid/compare.py build/p55/linux/flashcheck --reference ref/ssd-flash-id
```

[compare.py](compare.py) exports the pinned Git objects to a temporary directory
and includes the pure Identify functions separately from the OS backends.
[oracle.rs](oracle.rs) links the original metadata, controller and NAND
decoders against an in-memory reader. Setup and write calls are inert.
Empty earlier replies select the recorded secondary layout where necessary.
The reference CLI, platform modules, real probes and Cargo are never run.
Optionally append `--saved build/p54/live` to compare the two previously
sanitized ata.id and nvme.id pages. Only their Identify fields are checked.
Keep private captures outside the source tree.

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
