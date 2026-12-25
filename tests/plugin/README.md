# Plugin tests

Run commands from the repository root unless a step specifies another
directory. Use the same fixtures for comparisons across platforms. Keep raw
logs, screenshots, reports and disk captures private. When sharing results,
use sample labels and remove account names, absolute paths, disk numbers,
hardware identifiers and model/firmware combinations. Check exported JSON
and screenshots for embedded file contents or location data.

For hardware-specific steps, see the [SMART](smart/README.md) and
[SSD Flash ID](flashid/README.md) suites. Start with their offline checks.

## ABI compatibility

See the [ABI regression suite](abi/README.md) for Windows and Linux build
commands, layout checks, archived modules and the cross-loading matrix.

## P9.0–P9.3 Certificate Inspector

After building Release, exercise the deployed executables in an ordinary shell.
The built-in Python test uses only the standard library and the three checked-in
Dokan drivers. The Linux CTest name is `plugin-cert`.

```sh
python tests/plugin/cert.py build/x64/CliRover.exe --out build/p9/win
python3 tests/plugin/cert.py build/linux/LinuxRover --out build/p9/linux
cmp build/p9/win/reports.json build/p9/linux/reports.json
```

The pinned x64 driver offsets identify a certificate independently of the
inspector. Update them and the expected timestamps and fingerprints together
when replacing that driver. The TAR includes malformed and oversized inputs,
multiple PE records and mixed PEM blocks. Verify failures produce no JSON.
For independent EC/RSA fixtures install Python cryptography 43 or newer in
the test environment. Use the same generated archive on both platforms.

```sh
python tests/plugin/cert_generated.py build/x64/CliRover.exe build/p9/generated.tar
python3 tests/plugin/cert_generated.py build/linux/LinuxRover build/p9/generated.tar
cmp build/p9/generated.CliRover.json build/p9/generated.LinuxRover.json
```

In an x64 VS developer PowerShell, after the first test above, inject short
reads, cancellation, source removal, I/O and report failures into the DLL.
Run the package pinning simulation and the original PE regression as well.

```powershell
python -c "import sys; sys.path.insert(0,'tests/plugin'); import run; run.compile_host('cert_host',run.ROOT/'build/p9')"
build/p9/cert_host.exe (Resolve-Path build/x64/plugins/cert) (Resolve-Path build/p9/win/leaf.der)
python tests/plugin/trust.py
python tests/plugin/pe.py
```

In FsRover open `build/p9/win/cert.tar`, enable Certificate Inspector, and
inspect `leaf.der` as X.509. Check the validity dates in UTC. Double-click
the Subject Alternative Name extension range. The HEX viewer should highlight
71 bytes starting at 753. Inspect `x64.sys` with PE Authenticode and compare
the primary and timestamp signer groups with the CLI output.

## P9.4 Certificate release checks

On Windows build the Release solution for x64, x86 and ARM64. In a fresh
staging directory for each architecture, reproduce the packaging workflow.
For x86 the build directory is `build/Win32`. The following example uses x64.

```powershell
python scripts/package_windows.py x64 build/p94/stage-x64 --stage build/x64
python tests/plugin/cert.py build/p94/stage-x64/CliRover.exe
python scripts/package_windows.py x64 build/p94/stage-x64 --zip build/p94/x64.zip
Expand-Archive build/p94/x64.zip build/p94/zip-x64
python tests/plugin/cert.py build/p94/zip-x64/CliRover.exe --out build/p94/test-x64
```

Run the CLI tests on native or compatible hosts only. Check the ARM64
manifest, binary architecture and both executable pins even on x64.
The package regression copies the CLI into a temporary directory and checks
missing and changed manifest and module files. It also checks disabled
plugins, successful listing after a failed inspection, and recovery after
restoring the original bytes. No installed package is modified.

X.509 and PKCS#7 samples place the PEM marker at offsets 65,525, 65,526,
65,536 and 65,537. Check the original text ranges and decoded certificate
or signer identity across the 64 KiB probe boundary. A long comment without
a certificate must still fail without producing a report.

On Linux x64 run CTest with GTK required, then repeat with
`-DROVER_GTK=OFF` in a separate tree. When GtkRover is built, `plugin-cert`
also runs `cert_gtk_check` with GtkRover's backend and the isolated parser.
It compares four successful reports from a nested TAR with CLI records.
Malformed PEM, cancellation after the first read, too many PE records and
an unavailable loopback must all return empty reports. Reopen the same
loopback name and check a fresh certificate. This part needs no display.

```sh
ctest --test-dir build/linux --output-on-failure
python3 tests/plugin/cert.py build/linux/LinuxRover --gtk build/linux/cert_gtk_check --out build/p94/test-linux
sh scripts/build-appimage.sh build/linux build/appimage
build/appimage/*.AppImage --appimage-extract >/dev/null
diff -r build/linux/plugins/cert squashfs-root/usr/bin/plugins/cert
LD_LIBRARY_PATH="$PWD/squashfs-root/usr/lib" python3 tests/plugin/cert.py squashfs-root/usr/bin/LinuxRover --out build/p94/test-appimage
cmp build/p94/test-linux/reports.json build/p94/test-appimage/reports.json
```

Use a fresh extraction directory. Check the bundled libcrypto, distribution
copyright file and `usr/share/licenses/fsrover/THIRD_PARTY_NOTICES.txt`.
Compare `reports.json` across platforms and reuse the same generated archive
from the preceding section. Date warnings use the host clock. Run the
[P7 fault cases](#p7-parser-isolation) separately on Windows and Linux.

For the interactive checks, open `cert.tar` with both native GtkRover and
the AppImage. Right-click `bundle.pem`, `signed.p7b` and `x64.sys` and choose
the matching inspector. Compare the full selected report text and UTC dates
with the CLI. Check that malformed `bad.pem` shows an error, the next valid
file opens normally and `--no-plugins` disables inspection. In the Windows
ZIP, export the PE report and compare its ordered records with the CLI.
The timestamp token for this x64 driver starts at byte 392455 and spans
6041 bytes. Double-click its container range to check the HEX highlight.

## P8 Font Viewer

Build the Windows Release solution with the [pinned FreeType checkout](../../plugins/font/README.md).
In a non-elevated x64 VS developer PowerShell with FontTools and Pillow, run

```powershell
python tests/plugin/font.py
python tests/plugin/trust.py
```

Arial is required. To cover CFF and a mixed CFF/TrueType collection, set
`$cffFont` to a readable OpenType file with CFF outlines and run
`python tests/plugin/font.py --otf "$cffFont"`. The [fixture generator](font.py)
also uses optional system fonts when present. Keep the generated fonts and
renders under `build/p8/` private. Allow about 0.6 GiB of working space.

The test links the Release backend, stream scheduler and isolated parser.
It compares per-face glyph counts, page totals and rendered first-grid
labels with FontTools. It checks 72 DPI whole pages against 217-pixel
tiles, plus 117 DPI against 512-pixel tiles for the first specimen and
grid. It checks row padding, reads after opening, nested TAR pixels, file
and face limits, malformed files, source revocation and closing during
open. A test-only clipboard sink checks the real dialog's Copy command,
partial-copy cancellation and byte-for-byte DIB content without replacing
the user's clipboard. The test does not compare outline shapes with an
independent rasterizer.

On x64 and x86, open the TAR or put its real fonts in a FAT image. Enable
Font and EPUB together. With WebView2 unavailable, confirm that only EPUB
is disabled for an image file. Use **Open with → Font Viewer**, check each
face specimen, then jump to early and late grid pages. Exercise Page Up,
Page Down, Home, End, the page field, zoom, fit, wheel and drag. Close
while loading, terminate the selected instance's parser as in P7, and
reopen a different font. Check malformed input and `--no-plugins`. Confirm
that all three Windows ZIPs contain the matching two-file package and
license notices. Check the export and dependencies using dumpbin. Do not
count cross-compilation as ARM64 runtime coverage.

### P8.5 GtkRover

On Linux x64 install the GTK build dependencies and `fonts-dejavu-core`.
Initialize the FreeType submodule, then run

```sh
cmake -S . -B build/linux -DCMAKE_BUILD_TYPE=Release -DROVER_GTK_REQUIRED=ON -DROVER_BUNDLE_FONT=ON
cmake --build build/linux --parallel
ctest --test-dir build/linux -R plugin-font -V
cmake --install build/linux --prefix "$PWD/build/p85/stage/usr"
```

The headless test reads DejaVu Sans's maxp table, creates nested TARs,
and exercises the GTK backend FIFO, package verification, restricted
parser, whole pages and tiles at 72 and 117 DPI, row padding, malformed
files, cancellation and device lifetime. It compares the first page of an
extensionless font and a renamed nested member with the original TTF.
An unrelated binary and a truncated signature must yield no candidate.
A missing file must report a read error when signature matching is needed.
Missing DejaVu Sans skips this test. For a local comparison with the
Windows samples above, run
`build/linux/font_check build/p8/fonts.tar build/p8/cases.txt build/p85`
and compare each emitted BGRA file to its namesake in `build/p8`.

Separately launch the installed GtkRover with the archive. Right-click
a font, select **Preview… → Font Viewer** and repeat the navigation and
failure checks above. Repeat with no extension and with a different suffix.
Check that an unrelated binary yields no matching viewer and that no
parser starts before selecting the viewer. Verify the first specimen,
a grid and the last page.
In a private display read the Ctrl+C clipboard PNG and compare it with
the full visible page. Also try a clipped page, a nested archive, closing
the main window while rendering, and `--no-plugins`. Check the AppImage's
two package files against the build output and check the two files
under `usr/share/licenses/fsrover/freetype` plus the shared notice in its parent.

## P7 parser isolation

On Linux x64, build with testing enabled and run
`ctest --test-dir build/linux -R 'plugin-(isolation|inspection)' -V`.
The isolation test requires Landlock and seccomp. In an x64 VS developer
PowerShell, build and run the same independent fixture and host with

```powershell
New-Item -ItemType Directory -Force build/p7 | Out-Null
Push-Location build/p7
cl /nologo /std:c++20 /utf-8 /W4 /WX /MT /EHsc /LD ../../tests/plugin/parser_fixture.cpp /Feparser_fixture.dll
cl /nologo /std:c++20 /utf-8 /W4 /WX /MT /EHsc ../../tests/plugin/parser_check.cpp ../../common/plugin/isolation.cpp ../../common/plugin/parser.cpp ../../common/plugin/manifest.cpp ../../common/plugin/report.cpp /Feparser_check.exe
./parser_check.exe parser_fixture.dll
Pop-Location
```

The fixture requires ABI 1.2 and includes the SDK under two-byte packing.
The test checks that the SDK restores the surrounding packing, that 1.x
report values retain their common prefix, and that the parser rejects
short, oversized and too-new page results. It accepts both 1.0 and 1.2
page results when the negotiated version and viewer table allow 1.2.

The fixture uses the locale to choose a case and receives the name of a
private test file in place of the stream basename. No test controls or test
packages are installed. It checks that file opens for reading and writing
fail. Linux must reject socket creation. On Windows the parent first connects
to its own loopback listener, then checks that no worker connection arrived.
A blocked loopback attempt is evidence for this endpoint only.

Expect eight rejected frames (length, version, request, generation, type,
object, overflow and oversized read), no backend calls for those frames and
no partial output. A host read delayed by 11 seconds must succeed even with
a 3-second execution budget. Check cancellation during a read, both parser
timeouts, crash, early exit, shutdown failure and successful retries.
Reduced session budgets cover source requests and message exhaustion before
the result and during close. A descriptor mismatch must report an ABI error.
Linux also tests an invalid sealed module and uses test-only seccomp filters
to simulate ENOSYS during Landlock setup and before the first handshake.
On Windows, run `run.py` for missing entry, dependency and architecture
diagnostics, and `viewer.py` for propagation of a close-time limit error.
A two-page test provider exercises a shared BGRA tile, rejected
geometry, padding preservation, termination during render and retry.
See P8 for the Windows GUI and the real font plugin.

Repeat the P6 file tests below. Run `web.py`, `pdf.py` and `epub.py` as
described in the P4 sections. The Web test checks the cumulative resource
read limit with a four-byte budget. It also checks that losing a
provider during lookup revokes the session and closes its backend stream.
In the Windows GUI open a test PDF, identify the direct child of that
instance with the argument `--rover-parser` and terminate only that child.
The preview should close and report a failure even when idle. Reopen the
PDF in the same main window. In GTK repeat during a large entropy scan and
then inspect a different PE file. Close during the next scan and check for
remaining children. Check the private DLL directory and AppContainer
profile after the parent has finished closing.

## P6 reports in the CLI and GTK

Build the Windows solution in Release or configure Linux with
`cmake -S . -B build/linux -DCMAKE_BUILD_TYPE=Release -DROVER_GTK_REQUIRED=ON`.
Add `-DROVER_BUNDLE_SMART=ON -DROVER_BUNDLE_FLASHID=ON` to include both device
packages and their standalone tests. SMART requires the pinned submodule.
A second Linux configuration with `-DROVER_GTK=OFF` must build LinuxRover.
Run `ctest --test-dir build/linux --output-on-failure` and run
`python tests/plugin/inspect_cli.py build/x64/CliRover.exe` on Windows.

The CLI regression checks text and typed JSON, a multi-block distribution,
nested TIFF, bad and missing files, duplicate options, conflicting modes,
unavailable handlers and unauthorized targets. It copies the executable to
a temporary directory to test missing and changed packages. It never issues
an authorized physical drive query. On Linux it also compares the PE and
certificate manifests with their source templates. Only `target` and `module`
may differ. Both PE handlers and Authenticode must retain the `.dll` extension.

For cross-platform comparison, put a copy of UEFI-Shell-2.2-25H1-RELEASE.iso
at `build/p6/shell.iso` (SHA-256
`59ce6a6a94a4361a26d024fb40a0a82e1119b8eec9eb65b93f431dc575b223b2`).
Use `7z x build/p6/shell.iso -obuild/p6/independent` to extract an independent
reference. Run the same test on each system with `--real build/p6` and
`--output build/p6/win.json` or `--output build/p6/linux.json`. Compare the
two output files byte-for-byte. The test compares both PE handlers and
entropy directly and through a TAR loop, checks PE offsets against the
extracted bytes, and verifies entropy to 1e-12 before rounding for comparison.

In GtkRover open the ISO, right-click Mosby_x64.efi and select **Inspect…**.
Verify the PE offsets, sections and entropy against the command-line report.
Repeat with `--no-plugins` and check that the action is disabled. With a
multi-GiB TAR member, start an entropy scan, press Cancel, repeat and switch
files, then close the application during a scan. Expect no late report or
hang. Also mount the TAR from the sidebar, read different members while
scanning and verify read-only errors and unmount on exit. Check LinuxRover
separately with `--mount=img0 --foreground` and `fusermount3 -u`. A loader
trace for list and mount must show no plugin loads.

For device tests use the [SMART](smart/README.md) and [Flash ID](flashid/README.md)
fixtures first. Check permission and wrong-package denials before any live
query. On a confirmed physical disk shared by both operating systems record
the independent platform locators, protocol, health log scope, raw values and
warnings. Compare Flash ID bank numbers, bytes and evidence only for approved
layouts. Never substitute WSL virtual disks, image results or mocked transport
for this check.

## Windows plugin tests

The [P5.0–P5.4 checks](smart/README.md) cover standalone SMART packages,
the Windows DeviceTool host, Linux block device identity, USB command replay
and failure handling.

The [P4.0 preview experiment](p4/README.md) runs independently of the
solution. It has separate prerequisites and produces its own GUI and
resource measurements. For the shared stream tests, see [P4.1](#p41-viewer-sessions-and-streams).

Build the Release x64 solution first. In a non-elevated x64 VS 2026
developer prompt at the repository root, run

```powershell
python tests/plugin/run.py
```

Use `python tests/plugin/run.py --mount` to include a live read-only WinFsp
mount. It requires the installed driver and a free drive letter. The tests
use a generated TAR and an NTFS sparse TAR with a logical size above 4 GiB.
They do not enumerate physical disks. Artifacts go under `build/p1/`.

The runner compiles [inspector.c](inspector.c) independently in C and C++
modes under one-byte packing, checks the exported entry point and links [host.cpp](host.cpp) with
the Release GUI objects. It exercises the real loader and backend. The C++
fixture simulates support for a newer ABI minor. The unknown-size case masks
the size hint of an open file. Python tarfile supplies the reference bytes.
The test-only DLL receives its test case in the locale field. Do not ship it.

## Bundled plugins and elevation

Run `python tests/plugin/trust.py` from the same non-elevated developer
prompt. It checks the fourteen packaged digests in the Release executable, creates
isolated fixtures under `build/plugin-trust/` and builds two probes. The
simulation compiles the loader with a test token query. It exercises token
failure, changed manifest and DLL bytes, a renamed package, changes between
discovery and approval, directory and DLL pinning, and an extra DLL before
discovery or first use. All seven Inspector handlers must produce reports.
The Font Viewer rejects a modified DLL and opens a local test font in a child process.
Both Web Viewers must reject a token query failure or changed token policy,
then open their respective fixtures and resolve the entry resource. The PDF
fixture contains only a version header. This tests plugin access without
starting WebView2. Also check that Shell preview stays disabled.

For the native check, run the printed command in an elevated PowerShell
window. This probe links the unmodified Release objects, requires an elevated
token and reads the test TAR with physical disk discovery disabled. It checks
six rejection fixtures, including a modified PDF DLL and EPUB manifest,
and runs the same Inspector and Viewer checks with the actual token.

For an elevated GUI check, extract the release to a separate local directory
outside the temporary folder. Start with `--file` and the generated
`sample.tar`. Under **Settings → Plugins**, enable Entropy and inspect
`test.tif`. Expect 26 bytes. Restart with a space appended to a copy of
the PE manifest, or with an extra DLL in its folder. The PE entry should
show a warning instead of a checkbox. Select it to read the diagnostic and
press Space to verify that it cannot be enabled. For Entropy, cancel the trust
prompt and verify the box stays clear. Enable it with Space, reopen the dialog
and verify the check persists. Clear it with the mouse and confirm the command
disappears from the file menu.
Repeat with `--no-plugins` and verify the settings entry is absent.

With a compatible WebView2 Runtime, repeat with the P4.3 and P4.4 test
archives containing complete documents. Check that the bundled EPUB and
(x64 only) PDF rows have names, IDs, versions and unchecked boxes. Verify
that the system preview checkbox is disabled. Enable each Viewer and use
**Open with** to confirm and view a PDF page and an EPUB chapter. Restart
and check that both packages return to their unchecked state.

## GUI smoke test

After a successful run, create a separate test installation. These commands
leave the regular release directory unchanged.

```powershell
$demo = 'build/p1/demo'
New-Item -ItemType Directory -Force "$demo/plugins/sample" | Out-Null
Copy-Item build/x64/FsRover.exe $demo
Copy-Item tests/plugin/plugin.json,build/p1/sample.c.dll "$demo/plugins/sample"
& "$demo/FsRover.exe" --file build/p1/sample.tar
```

1. Open `(img0)/`. Under **Settings → Plugins**, verify the sample path and
   enable it for the session. Right-click `sample.bin` and run **Inspect →
   Sample**. Expect 1,048,836 bytes and a hex row from `00` through `1F`.
2. Disable the package and verify that the action disappears. Restart with
   `--no-plugins` and the same file. The plugin settings and inspection menu
   should both be absent. Open the built-in HEX viewer and compare the data.
3. For a real ZIP, use the restored `YY.NuGet.Import.Helper.1.0.2.nupkg`
   and inspect its root `.nuspec`. Compare the reported length and first
   32 bytes to an independent extraction.
4. Use Entropy on a multi-GiB member for the cancellation check. Cancel a
   running inspection, then repeat and exit the main window via the tray.
   The dialog should drain outstanding reads before the process exits.

## Entropy Inspector (P2)

Build `Rover.slnx` in Release x64 and keep the restored NuGet packages.
Run `python tests/plugin/entropy.py` from the same developer prompt. This
test copies the built DLL and manifest into an isolated plugin directory.
It uses the Release backend, a generated TAR, the built CliRover executable
and the restored YY.NuGet.Import.Helper archive. Allow about 550 MiB of
temporary disk space for fixture creation.

- The Python reference reads archive members independently and computes
  Shannon entropy from byte counts using natural logarithms. The absolute
  tolerance is 1e-12 bits per byte. An empty input must return text.
- The DLL is also called with injected short reads, unknown length, mid-read
  failure, cancellation, early EOF, excess data and a report quota failure.
  A separate isolated scan of 32 MiB plus three bytes must finish within
  76 received frames, using 33 reads and progress at 0, 16 MiB, 32 MiB and EOF.
  In the real host, three cancellations alternate with another backend read
  and an inspection of a different file.
- Each measured file runs in a fresh host process. In
  `build/p2/measurements.json`, `ms` covers submission through completion,
  including first DLL load and stream open/close. `reads` counts backend
  `rover_file_read` calls by this job. `peak_ws` is the whole process peak
  working set in bytes, including the filesystem and its caches. The GUI
  timer and painting are outside this measurement.

For the GUI check, launch `build/x64/FsRover.exe --file build/p2/entropy.tar`.
Enable Entropy Inspector under **Settings → Plugins**. Start inspecting
`large.bin` and alternate **Cancel** and closing the dialog while progress
is visible. After each interruption inspect a different member. Check the
file name, byte count and result for `empty.bin` (No data), `zero.bin` (0),
`uniform.bin` (8) and `skew.bin` (about 0.811278). Exit the main window
during a final scan and verify that the process terminates.

## PE Inspector and report links (P3)

Build both Release x64 and x86. From the non-elevated x64 developer prompt,
run `python tests/plugin/pe.py` with Python 3.10+ and `pefile`. Record the
version of this test-only dependency when comparing results.

The x64 probe uses the real plugin manager, backend and DLL. Both handlers
read the same members of `build/p3/pe.tar`. The reference parser reads the
original x64 CliRover, x86 entropy DLL and x64 PE DLL bytes independently.
`build/p3/reports.json` records member hashes, status and ordered snapshots.

- Compare PE32 and PE32+ fields, all raw section offsets and sizes, and all
  directory entries against pefile. A renamed image must match by signature.
- Check missing metadata, empty directories, bad counts, overflowing offsets,
  short headers and section data, zero raw size, byte-valued names and warnings.
  Failed inspections must leave no records.
- Check UTF-8 validation, JSON escaping, precision, group depth, column limits
  and value count. Replace the source under the same device and member names.
  A stale Inspector and a stale HEX read must both fail. A fresh read must see
  the replacement bytes.

### Windows GUI

1. Start `FsRover.exe --file build/p3/pe.tar` from the repository root with
   the appropriate executable path. Enable PE Inspector under Settings.
2. Inspect `cli.exe` with **PE Headers and Sections**. Compare the **Signature
   + COFF** range and the first section’s file range with the stored report.
   Copy a row and export JSON. Compare the clipboard with the tab-separated
   row and the exported `records` with the full `image` array.
3. Open **Properties → Inspect → PE Data Directories** for `warn.exe`.
   Check the warning on Import and jump to its 8-byte header entry. Check the
   first visible aligned offset, title and exact highlighting in both columns.
   For `odd.exe`, the first section begins three bytes into the first row.
4. With a linked HEX window open, simulate a device removal by sending
   `WM_DEVICECHANGE / DBT_DEVICEREMOVECOMPLETE` with a valid volume notification
   to this test instance. The linked HEX view and report must close. Reopen a
   different member and verify a fresh result. Verify that ordinary HEX opens
   at zero with no selection.
5. Reopen a linked HEX view from file properties. Request exit on the main
   window and check that all three modal dialogs and the process terminate.
   Inspect `raw.exe` separately. Its failure must leave no rows or export action.

## EXIF Inspector (P3)

After Release x64, run `python tests/plugin/exif.py` in a non-elevated x64
developer prompt with ExifRead 3.5.1. This Python package is test-only.
For a local installation, run these commands from the repository root.

```powershell
python -m pip install --target build/p3-exif/deps ExifRead==3.5.1
$env:PYTHONPATH = 'build/p3-exif/deps'
python tests/plugin/exif.py
```

The first run downloads five test files into `build/p3-exif/samples` and
verifies their pinned SHA-256 hashes. For offline use, put the files there
under their original names. The samples come from
[ianare/exif-samples](https://github.com/ianare/exif-samples/tree/5332a9cf0220e9c6c93f88a187daa90808051e10)
(Canon_40D.jpg, GPS DSCN0010.jpg, Arbitro.tiff) and
[Pillow test images](https://github.com/python-pillow/Pillow/tree/3c41c095064200a02672d89cc5ff629eaf4b0d4f/Tests/images)
(exif.png and hopper_orientation_6.webp). They are used locally and excluded
from distribution. The resulting reports contain the sample GPS metadata.

The host reads members of `build/p3-exif/exif.tar` via the Release backend.
ExifRead reads the separate originals. Compare tag offsets and lengths, text,
integer and rational values, coordinates and thumbnail bounds. The script
also tests synthetic envelopes, unsupported inputs, cyclic and deep IFDs,
oversized counts, offsets outside the metadata chunk, zero denominators,
bounded binary previews, short reads, cancellation, I/O errors, source
removal and report quota failure. Results are in `build/p3-exif/reports.json`.

### Windows GUI

1. Run `build/x64/FsRover.exe --file build/p3-exif/exif.tar`, enable EXIF
   Inspector and inspect Canon_40D.jpg. Check the overview and the IFD0 and
   Exif tables. Export JSON and compare records against the script output.
2. Check HEX highlights for Model (182 + 14), Orientation (72 + 2) and
   ExposureTime (610 + 8). Check Orientation in exif.png (178984 + 2) and
   hopper_orientation_6.webp (3668 + 2). Offsets and lengths here are decimal.
3. Check the warning in denom.tif. Confirm that cycle.tif and none.jpg give
   distinct errors and neither enables export.
4. Inspect DSCN0010.jpg via properties. Jump to GPSLatitude (1064 + 24),
   simulate the removal notification described above and check both windows
   close. Inspect Arbitro.tiff through properties, jump to ImageWidth
   (6410 + 2), then request exit from the main window.

## P4.1 Viewer sessions and streams

Build Release x64 and run in an unelevated VS 2026 x64 developer prompt.
The host links the shipping FsRover objects. It creates a Win32 test window
and uses the backend in image-only mode. The public plugin ABI and the
FsRover menus are unchanged.

```powershell
python tests/plugin/viewer.py --mount
```

Omit `--mount` to skip WinFsp. The default FAT input is
`%SystemRoot%\Boot\DVD\EFI\en-US\efisys.bin`. Use `--fat` to select a
different language's x64 boot image with a BOOTX64.EFI larger than 1 MiB
and at most 2 MiB. Use `--seven` to override the 7-Zip executable.
The sparse TAR requires a filesystem supporting Windows sparse files.
The optional live test uses an installed WinFsp driver and a free letter.
Artifacts under `build/p41/` include the extracted Windows boot application.
Keep them local.

* Compare the FAT member with independent 7-Zip extraction. Test STA to
  MTA marshaling, read-only methods, relative and invalid seeks, bounded
  views, EOF, concurrent clones and reads above the backend chunk limit.
  The runner verifies exact bytes and reports SHA-256. Open, read and byte
  counts are logical Rover file calls and exclude separate mount I/O.
* Seek backwards in a deflated ZIP, check the slow-seek flag and compare
  the full result with Python zipfile. Use a sparse TAR for offsets past
  4 GiB. An internal provider forces seven-byte reads and a mid-read error.
* Reject foreign, stale and off-worker jobs. Exercise cancelled open, a
  blocked driver read, queued revocation, late COM release, a reused device
  name and shutdown. Check the backend file table after cleanup.
* Check directory completions and timer delivery while the reader runs.
  With `--mount`, also verify the mounted file's bytes and unmount.
  The window tests message dispatch. Browser and Shell integration have
  separate acceptance tests in later phases.

## P4.2 Web Viewer

In the same non-elevated developer prompt, with the Evergreen Runtime installed,
run `python tests/plugin/web.py`. Use a local checkout outside the temporary
directory. The build restores Microsoft.Web.WebView2 1.0.3650.58 from NuGet.
The test exercises both 1.1 and 1.2 Web Viewer tables. It creates
`build/p42/sample.tar`, a standalone C provider and an isolated GUI copy
under `build/p42/gui`. The release contains no test provider.

* [web.c](web.c) uses only the public SDK and Win32. [web_host.cpp](web_host.cpp)
  compiles the STA implementation in its test translation unit to observe
  deferrals and links the remaining Release objects. It runs the real queue,
  loader, backend and browser. Also run `run.py --mount` for the legacy
  Inspector prefix and `trust.py` for the simulated elevated token.
* The test reads the selected TAR member and serves two delayed stylesheets.
  It checks overlapping browser requests, computed styles, the untouched
  title, settings, InPrivate mode and blocked frame and top-level navigation.
  Host-side automation requests geolocation and clicks a download link.
  Observers check the permission and download event decisions.
* Synthetic event arguments count deferrals around real Runtime request
  and response objects. Cases include HEAD, partial and unsatisfiable GET,
  foreign origins, unknown resources, stale sessions and a late stream.
  Separate tests cover invalid UTF-8, aliases, path traversal, Range overflow,
  metadata and ABI errors. Cleanup must remove stale profiles and skip a
  profile still held by another session.

### Release GUI check

1. Run `build/p42/gui/FsRover.exe --file build/p42/sample.tar`, navigate
   to `(img0)/` and enable Web in **Settings → Plugins**. Right-click
   `sample.web`, select **Open with → Page** and confirm the warning.
   Expect a green background and a large white heading. The external image
   and frame should remain empty. Resize and try right-click, Ctrl+S and
   Ctrl+P. No browser menu, print or save dialog should appear.
2. Close during a CSS lookup. The test provider checks the callback thread
   and the automated test verifies that pending deferrals complete once.
   In a separate normal run, terminating
   only this test instance's WebView2 browser child should report an error
   and return to the file list. Check the dedicated profile directory under
   `%LOCALAPPDATA%/FsRover-WebView2` after browser exit.
3. Launch with `--no-plugins` and from a separate copy with no plugins.
   Neither should offer the submenu. For a missing Runtime simulation, set
   `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` to a nonexistent path for one child
   process. Enable Web and verify the submenu is disabled.
4. For each Windows release ZIP verify both executables, applicable libcdi,
   the four Inspector packages, EPUB, the x64-only PDF package, LICENSE and
   THIRD_PARTY_NOTICES.txt.
   Check PE machine types, manifests, normal and delay imports. Neither
   WebView2Loader.dll nor a Runtime should be required in the package.

## P4.3 PDF Viewer

Run from the non-elevated x64 developer prompt after building Release x64.
Use Python 3.11+ with Pillow, psutil, reportlab and pypdf. Install Poppler
for the independent reference renders. No test document is shipped.

```powershell
python tests/plugin/pdf.py
python tests/plugin/pdf.py --skip-build --desktop
```

The first command writes synthetic files and two TARs to `build/p43/`.
[pdf_host.cpp](pdf_host.cpp) uses the actual Release PDF DLL, loader,
session, stream and backend. It verifies format rejection, a renamed PDF,
the 16 MiB boundary, a single resource, random and full reads against the
original bytes, revocation, repeated close and reusing the same image and
member names with different contents. Run `trust.py` for the elevated token
simulation, including approval of the bundled PDF and rejection of a changed DLL.

The second command requires an unobscured 860 × 900 desktop and an installed
WebView2 Runtime. It runs the production STA code inside a test window,
using the P4.0 capture, wheel, process sampling and cache checks. It ends
only the first test host abruptly to check stale-profile recovery.
Each size then runs three times. The last run per size removes the image
while the reader is open. Inspect the timestamped traces, frames, profile
inventories and process peaks. The P4.0 16 MiB fixture includes extra PDF
structures. Here `limit.pdf` trims that padding and updates the xref offset
to total exactly 16 MiB. `over.pdf` retains the original oversized file.

* `open_ms` starts at session open. `cold_ms` starts at environment creation.
  `nav_ms` starts when the controller callback returns from Navigate.
  The first matching screen capture includes polling delay. `source` samples
  count completed logical reads on the backend including the 8-byte header.
  Read counts do not measure physical disk traffic or internal browser caches.
* Launch `build/x64/FsRover.exe --file build/p43/pdf.tar`. Enable PDF in
  **Settings → Plugins**, then use **Open with → PDF Viewer**. Check
  `pages.pdf` against the three Poppler renders. Select the heading, jump to
  pages 2 (90° clockwise) and 3 (half-transparent circle), zoom repeatedly,
  then find “Prism” from page 1. Check two hits on page 3. Open `atlas.pdf`
  for the 14,400 pt square page. Mixed page sizes can cause a reader to fit
  every page to the widest one, so this case has its own file.
* Check a wrong password then the fixture password `rover` on `locked.pdf`.
  Check the reader error on `broken.pdf`, unsupported format on `wrong.pdf`,
  and the limit message on `over.pdf`. Alternate between documents and close
  during loading. Check that the previous page, selection and search are gone.
  Compare a trusted real document with an independent renderer by page index.
  PDF toolbar page indices can differ from the page numbers printed on paper.

## P4.4 EPUB Viewer

Use the non-elevated x64 developer prompt after building Release x64.
Install Pillow and PyMuPDF for Python 3.11 or later. The test reads
`%WINDIR%\Fonts\consola.ttf` for a local embedded-font fixture. Do not
redistribute the generated books. The optional desktop run needs a
compatible WebView2 Runtime and an interactive desktop.

```powershell
python tests/plugin/epub.py
python tests/plugin/epub.py --skip-build --desktop
```

For the real-book checks add `--real build/p44/moby.epub` to either command.
Use the [IDPF Moby-Dick EPUB 3 sample](https://github.com/IDPF/epub3-samples/releases/download/20230704/moby-dick.epub)
from the [EPUB 3 Samples Project](https://idpf.github.io/epub3-samples/30/samples.html),
SHA-256 `81bc079841a38e91a02a7776d04786a2fc311cfd300064e9fc533ce7c54cf7b4`.
The script never downloads books. It writes to `build/p44/`.

* [epub.py](epub.py) makes a book with intentionally different ZIP, manifest
  and spine orders. It parses the navigation XML independently, resolves
  the three targets with MuPDF, verifies the chapter text, heading color,
  image, font, internal link and end of the long chapter, and renders
  reference PNGs. MuPDF paginates reflowable text. Compare content and
  destinations, not pixel coordinates or line breaks.
* [epub_host.cpp](epub_host.cpp) loads the Release DLL through the real
  backend and verifies directory and OPF failures, duplicate names,
  traversal, compression and size limits, DTDs, active content, CRCs,
  resource ranges and two books with colliding keys. Direct calls check
  failed open and read outputs, offset overflow, EOF and zero-length reads.
  Two 13 MiB fixtures force eviction. Backend byte counters distinguish
  a cache hit from a new inflate. A controlled cancellation poll stops a
  real session mid-inflate and checks close and stream release. The real-book
  option reads all 135 numbered XHTML chapters.
* The desktop run uses the production WebView2 window code. Test-only
  host automation checks chapter links and anchors, scrolling, computed
  style, loaded fonts, image dimensions, script removal, fresh origins
  and profile cleanup. For the product GUI, launch
  `build/x64/FsRover.exe --file build/p44/books.tar`, enable EPUB under
  **Settings → Plugins**, then select **Open with → EPUB Viewer**.
  Check the generated contents, both navigation bars, the relative link
  and wheel scrolling on `harbour.epub`. Check the DRM and corrupt archive
  diagnostics. With the real sample, open “Loomings” (item 7 of 144)
  and follow the link to the next chapter.

## P4.5 Shell stream preview

Use a non-elevated x64 developer prompt and a Release x64 build on Windows
with Windows RTF Previewer registered. No plugin DLL or WebView2 Runtime
is required by this preview mode.

```powershell
python tests/plugin/shell.py
python tests/plugin/trust.py
python tests/plugin/viewer.py --mount
```

[shell_host.cpp](shell_host.cpp) links the Release resources and backend
and compiles the production Shell dialog with only COM activation replaced.
It uses the real local RTF registration. The changed-registration case
alters the approved copy in memory. Nothing writes to the registry.
Check rejection before activation, activation denied, failed initialization,
failed rendering, RPC disconnect, a stalled call and normal close. The
stall advances the heartbeat deadline and keeps the test handler blocked
through the actual cleanup grace period. Verify GUI timers, empty backend
file table, rejected late reads, site detach, resize, focus, accelerator
forwarding and a successful subsequent session. The token tests simulate
elevation and token failure. The mount test requires WinFsp and exercises
the shared stream queue only.

For real handler verification on an interactive desktop:

1. Run FsRover with `--file build/p45/shell.tar`. Repeat with a TAR
   containing a trusted multi-page RTF with headings and styled text
   and the generated P4.0 samples. Keep the archive and binary outside TEMP.
   With no Rover packages installed, check the menu before enabling the
   session checkbox, after clearing it and with `--no-plugins`.
2. Enable **System preview**. Confirm that an unassociated extension gives
   a diagnostic. On RTF, cancel the chooser once. Check the CLSID and
   publisher, then select **Windows RTF Previewer** even if Word is the
   first option. Do not change the system association.
3. Check the heading and styled text against the original, focus the
   preview, press Page Down, resize and close. Open the small RTF and check
   that the first document is gone. Record the handler process, source
   byte counter and remaining files in a fresh TEMP directory. TEMP only
   covers the test process and processes inheriting that environment.
4. Check removal during preview (or send a simulated device-removal
   notification to the main window), reopen and exit from the main window
   while previewing. Record any HRESULT. Test Office and PDF only with
   trusted handlers. Without a mount, verify the file-only diagnostic
   and absence of a path retry. Do not count this as document rendering.

## P4.6 Mounted file preview

Use an ordinary x64 developer prompt after a Release x64 build. Install
WinFsp and/or Dokan first and leave a free drive letter above D. These
tests create and unmount their own read-only TAR images. They never
install a driver or change associations.

```powershell
python tests/plugin/mounted.py
python tests/plugin/mounted.py --desktop
```

The first command checks each available backend. Check the log for skipped
backends. [mounted_host.cpp](mounted_host.cpp) rejects ambiguous names,
links, mismatched devices and invalidated references. It tests write
denial without a preview handle, deferred unmount and reuse of the same
letter for a different image containing different bytes under the same name.

The second command requires the [P4.0 Python dependencies](p4/README.md),
an unobstructed interactive desktop and trusted machine registrations for
Word (DOCX and RTF), Excel (XLSX), PowerPoint (PPTX) and Microsoft PDF
Previewer. The host counts activations while forwarding to real COM.
It confirms the first prompt, then cancels or explicitly approves the
second. Verify the handler and version, one activation on cancellation,
two on approval, exclusive read denied during preview, write access
denied and exclusive read restored after close. The DOCX unmount case
must invalidate the preview before the pending unmount completes.

Inspect the PNGs in the printed `build/p46/<timestamp>` directory.
The test rejects blank or obscured captures. Verify the actual DOCX
heading, XLSX A1 cell, slide text, blue ONE page and RTF text in each
backend's screenshots. Repeat with FsRover.exe, the same TAR, and system
preview enabled. Before mounting, verify the path-only diagnostic. Mount
the image in the tree, check the backend, path and warning, cancel once,
then approve. Request unmount during preview, remount on the same letter
and select Windows RTF Previewer to check the stream path independently.
