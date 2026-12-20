# Windows plugin tests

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
modes, checks the exported entry point and links [host.cpp](host.cpp) with
the Release GUI objects. It exercises the real loader and backend. The C++
fixture simulates support for a newer ABI minor. The unknown-size case masks
the size hint of an open file. Python tarfile supplies the reference bytes.
The test-only DLL reads `P1_CASE` for fault injection. Do not ship it.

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
4. Start a test process with `P1_CASE=wait` in its environment. Cancel a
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
run `python tests/plugin/pe.py` with Python 3.10+ and `pefile` (tested with
2024.8.26). The Python package is a test dependency only.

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
