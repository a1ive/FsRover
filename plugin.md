# FsRover plugins

A plugin adds one or more commands called *handlers*. For example, the PE
plugin has separate handlers for headers and data directories. An **Inspector**
returns a report, a **Viewer** displays pages or web resources, and a
**DeviceTool** queries a physical disk. You choose which handler to run.

- [Inspect a file](#inspect-a-file) in a GUI or from the command line.
- [Preview fonts and documents](#preview-fonts-and-documents) inside images and archives.
- [Run device diagnostics](#device-diagnostics) with explicit disk access.
- [Build your first plugin](#build-your-first-plugin) or [build Rover with plugins](#build-rover-with-plugins).

## Install and enable plugins

Extract the complete release. Keep `plugins/` beside the executable, with
one directory per package. For example, `plugins/entropy/` contains
`plugin.json` and either `entropy.dll` on Windows or `entropy.so` on Linux.
Close Rover before updating or removing a package.

| Application | File commands | Which packages can run? |
|---|---|---|
| FsRover on Windows, ordinary session | Inspect, Open with | Bundled packages and trusted local file plugins you enable for this session |
| FsRover as administrator | Inspect, Open with | Bundled packages you enable for this session |
| GtkRover on Linux x64 | Inspect…, Preview… for fonts when built | Bundled packages, selected for one operation |
| CliRover on Windows and LinuxRover on Linux x64 | `--inspect` | Bundled report handlers, one per invocation |

For bundled-only access, the host checks the SHA-256 hashes of both the
manifest and the module against values built into the executable. Keep the
original directory names and use files from the same build. Replacing a
module, editing its manifest or stripping a Linux binary can invalidate
the package. [Device diagnostics](#device-diagnostics) require separate approval.

**Only enable packages you trust.** Plugins contain native code. On Windows,
run FsRover from a fixed local drive outside the temporary directory. In
**Settings → Plugins**, check the ID, version and location, then tick
**Enabled** and confirm. Clear the checkbox to disable the package. Start
with `--no-plugins` to disable plugin commands and Windows system preview.
Built-in viewers, browsing and extraction remain available.

## Inspect a file

Try Entropy Inspector on a small file first. It reads the entire logical
file, which can take time inside an archive.

- **FsRover** — Enable **Entropy Inspector** under **Settings → Plugins**.
  Right-click one file and choose **Inspect → Entropy Inspector**. The
  **Inspect** button in file properties opens the same menu.
- **GtkRover** — Right-click one file, choose **Inspect…** and select
  **Entropy Inspector**.

The report shows the byte count and Shannon entropy. A file containing
exactly the four ASCII bytes `ABAB` has an entropy of 1 bit per byte.

### Command line

Use `--inspect PACKAGE/HANDLER PATH` with a quoted Rover path. Substitute
your archive and member names. The first command lists the archive root.
The last example opens an ISO inside a TAR and inspects a file in the ISO.

```sh
CliRover -f sample.tar --list='(img0)/'
CliRover -f sample.tar --inspect org.fsrover.entropy/file '(img0)/example.txt' --json
LinuxRover -f disk.iso --inspect org.fsrover.pe/image '(img0)/efi/boot/bootx64.efi'
LinuxRover -f archive.tar -p '(img0)/disk.iso' --inspect org.fsrover.entropy/file '(loop0)/README.txt'
```

Both CLIs use the same IDs. Run inspection separately from listing,
extraction or mounting. Omit `--json` for a text report. On success the
command exits with zero and writes the report to stdout. On failure, check
the nonzero exit status and stderr before consuming any output.

| Handler ID | What it reads |
|---|---|
| `org.fsrover.entropy/file` | Byte count and Shannon entropy of any file |
| `org.fsrover.pe/image` | PE32 and PE32+ headers and sections |
| `org.fsrover.pe/directories` | PE data directory entries, including unused slots |
| `org.fsrover.exif/metadata` | EXIF in JPEG, classic TIFF, PNG and WebP, including GPS coordinates when present |
| `org.fsrover.cert/x509` | One DER certificate or one or more PEM certificate blocks |
| `org.fsrover.cert/pkcs7` | PKCS#7 or CMS SignedData, including embedded certificates and signer information |
| `org.fsrover.cert/authenticode` | Embedded PE signatures, nested signatures and timestamp tokens |

Certificate inspection shows offline metadata. It does not verify signatures,
file digests, timestamps or trust chains, or check revocation. A PE file with
no embedded signature may still be catalog-signed. See the
[Inspector reference](FsRover/help.md#inspector-plugins) for format limits.

### Read and export reports

In FsRover, select a group or table, then a row. **Copy selected** copies
the row and **Export JSON** saves the complete report. Double-click a range
or choose **View hex** to highlight its bytes. An offset is relative to
byte zero of the logical file, even inside a nested image. A PE directory
link points to the directory entry itself. Empty ranges and files of
unknown length have no active links.

JSON contains an ordered `records` array. Each record has `kind`, `depth`,
`label` and `values`. Each value carries its type and severity. Integer
values, sizes, Unix timestamps and range offsets and lengths are decimal
strings. Floating-point values are JSON numbers and byte strings are hex.
For example, this value selects the first three bytes of a file.

```json
{"type":"range","severity":"normal","value":{"offset":"0","length":"3"}}
```

## Preview fonts and documents

In FsRover, enable the package under **Settings → Plugins**, right-click a
file in an image or archive, choose **Open with** and confirm the preview.
These viewers exclude physical and decrypted devices. Viewer IDs identify
GUI commands and cannot be passed to `--inspect`.

| Viewer | Where to use it | Requirements and limits |
|---|---|---|
| [Font Viewer](FsRover/help.md#font-viewer) <br> `org.fsrover.font/preview` | Windows and GtkRover on Linux x64 with Font enabled at build time | Scalable TTF, OTF, TTC and OTC fonts. Browse specimens and glyph grids without installing the font. |
| [PDF Viewer](FsRover/help.md#web-viewer-plugins) <br> `org.fsrover.pdf/document` | Windows x64 | Known length up to 16 MiB and a PDF version header at offset zero. The reader may load the full file before displaying a page. |
| [EPUB Viewer](FsRover/help.md#web-viewer-plugins) <br> `org.fsrover.epub/document` | Windows | Static books up to 256 MiB with at most 128 MiB of declared uncompressed data. Encrypted books, scripts and remote resources are unsupported. |

In GtkRover choose **Preview… → Font Viewer**. Selecting **Preview…** also
checks the file signature for renamed fonts or files without an extension.

PDF and EPUB require a compatible Microsoft Edge WebView2 Evergreen Runtime.
Use trusted, non-sensitive documents. Browser data may remain on disk after
the window closes. Font Viewer has no WebView2 dependency.

[System preview](FsRover/help.md#system-preview) is a separate Windows
feature. Enable it for an ordinary session to use an installed Shell preview
handler. For handlers that require a path, you can separately approve access
through an existing read-only WinFsp or Dokan mount. The handler can then
read other files on that drive.

## Device diagnostics

Device tools run **inside the host process with its privileges**. They
require an approved bundled package and a whole physical disk. Verify the
selected drive on this system every time. Disk numbers can change across
boots and operating systems.

- [SMART](plugins/smart/README.rover.md) reads health data from a selected
  direct ATA/SATA, NVMe or SCSI/SAS disk. [USB bridges and RAID](plugins/smart/bridges.md)
  are excluded. The optional Windows libcdi viewer is separate. SMART does
  not run smartctl or fall back to the legacy viewer.
- [SSD Flash ID](plugins/flashid/README.rover.md) is experimental and
  optional. It issues only standard Identify on eligible direct SATA or
  NVMe SSDs. A NAND ID requires an [approved model and firmware
  pair](plugins/flashid/profiles.cpp). No production pair is supported,
  so expect **Device not supported**. Rover sends no vendor commands.

In an elevated Windows session, open **Settings → Plugins**. Enable the
chosen package and approve direct disk access for that session. Right-click the
whole disk and choose **Diagnostics → SMART** or **Diagnostics → SSD Flash ID**.
Check the report timestamp after a failed refresh. The last successful
report may still be visible. See [Windows diagnostics](FsRover/help.md#experimental-diagnostics-menu).

In GtkRover, **Diagnostics…** authorizes one query. On Linux both the real
and effective UID must be zero. **Access Physical Disks** grants read-only
browsing access and cannot authorize a plugin query.

For either CLI, run with the required privileges and replace `(hdN)` with
the verified whole disk. The ID passed to `--allow-device` must match the
package in `--inspect`. This grants access for one invocation. Do not add
image options or substitute a partition or OS device path.

```sh
CliRover --inspect org.fsrover.smart/health --allow-device org.fsrover.smart '(hdN)'
LinuxRover --inspect org.fsrover.flashid/identify --allow-device org.fsrover.flashid '(hdN)'
```

## How file plugins run

The host reads the manifest before loading native code. Extensions and
signatures help suggest handlers. The selected handler must still validate
the file. Each inspection or viewer session starts a separate
[parser process](common/plugin/isolation.cpp). The host owns the source
and supplies logical bytes through a read-only stream. Inspectors return
structured data. Viewers supply bitmap tiles or web resources, and the
host owns the window.

Windows uses an AppContainer without network capabilities. Linux x64
requires `/proc`, executable sealed memory files, Landlock and seccomp.
If isolation fails, the parser crashes or a limit is reached, the operation
fails without an in-process retry. The host allows 10 seconds between
complete parser messages and 15 minutes per call. Both clocks pause during
host reads of the source. A session can request up to 1 TiB of source data
and send up to 8 million messages to the host. If you cancel during a disk
read, Rover must wait for that read to return.

## Build your first plugin

Start with the [Plugin SDK 1.2](sdk/README.md) in `sdk/` or extract
`FsRover-Plugin-SDK-1.2.zip`. The [Prefix Inspector](sdk/examples/prefix.c)
uses only the public C header and the C runtime. Run the commands below
from the SDK root with CMake 3.21 or newer and a C17 compiler.

**Windows x64 with Visual Studio 2026** — use `Win32` or `ARM64` instead
of `x64` for the other Windows targets.

```powershell
cmake -S examples -B out -G "Visual Studio 18 2026" -A x64
cmake --build out --config Release
```

**Linux x64**

```sh
cmake -S examples -B out -DCMAKE_BUILD_TYPE=Release
cmake --build out
```

The result is `out/plugins/prefix/` with a manifest and `prefix.dll` or
`prefix.so`. To try the Windows build, close FsRover, copy the entire
`prefix` directory into `plugins/` beside a matching `FsRover.exe`, then
start without elevation. Enable **Prefix Inspector** and choose
**Inspect → First 16 bytes**. A file containing just ASCII `ABC` yields
`414243` and a three-byte range at offset zero. An empty file has no range.
Both CLIs, GtkRover and elevated FsRover reject an unbundled sample.

### Describe the package

Adapt the [manifest template](sdk/examples/plugin.json.in) and C descriptors
together. The Windows x64 example generates this `plugin.json`.

```json
{
  "schema": 1,
  "id": "org.example.prefix",
  "name": "Prefix Inspector",
  "version": "1.0.0",
  "target": "windows-x64",
  "module": "prefix.dll",
  "abi": { "major": 1, "min_minor": 0 },
  "handlers": [
    { "id": "bytes", "name": "First 16 bytes", "kind": "inspector" }
  ]
}
```

- Choose a unique package ID and stable handler IDs. Together they form
  `org.example.prefix/bytes`. The host checks the package ID, version,
  handler count, ID/kind pairs and combined capability mask at registration.
- Save UTF-8 JSON without a BOM, at most 65,536 bytes. Use a local module
  filename and build a separate binary for each [target](sdk/COMPATIBILITY.md).
  The module must match the host process architecture.
- For a format-specific handler, add `extensions` or `signatures` as described
  in [manifest schema 1](sdk/MANIFEST.md). An optional file `probe` can score
  up to 64 KiB of supplied data without I/O. Zero rejects the input.
- A `device_tool` must declare `"device_kinds": ["physical"]`. If `buses`
  is nonempty, the host requires a verified match before running the tool.
- Set `abi.min_minor` to the lowest minor version your implementation needs.
  Native ABI 1.2 and schema 1 are frozen independently. Package release
  versions do not select the ABI. See the [SDK changelog](sdk/CHANGELOG.md).

### Implement a handler

1. Define `RP_BUILD_PLUGIN` before including [rover_plugin.h](sdk/rover_plugin.h).
   Export only the undecorated C symbol `rover_plugin_init`. Use `RP_CALL`
   for callbacks. Keep exceptions and allocator ownership inside the module.
2. Select the highest mutually implemented ABI at or above the manifest
   minimum. Check `RP_HAS` and function pointers before accessing services.
   Respect the caller's output capacity and version. Return the valid
   prefix size. See [ABI negotiation and ownership](sdk/ABI.md).
3. Return immutable descriptors from zero-based `get_handler`. Keep
   initialization and enumeration free of I/O. Supply the matching function
   table for each handler and keep it alive until `shutdown`.
4. Use the host's serialized callbacks. Never call GRUB directly or issue
   host I/O from private threads. Borrow the job for the current call,
   check cancellation between blocks and propagate errors. Release partial
   state on failure and free module state at shutdown.

| Manifest kind | First ABI | Handler contract and example |
|---|---|---|
| `inspector` | 1.0 | Read the stream during `inspect` and emit fields, groups or tables. [Entropy](plugins/entropy/entropy.c) shows a sequential scan. |
| `viewer` | 1.0 | Open a session, report page dimensions in points and render requested tiles in premultiplied BGRA8. See [Font](plugins/font/). |
| `web_viewer` | 1.1 | Return a relative entry path and serve known-size, random-access resources by session-local ID. See [PDF](plugins/pdf/pdf.c) and [EPUB](plugins/epub/). |
| `device_tool` | 1.0 | Borrow device metadata during `run`. Linux block locators require 1.2. Declaring this capability does not grant direct access. See [SMART](plugins/smart/). |

**Stream reads.** Start at offset zero and read sequentially unless
`RP_STREAM_RANDOM` is set. Honor `max_read`, check offset arithmetic and
advance by the actual count from `read_at`. For a nonempty request, a
successful zero-byte read means EOF. A short read can be followed by more
data. Handle `RP_UNKNOWN` sizes and discard the buffer on error.

**Reports.** Balance groups and tables, supply one cell per column and check
every return status. Use `RP_RANGE` for a logical byte offset and length.
The host publishes only complete, successful reports. See the
[PE Inspector](plugins/pe/pe.c) for multiple handlers and linked ranges.

**Viewer lifetime.** Retain the stream during `open` if later calls need
it. Release it on rollback or in `close`. Each successful open has one
close. Retaining a stream never extends a job's lifetime.

Before packaging, check empty and truncated inputs, short reads,
cancellation and source removal. Compare the report or rendered output
with an independent reference. See the [plugin tests](tests/plugin/README.md)
and [ABI checks](tests/plugin/abi/README.md).

## Build Rover with plugins

These options apply to the host build. The standalone SDK example needs
neither submodule. From the repository root, initialize the dependencies
for the packages you want.

```sh
git submodule update --init -- plugins/font/third_party/freetype
git submodule update --init -- plugins/smart/third_party/smartmontools
```

| Package | Windows Release | [Linux x64 build](README.md#linux-build) |
|---|---|---|
| [Font](plugins/font/README.md) | Included, requires FreeType | GtkRover detects the submodule on first configuration. Set `-DROVER_BUNDLE_FONT=ON` to require it or `OFF` to omit it. CLI-only builds skip it. |
| [SMART](plugins/smart/README.rover.md) | Included with admin features. Requires smartmontools, Git and Python 3.8+. Use `/p:FSROVER_BUNDLE_SMART=0` to omit it. | Off by default. Use `-DROVER_BUNDLE_SMART=ON` with the same submodule. |
| [SSD Flash ID](plugins/flashid/README.rover.md) | Opt in with `/p:FSROVER_BUNDLE_FLASHID=1`. | Opt in with `-DROVER_BUNDLE_FLASHID=ON`. |

On Windows, `/p:FSROVER_ENABLE_ADMIN_FEATURES=0` excludes both device
packages. The Dokan switch is independent. For bundling and hash generation
see the [Windows targets](common/plugin/bundles.targets) and
[Linux configuration](common/plugin/build.cmake). To package the SDK
separately, run `python scripts/package_sdk.py build` from the repository root.

## Troubleshooting

| Symptom | What to check |
|---|---|
| A package is missing or disabled | In FsRover’s **Settings → Plugins**, select the warning row for the reason. Check the package directory, target, duplicate IDs and session permissions. Restore the complete package from the same build if a hash differs. |
| A local sample is rejected | Try the matching Windows GUI without elevation. Check the exported name and compare the manifest with the native descriptors. |
| A file will not open | Check the source type, actual format and viewer limits. For PDF or EPUB, check that WebView2 is installed. |
| Parser startup fails | Read the reported operation and system error. Check the isolation requirements above. You can continue browsing with plugins disabled. |
| Diagnostics is unavailable | Check the build options, privileges, selected whole disk, supported bus and package-specific approval. Reselect the disk if its identity changed. |
