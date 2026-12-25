# libsmartmon for the SMART DeviceTool

[smartmontools](https://github.com/smartmontools/smartmontools/tree/2c2bd31b83800e2a1f654c0d0c6324bf4ef4910c)
is an unmodified Git submodule at `third_party/smartmontools`. The gitlink
pins `2c2bd31b83800e2a1f654c0d0c6324bf4ef4910c` (pre-8.0-667,
drivedb 8.0/6381). Its C++ v0 interface stays private to the plugin.

From the Rover root, use Git to obtain the recorded revision before the
first SMART build and after a gitlink update.

```sh
git submodule update --init -- plugins/smart/third_party/smartmontools
```

The [standalone build and tests](../../tests/plugin/smart/README.md) need
Git and Python 3.8 or later on PATH. Once initialized, builds work offline.
They never fetch, update or edit the submodule. There is no dependency on
`ref/`, a system smartmontools package or Autotools.

Windows builds with admin features bundle this module by default. Set
`FSROVER_BUNDLE_SMART=0` to omit it. The host pins the exact manifest and
DLL in `plugins/smart/`. Distribute COPYING, AUTHORS, BSD_LICENSE and
Linux-syscall-note in `licenses/smartmontools/` outside the plugin directory.
See [Windows package checks](../../scripts/package_windows.py) and
[third-party notices](../../THIRD_PARTY_NOTICES.txt).

## Build inputs

[libsmartmon.vcxproj](libsmartmon.vcxproj) and [CMakeLists.txt](CMakeLists.txt)
select the common files from upstream `lib/Makefile.am` plus `dev_areca.cpp`.
Windows also compiles `os_win32.cpp` and `os_win32/wmiquery.cpp`. Linux
x86-64 uses `os_linux.cpp` with CCISS disabled. Other platforms, the CLI,
daemon, examples and updater are outside the build.

Both build systems run [prepare.py](prepare.py) before compiling the archive.
It checks HEAD against the audited revision, copies four inputs into a
temporary directory, normalizes line endings to LF and runs
`git apply --no-index` there. Failed patches stop the build. Only changed results
replace files under `build/<Platform>/p50/patched` or the CMake build
directory's `patched/`. The compiler searches the independent configuration
and patched headers before the upstream include directory.

| Local patch | Purpose |
|---|---|
| [0001](patches/0001-builtin-drivedb-only.patch) | Remove the external reader, path APIs and override search from `lib/knowndrives.cpp` and `include/smartmon/knowndrives.h`. `init_drive_database(true)` installs only the compiled presets. Upstream `false` would initialize DEFAULT but leave model lookup empty. |
| [0002](patches/0002-windows-plugin-adaptation.patch) | Keep the host DLL search policy intact. Omit CSMI and the tw_cli pseudo-device from `lib/os_win32.cpp`, including its external program, clipboard and stdin paths. The CSMI reference header has no separate license notice. Neither it nor the popen implementation is compiled. |
| [0003](patches/0003-drivedb-version.patch) | Apply the upstream generated VERSION entry to `drivedb/drivedb.h`. The table itself comes from the pinned checkout. |

## Read-only device access

The archive includes generic device factories and RAID transports. The plugin
never enters those factories, scans or automatic detection paths.
[device.cpp](device.cpp) accepts only the private command enum in
[health.h](health.h). The platform adapters have one handle per request
and no general command or data-out entry. The shared decoders use upstream
protocol layouts, ATA checksum, identification, drive presets, formatting
and threshold rules. The commands are deliberately narrower than smartctl.

| Protocol | Command sequence |
|---|---|
| ATA | IDENTIFY DEVICE (EC), SMART RETURN STATUS (B0/DA), READ DATA (B0/D0), READ THRESHOLDS (B0/D1) when data is usable. No enable, autosave, test or log changes. |
| NVMe | Identify Controller, SMART / Health Information log 02. The counters refer to the controller, not a per-namespace wear estimate. |
| SCSI | Standard INQUIRY, READ CAPACITY(10) and (16) on overflow, LOG SENSE supported pages then advertised 2F, 0D, 03, 02 and 05 only. |

Windows keeps ABI 1.0. The handle targets the supplied PhysicalDrive number.
The host revalidates the original instance with that handle open. Windows
ATA and SCSI pass-through IOCTLs require a read/write access mask. The
requests are data-in or non-data status only. NVMe uses storage property
queries. The plugin cannot request arbitrary IOCTLs through host services.

Linux uses the ABI 1.2 locator and [block validation](../../common/plugin/linux_block.cpp).
The namespace must resolve to a unique controller. Recheck the opened
block device and disk sequence, then issue NVMe admin reads, libata
ATA PASS-THROUGH(16) via SG_IO, or SCSI SG_IO data-in commands.
Unsupported mappings fail without probing alternative transports.
No protocol query is made at registration. The [P5.3 USB review](bridges.md)
lists the firmware and protocol evidence, offline command traces and
rejections. No USB bridge or RAID tunnel is enabled. Access denial stops
the query even when it occurs while reading optional fields.

The NVMe report decodes the same 512-byte log 02 on each open or refresh.
The composite temperature and nonzero sensor slots retain the raw kelvin
value. Zero composite temperature and 0xffff have no Celsius conversion.
Sensor indices stay in their original 1–8 positions. Warning and critical
durations use minutes. The two thermal management levels report transitions
and cumulative seconds. Zero counters may also reflect unsupported features.
The decimal GiB strings round the 128-bit data unit counts times 512,000
bytes to two places, with ties rounded up. The original counters remain
available in decimal, hexadecimal and little-endian bytes.

## Health interpretation

The policy follows the default thresholds in hiyohiyo's CrystalDiskInfo
9.9.5 (MIT), commit `cabe686f0b09a8d0a777a24b410c0041630010ad`.
See [DiskInfoDlgInit.cpp](https://github.com/hiyohiyo/CrystalDiskInfo/blob/cabe686f0b09a8d0a777a24b410c0041630010ad/DiskInfoDlgInit.cpp#L441-L444)
and [AtaSmart.cpp](https://github.com/hiyohiyo/CrystalDiskInfo/blob/cabe686f0b09a8d0a777a24b410c0041630010ad/AtaSmart.cpp#L12522).
Rover implements these interpretations from its existing snapshots. It
does not load CrystalDiskInfo, read its settings or reproduce its overall
disk rating.

* **HDD** requires a valid nominal RPM from ATA Identify word 217.
  Unknown, reserved and non-rotating values do not qualify. Reallocated
  (05), pending (C5) and offline uncorrectable (C6) counts use the first
  two raw bytes in little-endian order. The minimum warning count is one.
  Ignore a low DWORD of all ones. Keep all six bytes visible. The SMART
  summary reports each warning independently of the return status and
  threshold page. A failed normalized threshold takes priority in the row.
* **SSD** requires word 217 equal to one for ATA. A missing or duplicated
  source attribute, an unrecognized layout or a percentage above 100
  suppresses the ATA estimate. Values from 0 through 10 percent raise a
  wear warning. This estimate cannot establish device health or predict
  a failure date. A zero estimate is shown explicitly and does not set
  the device's failure bit.

| Evidence | Remaining endurance estimate |
|---|---|
| Netac SSD 512GB, U0330A0 and the first 20 IDs of the [Silicon Motion layout](https://github.com/hiyohiyo/CrystalDiskInfo/blob/cabe686f0b09a8d0a777a24b410c0041630010ad/AtaSmart.cpp#L5933) | A9 raw byte 0. The layout does not prove controller identity. |
| drivedb `Samsung based SSDs` and model beginning with `Samsung SSD ` | B1 normalized current |
| drivedb `Crucial/Micron Client SSDs` | CA normalized current |
| NVMe log 02 | 100 minus Percentage Used, floored at zero. The original value can exceed 100. |

The model restrictions are deliberately narrower than CrystalDiskInfo's
vendor detection. The original attribute names and raw/decoded columns
continue to follow the pinned smartmontools database.

## Refreshing the pin

1. Evaluate the new upstream revision in a **separate** full Git clone named
   `smartmontools` with LF checkouts. Keep the build submodule clean.
   Compare `lib/Makefile.am`, `configure.ac` and
   `src/os_win32/vc17/libsmartmon.vcxproj` against both local source lists.
2. In that clone, use Autotools, libtool, GCC and x86_64-w64-mingw32 on
   x86-64 Linux to regenerate the upstream configuration.

```sh
./autogen.sh
mkdir ../smart-win ../smart-linux
(cd ../smart-win && ../smartmontools/configure \
    --build=$(../smartmontools/config.guess) --host=x86_64-w64-mingw32 \
    --with-cxx11-regex && make config-vc)
(cd ../smart-linux && ../smartmontools/configure && \
    make -C include smartmon/version.h smartmon/smartmon_config.h && \
    make -C lib drivedb.h)
cmp src/os_win32/vc17/drivedb.h ../smart-linux/lib/drivedb.h
```

3. Refresh `config/msvc/{config.h,smartmon/smartmon_config.h}` from
   `src/os_win32/vc17/` and `config/linux/` from the Linux build's
   `config.h` and `include/smartmon/smartmon_config.h`. Clear local configure
   arguments and disable the Linux probes for close_range, CCISS and systemd.
   Retain the config-vc exclusions for packed attributes, 128-bit integers,
   wider long double and POSIX headers. MSVC uses std::regex with extended
   syntax, Linux uses POSIX regex. Copy the generated `smartmon/version.h`
   into `config/smartmon/`. Verify Git ID, UTC timestamp and emulated SVN
   revision against the generated database entry in patch 0003.
4. Refresh the LF patches against pristine upstream sources. Update the
   gitlink, `REVISION` in prepare.py, the test expectations and notices
   together. Review database initialization and process-wide side effects.
   Rerun the three Windows builds and Linux tests, including all preset and
   regex checks, override rejection, reloads, exports, imports and module sizes.
   v145 uses /MT and /W3 /WX. Vendor exceptions cover integer narrowing
   (4244, 4267), virtual-base dominance (4250) and deprecated GetVersionEx
   in two Windows units (4996). Header exceptions are scoped around includes.

## Redistribution

Keep the submodule's COPYING, doc/AUTHORS and individual file notices
with the upstream sources, local patches and build configuration. Core
library files and drivedb carry GPL-2.0-or-later. The Linux NVMe UAPI
header carries GPL-2.0 WITH [Linux-syscall-note](third_party/Linux-syscall-note)
([exception source](https://github.com/torvalds/linux/blob/v6.12/LICENSES/exceptions/Linux-syscall-note)).
The Douglas Gilbert header `include/smartmon/sg_unaligned.h` references
[BSD_LICENSE](third_party/BSD_LICENSE) from
[sg3_utils](https://github.com/doug-gilbert/sg3_utils/blob/master/BSD_LICENSE).
Include its copyright, conditions and disclaimer with binaries. A source
archive of the parent repository alone omits the submodule contents.
