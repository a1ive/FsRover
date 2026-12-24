<br />
<div align="center">
  <img src="FsRover/FsRover.ico" width="64" height="64" alt="Rover icon">
  <h3 align="center">FsRover</h3>
  <img src="https://img.shields.io/github/license/a1ive/FsRover" alt="License">
  <img src="https://img.shields.io/github/actions/workflow/status/a1ive/FsRover/msbuild.yml" alt="Build status">
</div>
<br />

FsRover is a read-only multi-filesystem explorer for Windows and Linux, powered by GNU GRUB.

## Features

- Browse physical disks, optical discs, disk images, partitions, RAID, and logical volumes.
- Extract files, or mount a filesystem read-only as a Windows drive (WinFsp or Dokany) or a
  Linux FUSE mount.
- Open nested and compressed disk images as virtual disks.
- Inspect files with built-in properties, hashes, text, image, hex, and storage-map views.
- Run trusted Inspector DLLs in the Windows GUI with the [Plugin SDK 1.2](sdk/README.md).
  Enable [Entropy Inspector](plugins/entropy/entropy.c), [PE Inspector](plugins/pe/pe.c),
  [EXIF Inspector](plugins/exif/exif.c) or [Certificate Inspector](plugins/cert/) for this session by checking its box
  under **Settings → Plugins**.
  Choose **Inspect** from a file’s context menu or properties to measure Shannon
  entropy, examine PE headers, sections and data directories, or read photo
  metadata in JPEG, TIFF, PNG and WebP. Inspect X.509 certificates, PKCS#7/CMS
  containers and PE embedded signatures offline. Copy rows, export JSON or follow a
  file range to the hex viewer. When running as administrator, only bundled
  Inspectors, Web Viewers, Font Viewer and SMART are eligible. Their manifests and DLLs must match the
  SHA-256 hashes built into `FsRover.exe`. Start with `--no-plugins` to skip discovery.
  See [plugin setup](FsRover/help.md#inspector-plugins)
  and the [ABI design and roadmap](plugin.md).
- Preview trusted, non-sensitive PDFs up to 16 MiB inside images and archives
  on Windows x64. Enable [PDF](plugins/pdf/pdf.c) in **Settings → Plugins**,
  then right-click a file and choose **Open with → PDF Viewer**.
  [Web Viewer plugins](FsRover/help.md#web-viewer-plugins) require a compatible
  WebView2 Runtime.
- Preview [OpenType fonts](plugins/font/) in Windows images and archives.
  Enable **Font** under **Settings → Plugins**, then choose **Open with →
  Font Viewer**. Browse one specimen per face followed by a glyph grid.
  No font installation or WebView2 is required.
- Read static EPUB books in images and archives on Windows. Enable
  [EPUB](plugins/epub/) in **Settings → Plugins** and choose **Open with →
  EPUB Viewer**. Use the contents list or follow chapter links. The plugin
  requires WebView2. Encrypted books are unsupported.
- Use [System preview](FsRover/help.md#system-preview) on Windows to pass a
  read-only stream to an installed preview handler. Run without elevation
  and enable it for the session under **Settings → Plugins**. For RTF you
  can select **Windows RTF Previewer**
  even when Word is the default. For path-only handlers, you can separately
  approve access through an existing read-only WinFsp or Dokan mount.
  The handler can then read other files on that drive.
- Read S.M.A.R.T. health data from physical disks.
- Unlock LUKS1, LUKS2, BitLocker, GELI, VeraCrypt/TrueCrypt, and plain dm-crypt volumes.
- Search a disk or image for lost partitions (NTFS, FAT, exFAT, ext2/3/4, XFS, Btrfs, HFS/HFS+,
  APFS, ReFS, F2FS, UFS, JFS, ReiserFS, ISO9660, UDF, backup GPT and orphaned EBR entries),
  quickly or sector by sector, and open them read-only without rewriting the partition table.
- Script everything from the command line with `CliRover` (Windows) and `LinuxRover` (Linux).

## Download

- [Latest Release](https://github.com/a1ive/FsRover/releases/latest)
- [Nightly Builds](https://github.com/a1ive/FsRover/actions/workflows/msbuild.yml)
- [Direct Link (x64)](https://nightly.link/a1ive/FsRover/workflows/msbuild/master/Rover-x64.zip) [Direct Link (x86)](https://nightly.link/a1ive/FsRover/workflows/msbuild/master/Rover-x86.zip)

## Supported Filesystems

- **Linux and flash:** bcachefs, Btrfs, cramfs, DwarFS, EROFS, ext2/3/4, F2FS, JFS, JFFS2, littlefs, NILFS2, ReiserFS, UBIFS, XFS, YAFFS1/2, ZFS
- **Windows:** FAT12/16/32, exFAT, NTFS, ReFS 1.x/3.x, registry hives
- **macOS:** APFS, HFS, HFS+/HFSX
- **Unix and other:** ADFS, AFFS, AFS, BFS, SGI EFS, FATX/XTAF, FbFS, HPFS, LynxFS, MINIX1/2/3, QNX4/6, RedoxFS, romfs, SFS, System V, UFS1/2, UnixWare BFS, VMFS, VxFS
- **Optical media:** ISO9660, UDF, Xbox XDVDFS, CUE/BIN, Nero NRG, CloneCD CCD/IMG/SUB, Alcohol 120% MDS
- **Archives:** cpio, SquashFS, tar, WIM, ZIP, RAR, 7z, NSIS installers, CAB, MSI, LZH/LHA, ARJ, FsArchiver FSA, Proxmox VMA, DEB, RPM, XAR, SQLite databases, FMOD sound banks
- **Firmware:** UEFI capsules, firmware volumes (FFS1/2/3), Intel flash descriptor images, coreboot CBFS, the running machine's UEFI variables (efivarfs layout, opt-in, Windows)
- **Embedded:** Hikvision DVR disks

File-level and filesystem-native encryption is not supported.
See [FsRover/help.md](FsRover/help.md) for per-format details and limitations.

## Other Supported Formats

- **Virtual disks:** VHD, VHDX, VDI, QCOW1/2/3, QED, VMDK, DMG, Apple sparseimage, ASIF, ISZ, EWF (E01/S01/Ex01), Parallels HDD, Android sparse, Windows FFU
- **Compression:** gzip, bzip2, LZ4, LZOP, XZ, Zstandard, Brotli, LZMA
- **Dynamic disks and RAID:** Android LP (dynamic partitions), Windows LDM, Microsoft Storage Spaces, Linux LVM, mdraid, RAID5/6, NVIDIA dmraid
- **Partition tables:** MBR, GPT, Apple, BSD, DragonFly BSD, Acorn, Amiga, DVH, Plan 9, Sun, UnixWare, SCO Xenix 2.2+ divvy
- **Backups:** Acronis True Image TIB/TIBX, TeraByte Image TBI, DiskGenius PMF/PMFX, Drive Snapshot SNA, Norton Ghost GHO/GHS, Lenovo OKR, ntfsclone, Partclone

## Inspect a file

CliRover and LinuxRover use the same file paths and handler IDs. For example,
in PowerShell or a POSIX shell, run the following commands with the executable
on your PATH.

```sh
CliRover -f disk.iso --inspect org.fsrover.pe/image '(img0)/efi/boot/bootx64.efi' --json
LinuxRover -f archive.tar -p '(img0)/disk.iso' --inspect org.fsrover.entropy/file '(loop0)/README.txt'
```

Use `org.fsrover.pe/directories` for PE data directories or
`org.fsrover.exif/metadata` for EXIF. Certificate handlers are `org.fsrover.cert/x509`,
`org.fsrover.cert/pkcs7` and `org.fsrover.cert/authenticode`. They show metadata
without verifying signatures, consulting trust stores or fetching revocation data.
Each invocation selects one handler. The [certificate release checks](tests/plugin/README.md#p94-certificate-release-checks)
cover the packaged CLI, GTK backend and isolated parser.
The default report is text. With `--json`, success writes one object containing
ordered `records`. Integer values, offsets and lengths are decimal strings.
Offsets start at byte zero of the logical file. Failure returns nonzero and
writes diagnostics to stderr. Listing, extraction and FUSE skip plugins.
`--no-plugins` rejects inspection. In GtkRover right-click one file and choose
**Inspect…**. See [verification steps](tests/plugin/README.md).

## Plugin SDK 1.2

The [native ABI](sdk/ABI.md) and [manifest schema 1](sdk/MANIFEST.md) are
frozen. Windows and Linux x64 hosts offer 1.2 and accept compatible 1.0
and 1.1 modules for the same target. See the [compatibility matrix](sdk/COMPATIBILITY.md)
and [changelog](sdk/CHANGELOG.md).

The standalone `FsRover-Plugin-SDK-1.2.zip` release asset includes the
header, documentation, layout baselines and a [buildable C Inspector](sdk/README.md).
To create it from the repository root, run `python scripts/package_sdk.py build`.

The CLIs and GtkRover accept only the manifests and native modules pinned
by SHA-256 at build time in `plugins/<name>/` beside the executable. Keep
the executable and packages together.

Each file inspection, Windows Web Viewer or Font Viewer session starts a separate
[parser process](common/plugin/isolation.cpp). Windows uses an AppContainer
without network capabilities. Linux x64 requires `/proc`, executable sealed
memory files, Landlock and seccomp. An unavailable restriction, crash or
timeout fails the current operation. A parser has 10 seconds to return a
complete message and 15 minutes per call. Both clocks pause while the host
reads the source. Cancellation still takes effect, but a blocked disk read
must return before the host can finish. The host never retries the parser in
process. Browsing remains available without packages. Continue to use
trusted packages and preview only non-sensitive documents. Device tools
still run with the caller's privileges.

## Font Viewer

Windows Release builds include the Font Viewer. Initialize its pinned
[FreeType](plugins/font/README.md) source before building with
`git submodule update --init -- plugins/font/third_party/freetype`.

On Linux x64, GtkRover builds the same plugin when the FreeType submodule
is present at first configuration. Use `-DROVER_BUNDLE_FONT=ON` to require
it or `OFF` to omit it. CLI-only builds need no FreeType checkout.
Right-click a TTF, OTF, TTC or OTC file in an image or nested archive and
choose **Preview… → Font Viewer**. For a renamed font or a file without an
extension, GtkRover checks the file signature when you choose **Preview…**.
Selecting the plugin authorizes one session. Use `--no-plugins` to disable
preview. See the [controls](FsRover/help.md#font-viewer).

## Experimental SMART diagnostics

Windows Release builds with admin features include the SMART plugin by
default. Before building, put Git and Python 3.8+ on PATH and run
`git submodule update --init -- plugins/smart/third_party/smartmontools`.
See the [pinned smartmontools sources and patches](plugins/smart/README.rover.md)
and [build and package checks](tests/plugin/smart/README.md). To build without
this dependency, pass `/p:FSROVER_BUNDLE_SMART=0` or disable all admin features
with `/p:FSROVER_ENABLE_ADMIN_FEATURES=0`. The Dokan switch is independent.

In an elevated session, enable SMART under **Settings → Plugins** and approve
direct access for this session. [Diagnostics → SMART](FsRover/help.md#7-smart)
queries only the selected direct ATA/SATA, NVMe or SCSI/SAS disk. NVMe reports
include temperatures in kelvin and °C, thermal management counters, read and
write totals in GiB and the original 128-bit counters. Rotating ATA disks
show separate 05/C5/C6 sector warnings even when the device reports a pass.
NVMe and [selected SATA SSDs](plugins/smart/README.rover.md#health-interpretation)
show a remaining endurance estimate with its source. The plugin never
starts smartctl. [USB bridges and RAID](plugins/smart/bridges.md) remain
excluded. The separate legacy viewer uses the optional libcdi DLL and scans
drives on first use. The plugin never falls back to that viewer.

The experimental [SSD Flash ID plugin](plugins/flashid/README.rover.md)
requires a separate build with `/p:FSROVER_BUNDLE_FLASHID=1` and its own
direct access approval. It issues only standard Identify on eligible
direct SATA or NVMe SSDs. No production model and firmware pair is yet
confirmed to store a NAND ID in Identify. Expect “Device not supported”.
See the [offline decoder and simulated device tests](tests/plugin/flashid/README.md).

To include either Linux x64 device plugin, configure with
`-DROVER_BUNDLE_SMART=ON` or `-DROVER_BUNDLE_FLASHID=ON`. Both default to OFF.
SMART needs the same submodule as Windows. Select only a verified whole
host disk from the current system. Disk numbers may change between runs.
For example, for a confirmed `(hd0)` in an already privileged session use
`--inspect org.fsrover.smart/health --allow-device org.fsrover.smart '(hd0)'`.
For SSD Flash ID use `--inspect org.fsrover.flashid/identify --allow-device org.fsrover.flashid '(hd0)'`.
Never infer a Linux device number from a Windows disk number. Image options,
partitions and arbitrary device paths cannot authorize direct access.
No automatic elevation or legacy fallback is performed. In GtkRover,
**Diagnostics…** grants one selected plugin direct access for one query.
The Linux host requires real and effective UID 0 for direct queries. The
read-only browsing helper cannot grant this permission.

## Linux build

```sh
sudo apt install cmake g++ pkg-config libfuse3-dev libssl-dev
cmake -S . -B build/linux -DCMAKE_BUILD_TYPE=Release
cmake --build build/linux --parallel
```

List an image and mount its filesystem read-only:

```sh
build/linux/LinuxRover --file=disk.img --list
build/linux/LinuxRover --file=disk.img --list='(img0)/'
mkdir -p /tmp/rover
build/linux/LinuxRover --file=disk.img --mount=img0 --foreground /tmp/rover
fusermount3 -u /tmp/rover
```

For partitioned images, pass the GRUB device name reported by `--list`, for
example `--mount='(img0,gpt1)'`. Running `LinuxRover --list` as a user that can
read the corresponding `/dev` nodes exposes native disks as `hdN` and optical
drives as `cdN`; root is commonly required for raw block devices.

### GTK GUI

When the GTK 4 development package (4.12 or newer) is installed, the same build
also produces `GtkRover`, a desktop browser with the features of the Windows
GUI: viewers (text, hex, image, Markdown, optional fonts), properties and checksums, file maps,
extraction, encrypted volume unlocking, lost partition search, raw image export
and read-only FUSE mounts. libmagic adds file content descriptions.

```sh
sudo apt install libgtk-4-dev libmagic-dev gettext
build/linux/GtkRover disk.img
```

Browsing in GtkRover does not require root. **Access Physical Disks** asks udisks2 (or,
where it is missing, `pkexec`) to open the disks read-only and hands only the
descriptors to the program.

To package GtkRover as an AppImage, configure with
`-DROVER_GTK_REQUIRED=ON`, build, and run the packaging script; it fetches
linuxdeploy and its GTK plugin. The image runs on distributions whose glibc is
at least as new as the build host's (Ubuntu 24.04 in CI); FUSE mounts still use
the host's `fusermount3`.

```sh
cmake -S . -B build/linux -DCMAKE_BUILD_TYPE=Release -DROVER_GTK_REQUIRED=ON
cmake --build build/linux --parallel
sh scripts/build-appimage.sh build/linux build/appimage
```

## Credits

- [GNU GRUB](https://www.gnu.org/software/grub/)
- [Dokany](https://github.com/dokan-dev/dokany)
- [WinFsp](https://github.com/winfsp/winfsp)
- [VirtualBox](https://www.virtualbox.org/)
- [wimboot](https://ipxe.org/wimboot)
- [file](https://www.darwinsys.com/file/)
- [stb_image](https://github.com/nothings/stb)
- [NanoSVG](https://github.com/memononen/nanosvg)
- [tiny-webp](https://github.com/justus2510/tiny-webp)
- [MD4C](https://github.com/mity/md4c)
- [7-Zip](https://www.7-zip.org/)
- [VC-LTL and YY-Thunks](https://github.com/Chuyu-Team)

FsRover is licensed under [GPL-3.0-or-later](LICENSE).
