# FsRover Help

FsRover is a read-only multi-filesystem explorer for Windows.

---

## Contents

1. [Filesystems](#1-filesystems)
2. [Partition tables](#2-partition-tables)
3. [I/O filters](#3-io-filters)
4. [Disk filters (RAID / LVM)](#4-disk-filters-raid--lvm)
5. [Encrypted volumes](#5-encrypted-volumes)
6. [Windows drive mounting](#6-windows-drive-mounting)
7. [S.M.A.R.T.](#7-smart)
8. [Keyboard shortcuts](#8-keyboard-shortcuts)
9. [Command line](#9-command-line)

---

## 1. Filesystems

### 1.1 Linux and flash filesystems

#### bcachefs — `bcachefs`

> Origin: FsRover · Label: yes · UUID: yes · Timestamps: per-file + volume · Symlinks: resolved

**Cleanly unmounted filesystems only** — the journal is not replayed, so a
volume that was not unmounted cleanly is refused at mount time.

**Compression:** LZ4, gzip (deflate), Zstandard. Inline-data extents and
reflinked (shared) extents are read; preallocated ranges read back as zeros.

**Multi-device:** other members are found by the filesystem UUID. Replicas on
the opened device are preferred; if a member is missing, another visible
member can supply a replica. This requires an available non-cached replica
of each metadata node and data extent being read. A disk read failure does
not trigger a retry on another replica. Block lists mark extents stored on
another member as unmappable.

The root subvolume is presented; subvolumes and snapshots appear as
directories at the places they are linked.

**Casefold directories:** path lookup ignores ASCII letter case. Unicode
case folding is not implemented.

**Not supported:** encryption, erasure-coded stripes with a missing data
block, checksum verification, reading extents with only cached replicas
(bucket generations are not validated). Extents marked poisoned are refused.

#### Btrfs — `btrfs`

> Origin: GRUB · Label: yes · UUID: yes · Timestamps: per-file · Symlinks: resolved

**Compression:** zlib, LZO, Zstandard.

**Multi-device profiles:** single, RAID0, RAID1, RAID1C3, RAID1C4, RAID10,
RAID5, RAID6 — with RAID5/6 reconstruction when a member is missing. All member
devices must be visible to FsRover at the same time.

The default subvolume is presented.

**Not supported:** send/receive streams, per-file encryption.

#### cramfs — `cramfs`

> Origin: Linux · Label: yes · UUID: no · Timestamps: none · Symlinks: resolved

cramfs v2, in both little- and big-endian byte order.

**Compression:** zlib. The Linux 4.15 `CRAMFS_BLK_FLAG_UNCOMPRESSED` extension
is honoured, and zero-length block regions are read back as holes.

Images carrying a 512-byte boot prefix are accepted.

**Not supported:** XIP images, which use direct block pointers.

#### DwarFS — `dwarfs`

> Origin: FsRover · Label: no · UUID: no · Timestamps: per-file · Symlinks: listed

**Supported versions:** 2.x.

**Compression:** none, XZ/LZMA, Zstandard, LZ4/LZ4HC, Brotli.

**Not supported:** the specialised FLAC and ricepp block codecs. Images that
declare an unknown incompatible feature are refused.

#### EROFS — `erofs`

> Origin: GRUB · Label: yes · UUID: yes · Timestamps: per-file + volume · Symlinks: resolved

**Compression:** LZ4, LZMA, DEFLATE, Zstandard.

#### ext2 / ext3 / ext4 — `ext2`

> Origin: GRUB · Label: yes · UUID: yes · Timestamps: per-file + volume · Symlinks: resolved

One driver covers all three generations. Symbolic-link targets longer than
4096 bytes are rejected.

**Features used to mount:** `filetype`, `extents`, `flex_bg`, `meta_bg`,
`64bit`.

**Features ignored rather than refused:** `has_journal`, `mmp`, `csum_seed`,
`largedir`. The journal is **not** replayed, so an uncleanly unmounted
filesystem is read as of its last commit.

A volume with the `encrypt` feature mounts, but encrypted file contents come
back as stored ciphertext.

#### F2FS — `f2fs`

> Origin: GRUB · Label: yes · UUID: yes · Timestamps: per-file · Symlinks: resolved

**Compression:** LZO, LZ4, Zstandard.

#### JFFS2 — `jffs2`

> Origin: u-boot · Label: no · UUID: no · Timestamps: per-file · Symlinks: resolved

Both little- and big-endian images are accepted.

**Compression:** none, zero, rtime, zlib, LZO. The `rubin` variants are
rejected.

#### JFS — `jfs`

> Origin: GRUB · Label: yes · UUID: yes · Timestamps: per-file · Symlinks: resolved

#### YAFFS1 / YAFFS2 — `yaffs`

> Origin: FsRover · Label: no · UUID: no · Timestamps: per-file · Symlinks: resolved

**Not supported:** vendor-specific OOB byte shuffles, hardware-ECC correction.

#### littlefs — `littlefs`

> Origin: FsRover · Label: no · UUID: no · Timestamps: none · Symlinks: none

**Supported versions:** 2.0 and 2.1.

#### NILFS2 — `nilfs2`

> Origin: GRUB · Label: yes · UUID: yes · Timestamps: per-file + volume · Symlinks: resolved

Revision 2 only.

#### ReiserFS — `reiserfs`

> Origin: GRUB · Label: yes · UUID: yes · Timestamps: per-file · Symlinks: resolved

ReiserFS 3.5 and 3.6. Reiser4 is a different format and is not supported.

#### SquashFS — `squash4`

> Origin: GRUB · Label: no · UUID: no · Timestamps: per-file + volume · Symlinks: resolved

**SquashFS 4.0 only** — versions 1.x through 3.x are a different superblock
layout and are not recognised.

**Compression:** zlib, LZO, XZ, LZ4, Zstandard. The legacy LZMA1 compressor id
is not supported. Symbolic-link targets longer than 4096 bytes are rejected.

#### UBIFS — `ubifs`

> Origin: u-boot · Label: yes · UUID: yes · Timestamps: per-file · Symlinks: resolved

Two image shapes are accepted:

- a **bare UBIFS image** (`mkfs.ubifs` output, LEB *n* at byte *n* × leb_size);
- a **UBI image or raw flash dump** — `UBI#` erase-counter headers, with the
  physical eraseblock size detected from the header spacing, volumes mapped
  through the big-endian EC/VID headers, and the first volume carrying a UBIFS
  superblock mounted and labelled with its volume-table name.

**Compression:** none, LZO, zlib (raw deflate), Zstandard.

Unlike u-boot, this driver does **not replay the journal** — it walks the
committed on-flash index. Changes written after the last commit of an uncleanly
detached image are therefore invisible.

**Not supported:** encrypted and authenticated filesystems.

#### XFS — `xfs`

> Origin: GRUB · Label: yes · UUID: yes · Timestamps: per-file · Symlinks: resolved

XFS v4 and v5 (CRC-enabled) superblocks. Short-form, block, leaf and B-tree
directories are handled, as are inline symbolic links.

#### ZFS / OpenZFS — `zfs`

> Origin: GRUB · Label: yes · UUID: yes · Timestamps: per-file + volume · Symlinks: resolved

**Compression:** LZJB, ZLE, gzip-1 … gzip-9, LZ4, Zstandard.

**Read-supported pool features** — a pool with any *other* active feature is
refused:

`org.illumos:lz4_compress`, `com.delphix:hole_birth`,
`com.delphix:embedded_data`, `com.delphix:extensible_dataset`,
`org.open-zfs:large_blocks`, `com.klarasystems:vdev_zaps_v2`,
`com.delphix:head_errlog`, `org.freebsd:zstd_compress`.

**Not supported: native ZFS encryption** — the `zfscrypt` module is not built
in, so an encrypted dataset reports an error.

---

### 1.2 Windows filesystems

#### FAT12 / FAT16 / FAT32 — `fat`

> Origin: GRUB · Label: yes · UUID: volume serial · Timestamps: per-file · Symlinks: none

Long file names (VFAT) are read.

#### exFAT — `exfat`

> Origin: GRUB · Label: yes · UUID: volume serial · Timestamps: per-file · Symlinks: none

#### NTFS — `ntfs`

> Origin: GRUB · Label: yes · UUID: volume serial · Timestamps: per-file · Symlinks: resolved

**Compression:** LZNT1 and Windows Compact / WOF compression using XPRESS4K,
XPRESS8K, XPRESS16K, or LZX32K. Sparse files, non-resident attribute lists
and `$ATTRIBUTE_LIST` overflow are handled. Reparse points are read through
the `$SYMLINK` attribute, which covers ordinary symbolic links and junctions;
supported WOF files are exposed as regular files.

**Not supported:**

- alternate data streams (ADS);
- EFS-encrypted files — the contents come back as ciphertext;
- reparse-point target resolution beyond symbolic links and junctions.

#### ReFS — `refs`

> Origin: refsprogs · Label: yes · UUID: boot serial · Timestamps: per-file · Symlinks: flagged

**Supported versions:** ReFS 1.x and ReFS 3.x.

**Container compression:** ReFS 3.14 compacted containers using LZ4, LZ4QAT,
or Zstandard are read transparently. A compressed unit can span multiple
storage ranges. Blocklist reports the ranges that hold the unit.

**Recovery and integrity**

Rover checks the boot record, superblock, checkpoints and tree pages it reads.
It can use backup superblocks, an older valid checkpoint, and secondary
object and container tables on 3.x volumes. Recovery is read-only.

Rover verifies checksums on compressed units when present. For files with
supported integrity checksums, even a partial read verifies each complete
unit it touches. ReFS 1.x uses CRC-64 per 16 KiB block. With the default
integrity type, ReFS 3.x uses CRC-32C per 4 KiB on 4 KiB clusters and
CRC-64 per 16 KiB on 64 KiB clusters. A checksum mismatch stops the read.
Blocklist reads metadata only and does not verify file contents.

**File contents and names**

Rover joins split data attributes and reads the current version of a layered
file. A newer extent takes precedence over inherited data. An explicit hole,
tombstone or unwritten extent hides older bytes. Blocklist follows the same
rules. A gap or overlap in an attribute, a missing parent or a cycle in the
active chain prevents opening the file.

An exact filename takes precedence. In a case-sensitive directory the spelling
must match exactly. In other directories Rover accepts a unique match ignoring
case and uses the volume's UpCase table to compare non-ASCII names. If the
table is unavailable, use the exact spelling of a non-ASCII name.

**Not supported:**

- EFS decryption and browsing historical file snapshots
- alternate data streams (ADS) and reparse-point target resolution
- other file integrity algorithms and cluster sizes for checksummed data

Reads and extraction preserve the file size. Unwritten extents, holes,
tombstones and bytes beyond the valid data length read as zeros. Blocklist
shows these ranges as `ZERO` and reports `UNWRITTEN` when the allocation can
be mapped or `HOLE` for a hole or tombstone. Rover refuses to open files with
unknown extent flags or an unrecognized file record schema.

#### Windows registry hive — `regfs`

> Origin: FsRover · Label: yes · UUID: no · Timestamps: per-file + volume · Symlinks: flagged

Browses a registry hive file — `SOFTWARE`, `SYSTEM`, `NTUSER.DAT`, `BCD`, … —
as if it were a filesystem. REGF format versions 1.1 and 1.3 – 1.6 are read, and
cells are fetched from disk on demand rather than loaded whole.

**Mapping** (values and subkeys share one namespace, the way regedit shows a
key):

- the root key is the root directory;
- a subkey is a directory, carrying the key's last-written time;
- a value is a file whose content is the **raw value data** — string types are
  UTF-16LE, DWORD/QWORD are little-endian integers;
- the unnamed value is called `(default)`;
- the volume label is the tail of the hive's own path (`…\config\SOFTWARE` →
  `SOFTWARE`).

**Name rewriting.** A path has to address exactly one entry, and extracted names
have to be legal Windows filenames, so `/`, the illegal characters
`\ : * ? " < > |`, control characters and `%` itself are escaped as `%XX`, and
`.` / `..` get their first byte escaped. When a value and a subkey in the same
key collide, the value is renamed `name~1`, `name~2`, …

Keys flagged `KEY_SYM_LINK` are marked as links but stay enterable.

**Not exposed:** security descriptors (`sk`), key class names, volatile keys
(these exist only in a running system's memory image, never in the file).

**Rejected:** transaction logs (`.LOG`, `.LOG1`, `.LOG2`). A dirty hive is read
as-is, without replaying its log.

---

### 1.3 Apple filesystems

#### APFS — `apfs`

> Origin: linux-apfs-rw · Label: yes · UUID: yes · Timestamps: per-file + volume · Symlinks: resolved

Each readable volume appears as a directory at the container root. Duplicate
names receive a numeric suffix, checked against all preceding volumes. Empty
names and `.` or `..` become `VolumeN`, where `N` is the volume index; these
generated names also receive a suffix if needed.

**Compression** (`decmpfs`), in both the attribute-inline and resource-fork
layouts: uncompressed, zlib, LZVN, LZFSE, LZBITMAP.

**Not supported:** FileVault-encrypted volumes (skipped at mount time),
snapshots, Fusion containers.

#### HFS — `hfs`

> Origin: GRUB · Label: yes · UUID: yes · Timestamps: per-file + volume · Symlinks: none

Mac OS Standard.

#### HFS+ / HFSX — `hfsplus`

> Origin: GRUB · Label: yes · UUID: yes · Timestamps: per-file + volume · Symlinks: resolved

Mac OS Extended, including case-sensitive HFSX volumes.

**Compression:** `decmpfs` **zlib types only**. LZVN- and LZFSE-compressed files on HFS+ are not decompressed.

---

### 1.4 Unix and legacy filesystems

#### Acorn Disc Filing System — `adfs`

> Origin: FsRover · Label: yes · UUID: yes · Timestamps: per-file · Symlinks: listed

New-map E/E+ and F/F+ filesystems, 256-, 512- and 1024-byte sectors, shared
fragments and fragmented files are supported.

LinkFS objects are identified as symbolic links, but their RISC OS target-path
syntax is not translated or followed.

**Not supported:** Old-map ADFS.

#### Amiga FFS — `affs`

> Origin: GRUB · Label: yes · UUID: no · Timestamps: per-file + volume · Symlinks: resolved

#### BeOS / Haiku AFS — `afs`

> Origin: GRUB · Label: yes · UUID: no · Timestamps: per-file · Symlinks: resolved

#### BFS (Be File System) — `bfs`

> Origin: GRUB · Label: yes · UUID: yes · Timestamps: per-file · Symlinks: resolved

#### SGI Extent File System — `efs`

> Origin: FsRover · Label: yes · UUID: no · Timestamps: per-file + volume · Symlinks: resolved

#### Xbox FATX / XTAF — `fatx`

> Origin: FsRover · Label: no · UUID: yes · Timestamps: per-file · Symlinks: none

Original-Xbox `FATX` volumes (little-endian) and Xbox 360 `XTAF` volumes
(big-endian) are supported.

Names are case-insensitive and use the selected filename encoding.

**Not supported:** recovery of `0xE5` deleted directory entries, Xbox 360
security/encryption layers, or non-standard partition maps.

#### HPFS — `hpfs`

> Origin: Linux · Label: yes · UUID: yes · Timestamps: per-file · Symlinks: resolved

OS/2 High Performance File System.

Symbolic links are the `SYMLINK` extended attribute written by the Linux driver.
Bad-sector hotfix remapping is applied on every read.

Directory names, symbolic-link targets and the boot-sector volume label use the
selected filename encoding.

**Not interpreted:** ACLs, HPFS386 extended permissions, the on-disk code page
tables used for native non-ASCII case folding.

#### LynxFS — `lynxfs`

> Origin: third-party GRUB module · Label: no · UUID: no · Timestamps: per-file · Symlinks: resolved

#### MINIX — `minix`, `minix_be`, `minix2`, `minix2_be`, `minix3`, `minix3_be`

> Origin: GRUB · Label: no · UUID: no · Timestamps: per-file · Symlinks: resolved

MINIX v1, v2 and v3. The `_be` drivers are the big-endian variants of the same
on-disk format (m68k, SPARC, PowerPC hosts).

#### System V / SCO EAFS / Xenix / V7 / Coherent — `sysv`

> Origin: FsRover · Label: yes · UUID: no · Timestamps: per-file + volume · Symlinks: resolved

Supported variants:

- System V R2/R4: little or big endian, 512/1024/2048-byte blocks;
- SCO AFS/EAFS/ES51K: EAFS/ES51K names can occupy multiple directory entries and contain up to 255 bytes;
- Xenix: little or big endian, 512/1024-byte blocks;
- V7: PDP-11 or PC/IX little-endian format, 512-byte blocks;
- Coherent: PDP byte order, 512-byte blocks.

#### QNX 4 — `qnx4`

> Origin: third-party GRUB module · Label: no · UUID: no · Timestamps: per-file · Symlinks: resolved

#### QNX 6 — `qnx6`

> Origin: third-party GRUB module · Label: no · UUID: no · Timestamps: per-file · Symlinks: resolved

#### RedoxFS — `redoxfs`

> Origin: third-party GRUB module · Label: yes · UUID: yes · Timestamps: per-file + volume · Symlinks: resolved

**Unencrypted RedoxFS v8 only** — encrypted volumes are refused at mount time.

**Compression:** LZ4 extents.

#### romfs — `romfs`

> Origin: GRUB · Label: yes · UUID: no · Timestamps: none · Symlinks: resolved

#### SCO UnixWare BFS — `bootfs`

> Origin: Linux · Label: yes · UUID: no · Timestamps: per-file · Symlinks: none

The boot filesystem UnixWare mounts on `/stand`. It is named `bootfs` here
because `bfs` is taken by the Be File System. Files occupy one contiguous run
of 512-byte blocks each, the root is the only directory the format can hold,
and there are no symbolic links.

The volume label is only reported when the field holds printable text.

#### Amiga Smart File System — `sfs`

> Origin: GRUB · Label: yes · UUID: no · Timestamps: per-file · Symlinks: resolved

#### UFS1 / UFS2 — `ufs1`, `ufs1_be`, `ufs2`

> Origin: GRUB · Label: yes · UUID: yes · Timestamps: per-file + volume · Symlinks: resolved

BSD and Solaris UFS. `ufs1_be` is the big-endian variant of UFS1; UFS2 handles
both byte orders in one driver.

#### VERITAS VxFS — `vxfs`

> Origin: Linux · Label: yes · UUID: no · Timestamps: per-file · Symlinks: resolved

**Supported disk layouts:** version 2, 3 and 4, in both byte orders (UnixWare
volumes are little-endian, HP-UX ones big-endian). Version 5 and newer are
refused at mount time.

All three data layouts are read: immediate (small files stored in the inode),
extent-based ("ext4") and typed extents, including their indirect blocks.
Sparse files read back as zeros. The label is the pack name (`vs_fpack`) set
by `labelit`.

**Not supported:** multi-volume (DEV4) extents, extended attributes, quotas.

#### VMFS — `vmfs`

> Origin: vmfs-tool · Label: yes · UUID: yes · Timestamps: per-file · Symlinks: resolved

**Supported versions:** VMFS3, VMFS5, VMFS6.

Spanned (multi-extent) volumes are supported.

**Not supported:** RDM (raw device mapping) entries.

#### FbFS — `ud`

> Origin: FsRover · Label: no · UUID: no · Timestamps: none · Symlinks: none

Fbinst is a USB partition/format utility by Bean designed to provide
maximum 'bootability' on all systems.

**Supported versions:** 1.6, 1.7.

---

### 1.5 Optical media

#### ISO 9660 — `iso9660`

> Origin: GRUB · Label: yes · UUID: yes · Timestamps: per-file + volume · Symlinks: resolved

SUSP / Rock Ridge extensions give long names, POSIX attributes and symbolic
links; Joliet gives Unicode names.

The filename encoding setting applies to plain ISO 9660 identifiers, Rock Ridge
names and the primary volume label. Joliet names and labels are always decoded
from the Unicode representation defined by that extension.

The primary volume descriptor is read from the standard offset, so the later
sessions of a multi-session disc are not picked up.

#### UDF — `udf`

> Origin: GRUB · Label: yes · UUID: yes · Timestamps: per-file · Symlinks: resolved

**Supported versions:** UDF 1.02 through 2.60.

**Supported partition maps:**

| Map | Written by | How a block is found |
| --- | --- | --- |
| type 1, physical | hard disks, DVD-ROM, plain images | directly, at the partition's start |
| virtual (VAT) | CD-R, DVD-R, BD-R and other write-once media | through the Virtual Allocation Table |
| sparable | CD-RW, DVD-RW | through the sparing table |
| metadata | UDF 2.50 / 2.60, Blu-ray | through the metadata file's extents |

Files the medium marks hidden are listed rather than filtered, so a sparable
disc shows its `Non-Allocatable Space` placeholder alongside real files.

**Not supported:** sessions other than the first — the volume recognition
sequence is read from the start of the medium, so a multi-session disc is read
as its first session. Named streams and extended attributes are not exposed.

#### Xbox DVD File System — `xdvdfs`

> Origin: FsRover · Label: no · UUID: no · Timestamps: volume only · Symlinks: none

Names are case-insensitive and use the selected filename encoding.

**Not supported:** Xbox security/encryption layers, raw optical-sector decoding,
or layouts whose XDVDFS partition begins at a non-standard offset.

---

### 1.6 Archives, packages and databases

Archives are browsed exactly like a filesystem: open a `.zip`, `.7z`,
`.tar.gz`, `.rpm`, … from any volume with **Mount as disk**, or pass it on the
command line, and its contents appear as a directory tree.

#### 7z — `7z`

> Origin: 7-Zip · Label: no · UUID: no · Timestamps: per-file + volume · Symlinks: flagged

**Solid archives** are supported; seeking backwards inside a solid block re-runs
the chain from its start.

**Coders:** Copy, LZMA, LZMA2, PPMd7, BZip2, Deflate, Zstandard (both the
`0x4015D` id and the 7-Zip-zstd fork's `0x4F71101`), LZ4 (fork id `0x4F71104`,
standard LZ4 frames).

**Filters:** Delta, BCJ (x86), BCJ2, ARM, ARMT, ARM64, PPC, SPARC, IA64,
RISC-V, SWAP2, SWAP4.

Folders are wired up generically from the archive's bonds and pack streams, not
limited to the three fixed topologies of the reference decoder.

**Not supported:** encrypted entries, multi-volume sets, Deflate64.

#### NSIS installers — `nsis`

> Origin: FsRover · Label: no · UUID: no · Timestamps: per-file · Symlinks: none

**Supported streams:** Stored, Deflate, BZip2, LZMA, and Zstandard streams are supported in both solid and
non-solid installers. LZMA streams may also use the optional x86 BCJ filter.

**Not supported:** `WriteUninstaller` patched-stub reconstruction, NSISBI extended layouts, and
members larger than 1 GiB.

#### ARJ — `arj`

> Origin: 7-Zip · Label: no · UUID: no · Timestamps: per-file + volume · Symlinks: none

**Methods:** 0 (stored), 1–3 (LZH with a 26 624-byte dictionary), 4 (ARJ's own
coder). Methods 8 and 9 carry no data.

Names are stored in an OEM code page and use the selected filename encoding.

**Not supported:** garbled (password-protected) entries and entries continued in
another volume.

#### FsArchiver FSA — `fsa`

> Origin: FsRover · Label: yes · UUID: no · Timestamps: per-file + volume · Symlinks: resolved

Reads `FsArCh_002` archives created by FsArchiver, including both `savefs`
filesystem backups and `savedir` flat-file archives. A single backed-up
filesystem is shown directly at the archive root; archives containing several
filesystems use `fs0/`, `fs1/`, ... so that equal paths cannot collide.

Stored, LZO, gzip, bzip2, XZ/LZMA, LZ4 and Zstandard data blocks are supported.

**Not supported:** Blowfish-encrypted archives, split-volume sets, and the old
`FsArCh_001` format.

#### Microsoft Cabinet — `cab`

> Origin: 7-Zip · Label: no · UUID: no · Timestamps: per-file + volume · Symlinks: none

**Methods:** None (stored), MSZIP, LZX with 15- to 21-bit windows, Quantum with
dictionaries up to 21 bits.

Reading tracks the folder's output position and skips forward; a backwards seek
re-decodes the folder from its start. Opening an entry builds the decoder but
decodes nothing, so listing an archive never triggers decompression.

Names carrying the CAB UTF-8 attribute are always decoded as UTF-8; other names
use the selected filename encoding.

**Not supported:** entries that span cabinets, and folders continued from a
previous cabinet. Listing a spanned cabinet still works.

#### Microsoft Installer — `msi`

> Origin: FsRover · Label: no · UUID: no · Timestamps: no · Symlinks: none

Reads `.msi` compound files and presents the files described by the standard
`Directory`, `Component`, `File`, and `Media` tables at their installation
paths.

The directory tree reflects the package's target layout, not the internal CFB
streams. Directories that contain no files are therefore not shown.

**Not supported:** external cabinets, uncompressed loose source files,
multi-cabinet-spanning payloads, patches (`.msp`), transforms (`.mst`), and
other compound-file classes. Only the Windows Installer database CLSID is
accepted.

#### cpio — `cpiofs`, `cpiofs_be`, `newc`, `odc`

> Origin: GRUB · Label: no · UUID: no · Timestamps: per-file · Symlinks: resolved

Four cpio variants, one driver each:

| Driver | Variant |
| --- | --- |
| `cpiofs` | old binary format |
| `cpiofs_be` | old binary format, big-endian |
| `newc` | SVR4 "new ASCII" format |
| `odc` | POSIX "old character" format |

#### Debian package — `deb`

> Origin: FsRover · Label: package name · UUID: no · Timestamps: per-file + volume · Symlinks: resolved

Handles `.deb` and `.udeb`. A deb is an `!<arch>` (ar) archive whose first
member is `debian-binary`.
Both the control and data tarballs are expanded in place, so a package browses as:

```
/debian-binary
/control/...    maintainer scripts, md5sums, conffiles, ...
/data/...       the files the package installs
```

The volume label comes from the `Package` field of `control/control`.

**Payload compression:** whatever the [compression filters](#31-compression-filters)
detect by magic — gzip, xz, Zstandard, LZO, LZ4, bzip2 — or none.

#### LHA / LZH — `lzh`

> Origin: 7-Zip · Label: no · UUID: no · Timestamps: per-file + volume · Symlinks: none

**Methods:** `-lhd-` (directory), `-lh0-` and `-lz4-` (stored), `-lh4-` through
`-lh7-` (4 KiB – 64 KiB dictionaries).

Names are stored in an OEM code page and use the selected filename encoding.

**Not supported:** `-lh1-`, `-lh2-`, `-lh3-`, `-lzs-`, `-lz5-`.

#### RAR — `rar`

> Origin: 7-Zip · Label: `RAR` / `RAR5` · UUID: no · Timestamps: per-file + volume · Symlinks: flagged

Covers all five generations of the format:

| Generation | Coders |
| --- | --- |
| RAR 1.5 | ShortLZ / LongLZ with adaptive Huffman tables |
| RAR 2.0 | LZ plus the 4-channel multimedia audio filter |
| RAR 2.9 / 3.x | LZ, PPMd variant H, and the RAR virtual machine |
| RAR5 | sliding window with Delta / E8 / E8E9 / ARM filters |
| RAR7 | as RAR5, with the 80-slot distance tables |

For RAR3, the six **standard** VM filters are implemented — E8, E8E9, Itanium,
RGB, Audio, Delta — identified by code CRC. The general VM interpreter is not
implemented.

RAR4 names in the compressed UTF-16 encoding, and UTF-8 names marked as Unicode,
keep their format-defined decoding. Legacy OEM fallback names use the selected
filename encoding. `\` is normalised to `/` after decoding.

**Not supported:** encrypted archives, multi-volume sets,
entries of unknown size or unknown method.

#### RPM package — `rpm`

> Origin: FsRover · Label: `name-version-release.arch` · UUID: no · Timestamps: per-file + volume · Symlinks: resolved

Handles `.rpm` and `.srpm`. The payload cpio is expanded in place,
so a package browses straight as the file tree it installs (`/usr/bin/…`, `/etc/…`).

Only the few header tags that name the package are read, so the frequently large
rest of the header costs nothing.

**Payload compression:** gzip, xz, Zstandard, LZO, LZ4, or none. A plain-LZMA
payload is not decoded.

#### tar — `tarfs`

> Origin: GRUB · Label: no · UUID: no · Timestamps: per-file · Symlinks: resolved

Covers the v7 (magic-less), ustar, GNU and pax variants, including GNU `L` / `K`
long-name records, pax `path=` records, and base-256 numeric fields. Numeric
fields with leading spaces, as old tars wrote them, are accepted, and a
typeflag of `\0` is treated as a regular file (or a directory when the name ends
in `/`).

#### Proxmox Virtual Machine Archive — `vma`

> Origin: FsRover · Label: no · UUID: yes · Timestamps: volume · Symlinks: none

Reads version 1 Proxmox VMA backup archives. Configuration blobs keep their
stored names at the archive root. Disk streams use the reference extractor's
`disk-<device>.raw` names, and a saved VM state is exposed as `vmstate.bin`.

Compressed `vma.zst`, `vma.lzo` or `vma.gz` streams must be decompressed
to a seekable `.vma` file first.

#### Apple XAR / macOS installer package — `xar`

> Origin: FsRover · Label: no · UUID: no · Timestamps: per-file + volume · Symlinks: flagged

Handles `.xar`, `.pkg` and `.xip`. The table of contents itself is browsable as `/[TOC].xml`.

**Encodings:** `application/octet-stream` (stored), `application/x-gzip`
(a bare zlib stream), `application/x-bzip2`, `application/x-xz`.

Names that would change the shape of the tree are rewritten: a `/` inside a name
becomes `_`, and an empty, `.` or `..` name becomes `[index]`, as 7-Zip
does. Extended attribute forks (`<ea>`), checksums, and the archive signature
are not exposed.

#### Windows Imaging — `wim`

> Origin: FsRover · Label: no · UUID: WIM GUID · Timestamps: per-file · Symlinks: resolved

The root mirrors 7-Zip's presentation of a WIM archive: one directory per image
(`1`, `2`, …) plus the raw XML metadata blob exposed as `[1].xml`.

**Chunk compression:** XPRESS, LZX.

**Not supported:** solid / LZMS resources (ESD files).

#### ZIP — `zip`

> Origin: FsRover · Label: first entry name · UUID: no · Timestamps: per-file + volume · Symlinks: none

ZIP and ZIP64, through miniz.

Names carrying ZIP's UTF-8 flag are always decoded as UTF-8. Other names use
the source encoding selected under **Settings → File name encoding**.

**Methods that can be read:** stored, Deflate.

**Not supported:** Deflate64, bzip2, LZMA, XZ, Zstandard, PPMd, and **encrypted
entries**. Such entries still appear in the listing but fail on open.

#### SQLite database — `sqlitefs`

> Origin: FsRover · Label: no · UUID: no · Timestamps: none · Symlinks: none

SQLite 3 database files are presented as a read-only virtual tree. The root
contains `tables`, `indexes`, `views` and `triggers`, plus the combined
`schema.sql` and database-header metadata in `database.json`. Each table has
its own `schema.sql` and a `rows` directory. Rowid-table records use
`ROWID.json`; WITHOUT ROWID records use a stable page-and-cell filename.

Record contents are JSON arrays in SQLite's on-disk column order. NULL,
integers, real numbers and text are emitted as JSON values; BLOBs are hex in a
`{"blob":"..."}` object. UTF-8, UTF-16le and UTF-16be databases, b-tree
interior pages and overflow payload chains are supported. The driver reads the
main database file only; uncheckpointed changes that exist solely in a
separate WAL file are not visible.

#### FMOD sound bank — `fmod`

> Origin: FsRover · Label: no · UUID: no · Timestamps: none · Symlinks: none

FMOD Studio banks (`.bank`, RIFF `FEV `) and bare FSB5 sound banks (`.fsb`).
Every subsound appears at the root under its FSB name (or its index when the
bank has no name table):

| Codec | Presented as |
|---|---|
| PCM 8/16/24/32-bit, float | `.wav` — a RIFF header in front of the stored samples |
| Vorbis | `.ogg` — remuxed losslessly into a standard Ogg Vorbis stream |
| MPEG | `.mp3` for single-stream mono/stereo Layer III, with FSB padding removed. Other MPEG layouts are exported raw as `.fsb-mpeg`. |
| ADPCM, XMA, AT9, Opus, … | the raw stream, named after the codec (`.ima`, `.xma`, `.at9`, `.opus`, …) |

FSB5 Vorbis stores only a checksum of its setup header; the header itself comes
from a built-in table of the setups FMOD's encoder uses (from vgmstream). A
stream whose setup is not in that table, or whose packet chain is damaged, is
shown raw as `.vorbis` instead. Sizing the `.ogg` files reads every packet
header once when the bank is opened. The `.mp3` size and seek index are also built
from frame headers when the bank is opened.

Names that match ignoring ASCII case get a `_N` suffix. Long names are shortened
at a UTF-8 character boundary so the suffix and extension fit within 255 bytes.
Studio metadata — events, buses, string tables — is not interpreted, so banks
without audio (such as `Master.strings.bank`) show an empty root.

**Not supported:** encrypted banks, big-endian PCM16 (shown raw).

---

### 1.7 Firmware and pseudo-filesystems

#### UEFI firmware image — `uefi`

> Origin: FsRover · Label: no · UUID: no · Timestamps: none · Symlinks: none

Covers UEFI capsules, FFS1/2/3 firmware volumes, and Intel flash descriptor
images.

**Compression:** LZMA and EFI/Tiano LZH sections are decoded.

#### coreboot CBFS — `cbfs`

> Origin: GRUB · Label: no · UUID: no · Timestamps: none · Symlinks: none

**Supported layouts:** legacy, FMAP-partitioned.

**Compression:** none. A stage or payload stored LZMA-compressed is listed and
extracted as the raw compressed component, not as its contents.

#### Hikvision DVR HDD — `hikvision`

> Origin: FsRover · Label: `HIKVISION DVR` · UUID: no · Timestamps: per-recording + volume · Symlinks: none

Hikvision's proprietary DVR disk layout is presented as one synthetic directory
per camera channel (`CH001`, `CH002`, …). Recording names contain their UTC
start/end times together with the physical data-block and HIKBTREE-entry numbers;
an in-progress block is named `RECORDING`. MPEG Program Stream and Annex-B H.264
starts are detected, while unrecognized block contents remain available as `.bin`.

#### proc filesystem — `procfs`

> Origin: GRUB · Label: no · UUID: no · Timestamps: none · Symlinks: none

A synthetic, read-only diagnostics device that appears in the tree as `(proc)`.
It exposes:

- `luks_script` — the master keys of unlocked LUKS volumes, in hex;
- `fve_keys` — the credential used for each unlocked BitLocker volume;
- `version` — the FsRover and GRUB versions, target architecture, platform and compiler;
- `devices` — registered disk providers, volume/RAID handlers, crypto handlers and I/O filters;
- `partitions` — current devices and partitions with start LBA, sector count and sector size;
- `mounts` — devices whose filesystems can currently be probed, and the selected filesystem driver;
- `diskstats` — per-device logical read calls, successfully read bytes, cache hits/misses and backend I/O errors;
- `errors` — the last 32 GRUB errors reported to a GUI or CLI caller, oldest first.

#### UEFI variables — `efivarfs`

> Origin: FsRover · Label: no · UUID: no · Timestamps: none · Symlinks: none

The UEFI variables of the machine FsRover runs on, shown as the read-only
pseudo-device `(efivars)` once **File ▸ UEFI Variables (efivars)** is checked or
the program was started with `--efivars`. The layout follows Linux efivarfs:
one flat directory with one file per variable, named
`Name-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` after the variable and its vendor
GUID (`BootOrder-8be4df61-93ca-11d2-aa0d-00e098032b8c`). Each file holds the
4-byte little-endian attribute mask followed by the value, so extracted files
can be compared with, or fed to, Linux tools such as `efivar`.

**Off by default, and never remembered.** Listing the variables makes the
Windows kernel run the firmware's own variable services, and a faulty firmware
can hang or crash the system there; nothing in user mode can prevent that. So
the device exists only after an explicit request, the menu item asks for
confirmation every time, and the choice lasts for the current session only: if
a firmware does hang, the next start does not walk back into it.

**Requirements:** a UEFI boot and an elevated token (the variables are read
with `SeSystemEnvironmentPrivilege`). Unelevated, checking the menu item offers
to restart as administrator with `--efivars`.

**Snapshot.** All variables are read in one call when the device is first
listed after a refresh; listings, sizes and file contents come from that
snapshot until the next **Refresh**. Only variables the firmware exposes at
runtime are visible (boot-service-only variables are not, as on Linux).
Variables whose names contain `/` cannot be file names and are not shown.

**Never written.** There is no write path at all.

---

## 2. Partition tables

| Driver | Partition table |
| --- | --- |
| `msdos` | DOS / Windows MBR |
| `gpt` | GUID Partition Table |
| `apple` | Apple Partition Map |
| `bsd` | FreeBSD disklabel |
| `openbsd` | OpenBSD disklabel |
| `netbsd` | NetBSD disklabel |
| `dfly` | DragonFly BSD disklabel64 |
| `acorn` | Acorn / ADFS, with the Linux partition map in the ADFS boot block |
| `amiga` | Amiga Rigid Disk Block |
| `dvh` | SGI disk volume header |
| `plan` | Plan 9 partition table |
| `sun` | Sun disk label (SPARC) |
| `sunpc` | Sun x86 disk label |
| `unixware` | SCO UnixWare slices |
| `xenix` | SCO Xenix 2.2+ divisions |

**Numbering.** `msdos` gives its four primary slots the numbers 1–4, empty and
extended slots included, and numbers logical drives from 5, as Windows does.
The other drivers number the on-disk entry, so a gap in the table leaves a gap
in the names.

**Nesting.** Two labels are read from inside another partition:

- `bsd` reads a FreeBSD label at sector 1 of a whole disk, or of an MBR
  partition of type `0xA5`, with its offsets rebased to that partition.
  `openbsd` and `netbsd` scan MBR partitions of type `0xA6` and `0xA9`; the
  labels they find describe the whole disk.
- `unixware` reads a disk label at sector 29 of an MBR partition of type
  `0x63`, and `xenix` a divvy table at sector 42 of a primary partition of
  type `0x02`. Divisions are relative to the enclosing partition and the entry
  covering the enclosure itself is not listed. A Xenix image whose bad-track
  table requires remapping, or whose CHS geometry does not match the outer
  partition, is refused.

**GPT.** The protective MBR of a GPT disk is recognised as such and never
shown as one large MBR partition.

---

## 3. I/O filters

An I/O filter transforms a file on its way in. Three groups are registered:
compression filters, virtual-disk filters and backup-archive filters.

### 3.1 Compression filters

These are applied when you open an image with **Open Image (decompress)…** or
`--file-dec`, or with **Mount as disk (decompress)**, and automatically to
nested streams such as a package payload.

Three of these formats — bzip2, Brotli and LZMA-alone — store no uncompressed
length, so the file size stays unknown until the stream has been decoded to its
end, and seeking backwards restarts the decoder at offset 0.

#### gzip — `gzio`

> Origin: GRUB · Detection: magic

RFC 1952. Concatenated streams (`cat a.gz b.gz`) read as one continuous file.

#### XZ — `xzio`

> Origin: GRUB · Detection: magic

#### lzop — `lzopio`

> Origin: GRUB · Detection: magic

#### LZ4 frame — `lz4io`

> Origin: FsRover · Detection: magic

Independent and linked blocks, optional content-size field, block and content
checksums, and uncompressed blocks are all handled.

**Not supported:** frames referencing an external dictionary id — there is no
dictionary source to satisfy them.

#### Zstandard — `zstdio`

> Origin: GRUB · Detection: magic

#### bzip2 — `bz2io`

> Origin: FsRover · Detection: magic

Detection reads the `BZh` signature plus the block-size digit and the block or
end-of-stream magic that follows it; four bytes alone are too weak to probe
every file open with.

Concatenated streams (`bzip2 -c a b`, pbzip2) read as one continuous file;
trailing bytes that do not start a further stream end the file.

#### Brotli — `brio`

> Origin: FsRover · Detection: **`.br` suffix**

Brotli (RFC 7932) is a bare bit stream — no magic, no container, no stored
length. A stream opens with the window-size bits, so almost any byte string is a
syntactically plausible start and content sniffing alone cannot decide. A filter
that guessed from content would corrupt unrelated files every few tens of
thousands of opens, so detection is driven by the customary `.br` suffix and the
stream head only has to decode. Rename the file if it does not carry the suffix.

**Not supported:** concatenated streams. Unlike gzip and bzip2 this is not a
defined Brotli usage, so the first stream ends the file.

#### LZMA-alone — `lzmaio`

> Origin: FsRover · Detection: **`.lzma` / `.tlz` suffix**

The container that `lzma`(1) and 7-Zip's `-tlzma` write: a 13-byte header — one
properties byte holding lc/lp/pb, a 32-bit dictionary size and a 64-bit
uncompressed size — followed by the raw LZMA stream. That is a weak signature,
and the range coder behind it decodes almost any bit string without complaining,
so detection is suffix-driven and the header is then validated the way 7-Zip's
`LzmaHandler` does: properties below 9×5×5, stored size below 1<<56, and a
dictionary size out of the set encoders round to.

That last test is the one that earns its keep — a 4 KiB run of zeros, which disk
images and tar padding are full of, otherwise parses as a valid header and
decodes without complaint until it is applied.

When the encoder did not know the size it writes all ones and ends the stream
with an end marker; the size then stays unknown until the stream is fully
decoded.

---

### 3.2 Virtual disk images

These turn a container into a raw disk, which is then partition-scanned and
mounted as if it were a physical drive. They apply whenever an image is opened
as a disk.

**A note on files an image refers to.** A differencing VHD, VHDX, QCOW or VMDK
names its parent, and a VMDK descriptor names its extents, by a path relative to
the image itself.

When the parent or extent cannot be found, the image is not decoded at all and
its raw bytes are shown instead.

#### Microsoft VHD — `vhd`

> Origin: VirtualBox

**Supported:** fixed, dynamic and differencing images, with the parent chain
followed. Differencing support is written for this project; the NkArc original
lacked it.

#### Microsoft VHDX — `vhdx`

> Origin: VirtualBox

**Supported:** fixed, dynamic and differencing images, with the parent chain
followed.

**Not supported:** log replay — an image with an unflushed log is read as of its
last flush.

#### VirtualBox VDI — `vdi`

> Origin: VirtualBox

**Supported:** fixed and dynamic images.

**Not supported:** differencing / UNDO images. The parent is referenced by UUID
through the VirtualBox registry, which is not reachable from the image itself,
so such an image is refused rather than misread.

#### QEMU QCOW — `qcow`

> Origin: VirtualBox

**Supported:** QCOW1, QCOW2 and QCOW3; zlib- and Zstandard-compressed clusters;
backing files (written for this project). Of the QCOW3 incompatible feature bits,
`DIRTY` is let through — this is a read-only reader that never consults
refcounts — as is `COMPRESSION_TYPE` (type 0 deflate, type 1 Zstandard).

**Not supported:** cluster encryption (QCOW1 encryption is likewise refused),
`EXTERNAL_DATA`, `CORRUPT`, and images carrying snapshots.

#### QEMU enhanced disk — `qed`

> Origin: VirtualBox

**Supported:** sparse QED images and backing-file chains whose parent format can
be detected normally. Unallocated clusters read from the parent, or as zero
when there is no parent.

**Not supported:** images marked `NEED_CHECK`, unknown incompatible features,
and `BACKING_FILE_NO_PROBE` images whose parent must be forced to raw rather
than format-probed; L1/L2 tables larger than 32 MiB are also refused to keep
metadata allocations bounded.

#### VMware VMDK — `vmdk`

> Origin: FsRover

**Supported:** `monolithicSparse` (VMDK4 `KDMV` hosted sparse),
`streamOptimized` (footer plus zlib-compressed grains with markers), text
descriptor files with FLAT / VMFS / SPARSE / ZERO extents, and differencing
images via `parentFileNameHint`.

**Not supported:** VMDK3 (`COWD` / `vmfsSparse`), `seSparse`, encrypted images.
`parentCID` validation is skipped, because the parent is only visible here as a
decoded disk and its descriptor text is out of reach.

#### Apple Disk Image — `dmg`

> Origin: VirtualBox

**Supported extents:** raw, zero, ADC (the LZ77 scheme of older images), zlib,
bzip2, and LZFSE (BLKX type `0x80000007`).

**Not supported:** encrypted disk images, and segmented images (`cSegments` > 1).

#### Apple sparse disk images — `sparseimage`

> Origin: FsRover

**Supported:** version-3 `.sparseimage` files.

**Not supported:** `.sparsebundle`, encrypted sparse images.

#### Apple Sparse Image Format — `asif`

> Origin: FsRover, implemented from asif-format and dissect.hypervisor

**Supported:** version-1 ASIF (`shdw`) files.

#### UltraISO ISZ — `isz`

> Origin: FsRover

Implemented from the ISZ File Format Specification 1.00 (EZB Systems, 2006). The
segment and chunk tables are obfuscated with a repeating XOR key that the public
specification omits; that is handled.

**Supported:** single-file images with zero / raw / zlib / bzip2 chunks, with or
without a chunk definition table (no table means raw contiguous data).

**Not supported:** segmented images (`.i01` sibling files) and AES encryption —
the specification does not define the password key derivation, so it cannot be
implemented from it.

#### Expert Witness Compression Format — `ewf`

> Origin: FsRover

Open the first `.E01`, SMART `.s01`, or EWF2 `.Ex01` file. Numbered segment
files beside it are found and joined automatically; each segment header,
number, and set identifier must match.

**Supported:** physical-media EWF version 1 and unencrypted EWF2 version 2.1
images. EWF1 supports raw and RFC1950/zlib chunks. EWF2 supports raw,
RFC1950/zlib, bzip2, and 64-bit pattern-fill chunks; section descriptors,
metadata geometry, chunk tables, and available integrity checks are validated.

**Not supported:** logical evidence `.L01`/`.Lx01`, EWF2 compression method 0,
encrypted EWF2 sections/key records, and AccessData `ADCRYPT` containers.

#### Android sparse image — `sparse`

> Origin: FsRover

Implemented from the AOSP libsparse on-disk format.

**Supported:** raw, fill, don't-care and CRC chunks. Both header sizes are read
from the file and used as strides, so a future revision that grows them still
parses.

#### Parallels HDD — `parallels`

> Origin: FsRover

#### Windows Full Flash Update — `ffu`

> Origin: FsRover

**Supported:** V1 and V2 images. Only the first store is exposed — V1 images
only ever hold one, and it is the main disk of a multi-store V2 image.

**Not supported:** the further stores of a multi-store V2 image.

#### ntfsclone image — `ntfsclone`

> Origin: FsRover

**Supported:** format version 10.0 (the first endianness-safe version) and the
older pre-10.0 layout.

#### Partclone image — `partclone`

> Origin: FsRover

**Supported:** image formats 0001 and little-endian 0002.

**Not supported:** big-endian 0002 images, extended feature sections, XXH128,
and images whose bitmap would exceed 256 MiB.

#### CD/DVD image containers — `cdimage`

> Origin: FsRover / libcdio

A CD image describes the disc as tracks of raw or cooked sectors rather than as
a flat volume. This filter rebuilds the flat 2048-byte-per-sector stream the
iso9660 and udf drivers expect, addressed by absolute disc LSN so that a data
track keeps its on-disc position. Audio tracks and unwritten gaps read back as
zeros.

**Supported containers**, all recognised by extension:

| Extension | Format | Sector data |
|---|---|---|
| `.cue` | CDRWIN cue sheet | one or more sibling `FILE`s |
| `.toc` | cdrdao toc file | sibling `DATAFILE` / `AUDIOFILE`s |
| `.nrg` | Nero Burning ROM | inside the same file |
| `.ccd` | CloneCD | sibling `.img` |
| `.mds` | Alcohol 120% | sibling `.mdf` |
| `.cdr` | raw sector dump | inside the same file |

**Supported sector layouts:** 2048 cooked, 2324 (mode 2 form 2), 2336 (mode 2
without the sync and header), 2352 raw, and 2448 raw with 96 bytes of
interleaved subchannel.

**Track sources.** Multi-`FILE` cue sheets, cdrdao statements with explicit
`#byte-offset`s, `PREGAP` / `POSTGAP` / `SILENCE` / `ZERO` runs, and pregap
sectors stored in the image are all placed at the right disc address.

**Not supported:** sessions other than the first. The iso9660 driver looks for
its volume descriptor at LSN 16, so a disc whose first session is audio — a
CD-Extra — exposes the right address space but does not mount. Mode 2 form 2
sectors are exposed as the first 2048 of their 2324 user bytes, which is what
bin-to-iso converters do; they carry no filesystem of their own. CD-TEXT,
subchannel data and audio track extraction are all ignored.

---

### 3.3 Backup archives

#### Acronis True Image — `tib`, `tibx`

> Origin: FsRover

**`.tib`, sector mode — I/O filter `tib`.** Modern partition images use a 32-byte
volume header (36 on Mac), a block stream, a post-data region, a metadata blob,
the trailer, and a volume footer at EOF−48 that mirrors the header byte-reversed.
A block covers a fixed run of 4 KiB clusters — 128 of them in True Image 2018 and
later — and its 16-byte preamble is a bitmap of which of those clusters were
stored; the rest of the volume was empty and reads back as zeros. Blocks are not
written in volume order, so random access needs the chunk map (one 12-byte record
per block, zigzag-delta coded, byte-transposed and deflated), whose position is
reached through the trailer and the metadata blob.

**`.tib`, file mode — filesystem `tib`.** What the product writes when it backs
up files and folders, or a network share, rather than a block device. Such an
archive wears the sector-mode volume header but closes with a different trailer
magic, so the two never collide. A file is the run of `m` records up to the next
`n` record; each covers 256 KiB, with the chunk's trailing zeros stripped before
deflating and padded back out on read. Names live only in the trailing directory
tree, which carries no pointer into the block stream, so the stream order is
recovered by sorting the non-empty files by the archive offset of their metadata.
That scan is incremental and its results are cached across mounts, so walking a
whole archive costs one pass over it. Reports a label and a UUID; entries carry
no timestamps.

**`.tibx` — I/O filter `tibx`.** True Image 2020 and later, the "archive3"
container: a store of 4 KiB pages, each with an 8-byte envelope and a big-endian
CRC-32C. Bulk content lives in Zstandard-compressed segments indexed by two LSM
trees (LZ4-compressed pages), so reading one byte means a `data_map` lookup, a
`segment_map` lookup and one segment decompression. Both trees are held in
memory after the first open and decompressed segments are cached. **Incremental
slices are supported.** An archive holding **two or more partitions is presented
as the whole source disk**, with each partition at its own offset, so the
partition map and filesystem drivers see the layout the disk really had — for a
GPT source disk the partition table is rebuilt, since the archive only keeps the
protective MBR.

**Not supported (`.tib` sector mode):** True Image 2014–2016 archives, which
spread the chunk map through the block stream as inline records; encrypted
archives; multi-volume archives.

#### DiskGenius — `pmf`, `pmfx`

> Origin: FsRover

All modes share one container: a `VIMG` (partition) or `PMFX` (whole disk)
header, with the backup mode stored as a `u32`. Blocks are deflated, stored
verbatim, or written with the DiskGenius LZ77 codec.

**`.pmf`, sector modes — I/O filter `pmf`.** Presents the partition the image
holds. In *all sectors* mode the stored stream simply is the partition. In *used
sectors* mode it holds only the clusters the source filesystem had in use, in
ascending cluster order, so rebuilding the partition means knowing which those
were — and how the stream says so depends on the source filesystem:

| Source | How the used clusters are identified |
| --- | --- |
| FAT12/16/32 | a `u32` counts the sectors stored verbatim at the front (reserved area plus the first FAT); the FAT is the map, and the further FATs are not stored |
| exFAT | the same verbatim head, covering the boot region and the FAT, then a 13-byte record naming the length of the allocation bitmap that follows; the bitmap is the map |
| NTFS | no verbatim head and no leading count — the map comes from the volume's own metadata |

**`.pmf`, file mode — filesystem `pmf`.** What "backup all files" writes. How the
files are catalogued depends on the volume they came from, and both shapes are
read: a **FAT or exFAT** backup catalogues them by full path, with a deflated
catalog at `0x10400` followed by one 9-byte locator record per entry and then the
per-entry blobs; an **ext4** backup instead keeps the volume's own inodes, one
32-byte record each, with every blob being that inode exactly as ext4 wrote it
followed by the file's content — so the directory tree is whatever the directory
blocks in that content say, starting at inode 2. NTFS backups are read as well,
with the file content taken from the unnamed `$DATA` attribute, resident or not.

**`.pmfx` — I/O filter `pmfx`.** A whole-disk backup, presented as the disk it
holds. A block table at `0x1000` gives one 16-byte entry per block; an all-zero
entry means the block was never written, and reads back as zeros. **All three
backup modes** — all sectors, used sectors and files — are the same container and
are presented the same way, because the *files* mode is still a sector image:
DiskGenius lays the files it saved into a freshly built filesystem and stores the
result.

Volumes in a format this build does not special-case are passed through, so an
unrecognised `.pmf` simply shows up as an ordinary file.

#### Drive Snapshot — `sna`

> Origin: FsRover

A partition image, presented as the volume it holds. The container is a chain
of records — a 4-byte tag, a length, an adler32 and the payload — laid end to
end: a text header, the physical disk geometry with a copy of the MBR/GPT, the
volume record, then the data chunks, and at the very end the chunk index.

The backup is sector-level but filesystem-aware. The volume is cut into 64 KiB
chunks (with an extra cut at the start of the filesystem data area, so the data
area gets its own aligned grid), and only the chunks holding at least one
allocated cluster are stored; unused sectors *inside* a stored chunk are written
as zeros rather than skipped. Chunks are compressed one by one with one of four
encodings — stored, LZSS, Huffman, or Huffman over LZSS — and are **not** written
in volume order, so random access goes through the index. Both codecs are
written for this project from the format notes; there is no library involved.

**Split sets are supported.** The index only lives in the last file, so opening
`x.sna` opens `x.sn1`, `x.sn2` … alongside it, and its entries carry the volume
number in their top byte. **Differential images are supported**: the image names
its base image and the timestamp it was taken against, both of which are checked,
and it stores only the 4 KiB subblocks that changed — the rest comes from the
base, which may itself be differential.

The text header, the volume record, the index and every chunk are checksum
verified, so a damaged image reports an error instead of handing back quietly
wrong bytes. Regions the backup never covered, and the
tail of a volume past the last index entry, read back as zeros — that is what the
format means, not an error, and it is why a restored volume is not byte-identical
to the source in its free space.

**Not supported:** encrypted images. The disk geometry record, and the copy of
the MBR/GPT it carries, are skipped: what you browse is the one volume the image
holds, not the disk it came from, so a backup set covering several partitions
shows up as one image per partition.

#### Norton Ghost — `gho`

> Origin: FsRover

Open the first `.gho` file of a backup set. Split images named
`name00001.ghs`, `name00002.ghs`, … are found beside it and joined
automatically; the `.ghs` files should not be opened individually.

Ghost writes several different payload shapes, all of which are recognised:

- **Sector images** are decoded into the raw partition they contain. Stored,
  Fast LZ and zlib-compressed block streams are supported.
- **FAT file backups** are presented as a directory tree, with one top-level
  directory per saved partition. Both the current catalogue records and the
  older Ghost layout with `0x19` directory records are accepted. FAT long names
  remain UTF-16; 8.3 fallback names and FAT volume labels use the selected
  filename encoding.
- **Filesystem-aware EXT2/EXT3 backups** expose the saved inode/path catalogue
  with Unix case-sensitive names, symbolic links, hard links and sparse files.
  Scanning continues across successive EXT partitions, swap descriptors and FAT
  catalogues, preserving the numbered partition directories. A swap descriptor
  produces an empty directory because Ghost saved no file tree for it. External
  extended attributes (including SELinux labels) are not exported as file data.
- **Filesystem-aware NTFS backups** (GHPR / compression type 10) are rebuilt as
  a sparse NTFS volume from their MFT records, non-resident attribute runlists
  and stored run data. Unstored clusters read as zeros; the regular `ntfs`
  driver then provides directory and file access.

Track-zero data saved outside a partition is exposed as `track0.bin` when it is
present. Password-protected images are not decoded.

#### Lenovo OneKey Recovery — `okr`

> Origin: FsRover

Both `OKR_HEADER_810` (`0x09000810`) and `OKR_HEADER` (`0x09000811`) are supported, including
172/176-byte partition records, stored and raw LZ4 blocks, 32 KiB allocation
bitmap units, and numbered split files.

A single backed partition is presented directly as a volume. Multiple backed
partitions appear through a generated GPT, preserving their source LBAs and
descriptor order. Unbacked partitions are omitted; unused bitmap units read
as zeros. This view does not export the original MBR/GPT, boot code or excluded
partition contents, and is not an exact copy of the original disk.

#### TeraByte Image — `tbi`

> Origin: FsRover

TeraByte Image v3 and v4 `IMG2` `.tbi` full backups are decoded into the
sector image they contain. A backup containing one partition is presented as
that partition. For a backup containing several partitions, FsRover rebuilds a
GPT from the recorded source LBA ranges and partition GUIDs, so every saved
partition appears under the mounted image.

Stored blocks, TB Standard, TB Fast, raw Deflate (both the ZLIB and IPP
compression choices) and Zstandard are supported. Filesystem-aware sparse runs
read back as zeros. Block data is decompressed on demand; the stream is indexed
when the image is opened so random file reads do not require decoding the
backup from the start.

**Not supported:** differential or incremental chains, encrypted backups,
and split image sets.

---

## 4. Disk filters (RAID / LVM)

Disk filters assemble several member disks, or several partitions, into one
logical device, which then appears in the tree as its own entry with the member
devices listed in its properties.

| Driver | Format |
| --- | --- |
| `lp` | Android 10+ dynamic partitions (`super.img`) |
| `lvm` | Linux LVM2 logical volumes |
| `ldm` | Windows Logical Disk Manager (dynamic disks) |
| `spaces` | Microsoft Storage Spaces standalone pools |
| `mdraid09`, `mdraid09_be` | Linux md RAID, superblock format 0.90 (little- and big-endian) |
| `mdraid1x` | Linux md RAID, superblock formats 1.0 / 1.1 / 1.2 |
| `dmraid_nv` | NVIDIA MediaShield (dmraid) fake RAID |
| `raid5rec` | RAID 5 reconstruction from parity |
| `raid6rec` | RAID 6 reconstruction from parity |
| `diskfilter` | The framework itself (always listed) |

**Array levels:** linear, RAID 0, RAID 1, RAID 4, RAID 5, RAID 6, RAID 10. With
`raid5rec` / `raid6rec` present, a degraded RAID 5 or RAID 6 array stays readable
as long as enough members are visible.

**LVM segment types:** linear, striped, mirror, and `raid1` / `raid4` / `raid5` /
`raid6`. Thin provisioning, cache volumes and snapshots are not assembled.

**Microsoft Storage Spaces**

Open the available members of a single snapshot together. Each image may be a
whole disk with one Storage Spaces partition in its primary GPT (512-byte or
4096-byte blocks), or the partition starting at its member header. Avoid
adding the same member twice. Only user virtual disks appear as
`spaces/<pool-guid>/<space-guid>`. Each can contain its own partition table.
Use the device name from the listing, including any partition suffix.

- Fixed allocations require full coverage. A wholly unallocated group of a
  thin virtual disk reads as zero. A missing disk or column record is not a hole.
- Simple stripes need each data column. Two- and three-way mirrors require a
  clean dirty-region table at both locations and matching readable copies.
  Single and dual parity can recover up to one and two missing columns per
  stripe respectively, provided the necessary metadata and update data survive.
- The reader uses the highest committed generation with a valid header.
  It rejects conflicts and never falls back to older records when that
  generation is unreadable. Pool version 29 also requires space metadata
  to identify stale extents. Older pools have fewer checks for returning members.
- Parity is checked before applying pending writes in memory. The reader
  requires one usable write-back cache or journal. It checks live cache
  page CRCs even with a checkpoint, and requires two valid journal controls
  and a non-wrapping active interval. A failed check can hide a volume or
  produce a read error. No changes are written to the pool.
- Only standalone, single parity-group layouts are covered. Storage Spaces
  Direct, tiered user data, dirty mirror recovery, journal wraparound and
  pool repair are unsupported. Limits include 256 members, 64 columns,
  15 data columns for parity, and a 1 MiB maximum interleave. Testing so
  far uses synthetic member metadata and a formatted FAT filesystem.

**Android LP:** the primary and backup geometry/metadata copies are checked with
SHA-256, then each enabled logical partition is exposed as an `lp/...` device.
Multi-extent partitions and both LINEAR and ZERO targets are supported. LP layouts
whose extents refer to an external block device are not assembled; all extents in
a standalone `super.img` must use its first block-device entry.

Open all available members together in FsRover. Physical disks are only
enumerated when the program runs elevated, so assembling an array that spans
physical drives requires **File ▸ Run as Administrator**.

---

## 5. Encrypted volumes

When FsRover recognises an encrypted volume it shows it with a padlock icon and
asks for the passphrase, or a key file, the first time you browse it. A successful unlock creates a `cryptoN` device in the tree, whose
plaintext filesystem is then browsed like any other.

**Two formats cannot be recognised at all**, so they never get a padlock and are
opened from the tree's right-click menu instead:
[VeraCrypt / TrueCrypt](#veracrypt--truecrypt--veracrypt), where everything past
the salt is ciphertext, and [plain dm-crypt](#plain-dm-crypt--plainmount), which
has no header whatsoever. Both take their parameters from a dialog, and neither
can tell a wrong parameter from a wrong passphrase.

### LUKS1 — `luks`

> Origin: GRUB

**Ciphers:** AES-128/192/256, Serpent-128/192/256, Twofish-128/256,
Camellia-128/192/256, CAST5, Blowfish, DES and 3DES.
**Hashes:** SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 (including the SHA-512/224
and SHA-512/256 truncations), RIPEMD-160, Whirlpool, Streebog-256/512, MD5.
**Key derivation:** PBKDF2.

A key file up to 8 MiB may be used instead of a passphrase.

**Modes.** XTS and LRW need a 16-byte block, so they are available for AES,
Serpent, Twofish and Camellia only; the 8-byte-block ciphers — CAST5, Blowfish,
DES, 3DES — can be used in CBC and ECB. In XTS the LUKS key is split in half, so
`--key-size` there is twice the cipher's key size.

### LUKS2 — `luks2`

> Origin: GRUB

**Ciphers and hashes:** the same set as LUKS1 above, including the note on
modes.

**Key derivation:** PBKDF2, Argon2i, Argon2id.

The JSON metadata area and its base64 fields are parsed in full.

### BitLocker — `bitlocker`

> Origin: FsRover

Ported from dislocker, rewritten against the AES and SHA-256 primitives already
in the build.

**Unlocks with:** the user password, or the 48-digit recovery password. The
intermediate key is derived by SHA-256 stretching, then the VMK and the FVEK are
unwrapped with AES-CCM.

**Sector decryption:** AES-XTS-128/256 and AES-CBC-128/256, including the
Elephant diffuser.

Boot-sector relocation, zeroed in-place metadata regions and partially converted
(still unencrypted) areas are handled, as is the BitLocker To Go / exFAT layout.

**Not supported:** Vista-era and EOW volumes — Windows 7 and later only.

### VeraCrypt / TrueCrypt — `veracrypt`

> Origin: FsRover

**Not auto-detected.** Everything past a VeraCrypt volume's 64-byte salt is
ciphertext, with no magic and no plaintext structure to probe for, so the volume
is indistinguishable from unused space until a passphrase has actually decrypted
its header.

**Ciphers:** AES, Serpent, Twofish, Camellia, Kuznyechik, and the ten cascades
of two or three of them (AES-Twofish, AES-Twofish-Serpent, Serpent-AES,
Twofish-Serpent, Kuznyechik-Serpent-Camellia, …). All are 256-bit keys in XTS
mode, which is the only mode VeraCrypt has ever written. A cascade is not a
chained block cipher: each layer is a complete XTS pass with its own key pair.

**Hashes (PRF):** SHA-512, SHA-256, Whirlpool, RIPEMD-160, Streebog.

**Key derivation:** PBKDF2, with VeraCrypt's own iteration counts — 500 000 for
most hashes, 655 331 for RIPEMD-160 — or `15000 + PIM × 1000` when a PIM is
given. Leaving the hash set to **Try all** works, but that is up to five
derivations of half a million iterations each and takes tens of seconds; naming
the right hash is several times faster.

**PIM.** The Personal Iterations Multiplier is not stored anywhere in the
volume, so it has to be entered exactly as it was at creation. Leave the box
empty for volumes made without one.

**Key files:** any number of them. They are folded into the passphrase with
VeraCrypt's CRC-32 pool algorithm — over the first megabyte of each file — before
the key is derived, so the result is the same 64- or 128-byte pool VeraCrypt
itself would build.

**Volume layouts:** normal volumes, hidden volumes, the backup headers in the
last 128 KiB of the host, and the legacy 512-byte header written before
VeraCrypt 1.0b.

**TrueCrypt mode** reads TrueCrypt 6.0 – 7.1a volumes: the `TRUE` magic,
TrueCrypt's much lower iteration counts, and no PIM. Only SHA-512, Whirlpool and
RIPEMD-160 are tried, as TrueCrypt never had the others. Volumes older than
TrueCrypt 6.0 used LRW or CBC mode and cannot be read — VeraCrypt itself dropped
support for them.

**Not supported:** system-encrypted partitions, whose header lives outside the
partition on sector 62 of the whole drive; and GOST89 volumes, which VeraCrypt
has been unable to mount itself since 1.19.

### Plain dm-crypt — `plainmount`

> Origin: GRUB

What `cryptsetup plainOpen` maps: a volume with **no header at all**. Every
parameter — cipher, mode, IV generator, key size, sector size, where the data
starts, how the passphrase becomes the key — lives outside the volume and has to
be supplied. Nothing in the container identifies any of it and nothing can be
checked, so a wrong parameter is not reported as a wrong passphrase: the volume
maps and decrypts to plausible garbage, which normally surfaces as *unknown
filesystem*.

**Cipher.** cryptsetup's `-c` specification, `cipher-mode-iv` —
`aes-xts-plain64`, `aes-cbc-essiv:sha256`, `serpent-xts-plain64`, and so on. The
box lists the common ones but stays editable, because the three parts combine
freely and no fixed list covers them.

| Part | Accepted |
| --- | --- |
| cipher | `aes` — with 128-, 192- or 256-bit keys; `serpent`, `twofish`, `camellia`, `kuznyechik` — 256-bit keys only |
| mode | `xts`, `cbc`, `pcbc`, `lrw`, and `ecb`, which takes no IV part |
| IV | `plain64`, `plain`, `benbi`, `null`, `essiv:HASH` |

**Hash.** How the passphrase becomes the key, cryptsetup's `-h`: `ripemd160` —
cryptsetup's own default — `sha1`, `sha256`, `sha512`, `whirlpool`,
`stribog512`, or **none**. Block *r* of the key is `hash('A' × r ‖ passphrase)`,
and the blocks are concatenated until the key is full; **none** uses the
passphrase itself, zero-padded or truncated to the key size.

**Key size** is the volume key in bits and must be a multiple of 8. XTS splits
the key in half, so 512 bits there is AES-256. **Sector size** is what the mapped
device reports — 512, unless the volume was made with `--sector-size`.

**Offset and IV** are cryptsetup's `--offset` and `--skip`, both counted in
**512-byte sectors** whatever the sector size, and independent of each other.
*Offset* is where the encrypted data starts, so the byte at that offset is what
the mapped device shows at 0; it has to be a whole number of mapped sectors. *IV*
is the sector number the IV counts from. Leave both empty for a volume made
without them — and note that getting either wrong looks exactly like a wrong
passphrase.

**Key file.** Ticking *Use a key file instead* makes the file's bytes the volume
key directly, with no hashing, which is what cryptsetup does for a key file as
opposed to a passphrase. Exactly *key size* bytes are read, starting at *File
offset* — in bytes, cryptsetup's `--keyfile-offset` — so the file must be at
least that long.

### FreeBSD GELI — `geli`

> Origin: GRUB

**Ciphers:** every algorithm id GELI defines that has a name in GRUB's table —
DES (`0x01`), 3DES (`0x02`), Blowfish (`0x03`), CAST5 (`0x04`), AES (`0x0b`) and
Camellia-128 (`0x15`) in CBC, and AES (`0x16`) in XTS.
**Hashes:** SHA-256, SHA-512.
**Key derivation:** PBKDF2, plus the v5+ rekey scheme.

**Not supported:** Skipjack (`0x05`) and the null cipher (`0x10`).

---

## 6. Windows drive mounting

**Mount to drive letter** hands a browsed volume to a user-mode filesystem
driver, so it shows up as an ordinary Windows drive that any program can read.
FsRover selects **WinFsp** by default when available, otherwise **Dokan**. The
**Mount** menu shows the selected backend and lets you choose either available
host.

### Backends

| Backend | Integration | Required permission |
| --- | --- | --- |
| WinFsp | WinFsp-FUSE 2.8 ABI | None |
| Dokan | Dokany API 231 | Current session with a compatible installed driver. Installation requires elevation. |

### Behaviour of a mounted volume

- **Read-only.**
- **Symbolic links** from Linux, macOS and other Unix images depend on the
  backend:
  - **WinFsp** shows them as real Windows symbolic links (`<SYMLINK>` /
    `<SYMLINKD>` in `dir`) with the target stored in the image. Relative targets
    stay relative. An absolute target such as `/usr/lib` names that path on the
    same drive, as it does inside the image, not on the host.
  - **Dokan** cannot present symbolic links, so a link appears as the file or
    directory it points to. Links whose target is missing or that loop are left
    out of listings. A directory link that leads back to a directory on its own
    path (`up -> ..`) is also left out of listings so that recursive tools stop,
    but it can still be opened by name.
  - Either way, paths through directory links resolve. This includes archive
    formats whose own lookup does not follow links (7z, RAR, …). Links whose
    target a driver cannot read (registry link keys, ReFS and WIM reparse
    points) appear as the ordinary entry the driver exposes.
- The volume reports **case-sensitive search**, **case-preserved names** and
  **Unicode on disk**, with a maximum path component length of 255.
- The Windows volume label is the grub device name (`hd0,gpt2`, `loop0`, …) and
  the filesystem name is the driver name (`ntfs`, `squash4`, …).
- Free space is reported as **0**.

### Mounting and unmounting

- **Mount to drive letter** opens a dialog where you pick a free letter
   and optionally tick *Open in
  Explorer after mounting*.
- Mounted drives are listed under the **Mount** menu and in the tray icon's
  context menu; either one unmounts a single drive.
- Closing FsRover while drives are still mounted prompts to unmount them all.
  The tray icon keeps FsRover running, and the mounts alive, when the window is
  minimised.
- Every WinFsp/Dokan request is serviced by the single grub backend thread, so a
  mounted volume stays responsive while you browse in the GUI — but a long
  extraction and heavy I/O on a mounted drive share that thread.

---

## 7. S.M.A.R.T.

The **Diagnostics → SMART** plugin reads the selected physical disk.
The separate **View S.M.A.R.T.** command opens the legacy viewer, which
scans drives on first use. Both commands are available from the context
menu of a whole physical disk (`hd0`, `hd1`, …) when their requirements are met.

### Experimental Diagnostics menu

Standard Windows builds include a separate **Diagnostics → SMART** plugin.
It works without libcdi and starts disabled. In an elevated session, open **Settings →
Plugins**, check SMART and confirm both the plugin and direct disk access.
Both approvals expire when the program closes. The host checks the bundled
package against this build. Image-only sessions and `--no-plugins` disable
this command.

Right-click a whole physical disk in the tree. The host checks its identity
before and after each request. **Refresh** is unavailable while a request
is running. A failed refresh can leave the last successful report and its
timestamp visible. If the device changes, refresh the tree and select it
again. Closing a pending report requests cancellation and waits for the
current call to return.

- **ATA/SATA** shows the drive's SMART return status separately from
  individual attribute thresholds. Blank thresholds are unavailable. The
  **Decoded** column uses the built-in drive database. Some attributes have
  vendor-specific units. Disabled SMART stays disabled.
  On a confirmed rotating disk, check **HDD caution** even if **Drive status**
  says **Passed**. A nonzero low 16-bit count for reallocated (05), pending
  (C5) or offline uncorrectable (C6) sectors raises a separate warning.
  An all-FF first four bytes is ignored. A normalized threshold failure
  keeps its own status. The table uses decimal IDs 5, 197 and 198.
- **NVMe** shows the controller health log, including critical warnings,
  available spare, percentage used and full-width counters. The composite
  temperature and up to eight numbered sensors show raw kelvin and °C.
  Missing sensors are skipped. Warning and critical temperature times are
  in minutes. Thermal management shows transitions and seconds at each
  level. A zero counter alone does not establish feature support.
  Capacity refers to the selected disk. A data unit represents 512,000
  bytes, rounded up. Read and write totals in GiB are rounded to two
  decimals. Percentage used is a wear estimate, not health remaining.
- **SCSI/SAS** shows the supported exception, temperature and error pages.
  Hardware coverage for this path is still pending.

**Estimated life remaining (%)** is an endurance estimate, not a prediction
of time to failure. Check **Life estimate source** for the selected ATA
attribute or NVMe calculation. Values at or below 10% are highlighted.
Unrecognized ATA layouts do not produce an estimate.

In counter tables, **HEX** switches the displayed numeric column without
querying the disk. The bytes column retains protocol order. Exported JSON
includes both numeric columns and may include the drive serial number.
Check it before sharing. USB bridges, RAID and virtual disks are excluded.
SCSI/SAS requires matching device and adapter bus types. If access is
revoked or the selected disk changes, the report closes. A blocked
driver call must return before the plugin can finish closing. FsRover
does not request elevation or launch the legacy viewer on failure.

### Optional SSD Flash ID

Experimental builds can include **SSD Flash ID**. Enable it separately
in **Settings → Plugins** and approve direct access for this session.
Choose **Diagnostics → SSD Flash ID** on a whole physical disk. Only that
command and its own **Refresh** request standard Identify. SMART does
not start it. No vendor commands or fallback scans are used.

Only direct SATA and NVMe SSDs with a verified native driver qualify.
NVMe Identify provides controller clues only. No SATA model and firmware
pair has a confirmed embedded ID layout yet. An unsupported result
means the plugin could not establish a NAND ID.

Diagnostics on the same disk or NVMe controller can return **Device busy**.
The legacy viewer’s first scan conflicts with all direct diagnostics.
After cancelling, wait for the active call to return before retrying.
This coordination applies only within this instance of FsRover.

### Legacy SMART viewer requirements

- **libcdi**, a DLL build of
  [CrystalDiskInfo](https://github.com/hiyohiyo/CrystalDiskInfo), next to
  `FsRover.exe`: `libcdi.dll` (x64), `libcdix86.dll` (x86) or `libcdiaa64.dll`
  (ARM64). Download it from [NWinfo Releases](https://github.com/a1ive/nwinfo/releases).
- **Administrator rights**, as for any raw drive access.

### Legacy SMART viewer notes

- **Refresh** queries the selected drive again. **HEX** shows raw values
  in hexadecimal. The initial scan can take several seconds. Its results
  are cached for this session. The library may try to enable SMART after
  a failed read. Use the plugin for a read-only query of one direct disk.
- ATA, SATA, NVMe and many USB bridges are read, along with Intel VROC, LSI
  MegaRAID and CSMI RAID members. What each attribute means is the vendor's
  business.

---

## 8. Keyboard shortcuts

| Key | Action |
| --- | --- |
| <kbd>Alt</kbd>+<kbd>←</kbd> | Back |
| <kbd>Alt</kbd>+<kbd>→</kbd> | Forward |
| <kbd>Alt</kbd>+<kbd>↑</kbd> | Up one level |
| <kbd>Ctrl</kbd>+<kbd>A</kbd> | Select all |
| <kbd>Ctrl</kbd>+<kbd>F</kbd> | Filter the names in this folder |
| <kbd>Enter</kbd> | Go to the path typed in the address bar |

These are the navigation bindings Explorer uses. The same list is available in
the program under **Help ▸ Keyboard Shortcuts**.

The filter box at the right end of the toolbar narrows the file list to the
current folder's entries whose names contain the typed text, ignoring case;
with `*` or `?` in it the whole name must match the pattern instead
(`*.txt`). Subfolders are not searched. **Extract** with nothing selected
takes exactly the entries shown. In the box, <kbd>Esc</kbd> clears it and
<kbd>Enter</kbd> or <kbd>↓</kbd> moves to the list; opening another folder
clears it.

While the address bar or the filter box has focus it keeps its own editing
keys — including <kbd>Ctrl</kbd>+<kbd>A</kbd>, which selects the text rather
than the file list.
Standard Windows conventions apply everywhere else: <kbd>F10</kbd> or
<kbd>Alt</kbd> opens the menu bar, the mnemonics shown in the menus
(<kbd>Alt</kbd>+<kbd>F</kbd> for **File**, and so on) work as usual, the
context-menu key opens the right-click menu for the current selection, and
<kbd>Esc</kbd> closes the viewer and property dialogs.

### Font Viewer

Right-click a TTF, OTF, TTC or OTC file in an image or archive.

- On Windows, enable **Font** under **Settings → Plugins** for this session.
  Choose **Open with → Font Viewer** and confirm the preview.
- On Linux x64, choose **Preview… → Font Viewer** in GtkRover. If the file
  has a different extension or none, choosing **Preview…** checks its first
  four bytes for a supported font signature. The menu can therefore be
  enabled for other files too. Selecting the bundled plugin authorizes this
  preview. Close the preview before detaching its image. The menu requires
  a build with the Font plugin.

You can also open files in nested images backed by
an image file. Physical and decrypted devices are excluded. This viewer
works without WebView2 and does not install fonts.

The first pages show one specimen per face. The remaining pages show
128 glyphs each, ordered by glyph ID (G). A U+ label gives the first
mapped Unicode character when available. Missing characters are skipped.
Symbol fonts can show glyphs without Unicode labels. Samples use the font's
own outlines without complex shaping, system fallback or color layers.
Variable fonts use their default instance. Some names outside the built-in
label alphabet appear as question marks.

Use Page Up, Page Down, Home and End, or enter a page number and press
Enter. Drag to pan, scroll with the wheel and hold Ctrl while scrolling to
zoom. Fit the page or its width, or choose 100% for the display DPI.
**Copy** or Ctrl+C copies the entire page at the current resolution to
the system clipboard. Zoom out if the 32 MiB image limit disables copying.

The restricted parser reads the whole file into memory. The limits are
128 MiB per file and 64 faces per collection. All faces must have scalable
outlines. WOFF, WOFF2 and bitmap-only fonts are unsupported.

### Web Viewer plugins

The Windows GUI supports the frozen plugin ABI 1.2. Web Viewer packages
require ABI 1.1 or later.
The x64 build includes **PDF** in `plugins\pdf`. Enable it for this session
under **Settings → Plugins**. Right-click one file in an image or archive,
choose **Open with → PDF Viewer** and confirm it is trusted and non-sensitive.
Use the reader toolbar to change pages, zoom, rotate or search. You can
select text on pages with a text layer. For password-protected documents,
enter the password in the reader. Press Esc or close the window to finish.

PDF preview requires a file of known length up to 16 MiB, starting with
a PDF version header. The reader may load the whole file before displaying
the first page. Complex pages can use much more memory than their file size.
For larger files, use **View hex** or extract the file manually.

All Windows builds include **EPUB** in `plugins\epub`. Enable it in
**Settings → Plugins**, then right-click a trusted, non-sensitive book and
choose **Open with → EPUB Viewer**. Pick a chapter from the generated
contents list. Scroll to read, follow a link in the text, or use **Previous**,
**Contents** and **Next** at the top and bottom of each chapter.

The list follows the book’s spine, including auxiliary pages such as the
cover. It uses chapter labels from EPUB 3 navigation when available and
file names otherwise. Static XHTML, CSS, common raster images and embedded
fonts are supported. Some formatting and interactive content may be omitted.
Scripts, remote resources, DRM, obfuscated fonts and ZIP64 are unsupported.
The plugin reads the archive directly and keeps a bounded in-memory cache.

Books are limited to 256 MiB on input, 4,095 ZIP entries and 128 MiB of
declared uncompressed data. Each entry is limited to 16 MiB and a 200:1
expansion ratio. Chapters are limited to 4 MiB of source XHTML. Repeated
navigation after cache eviction can reach the 256 MiB session decoding
limit. Reopen the book to start a new session.

The host requires a compatible Microsoft Edge WebView2 Evergreen Runtime.
FsRover does not install it. If the Runtime is missing, each Web Viewer entry
is disabled. Web preview is unavailable with `--no-plugins` or on physical
and decrypted devices. When running as administrator, only the bundled
viewers verified against this build are eligible. Prefer an ordinary
session for reading documents. System preview remains disabled when
running as administrator.

The host serves read-only resources from the image. It disables scripts,
downloads, external navigation and permission requests. Each preview uses
a separate InPrivate browser profile. The host attempts cleanup after
browser exit and retries stale profiles on subsequent previews. Browser
data may persist on disk. Native providers run with your account's access.

### System preview

1. Run FsRover without elevation from a fixed local drive outside the
   temporary folder. In **Settings → Plugins** check **Enable system preview
   for this session**. This works without any Rover plugin DLLs. It starts
   off each time and is unavailable with `--no-plugins`.
2. Right-click one file in an image or archive and choose **System preview**.
   Check the selected handler, class ID, registered program and publisher
   before confirming. The publisher check uses locally available signature
   information. For RTF, select **Windows RTF Previewer** from the list if
   Word is the default. This leaves your Windows file associations unchanged.
3. If the handler accepts only a file path, **Preview via mounted drive**
   becomes available when FsRover can verify the file on a read-only drive
   mounted by this instance. Check the backend and drive letter before
   approving. This exposes the mounted namespace to the handler, including
   other files on that drive. Cancel if you want to share only a stream.
4. Close the preview window to return to the list. You can also cancel from
   the handler dialog. If a handler stops responding, FsRover revokes the
   stream. A blocked system process may take longer to close.

Use only trusted handlers and non-sensitive documents. A Windows handler
runs out of process and may cache data or use the network. Physical disks
and decrypted volumes are excluded. FsRover checks the machine registration
and rejects per-user class overrides.

FsRover tries a read-only stream first. It never switches to a path after a
stream error. For some Office and PDF handlers, you may first need to
right-click the image or partition in the tree and choose **Mount to drive
letter**. System preview never mounts a drive, requests elevation or extracts
a temporary copy. Links, ambiguous names, paths of 260 or more characters
and stale mounts are ineligible. If the mapping cannot be verified, use
**View hex**, **View text**, or extract manually.

Unmounting closes the preview and waits for the handler to release the file.
A stalled handler can delay unmounting and exit. After a device removal or
a filename encoding change, remount the volume before using path preview.

### Inspector plugins

In GtkRover, right-click one file, choose **Inspect…**, then select a bundled
handler. The window shows groups, fields and tables. File ranges are byte
offsets and lengths in the selected logical file. Cancel the scan in the
status bar. Changing the selection discards pending results. Start with
`--no-plugins` to disable inspection, plugin previews and diagnostics.

CliRover and LinuxRover accept `--inspect org.fsrover.entropy/file '(img0)/file'`
after the image options. Other file handlers are `org.fsrover.pe/image`,
`org.fsrover.pe/directories`, `org.fsrover.exif/metadata`, `org.fsrover.cert/x509`,
`org.fsrover.cert/pkcs7` and `org.fsrover.cert/authenticode`. Add `--json` for
typed records. Failures return a nonzero exit code and diagnostics on stderr.
Use a shell that passes the path as one argument.

These three frontends load only the requested build-matched package. A device
query also needs an eligible whole disk, administrator or root privileges
and separate approval for the selected package. In GtkRover, choose a plugin
under **Diagnostics…** on that disk to approve one query. Access granted for
browsing does not grant plugin access. Font, Web and Shell previews remain Windows
GUI features.

#### Windows GUI

The Windows GUI can run a native Inspector against one file, including a file
inside a virtual disk or archive. Plugins are disabled by default.
To build a plugin, see the C example and manifest schema 1 in the separate
`FsRover-Plugin-SDK-1.2.zip`. Run without elevation to try local file
plugins. For web previews, see Web Viewer plugins above.

**Entropy Inspector** ships in `plugins\entropy`. To use it, skip to step 2.
Select **Inspect → Entropy Inspector** to scan all logical bytes of the
selected file. For an archive member, this measures its extracted content
without writing it to a temporary file. The dialog shows bytes read and
Shannon entropy in bits per byte. A single repeated byte gives 0, a uniform
distribution over all 256 byte values gives 8, and an empty file shows
**No data**. High entropy alone cannot identify encryption or compression.
A cancelled scan, read failure or size mismatch produces no complete report.

**PE Inspector** ships in `plugins\pe`. Enable it in step 2. **PE Headers and
Sections** shows PE32 or PE32+ header fields and a table of sections. **PE
Data Directories** lists the directory entries, including unused slots.
The certificate address is a file offset. Other addresses are relative
virtual addresses (RVAs). A warning marks an invalid directory address or
a non-printable section name. The plugin reads metadata without executing
the file or following directory addresses.

**Certificate Inspector** ships in `plugins\cert`. Enable it in step 2 and
choose an entry under **Inspect**.

- **X.509 Certificates** reads one DER certificate or multiple PEM certificate
  blocks. Select a certificate to see its subject, issuer, serial number and UTC
  dates. Other groups show public key details, extensions and fingerprints.
  PEM links locate the original text. Other PEM blocks, including keys, are skipped.
- **PKCS#7 and CMS** shows SignedData certificates, signer identifiers and
  timestamps in binary or PEM containers, including detached signatures.
- **PE Authenticode** reads embedded signatures from executable files, drivers
  and EFI applications. It lists nested signatures and timestamp tokens separately.
  A missing embedded table leaves catalog signing unknown.

The report compares dates to the host clock. Issuer matches are suggestions.
Signature values, claimed digests and timestamps are unverified. The inspector
does not use system roots, contact certificate services, import keys or open
PFX files. Files and PE certificate tables are limited to 16 MiB, individual
certificates to 1 MiB. The PE limit applies only to the table.

**EXIF Inspector** ships in `plugins\exif`. Enable it in step 2 and choose
**Inspect → EXIF Inspector**. It reads JPEG APP1, classic TIFF, PNG eXIf and
WebP EXIF. The overview lists available camera and exposure information,
GPS coordinates in decimal degrees and links to the directories. Select
**IFD0**, **Exif**, **GPS** or a thumbnail directory to see individual tags.
**View hex** highlights the original value bytes, including an ASCII
terminator when present. A directory pointer links to the pointer itself.

The inspector keeps fractions and date strings as recorded. **(preview)**
marks values longer than 256 bytes. For these, the report and JSON include
only the first 256 bytes, while the file range covers the whole value.
Private MakerNotes remain binary. Missing metadata and invalid structures
produce different diagnostics. BigTIFF, HEIF and XMP-only metadata are
outside this inspector’s scope. Check for GPS coordinates and device serial
numbers before sharing an exported report.

1. Place a trusted package in `plugins\<package>\` next to `FsRover.exe`.
   Each package has a UTF-8 `plugin.json`, its matching DLL and any private DLL
   dependencies. Use the same architecture as the running application.
2. Restart FsRover and open **Settings → Plugins**. Check the name, ID,
   version and location. Tick **Enabled** or press **Space** on the selected
   row and confirm to enable the plugin for this session. Clear the checkbox
   to disable it. A warning symbol replaces the checkbox when a plugin is
   unavailable. Select that row to see the reason.
3. Right-click a single file and choose **Inspect** and the handler. The
   **Inspect** button in file properties opens the same menu. Opening
   properties alone does not run a plugin. The dialog shows the report or
   an error. **Cancel** requests a stop at the next checkpoint. A blocking
   read may take time.
4. Restart before updating or removing installed DLLs. Use `--no-plugins`
   to skip discovery entirely.

Select a group or table on the left and a row on the right. **Copy selected**
copies that row with tab separators. **Export JSON** saves the complete report
as UTF-8. Ranges show a decimal file offset and byte count. Use **View hex**
or double-click a range to highlight those bytes in the selected file. The
title gives the hexadecimal start and exclusive end plus the byte count.
A section links to its raw data. A directory links to its 8-byte header entry.
Empty ranges and files of unknown length have no active links. Removing a
source invalidates open reports and their linked hex views.

**Trust the entire package before enabling it.** Start FsRover from a fixed
local drive outside the temporary folder. Each inspection, Web Viewer or Font Viewer
session runs its parser in a separate Windows AppContainer without network
capabilities. FsRover stages copies of the approved plugin DLLs for this
session and supplies file bytes through a read-only stream. Windows may
allow access to shared system files and the container's own storage.
WebView2 maintains its own browser data. Only preview trusted, non-sensitive
files. Device diagnostics still run with your account's privileges.

FsRover ends the session after 10 seconds without a complete parser message
or 15 minutes in a single call. Both timers pause while the host reads the
source. You can cancel during a read, though a pending disk read must finish.
A session can request up to 1 TiB of source data and send up to 8 million
messages to the host. Exceeding either limit discards the report.

If isolation setup or module loading fails, check the diagnostic for the
failing operation and system error. You can continue browsing and retry.
No plugin is needed for the built-in viewers.

**Running as administrator** still requires you to enable each plugin for
the session. Eligible packages are the bundled Entropy, PE, EXIF and Certificate
Inspectors, EPUB Viewer, Font Viewer, SMART and, on x64, PDF Viewer. SMART also
requires a separate approval for direct disk access.
FsRover checks the SHA-256 hashes of `plugin.json` and the DLL against
values built into this copy of `FsRover.exe`. Keep the original package
directory names and do not add private DLLs. If verification fails, restore
the complete package from the same release and restart FsRover. Run without
elevation to use a trusted third-party plugin.

---

## 9. Command line

```
FsRover.exe [options]
```

| Option | Argument | Effect |
| --- | --- | --- |
| `-m`, `--minimize` | — | Start minimized to the notification area. The main window is never shown, so no taskbar button appears and disappears. |
| `-f`, `--file=FILE` | path | Mount `FILE` as a virtual disk at startup. |
| `-d`, `--file-dec=FILE` | path | The same, but run the compression filters over the image first (a `.img.gz`, `.iso.xz`, …). |
| `-n`, `--no-times` | — | Start with **Settings → Preserve Timestamps** turned off. |
| `-c`, `--fs-encoding=ENCODING` | name | Select the byte-oriented file name encoding: `UTF-8`, `GBK`, `Big5`, `Shift-JIS`, or `EUC-KR`. |
| `--no-plugins` | — | Skip plugin discovery and system preview. Built-in viewers remain available. |
| `--efivars` | — | Show the [UEFI variables](#uefi-variables--efivarfs) as `(efivars)` from the start, without the confirmation the menu item asks for. Needs an elevated token. Long form only. |
| `-h`, `--help` | — | Show the usage box and exit. |

### Syntax

- Long options accept both `--file=PATH` and `--file PATH`; short options accept
  both `-fPATH` and `-f PATH`.
- `-f` and `-d` may be repeated and mixed; every image is mounted in the order
  given, with decompression applied only to the corresponding `-d` argument.
- Encoding names are case-insensitive. If `--fs-encoding` is repeated, the last
  value sets the initial selection under **Settings → File name encoding**.
- Option names are matched **case-insensitively**, and the Windows-style
  `/file=PATH` / `/m` spelling is accepted alongside `--file=PATH` / `-m`.
- `--` ends option parsing.

### Notes

- `FILE` is resolved against the current directory at startup, so relative paths
  work and the fully-qualified path is what the disk properties show.
- **`-f` and `-d` suppress physical disk enumeration entirely.** Browsing a file
  of your own needs no privileges, and physical drives are the only thing that
  does, so a session started this way never touches `\\.\PhysicalDrive*` — you
  see only the image you asked for, plus the `(proc)` pseudo-device.
- Anything the [I/O filters](#3-io-filters) or the archive and filesystem drivers
  recognise can be given to `-f`: a raw image, a VHD / VHDX / VDI / QCOW / VMDK /
  DMG container, a backup archive, or a plain `.zip` / `.tar` / `.7z` / `.rpm`.
- `-d` differs from `-f` only in that the *outer* stream is decompressed first.
  It is the command-line equivalent of **File ▸ Open Image (decompress)…** and of
  the **Mount as disk (decompress)** context-menu item.

### Examples

```bat
FsRover.exe --file "D:\images\rootfs.img"
FsRover.exe -d D:\images\sdcard.img.xz
FsRover.exe -f C:\downloads\package.rpm
FsRover.exe -c Shift-JIS --no-times -f D:\images\legacy.iso
FsRover.exe --minimize
```
