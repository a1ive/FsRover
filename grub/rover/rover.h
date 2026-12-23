/*
 *  Rover -- Filesystem browser for Windows
 *  Copyright (C) 2026  A1ive
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

/*
 * Public entry points of grub.lib -- the VFS boundary shared by the
 * GUI backend thread and (later) the dokan driver.  Everything here
 * must be called from a single thread: grub keeps global state
 * (grub_errno, device lists, disk cache).
 *
 * This header deliberately avoids grub headers so that C++ callers
 * do not inherit grub's compilation environment.  All strings are
 * UTF-8; paths look like "(hd0,gpt2)/dir/file".  Functions returning
 * int return 0 on success and a grub_err_t value on failure; the
 * matching message is available from rover_last_error().
 */

#ifndef ROVER_H
#define ROVER_H	1

#ifdef __cplusplus
extern "C" {
#endif

/* Sizes that could not be determined (mirrors GRUB_FILE_SIZE_UNKNOWN
   and GRUB_DISK_SIZE_UNKNOWN).  */
#define ROVER_SIZE_UNKNOWN	0xffffffffffffffffULL

/* Leave the platform raw-disk backend unregistered when only host images are
   needed, avoiding Windows elevation prompts or Linux device permissions. */
#define ROVER_INIT_NO_HOSTDISK	0x1
#define ROVER_INIT_NO_WINDISK	ROVER_INIT_NO_HOSTDISK

/* Byte-oriented filesystem name encodings.  Unicode-native names are not
   affected.  Values are Windows code-page identifiers. */
#define ROVER_FS_ENCODING_UTF8	65001U
#define ROVER_FS_ENCODING_GBK	936U
#define ROVER_FS_ENCODING_BIG5	950U
#define ROVER_FS_ENCODING_SHIFT_JIS	932U
#define ROVER_FS_ENCODING_EUC_KR	51949U

/* Register all built-in grub modules.  Call once before anything else.
   FLAGS is a combination of the ROVER_INIT_* bits above, or 0.

   Threading: the calling thread becomes the owner.  Until rover_fini()
   every rover_* function must be called on that thread, and functions
   that do I/O or add/remove devices must not be called from inside a
   callback Rover is running (dir/disk/map/lost/progress/support hooks,
   the host open hook).  Lookups such as rover_last_error() and the
   *_get_path() functions are allowed there.  A violation is a program
   bug and aborts the process with a diagnostic.  Hook setters may be
   called from any thread before rover_init().  */
void rover_init (int flags);

/* Unregister all modules and release grub state, then release the
   owner thread.  */
void rover_fini (void);

/* Set the source encoding used for byte-oriented filesystem names.  Call on
   the same thread as every other rover function. */
int rover_set_fs_char_encoding (unsigned int encoding);

/* Message for the most recent failure, or NULL if the last call
   succeeded.  Valid until the next rover/grub call.  */
const char *rover_last_error (void);

/* Host errno for the current GRUB error (0 on success).  Read before any
   other rover call; this does not clear or change the original error. */
int rover_last_errno (void);

/*
 * Disk/volume enumeration.  The callback receives every grub device:
 * whole disks ("hd0"), partitions ("hd0,gpt2"), and volume-manager
 * volumes ("lvm/vg-root", "ldm/...", "md/...").  Pointers in the info
 * struct are only valid during the callback.
 */

/* Driver class of a device, condensed from grub_disk_dev_id (this
   header deliberately avoids grub headers).  Unlisted drivers report
   ROVER_DEV_OTHER.  */
#define ROVER_DEV_OTHER	0
#define ROVER_DEV_WINDISK	1	/* physical disk/volume (windisk) */
#define ROVER_DEV_LOOPBACK	2	/* loopdisk image mount */
#define ROVER_DEV_DISKFILTER	3	/* volume manager or RAID device */
#define ROVER_DEV_CRYPTODISK	4	/* unlocked crypto volume */
#define ROVER_DEV_PROCFS	5	/* (proc) pseudo-device */
#define ROVER_DEV_WINFILE	6	/* winfile host image mount */
#define ROVER_DEV_POSIXFILE	ROVER_DEV_WINFILE
#define ROVER_DEV_LOST	7	/* lostdisk window of a lost partition */

/* Identity from the opened host disk, never inferred from an hdN index.
   Linux only. A zero sequence means no verified block locator. */
struct rover_block_id
{
	unsigned long long number, sequence;
};

struct rover_disk_info
{
	const char *name;	/* grub device name, without parens */
	int is_partition;
	int dev_id;	/* ROVER_DEV_* driver class */
	unsigned long long size;	/* bytes, ROVER_SIZE_UNKNOWN if unknown */
	const char *fs;	/* filesystem name, NULL if unrecognized */
	const char *label;	/* filesystem label, NULL if none */
	const char *fs_uuid;	/* filesystem UUID, NULL if none */
	/* Geometry.  start_lba is the partition's first sector on its parent
	   disk in sector_size units (0 for whole disks and synthetic devices);
	   sector_size is the disk's logical sector size in bytes (0 if the
	   device has no backing disk).  start_lba * sector_size is the byte
	   offset of the partition.  */
	unsigned long long start_lba;
	unsigned int sector_size;
	/* Parentage, all valid only during the callback and all NULL unless
	   the device is of the matching class: parent_file is a loopback's
	   backing file (grub path); parent_device is the source device an
	   unlocked cryptodisk decrypts, or the device a lost partition
	   window reads from (start_lba is then its first sector there);
	   parents is a diskfilter volume's member devices, one per line
	   ('\n'-separated).  */
	const char *parent_file;
	const char *parent_device;
	const char *parents;
	/* A locked LUKS/LUKS2, BitLocker or GELI container (no readable fs
	   until unlocked).  crypto_type is "luks", "luks2", "bitlocker" or
	   "geli"; crypto_uuid is its UUID.
	   Both pointers are valid only during the callback.  */
	int encrypted;
	const char *crypto_type;
	const char *crypto_uuid;
	struct rover_block_id block;
};

/* Query just one canonical hdN without probing filesystems or other disks. */
int rover_host_disk (const char *name, unsigned long long *size, struct rover_block_id *block);

typedef int (*rover_disk_hook) (const struct rover_disk_info *info, void *data);

/* Returns nonzero if the callback stopped the enumeration.  */
int rover_enum_disks (rover_disk_hook cb, void *data);

/*
 * Directory enumeration.  "." and ".." are filtered out.  Entry sizes
 * are optional: size is valid only when size_set is nonzero.  Pointers are
 * only valid during the callback.
 */

struct rover_dirent
{
	const char *name;
	int is_dir;
	int is_symlink;
	int mtime_set;
	long long mtime;	/* seconds since Unix epoch */
	int size_set;
	unsigned long long size;	/* logical bytes for regular files */
	/* On-disk identity of the entry (inode number, MFT record, start
	   cluster -- whatever the driver uses to tell two objects apart
	   within one volume).  Not every driver reports one: inode_set is
	   0 then and inode is meaningless.  Two entries of the same volume
	   with equal inodes are the same object, which is how a walker
	   tells a hard link or a corrupt directory cycle from a fresh
	   subtree.  */
	int inode_set;
	unsigned long long inode;
};

typedef int (*rover_dir_hook) (const struct rover_dirent *ent, void *data);

int rover_dir_list (const char *path, rover_dir_hook cb, void *data);

/*
 * File access.  Files are opened raw: transparent decompression
 * (gzio/xzio/...) is disabled so extraction copies the stored bytes.
 */

typedef struct rover_file rover_file;

rover_file *rover_file_open (const char *path);	/* NULL on failure */
/* Returns bytes read, 0 at EOF, negative on error.  */
long long rover_file_read (rover_file *f, void *buf, unsigned long long len);
int rover_file_seek (rover_file *f, unsigned long long offset);
unsigned long long rover_file_size (rover_file *f);
int rover_file_slow_seek (rover_file *f);	/* e.g. replaying compressed data */
/* Content and placement are independent flags. DIRECT means byte-for-byte
 * readable at the reported address layer, not at the ultimate host device. */
#define ROVER_MAP_DIRECT 1U
#define ROVER_MAP_ZERO 2U
#define ROVER_MAP_HOLE 4U
#define ROVER_MAP_INLINE 8U
#define ROVER_MAP_COMPRESSED 16U
#define ROVER_MAP_UNWRITTEN 32U
#define ROVER_MAP_UNKNOWN 64U
#define ROVER_MAP_TRANSFORMED 128U
#define ROVER_MAP_SHARED 256U
#define ROVER_MAP_VOLUME 0U
#define ROVER_MAP_FS_LOGICAL 1U

struct rover_map_storage
{
	unsigned long long offset;
	unsigned long long length;
	unsigned int address_space;
};
struct rover_map_extent
{
	unsigned long long logical_offset;
	unsigned long long logical_length;
	/* Offset within the decoded storage object. For DIRECT this is zero;
	 * for encoded objects this survives clipping the queried range. */
	unsigned long long decoded_offset;
	unsigned long long decoded_length;
	unsigned int flags;
	const char *encoding;
	const struct rover_map_storage *storage;
	unsigned int storage_count;
};
/* Optional per-query cancellation poll. No reentrant Rover calls. */
typedef int (*rover_map_cancel_hook) (void *);
/* All borrowed pointers expire when the callback returns. Return 0 to
 * continue, nonzero to stop. No reentrant Rover/GRUB calls are allowed. */
typedef int (*rover_map_hook) (const struct rover_map_extent *, void *);

/* 0 = complete, nonzero = error; STOPPED distinguishes callback stop.
 * Storage addresses are bytes relative to the opened filesystem volume,
 * or explicitly FS_LOGICAL. No recursive host/device resolution. */
/* Volume storage is checked against known partition/device bounds.
 * Unknown device capacity retains the GRUB address ceiling. FS logical
 * addresses are not device offsets. Cancellation returns 0 with stopped=1. */
int rover_file_map_range_ex (rover_file *f, unsigned long long offset,
	unsigned long long length, rover_map_hook hook, void *data,
	rover_map_cancel_hook cancelled, void *cancel_data, int *stopped);
int rover_file_map_range (rover_file *f, unsigned long long offset,
	unsigned long long length, rover_map_hook hook, void *data, int *stopped);
void rover_file_close (rover_file *f);

/*
 * Read progress.  The callback fires from inside rover_file_read()
 * whenever grub reads file data (kern/file.c grub_file_progress_hook),
 * with the bytes delivered so far and the file size.  Pass NULL to
 * disable.  Cancellation is the caller's job: read in chunks and stop
 * between them.
 */

typedef void (*rover_progress_hook) (unsigned long long done, unsigned long long total, void *data);

void rover_set_progress (rover_progress_hook cb, void *data);

/* Metadata for a single path (directory entry match + file size).  */

struct rover_stat
{
	int is_dir;
	int is_symlink;
	int mtime_set;
	long long mtime;	/* seconds since Unix epoch */
	unsigned long long size;	/* 0 for directories */
	int inode_set;	/* see struct rover_dirent */
	unsigned long long inode;
};
typedef struct rover_stat rover_stat_t;

int rover_stat (const char *path, rover_stat_t *st);

/*
 * Target of the symbolic link PATH, as stored on disk; the final component
 * is not followed.  Stores at most SIZE - 1 bytes plus a NUL in BUF and the
 * full target length in *LEN when LEN is not NULL, so LEN >= SIZE means the
 * target was truncated.  Returns 0 or a GRUB error: rover_last_errno() is
 * EINVAL when PATH is not a symbolic link and ENOTSUP when the filesystem
 * cannot read link targets.
 */
int rover_readlink (const char *path, char *buf, unsigned long long size,
	unsigned long long *len);

/* Filesystem name of a device given without parens ("hd0,gpt2" ->
   "ntfs"), NULL if none.  The returned string is static.  */
const char *rover_fs_name (const char *device);

/*
 * Registered feature names, for the GUI's "supported features" list.
 * The callback receives each name in registration order; returning
 * nonzero stops the enumeration (and is passed through).  The lists
 * are fixed once rover_init() has run.
 */

#define ROVER_SUPPORT_FS	0	/* filesystems */
#define ROVER_SUPPORT_PARTMAP	1	/* partition maps */
#define ROVER_SUPPORT_DISKFILTER	2	/* volume managers / RAID */
#define ROVER_SUPPORT_CRYPTODISK	3	/* LUKS/LUKS2/BitLocker/GELI */
#define ROVER_SUPPORT_IOFILTER	4	/* compression + vdisk io filters */

typedef int (*rover_support_hook) (const char *name, void *data);

int rover_enum_support (int category, rover_support_hook cb, void *data);

/*
 * Loopback: expose the file at grub PATH as read-only virtual disk
 * DEVNAME ("loop0"); it then appears in rover_enum_disks and can be
 * browsed like any disk.  Nonzero DECOMPRESS lets the gzip/xz/...
 * io filters decode a compressed image transparently instead of
 * exposing its raw bytes.  Deleting fails while the device is open.
 */
int rover_loopback_add (const char *devname, const char *path, int decompress);
int rover_loopback_del (const char *devname);

/* Backing file (grub path) of loopback device DEVNAME, or NULL if there is
   no such device.  The returned string is owned by the loopback and stays
   valid until the device is deleted.  */
const char *rover_loopback_get_file (const char *devname);

/*
 * Host images: the same thing for a file on the Windows filesystem,
 * which has no grub device to name it by.  PATH is a Windows path in
 * UTF-8 ("C:\\images\\disk.vhd"); the file is opened with the Win32 API
 * and exposed as read-only virtual disk DEVNAME ("img0"), decoded
 * through the same io filters (vhd/vhdx/qcow/... always, gzip/xz/...
 * when DECOMPRESS is nonzero).  Deleting fails while the device is
 * open.  rover_winfile_get_path() returns the Windows path a device was
 * created from, owned by the device and valid until it is deleted.
 */
int rover_winfile_add (const char *devname, const char *path, int decompress);
int rover_winfile_del (const char *devname);
const char *rover_winfile_get_path (const char *devname);

/*
 * Windows: the running machine's UEFI variables as the read-only
 * pseudo-device "(efivars)" (filesystem "efivarfs"), one file per
 * variable laid out like Linux efivarfs: "Name-<vendor guid>", holding
 * the 4-byte attribute mask and then the value.  Off until enabled: the
 * listing runs the firmware's variable services in the kernel, which a
 * broken firmware can hang, so only an explicit user request should
 * turn it on, and only for the session.  Enabling needs an elevated
 * token (SeSystemEnvironmentPrivilege) and a UEFI boot; it returns
 * nonzero with rover_last_error() set otherwise.  The variables are
 * read when the device is first listed and again after every disk
 * enumeration.  rover_fini() disables it.
 */
int rover_efivars_enable (void);
void rover_efivars_disable (void);
int rover_efivars_enabled (void);

/* Linux host-image counterpart of winfile.  PATH is a native UTF-8 POSIX
   path.  These entry points are available in Linux builds. */
int rover_posixfile_add (const char *devname, const char *path, int decompress);
int rover_posixfile_del (const char *devname);
const char *rover_posixfile_get_path (const char *devname);

/* Linux: when opening a host block device (DEVICE is "/dev/sda") fails for
   lack of permission, ask CB for a descriptor instead -- one udisks2 or a
   privileged helper opened for the caller.  CB returns an open read-only
   descriptor, which rover then owns and closes, or -1.  It runs on the
   rover thread and must not call rover.  NULL removes the hook.  */
typedef int (*rover_host_open_hook) (const char *device, void *data);
void rover_set_host_open_hook (rover_host_open_hook cb, void *data);

/*
 * Lost partition search.  A scan walks grub device DEVICE ("hd0",
 * "img0") at the offsets where partitions usually begin, looking for
 * the boot sectors and superblocks of NTFS, FAT12/16/32, exFAT,
 * ext2/3/4, XFS, single-device Btrfs, HFS, HFS+/HFSX, APFS, ReFS, F2FS,
 * UFS/UFS2, JFS, ReiserFS 3.x, ISO9660 and UDF, for their backup boot
 * sectors and superblock copies next to
 * those offsets (with ROVER_LOST_SCAN_EXT_BACKUP also the ext copy of
 * block group 3), and for extended boot records outside the MBR chain.
 * GPT headers GRUB does not use -- the backup, or a primary without a
 * protective MBR -- contribute their entries.  Partitions of DEVICE
 * whose filesystem GRUB reads are skipped; the scan steps over each
 * filesystem it finds, and searches such a range after all when a table
 * entry or another result starts inside it.  Every result is also checked by opening it as
 * a lost partition window with the GRUB drivers; a result found through
 * a backup is opened with its remap in place, so the backup stands in
 * for a damaged primary boot sector or superblock.
 *
 * Offsets and sizes are bytes relative to DEVICE.  All pointers in a
 * result are valid only during the callback.
 */
#define ROVER_LOST_SCAN_EXT_BACKUP	0x1
/* Examine every sector and never step over a filesystem: slower, finds
   what lies at unusual offsets or inside other volumes.  Results come at
   the end of the scan.  EXT_BACKUP is then unnecessary.  */
#define ROVER_LOST_SCAN_DEEP	0x2

#define ROVER_LOST_BACKUP	0x01	/* located by a backup boot sector or superblock */
#define ROVER_LOST_VERIFIED	0x02	/* a GRUB driver reads it; fs/label/fs_uuid are set */
#define ROVER_LOST_EXISTING	0x04	/* starts at a partition entry whose filesystem GRUB does not read */
#define ROVER_LOST_OVERLAP	0x08	/* overlaps a readable partition or an earlier result */
#define ROVER_LOST_TRUNCATED	0x10	/* extends past the end of DEVICE */
#define ROVER_LOST_TABLE	0x20	/* a GPT or extended boot record entry GRUB does not use describes it */

/* LENGTH bytes at TARGET of a lost partition window read from SOURCE
   instead, both offsets relative to the window: a backup boot sector,
   superblock or group descriptor table in place of the primary.  */
struct rover_lost_remap
{
	unsigned long long target;
	unsigned long long source;
	unsigned long long length;
};

#define ROVER_LOST_REMAP_MAX	2

struct rover_lost_part
{
	unsigned long long offset;
	unsigned long long size;	/* as recorded by the filesystem or table entry */
	/* "ntfs", "fat12", "fat16", "fat32", "exfat", "ext2", "ext3", "ext4",
	   "xfs", "btrfs", "hfs", "hfsplus", "hfsx", "apfs", "refs", "f2fs",
	   "ufs", "ufs2", "jfs", "reiserfs", "iso9660", "udf",
	   or "partition" for a table entry with none of these at its start */
	const char *type;
	const char *fs;	/* GRUB driver name, NULL unless VERIFIED */
	const char *label;	/* NULL if none */
	const char *fs_uuid;	/* NULL if none */
	unsigned int flags;	/* ROVER_LOST_* */
	/* Bytes a window can cover: SIZE, or up to the end of DEVICE when
	   TRUNCATED (a multiple of its logical sector size).  */
	unsigned long long window;
	/* How to open a result found through a backup (see rover_lost_add_ex);
	   empty otherwise.  */
	struct rover_lost_remap remap[ROVER_LOST_REMAP_MAX];
	unsigned int remap_count;
};

/* Return nonzero to end the current rover_lost_scan_step() once the
   results found at the same offset are reported; the next step resumes
   after them.  */
typedef int (*rover_lost_hook) (const struct rover_lost_part *part, void *data);

typedef struct rover_lost_scan rover_lost_scan;

/* NULL on failure.  The device stays open until rover_lost_scan_end().  */
rover_lost_scan *rover_lost_scan_begin (const char *device, unsigned int flags);
/* Scan the next BUDGET bytes of the device (0: all of it).  Returns 1 if
   more remains, 0 when the scan is complete, -1 on error (the scan is
   then over; rover_last_error() has the message).  */
int rover_lost_scan_step (rover_lost_scan *scan, unsigned long long budget,
	rover_lost_hook cb, void *data);
/* Bytes of the device covered so far, and the device size.  */
void rover_lost_scan_progress (const rover_lost_scan *scan,
	unsigned long long *done, unsigned long long *total);
void rover_lost_scan_end (rover_lost_scan *scan);

/* Expose OFFSET/SIZE bytes of grub device PARENT as read-only device
   DEVNAME ("lost0").  Both must be multiples of PARENT's logical sector
   size and lie inside it.  PARENT stays open, so it cannot be deleted
   while DEVNAME exists; deleting DEVNAME fails while it is open.  */
int rover_lost_add (const char *devname, const char *parent,
	unsigned long long offset, unsigned long long size);
/* The same, with REMAP_COUNT remaps applied in order on every read.
   Each lies inside the window with a nonzero length.  */
int rover_lost_add_ex (const char *devname, const char *parent,
	unsigned long long offset, unsigned long long size,
	const struct rover_lost_remap *remap, unsigned int remap_count);
int rover_lost_del (const char *devname);
/* Parent device name of DEVNAME, or NULL.  Owned by the device.  */
const char *rover_lost_get_parent (const char *devname);

/*
 * Unlock the LUKS/LUKS2 volume on grub device DEVICE ("hd0,gpt2") using
 * KEY (KEY_LEN bytes: a passphrase as typed, or a keyfile's raw bytes).
 * On success returns 0 and writes the resulting crypto device name
 * ("crypto0") into OUT_DEV (capacity OUT_SIZE), which then shows up in
 * rover_enum_disks and browses like any disk.  A wrong key returns a
 * nonzero grub_err_t (rover_last_error() gives the message).
 */
int rover_crypto_unlock (const char *device,
	const void *key, unsigned long long key_len,
	char *out_dev, unsigned long long out_size);

/*
 * VeraCrypt / TrueCrypt volumes, which are not auto-detected: nothing about
 * such a volume is plaintext, so it can only be recognised by decrypting its
 * header, and the parameters that are not stored in it have to be supplied.
 *
 * PASS is the passphrase as typed; when key files are used the caller folds
 * them into the passphrase first (the 64/128 byte pool of VeraCrypt's key
 * file algorithm) and passes the pool.  PIM is the personal iterations
 * multiplier (0 = the volume's default), PRF one of ROVER_VC_PRF_* with
 * ROVER_VC_PRF_AUTO meaning "try all five", which can take tens of seconds.
 * FLAGS is a combination of ROVER_VC_*.  On success returns 0 and writes the
 * crypto device name ("crypto0") into OUT_DEV; a wrong passphrase (or wrong
 * PIM, or wrong mode) returns nonzero.
 */
#define ROVER_VC_PRF_AUTO	0
#define ROVER_VC_PRF_SHA512	1
#define ROVER_VC_PRF_WHIRLPOOL	2
#define ROVER_VC_PRF_SHA256	3
#define ROVER_VC_PRF_RIPEMD160	4
#define ROVER_VC_PRF_STREEBOG	5

#define ROVER_VC_TRUECRYPT	0x1	/* TrueCrypt volume ('TRUE' magic) */
#define ROVER_VC_HIDDEN		0x2	/* unlock the hidden volume only */
#define ROVER_VC_BACKUP		0x4	/* use the backup headers */

int rover_veracrypt_unlock (const char *device,
	const void *pass, unsigned long long pass_len,
	unsigned int pim, int prf, unsigned int flags,
	char *out_dev, unsigned long long out_size);

/*
 * Plain mode (cryptsetup "plainOpen") volumes, which have no header at all:
 * every parameter comes from the caller and nothing can be verified, so
 * wrong parameters produce plausible garbage rather than an error.
 *
 * CIPHER is cryptsetup's specification "cipher-mode-iv" ("aes-xts-plain64").
 * HASH names the digest the passphrase is stretched with ("ripemd160" is
 * cryptsetup's default) or ROVER_PM_HASH_NONE to use it verbatim; it is
 * ignored for a key file.  KEY_BITS is the volume key size in bits, and
 * SECTOR_SIZE what the mapped device reports.  OFFSET and SKIP are
 * cryptsetup's --offset and --skip, both in 512 byte sectors: OFFSET is where
 * the encrypted data starts on the device, SKIP the sector number the IV
 * counts from.  KEY is the passphrase, or the key file's bytes when
 * ROVER_PM_KEYFILE is set -- the caller reads the file itself, so it also
 * applies any key file offset.  UUID may be NULL to have one generated.  On
 * success returns 0 and writes the crypto device name ("crypto0") into
 * OUT_DEV.
 */
#define ROVER_PM_KEYFILE	0x1	/* KEY is raw key material */
#define ROVER_PM_HASH_NONE	"plain"

int rover_plainmount_unlock (const char *device,
	const char *cipher, const char *hash,
	unsigned long long key_bits, unsigned long long sector_size,
	unsigned long long offset, unsigned long long skip,
	const void *key, unsigned long long key_len, unsigned int flags,
	const char *uuid, char *out_dev, unsigned long long out_size);

/*
 * Progress for the slow unlock key derivation (PBKDF2/Argon2).  The
 * callback fires from inside rover_crypto_unlock() with the done/total
 * step count of the current KDF pass (not bytes).  Pass NULL to disable.
 * Install it before calling rover_crypto_unlock and clear it after.
 */
void rover_set_crypto_progress (rover_progress_hook cb, void *data);

#ifdef __cplusplus
}
#endif

#endif /* ! ROVER_H */
