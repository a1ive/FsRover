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
 * GUI <-> grub backend thread protocol.
 *
 * grub keeps global state (grub_errno, device list, disk cache), so
 * every grub call runs on the single thread owned by this module.
 * The GUI queues work with backend_post() and never blocks: results
 * come back to the window given to backend_start() as WM_APP messages.
 * Strings crossing the boundary are UTF-8 (grub's encoding); the GUI
 * converts to UTF-16 at its edge.
 */

#ifndef FSROVER_BACKEND_H
#define FSROVER_BACKEND_H	1

#include <windows.h>

#include <functional>
#include <atomic>
#include <memory>
#include <array>
#include <string>
#include <variant>
#include <vector>

/* backend -> GUI: rover_init() finished, tasks will be served now.  */
constexpr UINT WM_APP_BACKEND_READY = WM_APP + 1;

/* backend -> GUI: a task finished.  lParam = backend_result*
   allocated with new; the GUI takes ownership and deletes it.  */
constexpr UINT WM_APP_TASK_DONE = WM_APP + 2;

/* backend -> GUI: extract progress, throttled.  wParam = task seq,
   lParam = backend_progress* allocated with new; the GUI takes
   ownership and deletes it.  */
constexpr UINT WM_APP_TASK_PROGRESS = WM_APP + 3;

enum class backend_task_type
{
	enum_disks,	/* grub devices -> result.disks */
	list_dir,	/* path -> result.entries */
	list_sizes,	/* path + paths (entry names) -> result.sizes */
	extract,	/* paths -> dest, recursive for directories */
	export_image,	/* device name + limit -> dest, raw .img copy */
	loopback_add,	/* path (image file) -> result.path = "loopN" */
	loopback_del,	/* path = device name */
	winfile_add,	/* dest (Windows file) -> result.path = "imgN" */
	winfile_del,	/* path = device name */
	file_map,
	file_props,	/* path -> result.text (libmagic description) */
	hash_file,	/* path + hash_mask -> result.hash[] */
	read_chunk,	/* path + offset/length -> result.data, file_size */
	crypto_unlock,	/* path (source device) + key -> result.path = "cryptoN" */
	veracrypt_unlock,	/* like crypto_unlock, plus pim/prf/vc_flags */
	plainmount_unlock,	/* headerless dm-crypt volume, all parameters given */
	lost_scan,	/* one slice of a lost partition search -> result.lost_* */
	lost_add,	/* parent + offset/size -> result.path = "lostN" */
	lost_del,	/* path = device name */
};

/* veracrypt_unlock: key derivation function, matching ROVER_VC_PRF_*.  */
constexpr int BACKEND_VC_PRF_AUTO = 0;
constexpr int BACKEND_VC_PRF_SHA512 = 1;
constexpr int BACKEND_VC_PRF_WHIRLPOOL = 2;
constexpr int BACKEND_VC_PRF_SHA256 = 3;
constexpr int BACKEND_VC_PRF_RIPEMD160 = 4;
constexpr int BACKEND_VC_PRF_STREEBOG = 5;

/* veracrypt_unlock: vc_flags bits, matching ROVER_VC_*.  */
constexpr UINT BACKEND_VC_TRUECRYPT = 0x1;
constexpr UINT BACKEND_VC_HIDDEN = 0x2;
constexpr UINT BACKEND_VC_BACKUP = 0x4;

/* Filesystem name encodings, matching ROVER_FS_ENCODING_*. */
constexpr UINT BACKEND_FS_ENCODING_UTF8 = 65001;
constexpr UINT BACKEND_FS_ENCODING_GBK = 936;
constexpr UINT BACKEND_FS_ENCODING_BIG5 = 950;
constexpr UINT BACKEND_FS_ENCODING_SHIFT_JIS = 932;
constexpr UINT BACKEND_FS_ENCODING_EUC_KR = 51949;

/* hash_file algorithms; result.hash[] is indexed by the bit number.  */
constexpr UINT BACKEND_HASH_MD5 = 1u << 0;
constexpr UINT BACKEND_HASH_SHA1 = 1u << 1;
constexpr UINT BACKEND_HASH_CRC32 = 1u << 2;
constexpr UINT BACKEND_HASH_CRC64 = 1u << 3;
constexpr UINT BACKEND_HASH_SHA256 = 1u << 4;
constexpr UINT BACKEND_HASH_SHA512 = 1u << 5;
constexpr UINT BACKEND_HASH_BLAKE2SP = 1u << 6;
constexpr UINT BACKEND_HASH_BLAKE3 = 1u << 7;
constexpr int BACKEND_HASH_COUNT = 8;

constexpr UINT64 BACKEND_SIZE_UNKNOWN = ~0ULL;

struct enum_disks_task
{
};

struct list_dir_task
{
	std::string path;	/* "(hd0,gpt2)/dir" */
};

struct list_sizes_task
{
	std::string path;	/* listed directory */
	std::vector<std::string> paths;	/* entry names */
	UINT owner_seq = 0;	/* list_dir seq that owns the view */
};

struct extract_task
{
	std::vector<std::string> paths;	/* source paths */
	std::wstring dest;	/* destination directory */
	bool preserve_times = true;
};

struct export_image_task
{
	std::string path;	/* device name, no parens */
	std::wstring dest;	/* destination image file */
	UINT64 limit = BACKEND_SIZE_UNKNOWN;	/* logical EOF */
};

struct loopback_add_task
{
	std::string path;	/* image path in a grub filesystem */
	bool decompress = false;
};

struct loopback_del_task
{
	std::string path;	/* device name */
};

struct winfile_add_task
{
	std::wstring path;	/* image path in the Windows filesystem */
	bool decompress = false;
};

struct winfile_del_task
{
	std::string path;	/* device name */
};

struct file_map_task
{
	std::string path;
	std::shared_ptr<std::atomic<bool>> cancelled;
};

struct file_props_task
{
	std::string path;
};

struct hash_file_task
{
	std::string path;
	UINT hash_mask = 0;	/* BACKEND_HASH_* bits */
};

struct read_chunk_task
{
	std::string path;
	UINT64 offset = 0;
	UINT length = 0;
	UINT64 limit = BACKEND_SIZE_UNKNOWN;	/* logical EOF */
	UINT64 source = 0;	/* nonzero for an Inspector link */
};

struct crypto_unlock_task
{
	std::string path;	/* source device */
	std::vector<char> key;	/* passphrase or keyfile bytes */
};

struct veracrypt_unlock_task
{
	std::string path;	/* source device */
	std::vector<char> key;	/* passphrase with key files folded in */
	UINT pim = 0;	/* 0 = the volume's default */
	int prf = BACKEND_VC_PRF_AUTO;
	UINT vc_flags = 0;	/* BACKEND_VC_* bits */
};

/* A lost partition search runs as a chain of lost_scan tasks, one slice
   of the device each, so queued work and dokan requests get the backend
   in between; the GUI posts the next slice when one finishes.  The scan
   handle lives on the backend thread.  A slice that sees CANCELLED, or
   that completes the search, releases it.  */
struct backend_lost_scan
{
	void *scan = nullptr;	/* rover_lost_scan *, backend thread only */
	bool started = false;	/* backend thread only */
	std::atomic<bool> cancelled { false };
};

/* lost_scan flags, matching ROVER_LOST_SCAN_*.  */
constexpr UINT BACKEND_LOST_SCAN_EXT_BACKUP = 0x1;
constexpr UINT BACKEND_LOST_SCAN_DEEP = 0x2;

/* backend_lost_part flags, matching ROVER_LOST_*.  */
constexpr UINT BACKEND_LOST_BACKUP = 0x01;
constexpr UINT BACKEND_LOST_VERIFIED = 0x02;
constexpr UINT BACKEND_LOST_EXISTING = 0x04;
constexpr UINT BACKEND_LOST_OVERLAP = 0x08;
constexpr UINT BACKEND_LOST_TRUNCATED = 0x10;
constexpr UINT BACKEND_LOST_TABLE = 0x20;

struct lost_scan_task
{
	std::string device;	/* device to search, no parens */
	UINT flags = 0;	/* BACKEND_LOST_SCAN_* */
	std::shared_ptr<backend_lost_scan> state;
};

/* LENGTH bytes at TARGET of a lost partition window read from SOURCE
   (struct rover_lost_remap).  */
struct backend_lost_remap
{
	UINT64 target = 0;
	UINT64 source = 0;
	UINT64 length = 0;
};

struct lost_add_task
{
	std::string parent;	/* device name, no parens */
	UINT64 offset = 0;	/* bytes */
	UINT64 size = 0;	/* bytes */
	std::vector<backend_lost_remap> remap;	/* backups in place of primaries */
};

struct lost_del_task
{
	std::string path;	/* device name */
};

struct plainmount_unlock_task
{
	std::string path;	/* source device */
	std::string cipher;	/* e.g. "aes-xts-plain64" */
	std::string hash;	/* digest, or "plain" for none */
	UINT key_bits = 0;	/* volume key size */
	UINT sector_size = 0;	/* mapped sector size */
	UINT64 offset = 0;	/* data start, 512B sectors */
	UINT64 skip = 0;	/* IV start, 512B sectors */
	std::vector<char> key;
	bool keyfile = false;	/* key is raw key material */
};

using backend_task = std::variant<enum_disks_task, list_dir_task,
	list_sizes_task, extract_task, export_image_task, loopback_add_task,
	loopback_del_task, winfile_add_task, winfile_del_task, file_props_task, file_map_task,
	hash_file_task, read_chunk_task, crypto_unlock_task,
	veracrypt_unlock_task, plainmount_unlock_task, lost_scan_task,
	lost_add_task, lost_del_task>;

struct backend_progress
{
	UINT seq;
	int percent;	/* 0..100 of the current file */
	UINT64 file_index;	/* 1-based */
	UINT64 file_total;
	std::string name;	/* current source path, UTF-8 */
};

/* Driver class of a device, from grub_disk_dev_id; values match the
   ROVER_DEV_* constants in rover.h (static_assert'd in backend.cpp).  */
constexpr int BACKEND_DEV_OTHER = 0;
constexpr int BACKEND_DEV_WINDISK = 1;	/* physical disk/volume */
constexpr int BACKEND_DEV_LOOPBACK = 2;	/* loopdisk image mount */
constexpr int BACKEND_DEV_DISKFILTER = 3;	/* volume manager or RAID device */
constexpr int BACKEND_DEV_CRYPTODISK = 4;	/* unlocked crypto volume */
constexpr int BACKEND_DEV_PROCFS = 5;	/* (proc) pseudo-device */
constexpr int BACKEND_DEV_WINFILE = 6;	/* winfile host image mount */
constexpr int BACKEND_DEV_LOST = 7;	/* lostdisk lost partition window */

struct backend_diskent
{
	std::string name;	/* grub device name, no parens */
	UINT64 disk_generation = 0;
	std::wstring disk_object;	/* NT target at enumeration, whole physical drives only */
	bool is_partition;
	int dev_id = BACKEND_DEV_OTHER;	/* BACKEND_DEV_* driver class */
	UINT64 size;	/* bytes, BACKEND_SIZE_UNKNOWN if unknown */
	std::string fs;	/* empty if unrecognized */
	std::string label;	/* empty if none */
	std::string fs_uuid;	/* filesystem UUID, empty if none */
	UINT64 start_lba = 0;	/* partition start in sector_size units, 0 if whole disk */
	UINT sector_size = 0;	/* logical sector size in bytes, 0 if unknown */
	std::string parent_file;	/* loopback backing file (grub path) or winfile backing file (Windows path), else empty */
	std::string parent_device;	/* cryptodisk source device, else empty */
	std::string parents;	/* diskfilter member devices, one per line, else empty */
	bool encrypted = false;	/* locked LUKS/LUKS2, BitLocker or GELI container */
	std::string crypto_type;	/* "luks", "luks2", "bitlocker" or "geli" */
	std::string crypto_uuid;	/* container UUID when encrypted */
};

/* file_map extent flags; values match ROVER_MAP_* in rover.h
   (static_assert'd in backend.cpp).  */
constexpr UINT BACKEND_MAP_DIRECT = 1;
constexpr UINT BACKEND_MAP_ZERO = 2;
constexpr UINT BACKEND_MAP_HOLE = 4;
constexpr UINT BACKEND_MAP_INLINE = 8;
constexpr UINT BACKEND_MAP_COMPRESSED = 16;
constexpr UINT BACKEND_MAP_UNWRITTEN = 32;
constexpr UINT BACKEND_MAP_UNKNOWN = 64;
constexpr UINT BACKEND_MAP_TRANSFORMED = 128;
constexpr UINT BACKEND_MAP_SHARED = 256;

/* One file_map row in numbers (see struct rover_map_extent); a group
   with several storage copies has one row per copy.  */
struct backend_map_info
{
	UINT64 group = 0;
	UINT64 offset = 0;	/* bytes into the file */
	UINT64 length = 0;
	UINT64 storage_offset = 0;	/* valid when storage */
	UINT64 storage_length = 0;
	UINT flags = 0;	/* BACKEND_MAP_* */
	bool storage = false;
	bool fs_logical = false;	/* storage is an FS logical address */
	bool first = false;	/* first row of its group */
};

/* A lost partition search result (see struct rover_lost_part).  */
struct backend_lost_part
{
	UINT64 offset = 0;	/* bytes on the searched device */
	UINT64 size = 0;	/* bytes, as recorded */
	std::string type;	/* detector: "ntfs", "fat32", ..., "partition" */
	std::string fs;	/* GRUB driver, empty unless VERIFIED */
	std::string label;
	std::string fs_uuid;
	UINT flags = 0;	/* BACKEND_LOST_* */
	UINT64 window = 0;	/* bytes a lost_add window can cover */
	std::vector<backend_lost_remap> remap;	/* for lost_add */
};

struct backend_dirent
{
	std::string name;
	bool is_dir;
	bool is_symlink;
	UINT64 size;	/* BACKEND_SIZE_UNKNOWN if not determined */
	bool size_set;	/* false until a lazy list_sizes task has run */
	INT64 mtime;	/* seconds since Unix epoch, 0 = unknown */
	/* On-disk identity within the volume, for telling one object from
	   another (see struct rover_dirent).  Not every driver has one.  */
	bool inode_set;
	UINT64 inode;
};

struct backend_result
{
	backend_task_type type;
	UINT seq;	/* matches the backend_post() return value */
	UINT owner_seq = 0;	/* list_sizes: originating list_dir seq */
	std::string error;	/* empty = success */
	std::string path;	/* list_dir/list_sizes: listed directory */
	std::vector<backend_diskent> disks;	/* enum_disks */
	std::vector<backend_dirent> entries;	/* list_dir, dirs first */
	std::vector<UINT64> sizes;	/* list_sizes, in task.paths order */
	UINT64 stat_files = 0;	/* extract: files written */
	UINT64 stat_bytes = 0;	/* extract, export_image: bytes written */
	UINT64 stat_links = 0;	/* extract: symlinks skipped */
	UINT64 stat_errors = 0;	/* extract: files that could not be written */
	std::string extract_error;	/* extract: first per-file error */
	std::vector<std::array<std::string, 11>> map_rows;
	std::vector<backend_map_info> map_info;	/* file_map: parallel to map_rows */
	UINT64 map_groups = 0;
	bool map_stopped = false;
	std::string text;	/* file_props: libmagic description */
	bool inode_set = false;	/* file_props: the driver reported an inode */
	UINT64 inode = 0;
	std::string hash[BACKEND_HASH_COUNT];	/* hash_file: lowercase hex */
	std::vector<char> data;	/* read_chunk: short read = EOF */
	UINT64 file_size = 0;	/* read_chunk */
	std::vector<backend_lost_part> lost_parts;	/* lost_scan: this slice's results */
	UINT64 lost_done = 0;	/* lost_scan: bytes of the device covered */
	UINT64 lost_total = 0;	/* lost_scan: device size */
	bool lost_finished = false;	/* lost_scan: no further slice is needed */
};

/* Registered feature names for the Help "supported features" list,
   each vector sorted case-insensitively.  Fetched synchronously on the
   backend thread via backend_call(); the grub registration lists are
   fixed once rover_init() has run, so any time after
   WM_APP_BACKEND_READY is fine.  */
struct backend_support
{
	std::vector<std::string> fs;
	std::vector<std::string> partmap;
	std::vector<std::string> diskfilter;
	std::vector<std::string> cryptodisk;
	std::vector<std::string> iofilter;
};

backend_support backend_get_support (void);

/* Change byte-oriented filesystem name decoding on the backend thread. */
void backend_set_fs_char_encoding (UINT encoding);

/* Register (ON) or drop the (efivars) pseudo-device on the backend
   thread.  Returns why enabling failed (grub's message, English), or
   an empty string.  Only registers: the variables are read by the
   next enumeration, which the caller starts.  */
std::string backend_set_efivars (bool on);

/* Start the backend thread; results are posted to NOTIFY.  Returns
   false if the worker could not be created.  With
   NO_WINDISK the physical drives are left unregistered, so nothing in
   the session can reach a device that would need an elevated token
   (--file, see cmdline.cpp).  */
bool backend_start (HWND notify, bool no_windisk);

/* Discard queued tasks, join the thread, release grub state.  Returns
   false if waiting for the worker failed.  */
bool backend_stop (void);

/* Queue a task; returns its seq for matching the result, or zero when
   the backend is not running.  */
UINT backend_post (backend_task &&task);

/* Ask the currently running task to stop at the next checkpoint.  */
void backend_cancel (void);

/* Run FN on the backend thread and wait for it to finish.  This is
   how dokan worker threads reach rover: requests jump ahead of queued
   tasks and are also serviced inside long tasks between read chunks.
   Never call from the backend thread itself.  Returns false if the
   backend is not running or the request could not be queued/waited.  */
bool backend_call (const std::function<void ()> &fn);

#endif /* ! FSROVER_BACKEND_H */
