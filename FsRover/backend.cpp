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
 * grub backend thread: a task queue drained by the only thread that
 * may touch grub.  See backend.h for the message protocol.
 */

#include "backend.h"
#include "pluginstream.h"
#include "plugindevice.h"
#include "../common/filemap_format.h"

#include "cng_hash.h"
#include <process.h>
#include <string.h>
#include <wchar.h>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <map>
#include <memory>
#include <mutex>

#include <rover.h>

#include <filetype.h>

#include "../common/extract_core.h"
#include "../common/natural_sort.h"
#include "blake2/blake2.h"
#include "blake3_glue.h"
#include "dokanfs.h"
#include "strconv.h"

namespace
{

/* A synchronous worker request in the ordinary FIFO. Its caller owns
   the request until completion under g_lock, including during shutdown. */
struct stream_request
{
	std::function<void ()> fn;
	rp_job job;
	bool finished = false;
	std::exception_ptr error;
	std::condition_variable wake;
};

struct queued_task
{
	backend_task task;
	UINT seq;
	stream_request *stream = nullptr;
};

struct sync_request
{
	sync_request (const std::function<void ()> &request_fn, HANDLE event) :
		fn (request_fn), done (event)
	{
	}

	~sync_request ()
	{
		CloseHandle (done);
	}

	std::function<void ()> fn;
	HANDLE done;
};

enum class backend_state
{
	stopped,
	starting,
	running,
	stopping,
};

HWND g_notify;
HANDLE g_thread;
std::mutex g_lock;
std::condition_variable g_wake;
std::deque<queued_task> g_queue;	/* guarded by g_lock */
std::deque<std::shared_ptr<sync_request>> g_requests;	/* guarded by g_lock */
backend_state g_state = backend_state::stopped;	/* guarded by g_lock */
bool g_stop;	/* guarded by g_lock */
UINT g_seq;	/* guarded by g_lock */
std::atomic<bool> g_cancel;
std::atomic<UINT> g_latest_list_seq;	/* newest GUI directory generation */
UINT g_loop_seq;	/* backend thread only: next "loopN" suffix */
UINT g_img_seq;	/* backend thread only: next "imgN" suffix */
UINT g_lost_seq;	/* backend thread only: next "lostN" suffix */
int g_init_flags;	/* ROVER_INIT_*, set before the thread starts */

/* Backend thread: run every pending backend_call().  Called between
   tasks and at chunk boundaries inside long ones, so dokan requests
   are not starved by a long extract or listing.  */
void
service_requests (void)
{
	for (;;)
	{
		std::shared_ptr<sync_request> req;
		{
			std::lock_guard<std::mutex> hold (g_lock);
			if (g_requests.empty ())
				return;
			req = g_requests.front ();
			g_requests.pop_front ();
		}
		req->fn ();
		SetEvent (req->done);
	}
}

std::atomic<uint64_t> source_generation { 1 };
std::map<rp_stream, rover_file *> stream_files; /* owner only */

void
drop_streams ()
{
	plugins::invalidate ();
	for (auto &entry : stream_files)
		rover_file_close (entry.second);
	stream_files.clear ();
}

/* No plugin code runs here. Only the small host operations below may
   submit work. Never use the priority lane reserved for mounts. */
bool
stream_call (rp_job job, std::function<void ()> fn)
{
	stream_request request { std::move (fn), job };
	std::unique_lock<std::mutex> lock (g_lock);
	if (g_state != backend_state::running || (job && job->cancelled))
		return false;
	g_queue.push_back ({ {}, 0, &request });
	g_wake.notify_one ();
	request.wake.wait (lock, [&] { return request.finished; });
	if (request.error)
		std::rethrow_exception (request.error);
	return true;
}

void
complete_stream (stream_request *request)
{
	request->finished = true;
	request->wake.notify_one ();
}

/* Task handlers */

void
set_error (backend_result *res, const char *fallback)
{
	const char *msg = rover_last_error ();

	res->error = msg ? msg : fallback;
}

std::string
join_path (const std::string &dir, const std::string &name)
{
	std::string p = dir;

	if (p.empty () || p.back () != '/')
		p += '/';
	return p + name;
}

static_assert (BACKEND_DEV_OTHER == ROVER_DEV_OTHER
	&& BACKEND_DEV_WINDISK == ROVER_DEV_WINDISK
	&& BACKEND_DEV_LOOPBACK == ROVER_DEV_LOOPBACK
	&& BACKEND_DEV_DISKFILTER == ROVER_DEV_DISKFILTER
	&& BACKEND_DEV_CRYPTODISK == ROVER_DEV_CRYPTODISK
	&& BACKEND_DEV_PROCFS == ROVER_DEV_PROCFS
	&& BACKEND_DEV_WINFILE == ROVER_DEV_WINFILE
	&& BACKEND_DEV_LOST == ROVER_DEV_LOST,
	"BACKEND_DEV_* must match ROVER_DEV_*");

static_assert (BACKEND_LOST_SCAN_EXT_BACKUP == ROVER_LOST_SCAN_EXT_BACKUP
	&& BACKEND_LOST_SCAN_DEEP == ROVER_LOST_SCAN_DEEP
	&& BACKEND_LOST_BACKUP == ROVER_LOST_BACKUP
	&& BACKEND_LOST_VERIFIED == ROVER_LOST_VERIFIED
	&& BACKEND_LOST_EXISTING == ROVER_LOST_EXISTING
	&& BACKEND_LOST_OVERLAP == ROVER_LOST_OVERLAP
	&& BACKEND_LOST_TRUNCATED == ROVER_LOST_TRUNCATED
	&& BACKEND_LOST_TABLE == ROVER_LOST_TABLE,
	"BACKEND_LOST_* must match ROVER_LOST_*");

static_assert (BACKEND_MAP_DIRECT == ROVER_MAP_DIRECT
	&& BACKEND_MAP_ZERO == ROVER_MAP_ZERO
	&& BACKEND_MAP_HOLE == ROVER_MAP_HOLE
	&& BACKEND_MAP_INLINE == ROVER_MAP_INLINE
	&& BACKEND_MAP_COMPRESSED == ROVER_MAP_COMPRESSED
	&& BACKEND_MAP_UNWRITTEN == ROVER_MAP_UNWRITTEN
	&& BACKEND_MAP_UNKNOWN == ROVER_MAP_UNKNOWN
	&& BACKEND_MAP_TRANSFORMED == ROVER_MAP_TRANSFORMED
	&& BACKEND_MAP_SHARED == ROVER_MAP_SHARED,
	"BACKEND_MAP_* must match ROVER_MAP_*");

static_assert (BACKEND_VC_PRF_AUTO == ROVER_VC_PRF_AUTO
	&& BACKEND_VC_PRF_SHA512 == ROVER_VC_PRF_SHA512
	&& BACKEND_VC_PRF_WHIRLPOOL == ROVER_VC_PRF_WHIRLPOOL
	&& BACKEND_VC_PRF_SHA256 == ROVER_VC_PRF_SHA256
	&& BACKEND_VC_PRF_RIPEMD160 == ROVER_VC_PRF_RIPEMD160
	&& BACKEND_VC_PRF_STREEBOG == ROVER_VC_PRF_STREEBOG
	&& BACKEND_VC_TRUECRYPT == ROVER_VC_TRUECRYPT
	&& BACKEND_VC_HIDDEN == ROVER_VC_HIDDEN
	&& BACKEND_VC_BACKUP == ROVER_VC_BACKUP,
	"BACKEND_VC_* must match ROVER_VC_*");

int
enum_disk_hook (const struct rover_disk_info *info, void *data)
{
	auto *disks = static_cast<std::vector<backend_diskent> *> (data);
	backend_diskent d;

	d.name = info->name;
	d.is_partition = info->is_partition != 0;
	d.dev_id = info->dev_id;
	d.disk_generation = plugins::generation ();
	d.disk_object = plugins::disk_object (d);
	d.size = info->size;
	d.fs = info->fs ? info->fs : "";
	d.label = info->label ? info->label : "";
	d.fs_uuid = info->fs_uuid ? info->fs_uuid : "";
	d.start_lba = info->start_lba;
	d.sector_size = info->sector_size;
	d.parent_file = info->parent_file ? info->parent_file : "";
	d.parent_device = info->parent_device ? info->parent_device : "";
	d.parents = info->parents ? info->parents : "";
	d.encrypted = info->encrypted != 0;
	d.crypto_type = info->crypto_type ? info->crypto_type : "";
	d.crypto_uuid = info->crypto_uuid ? info->crypto_uuid : "";
	disks->push_back (std::move (d));
	return 0;
}

int
support_hook (const char *name, void *data)
{
	static_cast<std::vector<std::string> *> (data)->push_back (name);
	return 0;
}

int
list_dir_hook (const struct rover_dirent *ent, void *data)
{
	auto *entries = static_cast<std::vector<backend_dirent> *> (data);
	backend_dirent e;

	e.name = ent->name;
	e.is_dir = ent->is_dir != 0;
	e.is_symlink = ent->is_symlink != 0;
	e.size = e.is_dir || e.is_symlink ? 0
		: ent->size_set ? ent->size : BACKEND_SIZE_UNKNOWN;
	e.size_set = e.is_dir || e.is_symlink || ent->size_set;
	e.mtime = ent->mtime_set ? ent->mtime : 0;
	e.inode_set = ent->inode_set != 0;
	e.inode = ent->inode;
	entries->push_back (std::move (e));
	return 0;
}

void
run_list_dir (const std::string &path, backend_result *res)
{
	res->path = path;
	if (rover_dir_list (path.c_str (), list_dir_hook, &res->entries))
	{
		set_error (res, "cannot list directory");
		res->entries.clear ();
		return;
	}

	std::sort (res->entries.begin (), res->entries.end (),
		[] (const backend_dirent &a, const backend_dirent &b)
		{
			if (a.is_dir != b.is_dir)
				return a.is_dir;
			return rover_sort::natural_less (a.name, b.name);
		});

	/* grub dir hooks do not report file sizes.  The GUI asks for
	   bounded visible ranges later instead of turning this cheap
	   enumeration into one file open per entry.  */
}

void
run_list_sizes (const list_sizes_task &task, backend_result *res)
{
	std::string prefix = task.path;
	if (prefix.empty () || prefix.back () != '/')
		prefix += '/';

	res->path = task.path;
	res->owner_seq = task.owner_seq;
	res->sizes.reserve (task.paths.size ());
	for (const std::string &name : task.paths)
	{
		/* A navigation posted while this batch is running makes the
		   remaining random reads useless.  This is separate from the
		   extraction cancellation flag.  */
		if (task.owner_seq != g_latest_list_seq.load (std::memory_order_relaxed))
			break;
		service_requests ();
		rover_file *f = rover_file_open ((prefix + name).c_str ());
		if (f)
		{
			res->sizes.push_back (rover_file_size (f));
			rover_file_close (f);
		}
		else
			res->sizes.push_back (BACKEND_SIZE_UNKNOWN);
	}
}

/*
 * Extraction is implemented once in common/extract.cpp.  The GUI
 * adapter below only supplies backend cancellation, request servicing,
 * and progress-message delivery.
 */

void
post_extract_progress (UINT seq, ULONGLONG &last_tick,
	const rover_extract::progress &progress)
{
	if (progress.kind == rover_extract::progress_kind::failed)
		return;

	ULONGLONG now = GetTickCount64 ();
	if (progress.kind == rover_extract::progress_kind::advanced
	    && now - last_tick < 100)
		return;
	last_tick = now;

	backend_progress *posted = new backend_progress;
	posted->seq = seq;
	posted->percent = progress.percent;
	posted->file_index = progress.file_index;
	posted->file_total = progress.file_total;
	posted->name = progress.source;
	if (!PostMessageW (g_notify, WM_APP_TASK_PROGRESS, seq, (LPARAM) posted))
		delete posted;
}

/* Progress for the tasks that work on a single item (image export,
   hashing): one "file" of one, so only the percentage moves.  */
void
post_item_progress (UINT seq, const std::string &name, int percent)
{
	backend_progress *p = new backend_progress;

	p->seq = seq;
	p->percent = percent;
	p->file_index = 1;
	p->file_total = 1;
	p->name = name;
	if (!PostMessageW (g_notify, WM_APP_TASK_PROGRESS, seq, (LPARAM) p))
		delete p;
}

void
run_extract (const extract_task &task, UINT seq, backend_result *res)
{
	rover_extract::options options;
	rover_extract::result stats;
	std::string error;
	ULONGLONG last_tick = 0;

	options.preserve_times = task.preserve_times;
	options.cancelled = [] ()
	{
		return g_cancel.load (std::memory_order_relaxed);
	};
	options.service = [] ()
	{
		service_requests ();
	};
	options.report_progress = [seq, &last_tick] (
		const rover_extract::progress &progress)
	{
		post_extract_progress (seq, last_tick, progress);
	};

	rover_extract::extract (task.paths, task.dest, options, &stats, &error);
	res->stat_files = stats.files;
	res->stat_bytes = stats.bytes;
	res->stat_links = stats.links;
	res->stat_errors = stats.errors.size ();
	if (!stats.errors.empty ())
		res->extract_error = std::move (stats.errors.front ());
	res->error = std::move (error);
}

/*
 * Raw image export: the device read through grub's "(dev)0+" blocklist
 * -- the whole span of the device, byte for byte -- into one .img file.
 *
 * The blocklist sizes itself from the parent disk, so on a partition
 * its size covers the entire disk while reads past the partition end
 * fail; task.limit carries the device size the GUI already knows and
 * is what actually bounds the copy (same arrangement as read_chunk).
 */
void
run_export_image (const export_image_task &task, UINT seq, backend_result *res)
{
	std::string src = "(" + task.path + ")0+";
	std::vector<char> buf ((size_t) 1 << 20);
	rover_file *f;
	HANDLE h;
	std::wstring temporary;
	UINT64 total;
	ULONGLONG last_tick;

	f = rover_file_open (src.c_str ());
	if (!f)
	{
		set_error (res, "cannot open device");
		return;
	}
	total = rover_file_size (f);
	if (task.limit < total)
		total = task.limit;

	/* Reserve a sibling on the destination volume.  A failed or cancelled
	   export must never truncate or delete the existing destination. */
	for (unsigned long long attempt = 0;; attempt++)
	{
		temporary = task.dest.substr (0, task.dest.find_last_of (L"\\/") + 1)
			+ L".rover-" + std::to_wstring (GetCurrentProcessId ())
			+ L"-" + std::to_wstring (seq) + L"-" + std::to_wstring (attempt) + L".tmp";
		h = CreateFileW (temporary.c_str (), GENERIC_WRITE, 0, nullptr,
			CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
		if (h != INVALID_HANDLE_VALUE || GetLastError () != ERROR_FILE_EXISTS)
			break;
		if (g_cancel.load (std::memory_order_relaxed))
			break;
	}
	if (h == INVALID_HANDLE_VALUE)
	{
		rover_file_close (f);
		res->error = "cannot create image file";
		return;
	}

	last_tick = GetTickCount64 ();
	post_item_progress (seq, task.path, 0);
	while (res->stat_bytes < total)
	{
		if (g_cancel.load (std::memory_order_relaxed))
			break;
		service_requests ();
		UINT64 remain = total - res->stat_bytes;
		size_t want = buf.size () < remain ? buf.size () : (size_t) remain;
		long long r = rover_file_read (f, buf.data (), want);
		if (r < 0)
		{
			set_error (res, "read error");
			break;
		}
		/* Short of the announced size: the device shrank or lied,
		   so the image would be truncated -- say so.  */
		if (r == 0)
		{
			res->error = "device ended before the expected size";
			break;
		}
		DWORD w = 0;
		if (!WriteFile (h, buf.data (), (DWORD) r, &w, nullptr)
		    || w != (DWORD) r)
		{
			res->error = "write failed";
			break;
		}
		res->stat_bytes += (UINT64) r;

		ULONGLONG now = GetTickCount64 ();
		if (now - last_tick >= 100)
		{
			last_tick = now;
			post_item_progress (seq, task.path,
				total ? (int) (res->stat_bytes * 100 / total) : 100);
		}
	}

	if (res->error.empty () && !g_cancel.load (std::memory_order_relaxed)
		&& !FlushFileBuffers (h))
		res->error = "cannot flush image file";
	if (!CloseHandle (h) && res->error.empty ())
		res->error = "cannot close image file";
	rover_file_close (f);
	if (res->error.empty () && g_cancel.load (std::memory_order_relaxed))
		res->error = "export cancelled";
	if (res->error.empty () && !MoveFileExW (temporary.c_str (), task.dest.c_str (),
		MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
		res->error = "cannot replace destination image";
	/* Only the temporary output belongs to an unsuccessful export. */
	if (!res->error.empty ())
	{
		DeleteFileW (temporary.c_str ());
		res->stat_bytes = 0;
	}
	else
		res->stat_files = 1;
}

/*
 * File properties (dialog): libmagic description and hashes.  Both
 * read through rover, so they live on this thread like everything
 * else; hashing itself (CNG + CRC tables) has no grub dependency.
 */

/* libmagic looks at a prefix of the file; 1 MiB is the classic file(1)
   sniff size and keeps the dialog snappy on slow filesystems.  */
constexpr size_t SNIFF_MAX = 1 << 20;

void
run_file_props (const std::string &path, backend_result *res)
{
	rover_stat_t st;
	rover_file *f;

	/* Identity first, and on its own: it comes from the directory
	   entry rather than the file, so it is still worth showing for a
	   file whose contents cannot be read.  */
	if (!rover_stat (path.c_str (), &st) && st.inode_set)
	{
		res->inode_set = true;
		res->inode = st.inode;
	}

	f = rover_file_open (path.c_str ());
	if (!f)
	{
		set_error (res, "cannot open file");
		return;
	}
	UINT64 size = rover_file_size (f);
	size_t want = size < SNIFF_MAX ? (size_t) size : SNIFF_MAX;
	std::vector<char> buf (want ? want : 1);
	size_t got = 0;
	while (got < want)
	{
		long long r = rover_file_read (f, buf.data () + got,
					       want - got);
		if (r < 0)
		{
			set_error (res, "read error");
			rover_file_close (f);
			return;
		}
		if (r == 0)
			break;
		got += (size_t) r;
	}
	rover_file_close (f);

	const char *desc = filetype_describe (buf.data (), got);
	if (!desc)
	{
		res->error = "cannot identify file type";
		return;
	}
	res->text = desc;
}

/* Reflected CRC-32 (zip) and CRC-64/XZ (ECMA-182).  */
void
crc32_fill (DWORD table[256])
{
	for (DWORD i = 0; i < 256; i++)
	{
		DWORD crc = i;
		for (int bit = 0; bit < 8; bit++)
			crc = (crc & 1) ? ((crc >> 1) ^ 0xedb88320UL) : (crc >> 1);
		table[i] = crc;
	}
}

void
crc64_fill (UINT64 table[256])
{
	for (DWORD i = 0; i < 256; i++)
	{
		UINT64 crc = i;
		for (int bit = 0; bit < 8; bit++)
			crc = (crc & 1) ? ((crc >> 1) ^ 0xc96c5795d7870f42ULL) : (crc >> 1);
		table[i] = crc;
	}
}

struct blake3_deleter
{
	void operator() (rover_blake3 *b) const { rover_blake3_free (b); }
};

void
run_hash_file (const hash_file_task &task, UINT seq, backend_result *res)
{
	/* Indexed by BACKEND_HASH_* bit number; CRCs and BLAKE2sp/BLAKE3
	   have no CNG id.  */
	static const wchar_t *alg_ids[BACKEND_HASH_COUNT] =
	{
		BCRYPT_MD5_ALGORITHM, BCRYPT_SHA1_ALGORITHM, nullptr,
		nullptr, BCRYPT_SHA256_ALGORITHM, BCRYPT_SHA512_ALGORITHM,
		nullptr, nullptr,
	};
	cng_hash cng[BACKEND_HASH_COUNT];
	DWORD crc32_table[256];
	UINT64 crc64_table[256];
	DWORD crc32 = 0xffffffffUL;
	UINT64 crc64 = ~0ULL;
	blake2sp_state blake2sp {};
	std::unique_ptr<rover_blake3, blake3_deleter> blake3;
	UINT mask = task.hash_mask;

	if (!mask)
	{
		res->error = "no hash algorithm selected";
		return;
	}
	for (int i = 0; i < BACKEND_HASH_COUNT; i++)
		if ((mask & (1u << i)) && alg_ids[i] && !cng_open (cng[i], alg_ids[i]))
		{
			res->error = "hash provider error";
			return;
		}
	if (mask & BACKEND_HASH_CRC32)
		crc32_fill (crc32_table);
	if (mask & BACKEND_HASH_CRC64)
		crc64_fill (crc64_table);
	if ((mask & BACKEND_HASH_BLAKE2SP) && blake2sp_init (&blake2sp, BLAKE2S_OUTBYTES) < 0)
	{
		res->error = "hash provider error";
		return;
	}
	if (mask & BACKEND_HASH_BLAKE3)
	{
		blake3.reset (rover_blake3_new ());
		if (!blake3)
		{
			res->error = "out of memory";
			return;
		}
	}

	rover_file *f = rover_file_open (task.path.c_str ());
	if (!f)
	{
		set_error (res, "cannot open file");
		return;
	}
	UINT64 total = rover_file_size (f);
	UINT64 done = 0;
	std::vector<char> buf ((size_t) 1 << 20);
	ULONGLONG last_tick = GetTickCount64 ();
	for (;;)
	{
		if (g_cancel.load (std::memory_order_relaxed))
		{
			rover_file_close (f);
			res->error = "hash cancelled";
			return;
		}
		service_requests ();
		long long r = rover_file_read (f, buf.data (), buf.size ());
		if (r < 0)
		{
			set_error (res, "read error");
			rover_file_close (f);
			return;
		}
		if (r == 0)
			break;
		for (int i = 0; i < BACKEND_HASH_COUNT; i++)
			if ((mask & (1u << i)) && alg_ids[i] && BCryptHashData (cng[i].hash, (PUCHAR) buf.data (), (ULONG) r, 0) < 0)
			{
				rover_file_close (f);
				res->error = "hash provider error";
				return;
			}
		if (mask & BACKEND_HASH_CRC32)
			for (long long i = 0; i < r; i++)
				crc32 = crc32_table[(crc32 ^ (UCHAR) buf[(size_t) i]) & 0xff] ^ (crc32 >> 8);
		if (mask & BACKEND_HASH_CRC64)
			for (long long i = 0; i < r; i++)
				crc64 = crc64_table[(crc64 ^ (UCHAR) buf[(size_t) i]) & 0xff] ^ (crc64 >> 8);
		if (mask & BACKEND_HASH_BLAKE2SP)
			blake2sp_update (&blake2sp, buf.data (), (size_t) r);
		if (blake3)
			rover_blake3_update (blake3.get (), buf.data (), (size_t) r);

		done += (UINT64) r;
		ULONGLONG now = GetTickCount64 ();
		if (now - last_tick >= 100)
		{
			last_tick = now;
			post_item_progress (seq, task.path, total ? (int) (done * 100 / total) : 0);
		}
	}
	rover_file_close (f);

	for (int i = 0; i < BACKEND_HASH_COUNT; i++)
	{
		if (!(mask & (1u << i)) || !alg_ids[i])
			continue;
		UCHAR digest[64];
		if (BCryptFinishHash (cng[i].hash, digest, cng[i].digest_len, 0) < 0)
		{
			res->error = "hash provider error";
			return;
		}
		res->hash[i] = hex_bytes (digest, cng[i].digest_len);
	}
	if (mask & BACKEND_HASH_CRC32)
	{
		char text[16];
		snprintf (text, sizeof (text), "%08lx", (unsigned long) (crc32 ^ 0xffffffffUL));
		res->hash[2] = text;
	}
	if (mask & BACKEND_HASH_CRC64)
	{
		char text[24];
		snprintf (text, sizeof (text), "%016llx", (unsigned long long) (crc64 ^ ~0ULL));
		res->hash[3] = text;
	}
	if (mask & BACKEND_HASH_BLAKE2SP)
	{
		UCHAR digest[BLAKE2S_OUTBYTES];
		blake2sp_final (&blake2sp, digest, sizeof (digest));
		res->hash[6] = hex_bytes (digest, sizeof (digest));
	}
	if (blake3)
	{
		UCHAR digest[ROVER_BLAKE3_LEN];
		rover_blake3_final (blake3.get (), digest);
		res->hash[7] = hex_bytes (digest, ROVER_BLAKE3_LEN);
	}
	post_item_progress (seq, task.path, 100);
}

/* Hex/text viewers: read LENGTH bytes at OFFSET.  A request past EOF
   is not an error -- the viewer sizes itself from file_size and a
   short or empty read simply ends the listing.  */
void
run_read_chunk (const read_chunk_task &task, backend_result *res)
{
	if (task.source && task.source != source_generation.load ())
	{
		res->error = "Source changed";
		return;
	}
	rover_file *f = rover_file_open (task.path.c_str ());

	if (!f)
	{
		set_error (res, "cannot open file");
		return;
	}
	res->file_size = rover_file_size (f);
	if (task.limit != BACKEND_SIZE_UNKNOWN && task.limit < res->file_size)
		res->file_size = task.limit;
	UINT64 remain = task.offset < res->file_size ? res->file_size - task.offset : 0;
	size_t want = (size_t) (remain < task.length ? remain : task.length);
	if (want && rover_file_seek (f, task.offset))
	{
		set_error (res, "seek error");
		rover_file_close (f);
		return;
	}
	res->data.resize (want);
	size_t got = 0;
	while (got < want)
	{
		/* The text viewer asks for megabytes; keep dokan served
		   and shutdown responsive between fs reads.  */
		if (g_cancel.load (std::memory_order_relaxed))
			break;
		service_requests ();
		long long r = rover_file_read (f, res->data.data () + got, want - got);
		if (r < 0)
		{
			set_error (res, "read error");
			res->data.clear ();
			rover_file_close (f);
			return;
		}
		if (r == 0)
			break;
		got += (size_t) r;
	}
	res->data.resize (got);
	rover_file_close (f);
}

/* Progress for the unlock KDF (Argon2/PBKDF2).  A non-capturing callback
   so it fits rover_set_crypto_progress; the seq + throttle live in the
   ctx passed as data.  */
struct crypto_prog_ctx
{
	UINT seq;
	ULONGLONG last_tick;
};

void
crypto_progress (unsigned long long done, unsigned long long total, void *data)
{
	auto *ctx = static_cast<crypto_prog_ctx *> (data);
	ULONGLONG now = GetTickCount64 ();

	if (now - ctx->last_tick < 100)
		return;
	ctx->last_tick = now;

	backend_progress *p = new backend_progress;
	p->seq = ctx->seq;
	p->percent = total ? (int) (done * 100 / total) : 0;
	p->file_index = 1;
	p->file_total = 1;
	if (!PostMessageW (g_notify, WM_APP_TASK_PROGRESS, ctx->seq, (LPARAM) p))
		delete p;
}

/* Cryptodisk unlock: hand the passphrase/keyfile bytes to grub and, on
   success, report the resulting "cryptoN" device so the GUI can refresh
   and browse into it.  The key derivation can be slow (Argon2), so drive
   a progress bar through the crypto progress hook while it runs.  */
void
run_crypto_unlock (const crypto_unlock_task &task, backend_result *res)
{
	char dev[64] = { 0 };
	crypto_prog_ctx ctx = { res->seq, 0 };

	rover_set_crypto_progress (crypto_progress, &ctx);
	if (rover_crypto_unlock (task.path.c_str (), task.key.data (), task.key.size (), dev, sizeof (dev)))
		set_error (res, "cannot unlock volume");
	else
		res->path = dev;
	rover_set_crypto_progress (nullptr, nullptr);
}

/* For VeraCrypt/TrueCrypt volumes, which additionally need the
   parameters that are not stored in the volume.
   Key files were already folded into task.key by the dialog.  */
void
run_veracrypt_unlock (const veracrypt_unlock_task &task, backend_result *res)
{
	char dev[64] = { 0 };
	crypto_prog_ctx ctx = { res->seq, 0 };

	rover_set_crypto_progress (crypto_progress, &ctx);
	if (rover_veracrypt_unlock (task.path.c_str (), task.key.data (), task.key.size (),
		task.pim, task.prf, task.vc_flags, dev, sizeof (dev)))
		set_error (res, "cannot unlock volume");
	else
		res->path = dev;
	rover_set_crypto_progress (nullptr, nullptr);
}

/* Plain dm-crypt volumes: no header, so every parameter comes from the
   dialog and a wrong one yields garbage rather than an error.  */
void
run_plainmount_unlock (const plainmount_unlock_task &task, backend_result *res)
{
	char dev[64] = { 0 };

	if (rover_plainmount_unlock (task.path.c_str (), task.cipher.c_str (),
				     task.hash.c_str (), task.key_bits,
				     task.sector_size, task.offset, task.skip,
				     task.key.data (), task.key.size (),
				     task.keyfile ? ROVER_PM_KEYFILE : 0u, nullptr,
				     dev, sizeof (dev)))
		set_error (res, "cannot mount volume");
	else
		res->path = dev;
}

void
run_payload (const enum_disks_task &, UINT, backend_result *res)
{
	res->type = backend_task_type::enum_disks;
	rover_enum_disks (enum_disk_hook, &res->disks);
	std::sort (res->disks.begin (), res->disks.end (),
		[] (const backend_diskent &a, const backend_diskent &b)
		{
			return rover_sort::natural_less (a.name, b.name);
		});
}

void
run_payload (const list_dir_task &task, UINT, backend_result *res)
{
	res->type = backend_task_type::list_dir;
	run_list_dir (task.path, res);
}

void
run_payload (const list_sizes_task &task, UINT, backend_result *res)
{
	res->type = backend_task_type::list_sizes;
	run_list_sizes (task, res);
}

void
run_payload (const extract_task &task, UINT seq, backend_result *res)
{
	res->type = backend_task_type::extract;
	run_extract (task, seq, res);
}

void
run_payload (const export_image_task &task, UINT seq, backend_result *res)
{
	res->type = backend_task_type::export_image;
	res->path = task.path;
	run_export_image (task, seq, res);
}

void
run_payload (const loopback_add_task &task, UINT, backend_result *res)
{
	res->type = backend_task_type::loopback_add;
	std::string dev = "loop" + std::to_string (g_loop_seq);
	if (rover_loopback_add (dev.c_str (), task.path.c_str (), task.decompress ? 1 : 0))
		set_error (res, "cannot mount image");
	else
	{
		g_loop_seq++;
		res->path = dev;
	}
}

void
run_payload (const loopback_del_task &task, UINT, backend_result *res)
{
	res->type = backend_task_type::loopback_del;
	res->path = task.path;
	drop_streams ();
	if (rover_loopback_del (task.path.c_str ()))
		set_error (res, "cannot unmount device");
}

void
run_payload (const winfile_add_task &task, UINT, backend_result *res)
{
	res->type = backend_task_type::winfile_add;
	/* The image lives on the Windows filesystem, which has no grub
	   device.  Do not enter one of our own Dokan mounts here: its
	   worker waits for this backend thread, which would deadlock.  */
	std::string dev = "img" + std::to_string (g_img_seq);
	if (dokanfs_owns_path (task.path))
		set_error (res, "cannot mount an image through FsRover's own drive-letter mount; use Mount as disk instead");
	else if (rover_winfile_add (dev.c_str (), narrow (task.path).c_str (),
		task.decompress ? 1 : 0))
		set_error (res, "cannot mount image");
	else
	{
		g_img_seq++;
		res->path = dev;
	}
}

void
run_payload (const winfile_del_task &task, UINT, backend_result *res)
{
	res->type = backend_task_type::winfile_del;
	res->path = task.path;
	drop_streams ();
	if (rover_winfile_del (task.path.c_str ()))
		set_error (res, "cannot unmount device");
}

int
lost_collect (const rover_lost_part *part, void *data)
{
	backend_lost_part p;

	p.offset = part->offset;
	p.size = part->size;
	p.type = part->type;
	p.fs = part->fs ? part->fs : "";
	p.label = part->label ? part->label : "";
	p.fs_uuid = part->fs_uuid ? part->fs_uuid : "";
	p.flags = part->flags;
	p.window = part->window;
	for (unsigned int i = 0; i < part->remap_count; i++)
		p.remap.push_back ({ part->remap[i].target, part->remap[i].source,
			part->remap[i].length });
	static_cast<backend_result *> (data)->lost_parts.push_back (std::move (p));
	return 0;
}

/* One slice of a lost partition search; the first also opens it.  */
void
run_payload (const lost_scan_task &task, UINT, backend_result *res)
{
	/* Bytes of the device one slice covers: a few dozen candidate
	   reads where nothing is found, so the queue keeps moving.  */
	constexpr unsigned long long slice = 64ULL << 20;
	backend_lost_scan &state = *task.state;
	auto *scan = static_cast<rover_lost_scan *> (state.scan);
	int more = 0;

	res->type = backend_task_type::lost_scan;
	res->path = task.device;
	if (state.cancelled.load ())
		goto done;
	if (!state.started)
	{
		state.started = true;
		scan = rover_lost_scan_begin (task.device.c_str (), task.flags);
		state.scan = scan;
		if (!scan)
		{
			set_error (res, "cannot search device");
			goto done;
		}
	}
	if (!scan)
		goto done;
	more = rover_lost_scan_step (scan, slice, lost_collect, res);
	rover_lost_scan_progress (scan, &res->lost_done, &res->lost_total);
	if (more > 0)
		return;
	if (more < 0)
		set_error (res, "lost partition search failed");

done:
	res->lost_finished = true;
	if (scan)
	{
		rover_lost_scan_end (scan);
		state.scan = nullptr;
	}
}

void
run_payload (const lost_add_task &task, UINT, backend_result *res)
{
	res->type = backend_task_type::lost_add;
	std::string dev = "lost" + std::to_string (g_lost_seq);
	std::vector<rover_lost_remap> remap;
	for (const backend_lost_remap &r : task.remap)
		remap.push_back ({ r.target, r.source, r.length });
	if (rover_lost_add_ex (dev.c_str (), task.parent.c_str (), task.offset, task.size,
		remap.data (), (unsigned int) remap.size ()))
		set_error (res, "cannot open lost partition");
	else
	{
		g_lost_seq++;
		res->path = dev;
	}
}

void
run_payload (const lost_del_task &task, UINT, backend_result *res)
{
	res->type = backend_task_type::lost_del;
	res->path = task.path;
	drop_streams ();
	if (rover_lost_del (task.path.c_str ()))
		set_error (res, "cannot unmount device");
}

int
file_map_cancelled (void *opaque)
{
	auto *state = static_cast<std::pair<const file_map_task *, backend_result *> *> (opaque);
	return state->first->cancelled->load ();
}

int
file_map_collect (const rover_map_extent *e, void *opaque)
{
	auto *state = static_cast<std::pair<const file_map_task *, backend_result *> *> (opaque);
	auto *res = state->second;
	if (state->first->cancelled->load () || res->map_rows.size () >= 100000)
		return 1;
	const std::string group = std::to_string (++res->map_groups);
	for (unsigned i = 0; i < (e->storage_count ? e->storage_count : 1); i++)
	{
		if (res->map_rows.size () >= 100000) return 1;
		res->map_rows.push_back (file_map_columns (*e, i,
			res->path.substr (0, res->path.find (')') + 1), group));
		backend_map_info info;
		info.group = res->map_groups;
		info.offset = e->logical_offset;
		info.length = e->logical_length;
		info.flags = e->flags;
		info.first = i == 0;
		if (e->storage_count)
		{
			info.storage = true;
			info.storage_offset = e->storage[i].offset;
			info.storage_length = e->storage[i].length;
			info.fs_logical = e->storage[i].address_space == ROVER_MAP_FS_LOGICAL;
		}
		res->map_info.push_back (info);
	}
	return 0;
}

void
run_payload (const file_map_task &task, UINT, backend_result *res)
{
	res->type = backend_task_type::file_map;
	res->path = task.path;
	if (task.cancelled->load ()) { res->map_stopped = true; return; }
	rover_file *f = rover_file_open (task.path.c_str ());
	if (!f) { set_error (res, "cannot open file for mapping"); return; }
	res->file_size = rover_file_size (f);
	std::pair<const file_map_task *, backend_result *> state { &task, res };
	int stopped = 0;
	if (rover_file_map_range_ex (f, 0, res->file_size, file_map_collect, &state,
		file_map_cancelled, &state, &stopped))
		set_error (res, "file mapping failed");
	res->map_stopped = stopped != 0;
	rover_file_close (f);
}

void
run_payload (const file_props_task &task, UINT, backend_result *res)
{
	res->type = backend_task_type::file_props;
	res->path = task.path;
	run_file_props (task.path, res);
}

void
run_payload (const hash_file_task &task, UINT seq, backend_result *res)
{
	res->type = backend_task_type::hash_file;
	res->path = task.path;
	run_hash_file (task, seq, res);
}

void
run_payload (const read_chunk_task &task, UINT, backend_result *res)
{
	res->type = backend_task_type::read_chunk;
	res->path = task.path;
	run_read_chunk (task, res);
}

void
run_payload (const crypto_unlock_task &task, UINT, backend_result *res)
{
	res->type = backend_task_type::crypto_unlock;
	run_crypto_unlock (task, res);
}

void
run_payload (const veracrypt_unlock_task &task, UINT, backend_result *res)
{
	res->type = backend_task_type::veracrypt_unlock;
	run_veracrypt_unlock (task, res);
}

void
run_payload (const plainmount_unlock_task &task, UINT, backend_result *res)
{
	res->type = backend_task_type::plainmount_unlock;
	run_plainmount_unlock (task, res);
}

backend_result *
run_task (queued_task &item)
{
	backend_result *res = new backend_result;

	res->seq = item.seq;
	std::visit ([&] (const auto &task)
	{
		run_payload (task, item.seq, res);
	}, item.task);
	return res;
}

unsigned __stdcall
backend_main (void *)
{
	bool notify = false;

	rover_init (g_init_flags);
	{
		std::lock_guard<std::mutex> hold (g_lock);
		if (g_state == backend_state::starting)
		{
			g_state = backend_state::running;
			notify = true;
		}
	}
	if (notify)
		PostMessageW (g_notify, WM_APP_BACKEND_READY, 0, 0);

	for (;;)
	{
		queued_task item;
		bool have_task = false;
		{
			std::unique_lock<std::mutex> hold (g_lock);
			g_wake.wait (hold,
				[]
				{
					return g_stop || !g_queue.empty () || !g_requests.empty ();
				});
			if (g_stop)
				break;
			if (!g_queue.empty ())
			{
				item = std::move (g_queue.front ());
				g_queue.pop_front ();
				have_task = true;
			}
		}

		service_requests ();
		if (!have_task)
			continue;
		if (item.stream)
		{
			try { item.stream->fn (); }
			catch (...) { item.stream->error = std::current_exception (); }
			std::lock_guard<std::mutex> hold (g_lock);
			complete_stream (item.stream);
			continue;
		}
		g_cancel.store (false, std::memory_order_relaxed);
		backend_result *res = run_task (item);
		if (!PostMessageW (g_notify, WM_APP_TASK_DONE, res->seq, (LPARAM) res))
			delete res;
	}

	/* Unblock any straggler before grub state goes away.  */
	service_requests ();
	drop_streams ();
	rover_fini ();
	filetype_shutdown ();
	{
		std::lock_guard<std::mutex> hold (g_lock);
		g_state = backend_state::stopped;
	}
	return 0;
}

} // namespace

backend_support
backend_get_support (void)
{
	backend_support s;

	backend_call ([&s] ()
	{
		rover_enum_support (ROVER_SUPPORT_FS, support_hook, &s.fs);
		rover_enum_support (ROVER_SUPPORT_PARTMAP, support_hook,
			&s.partmap);
		rover_enum_support (ROVER_SUPPORT_DISKFILTER, support_hook,
			&s.diskfilter);
		rover_enum_support (ROVER_SUPPORT_CRYPTODISK, support_hook,
			&s.cryptodisk);
		rover_enum_support (ROVER_SUPPORT_IOFILTER, support_hook,
			&s.iofilter);
	});
	for (auto *v : { &s.fs, &s.partmap, &s.diskfilter, &s.cryptodisk, &s.iofilter })
		std::sort (v->begin (), v->end (),
			[] (const std::string &a, const std::string &b)
			{
				return rover_sort::natural_less (a, b);
			});
	return s;
}

void
backend_set_fs_char_encoding (UINT encoding)
{
	backend_call ([encoding] ()
	{
		rover_set_fs_char_encoding (encoding);
	});
}

std::string
backend_set_efivars (bool on)
{
	std::string error;

	if (!backend_call ([on, &error] ()
	{
		const char *message;

		if (!on)
		{
			drop_streams ();
			rover_efivars_disable ();
			return;
		}
		if (!rover_efivars_enable ())
			return;
		message = rover_last_error ();
		error = message && *message ? message : "unknown error";
	}))
		error = "backend not running";
	return error;
}

bool
backend_start (HWND notify, bool no_windisk)
{
	std::lock_guard<std::mutex> hold (g_lock);

	if (g_state != backend_state::stopped || g_thread)
		return false;
	g_notify = notify;
	g_init_flags = no_windisk ? ROVER_INIT_NO_WINDISK : 0;
	g_stop = false;
	g_cancel.store (false, std::memory_order_relaxed);
	g_state = backend_state::starting;
	g_thread = (HANDLE) _beginthreadex (nullptr, 0, backend_main, nullptr, 0, nullptr);
	if (!g_thread)
	{
		g_state = backend_state::stopped;
		return false;
	}
	return true;
}

bool
backend_stop (void)
{
	HANDLE thread;
	{
		std::lock_guard<std::mutex> hold (g_lock);
		thread = g_thread;
		if (!thread)
			return true;
		if (g_state != backend_state::stopped)
		{
			g_state = backend_state::stopping;
			g_stop = true;
			for (auto &item : g_queue)
				if (item.stream)
					complete_stream (item.stream);
			g_queue.clear ();
		}
	}
	g_cancel.store (true, std::memory_order_relaxed);
	g_wake.notify_one ();
	if (WaitForSingleObject (thread, INFINITE) != WAIT_OBJECT_0)
		return false;
	{
		std::lock_guard<std::mutex> hold (g_lock);
		if (g_thread == thread)
		{
			CloseHandle (g_thread);
			g_thread = nullptr;
		}
		g_state = backend_state::stopped;
		g_stop = false;
		g_requests.clear ();
	}
	return true;
}

UINT
backend_post (backend_task &&task)
{
	UINT seq;
	{
		std::lock_guard<std::mutex> hold (g_lock);
		if (g_state != backend_state::running)
			return 0;
		seq = ++g_seq;
		if (std::holds_alternative<list_dir_task> (task))
			g_latest_list_seq.store (seq, std::memory_order_relaxed);
		g_queue.push_back ({ std::move (task), seq });
	}
	g_wake.notify_one ();
	return seq;
}

void
backend_cancel (void)
{
	g_cancel.store (true, std::memory_order_relaxed);
}

bool
backend_call (const std::function<void ()> &fn)
{
	HANDLE done = CreateEventW (nullptr, TRUE, FALSE, nullptr);
	if (!done)
		return false;
	auto req = std::make_shared<sync_request> (fn, done);
	HANDLE thread_wait = nullptr;
	{
		std::lock_guard<std::mutex> hold (g_lock);
		if (g_state != backend_state::running
		    || !DuplicateHandle (GetCurrentProcess (), g_thread,
			GetCurrentProcess (), &thread_wait, SYNCHRONIZE, FALSE, 0))
			return false;
		g_requests.push_back (req);
	}
	g_wake.notify_one ();
	HANDLE waits[] = { done, thread_wait };
	DWORD wait = WaitForMultipleObjects (2, waits, FALSE, INFINITE);
	CloseHandle (thread_wait);
	if (wait == WAIT_OBJECT_0)
		return true;

	/* The backend exited, or the wait itself failed.  Remove a request
	   that had not been claimed so its captured references cannot run
	   after this call returns.  A claimed request is always completed
	   before the backend thread handle becomes signalled.  */
	{
		std::lock_guard<std::mutex> hold (g_lock);
		auto it = std::find (g_requests.begin (), g_requests.end (), req);
		if (it != g_requests.end ())
			g_requests.erase (it);
	}
	return false;
}

namespace plugins
{
bool
stream_wait_forbidden ()
{
	std::lock_guard<std::mutex> hold (g_lock);
	DWORD id = GetCurrentThreadId ();
	return (g_thread && id == GetThreadId (g_thread))
		|| (g_notify && id == GetWindowThreadProcessId (g_notify, nullptr));
}

size_t
stream_count ()
{
	return stream_files.size ();
}

uint64_t
generation ()
{
	return source_generation.load ();
}

void
invalidate ()
{
	/* Physical removal. Never dereference file objects on the GUI thread. */
	++source_generation;
	revoke_viewers ();
}

void
cancel (rp_job job)
{
	std::lock_guard<std::mutex> lock (g_lock);
	job->cancelled = true;
	for (auto it = g_queue.begin (); it != g_queue.end ();)
	{
		if (it->stream && it->stream->job == job)
		{
			complete_stream (it->stream);
			it = g_queue.erase (it);
		}
		else
			++it;
	}
}

static std::string
bitmap_device (const std::string &path)
{
	size_t start = path.starts_with ("(img") ? 4 : path.starts_with ("(loop") ? 5 : 0;
	if (!start)
		return {};
	auto end = path.find_first_not_of ("0123456789", start);
	if (end == start || end == path.npos)
		return {};
	auto suffix = path[end] == ',' ? path.find_first_not_of (",abcdefghijklmnopqrstuvwxyz0123456789", end) : end;
	if (suffix == path.npos || path.compare (suffix, 2, ")/"))
		return {};
	return path.substr (1, end - 1);
}

bool
bitmap_source (const std::string &path)
{
	return !bitmap_device (path).empty ();
}

// Resolve the complete chain on the owner thread immediately before opening
// the stream. Never send a physical or decrypted parent to a bitmap plugin.
static bool
bitmap_image (const std::string &path)
{
	auto dev = bitmap_device (path);
	for (unsigned depth = 0; depth <= 16; ++depth)
	{
		if (dev.starts_with ("img"))
			return rover_winfile_get_path (dev.c_str ()) != nullptr;
		if (dev.empty ())
			return false;
		auto parent = rover_loopback_get_file (dev.c_str ());
		if (!parent)
			return false;
		dev = bitmap_device (parent);
	}
	return false;
}

static rp_status
io_error (rp_job job)
{
	int code = rover_last_errno ();
	const char *msg = rover_last_error ();
	job->error = std::to_string (code) + ": " + (msg ? msg : "read error");
	return RP_E_IO;
}

rp_status
open (rp_stream stream, rp_job job, const std::string &path,
	uint64_t source, uint64_t limit, bool bitmap)
{
	stream->generation = source;
	stream->owner = stream->viewer ? nullptr : job;
	stream->name = path.substr (path.rfind ('/') + 1);
	rp_status status = RP_E_GONE;
	stream_call (job, [&]
	{
		if (generation () != source || job->cancelled)
			return;
		if (bitmap && !bitmap_image (path))
		{
			status = RP_E_DENIED;
			return;
		}
		auto [it, inserted] = stream_files.emplace (stream, nullptr);
		if (!inserted)
		{
			status = RP_E_BUSY;
			return;
		}
		it->second = rover_file_open (path.c_str ());
		if (!it->second)
		{
			stream_files.erase (it);
			status = io_error (job);
			return;
		}
		++job->backend_opens;
		stream->flags = RP_STREAM_RANDOM;
		if (rover_file_slow_seek (it->second))
			stream->flags |= RP_STREAM_SLOW_SEEK;
		stream->size = (std::min<uint64_t>) (limit, rover_file_size (it->second));
		status = RP_OK;
	});
	if (job->cancelled || generation () != source)
	{
		if (status == RP_OK)
			close (stream);
		return job->cancelled ? RP_E_CANCELLED : RP_E_GONE;
	}
	return status;
}

void
close (rp_stream stream)
{
	stream_call (nullptr, [stream]
	{
		auto it = stream_files.find (stream);
		if (it != stream_files.end ())
		{
			rover_file_close (it->second);
			stream_files.erase (it);
		}
	});
}

static constexpr uint32_t max_read = 1024 * 1024;

static rp_status RP_CALL
get_info (rp_stream stream, rp_stream_info *info)
{
	if (!stream || !info || (stream->viewer && stream != binding.stream))
		return RP_E_INVALID;
	if (info->struct_size < RP_END (rp_stream_info, max_read)
		|| (info->abi_version >> 16) != 1)
		return RP_E_ABI;
	if (stream->generation != generation ())
		return RP_E_GONE;
	info->struct_size = RP_END (rp_stream_info, max_read);
	info->abi_version = RP_ABI_1_0;
	info->name = stream->name.c_str ();
	info->size = stream->size;
	info->flags = stream->flags;
	info->max_read = max_read;
	return RP_OK;
}

static rp_status RP_CALL
read_at (rp_stream stream, rp_job job, uint64_t offset, void *buffer,
	uint32_t length, uint32_t *got)
{
	if (!got)
		return RP_E_INVALID;
	*got = 0;
	if (!stream || !job || (!buffer && length)
		|| offset > UINT64_MAX - length)
		return RP_E_INVALID;
	/* Reject expired viewer tokens before touching the borrowed stream. */
	if (reinterpret_cast<uintptr_t> (job) & 1)
	{
		if (binding.stream != stream || binding.token != job)
			return RP_E_INVALID;
		job = binding.task;
	}
	else if (stream->viewer || job != stream->owner)
		return RP_E_INVALID;
	if (length > max_read)
		return RP_E_LIMIT;
	if (job->cancelled)
		return RP_E_CANCELLED;
	if (generation () != stream->generation)
		return RP_E_GONE;
	if (stream->reading.test_and_set ())
		return RP_E_BUSY;
	struct read_scope
	{
		rp_stream s;
		~read_scope () { s->reading.clear (); }
	} hold { stream };
	if (!length || offset >= stream->size)
		return RP_OK;
	uint32_t count = (uint32_t) (std::min<uint64_t>) (length, stream->size - offset);
	rp_status status = RP_E_GONE;
	uint32_t bytes = 0;
	try
	{
		stream_call (job, [&]
		{
			auto it = stream_files.find (stream);
			if (it == stream_files.end () || generation () != stream->generation || job->cancelled)
				return;
			rover_file *f = it->second;
			if (rover_file_seek (f, offset))
			{
				status = io_error (job);
				return;
			}
			++job->backend_reads;
			long long n = rover_file_read (f, buffer, count);
			if (n < 0)
				status = io_error (job);
			else
			{
				bytes = (uint32_t) n;
				job->backend_bytes += bytes;
				status = RP_OK;
			}
		});
	}
	catch (...) { return RP_E_NOMEM; }
	if (job->cancelled)
		return RP_E_CANCELLED;
	if (generation () != stream->generation)
		return RP_E_GONE;
	*got = bytes;
	return status;
}

static rp_status RP_CALL
retain (rp_stream stream)
{
	if (!stream || (stream->viewer && stream != binding.stream))
		return RP_E_INVALID;
	if (stream->generation != generation ())
		return RP_E_GONE;
	if (stream->references == UINT_MAX)
		return RP_E_LIMIT;
	++stream->references;
	return RP_OK;
}

static void RP_CALL
release (rp_stream stream)
{
	if (stream && (!stream->viewer || stream == binding.stream) && stream->references > 1)
		--stream->references;
}

const rp_stream_api streams = { sizeof (rp_stream_api), RP_ABI_1_0,
	get_info, read_at, retain, release };
} // namespace plugins
