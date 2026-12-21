// SPDX-License-Identifier: GPL-3.0-or-later
#include <windows.h>
#include "pluginhost.h"
#include "cng_hash.h"
#include "strconv.h"
#include <algorithm>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <set>
#include <stdexcept>
#include <thread>

namespace plugins
{
namespace
{
#if defined(_M_ARM64)
constexpr char target[] = "windows-arm64";
#elif defined(_M_X64)
constexpr char target[] = "windows-x64";
#else
constexpr char target[] = "windows-x86";
#endif

struct handle
{
	HANDLE file;
	explicit handle (const std::wstring &path, bool directory = false)
	{
		/* Metadata-only opens do not prevent directory renames. */
		DWORD access = directory ? FILE_READ_ATTRIBUTES | FILE_TRAVERSE : GENERIC_READ;
		file = CreateFileW (path.c_str (), access,
			FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT
			| (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0), nullptr);
		BY_HANDLE_FILE_INFORMATION info {};
		if (file == INVALID_HANDLE_VALUE || !GetFileInformationByHandle (file, &info)
			|| GetFileType (file) != FILE_TYPE_DISK
			|| (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
				!= (directory ? FILE_ATTRIBUTE_DIRECTORY : 0u))
		{
			if (file != INVALID_HANDLE_VALUE)
				CloseHandle (file);
			throw std::runtime_error ("Missing, redirected or inaccessible package file");
		}
	}
	~handle () { CloseHandle (file); }
	handle (const handle &) = delete;
	handle &operator= (const handle &) = delete;
};

template<class Fn>
void enumerate (const std::wstring &pattern, Fn fn)
{
	WIN32_FIND_DATAW data;
	HANDLE search = FindFirstFileW (pattern.c_str (), &data);
	if (search == INVALID_HANDLE_VALUE)
	{
		if (GetLastError () != ERROR_FILE_NOT_FOUND)
			throw std::runtime_error ("Cannot enumerate packages");
		return;
	}
	struct cleanup
	{
		HANDLE search;
		~cleanup () { FindClose (search); }
	} guard { search };
	do
	{
		if (wcscmp (data.cFileName, L".") && wcscmp (data.cFileName, L".."))
			fn (data);
	} while (FindNextFileW (search, &data));
	if (GetLastError () != ERROR_NO_MORE_FILES)
		throw std::runtime_error ("Incomplete directory scan");
}

std::string read_json (const std::wstring &dir)
{
	handle file (dir + L"\\plugin.json");
	std::string s (65537, '\0');
	DWORD got = 0;
	if (!ReadFile (file.file, s.data (), (DWORD) s.size (), &got, nullptr) || got > 65536
		|| !MultiByteToWideChar (CP_UTF8, MB_ERR_INVALID_CHARS, s.data (), (int) got, nullptr, 0))
		throw std::runtime_error ("Invalid UTF-8 or manifest size");
	s.resize (got);
	return s;
}

/* A failed token query must never grant the more permissive policy. */
bool bundled_only ()
{
	HANDLE token;
	TOKEN_ELEVATION elevation {};
	DWORD length;
	if (!OpenProcessToken (GetCurrentProcess (), TOKEN_QUERY, &token))
		throw std::runtime_error ("Cannot query process token");
	BOOL ok = GetTokenInformation (token, TokenElevation, &elevation, sizeof (elevation), &length);
	CloseHandle (token);
	if (!ok)
		throw std::runtime_error ("Cannot query token elevation");
	return elevation.TokenIsElevated != 0;
}

struct bundled_file
{
	const wchar_t *package, *name;
	const char *sha256;
};

constexpr bundled_file bundled[] = {
#include <bundled_plugins.inc>
};

void verify_digest (const std::wstring &dir, const std::wstring &name, const std::string &bytes)
{
	auto folder = dir.substr (dir.rfind (L'\\') + 1);
	for (auto &file : bundled)
		if (folder == file.package && name == file.name)
		{
			cng_hash h;
			UCHAR digest[32];
			if (!cng_open (h, BCRYPT_SHA256_ALGORITHM)
				|| BCryptHashData (h.hash, (PUCHAR) bytes.data (), (ULONG) bytes.size (), 0) < 0
				|| BCryptFinishHash (h.hash, digest, sizeof (digest), 0) < 0)
				throw std::runtime_error ("SHA-256 unavailable");
			if (_stricmp (file.sha256, hex_bytes (digest, sizeof (digest)).c_str ()))
				throw std::runtime_error (name == L"plugin.json"
					? "Bundled manifest SHA-256 mismatch" : "Bundled DLL SHA-256 mismatch");
			return;
		}
	throw std::runtime_error ("Administrator mode requires a bundled plugin");
}

std::set<std::wstring> libraries (const std::wstring &dir)
{
	std::set<std::wstring> names;
	enumerate (dir + L"\\*.dll", [&] (const auto &data)
	{
		if (names.size () >= 128)
			throw std::runtime_error ("Too many DLLs");
		names.insert (data.cFileName);
	});
	return names;
}

/* Shipped inspectors are self-contained. Never add their directory to
   the dependency search path, even after checking the current DLL set. */
void verify_dll (const std::wstring &dir, const std::wstring &name, HANDLE file)
{
	if (libraries (dir) != std::set<std::wstring> { name })
		throw std::runtime_error ("Unexpected or missing DLL in bundled package");
	LARGE_INTEGER size;
	/* Bound discovery work even if a package contains a huge file. */
	if (!GetFileSizeEx (file, &size) || size.QuadPart <= 0 || size.QuadPart > 16 * 1024 * 1024)
		throw std::runtime_error ("Invalid bundled DLL size");
	std::string bytes ((size_t) size.QuadPart, '\0');
	DWORD got;
	if (!ReadFile (file, bytes.data (), (DWORD) bytes.size (), &got, nullptr) || got != bytes.size ())
		throw std::runtime_error ("Cannot read bundled DLL");
	verify_digest (dir, name, bytes);
}

uint32_t RP_CALL cancelled (rp_job job)
{
	return !job || job->cancelled;
}

void RP_CALL progress (rp_job job, uint64_t done, uint64_t total)
{
	if (job)
	{
		job->total = total;
		job->done = done;
	}
}

void RP_CALL error (rp_job job, const char *detail)
{
	if (job && detail)
		try { job->error.assign (detail, strnlen (detail, 4096)); }
		catch (...) {}
}

template<class T>
bool valid (const T *p, size_t end)
{
	return p && p->struct_size >= end && p->abi_version == RP_ABI_1_0;
}

bool valid_handler (const rp_handler *h)
{
	if (!valid (h, RP_END (rp_handler, device_tool)) || !h->id || !h->name || !*h->name)
		return false;
	auto v = h->viewer;
	auto i = h->inspector;
	auto d = h->device_tool;
	switch (h->kind)
	{
	case RP_VIEWER:
		return !i && !d && valid (v, RP_END (rp_viewer_api, close))
			&& v->open && v->page_count && v->page_info && v->render && v->close;
	case RP_INSPECTOR:
		return !v && !d && valid (i, RP_END (rp_inspector_api, inspect)) && i->inspect;
	case RP_DEVICE_TOOL:
		return !v && !i && !h->probe && valid (d, RP_END (rp_device_tool_api, run)) && d->run;
	default:
		return false;
	}
}
} // namespace

const rp_job_api jobs = { sizeof (rp_job_api), RP_ABI_1_0, cancelled, progress, error };

std::vector<package> discover (const std::wstring &root)
{
	std::vector<package> packages;
	if (GetFileAttributesW (root.c_str ()) == INVALID_FILE_ATTRIBUTES)
		return packages;
	try
	{
		bool restricted = bundled_only ();
		handle pinned (root, true);
		enumerate (root + L"\\*", [&] (const auto &data)
		{
			if (!(data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
				return;
			if (packages.size () == 256)
				throw std::runtime_error ("Too many packages");
			auto &p = packages.emplace_back ();
			p.directory = root + L"\\" + data.cFileName;
			try
			{
				handle folder (p.directory, true);
				p.json = read_json (p.directory);
				if (restricted)
					verify_digest (p.directory, L"plugin.json", p.json);
				p.info = parse_manifest (p.json);
				if (p.info.target != target)
					p.problem = "Wrong target architecture";
				else if (!(p.info.capabilities & RP_CAP_INSPECTOR))
					p.problem = "No Inspector (P1)";
				else
				{
					auto name = widen (p.info.module);
					handle dll (p.directory + L"\\" + name);
					if (restricted)
						verify_dll (p.directory, name, dll.file);
				}
			}
			catch (const std::exception &e) { p.problem = e.what (); }
		});
		for (auto &p : packages)
			for (auto &other : packages)
				if (&p != &other && !p.info.id.empty () && p.info.id == other.info.id)
					p.problem = "Duplicate plugin ID";
	}
	catch (const std::exception &e)
	{
		packages.clear ();
		packages.emplace_back ().problem = e.what ();
	}
	return packages;
}

/* Session approval pins the directory, manifest and private DLLs against
   replacement. Actual loading and every ABI call use this module's lane. */
class module
{
	std::wstring dir, path;
	std::string json, locale;
	manifest info;
	std::set<std::wstring> dlls;
	std::deque<handle> pins;
	const bool restricted = bundled_only ();
	rp_host_api host {};
	rp_plugin_api api {};
	HMODULE library = nullptr;
	std::vector<const rp_handler *> handlers;
	std::mutex lock;
	std::condition_variable wake;
	std::deque<std::packaged_task<result ()>> queue;
	bool stopping = false;
	std::thread thread;
	std::string failure;

	void verify ()
	{
		if (restricted != bundled_only () || read_json (dir) != json
			|| (!restricted && libraries (dir) != dlls))
			throw std::runtime_error ("Package changed or access denied");
		if (restricted)
		{
			verify_digest (dir, L"plugin.json", json);
			handle image (path);
			verify_dll (dir, widen (info.module), image.file);
		}
	}

	void load ()
	{
		verify ();
		DWORD flags = LOAD_LIBRARY_SEARCH_SYSTEM32;
		if (!restricted)
			flags |= LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR;
		library = LoadLibraryExW (path.c_str (), nullptr, flags);
		if (!library)
			throw std::runtime_error ("LoadLibraryEx: " + std::to_string (GetLastError ()));
		auto address = GetProcAddress (library, "rover_plugin_init");
		if (!address)
			throw std::runtime_error ("Missing rover_plugin_init");
		rp_init_fn init;
		memcpy (&init, &address, sizeof (init));
		rp_plugin_api out { sizeof (out), RP_ABI_1_0 };
		auto status = init (RP_ABI_1_0, &host, &out);
		if (status)
			throw std::runtime_error ("rover_plugin_init: " + std::to_string (status));
		if (!valid (&out, RP_END (rp_plugin_api, shutdown))
			|| out.struct_size > sizeof (out) || !out.shutdown)
		{
			/* No verified shutdown entry. Keep the image mapped until exit. */
			library = nullptr;
			throw std::runtime_error ("Invalid plugin ABI or shutdown");
		}
		api = out;
		if (!api.get_handler || !api.id || info.id != api.id || !api.name || !*api.name
			|| !api.version || info.version != api.version || api.capabilities != info.capabilities
			|| api.handler_count != info.handlers.size ())
			throw std::runtime_error ("Plugin descriptor mismatch");
		handlers.resize (api.handler_count);
		for (uint32_t i = 0; i < api.handler_count; ++i)
		{
			const rp_handler *h = nullptr;
			if (api.get_handler (api.module, i, &h) || !valid_handler (h))
				throw std::runtime_error ("Invalid handler table");
			auto it = std::find_if (info.handlers.begin (), info.handlers.end (),
				[h] (const handler &entry) { return entry.id == h->id && entry.kind == h->kind; });
			if (it == info.handlers.end () || handlers[it - info.handlers.begin ()])
				throw std::runtime_error ("Handler mismatch");
			handlers[it - info.handlers.begin ()] = h;
		}
	}

	void shutdown () noexcept
	{
		if (api.shutdown)
			try { api.shutdown (api.module); } catch (...) {}
		api = {};
		if (library)
			FreeLibrary (library);
		library = nullptr;
	}

	rp_status run (const handler &entry, rp_job job, const std::string &file,
		uint64_t source, rp_report report)
	{
		if (job->cancelled)
			return RP_E_CANCELLED;
		if (source != generation ())
			return RP_E_GONE;
		if (!failure.empty ())
			return RP_E_ABI;
		if (!library)
		{
			try { load (); }
			catch (const std::exception &e)
			{
				shutdown ();
				failure = e.what ();
				return RP_E_ABI;
			}
			catch (...)
			{
				shutdown ();
				failure = "Exception during plugin registration";
				return RP_E_ABI;
			}
		}
		const rp_handler *h = nullptr;
		for (auto candidate : handlers)
			if (candidate->kind == RP_INSPECTOR && entry.id == candidate->id)
				h = candidate;
		if (!h)
			return RP_E_UNSUPPORTED;
		rp_stream_impl stream;
		auto status = plugins::open (&stream, job, file, source);
		if (status)
			return status;
		struct scope
		{
			rp_stream s;
			~scope () { plugins::close (s); }
		} guard { &stream };
		report->size = stream.size;
		/* Inspectors are explicitly selected. Use the same extension or
		   signature rules even when there is no custom probe. */
		if (!h->probe && entry.signatures.empty () && !entry.extensions.empty ()
			&& !entry.matches_name (stream.name))
			return RP_E_UNSUPPORTED;
		if (h->probe || !entry.signatures.empty ())
		{
			std::string prefix (65536, '\0');
			uint32_t used = 0;
			while (used < prefix.size ())
			{
				uint32_t n;
				status = streams.read_at (&stream, job, used, prefix.data () + used,
					(uint32_t) prefix.size () - used, &n);
				if (status)
					return status;
				if (!n)
					break;
				used += n;
			}
			prefix.resize (used);
			if (h->probe)
			{
				rp_probe_input input { sizeof (input), RP_ABI_1_0, stream.name.c_str (),
					stream.size, (const uint8_t *) prefix.data (), used };
				uint32_t score = 0;
				status = h->probe (api.module, h->id, &input, &score);
				if (status || !score || score > 100)
					return status ? status : (score ? RP_E_INVALID : RP_E_UNSUPPORTED);
			}
			else if (!entry.matches_name (stream.name) && !entry.matches_prefix (prefix))
				return RP_E_UNSUPPORTED;
		}
		if (job->cancelled)
			return RP_E_CANCELLED;
		status = h->inspector->inspect (api.module, h->id, job, &stream, report);
		if (job->cancelled)
			return RP_E_CANCELLED;
		if (source != generation ())
			return RP_E_GONE;
		if (stream.references != 1)
			return RP_E_INVALID;
		return status ? status : report->finish ();
	}

	void loop ()
	{
		for (;;)
		{
			std::unique_lock<std::mutex> hold (lock);
			wake.wait (hold, [&] { return stopping || !queue.empty (); });
			if (queue.empty ())
				break;
			auto task = std::move (queue.front ());
			queue.pop_front ();
			hold.unlock ();
			task ();
		}
		shutdown ();
	}

public:
	module (const package &p, const std::string &language) : dir (p.directory),
		path (dir + L"\\" + widen (p.info.module)), json (p.json), locale (language), info (p.info)
	{
		if (restricted)
		{
			/* LoadLibraryEx reopens by name. Pin each path component from the
			   local drive down and reject junctions before opening the image. */
			if (dir.size () < 4 || dir[1] != L':' || dir[2] != L'\\'
				|| GetDriveTypeW (dir.substr (0, 3).c_str ()) != DRIVE_FIXED)
				throw std::runtime_error ("Bundled plugins require a fixed local drive");
			for (size_t i = dir.find (L'\\', 3); i != dir.npos; i = dir.find (L'\\', i + 1))
				pins.emplace_back (dir.substr (0, i), true);
		}
		else
			pins.emplace_back (dir.substr (0, dir.rfind (L'\\')), true);
		pins.emplace_back (dir, true);
		pins.emplace_back (dir + L"\\plugin.json");
		pins.emplace_back (path);
		if (!restricted)
		{
			dlls = libraries (dir);
			for (auto &name : dlls)
				pins.emplace_back (dir + L"\\" + name);
		}
		verify ();
		host = { sizeof (host), RP_ABI_1_0, locale.c_str (), &jobs, &streams, &reports, nullptr };
		thread = std::thread ([this] { loop (); });
	}

	~module ()
	{
		{
			std::lock_guard<std::mutex> hold (lock);
			stopping = true;
		}
		wake.notify_one ();
		thread.join ();
	}

	std::future<result> submit (handler h, rp_job job, std::string file, uint64_t source)
	{
		std::lock_guard<std::mutex> hold (lock);
		auto &task = queue.emplace_back ([this, h, job, file, source]
		{
			result r;
			try { r.status = run (h, job, file, source, &r.report); }
			catch (...)
			{
				failure = "Exception during inspection";
				r.status = RP_E_INTERNAL;
			}
			if (r.status)
				r.report = {};
			r.diagnostic = failure;
			return r;
		});
		auto pending = task.get_future ();
		wake.notify_one ();
		return pending;
	}
};

bool enable (package &item, const std::string &locale)
{
	if (!item.problem.empty ())
		return false;
	try
	{
		if (!item.worker)
			item.worker = std::make_shared<module> (item, locale);
		item.enabled = true;
		return true;
	}
	catch (const std::exception &e)
	{
		item.problem = e.what ();
		return false;
	}
}

std::future<result> inspect (package &item, const handler &h, rp_job job,
	const std::string &path, uint64_t source)
{
	if (!item.enabled || !item.worker || h.kind != RP_INSPECTOR)
		throw std::invalid_argument ("Inspector disabled");
	return item.worker->submit (h, job, path, source);
}
} // namespace plugins
