// SPDX-License-Identifier: GPL-3.0-or-later
#include <windows.h>
#include "pluginhost.h"
#include "../common/plugin/isolation.h"
#include "gui.h"
#include "webview.h"
#include "bitmapview.h"
#include "webprotocol.h"
#include "../common/plugin/windows_package.h"
#include "../common/plugin/registration.h"
#include "strconv.h"
#include <algorithm>
#include <deque>
#include <set>
#include <stdexcept>

namespace plugins
{
namespace
{
uint32_t RP_CALL cancelled (rp_job job)
{
	job = resolve_job (job);
	return !job || job->cancelled;
}

void RP_CALL progress (rp_job job, uint64_t done, uint64_t total)
{
	job = resolve_job (job);
	if (job)
	{
		job->total = total;
		job->done = done;
	}
}

void RP_CALL error (rp_job job, const char *detail)
{
	job = resolve_job (job);
	if (job && detail)
		try { job->error.assign (detail, strnlen (detail, 4096)); }
		catch (...) {}
}

} // namespace

const rp_job_api jobs = { sizeof (rp_job_api), RP_ABI_1_0, cancelled, progress, error };

bool devices_allowed () noexcept
{
	try { return FSROVER_ENABLE_ADMIN_FEATURES && !g_cmdline.no_windisk && !g_cmdline.no_plugins && bundled_only (); }
	catch (...) { return false; }
}

bool direct_package (const manifest &m)
{
	// The bundled digest pins the bytes. Allow direct I/O only for a
	// separately reviewed, single-purpose package, never by capability alone.
	if (m.handlers.size () != 1 || m.handlers[0].kind != RP_DEVICE_TOOL)
		return false;
	auto &id = m.handlers[0].id;
	return (m.id == "org.fsrover.smart" && m.module == "smart.dll" && id == "health")
		|| (m.id == "org.fsrover.flashid" && m.module == "flashid.dll" && id == "identify");
}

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
				else if (direct_package (p.info) && (!restricted || !devices_allowed ()))
					p.problem = "Device access unavailable";
				else if (!direct_package (p.info) && !(p.info.capabilities & (RP_CAP_INSPECTOR | RP_CAP_WEB_VIEWER | RP_CAP_VIEWER)))
					p.problem = "No supported handler";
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
	std::string failure;
	/* Last member: drain and unload before destroying any module state. */
	plugin_worker worker { [this] { shutdown (); } };

	void verify ()
	{
		if ((direct_package (info) && (!restricted || !devices_allowed ()))
			|| restricted != bundled_only () || read_json (dir) != json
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
		register_module (init, host, info, api, handlers, library);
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

	friend class web_document;
	friend class bitmap_document;

	rp_status prepare (const handler &entry, const rp_handler *&h)
	{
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
		for (auto candidate : handlers)
			if (candidate->kind == entry.kind && entry.id == candidate->id)
				h = candidate;
		if (!h)
			return RP_E_UNSUPPORTED;
		return RP_OK;
	}

	parser_package parser ()
	{
		verify ();
		parser_package package { json, dir, {} };
		if (restricted)
			package.libraries.push_back (widen (info.module));
		else
			package.libraries.assign (dlls.begin (), dlls.end ());
		return package;
	}

	rp_status run (const handler &entry, rp_job job, const std::string &file,
		uint64_t source, rp_report report)
	{
		if (job->cancelled)
			return RP_E_CANCELLED;
		if (source != generation ())
			return RP_E_GONE;
		parser_package package;
		try { package = parser (); }
		catch (const std::exception &e)
		{
			job->error = e.what ();
			return RP_E_ABI;
		}
		rp_stream_impl stream;
		auto status = plugins::open (&stream, job, file, source);
		if (status)
			return status;
		struct scope
		{
			rp_stream s;
			~scope () { plugins::close (s); }
		} guard { &stream };
		parser_session session;
		status = session.start (package, entry, host, job, &stream, report);
		if (job->cancelled)
			return RP_E_CANCELLED;
		if (source != generation ())
			return RP_E_GONE;
		if (stream.references != 1)
			return RP_E_INVALID;
		return status ? status : report->finish ();
	}

public:
	module (const package &p, const std::string &language) : dir (p.directory),
		path (dir + L"\\" + widen (p.info.module)), json (p.json), locale (language), info (p.info)
	{
		if (restricted)
			pin_parents (dir, pins);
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
		bool direct = direct_package (info);
		static const rp_job_api device_jobs { sizeof (rp_job_api), RP_ABI_1_0, device_cancelled, progress, error };
		host = { sizeof (host), host_abi, locale.c_str (), direct ? &device_jobs : &jobs, direct ? nullptr : &streams,
			&reports, direct ? &devices : nullptr };
	}

	std::future<result> diagnose (handler entry, rp_job job, std::shared_ptr<disk_target> disk, uint32_t action)
	{
		return worker.submit ([this, entry, job, disk, action]
		{
			result r;
			try
			{
				auto check = [&] () -> rp_status
				{
					if (!current (*disk))
						return RP_E_GONE;
					if (!host.devices || !devices_allowed ())
						return RP_E_DENIED;
					return job->cancelled ? RP_E_CANCELLED : RP_OK;
				};
				const rp_handler *h = nullptr;
				r.status = check ();
				// bind_disk has resolved the bus. Direct packages have one handler.
				if (!r.status && !info.handlers.front ().matches_bus (disk->bus))
					r.status = RP_E_UNSUPPORTED;
				if (!r.status)
					r.status = prepare (entry, h);
				if (!r.status)
					r.status = check ();
				if (!r.status)
				{
					r.status = run_device (*h, api.module, job, *disk, action, &r.report);
					if (auto status = verify_disk (*disk))
						r.status = status;
					else if (!r.status)
						r.status = r.report.finish ();
				}
				if (auto status = check ())
					r.status = status;
			}
			catch (...)
			{
				failure = "Exception during device diagnosis";
				r.status = RP_E_INTERNAL;
			}
			if (r.status)
				r.report = {};
			r.diagnostic = failure;
			return r;
		});
	}

	std::future<result> submit (handler h, rp_job job, std::string file, uint64_t source)
	{
		return worker.submit ([this, h, job, file, source]
		{
			result r;
			try { r.status = run (h, job, file, source, &r.report); }
			catch (...)
			{
				r.diagnostic = "Exception during inspection";
				r.status = RP_E_INTERNAL;
			}
			if (r.status)
				r.report = {};
			if (r.status == RP_E_ABI)
				r.diagnostic = job->error;
			return r;
		});
	}
};

struct web_provider
{
	parser_session parser;
};

bool preview_allowed () noexcept
{
	try { return !bundled_only (); }
	catch (...) { return false; }
}

bool preview_source (const std::string &path)
{
	/* Only Windows image devices and their partitions. Exclude decrypted,
	   physical, loopback and composite devices even on direct dispatch. */
	return path.starts_with ("(img") && bitmap_source (path);
}

plugin_worker &bitmap_document::lane (const package &p, const handler &h, const std::string &path)
{
	if (!p.enabled || !p.worker || h.kind != RP_VIEWER || !bitmap_source (path)
		|| p.worker->restricted != bundled_only ())
		throw std::invalid_argument ("Bitmap preview disabled");
	return p.worker->worker;
}

bitmap_document::bitmap_document (const package &p, const handler &entry, const std::string &path, uint64_t source)
	: owner (p.worker), parser (std::make_shared<parser_session> ()),
	session (lane (p, entry, path), path, source, entry.id,
	{
		[m = owner.get (), s = parser, entry] (rp_job job, rp_stream stream)
		{
			return s->start (m->parser (), entry, m->host, job, stream);
		},
		{},
		[s = parser] (rp_job job) { return s->close (job); },
		[s = parser] { return s->failed (); }, true
	})
{
}

std::future<rp_status> bitmap_document::page (std::shared_ptr<bitmap_page> out)
{
	return session.request ([s = parser, out] (rp_job job, rp_stream)
	{
		return s->page (job, out->index, out->count, out->info);
	});
}

std::future<rp_status> bitmap_document::render (std::shared_ptr<bitmap_tile> tile)
{
	return session.request ([s = parser, tile] (rp_job job, rp_stream)
	{
		auto &r = tile->region;
		r.pixels = tile->data.data ();
		r.capacity = tile->data.size ();
		return s->render (job, r);
	});
}

plugin_worker &web_document::lane (const package &p, const handler &h, const std::string &path)
{
	/* Only a module verified under the current token policy may supply
	   resources. Recheck even if this session has loaded the DLL before. */
	if (!p.enabled || !p.worker || h.kind != RP_WEB_VIEWER || !preview_source (path)
		|| p.worker->restricted != bundled_only ())
		throw std::invalid_argument ("Web preview disabled");
	return p.worker->worker;
}

web_document::web_document (const package &p, const handler &entry, const std::string &path, uint64_t source)
	: owner (p.worker), provider (std::make_shared<web_provider> ()),
	session (lane (p, entry, path), path, source, entry.id,
	{
		[m = owner.get (), w = provider, entry] (rp_job job, rp_stream stream) -> rp_status
		{
			return w->parser.start (m->parser (), entry, m->host, job, stream);
		},
		[w = provider] (rp_job job, uint64_t id, uint64_t offset, void *data, uint32_t size, uint32_t *got)
		{
			return w->parser.read (job, id, offset, data, size, got);
		},
		[w = provider] (rp_job job) { return w->parser.close (job); },
		[w = provider] { return w->parser.failed (); }
	})
{
}

std::future<rp_status> web_document::entry (std::shared_ptr<web_info> out)
{
	return session.request ([w = provider, out] (rp_job job, rp_stream) -> rp_status
	{
		auto status = w->parser.entry (job, out->path);
		if (status)
			return status;
		return web::encode (out->path).empty () ? RP_E_INVALID : RP_OK;
	});
}

std::future<rp_status> web_document::lookup (std::shared_ptr<web_info> out)
{
	return session.request ([w = provider, out] (rp_job job, rp_stream) -> rp_status
	{
		auto &r = out->resource;
		std::string mime;
		auto status = w->parser.lookup (job, out->path, mime, r.id, r.size, r.flags);
		if (status)
			return status;
		out->mime = web::mime_type (mime);
		if (out->mime.empty ())
			return RP_E_UNSUPPORTED;
		if (out->mime == "application/pdf")
		{
#if !defined(_M_X64)
			return RP_E_UNSUPPORTED;
#endif
			if (r.size > 16 * 1024 * 1024)
				return RP_E_LIMIT;
		}
		return RP_OK;
	});
}

std::future<result> diagnose (package &item, const handler &h, rp_job job,
	std::shared_ptr<disk_target> disk, uint32_t action)
{
	if (!item.enabled || !item.worker || !direct_package (item.info) || !devices_allowed ()
		|| !disk || !current (*disk) || !job || h.kind != RP_DEVICE_TOOL
		|| (action != RP_DIAG_OPEN && action != RP_DIAG_REFRESH))
		throw std::invalid_argument ("DeviceTool unavailable");
	// Do not queue a conflict behind a blocked call, even in the same
	// module. Metadata I/O also stays off the GUI and GRUB threads.
	auto access = std::make_unique<diagnostic> ();
	if (!access->reserve (disk->number))
	{
		std::promise<result> busy;
		busy.set_value ({ RP_E_BUSY, {}, {} });
		return busy.get_future ();
	}
	return std::async (std::launch::async, [owner = item.worker, h, job, disk, action,
		reservation = std::move (access)] () mutable -> result
	{
		// Destroy before making the future ready, even if the GUI has
		// not yet collected the result.
		auto lease = std::move (reservation);
		try
		{
			if (job->cancelled)
				return { RP_E_CANCELLED, {}, {} };
			if (auto status = bind_disk (*lease, *disk))
				return { status, {}, {} };
			return owner->diagnose (h, job, disk, action).get ();
		}
		catch (...) { return { RP_E_INTERNAL, {}, {} }; }
	});
}

bool enable (package &item, const std::string &locale, bool approve_device)
{
	if (!item.problem.empty () || (direct_package (item.info) && (!approve_device || !devices_allowed ())))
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
