// SPDX-License-Identifier: GPL-3.0-or-later
#include "inspect.h"
#include "isolation.h"
#include "registration.h"
#include "diagnostic.h"
#include <rover.h>
#include <cstring>
#include <memory>

#ifdef _WIN32
#include "windows_package.h"
#include "../../FsRover/strconv.h"
#include "../../FsRover/plugindevice.h"
#else
#include "linux_package.h"
#include "bitmap_source.h"
#include "linux_device.h"
#endif

namespace plugins
{
#ifdef _WIN32
// CliRover has one fixed set of devices for the whole command.
uint64_t generation () { return 1; }
bool devices_allowed () noexcept
{
	try { return FSROVER_ENABLE_ADMIN_FEATURES && bundled_only (); }
	catch (...) { return false; }
}

namespace
{
struct native_package
{
	std::deque<handle> pins;
	std::wstring dir, path;
	std::string json;
	manifest info;
	HMODULE library = nullptr;

	explicit native_package (const std::wstring &folder)
	{
		dir.resize (32768);
		auto n = GetModuleFileNameW (nullptr, dir.data (), (DWORD) dir.size ());
		if (!n || n >= dir.size ())
			throw std::runtime_error ("Cannot locate plugin directory");
		dir.resize (dir.rfind (L'\\', n));
		dir += L"\\plugins\\" + folder;
		pin_parents (dir, pins);
		pins.emplace_back (dir, true);
		pins.emplace_back (dir + L"\\plugin.json");
		json = read_json (dir);
		verify_digest (dir, L"plugin.json", json);
		info = parse_manifest (json);
		auto name = widen (info.module);
		if (info.target != target || name != folder + L".dll")
			throw std::runtime_error ("Wrong bundled plugin target or ID");
		path = dir + L"\\" + name;
		pins.emplace_back (path);
		verify_dll (dir, name, pins.back ().file);
	}

	rp_init_fn load ()
	{
		library = LoadLibraryExW (path.c_str (), nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
		if (!library)
			throw std::runtime_error ("Cannot load bundled plugin");
		auto address = GetProcAddress (library, "rover_plugin_init");
		rp_init_fn init;
		memcpy (&init, &address, sizeof (init));
		return init;
	}

	~native_package () { if (library) FreeLibrary (library); }
};
}
#endif

namespace
{
// Explicit invocation selects only a build-time package. Never use a
// command-line string as a directory, library name or device node.
native_package package_for (const std::string &id)
{
	for (auto &b : bundled)
	{
#ifdef _WIN32
		std::wstring name (b.package);
		if ("org.fsrover." + narrow (name) == id)
			return native_package (name);
#else
		if (b.folder && std::string ("org.fsrover.") + b.folder == id)
			return native_package (b);
#endif
	}
	throw std::runtime_error ("Unknown or unavailable bundled plugin");
}

void check (rp_status status)
{
	if (status)
		throw status;
}

struct source
{
	const inspection &request;
	rp_stream_impl stream;
	rover_file *file = nullptr; // touched only by the owner

	void call (std::function<void ()> fn)
	{
		if (request.dispatch)
			request.dispatch (std::move (fn));
		else
			fn ();
	}

	void open (rp_job job)
	{
		auto slash = request.path.rfind ('/');
		if (slash == request.path.npos || slash + 1 == request.path.size ()
			|| request.path.front () != '(' || request.path.find (")/") == request.path.npos)
			throw rp_status (RP_E_INVALID);
		stream.name = request.path.substr (slash + 1);
		stream.owner = job;
		call ([&]
		{
#ifndef _WIN32
			if (stream.viewer && !bitmap_image (request.path))
				throw rp_status (RP_E_DENIED);
#endif
			file = rover_file_open (request.path.c_str ());
			if (!file)
			{
				if (auto message = rover_last_error ())
					job->error = message;
				throw rp_status (RP_E_IO);
			}
			stream.size = rover_file_size (file);
			if (rover_file_slow_seek (file))
				stream.flags |= RP_STREAM_SLOW_SEEK;
		});
	}

	~source ()
	{
		if (stream.owner)
			call ([&] { if (file) rover_file_close (file); });
	}
};

// Only the thread currently inside this callback may issue stream reads.
thread_local source *active;
constexpr uint32_t max_read = 1 << 20;

rp_status RP_CALL stream_info (rp_stream s, rp_stream_info *out)
{
	if (!active || s != &active->stream || !out)
		return RP_E_INVALID;
	if (!RP_HAS (out, rp_stream_info, max_read, RP_ABI_1_0))
		return RP_E_ABI;
	out->struct_size = RP_STREAM_INFO_V1_0_SIZE;
	out->abi_version = RP_ABI_1_0;
	out->name = s->name.c_str ();
	out->size = s->size;
	out->flags = s->flags;
	out->max_read = max_read;
	return RP_OK;
}

rp_status RP_CALL read_at (rp_stream s, rp_job job, uint64_t offset, void *buf, uint32_t count, uint32_t *got)
try
{
	if (!got)
		return RP_E_INVALID;
	*got = 0;
	auto src = active;
	if (!src || s != &src->stream || job != s->owner || (count && !buf) || offset > UINT64_MAX - count)
		return RP_E_INVALID;
	if (count > max_read)
		return RP_E_LIMIT;
	if (job->cancelled)
		return RP_E_CANCELLED;
	if (!count || offset >= s->size)
		return RP_OK;
	if (s->reading.test_and_set ())
		return RP_E_BUSY;
	struct reset
	{
		rp_stream stream;
		~reset () { stream->reading.clear (); }
	} scope { s };
	count = (uint32_t) (std::min<uint64_t>) (count, s->size - offset);
	rp_status rc = RP_OK;
	src->call ([&]
	{
		if (job->cancelled)
			return;
		auto n = rover_file_seek (src->file, offset) ? -1 : rover_file_read (src->file, buf, count);
		if (n < 0)
		{
			if (auto message = rover_last_error ())
				job->error = message;
			rc = RP_E_IO;
		}
		else
			*got = (uint32_t) n;
	});
	return job->cancelled ? RP_E_CANCELLED : rc;
}
catch (...) { return RP_E_INTERNAL; }

rp_status RP_CALL retain (rp_stream s)
{
	if (!active || s != &active->stream)
		return RP_E_INVALID;
	if (s->references == UINT32_MAX)
		return RP_E_LIMIT;
	++s->references;
	return RP_OK;
}

void RP_CALL release (rp_stream s)
{
	if (active && s == &active->stream && s->references > 1)
		--s->references;
}

const rp_stream_api file_api { sizeof (file_api), RP_ABI_1_0, stream_info, read_at, retain, release };

uint32_t RP_CALL cancelled (rp_job job)
{
	return !job || job->cancelled;
}

void RP_CALL progress (rp_job job, uint64_t done, uint64_t total)
{
	if (auto task = resolve_job (job))
	{
		task->total = total;
		task->done = done;
	}
}

void RP_CALL error (rp_job job, const char *detail)
{
	if (auto task = resolve_job (job); task && detail)
		try { task->error.assign (detail, strnlen (detail, 4096)); }
		catch (...) {}
}

const rp_job_api file_jobs { sizeof (file_jobs), RP_ABI_1_0, cancelled, progress, error };
const rp_job_api disk_jobs { sizeof (disk_jobs), RP_ABI_1_0, device_cancelled, progress, error };

void select_target (const inspection &request, diagnostic &access, disk_target &disk)
{
	if (!devices_allowed ())
		throw rp_status (RP_E_DENIED);
	auto name = request.path;
	if (name.starts_with ('(') && name.ends_with (')'))
		name = name.substr (1, name.size () - 2);
	if (!name.starts_with ("hd") || name.size () <= 2 || name.find_first_not_of ("0123456789", 2) != name.npos)
		throw rp_status (RP_E_INVALID);
	unsigned long long size = request.size;
	rover_block_id block { request.number, request.sequence };
	if (!request.dispatch && rover_host_disk (name.c_str (), &size, &block))
		throw rp_status (RP_E_GONE);
#ifdef _WIN32
	backend_diskent row {};
	row.name = name;
	row.size = size;
	row.dev_id = BACKEND_DEV_WINDISK;
	row.disk_generation = generation ();
	row.disk_object = disk_object (row);
	auto selected = select_disk (row);
	if (!selected)
		throw rp_status (RP_E_GONE);
	disk = *selected;
	if (!access.reserve (disk.number))
		throw rp_status (RP_E_BUSY);
	check (bind_disk (access, disk));
#else
	if (!block.sequence)
		throw rp_status (RP_E_UNSUPPORTED);
	if (!access.reserve (block.number))
		throw rp_status (RP_E_BUSY);
	check (select_block (block.number, block.sequence, disk.block, disk.bus));
	disk.size = size;
	disk.identity = "disk-" + std::to_string (block.sequence);
	if (!access.bind (disk.identity, disk.block.controller.string ()))
		throw rp_status (RP_E_BUSY);
	check (verify_disk (disk));
#endif
}

bool direct (const std::string &id)
{
	return id == "org.fsrover.smart/health" || id == "org.fsrover.flashid/identify";
}

rp_report_impl execute (const inspection &request, rp_job job)
{
	auto split = request.handler.find ('/');
	if (!split || split == request.handler.npos || split + 1 == request.handler.size ())
		throw rp_status (RP_E_INVALID);
	auto id = request.handler.substr (0, split);
	bool device = direct (request.handler);
	if (device ? request.approval != id : !request.approval.empty ())
		throw rp_status (RP_E_DENIED);
	if (device && !devices_allowed ())
		throw rp_status (RP_E_DENIED);

	auto package = package_for (id);
	auto &info = package.info;
	auto entry = std::find_if (info.handlers.begin (), info.handlers.end (), [&] (const handler &h)
	{
		return id == info.id && request.handler == id + "/" + h.id
			&& h.kind == (device ? RP_DEVICE_TOOL : RP_INSPECTOR);
	});
	if (entry == info.handlers.end () || (device && info.handlers.size () != 1))
		throw rp_status (RP_E_UNSUPPORTED);

	diagnostic access;
	disk_target disk;
	source input { request, {} };
	if (device)
	{
		select_target (request, access, disk);
		if (!entry->matches_bus (disk.bus))
			throw rp_status (RP_E_UNSUPPORTED);
	}
	else
		input.open (job);
	if (job->cancelled)
		throw rp_status (RP_E_CANCELLED);
	rp_host_api host { sizeof (host), host_abi, request.locale.c_str (), device ? &disk_jobs : &file_jobs,
		device ? nullptr : &file_api, &reports, device ? &devices : nullptr };
	rp_report_impl report;
	if (!device)
	{
#ifdef _WIN32
		parser_package parser { package.json, package.dir, { widen (info.module) } };
#else
		auto image = package.seal ();
		parser_package parser { package.json, image.fd };
#endif
		active = &input;
		struct reset { ~reset () { active = nullptr; } } guard;
		parser_session session;
		check (session.start (parser, *entry, host, job, &input.stream, &report));
		if (job->cancelled)
			throw rp_status (RP_E_CANCELLED);
		return report;
	}
	auto init = package.load ();
	if (!init)
		throw rp_status (RP_E_ABI);
	rp_plugin_api api {};
	struct cleanup
	{
		rp_plugin_api &api;
		~cleanup ()
		{
			active = nullptr;
			if (api.shutdown)
				try { api.shutdown (api.module); } catch (...) {}
		}
	} scope { api };
	std::vector<const rp_handler *> handlers;
	register_module (init, host, info, api, handlers, package.library);
	auto h = handlers[entry - info.handlers.begin ()];
	check (verify_disk (disk));
	if (job->cancelled)
		throw rp_status (RP_E_CANCELLED);
	auto rc = run_device (*h, api.module, job, disk, RP_DIAG_OPEN, &report);
	check (verify_disk (disk));
	check (rc);
	if (job->cancelled)
		throw rp_status (RP_E_CANCELLED);
	check (report.finish ());
	return report;
}

std::string render (const rp_report_impl &report)
{
	std::string out;
	for (auto &r : report.records)
	{
		out.append (2 * r.depth, ' ');
		if (r.type == record::kind::group || r.type == record::kind::table)
			out += "[" + r.label + "]\n";
		else if (r.type == record::kind::field)
			out += r.label + ": ";
		if (r.type == record::kind::table)
			out.append (2 * r.depth, ' ');
		for (auto &v : r.values)
		{
			if (&v != &r.values.front ())
				out += '\t';
			if (v.severity != RP_NORMAL)
				out += v.severity == RP_WARN ? "[!] " : "[ERROR] ";
			out += display (v);
		}
		if (!r.values.empty ())
			out += '\n';
	}
	// Never interpret control sequences from untrusted file metadata.
	for (char &c : out)
		if ((unsigned char) c < 32 && c != '\n' && c != '\t')
			c = '?';
	return out;
}

std::string failure (rp_status rc, const rp_job_impl &job)
{
	constexpr const char *names[] = { "", "Incompatible ABI", "Invalid target or argument",
		"Unsupported handler, format or device", "Cannot open or read file", "Cancelled",
		"Source unavailable or changed", "Access denied", "Limit exceeded",
		"Out of memory", "Corrupt input", "Device busy", "Internal error" };
	std::string error = rc < 0 && rc >= RP_E_INTERNAL ? names[-rc] : "Plugin failure";
	error += " (" + std::to_string (rc) + ")";
	if (!job.error.empty ())
		error += ": " + job.error;
	return error;
}
}

std::string inspection_result::format (bool json) const
{
	return json ? report.json () : render (report);
}

inspection_result run_inspection (const inspection &request, rp_job_impl &job)
try
{
	auto report = execute (request, &job);
	return { std::move (report), {} };
}
catch (rp_status rc)
{
	return { {}, failure (rc, job) };
}
catch (const std::exception &e) { return { {}, e.what () }; }
catch (...) { return { {}, "Plugin failure" }; }

#ifndef _WIN32
std::string run_bitmap (const inspection &request, rp_job_impl &job,
	const std::function<rp_status (parser_session &)> &drive)
try
{
	auto package = package_for (request.handler.substr (0, request.handler.find ('/')));
	const auto &info = package.info;
	auto entry = std::find_if (info.handlers.begin (), info.handlers.end (), [&] (const handler &h)
	{
		return h.kind == RP_VIEWER && request.handler == info.id + "/" + h.id;
	});
	if (entry == info.handlers.end () || !request.approval.empty ())
		throw rp_status (RP_E_UNSUPPORTED);
	auto image = package.seal ();
	source input { request, {} };
	input.stream.viewer = true;
	input.open (&job);
	if (job.cancelled)
		throw rp_status (RP_E_CANCELLED);
	rp_host_api host { sizeof (host), host_abi, request.locale.c_str (), &file_jobs, &file_api, nullptr, nullptr };
	active = &input;
	struct reset { ~reset () { active = nullptr; } } guard;
	parser_session session;
	check (session.start ({ package.json, image.fd }, *entry, host, &job, &input.stream));
	auto status = drive (session);
	auto closed = session.close (status ? nullptr : &job);
	check (status);
	check (closed);
	return {};
}
catch (rp_status rc) { return failure (rc, job); }
catch (const std::exception &e) { return e.what (); }
catch (...) { return "Plugin failure"; }

static bool read_preview_prefix (const std::string &path, size_t needed, std::string &prefix, std::string *error)
{
	auto failed = [&]
	{
		if (error)
		{
			auto message = rover_last_error ();
			*error = message && *message ? message : "Cannot read preview signature";
		}
		return false;
	};
	std::unique_ptr<rover_file, decltype (&rover_file_close)> file (rover_file_open (path.c_str ()), rover_file_close);
	if (!file)
		return failed ();
	prefix.resize (std::min<uint64_t> (needed, rover_file_size (file.get ())));
	size_t used = 0;
	while (used < prefix.size ())
	{
		auto n = rover_file_read (file.get (), prefix.data () + used, prefix.size () - used);
		if (n < 0)
			return failed ();
		if (!n)
			break;
		used += size_t (n);
	}
	prefix.resize (used);
	return true;
}

std::vector<choice> inspection_choices (uint32_t kind, const std::string &path, std::string *error)
{
	std::vector<choice> choices, pending;
	if (error)
		error->clear ();
	if ((kind == RP_DEVICE_TOOL && !devices_allowed ()) || (kind == RP_VIEWER && !path.empty () && !bitmap_image (path)))
		return choices;
	size_t needed = 0;
	for (auto &b : bundled)
	{
		if (!b.folder)
			continue;
		try
		{
			native_package package (b);
			if (!package.available ())
				continue;
			for (auto &h : package.info.handlers)
			{
				if (h.kind != kind)
					continue;
				auto id = package.info.id + "/" + h.id;
				if (kind == RP_INSPECTOR || (kind == RP_DEVICE_TOOL && direct (id))
					|| (kind == RP_VIEWER && (path.empty () || h.matches_name (path))))
					choices.push_back ({ std::move (id), std::move (h) });
				else if (kind == RP_VIEWER && !h.signatures.empty ())
				{
					for (auto &sig : h.signatures)
						needed = std::max (needed, sig.offset + sig.bytes.size ());
					pending.push_back ({ std::move (id), std::move (h) });
				}
			}
		}
		catch (const std::exception &) {} // optional package absent or invalid
	}
	if (pending.empty ())
		return choices;

	// Share one prefix across unmatched viewers. The manifest caps the end
	// of every signature at 64 KiB. The parser checks the chosen file again.
	std::string prefix;
	if (!read_preview_prefix (path, needed, prefix, error))
		return {};
	for (auto &item : pending)
		if (item.entry.matches_prefix (prefix))
			choices.push_back (std::move (item));
	return choices;
}
#endif
}
