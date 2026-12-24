// SPDX-License-Identifier: GPL-3.0-or-later
#include "wire.h"
#include "registration.h"
#ifdef _WIN32
#include "windows_worker.h"
#else
#include "linux_worker.h"
#endif
#include <cstdlib>

namespace plugins::ipc
{
namespace
{
struct worker
{
	channel link;
	child_image image;
	rp_stream_impl file;
	rp_job token = nullptr;
	rp_plugin_api api {};
	const rp_handler *handler = nullptr;
	rp_view view = nullptr;
	rp_page dimensions {};
	uint32_t current = UINT32_MAX, pages = 0;

	packet callback (message type, object id, const packet &body)
	{
		link.send (type, id, body);
		packet response;
		object target;
		require (link.receive (target, response) == reply && target == id);
		return response;
	}

	void send_report (const rp_report_impl &data)
	{
		packet out;
		for (auto &r : data.records)
		{
			out.put (uint32_t (r.type));
			out.put (r.depth);
			out.text (r.label);
			out.put (uint32_t (r.values.size ()));
			for (auto &v : r.values)
			{
				out.put (v.type);
				out.put (v.severity);
				switch (v.type)
				{
				case RP_BYTES: case RP_TEXT: out.text (v.data); break;
				case RP_I64: case RP_TIME: out.wide (uint64_t (v.integer)); break;
				case RP_F64: out.wide (std::bit_cast<uint64_t> (v.real)); break;
				case RP_RANGE: out.wide (v.number); out.wide (v.length); break;
				default: out.wide (v.number); break;
				}
			}
		}
		for (size_t i = 0; i < out.bytes.size (); i += block)
			link.send (report, snapshot, { out.bytes.substr (i, block) });
	}

	rp_status invoke (message type, packet &args, packet &out)
	{
		auto web = handler->kind == RP_WEB_VIEWER ? handler->web_viewer : nullptr;
		auto viewer = handler->viewer;
		switch (type)
		{
		case entry:
		{
			args.end ();
			require (web && view);
			auto maximum = std::min<uint32_t> (api.abi_version, web->abi_version);
			rp_web_entry e { sizeof (e), maximum, nullptr };
			auto rc = web->get_entry (view, token, &e);
			if (rc)
				return rc;
			if (!RP_VALID_OUTPUT (e, RP_WEB_ENTRY_V1_1_SIZE, RP_ABI_1_1, maximum))
				return RP_E_ABI;
			require (e.path && strnlen (e.path, 2049) <= 2048);
			out.text (e.path);
			break;
		}
		case lookup:
		{
			auto path = args.take (2048);
			args.end ();
			require (web && view);
			auto maximum = std::min<uint32_t> (api.abi_version, web->abi_version);
			rp_web_resource r {};
			r.struct_size = sizeof (r);
			r.abi_version = maximum;
			auto rc = web->get_resource (view, token, path.c_str (), &r);
			if (rc)
				return rc;
			if (!RP_VALID_OUTPUT (r, RP_WEB_RESOURCE_V1_1_SIZE, RP_ABI_1_1, maximum))
				return RP_E_ABI;
			require (r.mime && strnlen (r.mime, 65) <= 64);
			if (r.size == RP_UNKNOWN || !(r.flags & RP_STREAM_RANDOM))
				return RP_E_INVALID;
			out.text (r.mime);
			out.wide (r.id);
			out.wide (r.size);
			out.put (r.flags);
			break;
		}
		case resource:
		{
			auto id = args.number ();
			auto offset = args.number ();
			auto count = args.get ();
			args.end ();
			require (web && view && count <= block && offset <= UINT64_MAX - count);
			out.bytes.resize (count);
			uint32_t got = 0;
			auto rc = web->read_resource (view, token, id, offset, out.bytes.data (), count, &got);
			if (rc)
				return rc;
			require (got <= count);
			out.bytes.resize (got);
			break;
		}
		case page:
		{
			auto index = args.get ();
			args.end ();
			require (viewer && view);
			if (!pages)
			{
				auto rc = viewer->page_count (view, token, &pages);
				if (rc)
					return rc;
			}
			if (index >= pages)
				return RP_E_INVALID;
			auto maximum = std::min<uint32_t> (api.abi_version, viewer->abi_version);
			rp_page info { sizeof (info), maximum, 0, 0 };
			auto rc = viewer->page_info (view, token, index, &info);
			if (rc)
				return rc;
			if (!RP_VALID_OUTPUT (info, RP_PAGE_V1_0_SIZE, RP_ABI_1_0, maximum))
				return RP_E_ABI;
			current = index;
			dimensions = info;
			out.put (pages);
			out.wide (std::bit_cast<uint64_t> (info.width_pt));
			out.wide (std::bit_cast<uint64_t> (info.height_pt));
			break;
		}
		case render:
		{
			rp_tile tile { sizeof (tile), RP_ABI_1_0, args.get (), args.get (), args.get (), args.get (),
				args.get (), args.get (), args.get (), args.number (), image.buffer };
			args.end ();
			require (viewer && view && tile.pixels && current < pages && tile.page == current
				&& tile_bounds (tile, dimensions.width_pt, dimensions.height_pt));
			memset (tile.pixels, 0, size_t (tile.capacity));
			return viewer->render (view, token, &tile);
		}
		case finish:
			args.end ();
			token = nullptr;
			if (view)
			{
				if (web)
					web->close (view);
				else
					viewer->close (view);
				view = nullptr;
			}
			api.shutdown (api.module);
			return file.references == 1 ? RP_OK : RP_E_INVALID;
		default: return RP_E_INVALID;
		}
		return RP_OK;
	}
};

thread_local worker *active;

// No exception may escape through the C ABI. A broken private channel
// is terminal. The parent owns the stream and can roll back the session.
[[noreturn]] void disconnect () { std::_Exit (2); }

uint32_t RP_CALL cancelled (rp_job task)
try
{
	if (!active || !task || task != active->token)
		return 1;
	auto response = active->callback (poll, job, {});
	auto flag = response.get ();
	response.end ();
	return flag;
}
catch (...) { disconnect (); }

void RP_CALL update (rp_job task, uint64_t done, uint64_t total)
try
{
	if (active && task && task == active->token)
	{
		packet body;
		body.wide (done);
		body.wide (total);
		active->link.send (progress, job, body);
	}
}
catch (...) { disconnect (); }

void RP_CALL detail (rp_job task, const char *text)
try
{
	if (active && task && task == active->token && text)
	{
		packet body;
		body.text ({ text, strnlen (text, 4096) });
		active->link.send (error, job, body);
	}
}
catch (...) { disconnect (); }

rp_status RP_CALL metadata (rp_stream s, rp_stream_info *out)
{
	if (!active || s != &active->file || !out)
		return RP_E_INVALID;
	if (!RP_HAS (out, rp_stream_info, max_read, RP_ABI_1_0))
		return RP_E_ABI;
	out->struct_size = RP_STREAM_INFO_V1_0_SIZE;
	out->abi_version = RP_ABI_1_0;
	out->name = s->name.c_str ();
	out->size = s->size;
	out->flags = s->flags;
	out->max_read = block;
	return RP_OK;
}

rp_status RP_CALL read (rp_stream s, rp_job task, uint64_t offset, void *data, uint32_t length, uint32_t *got)
try
{
	if (!got)
		return RP_E_INVALID;
	*got = 0;
	if (!active || s != &active->file || !task || task != active->token
		|| (length && !data) || offset > UINT64_MAX - length)
		return RP_E_INVALID;
	if (length > block)
		return RP_E_LIMIT;
	if (!length || offset >= s->size)
		return RP_OK;
	packet body;
	body.wide (offset);
	body.put (uint32_t ((std::min) (uint64_t (length), s->size - offset)));
	auto response = active->callback (read_at, stream, body);
	auto rc = response.status ();
	if (rc)
		return rc;
	require (response.left () <= length);
	*got = uint32_t (response.left ());
	memcpy (data, response.bytes.data () + response.pos, *got);
	return RP_OK;
}
catch (...) { disconnect (); }

rp_status RP_CALL retain (rp_stream s)
{
	if (!active || s != &active->file)
		return RP_E_INVALID;
	if (s->references == UINT32_MAX)
		return RP_E_LIMIT;
	++s->references;
	return RP_OK;
}

void RP_CALL release (rp_stream s)
{
	if (active && s == &active->file && s->references > 1)
		--s->references;
}

const rp_job_api jobs { sizeof (jobs), RP_ABI_1_0, cancelled, update, detail };
const rp_stream_api streams { sizeof (streams), RP_ABI_1_0, metadata, read, retain, release };

int serve ()
{
	worker w;
	w.link.request = 1;
	packet args;
	auto receive_start = [&]
	{
		object target;
		require (w.link.receive (target, args) == start && target == session);
	};
	auto reject = [&] (rp_status rc, const char *detail)
	{
		if (w.api.shutdown)
			w.api.shutdown (w.api.module);
		packet out;
		out.put (uint32_t (rc));
		out.text ({ detail, strnlen (detail, 4096) });
		w.link.send (startup_failure, session, out);
		return 1;
	};
	try { w.image.connect (w.link); }
	catch (const failure &e)
	{
		// Bind the reply to this request without parsing the manifest or loading code.
		receive_start ();
		return reject (e.status, e.what ());
	}
	receive_start ();
	auto info = parse_manifest (args.take (65536));
	auto handler_id = args.take (256);
	auto locale = args.take (4096);
	w.file.name = args.take (65536);
	w.file.size = args.number ();
	w.file.flags = args.get ();
	auto it = std::find_if (info.handlers.begin (), info.handlers.end (),
		[&] (auto &h) { return h.id == handler_id && h.kind != RP_DEVICE_TOOL; });
	require (it != info.handlers.end ());
	rp_host_api host { sizeof (host), host_abi, locale.c_str (), &jobs, &streams, &reports, nullptr };
	std::vector<const rp_handler *> handlers;
	try
	{
		auto init = w.image.load (args, it->kind == RP_VIEWER, info.module);
		args.end ();
		if (!init)
			throw std::runtime_error ("Missing rover_plugin_init");
		register_module (init, host, info, w.api, handlers, w.image.library);
	}
	catch (const failure &e) { return reject (e.status, e.what ()); }
	catch (const init_error &e) { return reject (e.status, e.what ()); }
	catch (const std::bad_alloc &) { return reject (RP_E_NOMEM, "Out of memory loading parser module"); }
	catch (const std::exception &e) { return reject (RP_E_ABI, e.what ()); }
	w.handler = handlers[it - info.handlers.begin ()];
	active = &w;
	auto type = start;
	for (;;)
	{
		w.token = next_token ();
		require (w.token != nullptr);
		packet out;
		rp_status rc;
		if (type == start)
		{
			rc = probe_stream (*it, w.handler, w.token, w.file, w.api, jobs, streams);
			if (!rc && it->kind == RP_INSPECTOR)
			{
				rp_report_impl data;
				data.size = w.file.size;
				rc = w.handler->inspector->inspect (w.api.module, w.handler->id, w.token, &w.file, &data);
				if (!rc)
					rc = data.finish ();
				if (!rc && w.file.references != 1)
					rc = RP_E_INVALID;
				if (!rc)
					w.send_report (data);
			}
			else if (!rc)
			{
				auto open = it->kind == RP_VIEWER ? w.handler->viewer->open : w.handler->web_viewer->open;
				rc = open (w.api.module, w.handler->id, w.token, &w.file, &w.view);
				if (!rc && !w.view)
					rc = RP_E_INVALID;
			}
		}
		else
			rc = w.invoke (type, args, out);
		w.token = nullptr;
		packet response;
		response.put (uint32_t (rc));
		if (!rc)
			response.bytes += out.bytes;
		w.link.send (result, session, response);
		if (type == finish)
			return rc ? 1 : 0;
		++w.link.request;
		object id;
		type = w.link.receive (id, args);
		require (type != start && id == (type == render ? surface : session));
	}
}
}
}

int plugins::parser_main () noexcept
{
	try { std::_Exit (ipc::serve ()); }
	catch (...) { std::_Exit (2); }
}
