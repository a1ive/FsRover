// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "manifest.h"
#include <algorithm>
#include <stdexcept>

namespace plugins
{
#ifdef _WIN32
constexpr uint32_t host_abi = RP_ABI_1_1;
#else
constexpr uint32_t host_abi = RP_ABI_1_2;
#endif

template<class T>
bool valid (const T *p, size_t end)
{
	return p && p->struct_size >= end && p->abi_version >= RP_ABI_1_0 && p->abi_version <= host_abi;
}

inline bool valid_handler (const rp_handler *h, uint32_t negotiated)
{
	if (!valid (h, RP_END (rp_handler, device_tool)) || !h->id || !h->name || !*h->name)
		return false;
	auto v = h->viewer;
	auto i = h->inspector;
	auto d = h->device_tool;
	auto w = negotiated >= RP_ABI_1_1 && h->abi_version >= RP_ABI_1_1
		&& h->struct_size >= RP_END (rp_handler, web_viewer) ? h->web_viewer : nullptr;
	if (h->kind == RP_WEB_VIEWER)
		return !v && !i && !d && valid (w, RP_END (rp_web_viewer_api, close))
			&& w->abi_version == RP_ABI_1_1 && w->open && w->get_entry
			&& w->get_resource && w->read_resource && w->close;
	if (w)
		return false;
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

struct init_error : std::runtime_error
{
	rp_status status;
	explicit init_error (rp_status rc) : std::runtime_error ("rover_plugin_init: " + std::to_string (rc)),
		status (rc < 0 && rc >= RP_E_INTERNAL ? rc : RP_E_ABI) {}
};

template<class Library>
void register_module (rp_init_fn init, const rp_host_api &host, const manifest &info,
	rp_plugin_api &api, std::vector<const rp_handler *> &handlers, Library &library)
{
	rp_plugin_api out {};
	out.struct_size = sizeof (out);
	out.abi_version = host.abi_version;
	auto status = init (host.abi_version, &host, &out);
	if (status)
		throw init_error (status);
	if (!valid (&out, RP_END (rp_plugin_api, shutdown))
		|| out.struct_size > sizeof (out) || !out.shutdown)
	{
		/* No verified shutdown entry. Keep the image mapped until exit. */
		library = nullptr;
		throw std::runtime_error ("Invalid plugin ABI or shutdown");
	}
	api = out;
	if (api.abi_version < info.minimum || !api.get_handler || !api.id || info.id != api.id || !api.name || !*api.name
		|| !api.version || info.version != api.version || api.capabilities != info.capabilities
		|| api.handler_count != info.handlers.size ())
		throw std::runtime_error ("Plugin descriptor mismatch");
	handlers.resize (api.handler_count);
	for (uint32_t i = 0; i < api.handler_count; ++i)
	{
		const rp_handler *h = nullptr;
		if (api.get_handler (api.module, i, &h) || !valid_handler (h, api.abi_version))
			throw std::runtime_error ("Invalid handler table");
		auto it = std::find_if (info.handlers.begin (), info.handlers.end (),
			[h] (const handler &entry) { return entry.id == h->id && entry.kind == h->kind; });
		if (it == info.handlers.end () || handlers[it - info.handlers.begin ()])
			throw std::runtime_error ("Handler mismatch");
		handlers[it - info.handlers.begin ()] = h;
	}
}

template<class Stream>
rp_status probe_stream (const handler &entry, const rp_handler *h, rp_job job,
	Stream &stream, const rp_plugin_api &api, const rp_job_api &jobs, const rp_stream_api &streams)
{
	rp_status status;
	/* An extension match already satisfies the manifest. Avoid a
	   redundant 64 KiB read when open validates the format itself. */
	bool match = entry.matches_name (stream.name);
	if (!h->probe && !match && entry.signatures.empty () && !entry.extensions.empty ())
		return RP_E_UNSUPPORTED;
	if (h->probe || (!match && !entry.signatures.empty ()))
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
		else if (!entry.matches_prefix (prefix))
			return RP_E_UNSUPPORTED;
	}
	return jobs.cancelled (job) ? RP_E_CANCELLED : RP_OK;
}
}
