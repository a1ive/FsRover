// SPDX-License-Identifier: GPL-3.0-or-later
#define RP_BUILD_PLUGIN
#include "epub.h"
#include <algorithm>
#include <cstring>
#include <memory>

struct rp_module_impl
{
	const rp_host_api *host;
};

struct rp_view_impl
{
	const rp_host_api *host;
	rp_stream stream;
	uint32_t max_read;
	epub::publication book;
};

namespace
{
using namespace epub;

template<class F> rp_status invoke (const input &in, F fn) noexcept
{
	try
	{
		in.poll ();
		fn ();
		return RP_OK;
	}
	catch (failure e)
	{
		auto jobs = in.host->jobs;
		if (jobs->struct_size >= RP_END (rp_job_api, error) && jobs->error)
			jobs->error (in.job, e.detail);
		return e.status;
	}
	catch (const std::bad_alloc &) { return RP_E_NOMEM; }
	catch (...) { return RP_E_INTERNAL; }
}

rp_status RP_CALL open_book (rp_module module, const char *id, rp_job job, rp_stream stream, rp_view *out)
{
	if (!out)
		return RP_E_INVALID;
	*out = nullptr;
	if (!id || strcmp (id, "document") || !job || !stream)
		return RP_E_INVALID;
	auto host = module->host;
	auto io = host->streams;
	if (!io)
		return RP_E_UNSUPPORTED;
	rp_stream_info info { sizeof (info), RP_ABI_1_0 };
	auto status = io->get_info (stream, &info);
	if (status)
		return status;
	if (!RP_VALID_OUTPUT (info, RP_STREAM_INFO_V1_0_SIZE, RP_ABI_1_0, RP_ABI_1_0) || !info.max_read)
		return RP_E_ABI;
	if (info.size == RP_UNKNOWN || !(info.flags & RP_STREAM_RANDOM))
		return RP_E_UNSUPPORTED;
	input in { host, stream, job, info.max_read };
	return invoke (in, [&]
	{
		auto view = std::make_unique<rp_view_impl> ();
		view->host = host;
		view->stream = stream;
		view->max_read = info.max_read;
		view->book.open (in, info.size);
		in.poll ();
		auto result = io->retain (stream);
		require (!result, result, "Cannot retain EPUB stream");
		*out = view.release ();
	});
}

rp_status RP_CALL entry (rp_view view, rp_job job, rp_web_entry *out)
{
	if (!RP_HAS (out, rp_web_entry, path, RP_ABI_1_1))
		return RP_E_ABI;
	if (view->host->jobs->cancelled (job))
		return RP_E_CANCELLED;
	out->struct_size = RP_WEB_ENTRY_V1_1_SIZE;
	out->abi_version = RP_ABI_1_1;
	out->path = contents;
	return RP_OK;
}

rp_status RP_CALL lookup (rp_view view, rp_job job, const char *path, rp_web_resource *out)
{
	if (!RP_HAS (out, rp_web_resource, flags, RP_ABI_1_1))
		return RP_E_ABI;
	if (!path || !job)
		return RP_E_INVALID;
	input in { view->host, view->stream, job, view->max_read };
	return invoke (in, [&]
	{
		auto &book = view->book;
		auto it = book.paths.find (path);
		require (it != book.paths.end (), RP_E_UNSUPPORTED, "Undeclared EPUB resource");
		auto index = it->second;
		auto &data = book.load (in, index);
		/* The caller may provide only the ABI prefix without tail padding. */
		out->struct_size = RP_WEB_RESOURCE_V1_1_SIZE;
		out->abi_version = RP_ABI_1_1;
		out->id = index + 1;
		out->mime = book.resources[index].mime.c_str ();
		out->size = data.size ();
		out->flags = RP_STREAM_RANDOM;
	});
}

rp_status RP_CALL read_resource (rp_view view, rp_job job, uint64_t id, uint64_t offset,
	void *buffer, uint32_t length, uint32_t *got)
{
	if (!got)
		return RP_E_INVALID;
	*got = 0;
	if (!job || !id || id > view->book.resources.size () || (!buffer && length)
		|| offset > UINT64_MAX - length)
		return RP_E_INVALID;
	if (length > view->max_read)
		return RP_E_LIMIT;
	if (!length)
		return RP_OK;
	input in { view->host, view->stream, job, view->max_read };
	return invoke (in, [&]
	{
		const auto &data = view->book.load (in, (size_t) id - 1);
		if (length && offset < data.size ())
		{
			*got = (uint32_t) std::min<size_t> (length, data.size () - (size_t) offset);
			memcpy (buffer, data.data () + (size_t) offset, *got);
		}
	});
}

void RP_CALL close_book (rp_view view)
{
	view->host->streams->release (view->stream);
	delete view;
}

const rp_web_viewer_api web { sizeof (web), RP_ABI_1_1, open_book, entry, lookup, read_resource, close_book };
const rp_handler document { sizeof (document), RP_ABI_1_1, "document", "EPUB Viewer",
	RP_WEB_VIEWER, nullptr, nullptr, nullptr, nullptr, &web };

rp_status RP_CALL get_handler (rp_module, uint32_t index, const rp_handler **out)
{
	if (index || !out)
		return RP_E_INVALID;
	*out = &document;
	return RP_OK;
}

void RP_CALL shutdown (rp_module module)
{
	delete module;
}
}

RP_EXPORT rp_status RP_CALL rover_plugin_init (uint32_t abi, const rp_host_api *host, rp_plugin_api *out)
{
	if (!RP_SUPPORTS (abi, RP_ABI_1_1)
		|| !RP_HAS (host, rp_host_api, streams, RP_ABI_1_1)
		|| !RP_HAS (out, rp_plugin_api, shutdown, RP_ABI_1_1)
		|| !RP_HAS (host->jobs, rp_job_api, cancelled, RP_ABI_1_0) || !host->jobs->cancelled)
		return RP_E_ABI;
	auto io = host->streams;
	if (io && (!RP_HAS (io, rp_stream_api, release, RP_ABI_1_0) || !io->get_info || !io->read_at || !io->retain || !io->release))
		return RP_E_ABI;
	auto module = new (std::nothrow) rp_module_impl { host };
	if (!module)
		return RP_E_NOMEM;
	const rp_plugin_api result { RP_PLUGIN_API_V1_0_SIZE, RP_ABI_1_1, "org.fsrover.epub", "EPUB", "0.1.0", "FsRover",
		"Read a static EPUB using the host's WebView2 viewer", RP_CAP_WEB_VIEWER, module, 1, get_handler, shutdown };
	std::memcpy (out, &result, result.struct_size);
	return RP_OK;
}
