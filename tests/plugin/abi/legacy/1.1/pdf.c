// SPDX-License-Identifier: GPL-3.0-or-later
/* The browser owns the PDF parser and all presentation state. */
#define RP_BUILD_PLUGIN
#include "rover_plugin.h"
#include <stdlib.h>
#include <string.h>

#define DOCUMENT "document.pdf"
#define RESOURCE_ID 1
#define COMPATIBLE(p, type, field) ((p) && (p)->struct_size >= RP_END (type, field) \
	&& ((p)->abi_version >> 16) == 1)

struct rp_module_impl
{
	const rp_host_api *host;
};

struct rp_view_impl
{
	const rp_host_api *host;
	rp_stream stream;
	uint64_t size;
	uint32_t flags;
};

static rp_status RP_CALL
open_pdf (rp_module module, const char *id, rp_job job, rp_stream stream, rp_view *out)
{
	const rp_host_api *host = module->host;
	const rp_stream_api *io = host->streams;
	rp_stream_info info = { sizeof (info), RP_ABI_1_0 };
	unsigned char header[8];
	uint32_t used = 0;
	rp_view view = NULL;
	rp_status status = RP_E_INVALID;

	if (!id || strcmp (id, "document") || !out || !stream || !job)
		goto fail;
	if (!io)
	{
		status = RP_E_UNSUPPORTED;
		goto fail;
	}
	status = io->get_info (stream, &info);
	if (status)
		goto fail;
	if (info.struct_size < RP_END (rp_stream_info, max_read) || info.abi_version != RP_ABI_1_0
		|| !info.max_read)
	{
		status = RP_E_ABI;
		goto fail;
	}
	if (info.size == RP_UNKNOWN || !(info.flags & RP_STREAM_RANDOM) || info.size < sizeof (header))
	{
		status = RP_E_UNSUPPORTED;
		goto fail;
	}

	/* The extension is only a menu hint. Require %PDF-n.n at offset zero
	   even when invoked directly, and tolerate short successful reads. */
	while (used < sizeof (header))
	{
		uint32_t count = (uint32_t) sizeof (header) - used, got = 0;
		if (host->jobs->cancelled (job))
		{
			status = RP_E_CANCELLED;
			goto fail;
		}
		if (count > info.max_read)
			count = info.max_read;
		status = io->read_at (stream, job, used, header + used, count, &got);
		if (status)
			goto fail;
		if (!got || got > count)
		{
			status = RP_E_IO;
			goto fail;
		}
		used += got;
	}
	if (memcmp (header, "%PDF-", 5) || header[5] < '0' || header[5] > '9'
		|| header[6] != '.' || header[7] < '0' || header[7] > '9')
	{
		status = RP_E_UNSUPPORTED;
		goto fail;
	}
	view = malloc (sizeof (*view));
	if (!view)
	{
		status = RP_E_NOMEM;
		goto fail;
	}
	status = io->retain (stream);
	if (status)
		goto fail;
	*view = (struct rp_view_impl) { host, stream, info.size, info.flags };
	*out = view;
	return RP_OK;
fail:
	free (view);
	return status;
}

static rp_status RP_CALL
get_entry (rp_view view, rp_job job, rp_web_entry *out)
{
	if (!COMPATIBLE (out, rp_web_entry, path) || out->abi_version < RP_ABI_1_1)
		return RP_E_ABI;
	if (view->host->jobs->cancelled (job))
		return RP_E_CANCELLED;
	out->struct_size = RP_END (rp_web_entry, path);
	out->abi_version = RP_ABI_1_1;
	out->path = DOCUMENT;
	return RP_OK;
}

static rp_status RP_CALL
get_resource (rp_view view, rp_job job, const char *path, rp_web_resource *out)
{
	if (!COMPATIBLE (out, rp_web_resource, flags) || out->abi_version < RP_ABI_1_1)
		return RP_E_ABI;
	if (view->host->jobs->cancelled (job))
		return RP_E_CANCELLED;
	if (strcmp (path, DOCUMENT))
		return RP_E_UNSUPPORTED;
	out->struct_size = RP_END (rp_web_resource, flags);
	out->abi_version = RP_ABI_1_1;
	out->id = RESOURCE_ID;
	out->mime = "application/pdf";
	out->size = view->size;
	out->flags = view->flags;
	return RP_OK;
}

static rp_status RP_CALL
read_resource (rp_view view, rp_job job, uint64_t id, uint64_t offset,
	void *buffer, uint32_t length, uint32_t *got)
{
	if (id != RESOURCE_ID)
		return RP_E_INVALID;
	return view->host->streams->read_at (view->stream, job, offset, buffer, length, got);
}

static void RP_CALL
close_pdf (rp_view view)
{
	view->host->streams->release (view->stream);
	free (view);
}

static const rp_web_viewer_api web = {
	sizeof (web), RP_ABI_1_1, open_pdf, get_entry, get_resource, read_resource, close_pdf
};

static const rp_handler document = {
	.struct_size = sizeof (document), .abi_version = RP_ABI_1_1,
	.id = "document", .name = "PDF Viewer", .kind = RP_WEB_VIEWER, .web_viewer = &web
};

static rp_status RP_CALL
get_handler (rp_module module, uint32_t index, const rp_handler **out)
{
	(void) module;
	if (index || !out)
		return RP_E_INVALID;
	*out = &document;
	return RP_OK;
}

static void RP_CALL
shutdown_plugin (rp_module module)
{
	free (module);
}

RP_EXPORT rp_status RP_CALL
rover_plugin_init (uint32_t abi, const rp_host_api *host, rp_plugin_api *out)
{
	rp_status status = RP_E_ABI;
	rp_module module;

	if ((abi >> 16) != 1 || abi < RP_ABI_1_1
		|| !COMPATIBLE (host, rp_host_api, streams) || host->abi_version < RP_ABI_1_1
		|| !COMPATIBLE (out, rp_plugin_api, shutdown) || out->abi_version < RP_ABI_1_1
		|| !COMPATIBLE (host->jobs, rp_job_api, cancelled) || !host->jobs->cancelled)
		goto fail;
	if (host->streams && (!COMPATIBLE (host->streams, rp_stream_api, release)
		|| !host->streams->get_info || !host->streams->read_at
		|| !host->streams->retain || !host->streams->release))
		goto fail;

	module = malloc (sizeof (*module));
	if (!module)
	{
		status = RP_E_NOMEM;
		goto fail;
	}
	module->host = host;
	out->struct_size = RP_END (rp_plugin_api, shutdown);
	out->abi_version = RP_ABI_1_1;
	out->id = "org.fsrover.pdf";
	out->name = "PDF";
	out->version = "0.1.0";
	out->author = "FsRover";
	out->description = "Read a PDF using the host's WebView2 viewer";
	out->capabilities = RP_CAP_WEB_VIEWER;
	out->module = module;
	out->handler_count = 1;
	out->get_handler = get_handler;
	out->shutdown = shutdown_plugin;
	return RP_OK;
fail:
	return status;
}
