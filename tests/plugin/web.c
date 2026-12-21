// SPDX-License-Identifier: GPL-3.0-or-later
/* Test-only ABI 1.1 provider. No WebView2 or host headers. */
#define RP_BUILD_PLUGIN
#include "rover_plugin.h"
#include <windows.h>
#include <string.h>

struct rp_view_impl { rp_stream stream; uint64_t size; };
static const rp_host_api *host;
static struct rp_view_impl current;
static DWORD thread;
static char mode[32];
static const char css[] = "body{background:rgb(21, 113, 81);color:white}";
static const char more[] = "h1{font-size:48px}";
static const char next[] = "<h1>Next</h1>";

static void trace (const char *s)
{
	char file[MAX_PATH];
	if (thread != GetCurrentThreadId ())
		ExitProcess (83);
	if (GetEnvironmentVariableA ("P42_LOG", file, sizeof (file)))
	{
		HANDLE h = CreateFileA (file, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
			NULL, OPEN_ALWAYS, 0, NULL);
		DWORD n;
		WriteFile (h, s, (DWORD) strlen (s), &n, NULL);
		WriteFile (h, "\n", 1, &n, NULL);
		CloseHandle (h);
	}
}

static rp_status RP_CALL open_view (rp_module m, const char *id, rp_job job, rp_stream stream, rp_view *out)
{
	rp_stream_info info = { sizeof (info), RP_ABI_1_0 };
	(void) m;
	if (current.stream || strcmp (id, "page") || host->jobs->cancelled (job)
		|| host->streams->get_info (stream, &info) || host->streams->retain (stream))
		return RP_E_INVALID;
	current.stream = stream;
	current.size = info.size;
	*out = &current;
	trace ("open");
	return RP_OK;
}

static rp_status RP_CALL entry (rp_view view, rp_job job, rp_web_entry *out)
{
	if (view != &current || host->jobs->cancelled (job) || out->struct_size < sizeof (*out)
		|| out->abi_version != RP_ABI_1_1)
		return RP_E_INVALID;
	out->path = !strcmp (mode, "escape") ? "../bad" : "index.html";
	trace ("entry");
	return RP_OK;
}

static rp_status RP_CALL lookup (rp_view view, rp_job job, const char *path, rp_web_resource *out)
{
	if (view != &current || out->struct_size < sizeof (*out) || out->abi_version != RP_ABI_1_1)
		return RP_E_INVALID;
	trace (path);
	out->flags = RP_STREAM_RANDOM;
	if (!strcmp (path, "index.html"))
	{
		out->id = 1;
		out->size = view->size;
		out->mime = "text/html";
		if (!strcmp (mode, "header"))
			out->mime = "text/html\r\nBad: 1";
		if (!strcmp (mode, "size"))
			out->size = RP_UNKNOWN;
		if (!strcmp (mode, "large"))
		{
			out->mime = "application/pdf";
			out->size = 16777217;
		}
	}
	else if (!strcmp (path, "main.css") || !strcmp (path, "more.css"))
	{
		BOOL first = !strcmp (path, "main.css");
		out->id = first ? 2 : 3;
		out->size = first ? sizeof (css) - 1 : sizeof (more) - 1;
		out->mime = "text/css";
		for (int n = 0; n < (!strcmp (mode, "slow") ? 1000 : 20); ++n)
		{
			if (host->jobs->cancelled (job))
			{
				trace ("cancelled");
				return RP_E_CANCELLED;
			}
			Sleep (5);
		}
	}
	else if (!strcmp (path, "next.html"))
	{
		out->id = 4;
		out->size = sizeof (next) - 1;
		out->mime = "text/html";
	}
	else
		return RP_E_UNSUPPORTED;
	return RP_OK;
}

static rp_status RP_CALL read_data (rp_view view, rp_job job, uint64_t id,
	uint64_t offset, void *buffer, uint32_t length, uint32_t *got)
{
	const char *data = id == 2 ? css : id == 3 ? more : next;
	trace ("read");
	if (id == 1)
		return host->streams->read_at (view->stream, job, offset, buffer, length, got);
	if (id < 2 || id > 4 || offset > strlen (data) || length > strlen (data) - offset)
		return RP_E_INVALID;
	memcpy (buffer, data + offset, length);
	*got = length;
	return RP_OK;
}

static void RP_CALL close_view (rp_view view)
{
	trace ("close");
	host->streams->release (view->stream);
	view->stream = NULL;
}

static rp_web_viewer_api web = { sizeof (web), RP_ABI_1_1, open_view, entry, lookup, read_data, close_view };
static rp_handler page = { sizeof (page), RP_ABI_1_1, "page", "Page", RP_WEB_VIEWER,
	NULL, NULL, NULL, NULL, &web };

static rp_status RP_CALL handler (rp_module m, uint32_t index, const rp_handler **out)
{
	(void) m;
	if (index)
		return RP_E_INVALID;
	*out = &page;
	return RP_OK;
}

static void RP_CALL shutdown_web (rp_module m)
{
	(void) m;
	trace ("shutdown");
}

RP_EXPORT rp_status RP_CALL rover_plugin_init (uint32_t abi, const rp_host_api *h, rp_plugin_api *out)
{
	if (abi != RP_ABI_1_1 || h->abi_version != abi || h->struct_size < RP_END (rp_host_api, streams)
		|| out->struct_size < sizeof (*out) || out->abi_version != abi)
		return RP_E_ABI;
	host = h;
	thread = GetCurrentThreadId ();
	mode[0] = 0;
	GetEnvironmentVariableA ("P42_CASE", mode, sizeof (mode));
	*out = (rp_plugin_api) { sizeof (*out), abi, "org.test.web", "Web", "1", NULL, NULL,
		RP_CAP_WEB_VIEWER, NULL, 1, handler, shutdown_web };
	page.struct_size = !strcmp (mode, "short") ? RP_END (rp_handler, device_tool) : sizeof (page);
	page.abi_version = !strcmp (mode, "old") ? RP_ABI_1_0 : abi;
	web.read_resource = !strcmp (mode, "null") ? NULL : read_data;
	if (!strcmp (mode, "caps"))
		out->capabilities = RP_CAP_INSPECTOR;
	if (!strcmp (mode, "downgrade"))
		out->abi_version = RP_ABI_1_0;
	return RP_OK;
}
