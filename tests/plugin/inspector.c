// SPDX-License-Identifier: GPL-3.0-or-later
/* Test-only SDK consumer. Built separately as C and C++. */
#define RP_BUILD_PLUGIN
#pragma pack(push, 1)
#include <rover_plugin.h>
struct packing_check { uint64_t value; };
#pragma pack(pop)
#ifdef __cplusplus
static_assert (alignof (packing_check) == 1);
#else
_Static_assert (_Alignof (struct packing_check) == 1, "SDK changed caller packing");
#endif
#include <string.h>
#include <windows.h>

#ifdef __cplusplus
#define PACKAGE_ID "sample.cpp"
#else
#define PACKAGE_ID "sample.c"
#endif

static const rp_host_api *host;
static DWORD owner;
static int live;
static char mode[64];

#ifdef __cplusplus
extern "C"
#endif
__declspec(dllexport) int RP_CALL
balance (void)
{
	return live;
}

static rp_status RP_CALL
probe (rp_module module, const char *id, const rp_probe_input *input, uint32_t *score)
{
	(void) module;
	(void) id;
	if (GetCurrentThreadId () != owner || input->prefix_size > 65536)
		return RP_E_INTERNAL;
	*score = !strcmp (mode, "probe") ? 101 : 75;
	return RP_OK;
}

static rp_status RP_CALL
inspect (rp_module module, const char *id, rp_job job, rp_stream stream, rp_report report)
{
	const rp_stream_api *s = host->streams;
	const rp_report_api *r = host->reports;
	rp_stream_info info = { sizeof (info), RP_ABI_1_0 };
	rp_value value = { sizeof (value), RP_ABI_1_0, RP_SIZE };
	uint32_t got = 0;
	uint8_t data[32];
	rp_status status = RP_E_INTERNAL;
	const char *columns[] = { "First bytes" };
	const rp_value *cells[] = { &value };
	(void) module;
	if (GetCurrentThreadId () != owner || strcmp (id, "sample") || s->get_info (stream, &info))
		goto fail;
	if (s->retain (stream))
		goto fail;
	s->release (stream);
	if (!strcmp (mode, "wait"))
	{
		host->jobs->progress (job, 1, RP_UNKNOWN);
		while (!host->jobs->cancelled (job))
		{
			status = s->read_at (stream, job, 0, data, sizeof (data), &got);
			if (status)
				goto fail;
			Sleep (1);
		}
		status = RP_E_CANCELLED;
		goto fail;
	}
	if (!strcmp (mode, "bad-report"))
	{
		r->end_table (report);
		return RP_OK;
	}
	value.as.u64 = info.size;
	if ((status = r->begin_group (report, info.name)) != RP_OK
		|| (status = r->field (report, "Size", &value)) != RP_OK
		|| (status = s->read_at (stream, job, 0, data, sizeof (data), &got)) != RP_OK)
		goto fail;
	value.type = RP_BYTES;
	value.as.bytes.data = data;
	value.as.bytes.length = got;
	if ((status = r->begin_table (report, "Sample", 1, columns)) != RP_OK
		|| (status = r->row (report, 1, cells)) != RP_OK
		|| (status = r->end_table (report)) != RP_OK
		|| (status = r->end_group (report)) != RP_OK)
		goto fail;
	memset (data, 0, sizeof (data));
	host->jobs->progress (job, got, info.size);
	return RP_OK;
fail:
	host->jobs->error (job, "sample failed");
	return status;
}

static rp_inspector_api inspector = { sizeof (inspector), RP_ABI_1_0, inspect };
static rp_handler sample = { sizeof (sample), RP_ABI_1_0, "sample", "Sample",
	RP_INSPECTOR, probe, NULL, &inspector, NULL };

static rp_status RP_CALL
get_handler (rp_module module, uint32_t index, const rp_handler **out)
{
	(void) module;
	if (index || !strcmp (mode, "enum") || GetCurrentThreadId () != owner)
		return RP_E_INVALID;
	*out = &sample;
	return RP_OK;
}

static void RP_CALL
shutdown_plugin (rp_module module)
{
	(void) module;
	live -= GetCurrentThreadId () == owner ? 1 : 100;
}

#ifdef MISSING_DEP
#pragma comment(lib, "p1_dependency.lib")
__declspec(dllimport) void dependency (void);
#endif

RP_EXPORT rp_status RP_CALL
rover_plugin_init (uint32_t abi, const rp_host_api *h, rp_plugin_api *out)
{
#ifdef MISSING_DEP
	dependency ();
#endif
	/* C++ fixture simulates a 1.1 plugin with an optional tail. A 1.0
	   host has no room for it. Never overwrite bytes outside capacity. */
#ifdef __cplusplus
	const uint32_t latest = RP_ABI (1, 1);
#else
	const uint32_t latest = RP_ABI_1_0;
#endif
	uint32_t negotiated = abi < latest ? abi : latest;
	if ((abi >> 16) != 1 || h->struct_size < RP_END (rp_host_api, devices)
		|| out->struct_size < RP_END (rp_plugin_api, shutdown)
		|| !h->jobs || !h->reports || !h->streams || h->devices)
		return RP_E_ABI;
	owner = GetCurrentThreadId ();
	host = h;
	mode[0] = 0;
	if (h->locale)
		strncpy_s (mode, sizeof (mode), h->locale, _TRUNCATE);
	if (!strcmp (mode, "init"))
		return RP_E_INTERNAL;
	++live;
	out->struct_size = RP_END (rp_plugin_api, shutdown);
	out->abi_version = negotiated;
	out->id = PACKAGE_ID;
	out->name = "Test Inspector";
	out->version = "1";
	out->capabilities = RP_CAP_INSPECTOR;
	out->handler_count = 1;
	out->get_handler = get_handler;
	out->shutdown = shutdown_plugin;
	inspector.inspect = !strcmp (mode, "null") ? NULL : inspect;
	if (!strcmp (mode, "mismatch"))
		out->id = "bad.id";
	/* Legacy 1.0 descriptor ends before the optional Web table. */
	sample.struct_size = !strcmp (mode, "short") ? 8 : RP_END (rp_handler, device_tool);
	sample.abi_version = !strcmp (mode, "future") ? RP_ABI (2, 0) : RP_ABI_1_0;
	return RP_OK;
}
