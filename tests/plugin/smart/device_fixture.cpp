// SPDX-License-Identifier: GPL-3.0-or-later
#define RP_BUILD_PLUGIN
#include <rover_plugin.h>
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <thread>

#define CHECK(x) do { if (!(x)) { std::fprintf (stderr, "DLL failed %d: %s\n", __LINE__, #x); ExitProcess (2); } } while (0)

static const rp_host_api *host;
static rp_device last;
static rp_job previous;
static rp_report old;
static DWORD worker;
static int calls;

static void stale ()
{
	rp_device_info v { sizeof (v), RP_ABI_1_0 };
	CHECK (host->devices->get_info (last, &v) == RP_E_INVALID);
	CHECK (host->jobs->cancelled (previous));
	CHECK (host->reports->begin_group (old, "invalid") == RP_E_INVALID);
}

static rp_status RP_CALL run (rp_module, const char *, rp_job job, rp_device dev, uint32_t action, rp_report report)
{
	CHECK (GetCurrentThreadId () == worker && dev != last && job != previous && report != old);
	if (last)
		stale ();
	last = dev;
	previous = job;
	old = report;
	std::thread (stale).join ();
	rp_device_info v {};
	v.abi_version = RP_ABI_1_0;
	v.struct_size = RP_END (rp_device_info, physical_number) - 1;
	CHECK (host->devices->get_info (dev, &v) == RP_E_ABI);
	++v.struct_size;
	v.locator_flags = 123;
	CHECK (!host->devices->get_info (dev, &v));
	CHECK (v.locator_flags == 123 && v.struct_size == RP_END (rp_device_info, physical_number));
	CHECK (!v.services && v.physical_number == 7 && v.kind == RP_DEVICE_PHYSICAL && v.size == 8192);
	CHECK (v.identity && *v.identity && !strcmp (v.bus, "nvme"));
	uint32_t got = 123;
	CHECK (host->devices->query (dev, job, RP_QUERY_NVME_HEALTH, nullptr, 0, &got) == RP_E_UNSUPPORTED && !got);
	host->jobs->progress (job, ++calls, 100);
	char mode[16] {};
	GetEnvironmentVariableA ("ROVER_TEST_DEVICE", mode, sizeof (mode));
	if (!strcmp (mode, "blocked"))
	{
		// Deliberately ignore cancellation until the host releases this "read".
		char value[32] {};
		CHECK (GetEnvironmentVariableA ("ROVER_TEST_GATE", value, sizeof (value)));
		auto gate = reinterpret_cast<HANDLE> (std::strtoull (value, nullptr, 10));
		CHECK (WaitForSingleObject (gate, 10000) == WAIT_OBJECT_0);
		CHECK (host->jobs->cancelled (job));
	}
	else if (!strcmp (mode, "wait"))
	{
		while (!host->jobs->cancelled (job))
			Sleep (2);
		Sleep (60); // Late success must be discarded.
	}
	else if (!strcmp (mode, "fail"))
		return RP_E_IO;
	else
		Sleep (40);
	rp_value value { sizeof (value), RP_ABI_1_0, RP_U64, RP_NORMAL };
	value.as.u64 = action;
	if (!strcmp (mode, "range"))
		value.type = RP_RANGE;
	auto rc = host->reports->field (report, "action", &value);
	if (rc)
		return rc;
	const char *columns[] = { "Decimal", "Hex" };
	const rp_value *cells[] = { &value, &value };
	CHECK (!host->reports->begin_table (report, "Values", 2, columns));
	CHECK (!host->reports->row (report, 2, cells));
	return host->reports->end_table (report);
}

static const rp_device_tool_api tool { sizeof (tool), RP_ABI_1_0, run };
static const rp_handler entry { RP_END (rp_handler, device_tool), RP_ABI_1_0, "health", "SMART",
	RP_DEVICE_TOOL, nullptr, nullptr, nullptr, &tool };

static rp_status RP_CALL handler (rp_module, uint32_t index, const rp_handler **out)
{
	CHECK (!index && GetCurrentThreadId () == worker);
	*out = &entry;
	return RP_OK;
}

static void RP_CALL shutdown (rp_module)
{
	CHECK (GetCurrentThreadId () == worker);
	stale ();
}

RP_EXPORT rp_status RP_CALL rover_plugin_init (uint32_t, const rp_host_api *h, rp_plugin_api *out)
{
	CHECK (h->devices && !h->streams && h->jobs && h->reports);
	host = h;
	worker = GetCurrentThreadId ();
	*out = { sizeof (*out), RP_ABI_1_0, "org.fsrover.smart", "SMART", "0.1.0",
		nullptr, nullptr, RP_CAP_DEVICE_TOOL, nullptr, 1, handler, shutdown };
	return RP_OK;
}
