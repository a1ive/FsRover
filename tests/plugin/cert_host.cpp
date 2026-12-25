// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../common/plugin/isolation.h"
#include "backend.h"
#include "pluginhost.h"
#include "strconv.h"
#include <rover.h>
#include <cstdio>
#include <fstream>
#include <filesystem>

#define CHECK(expr) do { if (!(expr)) { fprintf (stderr, "FAILED line %d: %s\n", \
	__LINE__, #expr); ExitProcess (1); } } while (0)

using namespace plugins;

namespace
{
std::string der;

struct test_stream : rp_stream_impl
{
	rp_status interrupt = RP_OK;
};

rp_status RP_CALL info (rp_stream, rp_stream_info *out)
{
	*out = { sizeof (*out), RP_ABI_1_0, "test.cer", RP_UNKNOWN, RP_STREAM_RANDOM, 5 };
	return RP_OK;
}

rp_status RP_CALL read_test (rp_stream s, rp_job job, uint64_t offset,
	void *buffer, uint32_t length, uint32_t *got)
{
	CHECK (length && length <= 5);
	*got = 0;
	auto status = static_cast<test_stream *> (s)->interrupt;
	if (offset >= 10 && status)
	{
		if (status != RP_E_CANCELLED)
			return status;
		job->cancelled = true;
	}
	if (offset < der.size ())
	{
		*got = length >= 2 && offset + 2 <= der.size () ? 2 : 1;
		memcpy (buffer, der.data () + offset, *got);
	}
	return RP_OK;
}

void inject (const std::wstring &dir)
{
	HMODULE dll = LoadLibraryExW ((dir + L"\\cert.dll").c_str (), nullptr,
		LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
	CHECK (dll);
	auto symbol = GetProcAddress (dll, "rover_plugin_init");
	CHECK (symbol);
	rp_init_fn init;
	memcpy (&init, &symbol, sizeof (init));
	rp_stream_api fake = streams;
	fake.get_info = info;
	fake.read_at = read_test;
	rp_host_api host { sizeof (host), RP_ABI_1_0, "en-US", &jobs, &fake, &reports, nullptr };
	rp_plugin_api api { sizeof (api), RP_ABI_1_0 };
	CHECK (!init (RP_ABI_1_0, &host, &api));
	const rp_handler *h = nullptr;
	CHECK (!api.get_handler (api.module, 0, &h));
	for (rp_status expected : { RP_OK, RP_E_CANCELLED, RP_E_IO, RP_E_GONE, RP_E_LIMIT })
	{
		test_stream stream;
		rp_job_impl job;
		rp_report_impl report;
		if (expected == RP_E_LIMIT)
			report.remaining = 0;
		else
			stream.interrupt = expected;
		CHECK (h->inspector->inspect (api.module, h->id, &job, &stream, &report) == expected);
		if (!expected)
		{
			CHECK (!report.finish () && report.records.back ().label == "Total Certificates");
			CHECK (report.records.back ().values[0].number == 1);
		}
	}
	api.shutdown (api.module);
	FreeLibrary (dll);
}
}

int wmain (int argc, wchar_t **argv)
{
	CHECK (argc == 3);
	std::ifstream f (std::filesystem::path (argv[2]), std::ios::binary);
	der.assign (std::istreambuf_iterator<char> (f), std::istreambuf_iterator<char> ());
	CHECK (!der.empty ());
	inject (argv[1]);
	puts ("PASS X.509 short reads, unknown size, cancellation, I/O, removal and report quota");
	return 0;
}
