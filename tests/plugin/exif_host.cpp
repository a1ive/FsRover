// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../common/plugin/isolation.h"
#include "backend.h"
#include "pluginhost.h"
#include "strconv.h"
#include <rover.h>
#include <cstdio>

#define CHECK(expr) do { if (!(expr)) { fprintf (stderr, "FAILED line %d: %s\n", \
	__LINE__, #expr); ExitProcess (1); } } while (0)

using namespace plugins;

namespace
{
struct test_stream : rp_stream_impl
{
	rp_status interrupt = RP_OK;
};

rp_status RP_CALL info (rp_stream, rp_stream_info *out)
{
	*out = { sizeof (*out), RP_ABI_1_0, "tiny.tif", RP_UNKNOWN, RP_STREAM_RANDOM, 5 };
	return RP_OK;
}

rp_status RP_CALL read_test (rp_stream s, rp_job job, uint64_t offset,
	void *buffer, uint32_t length, uint32_t *got)
{
	static const uint8_t tiff[] = {
		'I','I',42,0,8,0,0,0, 1,0, 0x12,1,3,0,1,0,0,0, 6,0,0,0, 0,0,0,0
	};
	CHECK (length && length <= 5);
	*got = 0;
	auto status = static_cast<test_stream *> (s)->interrupt;
	if (offset >= 10 && status)
	{
		if (status != RP_E_CANCELLED)
			return status;
		job->cancelled = true;
	}
	if (offset < sizeof (tiff))
	{
		*got = length >= 2 && offset + 2 <= sizeof (tiff) ? 2 : 1;
		memcpy (buffer, tiff + offset, *got);
	}
	return RP_OK;
}

void inject (const std::wstring &dir)
{
	HMODULE dll = LoadLibraryExW ((dir + L"\\exif.dll").c_str (), nullptr,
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
			CHECK (!report.finish () && report.records.back ().label == "Orientation");
			CHECK (report.records.back ().values[0].number == 6);
		}
	}
	api.shutdown (api.module);
	FreeLibrary (dll);
}
}

int wmain (int argc, wchar_t **argv)
{
	if (argc == 2 && !wcscmp (argv[1], L"--rover-parser"))
		return plugins::parser_main ();
	CHECK (argc >= 4);
	auto registry = discover (argv[1]);
	package *exif = nullptr;
	for (auto &p : registry)
		if (p.info.id == "org.fsrover.exif")
			exif = &p;
	CHECK (exif && exif->problem.empty () && !exif->enabled && exif->info.handlers.size () == 1);
	auto &handler = exif->info.handlers.front ();
	CHECK (handler.id == "metadata" && handler.matches_name ("PHOTO.JPEG"));
	HWND wnd = CreateWindowW (L"STATIC", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, nullptr, nullptr);
	CHECK (wnd && backend_start (wnd, true));
	MSG msg;
	CHECK (GetMessageW (&msg, wnd, WM_APP_BACKEND_READY, WM_APP_BACKEND_READY) > 0);
	CHECK (backend_call ([&] { CHECK (!rover_winfile_add ("img0", narrow (argv[2]).c_str (), 0)); }));
	inject (exif->directory);
	CHECK (enable (*exif, "en-US"));
	for (int i = 3; i < argc; ++i)
	{
		rp_job_impl job;
		auto result = inspect (*exif, handler, &job, "(img0)/" + narrow (argv[i]), generation ()).get ();
		CHECK (result.diagnostic.empty () && (!result.status || result.report.records.empty ()));
		printf ("%d %llu %s", result.status, job.backend_reads, result.report.json ().c_str ());
	}
	exif->worker.reset ();
	CHECK (backend_call ([] { CHECK (!rover_winfile_del ("img0")); }));
	CHECK (backend_stop ());
	DestroyWindow (wnd);
	return 0;
}
