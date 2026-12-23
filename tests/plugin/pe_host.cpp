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

static void report_tests ()
{
	rp_report_impl report;
	rp_value v { sizeof (v), RP_ABI_1_0, RP_U64 };
	v.as.u64 = UINT64_MAX;
	CHECK (!reports.field (&report, "a\"b\n\\", &v));
	v.type = RP_I64;
	v.as.i64 = INT64_MIN;
	CHECK (!reports.field (&report, "signed", &v));
	v.type = RP_TIME;
	CHECK (!reports.field (&report, "time", &v));
	v.type = RP_F64;
	v.as.f64 = 1.2345678901234567;
	CHECK (!reports.field (&report, "float", &v));
	v.type = RP_BYTES;
	uint8_t bytes[] = { 0, 0x8a, 0xff };
	v.as.bytes = { bytes, sizeof (bytes) };
	v.severity = RP_ERROR;
	CHECK (!reports.field (&report, "bytes", &v));
	puts (report.json ().c_str ());
	CHECK (reports.begin_group (&report, "\xed\xa0\x80") == RP_E_INVALID);
	report = {};
	for (int i = 0; i < 16; ++i)
		CHECK (!reports.begin_group (&report, "level"));
	CHECK (reports.begin_group (&report, "level") == RP_E_LIMIT);
	CHECK (report.finish () == RP_E_LIMIT);
	report = {};
	const char *col = "column";
	CHECK (reports.begin_table (&report, "wide", 129, &col) == RP_E_LIMIT);
	report = {};
	CHECK (!reports.begin_table (&report, "long", 1, &col));
	v.type = RP_U64;
	v.as.u64 = 1;
	const rp_value *ptr = &v;
	for (int i = 0; i < 100000; ++i)
		CHECK (!reports.row (&report, 1, &ptr));
	CHECK (reports.row (&report, 1, &ptr) == RP_E_LIMIT);
	CHECK (reports.end_table (&report) == RP_E_LIMIT);
}

static std::unique_ptr<backend_result> receive (HWND wnd, UINT seq)
{
	MSG msg;
	CHECK (seq && GetMessageW (&msg, wnd, WM_APP_TASK_DONE, WM_APP_TASK_DONE) > 0);
	std::unique_ptr<backend_result> r ((backend_result *) msg.lParam);
	CHECK (r->seq == seq);
	return r;
}

int wmain (int argc, wchar_t **argv)
{
	if (argc == 2 && !wcscmp (argv[1], L"--rover-parser"))
		return plugins::parser_main ();
	CHECK (argc > 4);
	report_tests ();
	auto registry = discover (argv[1]);
	package *pe = nullptr;
	for (auto &p : registry)
		if (p.info.id == "org.fsrover.pe")
			pe = &p;
	CHECK (pe && pe->problem.empty () && !pe->enabled && pe->info.handlers.size () == 2);
	CHECK (pe->info.handlers[0].id == "image" && pe->info.handlers[1].id == "directories");
	HWND wnd = CreateWindowW (L"STATIC", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, nullptr, nullptr);
	CHECK (wnd && backend_start (wnd, true));
	MSG msg;
	CHECK (GetMessageW (&msg, wnd, WM_APP_BACKEND_READY, WM_APP_BACKEND_READY) > 0);
	CHECK (backend_call ([&] { CHECK (!rover_winfile_add ("img0", narrow (argv[2]).c_str (), 0)); }));
	CHECK (enable (*pe, "en-US"));
	auto source = generation ();
	for (int i = 4; i < argc; ++i)
		for (const auto &h : pe->info.handlers)
		{
			rp_job_impl job;
			auto result = inspect (*pe, h, &job, "(img0)/" + narrow (argv[i]), source).get ();
			CHECK (!result.status || result.report.records.empty ());
			CHECK (result.diagnostic.empty ());
			printf ("%d %s", result.status, result.report.json ().c_str ());
		}
	/* Replace the entire source while reusing both device and member names. */
	CHECK (receive (wnd, backend_post (winfile_del_task { "img0" }))->error.empty ());
	CHECK (source != generation ());
	CHECK (backend_call ([&] { CHECK (!rover_winfile_add ("img0", narrow (argv[3]).c_str (), 0)); }));
	read_chunk_task read { "(img0)/cli.exe", 0, 2, BACKEND_SIZE_UNKNOWN, source };
	auto stale = receive (wnd, backend_post (read));
	CHECK (!stale->error.empty () && stale->data.empty ());
	rp_job_impl job;
	CHECK (inspect (*pe, pe->info.handlers[0], &job, read.path, source).get ().status == RP_E_GONE);
	read.source = generation ();
	auto current = receive (wnd, backend_post (read));
	CHECK (current->error.empty () && std::string (current->data.begin (), current->data.end ()) == "XX");
	pe->worker.reset ();
	CHECK (backend_call ([] { CHECK (!rover_winfile_del ("img0")); }));
	CHECK (backend_stop ());
	DestroyWindow (wnd);
	return 0;
}
