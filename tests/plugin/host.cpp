// SPDX-License-Identifier: GPL-3.0-or-later
/* Links the Release FsRover objects, including the real queue and WinFsp. */
#include "../../common/plugin/isolation.h"
#include "backend.h"
#include "dokanfs.h"
#include "pluginhost.h"
#include "strconv.h"
#include <rover.h>
#include <fstream>
#include <thread>
#include <cstdio>

#define CHECK(expr) do { if (!(expr)) { fprintf (stderr, "FAILED line %d: %s\n", \
	__LINE__, #expr); ExitProcess (1); } } while (0)

using namespace plugins;
static const std::string path = "(img0)/sample.bin";
static std::string reference;
static HWND notify;

static void wait_message (UINT id)
{
	MSG msg;
	CHECK (GetMessageW (&msg, notify, id, id) > 0);
	if (id == WM_APP_TASK_DONE)
	{
		std::unique_ptr<backend_result> r ((backend_result *) msg.lParam);
		CHECK (r && r->error.empty ());
	}
}

static void add (const char *device, const char *image)
{
	CHECK (backend_call ([&] { CHECK (!rover_winfile_add (device, image, 0)); }));
}

static void verify_stream (const char *image)
{
	rp_job_impl job;
	rp_stream_impl stream;
	CHECK (!plugins::open (&stream, &job, path, generation ()));
	CHECK (stream.size == reference.size ());
	rp_stream_info info { 8, RP_ABI_1_0 };
	CHECK (streams.get_info (&stream, &info) == RP_E_ABI);
	info.struct_size = sizeof (info);
	CHECK (!streams.get_info (&stream, &info) && info.size == reference.size ());
	uint32_t got;
	char data[8192];
	for (size_t off : { reference.size () - 3, size_t (1024), size_t (0), reference.size () })
	{
		CHECK (!streams.read_at (&stream, &job, off, data, sizeof (data), &got));
		CHECK (reference.substr (off, sizeof (data)) == std::string (data, got));
	}
	CHECK (!streams.read_at (&stream, &job, 1, nullptr, 0, &got) && got == 0);
	CHECK (streams.read_at (&stream, &job, UINT64_MAX, data, 1, &got) == RP_E_INVALID && !got);
	CHECK (streams.read_at (&stream, &job, 0, data, info.max_read + 1, &got) == RP_E_LIMIT && !got);
	/* Suppress the size hint without replacing the actual file or reads. */
	stream.size = RP_UNKNOWN;
	CHECK (!streams.get_info (&stream, &info) && info.size == RP_UNKNOWN);
	CHECK (!streams.read_at (&stream, &job, reference.size () - 1, data, 2, &got) && got == 1);
	CHECK (!streams.read_at (&stream, &job, reference.size (), data, 2, &got) && !got);
	CHECK (backend_post (winfile_del_task { "img0" }));
	wait_message (WM_APP_TASK_DONE);
	add ("img0", image);
	CHECK (streams.read_at (&stream, &job, 0, data, 1, &got) == RP_E_GONE && !got);
	plugins::close (&stream);
	rp_stream_impl limited;
	CHECK (!plugins::open (&limited, &job, path, generation (), 12));
	CHECK (!streams.read_at (&limited, &job, 10, data, 10, &got) && got == 2);
	plugins::close (&limited);
	rp_stream_impl large;
	CHECK (!plugins::open (&large, &job, "(big)/large.bin", generation ()));
	CHECK (!streams.read_at (&large, &job, (1ULL << 32) + 13, data, 30, &got));
	CHECK (std::string (data, got) == "past four GiB");
	plugins::close (&large);
	puts ("PASS real stream, random/short/zero/unknown/limited/overflow/4GiB and device reuse");
}

static void abi (HMODULE dll, bool newer)
{
	auto symbol = GetProcAddress (dll, "rover_plugin_init");
	CHECK (symbol);
	rp_init_fn init;
	memcpy (&init, &symbol, sizeof (init));
	rp_host_api host { sizeof (host), RP_ABI (1, 1), "en", &jobs, &streams, &reports, nullptr };
	struct output
	{
		rp_plugin_api api;
		uint64_t sentinel;
	} out {};
	out.sentinel = UINT64_MAX;
	out.api.struct_size = 8;
	CHECK (init (host.abi_version, &host, &out.api) == RP_E_ABI && !out.api.shutdown);
	out.api.struct_size = sizeof (out);
	out.api.abi_version = host.abi_version;
	CHECK (init (RP_ABI (2, 0), &host, &out.api) == RP_E_ABI);
	CHECK (!init (host.abi_version, &host, &out.api));
	CHECK (out.sentinel == UINT64_MAX && out.api.abi_version ==
		(newer ? RP_ABI (1, 1) : RP_ABI_1_0));
	out.api.shutdown (out.api.module);
	host.abi_version = RP_ABI_1_0;
	out.api = { sizeof (out.api), RP_ABI_1_0 };
	CHECK (!init (host.abi_version, &host, &out.api));
	CHECK (out.sentinel == UINT64_MAX && out.api.abi_version == RP_ABI_1_0);
	out.api.shutdown (out.api.module);
	printf ("ABI host=%zu plugin=%zu handler=%zu inspect=%zu shutdown=%zu\n",
		sizeof (host), sizeof (out.api), sizeof (rp_handler), offsetof (rp_handler, inspector),
		offsetof (rp_plugin_api, shutdown));
}

static void verify_module (package &p)
{
	auto dll = LoadLibraryW ((p.directory + L"\\" + widen (p.info.module)).c_str ());
	CHECK (dll);
	auto symbol = GetProcAddress (dll, "balance");
	int (*balance) ();
	memcpy (&balance, &symbol, sizeof (balance));
	CHECK (balance);
	abi (dll, p.info.id == "sample.cpp");
	for (auto mode : { "init", "enum", "null", "short", "future", "mismatch", "probe", "bad-report", "ok" })
	{
		CHECK (enable (p, mode));
		CHECK (balance () == 0);
		rp_job_impl job;
		auto r = inspect (p, p.info.handlers.front (), &job, path, generation ()).get ();
		if (!strcmp (mode, "ok"))
		{
			CHECK (!r.status && !balance ());
			CHECK (r.report.records.size () == 4);
			CHECK (r.report.records[1].values[0].number == reference.size ());
			CHECK (r.report.records[3].values[0].data == reference.substr (0, 32));
		}
		else
		{
			bool runtime = !strcmp (mode, "probe") || !strcmp (mode, "bad-report");
			CHECK (r.status == (runtime ? RP_E_INVALID : !strcmp (mode, "init") ? RP_E_INTERNAL : RP_E_ABI));
			if (!strcmp (mode, "init"))
				CHECK (r.diagnostic.empty () && job.error.find ("rover_plugin_init") != std::string::npos);
			CHECK (r.report.records.empty () && !balance ());
		}
		p.worker.reset ();
		CHECK (!balance ());
	}
	FreeLibrary (dll);
	printf ("PASS %s init rollback, enumeration, malformed tables, probe, report, shutdown\n",
		p.info.id.c_str ());
}

static void mounted (package &p)
{
	CHECK (dokanfs_init (notify) && dokanfs_select_backend (dokanfs_backend::winfsp));
	wchar_t letter = L'Z';
	DWORD mask = GetLogicalDrives ();
	while (letter > L'D' && (mask & (1u << (letter - L'A'))))
		--letter;
	CHECK (letter > L'D');
	std::wstring why;
	auto mount = dokanfs_mount ("img0", "tar", reference.size (), 512, letter, false, &why);
	if (!mount)
		fprintf (stderr, "%s\n", narrow (why).c_str ());
	CHECK (mount);
	CHECK (enable (p, "wait"));
	rp_job_impl job;
	auto pending = inspect (p, p.info.handlers.front (), &job, path, generation ());
	while (!job.done)
		CHECK (pending.wait_for (std::chrono::milliseconds (10)) != std::future_status::ready);
	auto name = std::wstring (1, letter) + L":\\sample.bin";
	for (int i = 0; i < 100 && GetFileAttributesW (name.c_str ()) == INVALID_FILE_ATTRIBUTES; ++i)
		Sleep (50);
	std::ifstream f (name, std::ios::binary);
	std::string bytes (reference.size (), '\0');
	f.read (bytes.data (), bytes.size ());
	bool ok = f && bytes == reference;
	f.close ();
	cancel (&job);
	auto status = pending.get ().status;
	p.worker.reset ();
	dokanfs_unmount (mount);
	dokanfs_shutdown ();
	CHECK (ok && status == RP_E_CANCELLED);
	puts ("PASS WinFsp mounted read during Inspector, cancel, unmount");
}

static HANDLE started, resume;
static void pause_read (unsigned long long, unsigned long long, void *)
{
	SetEvent (started);
	WaitForSingleObject (resume, 5000);
}

static void stop_during_read ()
{
	started = CreateEventW (nullptr, TRUE, FALSE, nullptr);
	resume = CreateEventW (nullptr, TRUE, FALSE, nullptr);
	rp_job_impl a, b, c;
	rp_stream_impl first, second, third;
	CHECK (!plugins::open (&first, &a, path, generation ()));
	CHECK (!plugins::open (&second, &b, path, generation ()));
	CHECK (!plugins::open (&third, &c, path, generation ()));
	CHECK (backend_call ([] { rover_set_progress (pause_read, nullptr); }));
	auto read = [] (rp_stream stream, rp_job job)
	{
		char buffer[4096];
		uint32_t n;
		return streams.read_at (stream, job, 0, buffer, sizeof (buffer), &n);
	};
	auto active = std::async (std::launch::async, read, &first, &a);
	CHECK (WaitForSingleObject (started, 5000) == WAIT_OBJECT_0);
	CHECK (read (&first, &a) == RP_E_BUSY);
	auto cancelled = std::async (std::launch::async, read, &third, &c);
	while (!third.reading.test ())
		Sleep (1);
	cancel (&c);
	CHECK (cancelled.get () == RP_E_CANCELLED);
	auto queued = std::async (std::launch::async, read, &second, &b);
	while (!second.reading.test ())
		Sleep (1);
	cancel (&a);
	auto stop = std::async (std::launch::async, backend_stop);
	CHECK (queued.get () == RP_E_GONE);
	SetEvent (resume);
	CHECK (active.get () == RP_E_CANCELLED && stop.get ());
	CloseHandle (started);
	CloseHandle (resume);
	puts ("PASS active and queued reads at backend shutdown");
}

int wmain (int argc, wchar_t **argv)
{
	if (argc == 2 && !wcscmp (argv[1], L"--rover-parser"))
		return plugins::parser_main ();
	CHECK (argc >= 6);
	setvbuf (stdout, nullptr, _IONBF, 0);
	std::ifstream input (argv[4], std::ios::binary);
	reference.assign (std::istreambuf_iterator<char> (input), {});
	CHECK (reference.size () > 1024);
	notify = CreateWindowW (L"STATIC", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, nullptr, nullptr);
	CHECK (notify && backend_start (notify, true));
	wait_message (WM_APP_BACKEND_READY);
	add ("img0", narrow (argv[2]).c_str ());
	add ("big", narrow (argv[3]).c_str ());
	verify_stream (narrow (argv[2]).c_str ());
	auto packages = discover (argv[1]);
	int valid = 0, rejected = 0;
	package *sample = nullptr;
	for (auto &p : packages)
	{
		if (!p.problem.empty ())
		{
			++rejected;
			continue;
		}
		if (p.info.id == "viewer")
		{
			CHECK (p.info.capabilities == RP_CAP_VIEWER);
			continue;
		}
		if (p.info.id == "sample.c" || p.info.id == "sample.cpp")
		{
			verify_module (p);
			sample = &p;
			++valid;
		}
		else
		{
			CHECK (enable (p, "en-US"));
			rp_job_impl job;
			auto r = inspect (p, p.info.handlers.front (), &job, path, generation ()).get ();
			if (p.info.id == "entry")
				CHECK (r.status == RP_E_ABI && r.diagnostic == "Missing rover_plugin_init");
			else
			{
				CHECK (r.status == RP_E_IO && r.diagnostic.empty ());
				CHECK (job.error == (p.info.id == "x86" ? "LoadLibraryEx: 193" : "LoadLibraryEx: 126"));
			}
			printf ("PASS %s: %s\n", p.info.id.c_str (), job.error.c_str ());
			p.worker.reset ();
		}
	}
	CHECK (valid == 2 && rejected == _wtoi (argv[5]));
	rp_report_impl report;
	report.size = 8;
	rp_value v { sizeof (v), RP_ABI_1_0, RP_RANGE };
	v.as.range = { 7, 2 };
	CHECK (reports.field (&report, "range", &v) == RP_E_INVALID);
	CHECK (reports.begin_group (&report, "ignored") == RP_E_INVALID);
	report = {};
	CHECK (!reports.begin_group (&report, "unclosed") && report.finish () == RP_E_INVALID);
	report = {};
	for (unsigned i = 0; i < 16; ++i)
		CHECK (!reports.begin_group (&report, "nested"));
	CHECK (reports.begin_group (&report, "too deep") == RP_E_LIMIT);
	report = {};
	v.type = RP_BYTES;
	v.as.bytes = { nullptr, 17 * 1024 * 1024 };
	CHECK (reports.field (&report, "large", &v) == RP_E_LIMIT);
	puts ("PASS report bounds, limits, unclosed groups, error latch");
	printf ("PASS %d rejected packages\n", rejected);
	if (argc > 6)
		mounted (*sample);
	stop_during_read ();
	DestroyWindow (notify);
	return 0;
}
