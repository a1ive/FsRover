// SPDX-License-Identifier: GPL-3.0-or-later
/* Load the shipped DLL. For fault injection only, substitute stream callbacks. */
#include "../../common/plugin/isolation.h"
#include "backend.h"
#include "pluginhost.h"
#include "strconv.h"
#include <rover.h>
#include <psapi.h>
#include <chrono>
#include <cstdio>
#include <thread>

#define CHECK(expr) do { if (!(expr)) { fprintf (stderr, "FAILED line %d: %s\n", \
	__LINE__, #expr); ExitProcess (1); } } while (0)

using namespace plugins;

namespace
{
struct test_stream : rp_stream_impl
{
	uint32_t offset = 0;
	uint32_t calls = 0;
	bool fail = false;
	bool stop = false;
};

rp_status RP_CALL info (rp_stream s, rp_stream_info *out)
{
	*out = { sizeof (*out), RP_ABI_1_0, "short", s->size, 0, 7 };
	return RP_OK;
}

rp_status RP_CALL read_test (rp_stream s, rp_job job, uint64_t offset,
	void *buffer, uint32_t length, uint32_t *got)
{
	auto &src = *static_cast<test_stream *> (s);
	CHECK (src.offset == offset && length == 7 && job->done == 0 && job->total == s->size);
	++src.calls;
	*got = 0;
	if (src.fail && offset == 6)
		return RP_E_GONE;
	if (offset < 16)
	{
		*got = offset == 15 ? 1 : 3;
		memset (buffer, 0xaa, *got);
		src.offset += *got;
	}
	if (src.stop && offset == 6)
		job->cancelled = true;
	return RP_OK;
}

void inject (const std::wstring &dir)
{
	HMODULE dll = LoadLibraryExW ((dir + L"\\entropy.dll").c_str (), nullptr,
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
	fake.struct_size = 8;
	CHECK (init (RP_ABI_1_0, &host, &api) == RP_E_ABI);
	fake.struct_size = sizeof (fake);
	CHECK (!init (RP_ABI_1_0, &host, &api));
	const rp_handler *h = nullptr;
	CHECK (!api.get_handler (api.module, 0, &h));
	auto run = [&] (uint64_t size, rp_status expected, bool fail, bool stop, bool limit)
	{
		test_stream stream;
		stream.size = size;
		stream.fail = fail;
		stream.stop = stop;
		rp_job_impl job;
		rp_report_impl report;
		if (limit)
			report.remaining = 0;
		CHECK (h->inspector->inspect (api.module, "file", &job, &stream, &report) == expected);
		CHECK (job.done == (expected == RP_OK || limit ? stream.offset : 0));
		if (expected)
		{
			CHECK (report.records.empty ());
			if (expected == RP_E_IO)
				CHECK (job.error.find ("Incomplete") != std::string::npos);
			if (stop || fail)
				CHECK (stream.calls == 3);
		}
		else
		{
			CHECK (stream.calls == 7 && job.done == 16 && !report.finish ());
			CHECK (report.records.size () == 3 && report.records[1].values[0].number == 16);
			CHECK (report.records[2].values[0].real == 0);
		}
	};
	run (RP_UNKNOWN, RP_OK, false, false, false);
	run (16, RP_OK, false, false, false);
	run (16, RP_E_GONE, true, false, false);
	run (16, RP_E_CANCELLED, false, true, false);
	run (19, RP_E_IO, false, false, false);
	run (14, RP_E_IO, false, false, false);
	run (16, RP_E_LIMIT, false, false, true);
	api.shutdown (api.module);
	FreeLibrary (dll);
	puts ("PASS injected short reads, unknown size, removal, cancel, size mismatch, report limit");
}

void message_budget (const package &p)
{
	// Use the shipped module and real IPC. Only the logical file is synthetic.
	constexpr uint32_t mib = 1u << 20;
	rp_stream_impl file;
	file.name = "budget.bin";
	file.size = 32 * mib + 3;
	auto io = streams;
	io.read_at = [] (rp_stream, rp_job job, uint64_t offset, void *data, uint32_t n, uint32_t *got) -> rp_status
	{
		CHECK (offset == job->backend_bytes && n == (offset == 32 * mib ? 3u : mib));
		++job->backend_reads;
		job->backend_bytes += n;
		memset (data, 0, n);
		*got = n;
		return RP_OK;
	};
	struct scan_job : rp_job_impl { unsigned updates = 0; };
	auto callbacks = jobs;
	callbacks.progress = [] (rp_job job, uint64_t done, uint64_t total)
	{
		CHECK (total == 32 * mib + 3 && job->backend_bytes == done);
		auto index = static_cast<scan_job *> (job)->updates++;
		CHECK (index < 4 && done == (index == 3 ? total : index * 16 * mib));
		job->done = done;
	};
	rp_host_api host { sizeof (host), RP_ABI_1_0, "en-US", &callbacks, &io, &reports, nullptr };
	parser_limits limits;
	// One poll and read per block, three extra polls, four progress updates,
	// one report frame, result and close acknowledgement.
	limits.messages = 2 * 33 + 3 + 4 + 3;
	parser_session session;
	scan_job job;
	rp_report_impl output;
	CHECK (!session.start ({ p.json, p.directory, { L"entropy.dll" } }, p.info.handlers.front (),
		host, &job, &file, &output, limits));
	CHECK (job.updates == 4 && job.backend_reads == 33 && job.done == file.size && output.records.size () == 3);
	CHECK (output.records[1].values[0].number == file.size && output.records[2].values[0].real == 0);
	puts ("PASS 32 MiB + 3 bytes, 33 reads, throttled progress and 76-frame budget");
}

void cancel_scans (package &p, const std::string &path, HWND notify)
{
	for (int i = 0; i < 3; ++i)
	{
		rp_job_impl scan;
		auto future = inspect (p, p.info.handlers[0], &scan, path, generation ());
		while (!scan.done)
			CHECK (future.wait_for (std::chrono::milliseconds (1)) != std::future_status::ready);
		auto seq = backend_post (read_chunk_task { "(img0)/uniform.bin", 0, 256 });
		CHECK (seq);
		cancel (&scan);
		auto r = future.get ();
		CHECK (r.status == RP_E_CANCELLED && r.report.records.empty ());
		CHECK (scan.done > 0 && scan.done < scan.total);
		MSG msg;
		CHECK (GetMessageW (&msg, notify, WM_APP_TASK_DONE, WM_APP_TASK_DONE) > 0);
		std::unique_ptr<backend_result> read ((backend_result *) msg.lParam);
		CHECK (read->seq == seq && read->error.empty () && read->data.size () == 256);
		for (unsigned j = 0; j < 256; ++j)
			CHECK ((unsigned char) read->data[j] == j);
		rp_job_impl next;
		auto retry = inspect (p, p.info.handlers[0], &next, "(img0)/zero.bin", generation ()).get ();
		CHECK (!retry.status && retry.report.records[2].values[0].real == 0.0);
	}
	puts ("PASS repeated cancel, independent backend read, switch and retry");
}

void measure (package &p, const std::string &path)
{
	rp_job_impl job;
	auto start = std::chrono::steady_clock::now ();
	auto r = inspect (p, p.info.handlers.front (), &job, path, generation ()).get ();
	auto elapsed = std::chrono::steady_clock::now () - start;
	PROCESS_MEMORY_COUNTERS memory {};
	CHECK (GetProcessMemoryInfo (GetCurrentProcess (), &memory, sizeof (memory)));
	if (r.status)
		fprintf (stderr, "%d: %s %s\n", r.status, r.diagnostic.c_str (), job.error.c_str ());
	CHECK (r.status == RP_OK && r.report.records.size () == 3);
	auto &bytes = r.report.records[1].values.at (0);
	auto &entropy = r.report.records[2].values.at (0);
	CHECK (bytes.type == RP_SIZE && bytes.number == job.done && job.done == job.total);
	CHECK (bytes.number ? entropy.type == RP_F64 : (entropy.type == RP_TEXT && entropy.data == "No data"));
	printf ("{\"bytes\":%llu,\"reads\":%llu,\"ms\":%.3f,\"peak_ws\":%zu,\"entropy\":",
		bytes.number, job.backend_reads, std::chrono::duration<double, std::milli> (elapsed).count (),
		memory.PeakWorkingSetSize);
	if (bytes.number)
		printf ("%.17g", entropy.real);
	else
		printf ("null");
	puts ("}");
}
} // namespace

int wmain (int argc, wchar_t **argv)
{
	if (argc == 2 && !wcscmp (argv[1], L"--rover-parser"))
		return plugins::parser_main ();
	CHECK (argc == 4);
	auto registry = discover (argv[1]);
	package *entropy = nullptr;
	for (auto &p : registry)
		if (p.info.id == "org.fsrover.entropy")
			entropy = &p;
	CHECK (entropy && entropy->problem.empty () && entropy->info.handlers.size () == 1);
	CHECK (entropy->info.handlers[0].id == "file" && !entropy->enabled);
	if (!wcscmp (argv[3], L"--inject"))
	{
		inject (entropy->directory);
		message_budget (*entropy);
		return 0;
	}
	HWND wnd = CreateWindowW (L"STATIC", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, nullptr, nullptr);
	CHECK (wnd && backend_start (wnd, true));
	MSG msg;
	CHECK (GetMessageW (&msg, wnd, WM_APP_BACKEND_READY, WM_APP_BACKEND_READY) > 0);
	CHECK (backend_call ([&] { CHECK (!rover_winfile_add ("img0", narrow (argv[2]).c_str (), 0)); }));
	CHECK (enable (*entropy, "en-US"));
	if (!wcscmp (argv[3], L"--cancel"))
		cancel_scans (*entropy, "(img0)/large.bin", wnd);
	else
		measure (*entropy, "(img0)/" + narrow (argv[3]));
	entropy->worker.reset ();
	CHECK (backend_call ([] { CHECK (!rover_winfile_del ("img0")); }));
	CHECK (backend_stop ());
	DestroyWindow (wnd);
	return 0;
}
