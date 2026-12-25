// SPDX-License-Identifier: GPL-3.0-or-later
// Link production FsRover objects, including the backend and WinFsp.
#include "backend.h"
#include "dokanfs.h"
#include "viewerstream.h"
#include "strconv.h"
#include <rover.h>
#include <wrl.h>
#include <cstdio>
#include <fstream>
#include <chrono>

using namespace plugins;
using Microsoft::WRL::ComPtr;
using namespace std::chrono_literals;

#define CHECK(expr) do { if (!(expr)) { fprintf (stderr, "FAILED %d: %s\n", \
	__LINE__, #expr); ExitProcess (1); } } while (0)

static const std::string fat = "(img0)/EFI/BOOT/BOOTX64.EFI";
static const std::string zip = "(packed)/sample.bin";
static std::string bytes;
static std::wstring mounted;
static std::atomic<unsigned> ticks, listings, removals;
static HWND notify;

static void add (const char *id, const std::string &image)
{
	CHECK (backend_call ([&] { CHECK (!rover_winfile_add (id, image.c_str (), 0)); }));
}

static void empty ()
{
	CHECK (backend_call ([] { CHECK (!stream_count ()); }));
}

static void seek (IStream *view, int64_t offset, DWORD origin = STREAM_SEEK_SET)
{
	LARGE_INTEGER delta;
	delta.QuadPart = offset;
	CHECK (view->Seek (delta, origin, nullptr) == S_OK);
}

static std::string read (IStream *view, ULONG count, HRESULT expected = S_OK)
{
	std::string data (count, '\0');
	ULONG got = ULONG_MAX;
	auto hr = view->Read (data.data (), count, &got);
	if (hr != expected)
		fprintf (stderr, "Read=%08lX expected=%08lX\n", hr, expected);
	CHECK (hr == expected && got <= count);
	CHECK (FAILED (hr) ? !got : hr != S_OK || got == count);
	data.resize (got);
	return data;
}

static ComPtr<IStream> view_of (viewer_session &session)
{
	ComPtr<IStream> view;
	CHECK (session.stream (&view) == S_OK);
	return view;
}

static void check_source (IStream *file, viewer_session &session)
{
	STATSTG info;
	CHECK (!file->Stat (&info, STATFLAG_NONAME) && info.cbSize.QuadPart == bytes.size ());
	CHECK (info.type == STGTY_STREAM && info.grfMode == STGM_READ);
	CHECK (file->Write ("x", 1, nullptr) == STG_E_ACCESSDENIED);
	CHECK (file->SetSize ({}) == STG_E_ACCESSDENIED);
	CHECK (file->Read (nullptr, 0, nullptr) == S_OK);
	CHECK (file->Read (nullptr, 1, nullptr) == STG_E_INVALIDPOINTER);
	seek (file, -5, STREAM_SEEK_END);
	LARGE_INTEGER delta;
	delta.QuadPart = INT64_MIN;
	CHECK (file->Seek (delta, STREAM_SEEK_CUR, nullptr) == STG_E_INVALIDFUNCTION);
	delta.QuadPart = INT64_MAX;
	CHECK (file->Seek (delta, STREAM_SEEK_END, nullptr) == STG_E_INVALIDFUNCTION);
	CHECK (file->Seek ({}, 3, nullptr) == STG_E_INVALIDFUNCTION);
	CHECK (read (file, 9, S_FALSE) == bytes.substr (bytes.size () - 5));
	CHECK (read (file, 1, S_FALSE).empty ());
	seek (file, 0);
	auto data = read (file, (ULONG) bytes.size ());
	CHECK (data == bytes);
	std::ofstream ("fat.out", std::ios::binary).write (data.data (), data.size ());

	ComPtr<IStream> slice;
	CHECK (session.stream (&slice, UINT64_MAX, 1) == E_INVALIDARG);
	CHECK (session.stream (&slice, 1, UINT64_MAX - 1) == E_INVALIDARG);
	CHECK (!session.stream (&slice, 137, 12));
	CHECK (!slice->Stat (&info, 0) && info.cbSize.QuadPart == 12);
	CHECK (read (slice.Get (), 30, S_FALSE) == bytes.substr (137, 12));
	seek (slice.Get (), -4, STREAM_SEEK_CUR);
	CHECK (read (slice.Get (), 4) == bytes.substr (145, 4));
	seek (file, 777);
	ComPtr<IStream> clone;
	CHECK (!file->Clone (&clone));
	auto a = std::async (std::launch::async, [&]
	{
		CHECK (SUCCEEDED (CoInitializeEx (nullptr, COINIT_MULTITHREADED)));
		for (int i = 0; i < 16; ++i)
			CHECK (read (clone.Get (), 4096) == bytes.substr (777 + 4096 * i, 4096));
		CoUninitialize ();
	});
	for (int i = 0; i < 16; ++i)
	{
		seek (file, 8000 - 143 * i);
		CHECK (read (file, 512) == bytes.substr (8000 - 143 * i, 512));
	}
	a.get ();
	auto stats = session.stats ();
	CHECK (stats.opens == 1 && stats.reads == 35 + (data.size () + 1048575) / 1048576
		&& stats.pending == 0);
	printf ("PASS FAT and concurrent clones: opens=%llu reads=%llu bytes=%llu\n",
		stats.opens, stats.reads, stats.bytes);
}

static void authorization (plugin_worker &worker, viewer_session &first)
{
	viewer_session second (worker, zip, generation (), "second");
	CHECK (second.open ().get () == RP_OK);
	rp_job expired = nullptr;
	rp_stream original = nullptr;
	CHECK (first.request ([&] (rp_job job, rp_stream stream)
	{
		expired = job;
		original = stream;
		return RP_OK;
	}).get () == RP_OK);
	uint32_t got;
	char c;
	CHECK (jobs.cancelled (expired));
	CHECK (streams.read_at (original, expired, 0, &c, 1, &got) == RP_E_INVALID && !got);
	for (int i = 0; i < 20; ++i)
		CHECK (first.request ([&] (rp_job job, rp_stream stream)
		{
			CHECK (job != expired && stream == original && !jobs.cancelled (job));
			CHECK (streams.read_at (stream, expired, 0, &c, 1, &got) == RP_E_INVALID);
			return streams.read_at (stream, job, 0, &c, 1, &got);
		}).get () == RP_OK);
	CHECK (second.request ([&] (rp_job job, rp_stream stream)
	{
		rp_stream_info info { sizeof (info), RP_ABI_1_0 };
		CHECK (!streams.get_info (stream, &info) && (info.flags & RP_STREAM_SLOW_SEEK));
		CHECK (streams.read_at (original, job, 0, &c, 1, &got) == RP_E_INVALID);
		auto late = std::async (std::launch::async, [&]
		{
			return streams.read_at (stream, job, 0, &c, 1, &got);
		});
		CHECK (late.get () == RP_E_INVALID);
		return RP_OK;
	}).get () == RP_OK);
	auto view = view_of (second);
	seek (view.Get (), -15, STREAM_SEEK_END);
	CHECK (read (view.Get (), 15) == bytes.substr (bytes.size () - 15));
	seek (view.Get (), 0);
	auto data = read (view.Get (), (ULONG) (5 * bytes.size ()));
	std::ofstream ("zip.out", std::ios::binary).write (data.data (), data.size ());
	auto stats = second.stats ();
	CHECK (stats.opens == 1 && stats.reads == 1 + (data.size () + 1048575) / 1048576);
	printf ("PASS expired, foreign, off-worker; ZIP backwards seek: opens=%llu reads=%llu bytes=%llu\n",
		stats.opens, stats.reads, stats.bytes);
	CHECK (!second.close ().get ());
	read (view.Get (), 1, STG_E_REVERTED);
}

static void resources (plugin_worker &worker)
{
	rp_stream retained = nullptr;
	rp_job last = nullptr;
	int calls = 0, closes = 0;
	viewer_hooks hooks;
	hooks.open = [&] (rp_job job, rp_stream file)
	{
		retained = file;
		last = job;
		return streams.retain (file);
	};
	hooks.read = [&] (rp_job job, uint64_t id, uint64_t offset, void *buf, uint32_t n, uint32_t *got)
	{
		CHECK (job != last && jobs.cancelled (last) && id == 42);
		last = job;
		if (++calls == 2)
		{
			jobs.error (job, "injected resource I/O failure");
			return RP_E_IO;
		}
		return streams.read_at (retained, job, offset, buf, (std::min) (7u, n), got);
	};
	hooks.close = [&] (rp_job) { ++closes; streams.release (retained); return RP_OK; };
	viewer_session s (worker, fat, generation (), "provider", std::move (hooks));
	CHECK (!s.open ().get ());
	ComPtr<IStream> view;
	viewer_resource r { 42, RP_UNKNOWN, RP_STREAM_RANDOM };
	CHECK (s.stream (&view, 0, 1, &r) == STG_E_INVALIDFUNCTION);
	r.size = bytes.size ();
	r.flags = 0;
	CHECK (s.stream (&view, 0, 1, &r) == STG_E_INVALIDFUNCTION);
	r.flags = RP_STREAM_RANDOM;
	CHECK (s.stream (&view) == E_INVALIDARG);
	CHECK (!s.stream (&view, 19, 39, &r));
	read (view.Get (), 29, STG_E_READFAULT);
	CHECK (s.stats ().diagnostic == "injected resource I/O failure");
	CHECK (read (view.Get (), 29) == bytes.substr (19, 29));
	CHECK (read (view.Get (), 15, S_FALSE) == bytes.substr (48, 10));
	CHECK (!s.close ().get () && !s.close ().get () && closes == 1);
	CHECK (s.request ({}).get () == RP_E_GONE);
	CHECK (view->Stat (nullptr, 0) == STG_E_INVALIDPOINTER);
	read (view.Get (), 0, STG_E_REVERTED);
	empty ();
	puts ("PASS resource subrange, 7-byte reads, rollback, token rotation and single close");
}

static HANDLE entered, resume;

static void pause_read (unsigned long long, unsigned long long, void *)
{
	SetEvent (entered);
	CHECK (WaitForSingleObject (resume, 10000) == WAIT_OBJECT_0);
}

template<class F> static void until (F ready)
{
	auto end = GetTickCount64 () + 10000;
	while (!ready ())
	{
		CHECK (GetTickCount64 () < end);
		Sleep (2);
	}
}

static void cancellation (plugin_worker &worker)
{
	viewer_session s (worker, fat, generation (), "shell");
	CHECK (!s.open ().get ());
	auto view = view_of (s);
	auto other = view_of (s);
	entered = CreateEventW (nullptr, TRUE, FALSE, nullptr);
	resume = CreateEventW (nullptr, TRUE, FALSE, nullptr);
	CHECK (backend_call ([] { rover_set_progress (pause_read, nullptr); }));
	auto active = std::async (std::launch::async, [&]
	{
		read (view.Get (), 4096, HRESULT_FROM_WIN32 (ERROR_CANCELLED));
	});
	CHECK (WaitForSingleObject (entered, 5000) == WAIT_OBJECT_0);
	s.cancel_current ();
	CHECK (active.wait_for (25ms) == std::future_status::timeout);
	SetEvent (resume);
	active.get ();
	CHECK (read (view.Get (), 512) == bytes.substr (0, 512));
	ResetEvent (entered);
	ResetEvent (resume);
	auto busy = std::async (std::launch::async, [&] { read (view.Get (), 4096, STG_E_REVERTED); });
	CHECK (WaitForSingleObject (entered, 5000) == WAIT_OBJECT_0);
	auto queued = std::async (std::launch::async, [&] { read (other.Get (), 1, STG_E_REVERTED); });
	until ([&] { return s.stats ().pending == 2; });
	auto done = s.close ();
	CHECK (queued.wait_for (1s) == std::future_status::ready);
	queued.get ();
	CHECK (done.wait_for (25ms) == std::future_status::timeout);
	SetEvent (resume);
	busy.get ();
	CHECK (!done.get () && !s.stats ().pending);
	CHECK (backend_call ([] { rover_set_progress (nullptr, nullptr); }));
	CloseHandle (entered);
	CloseHandle (resume);
	empty ();
	puts ("PASS cancel one blocked read, retry, drain active and revoke queued clone");
}

static void revoke_while_queued (plugin_worker &worker)
{
	/* Hold the module lane without holding a backend or session lock.
	   Source removal must wake the caller before the lane drains. */
	std::promise<void> unblock;
	auto wait = unblock.get_future ();
	std::atomic<int> closes = 0;
	viewer_hooks hooks;
	hooks.close = [&] (rp_job) { ++closes; return RP_OK; };
	viewer_session current (worker, fat, generation (), "source", std::move (hooks));
	CHECK (!current.open ().get ());
	auto view = view_of (current);
	auto blocker = worker.submit ([&] { wait.wait (); });
	auto pending = std::async (std::launch::async, [&] { read (view.Get (), 5, STG_E_REVERTED); });
	until ([&] { return current.stats ().pending == 1; });
	invalidate ();
	CHECK (pending.wait_for (1s) == std::future_status::ready);
	pending.get ();
	unblock.set_value ();
	blocker.get ();
	worker.submit ([] {}).get ();
	CHECK (closes == 1 && !current.stats ().pending);
	empty ();
	puts ("PASS automatic source revocation before queued I/O, no explicit close");
}

static void cancel_open (plugin_worker &worker)
{
	std::promise<void> started, resume_open;
	auto pending = resume_open.get_future ();
	int closes = 0;
	viewer_hooks hooks;
	hooks.open = [&] (rp_job job, rp_stream)
	{
		started.set_value ();
		pending.wait ();
		CHECK (jobs.cancelled (job));
		return RP_OK; /* Success racing cancellation still requires close. */
	};
	hooks.close = [&] (rp_job) { ++closes; return RP_OK; };
	viewer_session s (worker, fat, generation (), "cancel-open", std::move (hooks));
	auto opening = s.open ();
	CHECK (started.get_future ().wait_for (5s) == std::future_status::ready);
	s.cancel_current ();
	resume_open.set_value ();
	CHECK (opening.get () == RP_E_CANCELLED && !s.close ().get () && closes == 1);
	empty ();
	puts ("PASS cancelled open rolls back successful provider");
}

static void lifetime (plugin_worker &worker)
{
	viewer_session missing (worker, "(img0)/no-such-file", generation (), "bad");
	CHECK (missing.open ().get () == RP_E_IO && !missing.stats ().diagnostic.empty ());
	viewer_hooks hooks;
	hooks.open = [] (rp_job, rp_stream) { return RP_E_UNSUPPORTED; };
	viewer_session failed (worker, fat, generation (), "bad", std::move (hooks));
	CHECK (failed.open ().get () == RP_E_UNSUPPORTED);
	empty ();

	viewer_hooks limited;
	limited.close = [] (rp_job job)
	{
		jobs.error (job, "Parser message limit exceeded");
		return RP_E_LIMIT;
	};
	viewer_session exhausted (worker, fat, generation (), "limit", std::move (limited));
	CHECK (!exhausted.open ().get () && exhausted.close ().get () == RP_E_LIMIT);
	CHECK (exhausted.stats ().diagnostic == "Parser message limit exceeded");
	empty ();
	puts ("PASS viewer close preserves budget failure and diagnostic");

	viewer_session big (worker, "(big)/large.bin", generation (), "big");
	CHECK (!big.open ().get ());
	auto large = view_of (big);
	seek (large.Get (), (1LL << 32) + 13);
	CHECK (read (large.Get (), 100, S_FALSE) == "past four GiB");
	CHECK (!big.close ().get ());

	ComPtr<IStream> delayed;
	{
		viewer_session old (worker, fat, generation (), "old");
		CHECK (!old.open ().get ());
		delayed = view_of (old);
		invalidate ();
		read (delayed.Get (), 1, STG_E_REVERTED);
		CHECK (!old.close ().get ());
	}
	viewer_session replacement (worker, zip, generation (), "new");
	CHECK (!replacement.open ().get ());
	auto current = view_of (replacement);
	read (delayed.Get (), 1, STG_E_REVERTED);
	CHECK (read (current.Get (), 32) == bytes.substr (0, 32));
	CHECK (backend_post (winfile_del_task { "packed" }));
	until ([] { return removals.load () == 1; });
	add ("packed", "other.tar");
	viewer_session reused (worker, zip, generation (), "new");
	CHECK (!reused.open ().get ());
	CHECK (read (view_of (reused).Get (), 4) == "NEXT");
	read (current.Get (), 1, STG_E_REVERTED);
	CHECK (!replacement.close ().get () && !reused.close ().get ());
	empty ();
	puts ("PASS failed open rollback, >4 GiB, delayed release, removal and same-name reuse");
}

static void interleave (IStream *view)
{
	auto start = ticks.load ();
	auto mounted_read = std::async (std::launch::async, []
	{
		if (mounted.empty ())
			return;
		until ([] { return GetFileAttributesW (mounted.c_str ()) != INVALID_FILE_ATTRIBUTES; });
		std::ifstream f (mounted, std::ios::binary);
		std::string data (bytes.size (), '\0');
		CHECK (f.read (data.data (), data.size ()) && data == bytes);
	});
	for (int i = 0; i < 32; ++i)
	{
		CHECK (backend_post (list_dir_task { "(img0)/EFI/BOOT" }));
		seek (view, i * 8192);
		CHECK (read (view, 8192) == bytes.substr (i * 8192, 8192));
		Sleep (5);
	}
	mounted_read.get ();
	until ([] { return listings.load () == 32; });
	CHECK (ticks > start);
	printf ("PASS %u directory results, GUI heartbeat=%u, WinFsp=%s\n",
		listings.load (), ticks.load () - start, mounted.empty () ? "skipped" : "read verified");
}

template<class T> static void pump_until (std::future<T> &tests)
{
	MSG msg;
	while (tests.wait_for (0ms) != std::future_status::ready)
	{
		MsgWaitForMultipleObjects (0, nullptr, FALSE, 20, QS_ALLINPUT);
		while (PeekMessageW (&msg, nullptr, 0, 0, PM_REMOVE))
		{
			if (msg.message == WM_APP_TASK_DONE)
			{
				std::unique_ptr<backend_result> result ((backend_result *) msg.lParam);
				CHECK (result->error.empty ());
				if (result->type == backend_task_type::list_dir)
				{
					CHECK (!result->entries.empty ());
					++listings;
				}
				else if (result->type == backend_task_type::winfile_del)
					++removals;
			}
			else if (msg.message == WM_TIMER)
				++ticks;
			else
				DispatchMessageW (&msg);
		}
	}
}

int wmain (int argc, wchar_t **argv)
{
	CHECK (argc == 3 || argc == 4);
	setvbuf (stdout, nullptr, _IONBF, 0);
	CHECK (SUCCEEDED (CoInitializeEx (nullptr, COINIT_APARTMENTTHREADED)));
	std::ifstream input ("reference.efi", std::ios::binary);
	bytes.assign (std::istreambuf_iterator<char> (input), {});
	CHECK (bytes.size () > 1048576);
	notify = CreateWindowW (L"STATIC", L"FsRover P4.1", WS_OVERLAPPEDWINDOW,
		50, 50, 360, 120, nullptr, nullptr, nullptr, nullptr);
	CHECK (notify && backend_start (notify, true));
	MSG msg;
	CHECK (GetMessageW (&msg, notify, WM_APP_BACKEND_READY, WM_APP_BACKEND_READY) > 0);
	ShowWindow (notify, SW_SHOWNOACTIVATE);
	CHECK (SetTimer (notify, 1, 15, nullptr));
	add ("img0", narrow (argv[1]));
	add ("big", narrow (argv[2]));
	add ("packed", "compressed.zip");
	dokan_mount *mount = nullptr;
	if (argc == 4)
	{
		WIN32_FILE_ATTRIBUTE_DATA attr;
		CHECK (GetFileAttributesExW (argv[1], GetFileExInfoStandard, &attr));
		CHECK (dokanfs_init (notify) && dokanfs_select_backend (dokanfs_backend::winfsp));
		DWORD mask = GetLogicalDrives ();
		wchar_t letter = L'Z';
		while (letter > L'D' && (mask & (1u << (letter - L'A'))))
			--letter;
		CHECK (letter > L'D');
		std::wstring why;
		mount = dokanfs_mount ("img0", "fat", (uint64_t (attr.nFileSizeHigh) << 32) | attr.nFileSizeLow,
			512, letter, false, &why);
		if (!mount)
			fprintf (stderr, "%s\n", narrow (why).c_str ());
		CHECK (mount);
		mounted = std::wstring (1, letter) + L":\\EFI\\BOOT\\BOOTX64.EFI";
	}
	{
		plugin_worker worker;
		viewer_session first (worker, fat, generation (), "shell");
		auto opened = first.open ();
		pump_until (opened);
		CHECK (!opened.get ());
		auto initial = view_of (first);
		read (initial.Get (), 1, RPC_E_CANTCALLOUT_ININPUTSYNCCALL);
		CHECK (backend_call ([&] { read (initial.Get (), 1, RPC_E_CANTCALLOUT_ININPUTSYNCCALL); }));
		worker.submit ([&] { read (initial.Get (), 1, RPC_E_CANTCALLOUT_ININPUTSYNCCALL); }).get ();
		IStream *marshaled = nullptr;
		CHECK (!CoMarshalInterThreadInterfaceInStream (IID_IStream, initial.Get (), &marshaled));
		auto tests = std::async (std::launch::async, [&]
		{
			CHECK (SUCCEEDED (CoInitializeEx (nullptr, COINIT_MULTITHREADED)));
			ComPtr<IStream> file;
			CHECK (!CoGetInterfaceAndReleaseStream (marshaled, IID_PPV_ARGS (&file)));
			check_source (file.Get (), first);
			authorization (worker, first);
			interleave (file.Get ());
			CHECK (!first.close ().get ());
			file.Reset ();
			empty ();
			CoUninitialize ();
		});
		pump_until (tests);
		tests.get ();
		if (mount)
		{
			dokanfs_unmount (mount);
			dokanfs_shutdown ();
			CHECK (!dokanfs_count ());
		}
		auto rest = std::async (std::launch::async, [&]
		{
			CHECK (SUCCEEDED (CoInitializeEx (nullptr, COINIT_MULTITHREADED)));
			resources (worker);
			cancellation (worker);
			cancel_open (worker);
			revoke_while_queued (worker);
			lifetime (worker);
			/* Defensive backend shutdown with a still-live COM view. */
			viewer_session last (worker, fat, generation (), "shutdown");
			CHECK (!last.open ().get ());
			auto late = view_of (last);
			CHECK (backend_stop ());
			read (late.Get (), 1, STG_E_REVERTED);
			CHECK (!last.close ().get () && !last.stats ().pending);
			late.Reset ();
			CoUninitialize ();
		});
		pump_until (rest);
		rest.get ();
	}
	DestroyWindow (notify);
	CoUninitialize ();
	puts ("PASS Viewer shutdown");
}
