// SPDX-License-Identifier: GPL-3.0-or-later
/* Use the production STA implementation and the shipping PDF DLL. */
#include "../../common/plugin/isolation.h"
#include "../../FsRover/webview.cpp"
#include <rover.h>
#include <cstdio>
#include <fstream>

#define CHECK(x) do { if (!(x)) { fprintf (stderr, "FAILED line %d: %s\n", \
	__LINE__, #x); ExitProcess (1); } } while (0)

using namespace plugins;
using namespace Microsoft::WRL;

static void add (const fs::path &archive)
{
	CHECK (backend_call ([&] { CHECK (!rover_winfile_add ("img0", narrow (archive.wstring ()).c_str (), 0)); }));
}

static void remove_image (HWND hwnd)
{
	CHECK (backend_post (winfile_del_task { "img0" }));
	MSG msg;
	CHECK (GetMessageW (&msg, hwnd, WM_APP_TASK_DONE, WM_APP_TASK_DONE) > 0);
	std::unique_ptr<backend_result> result ((backend_result *) msg.lParam);
	CHECK (result && result->error.empty ());
}

static void verify (package &pkg, HWND hwnd, const fs::path &archive)
{
	const auto &handler = pkg.info.handlers.front ();
	CHECK (handler.kind == RP_WEB_VIEWER && handler.id == "document" && handler.matches_name ("BOOK.PDF"));
	CHECK (handler.matches_prefix ("%PDF-1.7") && !handler.matches_prefix ("%PDX-"));
	for (const char *file : { "wrong.pdf", "over.pdf", "alias.bin", "limit.pdf" })
	{
		web_document doc (pkg, handler, std::string ("(img0)/") + file, generation ());
		auto status = doc.session.open ().get ();
		if (!strcmp (file, "wrong.pdf"))
			CHECK (status == RP_E_UNSUPPORTED);
		else
		{
			auto info = std::make_shared<web_info> ();
			CHECK (!status && !doc.entry (info).get () && info->path == "document.pdf");
			CHECK (doc.lookup (info).get () == (!strcmp (file, "over.pdf") ? RP_E_LIMIT : RP_OK));
			CHECK (info->mime == "application/pdf");
			if (!strcmp (file, "limit.pdf"))
				CHECK (info->resource.size == 16 * 1024 * 1024);
			if (!strcmp (file, "over.pdf"))
				CHECK (doc.session.stats ().bytes == 8);
			for (auto invalid : { "../document.pdf", "Document.pdf", "alias.bin", "favicon.ico" })
			{
				info->path = invalid;
				CHECK (doc.lookup (info).get () == RP_E_UNSUPPORTED);
			}
		}
		CHECK (!doc.session.close ().get ());
	}
	puts ("PASS PDF signature, renamed input, exact and over limit, single resource namespace");

	ComPtr<IStream> stale;
	for (int pass = 0; pass < 4; ++pass)
	{
		if (pass)
			add (pass % 2 ? archive.parent_path () / "other.tar" : archive);
		std::ifstream input (pass % 2 ? "small.pdf" : "pages.pdf", std::ios::binary);
		std::string bytes (std::istreambuf_iterator<char> (input), {});
		web_document doc (pkg, handler, "(img0)/pages.pdf", generation ());
		auto info = std::make_shared<web_info> ();
		CHECK (!doc.session.open ().get () && !doc.entry (info).get () && !doc.lookup (info).get ());
		CHECK (info->resource.size == bytes.size ());
		ComPtr<IStream> full, tail;
		CHECK (doc.session.stream (&full, 0, RP_UNKNOWN, &info->resource) == S_OK);
		CHECK (doc.session.stream (&tail, bytes.size () - 61, 61, &info->resource) == S_OK);
		auto read = std::async (std::launch::async, [&]
		{
			ULONG got;
			std::string data (bytes.size () + 1, '\0');
			CHECK (tail->Read (data.data (), 128, &got) == S_FALSE && got == 61);
			CHECK (bytes.compare (bytes.size () - got, got, data, 0, got) == 0);
			CHECK (full->Read (data.data (), (ULONG) data.size (), &got) == S_FALSE);
			CHECK (got == bytes.size () && data.compare (0, got, bytes) == 0);
			if (stale)
				CHECK (stale->Read (data.data (), 8, &got) == STG_E_REVERTED && !got);
		});
		read.get ();
		CHECK (doc.session.stats ().opens == 1 && doc.session.stats ().bytes == bytes.size () + 69);
		stale = full;
		if (pass % 2)
			remove_image (hwnd);
		CHECK (!doc.session.close ().get () && !doc.session.stats ().pending);
		CHECK (stale->Seek ({}, STREAM_SEEK_SET, nullptr) == STG_E_REVERTED);
		CHECK (backend_call ([] { CHECK (!stream_count ()); }));
		if (!(pass % 2))
			remove_image (hwnd);
	}
	puts ("PASS independent source bytes, bounded reads, close, removal, same-path reuse and stale streams");
}

static double now ()
{
	LARGE_INTEGER t, f;
	QueryPerformanceCounter (&t);
	QueryPerformanceFrequency (&f);
	return double (t.QuadPart) / f.QuadPart;
}

static void turn (window &w, bool down)
{
	printf ("%.6f turn %d\n", now (), down);
	auto args = down ? LR"({"type":"mouseWheel","x":410,"y":400,"deltaX":0,"deltaY":765})"
		: LR"({"type":"mouseWheel","x":410,"y":400,"deltaX":0,"deltaY":-765})";
	auto done = Callback<ICoreWebView2CallDevToolsProtocolMethodCompletedHandler> (
		[] (HRESULT hr, LPCWSTR) -> HRESULT { CHECK (SUCCEEDED (hr)); return S_OK; });
	check (w.browser->CallDevToolsProtocolMethod (L"Input.dispatchMouseEvent", args, done.Get ()));
}

static void desktop (package &pkg, HWND hwnd, const std::string &name)
{
	auto state = std::make_shared<window> (hwnd, pkg, pkg.info.handlers.front (),
		"(img0)/" + name + ".pdf", generation ());
	auto &w = *state;
	ShowWindow (hwnd, SW_SHOWNOACTIVATE);
	printf ("%.6f window %llu\n", now (), uint64_t (hwnd));
	printf ("%.6f open\n", now ());
	w.operation = w.doc.session.open ();
	CHECK (SetTimer (hwnd, 1, 15, nullptr));
	uint64_t bytes = 0;
	bool launched = false;
	MSG msg;
	while (GetMessageW (&msg, nullptr, 0, 0) > 0)
	{
		if (msg.hwnd == hwnd && msg.message == WM_CLOSE)
			w.stop = true;
		else if (msg.hwnd == hwnd && msg.message == WM_APP + 20)
		{
			remove_image (hwnd);
			CHECK (generation () != w.source);
			printf ("%.6f removed\n", now ());
		}
		else if (msg.hwnd == hwnd && msg.message == WM_APP)
			turn (w, msg.wParam != 0);
		else if (msg.hwnd == hwnd && msg.message == WM_TIMER)
		{
			double before = now ();
			if (!w.disposed)
			{
				w.tick ();
				if (w.disposed)
					CHECK (SetTimer (hwnd, 1, 15, nullptr));
			}
			if (w.initializing && !launched)
			{
				launched = true;
				printf ("%.6f start\n", before);
				printf ("%.6f profile %ls\n", now (), w.folder->dir.filename ().c_str ());
			}
			if (w.disposed && w.closing.wait_for (0s) == std::future_status::ready
				&& cleanups.back ().wait_for (0s) == std::future_status::ready)
				break;
		}
		else
		{
			auto pending = w.pending.size ();
			bool init = w.initializing;
			TranslateMessage (&msg);
			DispatchMessageW (&msg);
			if (init && w.browser)
			{
				string_out version;
				check (w.environment->get_BrowserVersionString (&version.value));
				printf ("%.6f navigate %ls\n", now (), version.value);
			}
			if (w.pending.size () > pending)
			{
				auto &req = w.pending.back ();
				printf ("%.6f request %s %s %ls\n", now (), req.head ? "HEAD" : "GET",
					req.info->path.c_str (), req.range.empty () ? L"-" : req.range.c_str ());
			}
		}
		auto stats = w.doc.session.stats ();
		if (stats.bytes != bytes)
		{
			bytes = stats.bytes;
			printf ("%.6f source %llu %llu\n", now (), bytes, stats.reads);
		}
		CHECK (w.error.empty ());
	}
	CHECK (w.disposed && !w.closing.get ());
	finish_web_cleanup ();
	CHECK (backend_call ([] { CHECK (!stream_count ()); }));
	printf ("%.6f closed\n", now ());
}

int wmain (int argc, wchar_t **argv)
{
	if (argc == 2 && !wcscmp (argv[1], L"--rover-parser"))
		return plugins::parser_main ();
	CHECK (argc == 3 || argc == 4);
	setvbuf (stdout, nullptr, _IONBF, 0);
	SetProcessDpiAwarenessContext (DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
	check (CoInitializeEx (nullptr, COINIT_APARTMENTTHREADED));
	auto hwnd = CreateWindowExW (WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"STATIC", L"FsRover PDF test",
		WS_POPUP | WS_CLIPCHILDREN, 60, 60, 800, 840, nullptr, nullptr, GetModuleHandleW (nullptr), nullptr);
	CHECK (hwnd && backend_start (hwnd, true));
	MSG msg;
	CHECK (GetMessageW (&msg, hwnd, WM_APP_BACKEND_READY, WM_APP_BACKEND_READY) > 0);
	add (argv[2]);
	auto packages = discover (argv[1]);
	auto found = std::find_if (packages.begin (), packages.end (), [] (const package &p)
	{
		return p.info.id == "org.fsrover.pdf";
	});
	CHECK (found != packages.end () && !found->enabled && enable (*found, "en"));
	if (argc == 4)
		desktop (*found, hwnd, narrow (argv[3]));
	else
		verify (*found, hwnd, argv[2]);
	packages.clear ();
	CHECK (backend_stop ());
	DestroyWindow (hwnd);
	CoUninitialize ();
	return 0;
}
