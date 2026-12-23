// SPDX-License-Identifier: GPL-3.0-or-later
#define NOMINMAX
#include "../../common/plugin/isolation.h"
#include "gui.h"
#include "bitmapview.h"
#include "strconv.h"
#include <rover.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <set>

#define CHECK(x) do { if (!(x)) { fprintf (stderr, "FAILED line %d: %s\n", \
	__LINE__, #x); ExitProcess (1); } } while (0)

// Exercise the real dialog and copy command without changing the desktop clipboard.
static HGLOBAL captured;
static HANDLE capture (UINT format, HANDLE mem)
{
	CHECK (format == CF_DIB && !captured);
	return captured = mem;
}
#define OpenClipboard(owner) TRUE
#define EmptyClipboard() TRUE
#define SetClipboardData capture
#define CloseClipboard() ((void) 0)
#include "../../FsRover/bitmapview.cpp"
#undef OpenClipboard
#undef EmptyClipboard
#undef SetClipboardData
#undef CloseClipboard

using namespace plugins;

static std::vector<uint8_t> paint (bitmap_document &doc, unsigned page, unsigned step, unsigned dpi = 72)
{
	unsigned w = 12 * dpi, h = 9 * dpi;
	std::vector<uint8_t> image (w * h * 4);
	for (unsigned y = 0; y < h; y += step)
		for (unsigned x = 0; x < w; x += step)
		{
			auto tile = std::make_shared<bitmap_tile> ();
			auto &r = tile->region;
			unsigned dx = (std::min) (step, w - x), dy = (std::min) (step, h - y);
			r = { sizeof (r), RP_ABI_1_0, page, dpi, x, y, dx, dy, dx * 4 + 7, 0, nullptr };
			tile->data.resize (r.stride * dy, 0xea);
			CHECK (!doc.render (tile).get ());
			for (unsigned j = 0; j < dy; ++j)
			{
				auto line = tile->data.data () + j * r.stride;
				CHECK (line[dx * 4] == 0xea && line[r.stride - 1] == 0xea);
				memcpy (image.data () + ((y + j) * w + x) * 4, line, dx * 4);
			}
		}
	return image;
}

static void verify (package &p, const std::string &name, const std::string &path, int expected, unsigned faces)
{
	using namespace std::chrono;
	auto start = steady_clock::now ();
	bitmap_document doc (p, p.info.handlers.front (), path, generation ());
	auto rc = doc.session.open ().get ();
	printf ("%s open=%d %s\n", name.c_str (), rc, doc.session.stats ().diagnostic.c_str ());
	CHECK (rc == (expected < 0 ? expected : RP_OK));
	if (name == "over")
		CHECK (!doc.session.stats ().bytes);
	if (!rc)
	{
		auto stats = doc.session.stats ();
		for (unsigned index : std::set<unsigned> { 0u, faces - 1, faces, unsigned (expected - 1) })
		{
			auto page = std::make_shared<bitmap_page> ();
			page->index = index;
			CHECK (!doc.page (page).get () && page->count == unsigned (expected));
			CHECK (page->info.width_pt == 864 && page->info.height_pt == 648);
			auto whole = paint (doc, index, 1024);
			printf ("  page=%u/%u source=%llu reads=%llu elapsed=%lldms\n", index, page->count,
				stats.bytes, stats.reads, duration_cast<milliseconds> (steady_clock::now () - start).count ());
			CHECK (whole == paint (doc, index, 217));
			if (index == 0 || index == faces)
				CHECK (paint (doc, index, 2048, 117) == paint (doc, index, 512, 117));
			std::ofstream output (name + "-" + std::to_string (index) + ".bgra", std::ios::binary);
			CHECK (output.write ((char *) whole.data (), whole.size ()));
		}
		CHECK (doc.session.stats ().bytes == stats.bytes);
	}
	CHECK (!doc.session.close ().get () && !doc.session.close ().get ());
	CHECK (backend_call ([] { CHECK (!stream_count ()); }));
}

static void clipboard (package &p)
{
	HWND active = nullptr;
	window w (active, p, p.info.handlers.front (), "(img0)/arial.ttf", generation ());
	w.title = L"Copy test";
	HWND dlg = CreateDialogParamW (GetModuleHandleW (nullptr), MAKEINTRESOURCEW (IDD_BITMAP), nullptr,
		dialog, (LPARAM) &w);
	CHECK (dlg && active == dlg);
	auto pump = [&] (auto ready)
	{
		auto until = GetTickCount64 () + 15000;
		while (!ready ())
		{
			CHECK (!w.stop && GetTickCount64 () < until);
			SendMessageW (dlg, WM_TIMER, 1, 0);
			Sleep (1);
		}
	};
	pump ([&] { return w.total != 0; });
	w.mode = window::manual;
	w.zoom = MulDiv (72, 100, dpi_for_window (dlg));
	w.layout (true);
	CHECK (w.dpi >= 69 && w.dpi <= 75);
	SendMessageW (dlg, WM_COMMAND, IDC_BM_COPY, 0);
	SendMessageW (dlg, WM_TIMER, 1, 0);
	SendMessageW (dlg, WM_COMMAND, IDC_BM_NEXT, 0);
	pump ([&] { return w.page && w.page->index == 1; });
	CHECK (!captured && w.copy.empty ());
	SendMessageW (dlg, WM_COMMAND, IDC_BM_COPY, 0);
	pump ([] { return captured != nullptr; });
	auto dib = static_cast<BITMAPINFOHEADER *> (GlobalLock (captured));
	CHECK (dib && dib->biWidth == w.w && dib->biHeight == -w.h && dib->biBitCount == 32);
	auto reference = paint (w.doc, 1, 1024, w.dpi);
	CHECK (!memcmp (dib + 1, reference.data (), reference.size ()));
	GlobalUnlock (captured);
	GlobalFree (captured);
	CHECK (!w.doc.session.close ().get ());
	DestroyWindow (dlg);
	puts ("PASS superseded copy discarded, complete top-down DIB matches reference");
}

int wmain (int argc, wchar_t **argv)
{
	if (argc == 2 && !wcscmp (argv[1], L"--rover-parser"))
		return plugins::parser_main ();
	CHECK (argc == 3);
	setvbuf (stdout, nullptr, _IONBF, 0);
	HWND wnd = CreateWindowW (L"STATIC", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, nullptr, nullptr);
	CHECK (wnd && backend_start (wnd, true));
	MSG msg;
	CHECK (GetMessageW (&msg, wnd, WM_APP_BACKEND_READY, WM_APP_BACKEND_READY) > 0);
	CHECK (backend_call ([&]
	{
		CHECK (!rover_winfile_add ("img0", narrow (argv[2]).c_str (), 0));
		CHECK (!rover_loopback_add ("loop0", "(img0)/inner.tar", 0));
	}));
	auto list = discover (argv[1]);
	auto p = std::find_if (list.begin (), list.end (), [] (auto &i) { return i.info.id == "org.fsrover.font"; });
	CHECK (p != list.end () && !p->enabled && enable (*p, "en"));
	auto &h = p->info.handlers.front ();
	CHECK (h.kind == RP_VIEWER && h.matches_name ("FACE.OTC"));
	CHECK (!bitmap_source ("(hd0)/f.ttf") && !bitmap_source ("(crypto0)/f.ttf"));
	CHECK (!preview_source ("(loop0)/a.ttf") && bitmap_source ("(loop0)/a.ttf"));
	std::ifstream input ("cases.txt");
	std::string name, path;
	int expected;
	unsigned faces, count = 0;
	while (input >> name >> path >> expected >> faces)
	{
		verify (*p, name, path, expected, faces);
		++count;
	}
	CHECK (count >= 6);
	clipboard (*p);
	{
		bitmap_document doc (*p, h, "(img0)/arial.ttf", generation ());
		CHECK (!doc.session.open ().get ());
		invalidate ();
		CHECK (doc.session.disconnected ());
		CHECK (!doc.session.close ().get ());
	}
	{
		bitmap_document doc (*p, h, "(img0)/arial.ttf", generation ());
		auto open = doc.session.open ();
		auto done = doc.session.close ();
		auto result = open.get ();
		CHECK (result == RP_E_CANCELLED || result == RP_E_GONE || result == RP_OK);
		CHECK (!done.get ());
	}
	CHECK (!GetModuleHandleW (L"font.dll"));
	list.clear ();
	CHECK (backend_call ([]
	{
		CHECK (!stream_count ());
		CHECK (!rover_loopback_del ("loop0"));
		CHECK (!rover_winfile_del ("img0"));
	}));
	CHECK (backend_stop ());
	DestroyWindow (wnd);
	puts ("PASS isolated tiles, padding, invalidation, early close and unload");
	return 0;
}
