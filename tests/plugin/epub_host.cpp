// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../common/plugin/isolation.h"
#include "../../FsRover/webview.cpp"
#include <rover.h>
#include <cstdio>
#include <algorithm>

#define CHECK(x) do { if (!(x)) { fprintf (stderr, "FAILED line %d: %s\n", \
	__LINE__, #x); ExitProcess (1); } } while (0)

using namespace plugins;
using namespace Microsoft::WRL;

static std::shared_ptr<web_info> lookup (web_document &doc, std::string path, rp_status expected = RP_OK)
{
	auto info = std::make_shared<web_info> ();
	info->path = path;
	auto status = doc.lookup (info).get ();
	if (status != expected)
		printf ("lookup %s %d %s\n", path.c_str (), status, doc.session.stats ().diagnostic.c_str ());
	CHECK (status == expected);
	return info;
}

static std::string read (web_document &doc, const web_info &info, uint64_t start = 0, ULONG count = 0)
{
	ComPtr<IStream> body;
	CHECK (!doc.session.stream (&body, start, count ? count : RP_UNKNOWN, &info.resource));
	return std::async (std::launch::async, [&]
	{
		std::string data (count ? count : (size_t) info.resource.size, '\0');
		ULONG n = 0;
		CHECK (body->Read (data.data (), (ULONG) data.size (), &n) == S_OK && n == data.size ());
		return data;
	}).get ();
}

static void verify (package &p, bool real)
{
	auto &h = p.info.handlers.front ();
	CHECK (h.matches_name ("BOOK.EPUB") && h.kind == RP_WEB_VIEWER);
	for (auto [name, expected] : std::map<std::string, rp_status> {
		{ "missing", RP_E_CORRUPT }, { "broken", RP_E_CORRUPT }, { "escape", RP_E_CORRUPT },
		{ "alias", RP_E_CORRUPT }, { "drm", RP_E_UNSUPPORTED }, { "ratio", RP_E_LIMIT },
		{ "count", RP_E_LIMIT }, { "big", RP_E_LIMIT }, { "total", RP_E_LIMIT },
		{ "duplicate", RP_E_CORRUPT }, { "xxe", RP_E_CORRUPT }, { "traversal", RP_E_CORRUPT },
		{ "abs", RP_E_CORRUPT }, { "active", RP_OK }, { "dtd", RP_OK }, { "crc", RP_OK } })
	{
		web_document doc (p, h, "(img0)/" + name + ".epub", generation ());
		auto status = doc.session.open ().get ();
		printf ("%s %d %s\n", name.c_str (), status, doc.session.stats ().diagnostic.c_str ());
		CHECK (status == expected);
		if (name == "active")
		{
			auto html = read (doc, *lookup (doc, "OPS/text/z.xhtml"));
			CHECK (html.find ("Safe text") != html.npos && html.find ("After script") != html.npos);
			for (auto blocked : { "<script", "javascript:", "document.title", "alert", "onclick", "example.invalid", "iframe", "file:" })
				CHECK (html.find (blocked) == html.npos);
		}
		if (name == "dtd" || name == "crc")
			lookup (doc, "OPS/text/z.xhtml", RP_E_CORRUPT);
		CHECK (!doc.session.close ().get ());
		CHECK (backend_call ([] { CHECK (!stream_count ()); }));
	}
	puts ("PASS invalid packages, limits, DRM, remote content, active elements, DTD, CRC and rollback");

	web_document doc (p, h, "(img0)/harbour.epub", generation ());
	web_document other (p, h, "(img0)/other.epub", generation ());
	CHECK (!doc.session.open ().get () && !other.session.open ().get ());
	auto entry = std::make_shared<web_info> ();
	CHECK (!doc.entry (entry).get ());
	auto toc = read (doc, *lookup (doc, entry->path));
	CHECK (toc.find ("<h1>Harbour &amp; Light</h1>") != toc.npos && toc.find ("urn:test") == toc.npos);
	CHECK (toc.find ("Morning") < toc.find ("The Pier") && toc.find ("The Pier") < toc.find ("Night"));
	for (auto path : { "private.txt", "META-INF/container.xml", "OPS/pkg/main.opf", "OPS/text/../text/z.xhtml",
		"OPS/text/end%20page.xhtml", "/OPS/text/z.xhtml", "OPS/text/Z.xhtml" })
		lookup (doc, path, RP_E_UNSUPPORTED);
	auto first = lookup (doc, "OPS/text/z.xhtml");
	auto a = read (doc, *first);
	CHECK (a.find ("</nav>") != a.rfind ("</nav>"));
	auto b = read (other, *lookup (other, first->path));
	CHECK (a.find ("Morning 晨光") != a.npos && a.find ("OTHER") == a.npos && b.find ("OTHER") != b.npos);
	CHECK (a.find ("/OPS/text/a.xhtml#pier") != a.npos && a.find ("/OPS/art/sun.png") != a.npos);
	CHECK (read (doc, *first, 25, 31) == a.substr (25, 31));
	CHECK (lookup (doc, "OPS/fonts/face.ttf")->mime == "font/ttf");
	CHECK (lookup (doc, "OPS/styles/main.css")->mime == "text/css");
	ComPtr<IStream> stale;
	CHECK (!doc.session.stream (&stale, 0, RP_UNKNOWN, &first->resource));
	CHECK (!doc.session.close ().get () && stale->Seek ({}, STREAM_SEEK_SET, nullptr) == STG_E_REVERTED);
	CHECK (read (other, *lookup (other, first->path)) == b && !other.session.close ().get ());
	puts ("PASS TOC, canonical resources, subranges, simultaneous books and late release");

	web_document cache (p, h, "(img0)/cache.epub", generation ());
	CHECK (!cache.session.open ().get ());
	auto big = lookup (cache, "OPS/art/0.png");
	auto bytes = cache.session.stats ().bytes;
	auto before = read (cache, *big, 13200000, 64);
	CHECK (cache.session.stats ().bytes == bytes);
	lookup (cache, "OPS/art/1.png");
	auto delta = cache.session.stats ().bytes - bytes;
	CHECK (delta && read (cache, *big, 13200000, 64) == before);
	CHECK (cache.session.stats ().bytes == bytes + 2 * delta);
	CHECK (!cache.session.close ().get ());
	puts ("PASS cache hit, eviction and re-inflate with original ID");
	if (real)
	{
		web_document book (p, h, "(img0)/moby.epub", generation ());
		auto status = book.session.open ().get ();
		printf ("real %d %s\n", status, book.session.stats ().diagnostic.c_str ());
		CHECK (!status && !book.entry (entry).get ());
		toc = read (book, *lookup (book, entry->path));
		CHECK (toc.find ("Loomings") != toc.npos);
		for (int n = 1; n <= 135; ++n)
		{
			char path[64];
			sprintf_s (path, "OPS/chapter_%03d.xhtml", n);
			auto html = read (book, *lookup (book, path));
			if (n == 1)
				CHECK (html.find ("Call me Ishmael") != html.npos && html.find ("7 / 144") != html.npos);
		}
		CHECK (!book.session.close ().get ());
		puts ("PASS Moby-Dick chapters 001-135");
	}
}

/* Stop a real viewer_session while the shipping decoder is between
   blocks. Delay just one cancellation poll, never a backend callback. */
static std::atomic<unsigned> polls;
static std::atomic<bool> waiting, resume;
static uint32_t RP_CALL controlled (rp_job job)
{
	if (++polls == 20)
	{
		waiting = true;
		while (!resume)
			Sleep (1);
	}
	return jobs.cancelled (job);
}

static void cancellation (const fs::path &root)
{
	auto dll = LoadLibraryW ((root / "epub/epub.dll").c_str ());
	CHECK (dll);
	rp_init_fn init;
	auto addr = GetProcAddress (dll, "rover_plugin_init");
	memcpy (&init, &addr, sizeof (init));
	rp_job_api hooks = jobs;
	rp_host_api host { sizeof (host), RP_ABI_1_1, "en", &hooks, &streams };
	rp_plugin_api api { sizeof (api), RP_ABI_1_1 };
	CHECK (init && init (RP_ABI_1_0, &host, &api) == RP_E_ABI && !init (RP_ABI_1_1, &host, &api));
	const rp_handler *h;
	CHECK (!api.get_handler (api.module, 0, &h));
	auto viewer = h->web_viewer;
	rp_view view {};
	plugin_worker worker;
	// Exercise a real decode failure with a non-null output sentinel.
	viewer_session broken (worker, "(img0)/broken.epub", generation (), "document", {
		[&] (rp_job job, rp_stream stream) {
			view = reinterpret_cast<rp_view> (stream);
			return viewer->open (api.module, h->id, job, stream, &view);
		}, {}, {}
	});
	CHECK (broken.open ().get () == RP_E_CORRUPT && !view);
	broken.close ().get ();
	viewer_session session (worker, "(img0)/cache.epub", generation (), "document", {
		[&] (rp_job job, rp_stream stream) { return viewer->open (api.module, h->id, job, stream, &view); },
		{}, [&] (rp_job) { viewer->close (view); view = nullptr; return RP_OK; }
	});
	CHECK (!session.open ().get ());
	// The resource prefix ends four bytes before sizeof on all supported targets.
	CHECK (!session.request ([&] (rp_job job, rp_stream)
	{
		rp_web_resource item { RP_WEB_RESOURCE_V1_1_SIZE - 1, RP_ABI_1_1 };
		auto bytes = reinterpret_cast<unsigned char *> (&item);
		memset (bytes + RP_WEB_RESOURCE_V1_1_SIZE, 0xa5, sizeof (item) - RP_WEB_RESOURCE_V1_1_SIZE);
		CHECK (viewer->get_resource (view, job, "OPS/text/z.xhtml", &item) == RP_E_ABI);
		item.struct_size = RP_WEB_RESOURCE_V1_1_SIZE;
		CHECK (!viewer->get_resource (view, job, "OPS/text/z.xhtml", &item));
		CHECK (item.struct_size == RP_WEB_RESOURCE_V1_1_SIZE && item.abi_version == RP_ABI_1_1);
		for (size_t i = item.struct_size; i < sizeof (item); ++i)
			CHECK (bytes[i] == 0xa5);
		char buf[4];
		uint32_t got = 123;
		CHECK (viewer->read_resource (view, job, UINT64_MAX, 0, buf, 4, &got) == RP_E_INVALID && !got);
		got = 123;
		CHECK (viewer->read_resource (view, job, item.id, UINT64_MAX - 1, buf, 4, &got) == RP_E_INVALID && !got);
		got = 123;
		CHECK (!viewer->read_resource (view, job, item.id, item.size, buf, 4, &got) && !got);
		got = 123;
		CHECK (!viewer->read_resource (view, job, item.id, 0, nullptr, 0, &got) && !got);
		hooks.cancelled = [] (rp_job) -> uint32_t { return 1; };
		got = 123;
		CHECK (viewer->read_resource (view, job, item.id, 0, buf, 4, &got) == RP_E_CANCELLED && !got);
		hooks.cancelled = jobs.cancelled;
		return RP_OK;
	}).get ());
	puts ("PASS EPUB failure outputs, EOF, Web resource prefix and caller tail");
	hooks.cancelled = controlled;
	auto result = session.request ([&] (rp_job job, rp_stream)
	{
		rp_web_resource item { sizeof (item), RP_ABI_1_1 };
		return viewer->get_resource (view, job, "OPS/art/0.png", &item);
	});
	while (!waiting)
		CHECK (result.wait_for (1ms) != std::future_status::ready);
	auto closed = session.close ();
	resume = true;
	auto status = result.get ();
	CHECK ((status == RP_E_GONE || status == RP_E_CANCELLED) && !closed.get ());
	CHECK (!view && !session.stats ().pending && polls == 20);
	api.shutdown (api.module);
	FreeLibrary (dll);
	puts ("PASS close during DEFLATE, stream released and queue drained");
}

#include "web_test.h"

static void desktop (package &pkg, HWND hwnd, bool real)
{
	std::wstring prior;
	for (std::string name : { "harbour", "active", "other", "moby" })
	{
		if (!real && name == "moby")
			continue;
		auto state = std::make_shared<window> (hwnd, pkg, pkg.info.handlers.front (),
			"(img0)/" + name + ".epub", generation ());
		auto &w = *state;
		CHECK (prior != w.origin);
		prior = w.origin;
		ShowWindow (hwnd, SW_SHOWNOACTIVATE);
		w.operation = w.doc.session.open ();
		auto ready = [&] (const wchar_t *match)
		{
			auto deadline = GetTickCount64 () + 12000;
			for (;;)
			{
				pump (w, [&] { return w.browser && !w.known.empty () && w.pending.empty (); });
				auto text = script (w, L"document.readyState=='complete' && document.body && document.body.textContent");
				if (text.find (match) != text.npos)
					return;
				if (GetTickCount64 () >= deadline)
				{
					printf ("unexpected page %s\n", narrow (text.substr (0, 240)).c_str ());
					CHECK (false);
				}
				Sleep (20);
			}
		};
		auto click = [&] (const wchar_t *selector, const wchar_t *match)
		{
			auto js = std::wstring (L"document.querySelector('") + selector + L"').click()";
			script (w, js.c_str ());
			ready (match);
		};
		ready (L"Contents");
		if (name == "harbour")
		{
			CHECK (script (w, L"Array.from(document.links,a=>a.innerText).join('|')") == L"\"Morning 晨光|The Pier|Night\"");
			click (L"ol a", L"Low tide");
			CHECK (script (w, L"document.querySelectorAll('body > nav').length") == L"2");
			CHECK (script (w, L"document.images[0].naturalWidth") == L"240");
			CHECK (script (w, L"getComputedStyle(document.querySelector('h1')).color") == L"\"rgb(5, 85, 117)\"");
			CHECK (script (w, L"[...document.fonts].some(f=>f.family=='Harbour' && f.status=='loaded')") == L"true");
			CHECK (w.known.contains ("OPS/fonts/face.ttf") && w.known.contains ("OPS/styles/main.css"));
			script (w, L"window.scrollTo(0,600)");
			CHECK (script (w, L"window.scrollY>100") == L"true");
			click (L"#jump", L"Second chapter");
			CHECK (script (w, L"location.hash") == L"\"#pier\"");
			click (L"nav a:last-child", L"3 / 3");
			click (L"nav a:first-child", L"Second chapter");
			click (L"nav a:nth-child(2)", L"Night");
			CHECK (script (w, L"document.querySelectorAll('ol li').length") == L"3");
		}
		else if (name == "moby")
		{
			CHECK (script (w, L"document.querySelectorAll('ol li').length") == L"144");
			click (L"li:nth-child(7) a", L"Call me Ishmael");
			click (L"nav a:last-child", L"The Carpet-Bag");
		}
		else if (name == "active")
		{
			click (L"ol a", L"Safe text");
			CHECK (script (w, L"document.querySelectorAll('script,iframe,[onclick],img[src]').length") == L"0");
			CHECK (script (w, L"document.title") == L"\"Light\"");
		}
		else
			click (L"ol a", L"OTHER");
		printf ("PASS desktop %s resources=%zu source=%llu\n", name.c_str (), w.known.size (), w.doc.session.stats ().bytes);
		w.stop = true;
		w.tick ();
		pump (w, [&] { return w.disposed && w.closing.wait_for (0s) == std::future_status::ready; });
		CHECK (!w.closing.get ());
		pump (w, [] { return cleanups.front ().wait_for (0s) == std::future_status::ready; });
		finish_web_cleanup ();
		CHECK (!fs::exists (w.folder->dir));
	}
}

int wmain (int argc, wchar_t **argv)
{
	if (argc == 2 && !wcscmp (argv[1], L"--rover-parser"))
		return plugins::parser_main ();
	CHECK (argc >= 3);
	setvbuf (stdout, nullptr, _IONBF, 0);
	check (CoInitializeEx (nullptr, COINIT_APARTMENTTHREADED));
	bool gui = argc > 3 && !wcscmp (argv[3], L"desktop");
	bool real = !wcscmp (argv[argc - 1], L"real");
	auto hwnd = CreateWindowW (L"STATIC", L"EPUB test", WS_OVERLAPPEDWINDOW | (gui ? WS_VISIBLE : 0),
		60, 60, 820, 620, nullptr, nullptr, nullptr, nullptr);
	CHECK (hwnd && backend_start (hwnd, true));
	MSG msg;
	CHECK (GetMessageW (&msg, hwnd, WM_APP_BACKEND_READY, WM_APP_BACKEND_READY) > 0);
	CHECK (backend_call ([&] { CHECK (!rover_winfile_add ("img0", narrow (argv[2]).c_str (), 0)); }));
	auto list = discover (argv[1]);
	auto found = std::find_if (list.begin (), list.end (), [] (const package &p) { return p.info.id == "org.fsrover.epub"; });
	CHECK (found != list.end () && !found->enabled && enable (*found, "en"));
	verify (*found, real);
	cancellation (argv[1]);
	if (gui)
		desktop (*found, hwnd, real);
	list.clear ();
	CHECK (backend_call ([] { CHECK (!stream_count ()); }));
	CHECK (backend_stop ());
	DestroyWindow (hwnd);
	CoUninitialize ();
	return 0;
}
