// SPDX-License-Identifier: GPL-3.0-or-later
/* Exercise the actual STA callbacks with the installed Runtime. Only
   synthetic request arguments below substitute for browser-originated I/O. */
#include "../../common/plugin/isolation.h"
#include "../../FsRover/webview.cpp"
#include <rover.h>
#include <cstdio>

#define CHECK(x) do { if (!(x)) { fprintf (stderr, "FAILED line %d: %s\n", \
	__LINE__, #x); ExitProcess (1); } } while (0)

using namespace plugins;
using namespace Microsoft::WRL;
static const std::string path = "(img0)/sample.web";

static void protocol ()
{
	std::wstring origin = L"https://test.viewer.invalid/";
	std::string name = "dir/标题 1.html";
	CHECK (web::decode (origin, origin + web::encode (name)) == name);
	for (auto key : { L"../x", L"b//c", L"a/./b", L"%2E%2E/x", L"a\\b", L"a%2Fb", L"%5C",
		L"C%3A/a", L"%C0%80", L"%FF", L"%00", L"%252F", L"%61", L"a?", L"/", L"a." })
		CHECK (web::decode (origin, origin + key).empty ());
	CHECK (preview_source (path) && preview_source ("(img1,gpt1)/a") && !preview_source ("(crypto0)/a")
		&& !preview_source ("(hd0)/a") && !preview_source ("(img0bad)/a"));
	auto range = [] (std::wstring_view r) { return web::response ("text/html", 10, false, r); };
	CHECK (range (L"bytes=4-").length == 6 && range (L"bytes=1-100").length == 9);
	CHECK (range (L"bytes=-3").first == 7 && range (L"bytes=-100").first == 0);
	CHECK (range (L"bytes=0-0,2-2").status == 200);
	for (auto r : { L"bytes=10-", L"bytes=1-0", L"bytes=-0", L"bytes=x-y", L"bytes=18446744073709551616-" })
		CHECK (range (r).status == 416);
	CHECK (web::response ("image/png", 0, false, L"bytes=0-").status == 416);
	CHECK (web::response ("image/png", UINT64_MAX - 1, false, L"bytes=-1").first == UINT64_MAX - 2);
	CHECK (web::response ("image/png\r\nX: a", 10, false, L"").status == 403);
	puts ("PASS canonical UTF-8, traversal, source, MIME and Range boundaries");
}

static void abi (const std::wstring &root)
{
	auto dll = LoadLibraryW ((root + L"\\web\\web.dll").c_str ());
	auto address = GetProcAddress (dll, "rover_plugin_init");
	CHECK (address);
	rp_init_fn init;
	memcpy (&init, &address, sizeof (init));
	rp_host_api host { sizeof (host), RP_ABI_1_0 };
	rp_plugin_api out { sizeof (out), RP_ABI_1_0 };
	CHECK (init (RP_ABI_1_0, &host, &out) == RP_E_ABI && !out.shutdown);
	FreeLibrary (dll);
	{
		auto packages = discover (root);
		CHECK (packages.size () == 1);
		auto &p = packages.front ();
		parser_session session;
		rp_job_impl job;
		rp_stream_impl file;
		file.name = "sample.web";
		file.size = 10;
		rp_host_api services { sizeof (services), RP_ABI_1_2, "abi12", &jobs, &streams, &reports, nullptr };
		parser_limits limits;
		limits.web = 4;
		CHECK (!session.start ({ p.json, p.directory, { L"web.dll" } }, p.info.handlers.front (),
			services, &job, &file, nullptr, limits));
		std::string mime, path_key;
		CHECK (!session.entry (&job, path_key) && path_key == "index.html");
		uint64_t id, size;
		uint32_t flags, got;
		char bytes[4];
		CHECK (!session.lookup (&job, "next.html", mime, id, size, flags));
		CHECK (!session.read (&job, id, 0, bytes, sizeof (bytes), &got) && got == sizeof (bytes));
		CHECK (session.read (&job, id, 4, bytes, 1, &got) == RP_E_LIMIT && !got);
		CHECK (job.error.find ("Web resource limit") != std::string::npos && session.failed ());
		CHECK (!session.close ());
		puts ("PASS Web resource budget, diagnostic and session revocation");
	}
	for (auto mode : { "exit", "old", "short", "null", "caps", "downgrade", "escape", "header", "size", "large" })
	{
		auto all = discover (root);
		CHECK (all.size () == 1 && enable (all[0], mode));
		auto &p = all[0];
		auto json = p.json;
		json.replace (json.find ("\"min_minor\": 1"), 14, "\"min_minor\": 0");
		bool rejected = false;
		try { parse_manifest (json); }
		catch (...) { rejected = true; }
		CHECK (rejected);
		web_document doc (p, p.info.handlers.front (), path, generation ());
		auto info = std::make_shared<web_info> ();
		auto status = doc.session.open ().get ();
		if (!strcmp (mode, "exit"))
		{
			CHECK (!status && !doc.entry (info).get ());
			CHECK (doc.lookup (info).get () == RP_E_INTERNAL);
			CHECK (doc.entry (info).get () == RP_E_GONE);
			CHECK (backend_call ([] { CHECK (!stream_count ()); }));
			puts ("PASS provider exit revoked the view and released the backend stream");
		}
		else if (!strcmp (mode, "escape"))
			CHECK (!status && doc.entry (info).get () == RP_E_INVALID);
		else if (!strcmp (mode, "header") || !strcmp (mode, "size") || !strcmp (mode, "large"))
		{
			CHECK (!status && !doc.entry (info).get ());
			CHECK (doc.lookup (info).get () == (!strcmp (mode, "header") ? RP_E_UNSUPPORTED
				: !strcmp (mode, "size") ? RP_E_INVALID : RP_E_LIMIT));
		}
		else
			CHECK (status == RP_E_ABI);
		CHECK (!doc.session.close ().get ());
	}
	puts ("PASS old host, min_minor, downgrade, descriptor length/version/table/caps, entry, MIME and size");
}

struct args final : RuntimeClass<RuntimeClassFlags<ClassicCom>, ICoreWebView2WebResourceRequestedEventArgs,
	ICoreWebView2Deferral>
{
	ComPtr<ICoreWebView2WebResourceRequest> req;
	ComPtr<ICoreWebView2WebResourceResponse> result;
	int deferred = 0, completed = 0;
	STDMETHOD (get_Request) (ICoreWebView2WebResourceRequest **r) override { return req.CopyTo (r); }
	STDMETHOD (get_Response) (ICoreWebView2WebResourceResponse **r) override { return result.CopyTo (r); }
	STDMETHOD (put_Response) (ICoreWebView2WebResourceResponse *r) override { result = r; return S_OK; }
	STDMETHOD (GetDeferral) (ICoreWebView2Deferral **d) override { ++deferred; return QueryInterface (IID_PPV_ARGS (d)); }
	STDMETHOD (get_ResourceContext) (COREWEBVIEW2_WEB_RESOURCE_CONTEXT *) override { return E_NOTIMPL; }
	STDMETHOD (Complete) () override { ++completed; return S_OK; }

	int status ()
	{
		int code;
		CHECK (result && SUCCEEDED (result->get_StatusCode (&code)));
		return code;
	}

	std::wstring header (LPCWSTR key)
	{
		ComPtr<ICoreWebView2HttpResponseHeaders> headers;
		string_out field;
		check (result->get_Headers (&headers));
		check (headers->GetHeader (key, &field.value));
		return field.value;
	}
};

static ComPtr<args> send (window &w, std::wstring url, LPCWSTR method = L"GET", LPCWSTR headers = L"")
{
	auto a = Make<args> ();
	check (w.environment->CreateWebResourceRequest (url.c_str (), method, nullptr, headers, &a->req));
	w.receive (a.Get ());
	return a;
}

#include "web_test.h"

static void policy (window &w)
{
	/* Host automation can inspect the DOM even with page scripts off. */
	auto until = GetTickCount64 () + 5000;
	while (script (w, L"document.readyState") != L"\"complete\"")
		CHECK (GetTickCount64 () < until);
	auto html = script (w, L"[document.title,getComputedStyle(document.body).backgroundColor,"
		L"getComputedStyle(document.querySelector('h1')).fontSize].join('|')");
	printf ("DOM %ls\n", html.c_str ());
	CHECK (html == L"\"|rgb(21, 113, 81)|48px\"");
	ComPtr<ICoreWebView2Settings> settings;
	check (w.browser->get_Settings (&settings));
	BOOL enabled;
	ComPtr<ICoreWebView2Profile> profile;
	check (w.browser->get_Profile (&profile));
	check (profile->get_IsInPrivateModeEnabled (&enabled));
	CHECK (enabled);
	check (settings->get_IsScriptEnabled (&enabled));
	CHECK (!enabled);
	check (settings->get_AreDefaultContextMenusEnabled (&enabled));
	CHECK (!enabled);
	check (settings->get_AreHostObjectsAllowed (&enabled));
	CHECK (!enabled);
	check (settings->get_IsWebMessageEnabled (&enabled));
	CHECK (!enabled);
	ComPtr<ICoreWebView2Settings7> s7;
	check (settings.As (&s7));
	COREWEBVIEW2_PDF_TOOLBAR_ITEMS hidden;
	check (s7->get_HiddenPdfToolbarItems (&hidden));
	CHECK ((hidden & 7) == 7);
	check (s7->get_AreBrowserAcceleratorKeysEnabled (&enabled));
	CHECK (!enabled);
	int denied = 0, cancelled = 0;
	EventRegistrationToken token {}, dl {};
	check (w.browser->add_PermissionRequested (Callback<ICoreWebView2PermissionRequestedEventHandler> (
		[&] (ICoreWebView2 *, ICoreWebView2PermissionRequestedEventArgs *a) -> HRESULT
		{
			COREWEBVIEW2_PERMISSION_STATE state;
			CHECK (SUCCEEDED (a->get_State (&state)) && state == COREWEBVIEW2_PERMISSION_STATE_DENY);
			++denied;
			return S_OK;
		}).Get (), &token));
	check (w.browser->add_DownloadStarting (Callback<ICoreWebView2DownloadStartingEventHandler> (
		[&] (ICoreWebView2 *, ICoreWebView2DownloadStartingEventArgs *a) -> HRESULT
		{
			BOOL cancel;
			CHECK (SUCCEEDED (a->get_Cancel (&cancel)) && cancel);
			++cancelled;
			return S_OK;
		}).Get (), &dl));
	script (w, L"navigator.geolocation.getCurrentPosition(()=>{},()=>{});document.getElementById('dl').click()");
	auto start = GetTickCount64 ();
	pump (w, [&] { return (denied && cancelled) || GetTickCount64 () > start + 3000; });
	printf ("permissions denied=%d downloads cancelled=%d\n", denied, cancelled);
	check (w.browser->remove_PermissionRequested (token));
	check (w.browser->remove_DownloadStarting (dl));
	CHECK (denied && cancelled);
	bool blocked = false;
	check (w.browser->add_NavigationStarting (Callback<ICoreWebView2NavigationStartingEventHandler> (
		[&] (ICoreWebView2 *, ICoreWebView2NavigationStartingEventArgs *a) -> HRESULT
		{
			BOOL cancel;
			CHECK (SUCCEEDED (a->get_Cancel (&cancel)) && cancel);
			blocked = true;
			return S_OK;
		}).Get (), &token));
	check (w.browser->Navigate (L"https://example.invalid/blocked"));
	pump (w, [&] { return blocked; });
	check (w.browser->remove_NavigationStarting (token));
	puts ("PASS InPrivate, page script, context menu, PDF settings, external navigation and frame restrictions");
}

static void browser_test (const std::wstring &root, HWND hwnd)
{
	auto all = discover (root);
	auto &p = all.front ();
	CHECK (enable (p, "en") && web_available ());
	auto state = std::make_shared<window> (hwnd, p, p.info.handlers.front (), path, generation ());
	auto &w = *state;
	profile stale;
	stale.create ();
	CloseHandle (stale.lease);
	stale.lease = INVALID_HANDLE_VALUE;
	profile busy;
	busy.create ();
	w.operation = w.doc.session.open ();
	pump (w, [&] { return w.pending.size () >= 2; });
	pump (w, [&] { return w.pending.empty () && w.known.size () >= 3; });
	CHECK (w.known.contains ("index.html") && w.known.contains ("main.css") && w.known.contains ("more.css"));
	CHECK (!w.known.contains ("next.html"));
	policy (w);
	auto url = w.origin + L"index.html";
	auto size = std::to_wstring (w.known.at ("index.html").resource.size);
	auto partial = send (w, url, L"GET", L"Range: bytes=2-5\r\n");
	auto invalid = send (w, url, L"GET", L"Range: bytes=99999-\r\n");
	auto head = send (w, url, L"HEAD", L"Range: bytes=3-\r\n");
	auto missing = send (w, w.origin + L"unknown");
	auto full = send (w, url);
	auto other = std::make_shared<window> (hwnd, p, p.info.handlers.front (), path, generation ());
	CHECK (other->origin != w.origin);
	auto old = other->origin + L"index.html";
	CHECK (!other->doc.session.close ().get ());
	CHECK (send (w, old)->status () == 403 && send (w, L"https://example.invalid/")->status () == 403);
	CHECK (send (w, url, L"POST")->status () == 405);
	CHECK (send (w, w.origin + L"a%2Fb")->status () == 403);
	pump (w, [&] { return w.pending.empty (); });
	for (auto a : { partial, invalid, head, missing, full })
		CHECK (a->completed == 1 && a->deferred == 1);
	CHECK (partial->status () == 206 && partial->header (L"Content-Range") == L"bytes 2-5/" + size);
	CHECK (invalid->status () == 416 && invalid->header (L"Content-Range") == L"bytes */" + size);
	CHECK (head->status () == 200 && head->header (L"Content-Length") == size);
	CHECK (missing->status () == 404 && full->status () == 200 && full->header (L"Cache-Control") == L"no-store");
	ComPtr<IStream> body;
	check (head->result->get_Content (&body));
	CHECK (!body);
	check (partial->result->get_Content (&body));
	CHECK (body && std::async (std::launch::async, [&]
	{
		char data[8];
		ULONG got;
		return body->Read (data, sizeof (data), &got) == S_FALSE && got == 4 && !memcmp (data, "doct", 4);
	}).get ());
	puts ("PASS real WebView2 parallel CSS, HTTP 200/206/416/HEAD/403/404/405 and bounded response bytes");
	auto late = send (w, w.origin + L"main.css");
	invalidate ();
	CHECK (send (w, url)->status () == 410);
	w.tick ();
	CHECK (w.disposed && !w.closing.get () && late->completed == 1 && late->status () == 410);
	CHECK (body->Seek ({}, STREAM_SEEK_SET, nullptr) == STG_E_REVERTED);
	partial.Reset ();
	full.Reset ();
	invalid.Reset ();
	head.Reset ();
	missing.Reset ();
	late.Reset ();
	body.Reset ();
	pump (w, [] { return cleanups.front ().wait_for (0s) == std::future_status::ready; });
	finish_web_cleanup ();
	CHECK (!fs::exists (w.folder->dir) && !fs::exists (stale.dir) && fs::exists (busy.dir));
	busy.cleanup ();
	CHECK (!fs::exists (busy.dir));
	puts ("PASS revoked stream and pending deferral completed once on close");
}

int wmain (int argc, wchar_t **argv)
{
	if (argc == 2 && !wcscmp (argv[1], L"--rover-parser"))
		return plugins::parser_main ();
	CHECK (argc == 3);
	setvbuf (stdout, nullptr, _IONBF, 0);
	check (CoInitializeEx (nullptr, COINIT_APARTMENTTHREADED));
	protocol ();
	auto hwnd = CreateWindowW (L"STATIC", L"P4.2 runtime", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
		50, 50, 600, 450, nullptr, nullptr, nullptr, nullptr);
	CHECK (hwnd && backend_start (hwnd, true));
	MSG msg;
	CHECK (GetMessageW (&msg, hwnd, WM_APP_BACKEND_READY, WM_APP_BACKEND_READY) > 0);
	CHECK (backend_call ([&] { CHECK (!rover_winfile_add ("img0", narrow (argv[2]).c_str (), 0)); }));
	abi (argv[1]);
	try { browser_test (argv[1], hwnd); }
	catch (HRESULT hr) { printf ("HRESULT %lx\n", hr); return 1; }
	CHECK (backend_call ([] { CHECK (!stream_count ()); }));
	backend_stop ();
	DestroyWindow (hwnd);
	CoUninitialize ();
	return 0;
}
