// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../common/plugin/isolation.h"
#include "backend.h"
#include "pluginhost.h"
#include "webview.h"
#include "bitmapview.h"
#include "strconv.h"
#include <rover.h>
#include <cstdio>

#define CHECK(expr) do { if (!(expr)) { fprintf (stderr, "FAILED line %d: %s\n", \
	__LINE__, #expr); ExitProcess (1); } } while (0)

#ifdef TEST_TOKEN
/* Compile the loader unchanged except for its process token query. Neither
   the Release loader nor the real elevation probe has a policy override. */
static bool token_error, ordinary;
static BOOL test_query (HANDLE, TOKEN_INFORMATION_CLASS kind, void *data, DWORD size, DWORD *length)
{
	CHECK (kind == TokenElevation && size == sizeof (TOKEN_ELEVATION));
	*length = size;
	static_cast<TOKEN_ELEVATION *> (data)->TokenIsElevated = !ordinary;
	return !token_error;
}
#define GetTokenInformation test_query
#include "../../FsRover/pluginhost.cpp"
#undef GetTokenInformation
#endif

using namespace plugins;

static void check_rejected (const std::wstring &root, const char *reason)
{
	auto list = discover (root);
	CHECK (list.size () == 1 && list.front ().problem.find (reason) != std::string::npos);
	CHECK (!enable (list.front (), "en-US"));
}

#ifdef TEST_TOKEN
static void check_changes (const std::wstring &root)
{
	CHECK (!preview_allowed ());
	token_error = true;
	CHECK (!preview_allowed ());
	check_rejected (root, "token");
	token_error = false;
	auto list = discover (root);
	CHECK (list.size () == 1 && list.front ().problem.empty ());
	auto &p = list.front ();
	auto image = p.directory + L"\\entropy.dll";
	HANDLE file = CreateFileW (image.c_str (), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
	DWORD written;
	CHECK (file != INVALID_HANDLE_VALUE && WriteFile (file, "X", 1, &written, nullptr) && written == 1);
	CloseHandle (file);
	CHECK (!enable (p, "en-US") && p.problem.find ("SHA-256") != std::string::npos);
}
#endif

static void check_viewer (package &p, const handler &h)
{
	const bool pdf = p.info.module == "pdf.dll";
	CHECK (pdf || p.info.module == "epub.dll");
	const char *path = pdf ? "(img0)/test.pdf" : "(img0)/test.epub";
#ifdef TEST_TOKEN
	/* A cached provider must not outlive the policy it was verified under. */
	for (int i = 0; i < 2; ++i)
	{
		token_error = i == 0;
		ordinary = i == 1;
		try
		{
			web_document denied (p, h, path, generation ());
			CHECK (false);
		}
		catch (const std::runtime_error &) { CHECK (token_error); }
		catch (const std::invalid_argument &) { CHECK (ordinary); }
	}
	token_error = ordinary = false;
#endif
	web_document doc (p, h, path, generation ());
	auto status = doc.session.open ().get ();
	if (status)
		fprintf (stderr, "%s open %d %s\n", path, status, doc.session.stats ().diagnostic.c_str ());
	CHECK (status == RP_OK);
	auto entry = std::make_shared<web_info> ();
	CHECK (!doc.entry (entry).get () && !doc.lookup (entry).get ());
	CHECK (entry->mime == (pdf ? "application/pdf" : "application/xhtml+xml"));
	CHECK (entry->resource.size && !doc.session.close ().get ());
	printf ("PASS verified %s entry %s\n", p.info.id.c_str (), entry->path.c_str ());
}

int wmain (int argc, wchar_t **argv)
{
	if (argc == 2 && !wcscmp (argv[1], L"--rover-parser"))
		return plugins::parser_main ();
	CHECK (argc == 2);
#ifndef TEST_TOKEN
	HANDLE token;
	TOKEN_ELEVATION elevation {};
	DWORD n;
	CHECK (OpenProcessToken (GetCurrentProcess (), TOKEN_QUERY, &token));
	CHECK (GetTokenInformation (token, TokenElevation, &elevation, sizeof (elevation), &n));
	CloseHandle (token);
	CHECK (elevation.TokenIsElevated);
#endif
	std::wstring base = std::wstring (argv[1]) + L"\\";
	check_rejected (base + L"foreign", "bundled plugin");
	CHECK (!preview_allowed ());
	check_rejected (base + L"changed-cert", "DLL SHA-256");
	check_rejected (base + L"changed-font", "DLL SHA-256");
	check_rejected (base + L"changed-pdf", "DLL SHA-256");
	check_rejected (base + L"changed-epub", "manifest SHA-256");
	CHECK (!GetModuleHandleW (L"pdf.dll") && !GetModuleHandleW (L"epub.dll"));
	puts ("PASS Shell disabled and modified PDF and EPUB packages rejected");
	check_rejected (base + L"manifest", "manifest SHA-256");
	check_rejected (base + L"image", "DLL SHA-256");
	check_rejected (base + L"extra", "Unexpected");
	CHECK (!GetModuleHandleW (L"entropy.dll"));
	puts ("PASS rejected renamed package, changed JSON, changed DLL and extra DLL");
#ifdef TEST_TOKEN
	check_changes (base + L"changed");
	{
		auto list = discover (base + L"late");
		CHECK (list.size () == 1 && enable (list.front (), "en-US"));
		auto &p = list.front ();
		auto dll = p.directory + L"\\entropy.dll";
		CHECK (!MoveFileW (p.directory.c_str (), (p.directory + L"-moved").c_str ()));
		CHECK (!DeleteFileW (dll.c_str ()) && GetLastError () == ERROR_SHARING_VIOLATION);
		CHECK (CopyFileW (dll.c_str (), (p.directory + L"\\late.dll").c_str (), TRUE));
		rp_job_impl job;
		auto r = inspect (p, p.info.handlers.front (), &job, "", generation ()).get ();
		CHECK (r.status == RP_E_ABI && r.diagnostic.find ("Unexpected") != std::string::npos);
		CHECK (!GetModuleHandleW (L"entropy.dll"));
	}
	puts ("PASS token error, replacement before approval, pinning and late DLL");
#endif
	HWND wnd = CreateWindowW (L"STATIC", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, nullptr, nullptr);
	CHECK (wnd && backend_start (wnd, true));
	MSG msg;
	CHECK (GetMessageW (&msg, wnd, WM_APP_BACKEND_READY, WM_APP_BACKEND_READY) > 0);
	auto archive = narrow (base + L"sample.tar");
	CHECK (backend_call ([&] { CHECK (!rover_winfile_add ("img0", archive.c_str (), 0)); }));
	auto list = discover (base + L"plugins");
	CHECK (list.size () == 7);
	unsigned count = 0, viewers = 0;
	for (auto &p : list)
	{
		CHECK (p.problem.empty () && !p.enabled && enable (p, "en-US"));
		for (auto &h : p.info.handlers)
		{
			if (h.kind == RP_VIEWER)
			{
				bitmap_document doc (p, h, "(img0)/arial.ttf", generation ());
				CHECK (!doc.session.open ().get ());
				auto page = std::make_shared<bitmap_page> ();
				CHECK (!doc.page (page).get () && page->count > 1 && !doc.session.close ().get ());
				CHECK (!GetModuleHandleW (L"font.dll"));
				++viewers;
				puts ("PASS verified Font Viewer and rejected altered DLL");
				continue;
			}
			if (h.kind == RP_WEB_VIEWER)
			{
				check_viewer (p, h);
				++viewers;
				continue;
			}
			rp_job_impl job;
			auto path = p.info.module == "exif.dll" ? "(img0)/test.tif" : "(img0)/test.exe";
			if (p.info.module == "cert.dll")
				path = h.id == "x509" ? "(img0)/test.cer" :
					h.id == "pkcs7" ? "(img0)/test.p7b" : "(img0)/test.sys";
			auto r = inspect (p, h, &job, path, generation ()).get ();
			if (r.status)
				fprintf (stderr, "%d %s %s\n", r.status, r.diagnostic.c_str (), job.error.c_str ());
			CHECK (r.status == RP_OK && !r.report.records.empty ());
			printf ("PASS %s/%s\n", p.info.id.c_str (), h.id.c_str ());
			++count;
		}
	}
	CHECK (count == 7 && viewers == 3);
	list.clear ();
	CHECK (backend_call ([] { CHECK (!rover_winfile_del ("img0")); }));
	CHECK (backend_stop ());
	DestroyWindow (wnd);
	return 0;
}
