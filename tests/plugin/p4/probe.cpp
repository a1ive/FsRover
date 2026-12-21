// SPDX-License-Identifier: GPL-3.0-or-later
// Standalone P4.0 probe. Use only the fixtures produced by run.py.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shlwapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <propsys.h>
#include <wrl.h>
#include <WebView2.h>
#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <vector>
using namespace Microsoft::WRL;
using namespace std;
namespace fs = std::filesystem;

static double now ()
{
	LARGE_INTEGER t, f;
	QueryPerformanceCounter (&t);
	QueryPerformanceFrequency (&f);
	return double (t.QuadPart) / f.QuadPart;
}

static void check (HRESULT hr, const char *what)
{
	if (FAILED (hr))
	{
		printf ("%.6f failed %s %08lX\n", now (), what, hr);
		ExitProcess (2);
	}
}
#define CHECK(expr) check ((expr), #expr)
#define REPORT(tag, expr) printf ("%.6f " tag " %08lX\n", now (), (unsigned long)(expr))

struct Source
{
	HANDLE file;
	vector<BYTE> data;
	uint64_t size;
	mutex lock;
	uint64_t bytes = 0;

	Source (const fs::path &path, bool memory)
	{
		file = CreateFileW (path.c_str (), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
		LARGE_INTEGER n;
		if (file == INVALID_HANDLE_VALUE || !GetFileSizeEx (file, &n) || n.QuadPart <= 0)
			check (E_FAIL, "open fixture");
		size = n.QuadPart;
		if (memory)
		{
			if (size > 16 * 1024 * 1024)
				check (E_INVALIDARG, "memory fixture limit");
			data.resize (size);
			DWORD got;
			if (!ReadFile (file, data.data (), DWORD (size), &got, nullptr) || got != size)
				check (E_FAIL, "load fixture");
		}
		printf ("%.6f source %s %llu\n", now (), memory ? "memory" : "file", size);
	}
	~Source ()
	{
		CloseHandle (file);
	}
};

// One view per response, with absolute I/O trace across clones.
class Slice final : public RuntimeClass<RuntimeClassFlags<ClassicCom>, IStream, FtmBase>
{
	shared_ptr<Source> source;
	uint64_t base, length, pos;

public:
	Slice (shared_ptr<Source> s, uint64_t start, uint64_t count, uint64_t cursor = 0)
		: source (s), base (start), length (count), pos (cursor)
	{
	}
	HRESULT STDMETHODCALLTYPE Read (void *buf, ULONG requested, ULONG *read) override
	{
		lock_guard guard (source->lock);
		if (read)
			*read = 0;
		ULONG n = ULONG (min<uint64_t> (requested, length - pos));
		uint64_t offset = base + pos;
		if (n && !buf)
			return STG_E_INVALIDPOINTER;
		if (n && source->data.empty ())
		{
			LARGE_INTEGER p;
			p.QuadPart = offset;
			DWORD got;
			if (!SetFilePointerEx (source->file, p, nullptr, FILE_BEGIN) ||
				!ReadFile (source->file, buf, n, &got, nullptr) || got != n)
				return STG_E_READFAULT;
		}
		else if (n)
			memcpy (buf, source->data.data () + offset, n);
		pos += n;
		source->bytes += n;
		if (read)
			*read = n;
		printf ("%.6f read %llu %lu %llu %lu\n", now (), offset, n, source->bytes, GetCurrentThreadId ());
		return n == requested ? S_OK : S_FALSE;
	}
	HRESULT STDMETHODCALLTYPE Seek (LARGE_INTEGER delta, DWORD origin, ULARGE_INTEGER *out) override
	{
		lock_guard guard (source->lock);
		if (origin > STREAM_SEEK_END)
			return STG_E_INVALIDFUNCTION;
		auto anchor = origin == STREAM_SEEK_CUR ? pos : origin == STREAM_SEEK_END ? length : 0;
		if (delta.QuadPart < -int64_t (anchor) || delta.QuadPart > int64_t (length - anchor))
			return STG_E_INVALIDFUNCTION;
		pos = anchor + delta.QuadPart;
		if (out)
			out->QuadPart = pos;
		return S_OK;
	}
	HRESULT STDMETHODCALLTYPE Stat (STATSTG *s, DWORD) override
	{
		if (!s)
			return E_POINTER;
		*s = {};
		s->type = STGTY_STREAM;
		s->cbSize.QuadPart = length;
		s->grfMode = STGM_READ;
		return S_OK;
	}
	HRESULT STDMETHODCALLTYPE Clone (IStream **out) override
	{
		lock_guard guard (source->lock);
		return Make<Slice> (source, base, length, pos).CopyTo (out);
	}
	HRESULT STDMETHODCALLTYPE Write (const void *, ULONG, ULONG *) override
	{
		return STG_E_ACCESSDENIED;
	}
	HRESULT STDMETHODCALLTYPE SetSize (ULARGE_INTEGER) override
	{
		return STG_E_ACCESSDENIED;
	}
	HRESULT STDMETHODCALLTYPE CopyTo (IStream *, ULARGE_INTEGER, ULARGE_INTEGER *,
									  ULARGE_INTEGER *) override
	{
		return E_NOTIMPL;
	}
	HRESULT STDMETHODCALLTYPE Commit (DWORD) override
	{
		return E_NOTIMPL;
	}
	HRESULT STDMETHODCALLTYPE Revert () override
	{
		return E_NOTIMPL;
	}
	HRESULT STDMETHODCALLTYPE LockRegion (ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override
	{
		return E_NOTIMPL;
	}
	HRESULT STDMETHODCALLTYPE UnlockRegion (ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override
	{
		return E_NOTIMPL;
	}
};

struct Range
{
	uint64_t first = 0, length;
	int status = 200;

	static bool number (wstring_view input, uint64_t &n)
	{
		n = 0;
		for (auto c : input)
		{
			if (c < L'0' || c > L'9' || n > (UINT64_MAX - (c - L'0')) / 10)
				return false;
			n = n * 10 + c - L'0';
		}
		return !input.empty ();
	}
	Range (uint64_t size, wstring_view header) : length (size)
	{
		if (!header.starts_with (L"bytes=") || header.find (',') != header.npos)
			return;
		header.remove_prefix (6);
		auto dash = header.find ('-');
		if (dash == header.npos)
			return;
		auto tail = header.substr (dash + 1);
		status = 416;
		length = 0;
		uint64_t n;
		if (!dash)
		{
			if (!number (tail, n) || !n)
				return;
			length = min (n, size);
			first = size - length;
		}
		else
		{
			if (!number (header.substr (0, dash), first) || first >= size)
				return;
			n = size - 1;
			if (!tail.empty () && (!number (tail, n) || n < first))
				return;
			length = min (n, size - 1) - first + 1;
		}
		status = 206;
	}
};

static HWND window;
static shared_ptr<Source> source;
static ComPtr<ICoreWebView2Environment> env;
static ComPtr<ICoreWebView2Controller> controller;
static ComPtr<ICoreWebView2> web;
static wstring url;
static bool allow_range;
static bool control;
// Positive control for Range handling, independent of the built-in PDF reader.
static const char test_page[] = R"html(<!DOCTYPE html><script>
async function test() {
    const get = range => fetch('document.pdf', {headers:{Range: 'bytes='+range}});
    const head = await fetch('document.pdf',{method:'HEAD'});
    const size = Number(head.headers.get('content-length'));
    const a = await get('0-4'), b = await get('-6'), c = await get(size+'-');
    const d = await get((size-6)+'-');
    const denied = await fetch('other.pdf');
    return size>6 && head.status===200 && !(await head.text()).length &&
        a.status===206 && a.headers.get('content-range')==='bytes 0-4/'+size &&
        await a.text()==='%PDF-' && b.status===206 && await b.text()==='%%EOF\n' &&
        c.status===416 && c.headers.get('content-range')==='bytes */'+size &&
        d.status===206 && await d.text()==='%%EOF\n' && denied.status===403;
}
test().catch(()=>false).then(ok=>fetch('document.pdf?'+(ok?'pass':'fail')));
</script>)html";
static EventRegistrationToken resources;

static HRESULT requested (ICoreWebView2 *, ICoreWebView2WebResourceRequestedEventArgs *args)
{
	ComPtr<ICoreWebView2WebResourceRequest> req;
	ComPtr<ICoreWebView2HttpRequestHeaders> headers;
	CHECK (args->get_Request (&req));
	CHECK (req->get_Headers (&headers));
	LPWSTR uri = nullptr, method = nullptr, range = nullptr;
	CHECK (req->get_Uri (&uri));
	CHECK (req->get_Method (&method));
	BOOL has = FALSE;
	CHECK (headers->Contains (L"Range", &has));
	if (has)
		CHECK (headers->GetHeader (L"Range", &range));
	if (control && (url + L"?pass" == uri || url + L"?fail" == uri))
	{
		printf ("%.6f control %s\n", now (), url + L"?pass" == uri ? "pass" : "fail");
		PostMessage (window, WM_CLOSE, 0, 0);
	}
	bool html = control && url + L"?test" == uri;
	bool head = wcscmp (method, L"HEAD") == 0;
	bool valid = url == uri && (head || wcscmp (method, L"GET") == 0);
	Range r (source->size, valid && allow_range && !head && range ? range : L"");
	int code = valid ? r.status : 403;
	if (!html)
		printf ("%.6f request %ls %ls %ls %d %llu %llu\n", now (), method, uri, range ? range : L"-", code,
				r.first, valid ? r.length : 0);
	CoTaskMemFree (uri);
	CoTaskMemFree (method);
	CoTaskMemFree (range);
	ComPtr<IStream> body;
	if (valid && !head && r.length)
		body = Make<Slice> (source, r.first, r.length);
	wstring fields = L"Content-Type: application/pdf\r\nContent-Disposition: inline\r\nCache-Control: "
					 L"no-store\r\nContent-Length: ";
	fields += to_wstring (valid ? r.length : 0) + L"\r\n";
	fields += allow_range ? L"Accept-Ranges: bytes\r\n" : L"Accept-Ranges: none\r\n";
	if (code == 206)
		fields += L"Content-Range: bytes " + to_wstring (r.first) + L"-" +
				  to_wstring (r.first + r.length - 1) + L"/" + to_wstring (source->size) + L"\r\n";
	if (code == 416)
		fields += L"Content-Range: bytes */" + to_wstring (source->size) + L"\r\n";
	ComPtr<ICoreWebView2WebResourceResponse> response;
	if (html)
	{
		code = 200;
		fields = L"Content-Type: text/html\r\nCache-Control: no-store\r\n";
		body.Attach (
			SHCreateMemStream (reinterpret_cast<const BYTE *> (test_page), sizeof (test_page) - 1));
	}
	const wchar_t *reason = L"Forbidden";
	if (code == 200)
		reason = L"OK";
	else if (code == 206)
		reason = L"Partial Content";
	else if (code == 416)
		reason = L"Range Not Satisfiable";
	CHECK (env->CreateWebResourceResponse (body.Get (), code, reason, fields.c_str (), &response));
	CHECK (args->put_Response (response.Get ()));
	return S_OK;
}

static HRESULT ready (HRESULT hr, ICoreWebView2Controller *ctrl)
{
	CHECK (hr);
	controller = ctrl;
	CHECK (ctrl->get_CoreWebView2 (&web));
	RECT bounds;
	GetClientRect (window, &bounds);
	CHECK (ctrl->put_Bounds (bounds));
	CHECK (ctrl->put_IsVisible (TRUE));
	ComPtr<ICoreWebView2Settings> settings;
	CHECK (web->get_Settings (&settings));
	CHECK (settings->put_AreHostObjectsAllowed (FALSE));
	CHECK (settings->put_IsWebMessageEnabled (FALSE));
	CHECK (web->AddWebResourceRequestedFilter (L"*", COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL));
	CHECK (web->add_WebResourceRequested (
		Callback<ICoreWebView2WebResourceRequestedEventHandler> (requested).Get (), &resources));
	EventRegistrationToken token;
	CHECK (web->add_NavigationCompleted (
		Callback<ICoreWebView2NavigationCompletedEventHandler> (
			[] (ICoreWebView2 *, ICoreWebView2NavigationCompletedEventArgs *a) -> HRESULT {
				BOOL ok = FALSE;
				a->get_IsSuccess (&ok);
				printf ("%.6f navigation %d\n", now (), ok);
				return S_OK;
			})
			.Get (),
		&token));
	auto failed = Callback<ICoreWebView2ProcessFailedEventHandler> (
		[] (ICoreWebView2 *, ICoreWebView2ProcessFailedEventArgs *) -> HRESULT {
			check (E_FAIL, "browser process");
			return S_OK;
		});
	CHECK (web->add_ProcessFailed (failed.Get (), &token));
	printf ("%.6f navigate\n", now ());
	CHECK (web->Navigate (control ? (url + L"?test").c_str () : url.c_str ()));
	return S_OK;
}

static HRESULT environment (HRESULT hr, ICoreWebView2Environment *e)
{
	CHECK (hr);
	env = e;
	LPWSTR version;
	CHECK (e->get_BrowserVersionString (&version));
	printf ("%.6f runtime %ls\n", now (), version);
	CoTaskMemFree (version);
	ComPtr<ICoreWebView2Environment10> e10;
	ComPtr<ICoreWebView2ControllerOptions> opts;
	CHECK (env.As (&e10));
	CHECK (e10->CreateCoreWebView2ControllerOptions (&opts));
	CHECK (opts->put_IsInPrivateModeEnabled (TRUE));
	CHECK (e10->CreateCoreWebView2ControllerWithOptions (
		window, opts.Get (),
		Callback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler> (ready).Get ()));
	return S_OK;
}

static void page (bool down)
{
	printf ("%.6f turn %d\n", now (), down);
	const wchar_t *args = down ? LR"({"type":"mouseWheel","x":410,"y":400,"deltaX":0,"deltaY":765})"
							   : LR"({"type":"mouseWheel","x":410,"y":400,"deltaX":0,"deltaY":-765})";
	auto done = Callback<ICoreWebView2CallDevToolsProtocolMethodCompletedHandler> (
		[] (HRESULT hr, LPCWSTR) -> HRESULT {
			CHECK (hr);
			return S_OK;
		});
	CHECK (web->CallDevToolsProtocolMethod (L"Input.dispatchMouseEvent", args, done.Get ()));
}

static void pump ()
{
	MSG m;
	while (GetMessage (&m, nullptr, 0, 0) > 0)
	{
		if (m.hwnd == window)
		{
			if (m.message == WM_CLOSE)
				break;
			if (m.message == WM_APP && web)
			{
				page (m.wParam != 0);
				continue;
			}
		}
		TranslateMessage (&m);
		DispatchMessage (&m);
	}
}

static void shell (const fs::path &path, const wstring &mode);

int wmain (int argc, wchar_t **argv)
{
	if (argc != 4 || IsUserAnAdmin ())
		return 1;
	setvbuf (stdout, nullptr, _IONBF, 0);
	SetProcessDpiAwarenessContext (DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
	CHECK (CoInitializeEx (nullptr, COINIT_APARTMENTTHREADED));
	wstring mode = argv[1];
	fs::path path = fs::absolute (argv[2]);
	window = CreateWindowEx (WS_EX_TOOLWINDOW, L"STATIC", L"FsRover P4.0", WS_POPUP | WS_CLIPCHILDREN, 60,
							 60, 800, 840, nullptr, nullptr, GetModuleHandle (nullptr), nullptr);
	if (!window)
		return 1;
	ShowWindow (window, SW_SHOWNOACTIVATE);
	printf ("%.6f window %llu %lu\n", now (), uint64_t (window), GetCurrentThreadId ());
	if (mode == L"shell" || mode == L"rtf" || mode == L"inject")
	{
		shell (path, mode);
	}
	else
	{
		control = mode == L"control";
		allow_range = mode == L"range" || control;
		source = make_shared<Source> (path, fs::file_size (path) <= 16 * 1024 * 1024);
		GUID g;
		CHECK (CoCreateGuid (&g));
		wchar_t id[40];
		StringFromGUID2 (g, id, 40);
		CharLowerBuffW (id, 38);
		url = L"https://" + wstring (id + 1, 36) + L".viewer.invalid/document.pdf";
		printf ("%.6f start\n", now ());
		CHECK (CreateCoreWebView2EnvironmentWithOptions (
			nullptr, argv[3], nullptr,
			Callback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler> (environment).Get ()));
		pump ();
		if (web)
			web->remove_WebResourceRequested (resources);
		if (controller)
			controller->Close ();
		web.Reset ();
		controller.Reset ();
		env.Reset ();
	}
	DestroyWindow (window);
	source.reset ();
	CoUninitialize ();
	printf ("%.6f closed\n", now ());
	return 0;
}

class Frame final : public RuntimeClass<RuntimeClassFlags<ClassicCom>, IPreviewHandlerFrame>
{
public:
	HRESULT STDMETHODCALLTYPE GetWindowContext (PREVIEWHANDLERFRAMEINFO *info) override
	{
		*info = {};
		return S_OK;
	}
	HRESULT STDMETHODCALLTYPE TranslateAccelerator (MSG *) override
	{
		return S_FALSE;
	}
};

static void shell (const fs::path &path, const wstring &mode)
{
	const wchar_t *rtf = L"{a42c2ccb-67d3-46fa-abe6-7d2f3488c7a3}";
	const wchar_t *known[] = {
		rtf, L"{84F66100-FF7C-4fb4-B0C0-02CD7FB668FE}", L"{00020827-0000-0000-C000-000000000046}",
		L"{65235197-874B-4A07-BDC5-E65EA825B718}", L"{3A84F9C2-6164-485C-A7D9-4B27F8AC009E}"};
	wchar_t cls[128] = {};
	DWORD count = 128;
	auto hr = AssocQueryStringW (ASSOCF_NONE, ASSOCSTR_SHELLEXTENSION, path.extension ().c_str (),
								 L"{8895b1c6-b41f-4c1c-a562-0d564250836f}", cls, &count);
	printf ("%.6f association %08lX %ls\n", now (), hr, cls);
	if (mode == L"rtf" || mode == L"inject")
		wcscpy_s (cls, rtf);
	else if (hr != S_OK)
		return;
	if (none_of (begin (known), end (known), [&] (auto id) { return !_wcsicmp (id, cls); }))
	{
		puts ("unrecognized handler skipped");
		return;
	}
	CLSID id;
	CHECK (CLSIDFromString (cls, &id));
	printf ("%.6f handler %ls\n", now (), cls);
	ComPtr<IPreviewHandler> preview;
	if (mode == L"inject")
	{
		puts ("injected activation failure");
		hr = CO_E_SERVER_EXEC_FAILURE;
	}
	else
		hr = CoCreateInstance (id, nullptr, CLSCTX_LOCAL_SERVER, IID_PPV_ARGS (&preview));
	REPORT ("activate", hr);
	if (FAILED (hr))
		return;
	ComPtr<IInitializeWithStream> stream;
	ComPtr<IInitializeWithFile> file;
	ComPtr<IInitializeWithItem> item;
	ComPtr<IObjectWithSite> site;
	REPORT ("stream", preview.As (&stream));
	REPORT ("file", preview.As (&file));
	REPORT ("item", preview.As (&item));
	REPORT ("site", preview.As (&site));
	if (stream)
	{
		source = make_shared<Source> (path, true);
		hr = stream->Initialize (Make<Slice> (source, 0, source->size).Get (), STGM_READ);
	}
	else if (file)
	{
		// Only local generated fixtures, never extract or mount user data.
		hr = file->Initialize (path.c_str (), STGM_READ);
	}
	else
		return;
	REPORT ("initialize", hr);
	if (FAILED (hr))
		return;
	auto frame = Make<Frame> ();
	if (site)
		REPORT ("set_site", site->SetSite (frame.Get ()));
	RECT r;
	GetClientRect (window, &r);
	hr = preview->SetWindow (window, &r);
	REPORT ("set_window", hr);
	if (SUCCEEDED (hr))
	{
		hr = preview->DoPreview ();
		REPORT ("do_preview", hr);
		if (SUCCEEDED (hr))
			pump ();
	}
	REPORT ("unload", preview->Unload ());
	if (site)
		REPORT ("detach", site->SetSite (nullptr));
}
