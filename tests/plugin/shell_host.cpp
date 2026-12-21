// SPDX-License-Identifier: GPL-3.0-or-later
/* Exercise the Release dialog, STA and backend. Replace only activation,
   without registering a class or terminating a shared preview process. */
#include "gui.h"
#include <shlobj.h>
#include <wrl.h>
#include <rover.h>
#include <cstdio>

#define CHECK(expr) do { if (!(expr)) { fprintf (stderr, "FAILED %d: %s\n", \
	__LINE__, #expr); ExitProcess (1); } } while (0)

static HRESULT activate (REFCLSID id, IUnknown *, DWORD context, REFIID iid, void **out);
#define CoCreateInstance activate
#include "../../FsRover/shellview.cpp"
#undef CoCreateInstance

using namespace plugins;
using namespace Microsoft::WRL;

enum class fault { decline, changed, denied, init, render, disconnect, stalled, normal };
static fault test;
static DWORD gui;
static std::atomic<int> initialized, activated, attached, unloaded, detached, focused, resized, keys;
static std::atomic<bool> resume;
static ComPtr<IStream> retained;

class mock final : public RuntimeClass<RuntimeClassFlags<ClassicCom>, IPreviewHandler,
	IInitializeWithStream, IInitializeWithFile, IObjectWithSite>
{
	ComPtr<IPreviewHandlerFrame> client;
	HWND window = nullptr;

public:
	HRESULT STDMETHODCALLTYPE Initialize (LPCWSTR, DWORD) override
	{
		CHECK (false);
	}

	HRESULT STDMETHODCALLTYPE Initialize (IStream *input, DWORD mode) override
	{
		CHECK (mode == STGM_READ && GetCurrentThreadId () != gui);
		++initialized;
		retained = input;
		char header[5];
		ULONG count;
		CHECK (input->Read (header, 5, &count) == S_OK && count == 5 && !memcmp (header, "{\\rtf", 5));
		CHECK (input->Write (header, 5, &count) == STG_E_ACCESSDENIED);
		return test == fault::init ? STG_E_READFAULT : S_OK;
	}

	HRESULT STDMETHODCALLTYPE SetSite (IUnknown *site) override
	{
		if (!site)
		{
			CHECK (unloaded == 1);
			client.Reset ();
			++detached;
			return S_OK;
		}
		++attached;
		CHECK (site->QueryInterface (IID_PPV_ARGS (&client)) == S_OK);
		PREVIEWHANDLERFRAMEINFO info {};
		CHECK (client->GetWindowContext (&info) == S_OK && info.cAccelEntries == 1);
		ACCEL accel;
		CHECK (CopyAcceleratorTableW (info.haccel, &accel, 1) == 1 && accel.key == VK_ESCAPE);
		DestroyAcceleratorTable (info.haccel);
		return S_OK;
	}

	HRESULT STDMETHODCALLTYPE GetSite (REFIID, void **) override { return E_NOTIMPL; }

	HRESULT STDMETHODCALLTYPE SetWindow (HWND wnd, const RECT *rect) override
	{
		CHECK (client && rect->right > 0 && rect->bottom > 0 && IsWindow (wnd));
		window = wnd;
		return S_OK;
	}

	HRESULT STDMETHODCALLTYPE SetRect (const RECT *rect) override
	{
		CHECK (rect->right > 0);
		++resized;
		return S_OK;
	}

	HRESULT STDMETHODCALLTYPE DoPreview () override
	{
		CHECK (window);
		if (test == fault::render)
			return E_UNEXPECTED;
		if (test == fault::stalled)
		{
			while (!resume)
				Sleep (10);
			char ch;
			CHECK (retained->Read (&ch, 1, nullptr) == STG_E_REVERTED);
		}
		CHECK (SetWindowPos (window, nullptr, 0, 0, 612, 425, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE));
		PostMessageW (window, WM_KEYDOWN, VK_DOWN, 0);
		return S_OK;
	}

	HRESULT STDMETHODCALLTYPE SetFocus () override
	{
		++focused;
		return S_OK;
	}

	HRESULT STDMETHODCALLTYPE QueryFocus (HWND *wnd) override
	{
		*wnd = nullptr;
		if (test == fault::disconnect)
			return RPC_E_DISCONNECTED;
		MSG msg {};
		msg.message = WM_KEYDOWN;
		msg.wParam = VK_ESCAPE;
		CHECK (client->TranslateAccelerator (&msg) == S_OK);
		return S_OK;
	}

	HRESULT STDMETHODCALLTYPE TranslateAccelerator (MSG *msg) override
	{
		CHECK (client->TranslateAccelerator (msg) == S_FALSE);
		++keys;
		return S_OK;
	}

	HRESULT STDMETHODCALLTYPE Unload () override
	{
		CHECK (IsWindow (window));
		++unloaded;
		return S_OK;
	}
};

static HRESULT activate (REFCLSID id, IUnknown *, DWORD context, REFIID iid, void **out)
{
	CLSID expected;
	CHECK (SUCCEEDED (CLSIDFromString (rtf, &expected)) && id == expected && iid == IID_IPreviewHandler);
	CHECK (GetCurrentThreadId () != gui && context == CLSCTX_LOCAL_SERVER);
	++activated;
	return test == fault::denied ? E_ACCESSDENIED : Make<mock> ()->QueryInterface (iid, out);
}

static HWND current;
static int ticks;
static void CALLBACK drive (HWND, UINT, UINT_PTR, DWORD)
{
	++ticks;
	if (!current || !IsWindow (current))
		return;
	auto c = (chooser *) GetWindowLongPtrW (current, DWLP_USER);
	if (!c)
		return;
	if (c->failed)
	{
		CHECK (window_text (GetDlgItem (current, IDC_SHELL_TRUST)).find (L"0x") != std::wstring::npos);
		PostMessageW (current, WM_CLOSE, 0, 0);
		return;
	}
	if (test == fault::stalled && attached && !c->stopped)
		c->state->pulse = GetTickCount64 () - 16000;
	if (!c->populated || c->state->stop || c->state->selection >= 0)
		return;
	if (test == fault::decline)
	{
		PostMessageW (current, WM_CLOSE, 0, 0);
		return;
	}
	int index = 0;
	for (auto &o : c->state->options)
	{
		if (o.id == rtf)
		{
			if (test == fault::changed)
				o.id = L"{00000000-0000-0000-0000-000000000000}";
			SendDlgItemMessageW (current, IDC_SHELL_LIST, CB_SETCURSEL, index, 0);
			PostMessageW (current, WM_COMMAND, IDOK, 0);
			return;
		}
		++index;
	}
	CHECK (false);
}

static void exercise (fault kind, HRESULT expected)
{
	test = kind;
	initialized = activated = attached = unloaded = detached = focused = resized = keys = 0;
	ticks = 0;
	const std::string path = "(img0)/test.rtf";
	const bool exiting = false;
	chooser c (current, path, generation (), exiting);
	auto timer = SetTimer (nullptr, 0, 15, drive);
	CHECK (timer);
	dialog_box (IDD_SHELL, nullptr, choose, (LPARAM) &c);
	KillTimer (nullptr, timer);
	current = nullptr;
	printf ("case %d hr=%08lX ticks=%d bytes=%llu\n", (int) test, (ULONG) c.error.hr, ticks, c.bytes);
	CHECK (ticks && c.error.hr == expected && !c.sta.joinable ());
	CHECK (activated == (test >= fault::denied) && initialized == (test >= fault::init));
	CHECK (backend_call ([] { CHECK (!stream_count ()); }));
	if (test == fault::stalled)
	{
		CHECK (ticks > 50 && !c.state->done);
		resume = true;
		while (!c.state->done)
			Sleep (10);
	}
	if (test >= fault::render)
		CHECK (attached == 1 && unloaded == 1 && detached == 1);
	if (test == fault::normal)
	{
		CHECK (keys);
		CHECK (focused);
		CHECK (resized);
	}
	if (retained)
	{
		char ch;
		CHECK (retained->Read (&ch, 1, nullptr) == STG_E_REVERTED);
		retained.Reset ();
	}
}

int wmain (int argc, wchar_t **argv)
{
	CHECK (argc == 2 && preview_allowed ());
	setvbuf (stdout, nullptr, _IONBF, 0);
	gui = GetCurrentThreadId ();
	CHECK (SUCCEEDED (CoInitializeEx (nullptr, COINIT_APARTMENTTHREADED)));
	auto notify = CreateWindowW (L"STATIC", L"P4.5", 0, 0, 0, 0, 0, nullptr, nullptr, nullptr, nullptr);
	CHECK (notify && backend_start (notify, true));
	MSG msg;
	CHECK (GetMessageW (&msg, notify, WM_APP_BACKEND_READY, WM_APP_BACKEND_READY) > 0);
	CHECK (backend_call ([&] { CHECK (!rover_winfile_add ("img0", narrow (argv[1]).c_str (), 0)); }));
	exercise (fault::decline, S_OK);
	exercise (fault::changed, E_ACCESSDENIED);
	exercise (fault::denied, E_ACCESSDENIED);
	exercise (fault::init, STG_E_READFAULT);
	exercise (fault::render, E_UNEXPECTED);
	exercise (fault::disconnect, RPC_E_DISCONNECTED);
	exercise (fault::stalled, HRESULT_FROM_WIN32 (ERROR_TIMEOUT));
	exercise (fault::normal, S_OK);
	CHECK (backend_stop ());
	DestroyWindow (notify);
	CoUninitialize ();
	puts ("PASS Shell preview");
}
