// SPDX-License-Identifier: GPL-3.0-or-later
#include "gui.h"
#include "resource.h"
#include "strconv.h"
#include "pluginhost.h"
#include "viewerstream.h"
#include "shellview.h"
#include "dokanfs.h"
#include <chrono>
#include <shlobj.h>
#include <shlwapi.h>
#include <wrl.h>
#include <wintrust.h>
#include <softpub.h>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

namespace plugins
{
namespace
{
using namespace Microsoft::WRL;
using namespace std::chrono_literals;

constexpr wchar_t rtf[] = L"{A42C2CCB-67D3-46FA-ABE6-7D2F3488C7A3}";
constexpr wchar_t category[] = L"{8895B1C6-B41F-4C1C-A562-0D564250836F}";

struct failure
{
	const wchar_t *stage;
	HRESULT hr;
	UINT message = 0;
};

void check (const wchar_t *stage, HRESULT hr)
{
	if (FAILED (hr))
		throw failure { stage, hr };
}

struct candidate
{
	std::wstring id, name, server, publisher;
	bool manual;
	bool operator== (const candidate &) const = default;
};

std::wstring registered (const std::wstring &key, const wchar_t *value = nullptr)
{
	wchar_t data[2048];
	DWORD bytes = sizeof (data);
	if (RegGetValueW (HKEY_LOCAL_MACHINE, key.c_str (), value,
		RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr, data, &bytes) != ERROR_SUCCESS)
		return {};
	return data;
}

/* Identify the signer of the registered binary, never the user-controlled
   association label. Do not launch a server or fetch certificates here. */
std::wstring signer (const std::wstring &path)
{
	WINTRUST_FILE_INFO file {};
	file.cbStruct = sizeof (file);
	file.pcwszFilePath = path.c_str ();
	WINTRUST_DATA trust {};
	trust.cbStruct = sizeof (trust);
	trust.dwUIChoice = WTD_UI_NONE;
	trust.fdwRevocationChecks = WTD_REVOKE_NONE;
	trust.dwUnionChoice = WTD_CHOICE_FILE;
	trust.pFile = &file;
	trust.dwStateAction = WTD_STATEACTION_VERIFY;
	trust.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
	GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
	wchar_t name[256] {};
	if (WinVerifyTrust (nullptr, &policy, &trust) == ERROR_SUCCESS)
	{
		auto provider = WTHelperProvDataFromStateData (trust.hWVTStateData);
		auto chain = provider ? WTHelperGetProvSignerFromChain (provider, 0, FALSE, 0) : nullptr;
		if (chain && chain->csCertChain)
			CertGetNameStringW (chain->pasCertChain->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE,
				0, nullptr, name, ARRAYSIZE (name));
	}
	trust.dwStateAction = WTD_STATEACTION_CLOSE;
	WinVerifyTrust (nullptr, &policy, &trust);
	return name;
}

std::wstring association (const std::wstring &ext)
{
	wchar_t text[64] {};
	DWORD count = ARRAYSIZE (text);
	if (ext.empty ())
		return {};
	auto hr = AssocQueryStringW (ASSOCF_NONE, ASSOCSTR_SHELLEXTENSION, ext.c_str (), category, text, &count);
	if (hr != S_OK)
		throw failure { L"AssocQueryString", hr, IDS_SHELL_NONE };
	GUID cls {};
	/* Do not let CLSIDFromString resolve or register a ProgID. */
	if (text[0] != L'{' || FAILED (CLSIDFromString (text, &cls)))
		return {};
	StringFromGUID2 (cls, text, ARRAYSIZE (text));
	return text;
}

candidate lookup (const std::wstring &ext, bool manual)
{
	auto id = manual ? std::wstring (rtf) : association (ext);
	if (id.empty ())
		throw failure { L"AssocQueryString", HRESULT_FROM_WIN32 (ERROR_NO_ASSOCIATION), IDS_SHELL_NONE };
	auto name = registered (L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\PreviewHandlers", id.c_str ());
	auto key = L"SOFTWARE\\Classes\\CLSID\\" + id;
	/* Reject per-user class replacements even when the machine lists the
	   same CLSID. A machine registration is not a sandbox or a signature. */
	HKEY override_key;
	auto status = RegOpenKeyExW (HKEY_CURRENT_USER, key.c_str (), 0, KEY_QUERY_VALUE, &override_key);
	if (status == ERROR_SUCCESS)
		RegCloseKey (override_key);
	auto server = registered (key + L"\\LocalServer32");
	if (server.empty ())
		server = registered (key + L"\\InprocServer32");
	if (server.size () >= 2 && server.front () == L'"' && server.back () == L'"')
		server = server.substr (1, server.size () - 2);
	if ((status != ERROR_FILE_NOT_FOUND && status != ERROR_PATH_NOT_FOUND)
		|| name.empty () || server.size () < 3 || server[1] != L':' || server[2] != L'\\'
		|| GetDriveTypeW (server.substr (0, 3).c_str ()) != DRIVE_FIXED
		|| !registered (key + L"\\TreatAs").empty ())
		throw failure { L"PreviewHandlers", E_ACCESSDENIED };
	return { id, name, server, signer (server), manual };
}

bool close_key (const MSG &msg)
{
	return msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE;
}

class frame final : public RuntimeClass<RuntimeClassFlags<ClassicCom>, IPreviewHandlerFrame>
{
public:
	bool closing = false;

	HRESULT STDMETHODCALLTYPE GetWindowContext (PREVIEWHANDLERFRAMEINFO *info) override
	{
		if (!info)
			return E_POINTER;
		/* The handler owns this copy. It can also forward keys directly. */
		ACCEL escape { FVIRTKEY, VK_ESCAPE, 0 };
		info->haccel = CreateAcceleratorTableW (&escape, 1);
		info->cAccelEntries = info->haccel ? 1 : 0;
		return info->haccel ? S_OK : E_OUTOFMEMORY;
	}

	HRESULT STDMETHODCALLTYPE TranslateAccelerator (MSG *msg) override
	{
		if (!msg)
			return E_POINTER;
		if (!close_key (*msg))
			return S_FALSE;
		closing = true;
		return S_OK;
	}
};

/* Published once in each direction. The STA never owns the backend queue,
   the modal dialog or any reference into the GUI stack. */
struct exchange_state
{
	std::wstring ext, title;
	uint64_t source = 0;
	std::vector<candidate> options;
	std::atomic<bool> listed = false, needs_stream = false, supplied = false;
	std::atomic<bool> needs_file = false, supplied_file = false, verified = false, approved = false;
	std::shared_ptr<mounted_file> mount;
	std::atomic<int> selection = -1;
	ComPtr<IStream> stream; // viewer_stream aggregates the free-threaded marshaler
	std::atomic<bool> stop = false, done = false;
	std::atomic<ULONGLONG> pulse = GetTickCount64 ();
	failure error {};
};

struct preview
{
	exchange_state &state;
	HWND hwnd = nullptr;
	bool resize = false, focus = false;
	ComPtr<IPreviewHandler> handler;
	ComPtr<IObjectWithSite> site;
	ComPtr<frame> host;
	bool initialized = false;
	HANDLE pin = INVALID_HANDLE_VALUE;

	explicit preview (exchange_state &s) : state (s) {}

	static INT_PTR CALLBACK proc (HWND wnd, UINT msg, WPARAM, LPARAM lp)
	{
		if (msg == WM_INITDIALOG)
		{
			SetWindowLongPtrW (wnd, DWLP_USER, lp);
			ShowWindow (GetDlgItem (wnd, IDC_PLUGIN_DETAIL), SW_HIDE);
			return TRUE;
		}
		auto self = (preview *) GetWindowLongPtrW (wnd, DWLP_USER);
		if (!self)
			return FALSE;
		/* Never reenter a handler while COM is pumping messages. */
		if (msg == WM_CLOSE)
		{
			self->state.stop = true;
			return TRUE;
		}
		if (msg == WM_SIZE)
			self->resize = true;
		if (msg == WM_SETFOCUS)
			self->focus = true;
		return FALSE;
	}

	bool pump (bool viewing = false)
	{
		state.pulse = GetTickCount64 ();
		MsgWaitForMultipleObjectsEx (0, nullptr, 40, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
		MSG msg;
		for (unsigned n = 0; n < 64 && !state.stop && PeekMessageW (&msg, nullptr, 0, 0, PM_REMOVE); ++n)
		{
			if (msg.message == WM_QUIT || close_key (msg))
			{
				state.stop = true;
				break;
			}
			if (viewing && msg.message >= WM_KEYFIRST && msg.message <= WM_KEYLAST)
			{
				auto hr = handler->TranslateAccelerator (&msg);
				if (hr == S_OK)
					continue;
				if (hr != E_NOTIMPL)
					check (L"TranslateAccelerator", hr);
			}
			TranslateMessage (&msg);
			DispatchMessageW (&msg);
		}
		return !state.stop && (!host || !host->closing);
	}

	void verify_mount ()
	{
		if (!state.mount->valid ())
			throw failure { L"Mount", STG_E_REVERTED };
	}

	bool initialize_file (const candidate &option, REFCLSID cls)
	{
		/* The probe gets no path. Drop every interface before asking for
		   separate consent, then recheck registration and activate anew. */
		ComPtr<IInitializeWithFile> file;
		auto hr = handler.As (&file);
		if (hr == E_NOINTERFACE)
			throw failure { L"IInitializeWithStream", hr, IDS_REPORT_UNSUPPORTED };
		check (L"IInitializeWithFile", hr);
		file.Reset ();
		handler.Reset ();
		state.needs_file = true;
		while (!state.supplied_file)
			if (!pump ())
				return false;
		if (!state.mount)
			throw failure { L"IInitializeWithStream", E_NOINTERFACE, IDS_SHELL_FILE };
		pin = state.mount->open ();
		if (pin == INVALID_HANDLE_VALUE)
			throw failure { L"Mount", HRESULT_FROM_WIN32 (ERROR_INVALID_DATA), IDS_SHELL_MISMATCH };
		state.verified = true;
		while (!state.approved)
		{
			if (!pump ())
				return false;
			verify_mount ();
		}
		if (!preview_allowed () || option != lookup (state.ext, option.manual))
			throw failure { L"CLSID", E_ACCESSDENIED };
		verify_mount ();
		if (state.stop)
			return false;
		check (L"CoCreateInstance", CoCreateInstance (cls, nullptr, CLSCTX_LOCAL_SERVER, IID_PPV_ARGS (&handler)));
		check (L"IInitializeWithFile", handler.As (&file));
		verify_mount ();
		if (state.stop)
			return false;
		check (L"IInitializeWithFile::Initialize", file->Initialize (state.mount->path.c_str (), STGM_READ));
		return true;
	}

	void run ()
	{
		try { state.options.push_back (lookup (state.ext, false)); }
		catch (failure)
		{
			if (_wcsicmp (state.ext.c_str (), L".rtf"))
				throw;
		}
		if (!_wcsicmp (state.ext.c_str (), L".rtf") && (state.options.empty () || state.options.front ().id != rtf))
		{
			try { state.options.push_back (lookup (state.ext, true)); }
			catch (failure) { if (state.options.empty ()) throw; }
		}
		state.listed = true;
		while (state.selection < 0)
			if (!pump ())
				return;
		auto &option = state.options.at (state.selection);
		if (!preview_allowed () || option != lookup (state.ext, option.manual))
			throw failure { L"CLSID", E_ACCESSDENIED };
		if (state.stop || state.source != generation ())
			return;
		CLSID cls;
		check (L"CLSID", CLSIDFromString (option.id.c_str (), &cls));
		check (L"CoCreateInstance", CoCreateInstance (cls, nullptr, CLSCTX_LOCAL_SERVER, IID_PPV_ARGS (&handler)));
		if (state.stop)
			return;
		ComPtr<IInitializeWithStream> input;
		auto hr = handler.As (&input);
		if (state.stop)
			return;
		if (hr == E_NOINTERFACE)
		{
			if (!initialize_file (option, cls))
				return;
		}
		else
		{
			check (L"IInitializeWithStream", hr);
			state.needs_stream = true;
			while (!state.supplied)
				if (!pump ())
					return;
			if (state.stop || state.source != generation ())
				return;
			check (L"Initialize", input->Initialize (state.stream.Get (), STGM_READ));
		}
		initialized = true;
		if (state.approved)
			verify_mount ();
		if (state.stop)
			return;
		host = Make<frame> ();
		if (!host)
			throw std::bad_alloc ();
		hr = handler.As (&site);
		if (hr != E_NOINTERFACE && !state.stop)
		{
			check (L"IObjectWithSite", hr);
			check (L"SetSite", site->SetSite (host.Get ()));
		}
		if (state.stop)
			return;
		/* An independent top-level window keeps a hung surrogate's input
		   queue disconnected from the main UI and its cancellation button. */
		hwnd = CreateDialogParamW (GetModuleHandleW (nullptr), MAKEINTRESOURCEW (IDD_WEB), nullptr, proc, (LPARAM) this);
		if (!hwnd)
			throw failure { L"CreateDialog", E_FAIL };
		SetWindowTextW (hwnd, state.title.c_str ());
		RECT rect;
		GetClientRect (hwnd, &rect);
		check (L"SetWindow", handler->SetWindow (hwnd, &rect));
		if (state.stop)
			return;
		check (L"DoPreview", handler->DoPreview ());
		if (state.stop)
			return;
		ShowWindow (hwnd, SW_SHOW);
		SetForegroundWindow (hwnd);
		focus = true;
		auto next = GetTickCount64 () + 1000;
		while (pump (true))
		{
			if (std::exchange (resize, false) && !IsIconic (hwnd))
			{
				GetClientRect (hwnd, &rect);
				check (L"SetRect", handler->SetRect (&rect));
			}
			if (!state.stop && std::exchange (focus, false))
			{
				hr = handler->SetFocus ();
				if (hr != E_NOTIMPL)
					check (L"SetFocus", hr);
			}
			if (!state.stop && GetTickCount64 () >= next)
			{
				if (state.approved)
					verify_mount ();
				HWND child;
				hr = handler->QueryFocus (&child);
				/* Some handlers return E_FAIL when focus is elsewhere. */
				if (hr != E_NOTIMPL && hr != E_FAIL)
					check (L"QueryFocus", hr);
				next = GetTickCount64 () + 1000;
			}
		}
	}

	~preview ()
	{
		state.stop = true;
		if (initialized)
		{
			auto hr = handler->Unload ();
			if (FAILED (hr) && !state.error.stage)
				state.error = { L"Unload", hr };
		}
		if (site)
		{
			auto hr = site->SetSite (nullptr);
			if (FAILED (hr) && !state.error.stage)
				state.error = { L"SetSite(nullptr)", hr };
		}
		site.Reset ();
		handler.Reset ();
		host.Reset ();
		if (pin != INVALID_HANDLE_VALUE)
			CloseHandle (pin);
		if (hwnd)
			DestroyWindow (hwnd);
	}
};

void serve (std::shared_ptr<exchange_state> state)
{
	auto hr = CoInitializeEx (nullptr, COINIT_APARTMENTTHREADED);
	if (SUCCEEDED (hr))
	{
		{
			preview viewer (*state);
			try { viewer.run (); }
			catch (failure e) { state->error = e; }
			catch (...) { state->error = { L"Preview", E_FAIL }; }
		}
		CoUninitialize ();
	}
	else
		state->error = { L"CoInitializeEx", hr };
	state->done = true;
}

std::wstring describe (failure e)
{
	UINT id = e.message;
	if (e.hr == E_ACCESSDENIED || e.hr == STG_E_ACCESSDENIED)
		id = IDS_SHELL_DENIED;
	if (e.hr == STG_E_REVERTED)
		id = IDS_SHELL_GONE;
	wchar_t code[32];
	swprintf_s (code, L" (0x%08lX)", (ULONG) e.hr);
	return res_str (id ? id : IDS_REPORT_ERROR) + L"\r\n" + e.stage + code;
}

struct chooser
{
	HWND &active;
	const std::string &path;
	uint64_t source;
	std::shared_ptr<exchange_state> state = std::make_shared<exchange_state> ();
	std::thread sta;
	std::unique_ptr<plugin_worker> worker;
	std::unique_ptr<viewer_session> session;
	std::future<rp_status> opening;
	std::shared_future<rp_status> closing;
	bool populated = false, failed = false, offered = false;
	const bool &exiting;
	failure error {};
	ULONGLONG stopped = 0;
	uint64_t bytes = 0;

	chooser (HWND &active, const std::string &path, uint64_t source, const bool &exiting) :
		active (active), path (path), source (source), exiting (exiting) {}

	void init ()
	{
		state->source = source;
		auto name = path.substr (path.rfind ('/') + 1);
		auto dot = name.rfind ('.');
		if (dot != name.npos && name.size () - dot <= 32
			&& name.find_first_not_of ("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-", dot + 1) == name.npos)
			state->ext = widen (name.substr (dot));
		auto title = res_str (IDS_SHELL_PREVIEW);
		state->title = title + L" - " + widen (name);
		SetWindowTextW (active, title.c_str ());
		SetDlgItemTextW (active, IDOK, title.c_str ());
		SetDlgItemTextW (active, IDCANCEL, res_str (IDS_BTN_CANCEL).c_str ());
		SetDlgItemTextW (active, IDC_SHELL_TRUST, res_str (IDS_SHELL_TRUST).c_str ());
		sta = std::thread (serve, state);
	}

	void details ()
	{
		auto index = SendDlgItemMessageW (active, IDC_SHELL_LIST, CB_GETCURSEL, 0, 0);
		if ((size_t) index >= state->options.size ())
			return;
		auto &o = state->options[index];
		auto text = o.id + L"\r\n" + (o.publisher.empty () ? res_str (IDS_SHELL_UNKNOWN) : o.publisher)
			+ L"\r\n" + o.server;
		SetDlgItemTextW (active, IDC_PLUGIN_DETAIL, ltr_run (text).c_str ());
	}

	void confirm ()
	{
		if (!populated || state->selection >= 0 || state->stop || source != generation ())
			return;
		auto index = SendDlgItemMessageW (active, IDC_SHELL_LIST, CB_GETCURSEL, 0, 0);
		if ((size_t) index >= state->options.size ())
			return;
		EnableWindow (GetDlgItem (active, IDOK), FALSE);
		EnableWindow (GetDlgItem (active, IDC_SHELL_LIST), FALSE);
		SetDlgItemTextW (active, IDC_SHELL_TRUST, L"...");
		state->selection = (int) index;
	}

	void offer_mount ()
	{
		if (!state->supplied_file)
		{
			state->mount = dokanfs_preview (path, source);
			state->supplied_file = true;
		}
		if (offered || !state->verified)
			return;
		auto button = GetDlgItem (active, IDC_SHELL_MOUNT);
		wchar_t compact[44] {};
		PathCompactPathExW (compact, state->mount->path.c_str (), ARRAYSIZE (compact), 0);
		std::wstring label = state->mount->winfsp ? L"WinFsp  " : L"Dokan  ";
		label += compact;
		auto warning = ltr_run (label) + L"\r\n" + res_str (IDS_SHELL_EXPOSE);
		SetDlgItemTextW (active, IDC_SHELL_TRUST, warning.c_str ());
		SetWindowTextW (button, res_str (IDS_SHELL_MOUNT).c_str ());
		ShowWindow (GetDlgItem (active, IDOK), SW_HIDE);
		ShowWindow (button, SW_SHOW);
		EnableWindow (button, TRUE);
		offered = true;
	}

	void approve_mount ()
	{
		if (!offered || state->approved || state->stop || source != generation ())
			return;
		EnableWindow (GetDlgItem (active, IDC_SHELL_MOUNT), FALSE);
		state->approved = true;
	}

	void stop ()
	{
		state->stop = true;
		if (!stopped)
		{
			stopped = GetTickCount64 ();
			EnableWindow (GetDlgItem (active, IDC_SHELL_MOUNT), FALSE);
			if (session)
				closing = session->close ();
			EnableWindow (GetDlgItem (active, IDOK), FALSE);
			EnableWindow (GetDlgItem (active, IDC_SHELL_LIST), FALSE);
			SetDlgItemTextW (active, IDC_SHELL_TRUST, res_str (IDS_STATUS_CANCELLING).c_str ());
		}
	}

	void tick ()
	{
		if (source != generation ())
			error = { state->needs_file ? L"Mount" : L"IStream", STG_E_REVERTED };
		if (!stopped && state->mount && !state->mount->valid ())
			error = { L"Mount", STG_E_REVERTED };
		if (!stopped && session)
		{
			auto stats = session->stats ();
			if (FAILED (stats.failure))
				error = { opening.valid () ? L"Open" : L"IStream::Read", stats.failure };
			if (bytes != stats.bytes)
			{
				bytes = stats.bytes;
				auto value = L"IStream  ·  " + std::to_wstring (bytes) + L" B";
				SetDlgItemTextW (active, IDC_SHELL_TRUST, value.c_str ());
			}
		}
		auto now = GetTickCount64 ();
		if (!error.stage && !state->done && now > state->pulse + 15000)
			error = { L"STA", HRESULT_FROM_WIN32 (ERROR_TIMEOUT), IDS_SHELL_TIMEOUT };
		if (error.stage || state->stop || state->done)
		{
			stop ();
			if (closing.valid () && closing.wait_for (0s) != std::future_status::ready)
				return;
			if (state->done)
			{
				if (sta.joinable ())
					sta.join ();
				state->mount.reset ();
				if (!error.stage)
					error = state->error;
			}
			else if (sta.joinable ())
			{
				if (now < stopped + 3000)
					return;
				/* A wedged RPC retains only self-owned state. A path lease
				   must stay pinned until the STA can release the handler. */
				sta.detach ();
				if (!error.stage)
					error = { L"STA", HRESULT_FROM_WIN32 (ERROR_TIMEOUT), IDS_SHELL_TIMEOUT };
			}
			KillTimer (active, 1);
			if (closing.valid () && closing.get () && !error.stage)
				error = { L"Close", E_FAIL };
			if (!error.stage || exiting)
			{
				EndDialog (active, 0);
				return;
			}
			failed = true;
			if (!populated)
				SetDlgItemTextW (active, IDC_PLUGIN_DETAIL, L"");
			SetDlgItemTextW (active, IDC_SHELL_TRUST, describe (error).c_str ());
			SetDlgItemTextW (active, IDCANCEL, res_str (IDS_MAP_CLOSE).c_str ());
			return;
		}
		if (!populated && state->listed)
		{
			for (auto &o : state->options)
				if (SendDlgItemMessageW (active, IDC_SHELL_LIST, CB_ADDSTRING, 0, (LPARAM) o.name.c_str ()) < 0)
					throw std::bad_alloc ();
			SendDlgItemMessageW (active, IDC_SHELL_LIST, CB_SETCURSEL, 0, 0);
			details ();
			populated = true;
			EnableWindow (GetDlgItem (active, IDOK), TRUE);
		}
		if (state->needs_file)
		{
			offer_mount ();
			return;
		}
		if (!state->needs_stream || state->supplied)
			return;
		if (!session)
		{
			worker = std::make_unique<plugin_worker> ();
			session = std::make_unique<viewer_session> (*worker, path, source,
				narrow (state->options[state->selection].id));
			opening = session->open ();
		}
		else if (opening.wait_for (0s) == std::future_status::ready)
		{
			if (opening.get () != RP_OK)
			{
				error = { L"Open", session->stats ().failure };
				return;
			}
			check (L"IStream", session->stream (&state->stream));
			state->supplied = true;
		}
	}
};

INT_PTR CALLBACK choose (HWND wnd, UINT msg, WPARAM wp, LPARAM lp)
{
	auto c = (chooser *) GetWindowLongPtrW (wnd, DWLP_USER);
	try
	{
		if (msg == WM_INITDIALOG)
		{
			c = (chooser *) lp;
			c->active = wnd;
			SetWindowLongPtrW (wnd, DWLP_USER, lp);
			if (!SetTimer (wnd, 1, 50, nullptr))
				EndDialog (wnd, 0);
			else
				c->init ();
			return TRUE;
		}
		if (!c)
			return FALSE;
		if (msg == WM_CLOSE || (msg == WM_COMMAND && LOWORD (wp) == IDCANCEL))
		{
			if (c->failed)
				EndDialog (wnd, 0);
			else
				c->stop ();
		}
		else if (msg == WM_COMMAND && LOWORD (wp) == IDOK)
			c->confirm ();
		else if (msg == WM_COMMAND && LOWORD (wp) == IDC_SHELL_MOUNT && HIWORD (wp) == BN_CLICKED)
			c->approve_mount ();
		else if (msg == WM_COMMAND && LOWORD (wp) == IDC_SHELL_LIST && HIWORD (wp) == CBN_SELCHANGE && c->populated)
			c->details ();
		else if (msg == WM_TIMER && wp == 1)
			c->tick ();
		else
			return FALSE;
	}
	catch (failure e) { c->error = e; }
	catch (...) { c->error = { L"Preview", E_FAIL }; }
	return TRUE;
}
} // namespace

void show_shell (HWND &active, const std::string &path, uint64_t source, const bool &exiting)
{
	chooser c (active, path, source, exiting);
	dialog_box (IDD_SHELL, g_main, choose, (LPARAM) &c);
	if (c.sta.joinable ())
	{
		c.state->stop = true;
		c.sta.detach ();
	}
}
} // namespace plugins
