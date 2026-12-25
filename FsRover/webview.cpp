// SPDX-License-Identifier: GPL-3.0-or-later
#include "gui.h"
#include "resource.h"
#include "strconv.h"
#include "webview.h"
#include "webprotocol.h"
#include <shlobj.h>
#include <wrl.h>
#include <WebView2.h>
#include <filesystem>
#include <list>
#include <map>

namespace plugins
{
namespace
{
using namespace Microsoft::WRL;
using namespace std::chrono_literals;
namespace fs = std::filesystem;

struct string_out
{
	LPWSTR value = nullptr;
	~string_out () { CoTaskMemFree (value); }
	std::wstring_view text () const { return value ? value : L""; }
};

void check (HRESULT hr)
{
	if (FAILED (hr))
		throw hr;
}

std::wstring unique_name ()
{
	GUID id;
	wchar_t text[40];
	check (CoCreateGuid (&id));
	if (!StringFromGUID2 (id, text, ARRAYSIZE (text)))
		throw E_FAIL;
	CharLowerBuffW (text, 38);
	return std::wstring (text + 1, 36);
}

/* Profiles live below a private random directory. Only sweep marked
   sessions after both the owning host and browser have let go. */
struct profile
{
	fs::path root, dir;
	HANDLE lease = INVALID_HANDLE_VALUE;
	~profile () { if (lease != INVALID_HANDLE_VALUE) CloseHandle (lease); }

	void create ()
	{
		wchar_t local[MAX_PATH];
		check (SHGetFolderPathW (nullptr, CSIDL_LOCAL_APPDATA, nullptr, SHGFP_TYPE_CURRENT, local));
		root = fs::path (local) / L"FsRover-WebView2";
		fs::create_directory (root);
		if (GetFileAttributesW (root.c_str ()) & FILE_ATTRIBUTE_REPARSE_POINT)
			throw E_ACCESSDENIED;
		dir = root / unique_name ();
		if (!fs::create_directory (dir) || !fs::create_directory (dir / L"data"))
			throw E_FAIL;
		lease = CreateFileW ((dir / L"session").c_str (), GENERIC_WRITE, 0, nullptr,
			CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
		if (lease == INVALID_HANDLE_VALUE)
			throw E_ACCESSDENIED;
	}

	void remember (DWORD pid)
	{
		DWORD count;
		if (!WriteFile (lease, &pid, sizeof (pid), &count, nullptr) || count != sizeof (pid))
			throw E_FAIL;
	}

	void cleanup ()
	{
		if (lease == INVALID_HANDLE_VALUE)
			return;
		CloseHandle (lease);
		lease = INVALID_HANDLE_VALUE;
		for (const auto &item : fs::directory_iterator (root))
		{
			auto path = item.path ();
			auto name = path.filename ().wstring ();
			if (name.size () != 36 || name.find_first_not_of (L"0123456789abcdef-") != name.npos
				|| (GetFileAttributesW (path.c_str ()) & FILE_ATTRIBUTE_REPARSE_POINT))
				continue;
			auto marker = path / L"session";
			HANDLE file = CreateFileW (marker.c_str (), GENERIC_READ, 0, nullptr,
				OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
			if (file == INVALID_HANDLE_VALUE)
				continue;
			DWORD pid = 0, count;
			bool safe = ReadFile (file, &pid, sizeof (pid), &count, nullptr) && (!count || count == sizeof (pid));
			if (safe && pid)
			{
				HANDLE process = OpenProcess (SYNCHRONIZE, FALSE, pid);
				if (process)
				{
					safe = WaitForSingleObject (process, path == dir ? 12000 : 0) == WAIT_OBJECT_0;
					CloseHandle (process);
				}
				else
					safe = GetLastError () == ERROR_INVALID_PARAMETER;
			}
			std::error_code ec;
			if (safe)
				fs::remove_all (path / L"data", ec);
			CloseHandle (file);
			if (safe && !ec && DeleteFileW (marker.c_str ()))
				RemoveDirectoryW (path.c_str ());
		}
	}
};

/* Cleanup never owns the controller or the plugin. Keep its future outside
   the modal window so the user can continue browsing during browser exit. */
std::list<std::future<void>> cleanups;

struct request
{
	ComPtr<ICoreWebView2WebResourceRequestedEventArgs> args;
	ComPtr<ICoreWebView2Deferral> deferral;
	std::shared_ptr<web_info> info = std::make_shared<web_info> ();
	std::future<rp_status> result;
	bool head = false;
	std::wstring range;
	~request () { if (deferral) deferral->Complete (); }
};

struct window : std::enable_shared_from_this<window>
{
	HWND &hwnd;
	std::wstring title;
	uint64_t source;
	web_document doc;
	std::shared_ptr<web_info> entry;
	std::future<rp_status> operation;
	std::shared_future<rp_status> closing;
	std::shared_ptr<profile> folder = std::make_shared<profile> ();
	std::wstring origin = L"https://" + unique_name () + L".viewer.invalid/";
	ComPtr<ICoreWebView2Environment10> environment;
	ComPtr<ICoreWebView2Controller4> controller;
	ComPtr<ICoreWebView2_22> browser;
	ComPtr<ICoreWebView2WebResourceResponse> denied;
	EventRegistrationToken resources {}, navigation {}, frame {}, popup {}, external {}, download {},
		permission {}, failed {}, keys {}, completed {};
	std::list<request> pending;
	std::map<std::string, web_info> known;
	std::wstring error;
	bool initializing = false, stop = false, disposed = false;

	window (HWND &active, const package &p, const handler &h, const std::string &path, uint64_t generation)
		: hwnd (active), title (widen (h.name + " - " + path.substr (path.rfind ('/') + 1))),
		source (generation), doc (p, h, path, source) {}

	void fail (long status, bool limit = false)
	{
		if (stop)
			return;
		stop = true;
		if (limit)
			error = res_str (IDS_WEB_LIMIT);
		else if (status == RP_E_UNSUPPORTED)
			error = res_str (IDS_REPORT_UNSUPPORTED);
		else
			error = L"WebView2 - " + res_str (IDS_REPORT_ERROR) + L" " + std::to_wstring (status);
	}

	void provider_error (rp_status status, bool pdf_limit = false)
	{
		if (stop)
			return;
		fail (status, pdf_limit);
		auto detail = doc.session.stats ().diagnostic;
		if (!pdf_limit && !detail.empty ())
		{
			if (status != RP_E_UNSUPPORTED)
				error = res_str (IDS_REPORT_ERROR) + L" " + std::to_wstring (status);
			error += L"\r\n" + widen (detail);
		}
	}

	ComPtr<ICoreWebView2WebResourceResponse> reply (const web::response &r, IStream *body = nullptr)
	{
		ComPtr<ICoreWebView2WebResourceResponse> out;
		check (environment->CreateWebResourceResponse (body, r.status, r.reason (), r.headers.c_str (), &out));
		return out;
	}

	void receive (ICoreWebView2WebResourceRequestedEventArgs *args)
	{
		/* Install a denial before parsing or deferring. Exceptions and
		   cancellation must never turn a request into a network fetch. */
		check (args->put_Response (denied.Get ()));
		if (stop || source != generation ())
		{
			check (args->put_Response (reply (web::response (410)).Get ()));
			return;
		}
		ComPtr<ICoreWebView2WebResourceRequest> req;
		check (args->get_Request (&req));
		string_out url, method, range;
		check (req->get_Uri (&url.value));
		check (req->get_Method (&method.value));
		auto path = web::decode (origin, url.text ());
		if (path.empty ())
			return;
		if (method.text () != L"HEAD" && method.text () != L"GET")
		{
			check (args->put_Response (reply (web::response (405)).Get ()));
			return;
		}
		if (pending.size () >= 64)
		{
			check (args->put_Response (reply (web::response (503)).Get ()));
			return;
		}
		ComPtr<ICoreWebView2HttpRequestHeaders> headers;
		check (req->get_Headers (&headers));
		BOOL has;
		check (headers->Contains (L"Range", &has));
		if (has)
			check (headers->GetHeader (L"Range", &range.value));
		auto &item = pending.emplace_back ();
		item.args = args;
		item.info->path = std::move (path);
		item.head = method.text () == L"HEAD";
		item.range = range.text ();
		check (args->GetDeferral (&item.deferral));
		item.result = doc.lookup (item.info);
	}

	void respond (request &item)
	{
		auto status = item.result.get ();
		auto &info = *item.info;
		if (source != generation () || stop)
			status = RP_E_GONE;
		if (!status)
		{
			auto it = known.find (info.path);
			if (it == known.end ())
			{
				if (known.size () >= 4096)
					status = RP_E_LIMIT;
				else
					known.emplace (info.path, info);
			}
			else
			{
				auto &old = it->second;
				if (old.mime != info.mime || old.resource.id != info.resource.id
					|| old.resource.size != info.resource.size || old.resource.flags != info.resource.flags)
					status = RP_E_INVALID;
			}
		}
		if (status)
		{
			int code = status == RP_E_GONE ? 410 : (status == RP_E_UNSUPPORTED ? 404 : 403);
			check (item.args->put_Response (reply (web::response (code)).Get ()));
			COREWEBVIEW2_WEB_RESOURCE_CONTEXT context {};
			if (info.path == entry->path || (SUCCEEDED (item.args->get_ResourceContext (&context))
				&& context == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT))
				provider_error (status, status == RP_E_LIMIT && info.mime == "application/pdf");
			return;
		}
		web::response r (info.mime, info.resource.size, item.head, item.range);
		ComPtr<IStream> body;
		if (r.body)
			check (doc.session.stream (&body, r.first, r.length, &info.resource));
		check (item.args->put_Response (reply (r, body.Get ()).Get ()));
	}

	void resize ()
	{
		if (!controller)
			return;
		RECT bounds;
		GetClientRect (hwnd, &bounds);
		controller->put_Bounds (bounds);
	}

	void setup (ICoreWebView2Controller *ctrl)
	{
		check (ctrl->QueryInterface (IID_PPV_ARGS (&controller)));
		ComPtr<ICoreWebView2> view;
		check (ctrl->get_CoreWebView2 (&view));
		check (view.As (&browser));
		UINT32 pid;
		check (browser->get_BrowserProcessId (&pid));
		folder->remember (pid);
		check (controller->put_AllowExternalDrop (FALSE));
		ComPtr<ICoreWebView2Settings> base;
		ComPtr<ICoreWebView2Settings7> settings;
		check (browser->get_Settings (&base));
		check (base.As (&settings));
		check (settings->put_IsScriptEnabled (FALSE));
		check (settings->put_AreHostObjectsAllowed (FALSE));
		check (settings->put_IsWebMessageEnabled (FALSE));
		check (settings->put_AreDevToolsEnabled (FALSE));
		check (settings->put_AreDefaultContextMenusEnabled (FALSE));
		check (settings->put_AreDefaultScriptDialogsEnabled (FALSE));
		check (settings->put_IsBuiltInErrorPageEnabled (FALSE));
		check (settings->put_AreBrowserAcceleratorKeysEnabled (FALSE));
		check (settings->put_IsPasswordAutosaveEnabled (FALSE));
		check (settings->put_IsGeneralAutofillEnabled (FALSE));
		check (settings->put_HiddenPdfToolbarItems (static_cast<COREWEBVIEW2_PDF_TOOLBAR_ITEMS> (
			COREWEBVIEW2_PDF_TOOLBAR_ITEMS_SAVE | COREWEBVIEW2_PDF_TOOLBAR_ITEMS_SAVE_AS
			| COREWEBVIEW2_PDF_TOOLBAR_ITEMS_PRINT | COREWEBVIEW2_PDF_TOOLBAR_ITEMS_MORE_SETTINGS)));

		denied = reply (web::response (403));
		check (browser->AddWebResourceRequestedFilterWithRequestSourceKinds (
			L"*", COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL, COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL));
		auto self = shared_from_this ();
		check (browser->add_WebResourceRequested (Callback<ICoreWebView2WebResourceRequestedEventHandler> (
			[self] (ICoreWebView2 *, ICoreWebView2WebResourceRequestedEventArgs *a) -> HRESULT
			{
				try { self->receive (a); }
				catch (...) { self->fail (E_FAIL); }
				return S_OK;
			}).Get (), &resources));
		check (browser->add_NavigationStarting (Callback<ICoreWebView2NavigationStartingEventHandler> (
			[self] (ICoreWebView2 *, ICoreWebView2NavigationStartingEventArgs *a) -> HRESULT
			{
				string_out url;
				try
				{
					if (!self->stop && self->source == generation () && SUCCEEDED (a->get_Uri (&url.value))
						&& !web::decode (self->origin, url.text ()).empty ())
						return S_OK;
				}
				catch (...) {}
				return a->put_Cancel (TRUE);
			}).Get (), &navigation));
		check (browser->add_FrameNavigationStarting (Callback<ICoreWebView2NavigationStartingEventHandler> (
			[] (ICoreWebView2 *, ICoreWebView2NavigationStartingEventArgs *a) { return a->put_Cancel (TRUE); }
			).Get (), &frame));
		check (browser->add_NewWindowRequested (Callback<ICoreWebView2NewWindowRequestedEventHandler> (
			[] (ICoreWebView2 *, ICoreWebView2NewWindowRequestedEventArgs *a) { return a->put_Handled (TRUE); }
			).Get (), &popup));
		check (browser->add_LaunchingExternalUriScheme (Callback<ICoreWebView2LaunchingExternalUriSchemeEventHandler> (
			[] (ICoreWebView2 *, ICoreWebView2LaunchingExternalUriSchemeEventArgs *a) { return a->put_Cancel (TRUE); }
			).Get (), &external));
		check (browser->add_DownloadStarting (Callback<ICoreWebView2DownloadStartingEventHandler> (
			[] (ICoreWebView2 *, ICoreWebView2DownloadStartingEventArgs *a)
			{
				a->put_Handled (TRUE);
				return a->put_Cancel (TRUE);
			}).Get (), &download));
		check (browser->add_PermissionRequested (Callback<ICoreWebView2PermissionRequestedEventHandler> (
			[] (ICoreWebView2 *, ICoreWebView2PermissionRequestedEventArgs *a)
			{
				return a->put_State (COREWEBVIEW2_PERMISSION_STATE_DENY);
			}).Get (), &permission));
		check (controller->add_AcceleratorKeyPressed (Callback<ICoreWebView2AcceleratorKeyPressedEventHandler> (
			[self] (ICoreWebView2Controller *, ICoreWebView2AcceleratorKeyPressedEventArgs *a) -> HRESULT
			{
				UINT key = 0;
				a->get_VirtualKey (&key);
				if (key == VK_ESCAPE)
					self->stop = true;
				if (key == VK_ESCAPE || ((key == 'P' || key == 'S') && GetKeyState (VK_CONTROL) < 0))
					return a->put_Handled (TRUE);
				return S_OK;
			}).Get (), &keys));
		check (browser->add_ProcessFailed (Callback<ICoreWebView2ProcessFailedEventHandler> (
			[self] (ICoreWebView2 *, ICoreWebView2ProcessFailedEventArgs *) -> HRESULT
			{
				self->fail (HRESULT_FROM_WIN32 (ERROR_PROCESS_ABORTED));
				return S_OK;
			}).Get (), &failed));
		check (browser->add_NavigationCompleted (Callback<ICoreWebView2NavigationCompletedEventHandler> (
			[self] (ICoreWebView2 *, ICoreWebView2NavigationCompletedEventArgs *a) -> HRESULT
			{
				BOOL ok = FALSE;
				COREWEBVIEW2_WEB_ERROR_STATUS status {};
				if (self->stop)
					return S_OK;
				if (SUCCEEDED (a->get_IsSuccess (&ok)) && !ok && SUCCEEDED (a->get_WebErrorStatus (&status))
					&& status != COREWEBVIEW2_WEB_ERROR_STATUS_OPERATION_CANCELED)
					self->fail (status);
				return S_OK;
			}).Get (), &completed));
		resize ();
		check (controller->put_IsVisible (TRUE));
		check (browser->Navigate ((origin + web::encode (entry->path)).c_str ()));
		ShowWindow (GetDlgItem (hwnd, IDC_PLUGIN_DETAIL), SW_HIDE);
	}

	void start ()
	{
		folder->create ();
		auto self = shared_from_this ();
		auto ready = Callback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler> (
			[self] (HRESULT hr, ICoreWebView2Environment *env) -> HRESULT
			{
				self->initializing = false;
				if (self->stop)
					return S_OK;
				try
				{
					check (hr);
					if (!env)
						throw E_FAIL;
					auto &e = self->environment;
					check (env->QueryInterface (IID_PPV_ARGS (&e)));
					string_out actual;
					check (e->get_UserDataFolder (&actual.value));
					if (!actual.value || !fs::equivalent (actual.value, self->folder->dir / L"data"))
						throw E_ACCESSDENIED;
					ComPtr<ICoreWebView2ControllerOptions> options;
					check (e->CreateCoreWebView2ControllerOptions (&options));
					check (options->put_IsInPrivateModeEnabled (TRUE));
					check (e->CreateCoreWebView2ControllerWithOptions (self->hwnd, options.Get (),
						Callback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler> (
							[self] (HRESULT result, ICoreWebView2Controller *ctrl) -> HRESULT
							{
								self->initializing = false;
								try
								{
									check (result);
									if (!ctrl)
										throw E_FAIL;
									if (self->stop)
										ctrl->Close ();
									else
										self->setup (ctrl);
								}
								catch (HRESULT code) { self->fail (code); }
								catch (...) { self->fail (E_FAIL); }
								return S_OK;
							}).Get ()));
					self->initializing = true;
				}
				catch (HRESULT code) { self->fail (code); }
				catch (...) { self->fail (E_FAIL); }
				return S_OK;
			});
		check (CreateCoreWebView2EnvironmentWithOptions (nullptr, (folder->dir / L"data").c_str (),
			nullptr, ready.Get ()));
		initializing = true;
	}

	void dispose ()
	{
		disposed = true;
		for (auto &item : pending)
			try { item.args->put_Response (reply (web::response (410)).Get ()); }
			catch (...) {} /* denial already installed */
		pending.clear ();
		if (browser)
		{
			browser->Stop ();
			browser->remove_WebResourceRequested (resources);
			browser->remove_NavigationStarting (navigation);
			browser->remove_NavigationCompleted (completed);
			browser->remove_FrameNavigationStarting (frame);
			browser->remove_NewWindowRequested (popup);
			browser->remove_LaunchingExternalUriScheme (external);
			browser->remove_DownloadStarting (download);
			browser->remove_PermissionRequested (permission);
			browser->remove_ProcessFailed (failed);
		}
		if (controller)
		{
			controller->remove_AcceleratorKeyPressed (keys);
			controller->Close ();
		}
		denied.Reset ();
		browser.Reset ();
		controller.Reset ();
		environment.Reset ();
		cleanups.remove_if ([] (auto &work) { return work.wait_for (0s) == std::future_status::ready; });
		cleanups.push_back (std::async (std::launch::async, [f = folder] { f->cleanup (); }));
	}

	void tick ()
	{
		if (!stop && source == generation () && doc.session.disconnected ())
			provider_error (RP_E_GONE);
		if (stop || source != generation ())
		{
			stop = true;
			if (!closing.valid ())
			{
				closing = doc.session.close ();
				ShowWindow (hwnd, SW_HIDE);
			}
			if (initializing)
				return;
			if (!disposed)
				dispose ();
			if (closing.wait_for (0s) == std::future_status::ready)
			{
				KillTimer (hwnd, 1);
				EndDialog (hwnd, IDOK);
			}
			return;
		}
		if (operation.valid () && operation.wait_for (0s) == std::future_status::ready)
		{
			auto result = operation.get ();
			if (result)
				provider_error (result);
			else if (!entry)
			{
				entry = std::make_shared<web_info> ();
				operation = doc.entry (entry);
			}
			else
				start ();
		}
		for (auto it = pending.begin (); !stop && it != pending.end ();)
		{
			if (it->result.wait_for (0s) != std::future_status::ready)
				++it;
			else
			{
				respond (*it);
				it = pending.erase (it);
			}
		}
	}
};

INT_PTR CALLBACK dialog (HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
	auto w = (window *) GetWindowLongPtrW (hwnd, DWLP_USER);
	if (msg == WM_INITDIALOG)
	{
		w = (window *) lp;
		w->hwnd = hwnd;
		SetWindowLongPtrW (hwnd, DWLP_USER, lp);
		SetWindowTextW (hwnd, w->title.c_str ());
		if (!SetTimer (hwnd, 1, 15, nullptr))
		{
			w->fail (E_FAIL);
			EndDialog (hwnd, 0);
			return TRUE;
		}
		try { w->operation = w->doc.session.open (); }
		catch (...) { w->fail (E_FAIL); }
		return TRUE;
	}
	if (!w)
		return FALSE;
	if (msg == WM_CLOSE || (msg == WM_COMMAND && LOWORD (wp) == IDCANCEL))
		w->stop = true;
	else if (msg == WM_SIZE)
		w->resize ();
	else if (msg == WM_MOVE && w->controller)
		w->controller->NotifyParentWindowPositionChanged ();
	else if (msg == WM_TIMER && wp == 1)
	{
		try { w->tick (); }
		catch (HRESULT hr) { w->fail (hr); }
		catch (...) { w->fail (E_FAIL); }
	}
	else
		return FALSE;
	return TRUE;
}
} // namespace

void finish_web_cleanup ()
{
	cleanups.clear ();
}

bool web_available ()
{
	string_out version;
	return SUCCEEDED (GetAvailableCoreWebView2BrowserVersionString (nullptr, &version.value))
		&& !version.text ().empty ();
}

void show_web (HWND &active, const package &p, const handler &entry, const std::string &path, uint64_t source)
{
	auto w = std::make_shared<window> (active, p, entry, path, source);
	if (dialog_box (IDD_WEB, g_main, dialog, (LPARAM) w.get ()) == -1)
		w->fail (E_FAIL);
	active = nullptr;
	if (!w->error.empty () && source == generation ())
		msg_box (g_main, w->error.c_str (), w->title.c_str (), MB_ICONERROR);
}
} // namespace plugins
