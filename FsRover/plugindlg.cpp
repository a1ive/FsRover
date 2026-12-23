// SPDX-License-Identifier: GPL-3.0-or-later
#include "mainwnd.h"
#include "webview.h"
#include "bitmapview.h"
#include "shellview.h"
#include "resource.h"
#include "strconv.h"
#include "pluginreport.h"
#include <algorithm>
#include <uxtheme.h>

namespace mainwnd
{
namespace
{
std::vector<plugins::package> packages;
std::vector<plugins::package *> loaded;
std::string locale;
std::wstring root;
uint64_t menu_generation;
HWND active;
bool exit_requested, shell_enabled;

struct choice
{
	plugins::package *item;
	const plugins::handler *entry;
	bool match;
};
std::vector<choice> choices, viewers, diagnostics;
std::shared_ptr<plugins::disk_target> menu_disk;

constexpr UINT WM_APP_PLUGIN_CHECK = WM_APP + 8;

std::wstring plugin_path (const plugins::package &p)
{
	return p.info.module.empty () ? p.directory : p.directory + L"\\" + widen (p.info.module);
}

void show_details (HWND wnd, int index)
{
	std::wstring description;
	if (is_elevated ())
		description = res_str (IDS_PLUGIN_ADMIN) + L"\r\n";
	if (index >= 0)
	{
		auto &p = packages[index];
		if (!p.problem.empty ())
			description += widen (p.problem) + L"\r\n";
		else if (!is_elevated ())
			description += res_str (IDS_PLUGIN_TRUST) + L"\r\n";
		description += ltr_run (plugin_path (p));
	}
	else
		description += ltr_run (root);
	SetDlgItemTextW (wnd, IDC_PLUGIN_DETAIL, description.c_str ());
}

void size_columns (HWND list)
{
	RECT rc;
	GetClientRect (list, &rc);
	auto dpi = dpi_for_window (list);
	auto width = [&] (UINT id, int minimum)
	{
		return (std::max) (dpi_scale (dpi, minimum),
			ListView_GetStringWidth (list, res_str (id).c_str ()) + dpi_scale (dpi, 24));
	};
	int enabled = width (IDS_PLUGIN_ENABLED, 58);
	int version = width (IDS_PLUGIN_VERSION, 82);
	int remaining = rc.right - enabled - version;
	int name = remaining * 45 / 100;
	ListView_SetColumnWidth (list, 0, enabled);
	ListView_SetColumnWidth (list, 1, name);
	ListView_SetColumnWidth (list, 2, remaining - name);
	ListView_SetColumnWidth (list, 3, version);
}

UINT check_image (const plugins::package &p)
{
	return p.problem.empty () ? INDEXTOSTATEIMAGEMASK (p.enabled ? 2 : 1) : 0;
}

void show_check (HWND list, int index)
{
	auto &p = packages[index];
	ListView_SetItemState (list, index, check_image (p), LVIS_STATEIMAGEMASK);
	if (!p.problem.empty ())
	{
		/* No interactive state image for an unavailable package. */
		wchar_t warning[] = L"\u26A0";
		ListView_SetItemText (list, index, 0, warning);
	}
}

void init_manager (HWND wnd, HWND list)
{
	SetWindowTextW (wnd, res_str (IDS_PLUGINS).c_str ());
	SetDlgItemTextW (wnd, IDCANCEL, res_str (IDS_MAP_CLOSE).c_str ());
	SetDlgItemTextW (wnd, IDC_PLUGIN_SESSION,
		res_str (packages.empty () ? IDS_PLUGIN_EMPTY : IDS_PLUGIN_SESSION).c_str ());
	SetDlgItemTextW (wnd, IDC_SHELL_ENABLE, res_str (IDS_SHELL_ENABLE).c_str ());
	EnableWindow (GetDlgItem (wnd, IDC_SHELL_ENABLE), plugins::preview_allowed ());
	CheckDlgButton (wnd, IDC_SHELL_ENABLE, shell_enabled ? BST_CHECKED : BST_UNCHECKED);
	SetWindowTheme (list, L"Explorer", nullptr);
	ListView_SetExtendedListViewStyle (list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER
		| LVS_EX_CHECKBOXES | LVS_EX_LABELTIP);
	std::wstring titles[] = { res_str (IDS_PLUGIN_ENABLED), res_str (IDS_COL_NAME),
		L"ID", res_str (IDS_PLUGIN_VERSION) };
	for (int i = 0; i < (int) ARRAYSIZE (titles); ++i)
	{
		LVCOLUMNW col {};
		col.mask = LVCF_TEXT | LVCF_WIDTH;
		col.pszText = titles[i].data ();
		ListView_InsertColumn (list, i, &col);
	}
	for (int i = 0; i < (int) packages.size (); ++i)
	{
		auto &p = packages[i];
		auto name = p.info.name.empty () ? p.directory.substr (p.directory.rfind (L'\\') + 1)
			: widen (p.info.name);
		auto id = widen (p.info.id);
		auto version = widen (p.info.version);
		LVITEMW item {};
		item.iItem = i;
		ListView_InsertItem (list, &item);
		ListView_SetItemText (list, i, 1, name.data ());
		ListView_SetItemText (list, i, 2, id.data ());
		ListView_SetItemText (list, i, 3, version.data ());
		show_check (list, i);
	}
	size_columns (list);
	if (!packages.empty ())
		ListView_SetItemState (list, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
	show_details (wnd, packages.empty () ? -1 : 0);
}

INT_PTR CALLBACK manager_proc (HWND wnd, UINT msg, WPARAM wp, LPARAM lp)
{
	HWND list = (HWND) GetWindowLongPtrW (wnd, DWLP_USER);
	switch (msg)
	{
	case WM_INITDIALOG:
		/* Ignore the unchecked states inserted by LVS_EX_CHECKBOXES while
		   restoring the session. Start handling notifications afterwards. */
		list = GetDlgItem (wnd, IDC_PLUGIN_LIST);
		init_manager (wnd, list);
		SetWindowLongPtrW (wnd, DWLP_USER, (LONG_PTR) list);
		return TRUE;
	case WM_DPICHANGED:
		PostMessageW (wnd, WM_APP_DPI_CHANGED, 0, 0);
		break;
	case WM_APP_DPI_CHANGED:
		size_columns (list);
		return TRUE;
	case WM_NOTIFY:
	{
		auto *hdr = (NMHDR *) lp;
		if (hdr->hwndFrom != list || (hdr->code != LVN_ITEMCHANGING && hdr->code != LVN_ITEMCHANGED))
			break;
		auto *change = (NMLISTVIEW *) lp;
		int i = change->iItem;
		if ((size_t) i >= packages.size () || !(change->uChanged & LVIF_STATE))
			break;
		UINT diff = change->uNewState ^ change->uOldState;
		if (hdr->code == LVN_ITEMCHANGED)
		{
			if (diff & LVIS_SELECTED)
				show_details (wnd, ListView_GetNextItem (list, -1, LVNI_SELECTED));
			break;
		}
		if (!(diff & LVIS_STATEIMAGEMASK))
			break;
		auto &p = packages[i];
		UINT state = change->uNewState & LVIS_STATEIMAGEMASK;
		if (state == check_image (p))
			break;
		/* Veto the tentative check. Ask for trust outside the list's notification
		   and only publish the state that the host actually accepted. */
		if (p.problem.empty () && IsWindowEnabled (wnd))
			PostMessageW (wnd, WM_APP_PLUGIN_CHECK, i, state == INDEXTOSTATEIMAGEMASK (2));
		SetWindowLongPtrW (wnd, DWLP_MSGRESULT, TRUE);
		return TRUE;
	}
	case WM_APP_PLUGIN_CHECK:
		if (wp < packages.size () && IsWindowEnabled (wnd))
		{
			int i = (int) wp;
			auto &p = packages[i];
			ListView_SetItemState (list, i, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
			if (p.problem.empty () && p.enabled != (lp != 0))
			{
				if (p.enabled)
					p.enabled = false;
				else if (msg_box (wnd, (res_str (IDS_PLUGIN_TRUST) + L"\n\n" + plugin_path (p)).c_str (),
					res_str (IDS_PLUGINS).c_str (), MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) == IDYES)
				{
					bool direct = plugins::direct_package (p.info);
					if (!direct || msg_box (wnd, (res_str (IDS_DIAG_TRUST) + L"\n\n" + plugin_path (p)).c_str (),
						res_str (IDS_DIAGNOSE).c_str (), MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) == IDYES)
						plugins::enable (p, locale, direct);
				}
				show_check (list, i);
			}
			show_details (wnd, i);
		}
		return TRUE;
	case WM_COMMAND:
		if (LOWORD (wp) == IDC_SHELL_ENABLE)
		{
			shell_enabled = plugins::preview_allowed () && IsDlgButtonChecked (wnd, IDC_SHELL_ENABLE) == BST_CHECKED;
			return TRUE;
		}
		if (LOWORD (wp) == IDCANCEL || LOWORD (wp) == IDOK)
		{
			EndDialog (wnd, 0);
			return TRUE;
		}
		break;
	}
	return FALSE;
}

struct session
{
	rp_job_impl job;
	std::future<plugins::result> pending;
	plugins::package *item;
	uint64_t generation;

	plugins::report_view view;
	std::string path, title;
	std::shared_ptr<plugins::disk_target> disk;
	const plugins::handler *tool = nullptr;

	bool stale () const
	{
		return generation != plugins::generation () || (disk &&
			(!plugins::current (*disk) || !item->enabled || !plugins::devices_allowed ()));
	}

	void refresh (HWND wnd)
	{
		if (pending.valid () || job.cancelled || stale ())
			return;
		job.done = 0;
		job.total = RP_UNKNOWN;
		job.error.clear ();
		pending = plugins::diagnose (*item, *tool, &job, disk, RP_DIAG_REFRESH);
		EnableWindow (GetDlgItem (wnd, IDC_REPORT_HEX), FALSE);
		EnableWindow (GetDlgItem (wnd, IDC_REPORT_JSON), FALSE);
		SetDlgItemTextW (wnd, IDCANCEL, res_str (IDS_BTN_CANCEL).c_str ());
		SetDlgItemTextW (wnd, IDC_PLUGIN_DETAIL, L"...");
	}

	void finish (HWND wnd)
	{
		auto r = pending.get ();
		if (!r.diagnostic.empty ())
		{
			item->enabled = false;
			item->problem = r.diagnostic;
		}
		if (stale ())
			r.status = RP_E_GONE;
		if (disk)
		{
			if (r.status == RP_E_GONE || r.status == RP_E_DENIED || !item->enabled)
			{
				set_status (r.diagnostic.empty () ? IDS_DIAG_GONE : IDS_REPORT_ERROR);
				EndDialog (wnd, 0);
				return;
			}
			EnableWindow (GetDlgItem (wnd, IDC_REPORT_HEX), TRUE);
			EnableWindow (GetDlgItem (wnd, IDC_REPORT_JSON), view.visible ());
			if (!r.status)
			{
				SYSTEMTIME now;
				GetLocalTime (&now);
				wchar_t stamp[32];
				swprintf_s (stamp, L"  [%04u-%02u-%02u %02u:%02u:%02u]", now.wYear, now.wMonth,
					now.wDay, now.wHour, now.wMinute, now.wSecond);
				SetWindowTextW (wnd, (widen (title) + stamp).c_str ());
			}
		}
		if (r.status)
		{
			auto message = r.status == RP_E_UNSUPPORTED ? res_str (disk ? IDS_DIAG_UNSUPPORTED : IDS_REPORT_UNSUPPORTED)
				: r.status == RP_E_BUSY && disk ? res_str (IDS_DIAG_BUSY)
				: res_str (IDS_REPORT_ERROR) + L" " + std::to_wstring (r.status);
			message += L"\r\n" + widen (r.diagnostic.empty () ? job.error : r.diagnostic);
			SetDlgItemTextW (wnd, IDC_PLUGIN_DETAIL, message.c_str ());
			return;
		}
		view.show (wnd, std::move (r.report), path, generation);
	}
};

INT_PTR CALLBACK inspect_proc (HWND wnd, UINT msg, WPARAM wp, LPARAM lp)
{
	auto s = (session *) GetWindowLongPtrW (wnd, DWLP_USER);
	if (msg == WM_INITDIALOG)
	{
		s = (session *) lp;
		SetWindowLongPtrW (wnd, DWLP_USER, lp);
		active = wnd;
		SetWindowTextW (wnd, (res_str (s->disk ? IDS_DIAGNOSE : IDS_INSPECT) + L" - " + widen (s->title)).c_str ());
		SetDlgItemTextW (wnd, IDCANCEL, res_str (IDS_BTN_CANCEL).c_str ());
		SetDlgItemTextW (wnd, IDC_REPORT_COPY, res_str (IDS_MAP_COPY).c_str ());
		SetDlgItemTextW (wnd, IDC_REPORT_JSON, res_str (IDS_REPORT_JSON).c_str ());
		SetDlgItemTextW (wnd, IDC_REPORT_HEX, res_str (s->disk ? IDS_BTN_REFRESH : IDS_MENU_HEX).c_str ());
		SetDlgItemTextW (wnd, IDC_PLUGIN_DETAIL, L"...");
		if (!SetTimer (wnd, 1, 75, nullptr))
			EndDialog (wnd, 0);
		return TRUE;
	}
	if (!s)
		return FALSE;
	/* Nested save and HEX dialogs run their own loops. Wait for them
	   to unwind before releasing this session or its owner. */
	if ((msg == WM_CLOSE || msg == WM_TIMER || msg == WM_COMMAND) && !IsWindowEnabled (wnd))
	{
		if (msg != WM_COMMAND && (exit_requested || s->stale ()))
		{
			HWND popup = GetWindow (wnd, GW_ENABLEDPOPUP);
			if (popup && popup != wnd)
				PostMessageW (popup, WM_CLOSE, 0, 0);
		}
		return TRUE;
	}
	if (msg == WM_TIMER && !s->job.cancelled && (exit_requested || s->stale ()))
		msg = WM_CLOSE;
	if (msg == WM_CLOSE || (msg == WM_COMMAND && LOWORD (wp) == IDCANCEL))
	{
		if (s->pending.valid ())
		{
			plugins::cancel (&s->job);
			EnableWindow (GetDlgItem (wnd, IDCANCEL), FALSE);
			SetDlgItemTextW (wnd, IDC_PLUGIN_DETAIL, res_str (IDS_STATUS_CANCELLING).c_str ());
		}
		else
			EndDialog (wnd, 0);
		return TRUE;
	}
	if (msg == WM_TIMER && s->pending.valid ())
	{
		if (s->pending.wait_for (std::chrono::seconds (0)) == std::future_status::ready)
		{
			if (s->job.cancelled)
				EndDialog (wnd, 0);
			else
			{
				try { s->finish (wnd); }
				catch (...) { EndDialog (wnd, 0); return TRUE; }
				SetDlgItemTextW (wnd, IDCANCEL, res_str (IDS_MAP_CLOSE).c_str ());
			}
		}
		else if (!s->job.cancelled && s->job.done)
		{
			std::wstring progress = std::to_wstring (s->job.done);
			if (s->job.total != RP_UNKNOWN)
				progress += L" / " + std::to_wstring (s->job.total);
			SetDlgItemTextW (wnd, IDC_PLUGIN_DETAIL, progress.c_str ());
		}
		return TRUE;
	}
	try
	{
		if (s->disk && msg == WM_COMMAND && (s->pending.valid () || s->stale ()))
			return TRUE;
		if (s->disk && msg == WM_COMMAND && LOWORD (wp) == IDC_REPORT_HEX)
		{
			s->refresh (wnd);
			return TRUE;
		}
		if (msg == WM_NOTIFY)
			return s->view.notify ((NMHDR *) lp);
		if (msg == WM_COMMAND && IsWindowEnabled (wnd))
			return s->view.command (LOWORD (wp));
	}
	catch (...)
	{
		EndDialog (wnd, 0);
		return TRUE;
	}
	return FALSE;
}
} // namespace

void plugins_start ()
{
	if (g_cmdline.no_plugins)
		return;
	wchar_t path[32768], lang[LOCALE_NAME_MAX_LENGTH];
	DWORD n = GetModuleFileNameW (nullptr, path, ARRAYSIZE (path));
	if (n < 3 || n >= ARRAYSIZE (path) || path[1] != L':')
		return;
	std::wstring location (path, n);
	wchar_t temp[MAX_PATH];
	DWORD size = GetTempPathW (ARRAYSIZE (temp), temp);
	if (!size || size >= ARRAYSIZE (temp) || !_wcsnicmp (path, temp, size)
		|| GetDriveTypeW (location.substr (0, 3).c_str ()) != DRIVE_FIXED)
		return;
	root = location.substr (0, location.rfind (L'\\')) + L"\\plugins";
	locale = LCIDToLocaleName (MAKELCID (GetThreadUILanguage (), SORT_DEFAULT),
		lang, ARRAYSIZE (lang), 0) ? narrow (lang) : "en-US";
	packages = plugins::discover (root);
}

void show_plugins ()
{
	if (g_cmdline.no_plugins || modal_open ())
		return;
	modal_scope hold;
	if (root.empty ())
	{
		msg_box (g_main, res_str (IDS_PLUGIN_LOCATION).c_str (), res_str (IDS_PLUGINS).c_str (), MB_ICONINFORMATION);
		return;
	}
	dialog_box (IDD_PLUGINS, g_main, manager_proc, 0);
}

void plugins_stop ()
{
	for (auto it = loaded.rbegin (); it != loaded.rend (); ++it)
		(*it)->worker.reset ();
	loaded.clear ();
	choices.clear ();
	viewers.clear ();
	diagnostics.clear ();
	menu_disk.reset ();
	packages.clear ();
	shell_enabled = false;
	plugins::finish_web_cleanup ();
}

void plugins_request_exit ()
{
	if (active)
	{
		exit_requested = true;
		PostMessageW (active, WM_CLOSE, 0, 0);
	}
}

void plugins_removed ()
{
	plugins::invalidate ();
	if (active)
		PostMessageW (active, WM_CLOSE, 0, 0);
}

static HMENU handler_menu (const std::string &name, uint32_t kind, std::vector<choice> &items, bool *available = nullptr)
{
	items.clear ();
	menu_generation = plugins::generation ();
	for (auto &p : packages)
		if (p.enabled)
			for (auto &h : p.info.handlers)
				if (h.kind == kind || (kind == RP_VIEWER && h.kind == RP_WEB_VIEWER))
					items.push_back ({ &p, &h, h.matches_name (name) });
	if (items.empty ())
		return nullptr;
	std::sort (items.begin (), items.end (), [] (const choice &a, const choice &b)
	{
		if (a.match != b.match)
			return a.match;
		if (a.entry->priority != b.entry->priority)
			return a.entry->priority > b.entry->priority;
		return std::tie (a.item->info.id, a.entry->id) < std::tie (b.item->info.id, b.entry->id);
	});
	HMENU popup = CreatePopupMenu ();
	UINT id = kind == RP_INSPECTOR ? IDM_INSPECT_BASE : IDM_WEB_BASE;
	auto path = join_path (g_path, name);
	bool web = kind == RP_VIEWER && plugins::preview_source (path)
		&& std::any_of (items.begin (), items.end (),
		[] (auto &c) { return c.entry->kind == RP_WEB_VIEWER; }) && plugins::web_available ();
	for (auto &c : items)
	{
		auto label = widen (c.entry->name + " (" + c.item->info.id + "/" + c.entry->id + ")");
		std::replace (label.begin (), label.end (), L'&', L'_');
		UINT flags = c.entry->kind == RP_WEB_VIEWER && !web ? MF_GRAYED : 0u;
		if (available && !flags)
			*available = true;
		AppendMenuW (popup, MF_STRING | flags, id++, label.c_str ());
	}
	return popup;
}

void append_plugin_menus (HMENU menu, const std::string &name)
{
	HMENU popup = handler_menu (name, RP_INSPECTOR, choices);
	if (popup)
		AppendMenuW (menu, MF_POPUP | (g_extracting ? MF_GRAYED : 0u), (UINT_PTR) popup,
			res_str (IDS_INSPECT).c_str ());
	bool available = false;
	popup = handler_menu (name, RP_VIEWER, viewers, &available);
	if (popup)
	{
		bool enabled = available && !g_extracting && plugins::bitmap_source (join_path (g_path, name));
		AppendMenuW (menu, MF_POPUP | (enabled ? 0u : MF_GRAYED), (UINT_PTR) popup,
			res_str (IDS_OPEN_WITH).c_str ());
	}
	if (shell_enabled && plugins::preview_allowed ())
	{
		bool enabled = !g_extracting && plugins::preview_source (join_path (g_path, name));
		AppendMenuW (menu, MF_STRING | (enabled ? 0u : MF_GRAYED), IDM_SHELL_PREVIEW,
			res_str (IDS_SHELL_PREVIEW).c_str ());
	}
}

void append_device_menu (HMENU menu, const backend_diskent &disk)
{
	diagnostics.clear ();
	menu_disk = plugins::select_disk (disk);
	if (!menu_disk)
		return;
	for (auto &p : packages)
		if (p.enabled && plugins::direct_package (p.info))
			diagnostics.push_back ({ &p, &p.info.handlers.front (), true });
	if (diagnostics.empty ())
		return;
	HMENU popup = CreatePopupMenu ();
	UINT id = IDM_DEVICE_BASE;
	for (auto &c : diagnostics)
		AppendMenuW (popup, MF_STRING, id++, widen (c.entry->name).c_str ());
	AppendMenuW (menu, MF_POPUP, (UINT_PTR) popup, res_str (IDS_DIAGNOSE).c_str ());
}

void open_diagnostic (int command)
{
	size_t i = command - IDM_DEVICE_BASE;
	if (modal_open () || active || !menu_disk || i >= diagnostics.size ())
		return;
	auto c = diagnostics[i];
	modal_scope hold;
	session s {};
	s.disk = std::move (menu_disk);
	s.item = c.item;
	s.tool = c.entry;
	s.title = c.entry->name + " - hd" + std::to_string (s.disk->number);
	s.generation = s.disk->generation;
	if (s.stale ())
		return;
	try
	{
		if (std::find (loaded.begin (), loaded.end (), c.item) == loaded.end ())
			loaded.push_back (c.item);
		s.pending = plugins::diagnose (*c.item, *c.entry, &s.job, s.disk, RP_DIAG_OPEN);
		dialog_box (IDD_INSPECT, g_main, inspect_proc, (LPARAM) &s);
	}
	catch (const std::exception &e)
	{
		msg_box (g_main, widen (e.what ()).c_str (), res_str (IDS_DIAGNOSE).c_str (), MB_ICONERROR);
	}
	active = nullptr;
	if (s.pending.valid ())
	{
		s.job.cancelled = true;
		s.pending.wait ();
	}
	if (std::exchange (exit_requested, false))
		PostMessageW (g_main, WM_CLOSE, 0, 0);
	else if (!plugins::current (*s.disk))
		set_status (IDS_DIAG_GONE);
}

/* Return the exit request to the outermost modal owner. */
static bool run_inspector (HWND owner, size_t index, const std::string &path)
{
	if (index >= choices.size () || active || g_extracting || menu_generation != plugins::generation ())
		return false;
	auto c = choices[index];
	modal_scope hold;
	session s {};
	s.item = c.item;
	s.path = path;
	s.title = c.item->info.name;
	if (c.entry->name != s.title)
		s.title += " - " + c.entry->name;
	s.generation = menu_generation;
	try
	{
		if (std::find (loaded.begin (), loaded.end (), c.item) == loaded.end ())
			loaded.push_back (c.item);
		s.pending = plugins::inspect (*c.item, *c.entry, &s.job, path, s.generation);
		dialog_box (IDD_INSPECT, owner, inspect_proc, (LPARAM) &s);
	}
	catch (const std::exception &e)
	{
		msg_box (g_main, widen (e.what ()).c_str (), res_str (IDS_INSPECT).c_str (), MB_ICONERROR);
	}
	active = nullptr;
	if (s.pending.valid ())
	{
		plugins::cancel (&s.job);
		s.pending.wait ();
	}
	bool exiting = exit_requested;
	exit_requested = false;
	return exiting;
}

void open_plugin (int command, const std::string &path)
{
	if (modal_open () || active || g_extracting || menu_generation != plugins::generation ())
		return;
	if (command < IDM_WEB_BASE)
	{
		if (run_inspector (g_main, command - IDM_INSPECT_BASE, path))
			PostMessageW (g_main, WM_CLOSE, 0, 0);
		return;
	}
	if (command == IDM_SHELL_PREVIEW)
	{
		if (!shell_enabled || g_cmdline.no_plugins || !plugins::preview_source (path) || !plugins::preview_allowed ())
			return;
		modal_scope hold;
		plugins::show_shell (active, path, menu_generation, exit_requested);
		active = nullptr;
		if (std::exchange (exit_requested, false))
			PostMessageW (g_main, WM_CLOSE, 0, 0);
		return;
	}
	size_t index = command - IDM_WEB_BASE;
	if (index >= viewers.size () || !plugins::bitmap_source (path) || g_cmdline.no_plugins)
		return;
	auto c = viewers[index];
	bool bitmap = c.entry->kind == RP_VIEWER;
	if (!bitmap && (!plugins::preview_source (path) || !plugins::web_available ()))
		return;
	modal_scope hold;
	auto title = res_str (IDS_OPEN_WITH);
	if (msg_box (g_main, res_str (bitmap ? IDS_BITMAP_TRUST : IDS_WEB_TRUST).c_str (), title.c_str (),
		MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES || menu_generation != plugins::generation ())
		return;
	try
	{
		if (std::find (loaded.begin (), loaded.end (), c.item) == loaded.end ())
			loaded.push_back (c.item);
		(bitmap ? plugins::show_bitmap : plugins::show_web) (active, *c.item, *c.entry, path, menu_generation);
	}
	catch (const std::exception &e)
	{
		msg_box (g_main, widen (e.what ()).c_str (), title.c_str (), MB_ICONERROR);
	}
	active = nullptr;
	if (std::exchange (exit_requested, false))
		PostMessageW (g_main, WM_CLOSE, 0, 0);
}

bool inspectors_enabled ()
{
	return std::any_of (packages.begin (), packages.end (), [] (const plugins::package &p)
	{
		return p.enabled && (p.info.capabilities & RP_CAP_INSPECTOR);
	});
}

bool inspect_property (HWND owner, const std::string &path, UINT64 source)
{
	if (source != plugins::generation () || active)
		return false;
	HMENU menu = handler_menu (path.substr (path.rfind ('/') + 1), RP_INSPECTOR, choices);
	if (!menu)
		return false;
	RECT rc;
	GetWindowRect (GetDlgItem (owner, IDC_PROPS_INSPECT), &rc);
	int cmd = track_popup_menu (menu, TPM_RETURNCMD, rc.left, rc.bottom, owner);
	DestroyMenu (menu);
	return cmd >= IDM_INSPECT_BASE && source == plugins::generation ()
		&& run_inspector (owner, cmd - IDM_INSPECT_BASE, path);
}
} // namespace mainwnd
