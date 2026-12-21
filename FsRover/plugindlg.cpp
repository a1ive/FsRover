// SPDX-License-Identifier: GPL-3.0-or-later
#include "mainwnd.h"
#include "pluginhost.h"
#include "resource.h"
#include "strconv.h"
#include "pluginreport.h"
#include <algorithm>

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
bool exit_requested;

struct choice
{
	plugins::package *item;
	const plugins::handler *entry;
	bool match;
};
std::vector<choice> choices;

void update_manager (HWND wnd, int index)
{
	HWND list = GetDlgItem (wnd, IDC_PLUGIN_LIST);
	SendMessageW (list, LB_RESETCONTENT, 0, 0);
	for (auto &p : packages)
	{
		auto label = p.directory.substr (p.directory.rfind (L'\\') + 1) + L"    " + widen (p.info.id);
		label += L"    " + widen (p.info.version);
		if (!p.problem.empty ())
			label = L"!  " + label;
		else
			label = (p.enabled ? L"[+]  " : L"[-]  ") + label;
		SendMessageW (list, LB_ADDSTRING, 0, (LPARAM) label.c_str ());
	}
	bool available = !packages.empty ();
	std::wstring description = root;
	UINT action = IDS_PLUGIN_ENABLE;
	if (available)
	{
		auto &p = packages[index];
		SendMessageW (list, LB_SETCURSEL, index, 0);
		description = p.directory;
		if (!p.info.module.empty ())
			description += L"\\" + widen (p.info.module);
		description += L"\r\n";
		description += p.problem.empty () ? res_str (IDS_PLUGIN_TRUST) : widen (p.problem);
		action = p.enabled ? IDS_PLUGIN_DISABLE : IDS_PLUGIN_ENABLE;
		available = p.problem.empty ();
	}
	if (is_elevated ())
		description = res_str (IDS_PLUGIN_ADMIN) + L"\r\n" + description;
	SetDlgItemTextW (wnd, IDC_PLUGIN_DETAIL, description.c_str ());
	SetDlgItemTextW (wnd, IDC_PLUGIN_TOGGLE, res_str (action).c_str ());
	EnableWindow (GetDlgItem (wnd, IDC_PLUGIN_TOGGLE), available);
}

INT_PTR CALLBACK manager_proc (HWND wnd, UINT msg, WPARAM wp, LPARAM)
{
	if (msg == WM_INITDIALOG)
	{
		SetWindowTextW (wnd, res_str (IDS_PLUGINS).c_str ());
		SetDlgItemTextW (wnd, IDCANCEL, res_str (IDS_MAP_CLOSE).c_str ());
		update_manager (wnd, 0);
		return TRUE;
	}
	if (msg == WM_COMMAND)
	{
		int i = (int) SendDlgItemMessageW (wnd, IDC_PLUGIN_LIST, LB_GETCURSEL, 0, 0);
		if (LOWORD (wp) == IDCANCEL || LOWORD (wp) == IDOK)
			EndDialog (wnd, 0);
		else if (i >= 0 && (size_t) i < packages.size ())
		{
			if (LOWORD (wp) == IDC_PLUGIN_TOGGLE)
			{
				auto &p = packages[i];
				if (p.enabled)
					p.enabled = false;
				else if (p.problem.empty () && msg_box (wnd, (res_str (IDS_PLUGIN_TRUST) + L"\n\n" + p.directory
					+ L"\\" + widen (p.info.module)).c_str (), res_str (IDS_PLUGINS).c_str (),
					MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) == IDYES)
					plugins::enable (p, locale);
			}
			else if (HIWORD (wp) != LBN_SELCHANGE)
				return FALSE;
			update_manager (wnd, i);
		}
		return TRUE;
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

	void finish (HWND wnd)
	{
		auto r = pending.get ();
		if (!r.diagnostic.empty ())
		{
			item->enabled = false;
			item->problem = r.diagnostic;
		}
		if (generation != plugins::generation ())
			r.status = RP_E_GONE;
		if (r.status)
		{
			auto message = r.status == RP_E_UNSUPPORTED ? res_str (IDS_REPORT_UNSUPPORTED)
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
		SetWindowTextW (wnd, (res_str (IDS_INSPECT) + L" - " + widen (s->title)).c_str ());
		SetDlgItemTextW (wnd, IDCANCEL, res_str (IDS_BTN_CANCEL).c_str ());
		SetDlgItemTextW (wnd, IDC_REPORT_COPY, res_str (IDS_MAP_COPY).c_str ());
		SetDlgItemTextW (wnd, IDC_REPORT_JSON, res_str (IDS_REPORT_JSON).c_str ());
		SetDlgItemTextW (wnd, IDC_REPORT_HEX, res_str (IDS_MENU_HEX).c_str ());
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
		if (msg != WM_COMMAND && (exit_requested || s->generation != plugins::generation ()))
		{
			HWND popup = GetWindow (wnd, GW_ENABLEDPOPUP);
			if (popup && popup != wnd)
				PostMessageW (popup, WM_CLOSE, 0, 0);
		}
		return TRUE;
	}
	if (msg == WM_TIMER && !s->job.cancelled && (exit_requested || s->generation != plugins::generation ()))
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
	packages.clear ();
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

static HMENU inspector_menu (const std::string &name)
{
	choices.clear ();
	menu_generation = plugins::generation ();
	for (auto &p : packages)
		if (p.enabled)
			for (auto &h : p.info.handlers)
				if (h.kind == RP_INSPECTOR)
					choices.push_back ({ &p, &h, h.matches_name (name) });
	if (choices.empty ())
		return nullptr;
	std::sort (choices.begin (), choices.end (), [] (const choice &a, const choice &b)
	{
		if (a.match != b.match)
			return a.match;
		if (a.entry->priority != b.entry->priority)
			return a.entry->priority > b.entry->priority;
		return std::tie (a.item->info.id, a.entry->id) < std::tie (b.item->info.id, b.entry->id);
	});
	HMENU popup = CreatePopupMenu ();
	UINT id = IDM_INSPECT_BASE;
	for (auto &c : choices)
	{
		auto label = widen (c.entry->name + " (" + c.item->info.id + "/" + c.entry->id + ")");
		std::replace (label.begin (), label.end (), L'&', L'_');
		AppendMenuW (popup, MF_STRING, id++, label.c_str ());
	}
	return popup;
}

void append_inspectors (HMENU menu, const std::string &name)
{
	HMENU popup = inspector_menu (name);
	if (!popup)
		return;
	AppendMenuW (menu, MF_POPUP | (g_extracting ? MF_GRAYED : 0u), (UINT_PTR) popup,
		res_str (IDS_INSPECT).c_str ());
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

void show_inspector (size_t index, const std::string &path)
{
	if (!modal_open () && run_inspector (g_main, index, path))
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
	HMENU menu = inspector_menu (path.substr (path.rfind ('/') + 1));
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
