// SPDX-License-Identifier: GPL-3.0-or-later
#include "pluginreport.h"
#include "pluginstream.h"
#include "filedlg.h"
#include "gui.h"
#include "resource.h"
#include "strconv.h"
#include <algorithm>

namespace plugins
{
namespace
{
using kind = record::kind;

std::wstring severity (uint32_t level)
{
	if (level == RP_WARN)
		return L"\u26A0 " + res_str (IDS_REPORT_WARN) + L"  ";
	if (level == RP_ERROR)
		return L"\u2716 " + res_str (IDS_REPORT_ERROR) + L"  ";
	return {};
}

std::wstring value_text (const cell &v)
{
	return severity (v.severity) + widen (display (v));
}

void column (HWND list, int index, const std::wstring &name, int width)
{
	LVCOLUMNW col {};
	col.mask = LVCF_TEXT | LVCF_WIDTH;
	col.pszText = const_cast<wchar_t *> (name.c_str ());
	col.cx = width;
	ListView_InsertColumn (list, index, &col);
}

void first (HWND list)
{
	ListView_SetItemState (list, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
	ListView_EnsureVisible (list, 0, FALSE);
}

/* Publish only a completely written file. Do not truncate an existing
   destination or remove a temporary file we didn't create. */
DWORD write_json (const std::wstring &file, const std::string &data)
{
	GUID id;
	wchar_t name[40];
	if (FAILED (CoCreateGuid (&id)) || !StringFromGUID2 (id, name, ARRAYSIZE (name)))
		return ERROR_GEN_FAILURE;
	auto tmp = file + L"." + name + L".tmp";
	HANDLE f = CreateFileW (tmp.c_str (), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
	if (f == INVALID_HANDLE_VALUE)
		return GetLastError ();
	DWORD count = 0, error = ERROR_SUCCESS;
	if (!WriteFile (f, data.data (), (DWORD) data.size (), &count, nullptr))
		error = GetLastError ();
	else if (count != data.size ())
		error = ERROR_WRITE_FAULT;
	if (!CloseHandle (f) && !error)
		error = GetLastError ();
	if (!error && !MoveFileExW (tmp.c_str (), file.c_str (), MOVEFILE_REPLACE_EXISTING))
		error = GetLastError ();
	if (error)
		DeleteFileW (tmp.c_str ());
	return error;
}
}

void report_view::show (HWND dialog, rp_report_impl report, const std::string &file, uint64_t generation)
{
	wnd = dialog;
	path = file;
	source = generation;
	size_t previous = current;
	if (!pages.empty ())
	{
		ListView_SetItemCount (list, 0);
		ListView_SetItemCount (groups, 0);
		ListView_DeleteColumn (groups, 0);
		pages.clear ();
		current = 0;
	}
	snapshot = std::move (report);
	groups = GetDlgItem (wnd, IDC_REPORT_GROUPS);
	list = GetDlgItem (wnd, IDC_REPORT_ROWS);
	for (HWND control : { groups, list })
		ListView_SetExtendedListViewStyle (control, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);

	/* The root is implicit. Keep direct fields together, even if child
	   groups or tables occur between them in the ordered stream. */
	size_t stack[17] = {};
	pages.push_back ({ nullptr, {} });
	for (auto &r : snapshot.records)
	{
		if (r.type == kind::group || r.type == kind::table)
		{
			if (r.type == kind::group)
				stack[r.depth + 1] = pages.size ();
			pages.push_back ({ &r, {} });
			continue;
		}
		auto &p = r.type == kind::row ? pages.back () : pages[stack[r.depth]];
		p.rows.push_back (&r);
		for (auto &v : r.values)
			p.severity = (std::max) (p.severity, v.severity);
	}
	if (pages.front ().rows.empty () && pages.size () > 1)
		pages.erase (pages.begin ());
	RECT rc;
	GetClientRect (groups, &rc);
	column (groups, 0, L"", rc.right - 4);
	ListView_SetItemCount (groups, (int) pages.size ());
	size_t index = previous < pages.size () ? previous : 0;
	while (index + 1 < pages.size () && pages[index].rows.empty ())
		++index;
	ListView_SetItemState (groups, (int) index, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
	ListView_EnsureVisible (groups, (int) index, FALSE);
	EnableWindow (GetDlgItem (wnd, IDC_REPORT_JSON), TRUE);
}

void report_view::select (size_t index)
{
	ListView_SetItemCount (list, 0);
	while (ListView_DeleteColumn (list, 0)) {}
	current = index;
	auto &p = pages[index];
	auto heading = p.heading;
	RECT rc;
	GetClientRect (list, &rc);
	int width = rc.right - GetSystemMetrics (SM_CXVSCROLL) - 4;
	if (heading && heading->type == kind::table)
	{
		int count = (int) heading->values.size ();
		for (int i = 0; i < count; ++i)
			column (list, i, widen (heading->values[i].data),
				(std::max) (width / count, dpi_scale (dpi_for_window (wnd), 106)));
	}
	else
	{
		column (list, 0, res_str (IDS_COL_NAME), width * 2 / 5);
		column (list, 1, res_str (IDS_REPORT_VALUE), width * 3 / 5);
	}
	base_columns ();
	ListView_SetItemCount (list, (int) p.rows.size ());
	if (!p.rows.empty ())
		first (list);
	update ();
}

void report_view::base_columns ()
{
	if (!snapshot.device)
		return;
	auto control = GetDlgItem (wnd, IDC_REPORT_BASE);
	auto heading = pages[current].heading;
	if (heading && heading->type == kind::table)
	{
		auto &names = heading->values;
		for (int i = 0; i + 1 < (int) names.size (); ++i)
			if (names[i].data == "Decimal" && names[i + 1].data == "Hex")
			{
				bool hex = IsDlgButtonChecked (wnd, IDC_REPORT_BASE) == BST_CHECKED;
				int width = dpi_scale (dpi_for_window (wnd), names.size () > 5 ? 138 : 320);
				ListView_SetColumnWidth (list, i, hex ? 0 : width);
				ListView_SetColumnWidth (list, i + 1, hex ? width : 0);
				ShowWindow (control, SW_SHOW);
				return;
			}
	}
	ShowWindow (control, SW_HIDE);
}

const record *report_view::selected () const
{
	int index = ListView_GetNextItem (list, -1, LVNI_SELECTED);
	auto &rows = pages[current].rows;
	return (size_t) index < rows.size () ? rows[index] : nullptr;
}

std::wstring report_view::label (int index, int col, bool group) const
{
	if (group)
	{
		if ((size_t) index >= pages.size ())
			return {};
		auto &p = pages[index];
		if (!p.heading)
			return severity (p.severity) + res_str (IDS_INSPECT);
		return std::wstring (2 * p.heading->depth, L' ') + severity (p.severity) + widen (p.heading->label);
	}
	auto &rows = pages[current].rows;
	if ((size_t) index >= rows.size ())
		return {};
	auto &r = *rows[index];
	if (r.type == kind::field)
	{
		if (!col)
			return widen (r.label);
		--col;
	}
	return (size_t) col < r.values.size () ? value_text (r.values[col]) : L"";
}

std::wstring report_view::line (const record &row) const
{
	std::wstring text = widen (row.label);
	for (auto &v : row.values)
	{
		if (row.type == kind::field || &v != &row.values.front ())
			text += L'\t';
		text += value_text (v);
	}
	return text;
}

void report_view::update ()
{
	auto row = selected ();
	bool link = row && snapshot.size != RP_UNKNOWN && source == generation ()
		&& std::any_of (row->values.begin (), row->values.end (),
			[] (const cell &v) { return v.type == RP_RANGE && v.length; });
	if (!snapshot.device)
		EnableWindow (GetDlgItem (wnd, IDC_REPORT_HEX), link);
	EnableWindow (GetDlgItem (wnd, IDC_REPORT_COPY), row != nullptr);
	auto heading = pages[current].heading;
	auto detail = row ? line (*row) : heading ? widen (heading->label) : std::wstring ();
	SetDlgItemTextW (wnd, IDC_PLUGIN_DETAIL, detail.c_str ());
}

void report_view::jump (int subitem)
{
	auto row = selected ();
	if (!row || source != generation () || snapshot.size == RP_UNKNOWN)
		return;
	for (size_t i = 0; i < row->values.size (); ++i)
	{
		auto &v = row->values[i];
		if (v.type != RP_RANGE || !v.length || (subitem >= 0 && row->type == kind::row && i != (size_t) subitem))
			continue;
		show_hex (path, {}, snapshot.size, wnd, { v.number, v.length, source });
		return;
	}
}

void report_view::save ()
{
	auto file = pick_report_file (wnd);
	if (file.empty () || source != generation ())
		return;
	DWORD error = write_json (file, snapshot.json ());
	if (error)
		msg_box (wnd, (res_str (IDS_REPORT_ERROR) + L" " + std::to_wstring (error)).c_str (),
			res_str (IDS_REPORT_JSON).c_str (), MB_ICONERROR);
}

bool report_view::command (UINT id)
{
	if (!wnd)
		return false;
	switch (id)
	{
	case IDC_REPORT_BASE:
		base_columns ();
		return true;
	case IDC_REPORT_COPY:
		if (auto row = selected ())
			clipboard_set_text (wnd, line (*row));
		return true;
	case IDC_REPORT_JSON:
		save ();
		return true;
	case IDC_REPORT_HEX:
		jump (-1);
		return true;
	}
	return false;
}

bool report_view::notify (NMHDR *hdr)
{
	if (!wnd || (hdr->hwndFrom != groups && hdr->hwndFrom != list))
		return false;
	bool group = hdr->hwndFrom == groups;
	if (hdr->code == LVN_GETDISPINFOW)
	{
		auto &item = ((NMLVDISPINFOW *) hdr)->item;
		if (item.mask & LVIF_TEXT)
			lstrcpynW (item.pszText, label (item.iItem, item.iSubItem, group).c_str (), item.cchTextMax);
		return true;
	}
	if (hdr->code == LVN_ITEMCHANGED)
	{
		auto &change = *(NMLISTVIEW *) hdr;
		if ((change.uNewState ^ change.uOldState) & LVIS_SELECTED)
		{
			if (!group)
				update ();
			else if ((change.uNewState & LVIS_SELECTED) && (size_t) change.iItem < pages.size ())
				select (change.iItem);
		}
		return true;
	}
	if (!group && hdr->code == NM_DBLCLK)
	{
		auto &click = *(NMITEMACTIVATE *) hdr;
		if (click.iItem >= 0)
			jump (click.iSubItem);
		return true;
	}
	return false;
}
} // namespace plugins
