// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "../common/plugin/report.h"
#include <windows.h>
#include <commctrl.h>

namespace plugins
{
/* Both lists are virtual. Page and row references point into one immutable
   report owned by the dialog until all nested viewers have returned. */
class report_view
{
	struct page
	{
		const record *heading;
		std::vector<const record *> rows;
		uint32_t severity = RP_NORMAL;
	};

	HWND wnd = nullptr, groups = nullptr, list = nullptr;
	rp_report_impl snapshot;
	std::vector<page> pages;
	size_t current = 0;
	std::string path;
	uint64_t source = 0;

	void select (size_t index);
	void update ();
	void base_columns ();
	void jump (int subitem);
	void save ();
	const record *selected () const;
	std::wstring line (const record &row) const;
	std::wstring label (int index, int column, bool group) const;

public:
	void show (HWND dialog, rp_report_impl report, const std::string &file, uint64_t generation);
	bool visible () const { return wnd != nullptr; }
	bool notify (NMHDR *hdr);
	bool command (UINT id);
};
}
