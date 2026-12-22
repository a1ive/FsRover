// SPDX-License-Identifier: GPL-3.0-or-later
#include "flashid.h"
#include <algorithm>
#include <iterator>

namespace flashid
{
namespace
{
void check (rp_status status)
{
	if (status)
		throw status;
}

rp_value value (uint32_t type)
{
	rp_value v {};
	v.struct_size = sizeof (v);
	v.abi_version = RP_ABI_1_0;
	v.type = type;
	return v;
}

rp_value text (const std::string &s)
{
	auto v = value (RP_TEXT);
	v.as.text = s.empty () ? "Unknown" : s.c_str ();
	return v;
}

rp_value number (uint64_t n)
{
	auto v = value (RP_U64);
	v.as.u64 = n;
	return v;
}
}

rp_status report (const rp_report_api &api, rp_report out, const identity &info,
	layout format, bytes data) noexcept
try
{
	if (api.struct_size < RP_END (rp_report_api, end_table) || (api.abi_version >> 16) != 1
		|| !api.begin_group || !api.field || !api.end_group || !api.begin_table || !api.row || !api.end_table)
		return RP_E_ABI;
	// The two sets of layouts are contiguous. Never reinterpret a page on failure.
	if (info.sata != (format >= layout::ata_identify))
		return RP_E_INVALID;
	auto valid = [] (const std::string &s) {
		return s.size () <= 64 && std::all_of (s.begin (), s.end (), [] (unsigned char c) {
			return c >= 32 && c < 127;
		});
	};
	if (!valid (info.model) || !valid (info.firmware))
		return RP_E_INVALID;
	auto page = decode (format, data);
	if (page.banks.empty ())
		return RP_E_UNSUPPORTED;
	auto hints = detect (info);
	auto field = [&] (const char *name, rp_value v) { check (api.field (out, name, &v)); };
	check (api.begin_group (out, "SSD Flash ID"));
	field ("Model", text (info.model));
	field ("Firmware", text (info.firmware));
	field ("Controller", text (page.controller));
	field ("Identification basis", text (page.evidence));
	field ("Metadata candidates", number (hints.size ()));
	for (auto &item : hints)
	{
		field ("Candidate", text (item.name));
		field ("Evidence", text (item.evidence));
	}
	const std::string absent = "Not provided";
	field ("Valid banks", page.banks.front ().number ? number (page.banks.size ()) : text (absent));
	field ("ID records", number (page.banks.size ()));
	field ("NAND database", text ("ssd-flash-id 0.2.2 (418812745c14)"));
	check (api.end_group (out));

	const char *columns[] = { "Bank", "Raw ID", "Manufacturer (DB)", "Cell (rule)", "Technology",
		"Page (rule)", "Technology basis", "Capture offset (bytes)" };
	check (api.begin_table (out, "NAND IDs", std::size (columns), columns));
	for (auto &b : page.banks)
	{
		auto n = describe (b.id);
		auto raw = value (RP_BYTES);
		raw.as.bytes = { b.id.data (), (uint32_t) b.id.size () };
		rp_value cells[] = { b.number ? number (*b.number) : text (absent), raw,
			text (n.manufacturer), text (n.cell), text (n.technology), text (n.page),
			text (n.match), number (b.offset) };
		const rp_value *refs[std::size (columns)];
		static_assert (std::size (refs) == std::size (cells));
		for (size_t i = 0; i < std::size (cells); ++i)
			refs[i] = &cells[i];
		check (api.row (out, std::size (refs), refs));
	}
	check (api.end_table (out));
	return RP_OK;
}
catch (rp_status status) { return status; }
catch (const std::bad_alloc &) { return RP_E_NOMEM; }
catch (...) { return RP_E_INTERNAL; }
}
