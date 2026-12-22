// SPDX-License-Identifier: GPL-3.0-or-later
#include "flashid.h"
#include "../../../common/plugin/report.h"
#include <algorithm>
#include <array>
#include <charconv>
#include <cstdlib>
#include <iostream>
#include <string_view>

#define CHECK(x) do { if (!(x)) { std::cerr << "FAIL line " << __LINE__ << ": " #x "\n"; std::exit (1); } } while (0)

namespace
{
using namespace flashid;

void test ()
{
	const identity info { false, 0x10ec, 0x1dbe, "Example SM2267", "2267ABROM:" };
	auto hints = detect (info);
	CHECK (hints.size () == 3 && hints[0].family == "rtl" && hints[1].name == "SM2267");
	CHECK (hints[1].evidence.find ("2267ABROM:") != std::string::npos && hints[2].family == "innogrit");
	CHECK (detect ({ false, 0, 0, "", "2262B2ROM:" }).empty ());
	CHECK (detect ({ true, 0x10ec, 0, "", "SM2259AC-X" }).front ().name == "SM2259XT2");

	std::array<uint8_t, 4096> page {};
	page[0x62e] = 0x36;
	page[0x62f] = 0x52;
	const uint8_t micron[] = { 0x2c, 0xc3, 8, 0x32, 0xea, 0x30 };
	std::copy_n (micron, 6, &page[0x24e]);
	std::fill_n (&page[0x254], 6, uint8_t { 255 });
	page[0x24e + 63 * 6] = 0x77;
	rp_report_impl out;
	out.device = true;
	CHECK (!report (plugins::reports, &out, info, layout::innogrit, page) && !out.finish ());
	auto &last = out.records.back ().values;
	CHECK (last[0].number == 63 && last[1].type == RP_BYTES && last[1].data.size () == 6);
	CHECK (last[2].data == "Unknown");
	auto &first = out.records[out.records.size () - 2].values;
	CHECK (first[4].data == "176L(B47R)" && first[3].data == "TLC");
	CHECK (plugins::display (first[1]) == "2CC30832EA30");
	auto used = 16 * 1024 * 1024 - out.remaining;
	out = {};
	out.remaining = used - 1;
	CHECK (report (plugins::reports, &out, info, layout::innogrit, page) == RP_E_LIMIT);
	CHECK (out.finish () == RP_E_LIMIT);

	out = {};
	auto short_api = plugins::reports;
	--short_api.struct_size;
	CHECK (report (short_api, &out, info, layout::innogrit, page) == RP_E_ABI);
	CHECK (report (plugins::reports, &out, info, layout::ata_identify, page) == RP_E_INVALID);
	CHECK (report (plugins::reports, &out, info, layout::innogrit, bytes (page).first (4095)) == RP_E_CORRUPT);
	page[0x62e] = 0;
	CHECK (report (plugins::reports, &out, info, layout::innogrit, page) == RP_E_CORRUPT);
	CHECK (report (plugins::reports, &out, info, layout::phison, page) == RP_E_CORRUPT);
	CHECK (out.records.empty ());
	std::cout << "PASS metadata, 6-byte banks, report ownership, budget, truncation and layout rejection\n";
}

unsigned hex (std::string_view s)
{
	unsigned x = 0;
	auto end = s.data () + s.size ();
	auto parsed = std::from_chars (s.data (), end, x, 16);
	CHECK (parsed.ec == std::errc () && parsed.ptr == end);
	return x;
}

void run (std::string_view line)
{
	auto field = [&] {
		auto pos = line.find ('\t');
		CHECK (pos != line.npos);
		auto s = line.substr (0, pos);
		line.remove_prefix (pos + 1);
		return s;
	};
	auto kind = field ();
	identity info {};
	bool identify = kind == "id_ata" || kind == "id_nvme";
	if (kind != "db" && !identify)
	{
		info.vid = (uint16_t) hex (field ());
		info.ssvid = (uint16_t) hex (field ());
		info.model = field ();
		info.firmware = field ();
	}
	CHECK (line.size () % 2 == 0 && line.size () <= 2 * 36865);
	std::vector<uint8_t> data;
	for (size_t i = 0; i < line.size (); i += 2)
		data.push_back ((uint8_t) hex (line.substr (i, 2)));
	if (identify)
	{
		try
		{
			auto id = parse_identify (kind == "id_ata", data);
			std::cout << id.vid << '\t' << id.ssvid << '\t' << id.model << '\t' << id.firmware << '\n';
		}
		catch (rp_status error) { std::cout << error << '\n'; }
		return;
	}
	if (kind == "db")
	{
		auto n = describe (data);
		std::cout << n.manufacturer << '\t' << n.cell << '\t' << n.technology << '\t' << n.page << '\n';
		return;
	}
	static constexpr std::string_view names[] = {
		"smi", "innogrit", "phison", "phison_banks", "rtl1", "rtl2", "marvell", "maxio", "tenafe",
		"ata_identify", "smi_fid", "smi_r1", "smi_r5", "rtl_sata", "rtl_ext", "sandforce", "yeestor", "jm"
	};
	static_assert (std::size (names) == (size_t) layout::jm + 1);
	auto pos = std::find (std::begin (names), std::end (names), kind);
	CHECK (pos != std::end (names));
	auto format = (layout) (pos - names);
	info.sata = format >= layout::ata_identify;
	rp_report_impl out;
	out.device = true;
	auto status = report (plugins::reports, &out, info, format, data);
	if (status)
	{
		CHECK (out.records.empty ());
		std::cout << status << '\n';
	}
	else
	{
		CHECK (!out.finish ());
		std::cout << out.json ();
	}
}
}

int main (int argc, char **argv)
{
	if (argc == 1)
		test ();
	else
	{
		CHECK (argc == 2 && std::string_view (argv[1]) == "--stdin");
		std::string line;
		while (std::getline (std::cin, line))
			run (line);
	}
	return 0;
}
