// SPDX-License-Identifier: MIT
// Metadata rules from ssd-flash-id 0.2.2. See LICENSE and README.rover.md.
#include "flashid.h"

namespace flashid
{
namespace
{
struct prefix
{
	const char *text, *name;
};

constexpr prefix smi[] = {
	{ "2260ROM:", "SM2260" }, { "2262ROM:", "SM2262" }, { "2262B0ROM:", "SM2262EN" },
	{ "2262B1ROM:", "SM2262EN" }, { "2262BCROM:", "SM2262EN" }, { "2263ROM:", "SM2263EN" },
	{ "2264ROM:", "SM2264" }, { "2264ABROM:", "SM2264" }, { "2265ABROM:", "SM2265" },
	{ "2265", "SM2265" }, { "2267ABROM:", "SM2267" }, { "2267", "SM2267" },
	{ "2268", "SM2268" }, { "2269", "SM2269" }, { "2270ROM:", "SM2270" },
	{ "2270", "SM2270" }, { "2508", "SM2508" }, { "8366", "SM8366" }
};
constexpr prefix rtl[] = {
	{ "REALTEK_RL6447", "RTS5762/63" }, { "REALTEK_RL6577", "RTS5765/66" },
	{ "REALTEK_RL6817", "RTS5772" }
};
constexpr prefix sata_smi[] = {
	{ "SM2246AA-", "SM2246EN/XT" }, { "SM2256AB-", "SM2256/S" }, { "SM2258AB-", "SM2258/XT" },
	{ "SM2259AB-", "SM2259/XT" }, { "SM2259AC-", "SM2259XT2" }
};
constexpr prefix sata_rtl[] = {
	{ "REALTEK_RL6468", "RTS5732" }, { "REALTEK_RL6531", "RTS5733" }, { "REALTEK_RL6643", "RTS5735" }
};
}

identity parse_identify (bool sata, bytes data)
{
	if (data.size () != (sata ? 512u : 4096u))
		throw rp_status (RP_E_CORRUPT);
	auto name = [sata] (bytes part) {
		std::string s;
		for (size_t i = 0; i < part.size (); ++i)
		{
			auto c = part[sata ? (i ^ 1) : i];
			s += c >= 32 && c <= 126 ? (char) c : ' ';
		}
		s.erase (0, s.find_first_not_of (' '));
		s.erase (s.find_last_not_of (' ') + 1);
		return s;
	};
	if (sata)
		return { true, 0, 0, name (data.subspan (54, 40)), name (data.subspan (46, 8)) };
	return { false, (uint16_t) (data[0] | data[1] << 8), (uint16_t) (data[2] | data[3] << 8),
		name (data.subspan (24, 40)), name (data.subspan (64, 8)) };
}

std::vector<candidate> detect (const identity &info)
{
	std::vector<candidate> found;
	auto add = [&] (const char *family, const char *name, std::string evidence) {
		for (auto &item : found)
			if (item.family == family)
			{
				item.evidence += ", " + evidence;
				return;
			}
		found.push_back ({ family, name, evidence });
	};
	auto firmware = [&] (const char *family, std::span<const prefix> rules) {
		for (auto &rule : rules)
			if (info.firmware.starts_with (rule.text))
			{
				add (family, rule.name, std::string ("firmware prefix ") + rule.text);
				break;
			}
	};
	if (info.sata)
	{
		firmware ("smi", sata_smi);
		firmware ("rtl", sata_rtl);
		return found;
	}

	auto vendor = [&] (uint16_t code, const char *family, const char *name) {
		if (info.vid == code)
			add (family, name, "VID");
		if (info.ssvid == code)
			add (family, name, "SSVID");
	};
	firmware ("rtl", rtl);
	vendor (0x10ec, "rtl", "Realtek (by VID)");
	firmware ("smi", smi);
	for (auto text : { "SM22", "SM25", "SM83" })
		if (info.model.find (text) != std::string::npos)
			add ("smi", "SMI (by model)", std::string ("model contains ") + text);
	vendor (0x2646, "smi", "SMI (by VID)");
	if (info.model == "Merak Nvme Ssd Controller")
		add ("tenafe", "Merak", "exact model");
	vendor (0x1987, "phison", "Phison (by VID)");
	vendor (0x1e4b, "maxio", "Maxio (by VID)");
	vendor (0x1dbe, "innogrit", "Innogrit (by VID)");
	return found;
}
}
