// SPDX-License-Identifier: MIT
// Offline layouts from ssd-flash-id 0.2.2 src/controllers. See ../LICENSE.
#include "../flashid.h"
#include <algorithm>
#include <iterator>
#include <string_view>

namespace flashid
{
namespace
{
void require (bool ok)
{
	if (!ok)
		throw rp_status (RP_E_CORRUPT);
}

std::string_view text (bytes data)
{
	return { reinterpret_cast<const char *> (data.data ()), data.size () };
}

std::string label (bytes data, uint8_t low = 32, uint8_t high = 126)
{
	size_t n = 0;
	while (n < data.size () && data[n] >= low && data[n] <= high)
		++n;
	auto value = text (data).substr (0, n);
	while (value.starts_with (' '))
		value.remove_prefix (1);
	while (value.ends_with (' '))
		value.remove_suffix (1);
	return std::string (value);
}

void append (result &out, std::optional<unsigned> slot, bytes id, size_t offset)
{
	if (std::all_of (id.begin (), id.end (), [] (auto b) { return b == 0; })
		|| std::all_of (id.begin (), id.end (), [] (auto b) { return b == 0xff; }))
		return;
	out.banks.push_back ({ slot, { id.begin (), id.end () }, offset });
}

// All parameters come from the selected layout, never from a candidate or
// an unchecked device count. For multi-page captures stride is the page size.
void table (result &out, bytes data, size_t start, unsigned slots, size_t width = 8,
	size_t stride = 8, bool known_only = false)
{
	require (slots <= 64 && width >= 6 && width <= 8 && stride >= width
		&& start <= data.size () && slots <= (data.size () - start) / stride);
	for (unsigned i = 0; i < slots; ++i)
	{
		auto id = data.subspan (start + i * stride, width);
		if (!known_only || manufacturer (id[0]))
			append (out, i, id, start + i * stride);
	}
}

result innogrit (bytes data)
{
	require (data.size () == 4096);
	auto did = data[0x62e] | (data[0x62f] << 8);
	bool early = did == 0x5208 || did == 0x5216;
	require (early || did == 0x5220 || did == 0x5236 || did == 0x5266);
	std::string name = "IG";
	for (int shift = 12; shift >= 0; shift -= 4)
		name += "0123456789ABCDEF"[(did >> shift) & 15];
	result out { name, "Innogrit DID at 0x62E", {} };
	table (out, data, early ? 0x548 : 0x24e, early ? 32 : 64, 6, 6);
	return out;
}

result phison (bytes data, bool separate)
{
	require (data.size () == (separate ? 4096u + 8 * 512 : 4096u));
	auto page = data.first (4096);
	auto info = text (page);
	require (info.find ("PhIsOnNo") != info.npos);
	result out { "Phison", "PhIsOnNo signature", {} };
	for (auto prefix : { "PS50", "PS31" })
	{
		auto pos = info.find (prefix);
		if (pos != info.npos)
		{
			auto name = label (page.subspan (pos, std::min<size_t> (16, page.size () - pos)), 33);
			require (name.size () >= 6);
			out.controller = name;
			break;
		}
	}
	if (separate)
	{
		out.evidence += ", eight recorded bank pages";
		table (out, data, 4096, 8, 8, 512);
	}
	else
	{
		// These are candidate offsets, not physical bank numbers.
		out.evidence += ", inferred ID positions starting at 0x70";
		for (unsigned i = 0; i < 7; ++i)
		{
			auto id = page.subspan (0x70 + 8 * i, 8);
			if (manufacturer (id[0]))
				append (out, std::nullopt, id, 0x70 + 8 * i);
		}
	}
	return out;
}

result maxio (bytes data)
{
	require (data.size () == 4096 + 64 * 512);
	auto header = text (data.first (4096));
	result out { {}, "Maxio model signature, channel * 8 + CE", {} };
	for (auto model : { ",MAP1602", ",MAP1601", ",MAP1202", ",MAP1201", ",MAP1003", ",MAP1002", ",MAP1001" })
		if (header.find (model) != header.npos)
		{
			require (out.controller.empty ());
			out.controller = model + 1;
		}
	require (!out.controller.empty ());
	table (out, data, 4096, 64, 8, 512);
	return out;
}

result jm (bytes data)
{
	require (data.size () >= 4096);
	auto header = text (data.first (4096));
	bool a = header.find (",MA1102") != header.npos || header.find (",DM1102") != header.npos;
	bool b = header.find (",MK8215") != header.npos || header.find (",DM9343") != header.npos;
	require (a != b);
	auto entries = data.subspan (a ? 0x474 : 0x450, 32);
	auto nand_name = label (a ? data.subspan (0x894, 80) : data.subspan (0x568, 32), 32, 0x7a);
	result out { a ? "MAS1102" : "MAS0902", "JM firmware signature and lookup slot", {} };
	if (!nand_name.empty ())
		out.controller += " (" + nand_name + ")";
	auto pages = data.subspan (4096);
	for (unsigned i = 0; i < entries.size (); ++i)
		if (entries[i] != 0xff)
		{
			require (pages.size () >= 512);
			append (out, i, pages.first (7), data.size () - pages.size ());
			pages = pages.subspan (512);
		}
	require (pages.empty ());
	return out;
}
}

result decode (layout format, bytes data)
{
	result out;
	switch (format)
	{
	case layout::innogrit: return innogrit (data);
	case layout::phison: case layout::phison_banks:
		return phison (data, format == layout::phison_banks);
	case layout::maxio: return maxio (data);
	case layout::jm: return jm (data);
	case layout::smi:
	{
		require (data.size () == 2048);
		auto name = label (data.subspan (0x1f0, 64));
		require (name.size () >= 6 && (name.starts_with ("SM22") || name.starts_with ("SM25")
			|| name.starts_with ("SM83")) && name[4] >= '0' && name[4] <= '9'
			&& name[5] >= '0' && name[5] <= '9');
		out = { name, "SMI name at 0x1F0", {} };
		table (out, data, 0x30, 56);
		break;
	}
	case layout::marvell:
		require (data.size () == 512 + 1024);
		require (text (data).starts_with ("DM1160") || text (data).starts_with ("DM1140"));
		out = { label (data.first (64)), "Marvell firmware signature", {} };
		table (out, data, 512, 64);
		break;
	case layout::tenafe:
		require (data.size () == 4096);
		out = { "Tenafe TC2200/TC2201", "Recorded Tenafe layout", {} };
		table (out, data, 0x50, 32);
		break;
	case layout::rtl1: case layout::rtl2:
		require (data.size () == 512);
		out = { format == layout::rtl1 ? "RTS5762/63" : "RTS5765/66/72", "Recorded Realtek layout", {} };
		table (out, data, 0, 64, 8, 8, true);
		break;
	case layout::ata_identify:
		require (data.size () == 512);
		out = { "SATA (from ATA IDENTIFY)", "Recorded embedded layout at 0x127", {} };
		if (manufacturer (data[0x127]) && data[0x127] != 0x51)
			append (out, std::nullopt, data.subspan (0x127, 8), 0x127);
		break;
	case layout::smi_fid:
		require (data.size () == 512);
		out = { "SM2259/XT (SMART FID)", "Recorded SMI SATA FID layout", {} };
		append (out, std::nullopt, data.first (8), 0);
		break;
	case layout::smi_r1: case layout::smi_r5:
		require (data.size () == 512);
		out = { format == layout::smi_r1 ? "SM2259/XT (R1)" : "SM2259/XT (R5)", "Recorded SMI SATA layout", {} };
		table (out, data, 0, 16);
		break;
	case layout::rtl_sata: case layout::rtl_ext:
		require (data.size () == 512);
		out = { format == layout::rtl_sata ? "Realtek SATA" : "Realtek SATA (ext)", "Recorded SATA layout", {} };
		table (out, data, 0, 8);
		break;
	case layout::sandforce: case layout::yeestor:
		require (data.size () == 512);
		out = { format == layout::sandforce ? "SandForce" : "Yeestor/SiliconGo", "Recorded SATA layout", {} };
		table (out, data, 0, 16);
		if (format == layout::yeestor && !out.banks.empty ())
		{
			constexpr uint8_t known[] = { 0x2c, 0x89, 0xad, 0x45, 0xec, 0x98, 0xc8, 0x9b, 0x01 };
			require (std::find (std::begin (known), std::end (known), out.banks.front ().id[0]) != std::end (known));
		}
		break;
	default:
		throw rp_status (RP_E_UNSUPPORTED);
	}
	return out;
}
}
