// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <rover_plugin.h>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace flashid
{
using bytes = std::span<const uint8_t>;

// Normalized standard Identify fields. No serial, device locator or command API.
struct identity
{
	bool sata;
	uint16_t vid, ssvid;
	std::string model, firmware;
};

struct candidate
{
	std::string family, name, evidence;
};

identity parse_identify (bool sata, bytes data);
std::vector<candidate> detect (const identity &info);

// The caller supplies the recorded layout. A candidate never selects a parser.
enum class layout
{
	smi, innogrit, phison, phison_banks, rtl1, rtl2, marvell, maxio, tenafe,
	ata_identify, smi_fid, smi_r1, smi_r5, rtl_sata, rtl_ext, sandforce, yeestor, jm
};

struct bank
{
	std::optional<unsigned> number;
	std::vector<uint8_t> id;
	size_t offset;
};

struct result
{
	std::string controller, evidence;
	std::vector<bank> banks;
};

struct nand
{
	std::string manufacturer, cell, technology, page, match;
};

const char *manufacturer (uint8_t code);
nand describe (bytes id);
result decode (layout format, bytes data);
rp_status report (const rp_report_api &api, rp_report out, const identity &info,
	layout format, bytes data) noexcept;
}
