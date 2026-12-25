// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "../../sdk/rover_plugin.h"
#include <string>
#include <string_view>
#include <vector>

namespace plugins
{
struct signature
{
	size_t offset;
	std::string bytes;
};

struct handler
{
	std::string id, name;
	uint32_t kind = 0;
	int priority = 0;
	std::vector<std::string> extensions, buses;
	std::vector<signature> signatures;
	bool matches_bus (std::string_view bus) const;
	bool matches_name (std::string name) const;
	bool matches_prefix (const std::string &prefix) const;
};

struct manifest
{
	std::string id, name, version, module, target;
	std::vector<handler> handlers;
	uint64_t capabilities = 0;
	uint32_t minimum = RP_ABI_1_0;
};

manifest parse_manifest (const std::string &utf8);
}
