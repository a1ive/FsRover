// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "../../sdk/rover_plugin.h"
#include <string>
#include <vector>

namespace plugins
{
/* Owned snapshot. Never keep a pointer from the plugin's call frame. */
struct cell
{
	uint32_t type = RP_TEXT, severity = RP_NORMAL;
	std::string data;
	uint64_t number = 0, length = 0;
	int64_t integer = 0;
	double real = 0;
};

struct record
{
	enum class kind { group, field, table, row };
	kind type;
	unsigned depth;
	std::string label;
	std::vector<cell> values;
};

std::string display (const cell &value);
extern const rp_report_api reports;
/* Odd tokens resolve only inside the issuing DeviceTool call. */
inline thread_local rp_report report_token, report_target;
}

struct rp_report_impl
{
	std::vector<plugins::record> records;
	uint64_t size = RP_UNKNOWN;
	bool device = false;
	rp_status error = RP_OK;
	unsigned depth = 0, columns = 0;
	size_t remaining = 16 * 1024 * 1024, count = 0;

	rp_status finish () const;
	std::string json () const;
};
