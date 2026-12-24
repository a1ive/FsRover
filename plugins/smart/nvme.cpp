// SPDX-License-Identifier: GPL-3.0-or-later
#include "health.h"
#include <algorithm>
#include <cstring>
#include <smartmon/nvme.h>

namespace health
{
namespace
{
// One data unit is 125 / 2^18 GiB. Round once to hundredths, preserving
// all 128 input bits even on targets without a native wide integer.
std::string gib (view units)
{
	std::array<uint8_t, 18> scaled {};
	unsigned carry = 1u << 17;
	for (size_t i = 0; i < scaled.size (); ++i)
	{
		if (i < units.size ())
			carry += units[i] * 12500u;
		scaled[i] = (uint8_t) carry;
		carry >>= 8;
	}
	for (size_t i = 0; i < 16; ++i)
		scaled[i] = (uint8_t) ((scaled[i + 2] >> 2) | (i < 15 ? scaled[i + 3] << 6 : 0));
	auto result = decimal (view (scaled).first (16));
	if (result.size () < 3)
		result.insert (0, 3 - result.size (), '0');
	return result.insert (result.size () - 2, ".");
}
}

void nvme (query &q)
{
	using namespace smartmon;
	auto id = q.read (command::controller, sizeof (nvme_id_ctrl));
	auto model = ascii (view (id).subspan (offsetof (nvme_id_ctrl, mn), 40));
	require (!model.empty () && (id[0] || id[1]));
	q.summary ("NVMe", model, ascii (view (id).subspan (64, 8)), ascii (view (id).subspan (4, 20)), 0);
	auto log = q.read (command::health_log, sizeof (nvme_smart_log));
	require (std::any_of (log.begin (), log.end (), [] (auto b) { return b != 0; })
		&& log[3] <= 100 && log[4] <= 100);
	q.group ("NVMe SMART / Health");
	q.field ("Scope", "Controller (all namespaces). Host capacity is for the selected disk.");
	q.field ("Critical Warning", cell (log[0], log[0] ? RP_ERROR : RP_NORMAL));
	const char *warnings[] = { "Available spare below threshold", "Temperature warning",
		"Reliability degraded", "Media read-only", "Volatile memory backup failed",
		"Persistent memory region read-only or unreliable" };
	for (unsigned i = 0; i < std::size (warnings); ++i)
		if (log[0] & (1u << i))
			q.field ("Warning", cell (warnings[i], RP_ERROR));
	auto word = [&] (size_t i) { return log[i] | (log[i + 1] << 8); };
	auto dword = [&] (size_t i) { return (uint32_t) word (i) | ((uint32_t) word (i + 2) << 16); };
	int kelvin = word (offsetof (nvme_smart_log, temperature));
	q.field ("Temperature (raw K)", kelvin);
	if (kelvin && kelvin != 65535)
		q.field ("Temperature (°C)", cell (to_string (kelvin - 273), (log[0] & 2) ? RP_WARN : RP_NORMAL));
	else
		q.field ("Temperature", "Unknown");
	q.field ("Available Spare (%)", cell (log[3], log[3] < log[4] ? RP_WARN : RP_NORMAL));
	q.field ("Available Spare Threshold (%)", log[4]);
	q.field ("Percentage Used", cell (log[5], log[5] >= 100 ? RP_WARN : RP_NORMAL));
	unsigned remaining = log[5] < 100 ? 100 - log[5] : 0;
	q.field ("Estimated life remaining (%)", cell (remaining, remaining <= 10 ? RP_WARN : RP_NORMAL));
	q.field ("Life estimate source", "NVMe: 100 minus Percentage Used, minimum 0");
	q.field ("Data unit", "1,000 × 512 bytes, rounded up");
	q.field ("Data read (GiB)", gib (view (log).subspan (offsetof (nvme_smart_log, data_units_read), 16)));
	q.field ("Data written (GiB)", gib (view (log).subspan (offsetof (nvme_smart_log, data_units_written), 16)));
	q.end_group ();
	q.group ("NVMe thermal management");
	q.field ("Warning temperature time (minutes)", dword (offsetof (nvme_smart_log, warning_temp_time)));
	q.field ("Critical temperature time (minutes)", dword (offsetof (nvme_smart_log, critical_comp_time)));
	for (size_t i = 0; i < 8; ++i)
	{
		int k = word (offsetof (nvme_smart_log, temp_sensor) + 2 * i);
		if (!k)
			continue;
		auto label = "Temperature sensor " + to_string (i + 1);
		q.field ((label + " (raw K)").c_str (), k);
		q.field ((label + " (°C)").c_str (), k == 65535 ? "Unknown" : to_string (k - 273));
	}
	q.field ("Thermal management 1 transitions", dword (offsetof (nvme_smart_log, thm_temp1_trans_count)));
	q.field ("Thermal management 2 transitions", dword (offsetof (nvme_smart_log, thm_temp2_trans_count)));
	q.field ("Thermal management 1 time (seconds)", dword (offsetof (nvme_smart_log, thm_temp1_total_time)));
	q.field ("Thermal management 2 time (seconds)", dword (offsetof (nvme_smart_log, thm_temp2_total_time)));
	q.end_group ();
	const char *names[] = { "Data Units Read", "Data Units Written", "Host Read Commands",
		"Host Write Commands", "Controller Busy Time (minutes)", "Power Cycles", "Power On Hours",
		"Unsafe Shutdowns", "Media and Data Integrity Errors", "Error Information Log Entries" };
	q.table ("NVMe counters", { "Counter", "Decimal", "Hex", "Bytes (LE)" });
	for (size_t i = 0; i < std::size (names); ++i)
	{
		auto raw = view (log).subspan (offsetof (nvme_smart_log, data_units_read) + 16 * i, 16);
		auto digits = decimal (raw);
		q.row ({ cell (names[i], i == 8 && digits != "0" ? RP_WARN : RP_NORMAL),
			digits, hex (raw), raw });
	}
	q.end_table ();
}
}
