// SPDX-License-Identifier: GPL-3.0-or-later
#include "health.h"
#include <algorithm>
#include <cstring>
#include <smartmon/nvme.h>

namespace health
{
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
	int kelvin = log[1] | (log[2] << 8);
	if (kelvin && kelvin != 65535)
		q.field ("Temperature (°C)", cell (to_string (kelvin - 273), (log[0] & 2) ? RP_WARN : RP_NORMAL));
	else
		q.field ("Temperature", "Unknown");
	q.field ("Available Spare (%)", cell (log[3], log[3] < log[4] ? RP_WARN : RP_NORMAL));
	q.field ("Available Spare Threshold (%)", log[4]);
	q.field ("Percentage Used", cell (log[5], log[5] >= 100 ? RP_WARN : RP_NORMAL));
	q.field ("Data unit", "1,000 × 512 bytes, rounded up");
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
