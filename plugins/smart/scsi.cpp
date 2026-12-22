// SPDX-License-Identifier: GPL-3.0-or-later
#include "health.h"
#include <algorithm>
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable: 4267 4996)
#endif
#include <smartmon/scsicmds.h>
#ifdef _MSC_VER
#pragma warning(pop)
#endif

namespace health
{
uint8_t log_page (command op)
{
	switch (op)
	{
	case command::pages: return SUPPORTED_LPAGES;
	case command::exceptions: return IE_LPAGE;
	case command::temperatures: return TEMPERATURE_LPAGE;
	case command::read_errors: return READ_ERROR_COUNTER_LPAGE;
	case command::write_errors: return WRITE_ERROR_COUNTER_LPAGE;
	case command::verify_errors: return VERIFY_ERROR_COUNTER_LPAGE;
	default: throw rp_status (RP_E_UNSUPPORTED);
	}
}

namespace
{
uint64_t big (view data)
{
	uint64_t n = 0;
	for (auto b : data)
		n = (n << 8) | b;
	return n;
}

bytes page (query &q, command op)
{
	auto data = q.read (op, 4, 4096);
	require ((data[0] & 0x3f) == log_page (op) && !data[1]);
	size_t size = 4 + (data[2] << 8) + data[3];
	require (size <= data.size (), RP_E_IO);
	return { data.begin () + 4, data.begin () + size };
}

uint64_t capacity (query &q)
{
	auto data = q.read (command::capacity, 8);
	auto last = big (view (data).first (4));
	auto block = big (view (data).last (4));
	if (last == UINT32_MAX)
	{
		data = q.read (command::capacity16, 12, 32);
		last = big (view (data).first (8));
		block = big (view (data).subspan (8, 4));
	}
	require (block && last < UINT64_MAX / block);
	return (last + 1) * block;
}
}

void scsi (query &q)
{
	auto inquiry = q.read (command::inquiry, 36);
	require (inquiry[0] == 0, RP_E_UNSUPPORTED);
	require (inquiry[4] >= 31);
	auto model = ascii (view (inquiry).subspan (8, 8)) + " " + ascii (view (inquiry).subspan (16, 16));
	uint64_t size = 0;
	rp_status cap = RP_OK;
	try { size = capacity (q); }
	catch (rp_status e) { reason (e); cap = e; }
	q.summary ("SCSI", model, ascii (view (inquiry).subspan (32, 4)), {}, size);
	auto supported = page (q, command::pages);
	q.group ("SCSI health");
	if (cap)
		q.field ("READ CAPACITY", reason (cap));
	struct counter { std::string name; bytes raw; bool uncorrected; };
	std::vector<counter> counters;
	bool valid = false;
	rp_status failure = RP_E_UNSUPPORTED;
	struct log { command op; const char *name; };
	const log logs[] = { { command::exceptions, "Informational exceptions" },
		{ command::temperatures, "Temperature (°C)" }, { command::read_errors, "Read" },
		{ command::write_errors, "Write" }, { command::verify_errors, "Verify" } };
	for (auto [op, label] : logs)
	{
		if (std::find (supported.begin (), supported.end (), log_page (op)) == supported.end ())
		{
			q.field (label, "Page not supported");
			continue;
		}
		bytes data;
		try { data = page (q, op); }
		catch (rp_status e)
		{
			q.field (label, cell (reason (e), RP_WARN));
			failure = e;
			continue;
		}
		bool found = false;
		for (view rest = data; !rest.empty ();)
		{
			require (rest.size () >= 4 && rest[3] <= rest.size () - 4);
			auto code = big (rest.first (2));
			auto param = rest.subspan (4, rest[3]);
			rest = rest.subspan (4 + param.size ());
			if (op == command::exceptions && code == 0)
			{
				require (param.size () >= 2);
				bool warning = param[0] || param[1];
				q.field ("ASC / ASCQ", cell (param.first (2)));
				q.field (label, warning ? cell ("Reported", RP_ERROR) : cell ("None reported"));
				if (param.size () >= 3 && param[2] != 255)
					q.field ("IE temperature (°C)", param[2]);
				found = true;
			}
			else if (op == command::temperatures && code <= 1)
			{
				require (param.size () >= 2);
				if (param[1] != 255)
				{
					q.field (code ? "Reference temperature (°C)" : label, param[1]);
					found |= code == 0;
				}
			}
			else if (op >= command::read_errors && code <= 6)
			{
				require (!param.empty () && param.size () <= 8);
				const char *names[] = { "fast corrections", "delayed corrections", "retries",
					"corrected errors", "correction attempts", "bytes processed", "uncorrected errors" };
				counters.push_back ({ std::string (label) + " " + names[code],
					bytes (param.begin (), param.end ()), code == 6 });
				found |= code != 5;
			}
		}
		if (!found)
			q.field (label, "No usable parameter");
		valid |= found;
	}
	q.end_group ();
	require (valid, failure);
	if (!counters.empty ())
	{
		q.table ("SCSI error counters", { "Counter", "Decimal", "Hex", "Bytes (BE)" });
		for (auto &c : counters)
		{
			auto n = big (c.raw);
			bytes le (c.raw.rbegin (), c.raw.rend ());
			q.row ({ cell (c.name, n && c.uncorrected ? RP_WARN : RP_NORMAL),
				n, hex (le), view (c.raw) });
		}
		q.end_table ();
	}
}
}
