// SPDX-License-Identifier: GPL-3.0-or-later
#include "health.h"
#include <cstring>
#include <algorithm>
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable: 4267 4996)
#endif
#include <smartmon/knowndrives.h>
#ifdef _MSC_VER
#pragma warning(pop)
#endif

namespace health
{
namespace
{
using namespace smartmon;

template<typename T>
rp_status sector (query &q, command op, T &out)
{
	try
	{
		auto raw = q.read (op, sizeof (T));
		require ((raw[0] || raw[1]) && !ata_checksum (raw.data ()));
		memcpy (&out, raw.data (), sizeof (T));
		return RP_OK;
	}
	catch (rp_status status)
	{
		reason (status); // Propagate cancellation, permission loss and lost identity.
		return status;
	}
}
}

void ata (query &q)
{
	using namespace smartmon;
	auto raw = q.read (command::identify, sizeof (ata_identify_device));
	ata_identify_device id;
	memcpy (&id, raw.data (), sizeof (id));
	require (id.general_config && !(id.general_config & 0x8000)
		&& (id.signature != 0xa5 || !ata_checksum (&id)));
	ata_byteswap_id_strings_inplace (id);
	require (ata_is_smart_supported (id) != 0 && ata_is_smart_enabled (id) != 0, RP_E_UNSUPPORTED);
	ata_size_info sizes {};
	ata_get_size_info (id, sizes);
	ata_vendor_attr_defs defs;
	firmwarebug_defs bugs;
	std::string version;
	auto match = lookup_drive_apply_presets (&id, defs, bugs, version);
	q.summary ("ATA", ascii (id.model), ascii (id.fw_rev), ascii (id.serial_no), sizes.capacity);

	rp_status status = RP_OK;
	bool failed = false;
	try
	{
		auto regs = q.read (command::status, 2);
		failed = regs[0] == 0xf4 && regs[1] == 0x2c;
		require (failed || (regs[0] == 0x4f && regs[1] == 0xc2));
	}
	catch (rp_status e) { reason (e); status = e; }

	ata_smart_values values {};
	ata_smart_thresholds_pvt thresholds {};
	auto data = sector (q, command::attributes, values);
	if (!data && !std::any_of (std::begin (values.vendor_attributes), std::end (values.vendor_attributes),
		[] (auto &a) { return a.id != 0; }))
		data = RP_E_CORRUPT;
	if (status && data)
		throw data == RP_E_UNSUPPORTED ? status : data;

	q.group ("SMART");
	q.field ("Drive status", status ? cell (reason (status), RP_WARN)
		: failed ? cell ("FAILED", RP_ERROR) : cell ("Passed"));
	q.field ("Drive database", version);
	q.field ("Model family", match ? match->modelfamily : "Unknown (default attributes)");
	if (data)
	{
		q.field ("Attributes", cell (reason (data), RP_WARN));
		q.end_group ();
		return;
	}
	auto missing = sector (q, command::thresholds, thresholds);
	if (missing)
		q.field ("Thresholds", cell (reason (missing), RP_WARN));
	auto temp = ata_return_temperature_value (&values, defs);
	if (temp && temp != 255)
		q.field ("Temperature (°C)", temp);
	q.field ("Raw values", "Six little-endian bytes. Decoded values follow the drive database.");
	q.end_group ();

	q.table ("ATA attributes", { "ID", "Name", "Current", "Worst", "Threshold", "State",
		"Decimal", "Hex", "Bytes (LE)", "Decoded" });
	for (int i = 0; i < NUMBER_ATA_SMART_ATTRIBUTES; ++i)
	{
		auto &a = values.vendor_attributes[i];
		if (!a.id)
			continue;
		uint8_t threshold = 0;
		auto state = ata_get_attr_state (a, i, thresholds.thres_entries, defs, &threshold);
		bool normalized = state != ATTRSTATE_NO_NORMVAL;
		bool worst = normalized && !(defs[a.id].flags & ATTRFLAG_NO_WORSTVAL);
		auto name = ata_get_smart_attr_name (a.id, defs, ata_get_rotation_rate (id));
		cell result = state == ATTRSTATE_FAILED_NOW ? cell ("Failed now", RP_ERROR)
			: state == ATTRSTATE_FAILED_PAST ? cell ("Failed before", RP_WARN)
			: state == ATTRSTATE_OK ? cell ("OK") : cell ("Unknown");
		q.row ({ a.id, name, normalized ? cell (a.current) : cell (""),
			worst ? cell (a.worst) : cell (""),
			state >= ATTRSTATE_OK ? cell (threshold) : cell (""), result, decimal (a.raw),
			hex (a.raw), view (a.raw), ata_format_attr_raw_value (a, defs) });
	}
	q.end_table ();
}
}
