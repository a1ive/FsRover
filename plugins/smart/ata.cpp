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

// CrystalDiskInfo 9.9.5 CheckDiskStatus uses the low word, except for
// the four-byte FF sentinel. Keep this independent from ATA thresholds.
const char *sector_warning (const ata_smart_attribute &a)
{
	switch (a.id)
	{
	case 0x05: return "HDD caution 05 (reallocated sectors)";
	case 0xc5: return "HDD caution C5 (pending sectors)";
	case 0xc6: return "HDD caution C6 (offline uncorrectable sectors)";
	default: return nullptr;
	}
}

void ssd_life (query &q, const ata_smart_values &values, std::string_view family,
	std::string_view model, std::string_view firmware)
{
	// The same ID can mean a raw percentage, a normalized value or
	// something unrelated. Only use a recognized layout and one source.
	const auto &attrs = values.vendor_attributes;
	constexpr uint8_t smi[] = { 1, 5, 9, 12, 0xa0, 0xa1, 0xa3, 0xa4, 0xa5, 0xa6,
		0xa7, 0xa8, 0xa9, 0xaf, 0xb0, 0xb1, 0xb2, 0xb5, 0xb6, 0xc0 };
	uint8_t key;
	const char *source;
	if (model == "Netac SSD 512GB" && firmware == "U0330A0"
		&& std::equal (std::begin (smi), std::end (smi), std::begin (attrs),
			[] (uint8_t id, const auto &a) { return id == a.id; }))
	{
		key = 0xa9;
		source = "Netac, Silicon Motion layout: A9 raw byte 0";
	}
	else if (family == "Samsung based SSDs" && model.starts_with ("Samsung SSD "))
	{
		key = 0xb1;
		source = "Samsung SSD: B1 normalized current";
	}
	else if (family == "Crucial/Micron Client SSDs")
	{
		key = 0xca;
		source = "Crucial/Micron client SSD: CA normalized current";
	}
	else
		return;

	const ata_smart_attribute *found = nullptr;
	for (const auto &a : attrs)
		if (a.id == key)
		{
			if (found)
				return;
			found = &a;
		}
	if (!found)
		return;
	unsigned life = key == 0xa9 ? found->raw[0] : found->current;
	if (life > 100)
		return;
	q.field ("Estimated life remaining (%)", cell (life, life <= 10 ? RP_WARN : RP_NORMAL));
	q.field ("Life estimate source", source);
}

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
	auto model = ascii (id.model), firmware = ascii (id.fw_rev);
	auto rpm = ata_get_rotation_rate (id);
	q.summary ("ATA", model, firmware, ascii (id.serial_no), sizes.capacity);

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
	bool caution[NUMBER_ATA_SMART_ATTRIBUTES] {};
	if (rpm > 1)
	{
		for (int i = 0; i < NUMBER_ATA_SMART_ATTRIBUTES; ++i)
		{
			const auto &a = values.vendor_attributes[i];
			auto label = sector_warning (a);
			if (!label || std::all_of (a.raw, a.raw + 4, [] (uint8_t b) { return b == 0xff; }))
				continue;
			unsigned count = a.raw[0] | (a.raw[1] << 8);
			if (count)
			{
				caution[i] = true;
				q.field (label, cell (count, RP_WARN));
			}
		}
	}
	else if (rpm == 1)
		ssd_life (q, values, match ? match->modelfamily : "", model, firmware);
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
		auto name = ata_get_smart_attr_name (a.id, defs, rpm);
		cell result = state == ATTRSTATE_FAILED_NOW ? cell ("Failed now", RP_ERROR)
			: state == ATTRSTATE_FAILED_PAST ? cell ("Failed before", RP_WARN)
			: caution[i] ? cell (state == ATTRSTATE_OK ? "Caution (threshold OK)" : "Caution (threshold unknown)", RP_WARN)
			: state == ATTRSTATE_OK ? cell ("OK") : cell ("Unknown");
		q.row ({ a.id, name, normalized ? cell (a.current) : cell (""),
			worst ? cell (a.worst) : cell (""),
			state >= ATTRSTATE_OK ? cell (threshold) : cell (""), result, decimal (a.raw),
			hex (a.raw), view (a.raw), ata_format_attr_raw_value (a, defs) });
	}
	q.end_table ();
}
}
