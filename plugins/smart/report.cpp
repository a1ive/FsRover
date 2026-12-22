// SPDX-License-Identifier: GPL-3.0-or-later
#include "health.h"
#include <algorithm>

namespace health
{
rp_value cell::value () const
{
	rp_value v {};
	v.struct_size = sizeof (v);
	v.abi_version = RP_ABI_1_0;
	v.type = type;
	v.severity = severity;
	if (type == RP_TEXT)
		v.as.text = text.c_str ();
	else if (type == RP_BYTES)
		v.as.bytes = { reinterpret_cast<const uint8_t *> (text.data ()), (uint32_t) text.size () };
	else
		v.as.u64 = number;
	return v;
}

void query::checkpoint () const
{
	require (!host.jobs->cancelled (job), RP_E_CANCELLED);
}

bytes query::read (command op, size_t minimum, size_t maximum)
{
	checkpoint ();
	auto data = device.read (op);
	checkpoint ();
	require (data.size () >= minimum, RP_E_IO);
	require (data.size () <= (maximum ? maximum : minimum));
	return data;
}

void query::field (const char *label, const cell &v)
{
	auto item = v.value ();
	check (host.reports->field (report, label, &item));
}

void query::table (const char *name, std::initializer_list<const char *> columns)
{
	check (host.reports->begin_table (report, name, (uint32_t) columns.size (), columns.begin ()));
}

void query::row (std::initializer_list<cell> cells)
{
	std::array<rp_value, 16> values {};
	std::array<const rp_value *, 16> refs {};
	require (cells.size () <= refs.size (), RP_E_LIMIT);
	size_t i = 0;
	for (auto &item : cells)
	{
		values[i] = item.value ();
		refs[i] = &values[i];
		++i;
	}
	check (host.reports->row (report, (uint32_t) i, refs.data ()));
}

void query::summary (const char *protocol, const std::string &model, const std::string &firmware,
	const std::string &serial, uint64_t capacity)
{
	group ("Device");
	field ("Host bus", disk.bus);
	field ("Protocol", protocol);
	field ("Model", model.empty () ? "Unknown" : model);
	field ("Firmware", firmware.empty () ? "Unknown" : firmware);
	if (!serial.empty ())
		field ("Serial number", serial);
	if (capacity)
		field ("Capacity (bytes)", cell (capacity, RP_NORMAL, RP_SIZE));
	else if (disk.size != RP_UNKNOWN)
		field ("Host capacity (bytes)", cell (disk.size, RP_NORMAL, RP_SIZE));
	else
		field ("Capacity", "Unknown");
	end_group ();
}

const char *reason (rp_status status)
{
	switch (status)
	{
	case RP_E_UNSUPPORTED: return "Unsupported";
	case RP_E_DENIED: return "Access denied";
	case RP_E_CORRUPT: return "Invalid response";
	case RP_E_IO: return "Incomplete or failed read";
	default: throw status;
	}
}

std::string ascii (view raw)
{
	std::string text;
	for (auto c : raw)
	{
		if (!c)
			break;
		text += c >= 32 && c < 127 ? (char) c : '?';
	}
	text.erase (text.find_last_not_of (' ') + 1);
	return text;
}

std::string hex (view le)
{
	constexpr char digits[] = "0123456789ABCDEF";
	std::string s;
	for (auto it = le.rbegin (); it != le.rend (); ++it)
	{
		s += digits[*it >> 4];
		s += digits[*it & 15];
	}
	return s;
}

// Decimal digits, least significant first. Works on MSVC including x86.
std::string decimal (view le)
{
	std::string digits = "0";
	for (auto it = le.rbegin (); it != le.rend (); ++it)
	{
		unsigned carry = *it;
		for (auto &digit : digits)
		{
			carry += 256 * (digit - '0');
			digit = (char) ('0' + carry % 10);
			carry /= 10;
		}
		for (; carry; carry /= 10)
			digits += (char) ('0' + carry % 10);
	}
	std::reverse (digits.begin (), digits.end ());
	return digits;
}

void collect (const rp_host_api &host, const rp_device_info &disk, rp_job job, rp_report report, transport &device)
{
	query q { host, disk, job, report, device };
	std::string_view bus = disk.bus;
	if (bus == "ata" || bus == "sata")
		ata (q);
	else if (bus == "nvme")
		nvme (q);
	else if (bus == "sas" || bus == "scsi")
		scsi (q);
	else
		throw rp_status (RP_E_UNSUPPORTED);
	q.checkpoint ();
}
}
