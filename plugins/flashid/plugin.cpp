// SPDX-License-Identifier: GPL-3.0-or-later
#define RP_BUILD_PLUGIN
#include "transport/identify.h"
#include <algorithm>

namespace
{
using namespace flashid;
#ifdef _WIN32
constexpr auto required = RP_ABI_1_0;
#else
constexpr auto required = RP_ABI_1_2;
#endif
const rp_host_api *host;

rp_status RP_CALL run (rp_module, const char *id, rp_job job, rp_device device, uint32_t action, rp_report out)
try
{
	if (!host)
		return RP_E_UNSUPPORTED;
	require (id && std::string_view (id) == "identify" && job && device && out
		&& (action == RP_DIAG_OPEN || action == RP_DIAG_REFRESH), RP_E_INVALID);
	auto info = [&] {
		require (!host->jobs->cancelled (job), RP_E_CANCELLED);
		rp_device_info d {};
		d.struct_size = sizeof (d);
		d.abi_version = required;
		check (host->devices->get_info (device, &d));
		require (d.struct_size >= RP_END (rp_device_info, physical_number) && d.struct_size <= sizeof (d)
			&& d.abi_version >= required && (d.abi_version >> 16) == 1 && d.kind == RP_DEVICE_PHYSICAL
			&& d.identity && *d.identity && d.bus, RP_E_UNSUPPORTED);
		return d;
	};
	auto disk = info ();
	std::string identity = disk.identity, bus = disk.bus;
	require (bus == "sata" || bus == "nvme", RP_E_UNSUPPORTED);
	drive source;
	source.open (disk);
	auto verify = [&] {
		auto now = info ();
		require (identity == now.identity && bus == now.bus && disk.physical_number == now.physical_number, RP_E_GONE);
		source.verify (now);
		require (!host->jobs->cancelled (job), RP_E_CANCELLED);
	};
	verify ();
	auto page = source.identify ();
	verify ();
	auto data = parse_identify (bus == "sata", page);
	require (!data.model.empty () && !data.firmware.empty (), RP_E_CORRUPT);
	if (!data.sata)
	{
		require (data.vid && data.vid != 0xffff, RP_E_CORRUPT);
		auto hints = detect (data);
		std::string detail = "No verified NAND ID in NVMe Identify Controller.";
		for (auto &hint : hints)
			detail += " Candidate: " + hint.name + " (" + hint.evidence + ").";
		host->jobs->error (job, detail.c_str ());
		return RP_E_UNSUPPORTED;
	}
	// Word 217 = non-rotating. Compare the unmodified printable ATA
	// fields before using the normalized strings as exact profile keys.
	require (page[434] == 1 && page[435] == 0 && !(page[1] & 0x80), RP_E_UNSUPPORTED);
	require (std::all_of (page.begin () + 46, page.begin () + 94,
		[] (uint8_t c) { return c >= 32 && c <= 126; }), RP_E_CORRUPT);
	if (page[510] == 0xa5)
	{
		uint8_t sum = 0;
		for (auto b : page)
			sum += b;
		require (!sum, RP_E_CORRUPT);
	}
	for (auto &p : approved ())
		if (data.model == p.model && data.firmware == p.firmware)
			return report (*host->reports, out, data, layout::ata_identify, page);
	host->jobs->error (job, "No verified NAND ID layout for this model and firmware.");
	return RP_E_UNSUPPORTED;
}
catch (rp_status status) { return status; }
catch (const std::bad_alloc &) { return RP_E_NOMEM; }
catch (...) { return RP_E_INTERNAL; }

const rp_device_tool_api tool { sizeof (tool), required, run };
const rp_handler entry { RP_END (rp_handler, device_tool), required, "identify", "SSD Flash ID",
	RP_DEVICE_TOOL, nullptr, nullptr, nullptr, &tool, nullptr };

rp_status RP_CALL handler (rp_module, uint32_t index, const rp_handler **out)
{
	if (index || !out)
		return RP_E_INVALID;
	*out = &entry;
	return RP_OK;
}

void RP_CALL shutdown_plugin (rp_module) { host = nullptr; }
}

#define COMPATIBLE(p, type, last) ((p) && (p)->struct_size >= RP_END (type, last) \
	&& ((p)->abi_version >> 16) == 1)

RP_EXPORT rp_status RP_CALL rover_plugin_init (uint32_t abi, const rp_host_api *in, rp_plugin_api *out)
{
	if ((abi >> 16) != 1 || abi < required || !COMPATIBLE (in, rp_host_api, devices)
		|| !COMPATIBLE (out, rp_plugin_api, shutdown) || in->abi_version < required
		|| out->abi_version < required || !COMPATIBLE (in->jobs, rp_job_api, error)
		|| !in->jobs->cancelled || !in->jobs->progress || !in->jobs->error)
		return RP_E_ABI;
	auto d = in->devices;
	auto r = in->reports;
	host = COMPATIBLE (d, rp_device_api, query) && d->abi_version >= required && d->get_info
		&& COMPATIBLE (r, rp_report_api, end_table) && r->begin_group && r->field && r->end_group
		&& r->begin_table && r->row && r->end_table ? in : nullptr;
	*out = { RP_END (rp_plugin_api, shutdown), required, "org.fsrover.flashid", "SSD Flash ID",
		"0.1.0", "FsRover", "Standard Identify only", RP_CAP_DEVICE_TOOL, nullptr, 1, handler, shutdown_plugin };
	return RP_OK;
}
