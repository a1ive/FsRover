// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "linux_block.h"
#include "borrow.h"
#include "report.h"
#include <sys/sysmacros.h>
#include <unistd.h>
#include <cstring>

namespace plugins
{
namespace
{
struct disk_target
{
	linux_block block;
	const char *bus = nullptr;
	uint64_t size = RP_UNKNOWN;
	std::string identity;
};

bool devices_allowed ()
{
	return getuid () == 0 && geteuid () == 0;
}

rp_status verify_disk (const disk_target &disk)
{
	if (!devices_allowed ())
		return RP_E_DENIED;
	int fd;
	auto rc = open_block (disk.block, fd);
	if (!rc)
		close (fd);
	return rc;
}

thread_local const disk_target *borrowed;

uint32_t RP_CALL device_cancelled (rp_job token)
{
	return !borrowed || token != binding.token || binding.task->cancelled || !devices_allowed ();
}

rp_status RP_CALL device_info (rp_device token, rp_device_info *out)
try
{
	if (!borrowed || token != reinterpret_cast<rp_device> (binding.token) || !out)
		return RP_E_INVALID;
	if (out->struct_size < RP_END (rp_device_info, physical_number) || (out->abi_version >> 16) != 1)
		return RP_E_ABI;
	if (device_cancelled (binding.token))
		return RP_E_CANCELLED;
	auto &d = *borrowed;
	linux_block now;
	if (resolve_block (d.block.number, now) || now != d.block)
		return RP_E_GONE;
	rp_device_info v {};
	v.struct_size = RP_END (rp_device_info, physical_number);
	v.abi_version = std::min (RP_ABI_1_2, out->abi_version);
	v.kind = RP_DEVICE_PHYSICAL;
	v.bus = d.bus;
	v.model = "";
	v.identity = d.identity.c_str ();
	v.size = d.size;
	v.physical_number = UINT32_MAX;
	if (v.abi_version >= RP_ABI_1_2 && out->struct_size >= RP_END (rp_device_info, disk_sequence))
	{
		v.struct_size = RP_END (rp_device_info, disk_sequence);
		v.locator_flags = RP_LOC_BLOCK;
		v.block_major = major (d.block.number);
		v.block_minor = minor (d.block.number);
		v.disk_sequence = d.block.sequence;
	}
	memcpy (out, &v, v.struct_size);
	return RP_OK;
}
catch (...) { return RP_E_INTERNAL; }

rp_status RP_CALL query (rp_device token, rp_job job, uint32_t, void *, uint32_t, uint32_t *got)
{
	if (!got)
		return RP_E_INVALID;
	*got = 0;
	if (!borrowed || token != reinterpret_cast<rp_device> (binding.token) || job != binding.token)
		return RP_E_INVALID;
	return RP_E_UNSUPPORTED;
}

const rp_device_api devices { sizeof (devices), RP_ABI_1_2, device_info, query };

rp_status run_device (const rp_handler &h, rp_module module, rp_job job,
	const disk_target &disk, uint32_t action, rp_report report)
{
	auto token = next_token ();
	if (!token)
		return RP_E_LIMIT;
	struct reset
	{
		~reset ()
		{
			borrowed = nullptr;
			binding = {};
			report_token = report_target = nullptr;
		}
	} scope;
	binding = { nullptr, token, job };
	borrowed = &disk;
	report->device = true;
	report_target = report;
	report_token = reinterpret_cast<rp_report> (token);
	return h.device_tool->run (module, h.id, token, reinterpret_cast<rp_device> (token), action, report_token);
}
}
}
