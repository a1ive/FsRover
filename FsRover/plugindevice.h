// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "backend.h"
#include "../common/plugin/diagnostic.h"
#include "pluginstream.h"
#include "../common/plugin/report.h"

namespace plugins
{
/* The GUI retains one selection across refreshes. Only the reservation owner
   fills the device GUID, controller, bus and model. No handle escapes a check. */
struct disk_target
{
	uint32_t number = UINT32_MAX;
	uint64_t size = RP_UNKNOWN, generation = 0, selection = 0;
	std::wstring object;
	std::string identity, bus, model, controller;
	GUID instance {};
};

bool devices_allowed () noexcept;
std::wstring disk_object (const backend_diskent &disk);
uint64_t selection_epoch ();
void selection_changed ();
bool current (const disk_target &disk);
std::shared_ptr<disk_target> select_disk (const backend_diskent &disk);
rp_status verify_disk (disk_target &disk);
rp_status bind_disk (diagnostic &access, disk_target &disk);
extern const rp_device_api devices;
uint32_t RP_CALL device_cancelled (rp_job token);
rp_status run_device (const rp_handler &handler, rp_module module, rp_job job,
	const disk_target &disk, uint32_t action, rp_report report);
}
