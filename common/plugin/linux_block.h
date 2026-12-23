// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "../../sdk/rover_plugin.h"
#include <filesystem>
#include <string_view>
#include <sys/stat.h>

namespace plugins
{
/* One whole disk, never a user-supplied path. For direct NVMe namespaces
   remember both the namespace and its unique controller relationship. */
struct linux_block
{
	dev_t number {};
	uint64_t sequence = 0;
	std::filesystem::path sysfs, controller;
	uint32_t nsid = 0;
	bool operator== (const linux_block &) const = default;
	std::filesystem::path node () const { return "/dev" / sysfs.filename (); }
};

rp_status resolve_block (dev_t number, linux_block &out,
	const std::filesystem::path &sys = "/sys");
rp_status select_block (dev_t number, uint64_t sequence, linux_block &out,
	const char *&bus, const std::filesystem::path &sys = "/sys");
rp_status locate_block (const rp_device_info &info, linux_block &out,
	const std::filesystem::path &sys = "/sys");
rp_status verify_block (const linux_block &target, const struct stat &opened, uint64_t sequence);
bool direct_bus (const linux_block &target, std::string_view bus);
rp_status open_block (const linux_block &target, int &fd);
}
