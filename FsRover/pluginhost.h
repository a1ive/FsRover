// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "../common/plugin/manifest.h"
#include "../common/plugin/report.h"
#include "plugindevice.h"
#include <future>
#include <memory>

namespace plugins
{
struct result
{
	rp_status status = RP_E_INTERNAL;
	rp_report_impl report;
	std::string diagnostic;
};

class module;
struct package
{
	std::wstring directory;
	manifest info;
	std::string json, problem;
	bool enabled = false;
	std::shared_ptr<module> worker;
};

/* The GUI owns the registry. Workers receive immutable descriptors. */
std::vector<package> discover (const std::wstring &root);
/* Shell handlers are external to the bundled plugin trust policy. */
bool preview_allowed () noexcept;
bool preview_source (const std::string &path);
bool direct_package (const manifest &info);
bool enable (package &item, const std::string &locale, bool approve_device = false);
std::future<result> diagnose (package &item, const handler &h, rp_job job,
	std::shared_ptr<disk_target> disk, uint32_t action);
std::future<result> inspect (package &item, const handler &h, rp_job job,
	const std::string &path, uint64_t source);
}
