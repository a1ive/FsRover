// SPDX-License-Identifier: GPL-3.0-or-later
#define RP_BUILD_PLUGIN
#include <rover_plugin.h>
#include <new>

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable: 4267 4996) // Upstream size() narrowing and inline stdio wrappers.
#endif
#include <smartmon/dev_interface.h>
#include <smartmon/knowndrives.h>
#include <smartmon/utility.h>
#ifdef _MSC_VER
#pragma warning(pop)
#endif

namespace {

#ifdef _WIN32
constexpr auto required = RP_ABI_1_0;
#else
constexpr auto required = RP_ABI_1_2;
#endif

struct quiet_hook final : smartmon::lib_global_hook
{
	void lib_vprintf (const char *, va_list) override {}
};

rp_status RP_CALL
run (rp_module, const char *, rp_job, rp_device, uint32_t, rp_report)
{
	// P5.0 registers the descriptor only. Never open or probe a device.
	return RP_E_UNSUPPORTED;
}

const rp_device_tool_api tool = { sizeof (tool), required, run };
const rp_handler handler = {
	RP_END (rp_handler, device_tool), required, "health", "SMART",
	RP_DEVICE_TOOL, nullptr, nullptr, nullptr, &tool, nullptr
};

rp_status RP_CALL
get_handler (rp_module, uint32_t index, const rp_handler **out)
{
	if (index || !out)
		return RP_E_INVALID;
	*out = &handler;
	return RP_OK;
}

void RP_CALL
shutdown_plugin (rp_module)
{
	smartmon::lib_global_hook::reset ();
}

} // namespace

#define COMPATIBLE(p, type, last) ((p) && (p)->struct_size >= RP_END (type, last) \
	&& ((p)->abi_version >> 16) == 1)

static_assert (sizeof (rp_plugin_api) == RP_END (rp_plugin_api, shutdown));

RP_EXPORT rp_status RP_CALL
rover_plugin_init (uint32_t abi, const rp_host_api *host, rp_plugin_api *out)
{
	if ((abi >> 16) != 1 || !COMPATIBLE (host, rp_host_api, devices)
		|| !COMPATIBLE (out, rp_plugin_api, shutdown)
		|| abi < required || host->abi_version < required || out->abi_version < required
		|| !COMPATIBLE (host->jobs, rp_job_api, error)
		|| !host->jobs->cancelled || !host->jobs->progress || !host->jobs->error)
		return RP_E_ABI;

	// The platform singleton and compiled presets live as long as the module.
	// Initializing them neither enumerates disks nor requires optional host APIs.
	rp_status status = RP_E_INTERNAL;
	try
	{
		static quiet_hook hook;
		smartmon::lib_global_hook::set (hook);
		smartmon::smart_interface::init ();
		static const bool ready = smartmon::init_drive_database (true);
		if (ready)
		{
			*out = { RP_END (rp_plugin_api, shutdown), required,
				"org.fsrover.smart", "SMART", "0.1.0", "FsRover",
				"SMART DeviceTool (registration only)", RP_CAP_DEVICE_TOOL,
				nullptr, 1, get_handler, shutdown_plugin };
			return RP_OK;
		}
		status = RP_E_CORRUPT;
	}
	catch (const std::bad_alloc &)
	{
		status = RP_E_NOMEM;
	}
	catch (...)
	{
		status = RP_E_INTERNAL;
	}
	shutdown_plugin (nullptr);
	return status;
}
