// SPDX-License-Identifier: GPL-3.0-or-later
/* Test-only 1.2 consumer. No OS calls and no device I/O. */
#define RP_BUILD_PLUGIN
#include <rover_plugin.h>

static const rp_host_api *services;

static rp_status RP_CALL
run (rp_module module, const char *id, rp_job job, rp_device device,
	uint32_t action, rp_report report)
{
	rp_device_info info = { .struct_size = sizeof (info), .abi_version = RP_ABI_1_2 };
	rp_status status = RP_E_INVALID;
	(void) module;
	(void) id;
	(void) job;
	(void) report;
	if (!services || !services->devices || action != RP_DIAG_OPEN)
		goto fail;
	status = services->devices->get_info (device, &info);
	if (status)
		goto fail;
	status = RP_E_UNSUPPORTED;
	if (info.abi_version != RP_ABI_1_2 || info.struct_size < RP_END (rp_device_info, disk_sequence)
		|| !(info.locator_flags & RP_LOC_BLOCK))
		goto fail;
	status = RP_E_INVALID;
	if (info.block_major != 8 || info.block_minor != 17 || info.disk_sequence != UINT64_C (0x100000007))
		goto fail;
	return RP_OK;
fail:
	return status;
}

static rp_status RP_CALL get_handler (rp_module module, uint32_t index, const rp_handler **out)
{
	static const rp_device_tool_api tool = { sizeof (tool), RP_ABI_1_2, run };
	static const rp_handler entry = {
		.struct_size = RP_END (rp_handler, device_tool), .abi_version = RP_ABI_1_2,
		.id = "locator", .name = "Locator", .kind = RP_DEVICE_TOOL, .device_tool = &tool
	};
	(void) module;
	if (index)
		return RP_E_INVALID;
	*out = &entry;
	return RP_OK;
}

static void RP_CALL shutdown_plugin (rp_module module)
{
	(void) module;
	services = NULL;
}

RP_EXPORT rp_status RP_CALL
rover_plugin_init (uint32_t abi, const rp_host_api *host, rp_plugin_api *out)
{
	if ((abi >> 16) != 1 || abi < RP_ABI_1_2 || host->struct_size < RP_END (rp_host_api, devices)
		|| host->abi_version != abi || out->struct_size < RP_END (rp_plugin_api, shutdown)
		|| out->abi_version != abi)
		return RP_E_ABI;
	if (services)
		return RP_E_BUSY;
	services = host;
	out->struct_size = RP_END (rp_plugin_api, shutdown);
	out->abi_version = RP_ABI_1_2;
	out->id = "org.test.device";
	out->name = "Test device";
	out->version = "1";
	out->capabilities = RP_CAP_DEVICE_TOOL;
	out->handler_count = 1;
	out->get_handler = get_handler;
	out->shutdown = shutdown_plugin;
	return RP_OK;
}
