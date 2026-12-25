// SPDX-License-Identifier: GPL-3.0-or-later
#define RP_BUILD_PLUGIN
#include <rover_plugin.h>
#include <stdlib.h>

struct rp_module_impl
{
	const rp_host_api *host;
};

static rp_status RP_CALL
inspect (rp_module module, const char *id, rp_job job, rp_stream stream, rp_report report)
{
	const rp_host_api *host = module->host;
	rp_stream_info info = { .struct_size = sizeof (info), .abi_version = RP_ABI_1_0 };
	rp_value value = { .struct_size = sizeof (value), .abi_version = RP_ABI_1_0 };
	uint8_t bytes[16];
	uint32_t used = 0;
	rp_status status = RP_E_UNSUPPORTED;
	(void) id;

	if (!host->streams || !host->reports)
		goto fail;
	status = host->streams->get_info (stream, &info);
	if (status)
		goto fail;
	if (!RP_VALID_OUTPUT (info, RP_STREAM_INFO_V1_0_SIZE, RP_ABI_1_0, RP_ABI_1_0)
		|| !info.max_read)
	{
		status = RP_E_ABI;
		goto fail;
	}

	while (used < sizeof (bytes) && used < info.size)
	{
		uint32_t got = 0, length = sizeof (bytes) - used;
		if (length > info.max_read)
			length = info.max_read;
		if (length > info.size - used)
			length = (uint32_t) (info.size - used);
		if (host->jobs->cancelled (job))
		{
			status = RP_E_CANCELLED;
			goto fail;
		}
		status = host->streams->read_at (stream, job, used, bytes + used, length, &got);
		if (status)
			goto fail;
		if (!got && info.size == RP_UNKNOWN)
			break;
		if (!got || got > length)
		{
			status = RP_E_IO;
			goto fail;
		}
		used += got;
	}

	value.type = RP_BYTES;
	value.as.bytes.data = bytes;
	value.as.bytes.length = used;
	status = host->reports->field (report, "Prefix", &value);
	if (status || !used)
		goto fail;
	value.type = RP_RANGE;
	value.as.range.offset = 0;
	value.as.range.length = used;
	status = host->reports->field (report, "Location", &value);
fail:
	return status;
}

static const rp_inspector_api inspector = { sizeof (inspector), RP_ABI_1_0, inspect };
static const rp_handler handler = {
	.struct_size = RP_HANDLER_V1_0_SIZE, .abi_version = RP_ABI_1_0,
	.id = "bytes", .name = "First 16 bytes", .kind = RP_INSPECTOR, .inspector = &inspector
};

static rp_status RP_CALL
get_handler (rp_module module, uint32_t index, const rp_handler **out)
{
	(void) module;
	if (index)
		return RP_E_INVALID;
	*out = &handler;
	return RP_OK;
}

static void RP_CALL
shutdown_plugin (rp_module module)
{
	free (module);
}

RP_EXPORT rp_status RP_CALL
rover_plugin_init (uint32_t abi, const rp_host_api *host, rp_plugin_api *out)
{
	rp_module module;
	rp_status status = RP_E_ABI;
	if (!RP_SUPPORTS (abi, RP_ABI_1_0) || !RP_HAS (host, rp_host_api, devices, RP_ABI_1_0)
		|| !RP_HAS (out, rp_plugin_api, shutdown, RP_ABI_1_0)
		|| !RP_HAS (host->jobs, rp_job_api, cancelled, RP_ABI_1_0) || !host->jobs->cancelled)
		goto fail;
	/* Enumeration can precede the availability of file services. */
	if (host->streams && (!RP_HAS (host->streams, rp_stream_api, read_at, RP_ABI_1_0)
		|| !host->streams->get_info || !host->streams->read_at))
		goto fail;
	if (host->reports && (!RP_HAS (host->reports, rp_report_api, field, RP_ABI_1_0)
		|| !host->reports->field))
		goto fail;
	module = malloc (sizeof (*module));
	if (!module)
	{
		status = RP_E_NOMEM;
		goto fail;
	}
	module->host = host;
	out->struct_size = RP_PLUGIN_API_V1_0_SIZE;
	out->abi_version = RP_ABI_1_0;
	out->id = "org.example.prefix";
	out->name = "Prefix Inspector";
	out->version = "1.0.0";
	out->author = "FsRover";
	out->description = "Show up to 16 bytes from logical offset zero";
	out->capabilities = RP_CAP_INSPECTOR;
	out->module = module;
	out->handler_count = 1;
	out->get_handler = get_handler;
	out->shutdown = shutdown_plugin;
	return RP_OK;
fail:
	return status;
}
