// SPDX-License-Identifier: GPL-3.0-or-later
// Independent 1.2 definitions. Do not derive expected signatures from SDK typedefs.
#ifdef _WIN32
#define ABI_CALL __cdecl
#else
#define ABI_CALL
#endif

ABI_CHECK (RP_ABI (2, 3) == 0x00020003u);
ABI_CHECK (RP_ABI_1_0 == 65536u);
ABI_CHECK (RP_ABI_1_1 == 65537u);
ABI_CHECK (RP_ABI_1_2 == 65538u);
ABI_CHECK (RP_ABI_CURRENT == 65538u);
ABI_CHECK (RP_OK == 0);
ABI_CHECK (RP_E_ABI == (-1));
ABI_CHECK (RP_E_INVALID == (-2));
ABI_CHECK (RP_E_UNSUPPORTED == (-3));
ABI_CHECK (RP_E_IO == (-4));
ABI_CHECK (RP_E_CANCELLED == (-5));
ABI_CHECK (RP_E_GONE == (-6));
ABI_CHECK (RP_E_DENIED == (-7));
ABI_CHECK (RP_E_LIMIT == (-8));
ABI_CHECK (RP_E_NOMEM == (-9));
ABI_CHECK (RP_E_CORRUPT == (-10));
ABI_CHECK (RP_E_BUSY == (-11));
ABI_CHECK (RP_E_INTERNAL == (-12));
ABI_CHECK (RP_VIEWER == 1u);
ABI_CHECK (RP_INSPECTOR == 2u);
ABI_CHECK (RP_DEVICE_TOOL == 3u);
ABI_CHECK (RP_WEB_VIEWER == 4u);
ABI_CHECK (RP_CAP_VIEWER == 0x01u);
ABI_CHECK (RP_CAP_INSPECTOR == 0x02u);
ABI_CHECK (RP_CAP_DEVICE_TOOL == 0x04u);
ABI_CHECK (RP_CAP_WEB_VIEWER == 0x08u);
ABI_CHECK (RP_UNKNOWN == UINT64_MAX);
ABI_CHECK (RP_STREAM_RANDOM == 0x01u);
ABI_CHECK (RP_STREAM_SLOW_SEEK == 0x02u);
ABI_CHECK (RP_TEXT == 1u);
ABI_CHECK (RP_U64 == 2u);
ABI_CHECK (RP_I64 == 3u);
ABI_CHECK (RP_F64 == 4u);
ABI_CHECK (RP_BYTES == 5u);
ABI_CHECK (RP_SIZE == 6u);
ABI_CHECK (RP_TIME == 7u);
ABI_CHECK (RP_RANGE == 8u);
ABI_CHECK (RP_NORMAL == 0u);
ABI_CHECK (RP_WARN == 1u);
ABI_CHECK (RP_ERROR == 2u);
ABI_CHECK (RP_DEVICE_PHYSICAL == 1u);
ABI_CHECK (RP_QUERY_NVME_HEALTH == 1u);
ABI_CHECK (RP_DEV_NVME_HEALTH == 0x01u);
ABI_CHECK (RP_LOC_BLOCK == 0x01u);
ABI_CHECK (RP_DIAG_OPEN == 1u);
ABI_CHECK (RP_DIAG_REFRESH == 2u);

ABI_CHECK (RP_HOST_API_V1_0_SIZE == RP_END (rp_host_api, devices));
ABI_CHECK (RP_PLUGIN_API_V1_0_SIZE == RP_END (rp_plugin_api, shutdown));
ABI_CHECK (RP_HANDLER_V1_0_SIZE == RP_END (rp_handler, device_tool));
ABI_CHECK (RP_HANDLER_V1_1_SIZE == RP_END (rp_handler, web_viewer));
ABI_CHECK (RP_STREAM_INFO_V1_0_SIZE == RP_END (rp_stream_info, max_read));
ABI_CHECK (RP_PAGE_V1_0_SIZE == RP_END (rp_page, height_pt));
ABI_CHECK (RP_WEB_ENTRY_V1_1_SIZE == RP_END (rp_web_entry, path));
ABI_CHECK (RP_WEB_RESOURCE_V1_1_SIZE == RP_END (rp_web_resource, flags));
ABI_CHECK (RP_DEVICE_INFO_V1_0_SIZE == RP_END (rp_device_info, physical_number));
ABI_CHECK (RP_DEVICE_INFO_V1_2_SIZE == RP_END (rp_device_info, disk_sequence));

ABI_TYPE (&rover_plugin_init, int32_t (ABI_CALL *)(uint32_t, const rp_host_api *, rp_plugin_api *));
ABI_TYPE ((rp_init_fn) 0, int32_t (ABI_CALL *)(uint32_t, const rp_host_api *, rp_plugin_api *));
ABI_TYPE ((rp_status) 0, int32_t);
ABI_TYPE ((rp_module) 0, struct rp_module_impl *);
ABI_TYPE ((rp_job) 0, struct rp_job_impl *);
ABI_TYPE ((rp_stream) 0, struct rp_stream_impl *);
ABI_TYPE ((rp_device) 0, struct rp_device_impl *);
ABI_TYPE ((rp_view) 0, struct rp_view_impl *);
ABI_TYPE ((rp_report) 0, struct rp_report_impl *);

ABI_FIELD (rp_job_api, cancelled, uint32_t (ABI_CALL *)(rp_job job));
ABI_FIELD (rp_job_api, progress, void (ABI_CALL *)(rp_job job, uint64_t done, uint64_t total));
ABI_FIELD (rp_job_api, error, void (ABI_CALL *)(rp_job job, const char *detail));

ABI_FIELD (rp_stream_info, name, const char *);
ABI_FIELD (rp_stream_info, size, uint64_t);
ABI_FIELD (rp_stream_info, flags, uint32_t);
ABI_FIELD (rp_stream_info, max_read, uint32_t);

ABI_FIELD (rp_stream_api, get_info, rp_status (ABI_CALL *)(rp_stream stream, rp_stream_info *out));
ABI_FIELD (rp_stream_api, read_at, rp_status (ABI_CALL *)(rp_stream stream, rp_job job, uint64_t offset, void *buffer, uint32_t length, uint32_t *got));
ABI_FIELD (rp_stream_api, retain, rp_status (ABI_CALL *)(rp_stream stream));
ABI_FIELD (rp_stream_api, release, void (ABI_CALL *)(rp_stream stream));

ABI_FIELD (rp_probe_input, name, const char *);
ABI_FIELD (rp_probe_input, size, uint64_t);
ABI_FIELD (rp_probe_input, prefix, const uint8_t *);
ABI_FIELD (rp_probe_input, prefix_size, uint32_t);

ABI_FIELD (rp_value, type, uint32_t);
ABI_FIELD (rp_value, severity, uint32_t);
ABI_FIELD (rp_value, as.text, const char *);
ABI_FIELD (rp_value, as.u64, uint64_t);
ABI_FIELD (rp_value, as.i64, int64_t);
ABI_FIELD (rp_value, as.f64, double);
ABI_FIELD (rp_value, as.bytes.data, const uint8_t *);
ABI_FIELD (rp_value, as.bytes.length, uint32_t);
ABI_FIELD (rp_value, as.range.offset, uint64_t);
ABI_FIELD (rp_value, as.range.length, uint64_t);

ABI_FIELD (rp_report_api, begin_group, rp_status (ABI_CALL *)(rp_report report, const char *label));
ABI_FIELD (rp_report_api, field, rp_status (ABI_CALL *)(rp_report report, const char *label, const rp_value *value));
ABI_FIELD (rp_report_api, end_group, rp_status (ABI_CALL *)(rp_report report));
ABI_FIELD (rp_report_api, begin_table, rp_status (ABI_CALL *)(rp_report report, const char *label, uint32_t columns, const char *const *names));
ABI_FIELD (rp_report_api, row, rp_status (ABI_CALL *)(rp_report report, uint32_t count, const rp_value *const *cells));
ABI_FIELD (rp_report_api, end_table, rp_status (ABI_CALL *)(rp_report report));

ABI_FIELD (rp_inspector_api, inspect, rp_status (ABI_CALL *)(rp_module module, const char *id, rp_job job, rp_stream stream, rp_report report));

ABI_FIELD (rp_page, width_pt, double);
ABI_FIELD (rp_page, height_pt, double);

ABI_FIELD (rp_tile, page, uint32_t);
ABI_FIELD (rp_tile, dpi, uint32_t);
ABI_FIELD (rp_tile, x, uint32_t);
ABI_FIELD (rp_tile, y, uint32_t);
ABI_FIELD (rp_tile, width, uint32_t);
ABI_FIELD (rp_tile, height, uint32_t);
ABI_FIELD (rp_tile, stride, uint32_t);
ABI_FIELD (rp_tile, capacity, uint64_t);
ABI_FIELD (rp_tile, pixels, uint8_t *);

ABI_FIELD (rp_viewer_api, open, rp_status (ABI_CALL *)(rp_module module, const char *id, rp_job job, rp_stream stream, rp_view *out));
ABI_FIELD (rp_viewer_api, page_count, rp_status (ABI_CALL *)(rp_view view, rp_job job, uint32_t *count));
ABI_FIELD (rp_viewer_api, page_info, rp_status (ABI_CALL *)(rp_view view, rp_job job, uint32_t page, rp_page *out));
ABI_FIELD (rp_viewer_api, render, rp_status (ABI_CALL *)(rp_view view, rp_job job, const rp_tile *tile));
ABI_FIELD (rp_viewer_api, close, void (ABI_CALL *)(rp_view view));

ABI_FIELD (rp_web_entry, path, const char *);

ABI_FIELD (rp_web_resource, id, uint64_t);
ABI_FIELD (rp_web_resource, mime, const char *);
ABI_FIELD (rp_web_resource, size, uint64_t);
ABI_FIELD (rp_web_resource, flags, uint32_t);

ABI_FIELD (rp_web_viewer_api, open, rp_status (ABI_CALL *)(rp_module module, const char *id, rp_job job, rp_stream stream, rp_view *out));
ABI_FIELD (rp_web_viewer_api, get_entry, rp_status (ABI_CALL *)(rp_view view, rp_job job, rp_web_entry *out));
ABI_FIELD (rp_web_viewer_api, get_resource, rp_status (ABI_CALL *)(rp_view view, rp_job job, const char *path, rp_web_resource *out));
ABI_FIELD (rp_web_viewer_api, read_resource, rp_status (ABI_CALL *)(rp_view view, rp_job job, uint64_t id, uint64_t offset, void *buffer, uint32_t length, uint32_t *got));
ABI_FIELD (rp_web_viewer_api, close, void (ABI_CALL *)(rp_view view));

ABI_FIELD (rp_device_info, kind, uint32_t);
ABI_FIELD (rp_device_info, services, uint32_t);
ABI_FIELD (rp_device_info, bus, const char *);
ABI_FIELD (rp_device_info, model, const char *);
ABI_FIELD (rp_device_info, identity, const char *);
ABI_FIELD (rp_device_info, size, uint64_t);
ABI_FIELD (rp_device_info, physical_number, uint32_t);
ABI_FIELD (rp_device_info, locator_flags, uint32_t);
ABI_FIELD (rp_device_info, block_major, uint32_t);
ABI_FIELD (rp_device_info, block_minor, uint32_t);
ABI_FIELD (rp_device_info, disk_sequence, uint64_t);

ABI_FIELD (rp_device_api, get_info, rp_status (ABI_CALL *)(rp_device device, rp_device_info *out));
ABI_FIELD (rp_device_api, query, rp_status (ABI_CALL *)(rp_device device, rp_job job, uint32_t query_id, void *buffer, uint32_t capacity, uint32_t *got));

ABI_FIELD (rp_device_tool_api, run, rp_status (ABI_CALL *)(rp_module module, const char *id, rp_job job, rp_device device, uint32_t action, rp_report report));

ABI_FIELD (rp_handler, id, const char *);
ABI_FIELD (rp_handler, name, const char *);
ABI_FIELD (rp_handler, kind, uint32_t);
ABI_FIELD (rp_handler, probe, rp_status (ABI_CALL *)(rp_module module, const char *id, const rp_probe_input *input, uint32_t *score));
ABI_FIELD (rp_handler, viewer, const rp_viewer_api *);
ABI_FIELD (rp_handler, inspector, const rp_inspector_api *);
ABI_FIELD (rp_handler, device_tool, const rp_device_tool_api *);
ABI_FIELD (rp_handler, web_viewer, const rp_web_viewer_api *);

ABI_FIELD (rp_host_api, locale, const char *);
ABI_FIELD (rp_host_api, jobs, const rp_job_api *);
ABI_FIELD (rp_host_api, streams, const rp_stream_api *);
ABI_FIELD (rp_host_api, reports, const rp_report_api *);
ABI_FIELD (rp_host_api, devices, const rp_device_api *);

ABI_FIELD (rp_plugin_api, id, const char *);
ABI_FIELD (rp_plugin_api, name, const char *);
ABI_FIELD (rp_plugin_api, version, const char *);
ABI_FIELD (rp_plugin_api, author, const char *);
ABI_FIELD (rp_plugin_api, description, const char *);
ABI_FIELD (rp_plugin_api, capabilities, uint64_t);
ABI_FIELD (rp_plugin_api, module, rp_module);
ABI_FIELD (rp_plugin_api, handler_count, uint32_t);
ABI_FIELD (rp_plugin_api, get_handler, rp_status (ABI_CALL *)(rp_module module, uint32_t index, const rp_handler **out));
ABI_FIELD (rp_plugin_api, shutdown, void (ABI_CALL *)(rp_module module));
