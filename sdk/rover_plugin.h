// SPDX-License-Identifier: GPL-3.0-or-later
/* ABI 1.2 draft. See plugin.md for ownership, threading and version rules. */
#ifndef FSROVER_PLUGIN_H
#define FSROVER_PLUGIN_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#define RP_CALL __cdecl
#if defined(RP_BUILD_PLUGIN)
#define RP_EXPORT __declspec(dllexport)
#else
#define RP_EXPORT
#endif
#else
#define RP_CALL
#define RP_EXPORT __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define RP_ABI(major, minor) (((uint32_t)(major) << 16) | (uint32_t)(minor))
#define RP_ABI_1_0 RP_ABI(1, 0)
#define RP_ABI_1_1 RP_ABI(1, 1)
#define RP_ABI_1_2 RP_ABI(1, 2)
#define RP_ABI_CURRENT RP_ABI_1_2

/* The host offers its maximum. The plugin selects a common version.
   Input tables may have newer 1.x tails. Only use fields supported by
   BOTH the selected version and the table. Use side-effect-free arguments. */
#define RP_SUPPORTS(abi, minimum) \
	(((uint32_t)(abi) >> 16) == ((uint32_t)(minimum) >> 16) && (uint32_t)(abi) >= (minimum))
#define RP_HAS(p, type, field, minimum) \
	((p) && (p)->struct_size >= RP_END(type, field) && RP_SUPPORTS((p)->abi_version, minimum))

/* Inputs give available bytes. For output tables the caller initializes
   capacity + maximum ABI. Return the selected ABI and actual bytes written.
   Check RP_END before accessing a member, even on a matching major. */
#define RP_HEADER uint32_t struct_size; uint32_t abi_version
#define RP_END(type, field) (offsetof(type, field) + sizeof(((type *)0)->field))

/* Validate an output after offering sizeof(object) bytes and maximum.
   The returned prefix may omit tail padding. */
#define RP_VALID_OUTPUT(object, prefix, minimum, maximum) \
	(RP_SUPPORTS((object).abi_version, minimum) && (object).abi_version <= (maximum) \
		&& (object).struct_size >= (prefix) && (object).struct_size <= sizeof(object))

typedef int32_t rp_status;
#define RP_OK              0
#define RP_E_ABI          (-1)
#define RP_E_INVALID      (-2)
#define RP_E_UNSUPPORTED  (-3)
#define RP_E_IO           (-4)
#define RP_E_CANCELLED    (-5)
#define RP_E_GONE         (-6)
#define RP_E_DENIED       (-7)
#define RP_E_LIMIT        (-8)
#define RP_E_NOMEM        (-9)
#define RP_E_CORRUPT      (-10)
#define RP_E_BUSY         (-11)
#define RP_E_INTERNAL     (-12)

typedef struct rp_module_impl *rp_module;
typedef struct rp_stream_impl *rp_stream;
typedef struct rp_device_impl *rp_device;
typedef struct rp_job_impl *rp_job;
typedef struct rp_report_impl *rp_report;
typedef struct rp_view_impl *rp_view;

#define RP_VIEWER      1u
#define RP_INSPECTOR   2u
#define RP_DEVICE_TOOL 3u
#define RP_WEB_VIEWER  4u
#define RP_CAP_VIEWER      0x01u
#define RP_CAP_INSPECTOR   0x02u
#define RP_CAP_DEVICE_TOOL 0x04u
#define RP_CAP_WEB_VIEWER  0x08u

/* Jobs are borrowed only for the current call. Poll cancelled between
   blocks. RP_UNKNOWN denotes an unknown total or logical size. */
#pragma pack(push, 8)
typedef struct rp_job_api {
	RP_HEADER;
	uint32_t (RP_CALL *cancelled)(rp_job job);
	void (RP_CALL *progress)(rp_job job, uint64_t done, uint64_t total);
	void (RP_CALL *error)(rp_job job, const char *detail);
} rp_job_api;

#define RP_UNKNOWN UINT64_MAX
#define RP_STREAM_RANDOM    0x01u
#define RP_STREAM_SLOW_SEEK 0x02u

typedef struct rp_stream_info {
	RP_HEADER;
	const char *name;
	uint64_t size;
	uint32_t flags;
	uint32_t max_read;
} rp_stream_info;

/* read_at: bytes from logical offset, no shared cursor. Successful
   non-empty request with zero bytes means EOF. On error discard the
   buffer. Inspector callbacks must balance retained references before
   returning. Never issue I/O from a private plugin thread. */
typedef struct rp_stream_api {
	RP_HEADER;
	rp_status (RP_CALL *get_info)(rp_stream stream, rp_stream_info *out);
	rp_status (RP_CALL *read_at)(rp_stream stream, rp_job job,
		uint64_t offset, void *buffer, uint32_t length, uint32_t *got);
	rp_status (RP_CALL *retain)(rp_stream stream);
	void (RP_CALL *release)(rp_stream stream);
} rp_stream_api;

typedef struct rp_probe_input {
	RP_HEADER;
	const char *name;
	uint64_t size;
	const uint8_t *prefix;
	uint32_t prefix_size;
} rp_probe_input;

#define RP_TEXT   1u
#define RP_U64    2u
#define RP_I64    3u
#define RP_F64    4u
#define RP_BYTES  5u
#define RP_SIZE   6u
#define RP_TIME   7u
#define RP_RANGE  8u
#define RP_NORMAL 0u
#define RP_WARN   1u
#define RP_ERROR  2u

typedef struct rp_value {
	RP_HEADER;
	uint32_t type;
	uint32_t severity;
	union {
		const char *text;
		uint64_t u64;
		int64_t i64;
		double f64;
		struct { const uint8_t *data; uint32_t length; } bytes;
		struct { uint64_t offset; uint64_t length; } range;
	} as;
} rp_value;

/* Inputs are copied before return. Pair successful begin/end calls.
   Only a balanced, successful report is published. */
typedef struct rp_report_api {
	RP_HEADER;
	rp_status (RP_CALL *begin_group)(rp_report report, const char *label);
	rp_status (RP_CALL *field)(rp_report report, const char *label,
		const rp_value *value);
	rp_status (RP_CALL *end_group)(rp_report report);
	rp_status (RP_CALL *begin_table)(rp_report report, const char *label,
		uint32_t columns, const char *const *names);
	rp_status (RP_CALL *row)(rp_report report, uint32_t count,
		const rp_value *const *cells);
	rp_status (RP_CALL *end_table)(rp_report report);
} rp_report_api;

typedef struct rp_inspector_api {
	RP_HEADER;
	rp_status (RP_CALL *inspect)(rp_module module, const char *id,
		rp_job job, rp_stream stream, rp_report report);
} rp_inspector_api;

typedef struct rp_page {
	RP_HEADER;
	double width_pt;
	double height_pt;
} rp_page;

typedef struct rp_tile {
	RP_HEADER;
	uint32_t page;
	uint32_t dpi;
	uint32_t x;
	uint32_t y;
	uint32_t width;
	uint32_t height;
	uint32_t stride;
	uint64_t capacity;
	uint8_t *pixels;
} rp_tile;

typedef struct rp_viewer_api {
	RP_HEADER;
	rp_status (RP_CALL *open)(rp_module module, const char *id,
		rp_job job, rp_stream stream, rp_view *out);
	rp_status (RP_CALL *page_count)(rp_view view, rp_job job, uint32_t *count);
	rp_status (RP_CALL *page_info)(rp_view view, rp_job job,
		uint32_t page, rp_page *out);
	rp_status (RP_CALL *render)(rp_view view, rp_job job, const rp_tile *tile);
	void (RP_CALL *close)(rp_view view);
} rp_viewer_api;

/* ABI 1.1. Paths are relative UTF-8, not URLs. Output strings live
   until close. Resources must have known sizes and RP_STREAM_RANDOM.
   Retain the borrowed source in open if needed, release it in close. */
typedef struct rp_web_entry {
	RP_HEADER;
	const char *path;
} rp_web_entry;

typedef struct rp_web_resource {
	RP_HEADER;
	uint64_t id;
	const char *mime;
	uint64_t size;
	uint32_t flags;
} rp_web_resource;

typedef struct rp_web_viewer_api {
	RP_HEADER;
	rp_status (RP_CALL *open)(rp_module module, const char *id,
		rp_job job, rp_stream stream, rp_view *out);
	rp_status (RP_CALL *get_entry)(rp_view view, rp_job job, rp_web_entry *out);
	rp_status (RP_CALL *get_resource)(rp_view view, rp_job job,
		const char *path, rp_web_resource *out);
	rp_status (RP_CALL *read_resource)(rp_view view, rp_job job, uint64_t id,
		uint64_t offset, void *buffer, uint32_t length, uint32_t *got);
	void (RP_CALL *close)(rp_view view);
} rp_web_viewer_api;

#define RP_DEVICE_PHYSICAL 1u
#define RP_QUERY_NVME_HEALTH 1u
#define RP_DEV_NVME_HEALTH 0x01u

/* Borrowed only during run. Never derive an OS path from identity.
   A Linux locator needs ABI >= 1.2, the complete tail and RP_LOC_BLOCK. */
#define RP_LOC_BLOCK 0x01u
typedef struct rp_device_info {
	RP_HEADER;
	uint32_t kind;
	uint32_t services;
	const char *bus;
	const char *model;
	const char *identity;
	uint64_t size;
	uint32_t physical_number; /* Windows only. UINT32_MAX when unavailable. */
	uint32_t locator_flags;   /* 1.2 */
	uint32_t block_major;
	uint32_t block_minor;
	uint64_t disk_sequence;   /* Linux diskseq. Required with RP_LOC_BLOCK. */
} rp_device_info;

typedef struct rp_device_api {
	RP_HEADER;
	rp_status (RP_CALL *get_info)(rp_device device, rp_device_info *out);
	rp_status (RP_CALL *query)(rp_device device, rp_job job, uint32_t query_id,
		void *buffer, uint32_t capacity, uint32_t *got);
} rp_device_api;

#define RP_DIAG_OPEN    1u
#define RP_DIAG_REFRESH 2u

typedef struct rp_device_tool_api {
	RP_HEADER;
	rp_status (RP_CALL *run)(rp_module module, const char *id, rp_job job,
		rp_device device, uint32_t action, rp_report report);
} rp_device_tool_api;

/* Exactly one table matching kind. Descriptor, strings and tables remain
   immutable until shutdown. All strings in this SDK are UTF-8. */
typedef struct rp_handler {
	RP_HEADER;
	const char *id;
	const char *name;
	uint32_t kind;
	rp_status (RP_CALL *probe)(rp_module module, const char *id,
		const rp_probe_input *input, uint32_t *score);
	const rp_viewer_api *viewer;
	const rp_inspector_api *inspector;
	const rp_device_tool_api *device_tool;
	const rp_web_viewer_api *web_viewer; /* optional since 1.1 */
} rp_handler;

/* Available until shutdown returns. Optional services can be NULL. */
typedef struct rp_host_api {
	RP_HEADER;
	const char *locale;
	const rp_job_api *jobs;
	const rp_stream_api *streams;
	const rp_report_api *reports;
	const rp_device_api *devices;
} rp_host_api;

typedef struct rp_plugin_api {
	RP_HEADER;
	const char *id;
	const char *name;
	const char *version;
	const char *author;
	const char *description;
	uint64_t capabilities;
	rp_module module;
	uint32_t handler_count;
	rp_status (RP_CALL *get_handler)(rp_module module, uint32_t index,
		const rp_handler **out);
	void (RP_CALL *shutdown)(rp_module module);
} rp_plugin_api;

#pragma pack(pop)

/* Versioned prefixes end at the last field, not at sizeof(type). */
#define RP_HOST_API_V1_0_SIZE RP_END(rp_host_api, devices)
#define RP_PLUGIN_API_V1_0_SIZE RP_END(rp_plugin_api, shutdown)
#define RP_HANDLER_V1_0_SIZE RP_END(rp_handler, device_tool)
#define RP_HANDLER_V1_1_SIZE RP_END(rp_handler, web_viewer)
#define RP_STREAM_INFO_V1_0_SIZE RP_END(rp_stream_info, max_read)
#define RP_PAGE_V1_0_SIZE RP_END(rp_page, height_pt)
#define RP_WEB_ENTRY_V1_1_SIZE RP_END(rp_web_entry, path)
#define RP_WEB_RESOURCE_V1_1_SIZE RP_END(rp_web_resource, flags)
#define RP_DEVICE_INFO_V1_0_SIZE RP_END(rp_device_info, physical_number)
#define RP_DEVICE_INFO_V1_2_SIZE RP_END(rp_device_info, disk_sequence)

#ifdef __cplusplus
#define RP_LAYOUT_ASSERT(expr) static_assert(expr, #expr)
#else
#define RP_LAYOUT_ASSERT(expr) _Static_assert(expr, #expr)
#endif
#define RP_LAYOUT(x64, x86) (sizeof(void *) == 8 ? (x64) : (x86))
RP_LAYOUT_ASSERT(sizeof(void *) == 4 || sizeof(void *) == 8);
RP_LAYOUT_ASSERT(RP_HOST_API_V1_0_SIZE == RP_LAYOUT(48, 28));
RP_LAYOUT_ASSERT(RP_PLUGIN_API_V1_0_SIZE == RP_LAYOUT(88, 56));
RP_LAYOUT_ASSERT(offsetof(rp_plugin_api, shutdown) == RP_LAYOUT(80, 52));
RP_LAYOUT_ASSERT(offsetof(rp_handler, probe) == RP_LAYOUT(32, 20));
RP_LAYOUT_ASSERT(RP_HANDLER_V1_0_SIZE == RP_LAYOUT(64, 36));
RP_LAYOUT_ASSERT(offsetof(rp_handler, web_viewer) == RP_HANDLER_V1_0_SIZE);
RP_LAYOUT_ASSERT(RP_HANDLER_V1_1_SIZE == RP_LAYOUT(72, 40));
RP_LAYOUT_ASSERT(RP_STREAM_INFO_V1_0_SIZE == 32);
RP_LAYOUT_ASSERT(offsetof(rp_value, as) == 16 && sizeof(((rp_value *)0)->as) == 16);
RP_LAYOUT_ASSERT(RP_PAGE_V1_0_SIZE == 24);
RP_LAYOUT_ASSERT(offsetof(rp_tile, pixels) == 48);
RP_LAYOUT_ASSERT(RP_WEB_ENTRY_V1_1_SIZE == RP_LAYOUT(16, 12));
RP_LAYOUT_ASSERT(RP_WEB_RESOURCE_V1_1_SIZE == 36);
RP_LAYOUT_ASSERT(RP_DEVICE_INFO_V1_0_SIZE == RP_LAYOUT(52, 44));
RP_LAYOUT_ASSERT(offsetof(rp_device_info, locator_flags) == RP_DEVICE_INFO_V1_0_SIZE);
RP_LAYOUT_ASSERT(RP_DEVICE_INFO_V1_2_SIZE == RP_LAYOUT(72, 64));
#undef RP_LAYOUT
#undef RP_LAYOUT_ASSERT

typedef rp_status (RP_CALL *rp_init_fn)(uint32_t abi_version,
	const rp_host_api *host, rp_plugin_api *plugin);

/* Single exported entry. Define RP_BUILD_PLUGIN before including this
   header. Roll back failed initialization locally. No C++ exceptions
   may propagate across this boundary in either direction. */
RP_EXPORT rp_status RP_CALL rover_plugin_init(uint32_t abi_version,
	const rp_host_api *host, rp_plugin_api *plugin);

#ifdef __cplusplus
}
#endif
#endif /* FSROVER_PLUGIN_H */
