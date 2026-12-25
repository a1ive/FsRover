// SPDX-License-Identifier: GPL-3.0-or-later
// Compile this translation unit separately against each historical SDK.
// Only the current host has access to the product's registration code.
#include <rover_plugin.h>
#ifdef ABI_CURRENT_HOST
#include "../../../common/plugin/registration.h"
#endif
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string_view>
#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#define CHECK(expr) do { if (!(expr)) { std::fprintf (stderr, "FAIL line %d: %s\n", \
	__LINE__, #expr); std::exit (1); } } while (0)

#ifdef ABI_CURRENT_HOST
constexpr uint32_t offered = plugins::host_abi;
#else
constexpr uint32_t offered = RP_ABI (1, ABI_HOST_MINOR);
#endif

struct rp_stream_impl
{
	uint8_t data[256];
	uint32_t refs = 1;
};

struct rp_report_impl
{
	unsigned depth = 0, fields = 0;
};

static uint32_t RP_CALL cancelled (rp_job) { return 0; }
static void RP_CALL progress (rp_job, uint64_t, uint64_t) {}
static void RP_CALL error (rp_job, const char *) { CHECK (false); }

static rp_status RP_CALL metadata (rp_stream s, rp_stream_info *out)
{
	CHECK (out->struct_size >= RP_END (rp_stream_info, max_read));
	out->struct_size = RP_END (rp_stream_info, max_read);
	out->abi_version = RP_ABI_1_0;
	out->name = "sample";
	out->size = sizeof (s->data);
	out->flags = RP_STREAM_RANDOM;
	out->max_read = 256;
	return RP_OK;
}

static rp_status RP_CALL read_at (rp_stream s, rp_job, uint64_t offset, void *buffer, uint32_t length, uint32_t *got)
{
	CHECK (s->refs && offset <= sizeof (s->data));
	auto left = uint32_t (sizeof (s->data) - offset);
	*got = length < left ? length : left;
	std::memcpy (buffer, s->data + offset, *got);
	return RP_OK;
}

static rp_status RP_CALL retain (rp_stream s) { ++s->refs; return RP_OK; }
static void RP_CALL release (rp_stream s) { CHECK (s->refs > 1); --s->refs; }

static rp_status RP_CALL begin_group (rp_report r, const char *) { ++r->depth; return RP_OK; }
static rp_status RP_CALL end_group (rp_report r) { CHECK (r->depth == 1); --r->depth; return RP_OK; }

static rp_status RP_CALL field (rp_report r, const char *, const rp_value *value)
{
	CHECK (r->depth == 1 && value->struct_size >= RP_END (rp_value, as));
	if (!r->fields)
		CHECK (value->type == RP_SIZE && value->as.u64 == 256);
	else
		CHECK (value->type == RP_F64 && value->as.f64 == 8.0);
	++r->fields;
	return RP_OK;
}

#ifdef RP_ABI_1_2
struct rp_device_impl { bool full; };

static rp_status RP_CALL device_info (rp_device device, rp_device_info *out)
{
	CHECK (out->struct_size >= RP_END (rp_device_info, disk_sequence) && out->abi_version == RP_ABI_1_2);
	out->kind = RP_DEVICE_PHYSICAL;
	out->physical_number = UINT32_MAX;
	out->struct_size = RP_END (rp_device_info, physical_number);
	if (device->full)
	{
		out->struct_size = RP_END (rp_device_info, disk_sequence);
		out->locator_flags = RP_LOC_BLOCK;
		out->block_major = 8;
		out->block_minor = 17;
		out->disk_sequence = UINT64_C (0x100000007);
	}
	return RP_OK;
}
#endif

static void exercise (const rp_plugin_api &api, const rp_handler *h, unsigned minor, [[maybe_unused]] bool current)
{
	CHECK (h && h->struct_size >= RP_END (rp_handler, device_tool));
	rp_stream_impl stream {};
	auto job = reinterpret_cast<rp_job> (&stream);
	if (!minor)
	{
		CHECK (h->kind == RP_INSPECTOR && h->inspector && h->inspector->inspect);
		for (unsigned i = 0; i < sizeof (stream.data); ++i)
			stream.data[i] = uint8_t (i);
		rp_report_impl report {};
		CHECK (!h->inspector->inspect (api.module, h->id, job, &stream, &report));
		CHECK (!report.depth && report.fields == 2);
	}
#ifdef RP_ABI_1_1
	else if (minor == 1)
	{
		CHECK (h->kind == RP_WEB_VIEWER && h->struct_size >= RP_END (rp_handler, web_viewer));
		auto web = h->web_viewer;
		CHECK (web && web->struct_size >= RP_END (rp_web_viewer_api, close));
		rp_view view = nullptr;
		// Pre-freeze binaries did not always clear failed outputs.
		if (current)
		{
			view = reinterpret_cast<rp_view> (&stream);
			CHECK (web->open (api.module, h->id, job, &stream, &view) == RP_E_UNSUPPORTED);
			CHECK (!view && stream.refs == 1);
		}
		std::memcpy (stream.data, "%PDF-1.7", 8);
		CHECK (!web->open (api.module, h->id, job, &stream, &view) && view && stream.refs == 2);
		rp_web_entry entry { sizeof (entry), RP_ABI_1_1, nullptr };
		CHECK (!web->get_entry (view, job, &entry) && !std::strcmp (entry.path, "document.pdf"));
		rp_web_resource resource {};
		constexpr uint32_t end = RP_END (rp_web_resource, flags);
		auto bytes = reinterpret_cast<unsigned char *> (&resource);
		std::memset (bytes + end, 0xa5, sizeof (resource) - end);
		resource.abi_version = RP_ABI_1_1;
		resource.struct_size = end - 1;
		CHECK (web->get_resource (view, job, entry.path, &resource) == RP_E_ABI);
		resource.struct_size = end;
		CHECK (!web->get_resource (view, job, entry.path, &resource));
		CHECK (resource.struct_size == end && resource.size == 256 && !std::strcmp (resource.mime, "application/pdf"));
		for (size_t i = end; i < sizeof (resource); ++i)
			CHECK (bytes[i] == 0xa5);
		char buffer[4];
		uint32_t got = 0;
		CHECK (!web->read_resource (view, job, resource.id, 4, buffer, sizeof (buffer), &got));
		CHECK (got == 4 && !std::memcmp (buffer, "-1.7", 4));
		if (current)
		{
			CHECK (web->read_resource (view, job, UINT64_MAX, 0, buffer, 4, &got) == RP_E_INVALID && !got);
			got = 123;
			CHECK (web->read_resource (view, job, resource.id, UINT64_MAX - 1, buffer, 4, &got) == RP_E_INVALID && !got);
			got = 123;
			CHECK (!web->read_resource (view, job, resource.id, resource.size, buffer, 4, &got) && !got);
			got = 123;
			CHECK (!web->read_resource (view, job, resource.id, 0, buffer, 0, &got) && !got);
		}
		web->close (view);
	}
#endif
#ifdef RP_ABI_1_2
	else
	{
		CHECK (h->kind == RP_DEVICE_TOOL && h->device_tool && h->device_tool->run);
		rp_device_impl device {};
		auto run = h->device_tool->run;
		CHECK (run (api.module, h->id, job, &device, RP_DIAG_OPEN, nullptr) == RP_E_UNSUPPORTED);
		device.full = true;
		CHECK (!run (api.module, h->id, job, &device, RP_DIAG_OPEN, nullptr));
	}
#endif
	CHECK (stream.refs == 1);
}

#ifdef ABI_CURRENT_HOST
// A failed init owns its rollback. Successful registration hands cleanup to
// the caller only after the host has validated the shutdown pointer.
static void rejection ()
{
	static enum { init_failure, short_api, long_api, too_new, missing_shutdown,
		enumeration, short_handler, null_callback } fault;
	static unsigned stops;
	auto init = [] (uint32_t abi, const rp_host_api *, rp_plugin_api *out) -> rp_status
	{
		out->shutdown = [] (rp_module) { ++stops; };
		if (fault == init_failure)
			return RP_E_IO;
		if (fault == short_api)
			out->struct_size = RP_PLUGIN_API_V1_0_SIZE - 1;
		if (fault == long_api)
			++out->struct_size;
		if (fault == too_new)
			out->abi_version = abi + 1;
		if (fault == missing_shutdown)
			out->shutdown = nullptr;
		out->id = "org.test.reject";
		out->name = "Reject";
		out->version = "1";
		out->capabilities = RP_CAP_INSPECTOR;
		out->handler_count = 1;
		out->get_handler = [] (rp_module, uint32_t, const rp_handler **entry) -> rp_status
		{
			if (fault == enumeration)
				return RP_E_IO;
			static rp_inspector_api table { sizeof (table), RP_ABI_1_0, nullptr };
			table.inspect = [] (rp_module, const char *, rp_job, rp_stream, rp_report) { return RP_OK; };
			if (fault == null_callback)
				table.inspect = nullptr;
			static rp_handler h {};
			h.struct_size = fault == short_handler ? RP_HANDLER_V1_0_SIZE - 1 : RP_HANDLER_V1_0_SIZE;
			h.abi_version = RP_ABI_1_0;
			h.id = h.name = "test";
			h.kind = RP_INSPECTOR;
			h.inspector = &table;
			*entry = &h;
			return RP_OK;
		};
		return RP_OK;
	};
	rp_host_api host {};
	host.abi_version = offered;
	host.struct_size = sizeof (host);
	plugins::manifest info;
	info.id = "org.test.reject";
	info.version = "1";
	info.capabilities = RP_CAP_INSPECTOR;
	info.handlers.resize (1);
	info.handlers[0].id = "test";
	info.handlers[0].kind = RP_INSPECTOR;
	for (auto test : { init_failure, short_api, long_api, too_new, missing_shutdown,
		enumeration, short_handler, null_callback })
	{
		fault = test;
		stops = 0;
		auto library = &host;
		rp_plugin_api api {};
		std::vector<const rp_handler *> handlers;
		try
		{
			plugins::register_module (init, host, info, api, handlers, library);
			CHECK (false);
		}
		catch (const plugins::init_error &e) { CHECK (test == init_failure && e.status == RP_E_IO); }
		catch (const std::runtime_error &) { CHECK (test != init_failure); }
		if (api.shutdown)
			api.shutdown (api.module);
		bool cleanup = test == enumeration || test == short_handler || test == null_callback;
		CHECK (stops == unsigned (cleanup));
		CHECK ((library != nullptr) == (test == init_failure || cleanup));
	}
	std::puts ("PASS failed initialization, unverified shutdown, descriptor rejection and cleanup");
}
#endif

#ifdef _WIN32
using path_char = wchar_t;
#else
using path_char = char;
#endif

static void check_module (const path_char *path, unsigned minor, bool current)
{
#ifdef _WIN32
	auto library = LoadLibraryExW (path, nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
	CHECK (library);
	auto symbol = GetProcAddress (library, "rover_plugin_init");
#else
	auto library = dlopen (path, RTLD_NOW | RTLD_LOCAL);
	if (!library)
		std::fprintf (stderr, "%s\n", dlerror ());
	CHECK (library);
	auto symbol = dlsym (library, "rover_plugin_init");
#endif
	CHECK (symbol);
	rp_init_fn init;
	static_assert (sizeof (init) == sizeof (symbol));
	std::memcpy (&init, &symbol, sizeof (init));
	const rp_job_api jobs { sizeof (jobs), RP_ABI_1_0, cancelled, progress, error };
	const rp_stream_api streams { sizeof (streams), RP_ABI_1_0, metadata, read_at, retain, release };
	const rp_report_api reports { sizeof (reports), RP_ABI_1_0, begin_group, field, end_group, nullptr, nullptr, nullptr };
	rp_host_api host { sizeof (host), offered, "en-US", &jobs, &streams, &reports, nullptr };
#ifdef RP_ABI_1_2
	const rp_device_api devices { sizeof (devices), RP_ABI_1_2, device_info, nullptr };
	if (minor == 2)
		host.devices = &devices;
#endif
	const auto minimum = RP_ABI (1, minor);
	constexpr uint32_t prefix = RP_END (rp_plugin_api, shutdown);
	struct output { rp_plugin_api api; uint64_t tail; };
	output out {};
	out.tail = UINT64_MAX;
	out.api.struct_size = prefix;
	out.api.abi_version = offered;
	host.struct_size = RP_END (rp_host_api, jobs);
	CHECK (init (offered, &host, &out.api) == RP_E_ABI && !out.api.shutdown);
	host.struct_size = sizeof (host);
	host.abi_version = out.api.abi_version = RP_ABI (2, 0);
	CHECK (init (host.abi_version, &host, &out.api) == RP_E_ABI && !out.api.shutdown);
	host.abi_version = offered;
	out.api.struct_size = prefix - 1;
	out.api.abi_version = offered;
	CHECK (init (offered, &host, &out.api) == RP_E_ABI && out.tail == UINT64_MAX && !out.api.shutdown);

	// A caller with a longer output table must keep its unknown tail intact.
	if (offered >= minimum)
	{
		out.api = {};
		out.api.struct_size = sizeof (out);
		out.api.abi_version = offered;
		CHECK (!init (offered, &host, &out.api));
		CHECK (out.api.struct_size == prefix && out.api.shutdown && out.tail == UINT64_MAX);
		out.api.shutdown (out.api.module);
	}
	out.api = {};
	const rp_handler *handler = nullptr;
	auto &api = out.api;
#ifdef ABI_CURRENT_HOST
	const char *ids[] = { "org.fsrover.entropy", "org.fsrover.pdf", "org.test.device" };
	const char *versions[] = { "1.0.0", "0.1.0", "1" };
	const char *entries[] = { "file", "document", "locator" };
	const uint32_t kinds[] = { RP_INSPECTOR, RP_WEB_VIEWER, RP_DEVICE_TOOL };
	const uint64_t caps[] = { RP_CAP_INSPECTOR, RP_CAP_WEB_VIEWER, RP_CAP_DEVICE_TOOL };
	plugins::manifest info;
	info.minimum = minimum;
	info.id = ids[minor];
	info.version = versions[minor];
	info.capabilities = caps[minor];
	info.handlers.resize (1);
	info.handlers[0].id = entries[minor];
	info.handlers[0].kind = kinds[minor];
	std::vector<const rp_handler *> handlers;
	plugins::register_module (init, host, info, api, handlers, library);
	CHECK (handlers.size () == 1);
	handler = handlers.front ();
#else
	api.struct_size = prefix;
	api.abi_version = offered;
	auto status = init (offered, &host, &api);
	CHECK (out.tail == UINT64_MAX);
	if (offered < minimum)
		CHECK (status == RP_E_ABI && !api.shutdown);
	else
	{
		CHECK (!status && api.struct_size == prefix && api.get_handler);
		CHECK (!api.get_handler (api.module, 0, &handler));
	}
#endif
	if (offered >= minimum)
	{
		CHECK (api.abi_version == minimum && api.handler_count == 1 && api.shutdown);
		exercise (api, handler, minor, current);
		api.shutdown (api.module);
	}
#ifdef _WIN32
	CHECK (FreeLibrary (library));
#else
	CHECK (!dlclose (library));
#endif
	std::printf ("host 1.%u / module 1.%u: %s\n", offered & 0xffff, minor,
		offered < minimum ? "expected refusal" : "PASS");
}

#ifdef _WIN32
int wmain (int argc, wchar_t **argv)
#else
int main (int argc, char **argv)
#endif
{
	CHECK (argc == 5);
#ifdef _WIN32
	const bool current = std::wstring_view (argv[1]) == L"current";
	CHECK (current || std::wstring_view (argv[1]) == L"archived");
#else
	const bool current = std::string_view (argv[1]) == "current";
	CHECK (current || std::string_view (argv[1]) == "archived");
#endif
#ifdef ABI_CURRENT_HOST
	rejection ();
#endif
	for (int i = 2; i < argc; ++i)
		check_module (argv[i], unsigned (i - 2), current);
}
