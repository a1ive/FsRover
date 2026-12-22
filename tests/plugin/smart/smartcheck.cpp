// SPDX-License-Identifier: GPL-3.0-or-later
#include <rover_plugin.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#define CHECK(expr) do { if (!(expr)) { \
	std::fprintf (stderr, "FAIL line %d: %s\n", __LINE__, #expr); return false; \
} } while (0)

static_assert (offsetof (rp_device_info, physical_number) == (sizeof (void *) == 8 ? 48 : 40));
static_assert (offsetof (rp_device_info, locator_flags) == RP_END (rp_device_info, physical_number));
static_assert (offsetof (rp_device_info, block_major) == (sizeof (void *) == 8 ? 56 : 48));
static_assert (offsetof (rp_device_info, block_minor) == (sizeof (void *) == 8 ? 60 : 52));
static_assert (offsetof (rp_device_info, disk_sequence) == (sizeof (void *) == 8 ? 64 : 56));
static_assert (sizeof (rp_device_info) == RP_END (rp_device_info, disk_sequence));

static uint32_t RP_CALL cancelled (rp_job) { return 0; }
static void RP_CALL progress (rp_job, uint64_t, uint64_t) {}
static void RP_CALL error (rp_job, const char *) {}

// Real module with a deliberately unusable locator. Unsupported buses must
// fail before opening a path, asking for a second snapshot or emitting output.
static const char *bus;
static unsigned snapshots;
static rp_status RP_CALL info (rp_device, rp_device_info *d)
{
	++snapshots;
	d->kind = RP_DEVICE_PHYSICAL;
	d->physical_number = UINT32_MAX;
	d->bus = bus;
	d->identity = "offline";
	return RP_OK;
}

static bool
rejected (rp_init_fn init, rp_host_api host, uint32_t abi)
{
	rp_device_api devices { sizeof (devices), abi, info, nullptr };
	rp_report_api reports { sizeof (reports), abi,
		[] (rp_report, const char *) -> rp_status { std::abort (); },
		[] (rp_report, const char *, const rp_value *) -> rp_status { std::abort (); },
		[] (rp_report) -> rp_status { std::abort (); },
		[] (rp_report, const char *, uint32_t, const char *const *) -> rp_status { std::abort (); },
		[] (rp_report, uint32_t, const rp_value *const *) -> rp_status { std::abort (); },
		[] (rp_report) -> rp_status { std::abort (); } };
	host.devices = &devices;
	host.reports = &reports;
	rp_plugin_api api {};
	api.struct_size = sizeof (api);
	api.abi_version = abi;
	CHECK (!init (abi, &host, &api));
	const rp_handler *h;
	CHECK (!api.get_handler (api.module, 0, &h));
	const char *names[] = { "usb", "uas", "sat", "sat,16", "sntasmedia", "sntrealtek",
		"sntjmicron", "jmb39x,0", "raid", "unknown", "" };
	for (auto name : names)
	{
		bus = name;
		snapshots = 0;
		CHECK (h->device_tool->run (api.module, h->id, reinterpret_cast<rp_job> (&host),
			reinterpret_cast<rp_device> (&devices), RP_DIAG_OPEN, reinterpret_cast<rp_report> (&reports))
			== RP_E_UNSUPPORTED && snapshots == 1);
	}
	api.shutdown (api.module);
	return true;
}

static bool
exercise (rp_init_fn init, uint32_t abi)
{
	const rp_job_api jobs = { sizeof (jobs), abi, cancelled, progress, error };
	rp_host_api host = { sizeof (host), abi, "en", &jobs, nullptr, nullptr, nullptr };
	rp_plugin_api api = {};
	api.struct_size = RP_END (rp_plugin_api, shutdown);
	api.abi_version = abi;
	CHECK (init (RP_ABI (2, 0), &host, &api) == RP_E_ABI);
	host.struct_size = RP_END (rp_host_api, devices) - 1;
	CHECK (init (abi, &host, &api) == RP_E_ABI);
	host.struct_size = sizeof (host);
	api.struct_size--;
	CHECK (init (abi, &host, &api) == RP_E_ABI);
	api.struct_size++;
#ifdef _WIN32
	constexpr auto required = RP_ABI_1_0;
#else
	constexpr auto required = RP_ABI_1_2;
	if (abi < required)
	{
		CHECK (init (abi, &host, &api) == RP_E_ABI);
		return true;
	}
#endif
	CHECK (init (abi, &host, &api) == RP_OK);
	CHECK (api.abi_version == required && api.struct_size == RP_END (rp_plugin_api, shutdown));
	CHECK (api.id && !std::strcmp (api.id, "org.fsrover.smart"));
	CHECK (api.version && !std::strcmp (api.version, "0.1.0"));
	CHECK (api.capabilities == RP_CAP_DEVICE_TOOL && api.handler_count == 1);
	CHECK (api.get_handler && api.shutdown);
	const rp_handler *h = nullptr;
	CHECK (api.get_handler (api.module, 1, &h) == RP_E_INVALID);
	CHECK (api.get_handler (api.module, 0, &h) == RP_OK);
	CHECK (h && h->struct_size >= RP_END (rp_handler, device_tool) && h->abi_version == api.abi_version);
	CHECK (h->id && !std::strcmp (h->id, "health") && h->kind == RP_DEVICE_TOOL);
	CHECK (!h->probe && !h->inspector && !h->viewer && h->device_tool);
	CHECK (h->device_tool->struct_size >= RP_END (rp_device_tool_api, run));
	CHECK (h->device_tool->abi_version == api.abi_version && h->device_tool->run);
	CHECK (h->device_tool->run (api.module, h->id, nullptr, nullptr, RP_DIAG_OPEN, nullptr)
		== RP_E_UNSUPPORTED);
	api.shutdown (api.module);
	return rejected (init, host, abi);
}

static bool
load_once ()
{
#ifdef _WIN32
	wchar_t path[32768];
	const DWORD length = GetFullPathNameW (L"plugins\\smart\\smart.dll", _countof (path), path, nullptr);
	CHECK (length && length < _countof (path));
	const auto handle = LoadLibraryExW (path, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
	CHECK (handle);
	const auto init = reinterpret_cast<rp_init_fn> (GetProcAddress (handle, "rover_plugin_init"));
#else
	void *handle = dlopen ("./plugins/smart/smart.so", RTLD_NOW | RTLD_LOCAL);
	if (!handle)
		std::fprintf (stderr, "%s\n", dlerror ());
	CHECK (handle);
	const auto init = reinterpret_cast<rp_init_fn> (dlsym (handle, "rover_plugin_init"));
#endif
	CHECK (init);
	const bool ok = exercise (init, RP_ABI_1_0) && exercise (init, RP_ABI_1_1) && exercise (init, RP_ABI_1_2);
#ifdef _WIN32
	CHECK (FreeLibrary (handle));
	CHECK (!GetModuleHandleW (L"smart.dll"));
#else
	CHECK (dlclose (handle) == 0);
	CHECK (!dlopen ("./plugins/smart/smart.so", RTLD_NOW | RTLD_NOLOAD));
#endif
	return ok;
}

int
main ()
{
	if (!load_once () || !load_once ())
		return 1;
	std::puts ("PASS dynamic load, ABI 1.0/1.1/1.2, descriptor, USB/RAID rejection, shutdown and unload x2");
	return 0;
}
