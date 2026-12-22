// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../../common/plugin/report.h"
#include "../../../common/plugin/diagnostic.h"
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif
#define CHECK(x) do { if (!(x)) { std::fprintf (stderr, "host:%d %s\n", __LINE__, #x); std::exit (1); } } while (0)
namespace fs = std::filesystem;

#ifdef _WIN32
constexpr auto abi = RP_ABI_1_0;
#else
constexpr auto abi = RP_ABI_1_2;
static void topology (const std::string &test)
{
	fs::path sys (std::getenv ("FLASH_SYS"));
	fs::remove_all (sys);
	bool nvme = test.starts_with ("nvme");
	auto root = sys / "devices/pci";
	auto adapter = root / "0000:01:00.0";
	auto disk = adapter / (nvme ? "nvme/nvme2/nvme2n1" : test == "bridge"
		? "usb1/ata1/host0/target0:0:0/disk/block/sda" : "ata1/host0/target0:0:0/disk/block/sda");
	for (auto &path : { disk / "queue", sys / "block", sys / "dev/block", sys / "class/nvme",
		sys / "drivers/ahci", sys / "drivers/nvme", sys / "drivers/vmd" })
		fs::create_directories (path);
	fs::create_directory_symlink (sys / (nvme ? "drivers/nvme" : "drivers/ahci"), adapter / "driver");
	if (test == "vmd")
		fs::create_directory_symlink (sys / "drivers/vmd", root / "driver");
	fs::create_directory_symlink (disk, sys / "block" / disk.filename ());
	fs::create_directory_symlink (disk, sys / "dev/block/8:0");
	std::ofstream (disk / "dev") << "8:0\n";
	std::ofstream (disk / "diskseq") << (test == "wrong" ? 12 : 11);
	std::ofstream (disk / "queue/rotational") << (test == "rotating" ? 1 : 0);
	fs::create_directory_symlink (disk.parent_path (), disk / "device");
	if (nvme)
	{
		fs::create_directory_symlink (disk.parent_path (), sys / "class/nvme/nvme2");
		std::ofstream (disk / "nsid") << 1;
		std::ofstream (disk.parent_path () / "transport") << "pcie\n";
	}
}
#endif

static std::string test;
static unsigned calls;
static rp_status RP_CALL info (rp_device, rp_device_info *out)
{
	++calls;
	auto bus = test.starts_with ("nvme") ? "nvme" : test == "usb" ? "usb" : test == "raid" ? "raid" : "sata";
	*out = { sizeof (*out), abi, RP_DEVICE_PHYSICAL, 0, bus, "", "test", RP_UNKNOWN,
		7, RP_LOC_BLOCK, 8, 0, 11 };
	if (test == "reuse" && calls == 3)
		out->identity = "replacement";
	return RP_OK;
}

static void load (const char *path, bool simulated)
{
#ifdef _WIN32
	auto lib = LoadLibraryA (path);
	CHECK (lib);
	auto symbol = [&] (const char *name) { return reinterpret_cast<void *> (GetProcAddress (lib, name)); };
#else
	auto lib = dlopen (path, RTLD_NOW | RTLD_LOCAL);
	CHECK (lib);
	auto symbol = [&] (const char *name) { return dlsym (lib, name); };
#endif
	auto init = reinterpret_cast<rp_init_fn> (symbol ("rover_plugin_init"));
	auto count = reinterpret_cast<unsigned (*) ()> (symbol ("tally"));
	CHECK (init && simulated == !!count);
	rp_job_api jobs { sizeof (jobs), RP_ABI_1_0, [] (rp_job) -> uint32_t {
		return test == "cancel" && calls == 2;
	}, [] (rp_job, uint64_t, uint64_t) {}, [] (rp_job, const char *) {} };
	rp_device_api devices { sizeof (devices), abi, info, nullptr };
	rp_host_api host { sizeof (host), RP_ABI_1_2, "en", &jobs, nullptr, &plugins::reports, &devices };
	rp_plugin_api api {};
	api.struct_size = sizeof (api);
	api.abi_version = RP_ABI_1_2;
	CHECK (init (abi - 1, &host, &api) == RP_E_ABI);
	CHECK (!init (RP_ABI_1_2, &host, &api) && api.abi_version == abi
		&& std::string_view (api.id) == "org.fsrover.flashid" && api.capabilities == RP_CAP_DEVICE_TOOL);
	const rp_handler *h = nullptr;
	CHECK (!api.get_handler (api.module, 0, &h) && h && !h->probe && h->kind == RP_DEVICE_TOOL
		&& std::string_view (h->id) == "identify");
	auto run = [&] (const char *name, rp_status expected, unsigned requests) {
		test = name;
		calls = 0;
		std::printf ("\n%s", name);
#ifdef _WIN32
		CHECK (SetEnvironmentVariableA ("FLASH_CASE", name));
#else
		CHECK (!setenv ("FLASH_CASE", name, 1));
		if (simulated)
			topology (name);
#endif
		rp_report_impl report;
		report.device = true;
		auto status = h->device_tool->run (api.module, h->id, reinterpret_cast<rp_job> (&host),
			reinterpret_cast<rp_device> (&devices), test == "refresh" ? RP_DIAG_REFRESH : RP_DIAG_OPEN, &report);
		CHECK (!count || count () == requests);
		std::printf (" -> %d\n", status);
		CHECK (status == expected);
		if (!status)
		{
			CHECK (!report.finish () && !report.records.empty ());
			auto &row = report.records.back ().values;
			CHECK (row.size () == 8 && row[0].data == "Not provided" && row[1].type == RP_BYTES
				&& row[1].data == "\x2c\x68\x04\x4a\xa9\x01\x02\x03" && row[7].number == 295);
			puts (report.json ().c_str ());
		}
		else
			CHECK (report.records.empty ());
	};
	run ("usb", RP_E_UNSUPPORTED, 0);
	run ("raid", RP_E_UNSUPPORTED, 0);
	if (simulated)
	{
		for (auto name : { "bridge", "rotating", "vmd" })
			run (name, RP_E_UNSUPPORTED, 0);
		run ("wrong", RP_E_GONE, 0);
		run ("denied", RP_E_DENIED, 0);
		run ("cancel", RP_E_CANCELLED, 0);
		run ("reuse", RP_E_GONE, 1);
		run ("exception", RP_E_INTERNAL, 1);
		run ("valid", RP_OK, 1);
		run ("refresh", RP_OK, 1);
		for (auto name : { "model", "firmware", "empty", "hdd", "nvme" })
			run (name, RP_E_UNSUPPORTED, 1);
		for (auto name : { "short", "status" })
			run (name, RP_E_IO, 1);
		run ("checksum", RP_E_CORRUPT, 1);
#ifdef _WIN32
		for (auto name : { "offset", "nvme-short", "nvme-offset", "nvme-timeout" })
			run (name, RP_E_IO, 1);
#else
		run ("nvme-error", RP_E_IO, 1);
		fs::remove_all (std::getenv ("FLASH_SYS"));
#endif
		if (fs::is_regular_file ("ata.id"))
			run ("saved", RP_E_UNSUPPORTED, 1);
	}
	api.shutdown (api.module);
#ifdef _WIN32
	CHECK (FreeLibrary (lib));
#else
	CHECK (!dlclose (lib));
#endif
}

int main (int argc, char **argv)
{
	setvbuf (stdout, nullptr, _IONBF, 0);
	CHECK (argc == 3);
	load (argv[1], false);
#ifndef _WIN32
	char temp[] = "/tmp/flash-sys-XXXXXX";
	CHECK (mkdtemp (temp) && !setenv ("FLASH_SYS", temp, 1));
#endif
	load (argv[2], true);
	plugins::diagnostic disk, alias, ns, other, scan;
	CHECK (disk.reserve (1) && disk.bind ("disk1", "nvme2"));
	CHECK (alias.reserve (2) && !alias.bind ("disk1", "nvme3"));
	CHECK (ns.reserve (3) && !ns.bind ("disk3", "nvme2"));
	CHECK (other.reserve (4) && other.bind ("disk4", "nvme3"));
	CHECK (!scan.reserve (0, true));
	puts ("PASS load, ABI, simulated Identify, controller and alias conflicts");
}
