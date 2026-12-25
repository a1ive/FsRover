// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../../common/plugin/linux_block.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fstream>
#include <sys/sysmacros.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { fprintf (stderr, "FAIL %d: %s\n", \
	__LINE__, #expr); std::exit (1); } } while (0)

namespace fs = std::filesystem;
using namespace plugins;

struct rp_device_impl
{
	linux_block snapshot;
	uint32_t version;
};

static rp_status get_info (rp_device device, rp_device_info *out)
{
	if (!out || (out->abi_version >> 16) != 1 || out->struct_size < RP_END (rp_device_info, physical_number))
		return RP_E_ABI;
	auto &d = device->snapshot;
	rp_device_info v {};
	v.struct_size = RP_END (rp_device_info, physical_number);
	v.abi_version = std::min (device->version, out->abi_version);
	v.kind = RP_DEVICE_PHYSICAL;
	v.bus = d.nsid ? "nvme" : "unknown";
	v.model = "";
	v.identity = "session-target";
	v.size = RP_UNKNOWN;
	v.physical_number = UINT32_MAX;
	if (v.abi_version >= RP_ABI_1_2 && out->struct_size >= RP_END (rp_device_info, disk_sequence))
	{
		v.struct_size = RP_END (rp_device_info, disk_sequence);
		v.locator_flags = RP_LOC_BLOCK;
		v.block_major = major (d.number);
		v.block_minor = minor (d.number);
		v.disk_sequence = d.sequence;
	}
	memcpy (out, &v, v.struct_size);
	return RP_OK;
}

static rp_status query (rp_device, rp_job, uint32_t, void *, uint32_t, uint32_t *got)
{
	if (!got)
		return RP_E_INVALID;
	*got = 0;
	return RP_E_UNSUPPORTED;
}

static void cross_load (const char *path, rp_device device, uint32_t minimum)
{
	auto lib = dlopen (path, RTLD_NOW | RTLD_LOCAL);
	CHECK (lib);
	auto init = reinterpret_cast<rp_init_fn> (dlsym (lib, "rover_plugin_init"));
	CHECK (init);
	for (auto abi : { RP_ABI_1_0, RP_ABI_1_1, RP_ABI_1_2 })
	{
		device->version = abi;
		rp_device_api devices { sizeof (devices), abi, get_info, query };
		rp_job_api jobs { sizeof (jobs), RP_ABI_1_0, [] (rp_job) { return 0u; },
			[] (rp_job, uint64_t, uint64_t) {}, [] (rp_job, const char *) {} };
		rp_host_api host { sizeof (host), abi, "en", &jobs, nullptr, nullptr, &devices };
		rp_plugin_api api {};
		api.struct_size = sizeof (api);
		api.abi_version = abi;
		auto status = init (abi, &host, &api);
		if (abi < minimum)
		{
			CHECK (status == RP_E_ABI);
			continue;
		}
		CHECK (!status && api.abi_version == minimum);
		const rp_handler *h = nullptr;
		CHECK (!api.get_handler (api.module, 0, &h) && h && h->device_tool);
		CHECK (h->device_tool->run (api.module, h->id, nullptr, device, RP_DIAG_OPEN, nullptr)
			== RP_E_UNSUPPORTED);
		api.shutdown (api.module);
	}
	CHECK (!dlclose (lib));
}

int main (int argc, char **argv)
{
	char tmp[] = "/tmp/rover-device-XXXXXX";
	CHECK (mkdtemp (tmp));
	fs::path sys = tmp;
	auto ctrl = sys / "devices/pci/nvme/nvme2";
	auto ns = ctrl / "nvme2n7";
	for (auto &dir : { ns, sys / "dev/block", sys / "block", sys / "class/nvme" })
		fs::create_directories (dir);
	fs::create_directory_symlink (ctrl, sys / "class/nvme/nvme2");
	fs::create_directory_symlink (ctrl, ns / "device");
	fs::create_directory_symlink (ns, sys / "dev/block/259:5");
	fs::create_directory_symlink (ns, sys / "block/nvme2n7");
	std::ofstream (ns / "dev") << "259:5\n";
	std::ofstream (ns / "nsid") << "42\n";
	std::ofstream (ns / "diskseq") << "740\n";
	rp_device_impl device {};
	CHECK (!resolve_block (makedev (259, 5), device.snapshot, sys));
	CHECK (device.snapshot.controller == ctrl && device.snapshot.nsid == 42);
	CHECK (device.snapshot.node () == "/dev/nvme2n7");
	linux_block actual;
	rp_device_info info {};
	for (auto version : { RP_ABI_1_0, RP_ABI_1_1, RP_ABI_1_2 })
		for (uint32_t cap = 8; cap <= sizeof (info); ++cap)
		{
			device.version = version;
			memset (&info, 0xa5, sizeof (info));
			info.struct_size = cap;
			info.abi_version = RP_ABI_1_2;
			auto status = get_info (&device, &info);
			if (cap < RP_END (rp_device_info, physical_number))
				CHECK (status == RP_E_ABI);
			else
			{
				CHECK (!status && info.struct_size <= cap && info.abi_version == version);
				CHECK (info.physical_number == UINT32_MAX);
				bool full = version == RP_ABI_1_2 && cap >= RP_END (rp_device_info, disk_sequence);
				CHECK (locate_block (info, actual, sys) == (full ? RP_OK : RP_E_UNSUPPORTED));
			}
			for (size_t i = cap; i < sizeof (info); ++i)
				CHECK (reinterpret_cast<unsigned char *> (&info)[i] == 0xa5);
		}
	CHECK (actual == device.snapshot);
	const char *bus = nullptr;
	std::ofstream (ctrl / "transport") << "tcp\n";
	CHECK (select_block (actual.number, 740, actual, bus, sys) == RP_E_UNSUPPORTED);
	std::ofstream (ctrl / "transport") << "pcie\n";
	CHECK (!select_block (actual.number, 740, actual, bus, sys) && !strcmp (bus, "nvme"));
	CHECK (select_block (actual.number, 0, actual, bus, sys) == RP_E_UNSUPPORTED);
	CHECK (direct_bus (actual, "nvme") && !direct_bus (actual, "scsi"));
	linux_block disk;
	auto test = [&] (const char *path, const char *bus)
	{
		disk.sysfs = sys / "devices/pci" / path / "host1/target1:0:0/1:0:0:0/block/sda";
		return direct_bus (disk, bus);
	};
	CHECK (test ("ata1", "sata") && !test ("ata1", "scsi"));
	CHECK (test ("port-1/end_device-1", "sas") && test ("", "scsi"));
	CHECK (!test ("ata1/end_device-1", "sata") && !test ("", "sas"));
	for (auto bus : { "sata", "ata", "scsi", "sas", "nvme", "usb" })
		CHECK (!test ("usb1/1-2/1-2:1.0", bus) && !test ("usb1/ata1", bus)
			&& !test ("virtio2", bus) && !test ("session2", bus));
	auto adapter = sys / "devices/pci/adapter";
	fs::create_directories (adapter);
	fs::create_symlink ("../../bus/vmbus", adapter / "subsystem");
	CHECK (!test ("adapter", "scsi"));
	fs::remove (adapter / "subsystem");
	fs::create_symlink ("../../bus/pci", adapter / "subsystem");
	std::ofstream (adapter / "class") << "0x010400\n";
	CHECK (!test ("adapter", "scsi"));
	disk.sysfs = sys / "devices/pci/block/sda";
	CHECK (!direct_bus (disk, "scsi"));
	puts ("PASS Linux USB/UAS ancestry, conflicting and missing transport mappings");
	info.locator_flags = 0;
	CHECK (locate_block (info, actual, sys) == RP_E_UNSUPPORTED);
	info.locator_flags = RP_LOC_BLOCK;
	info.abi_version = RP_ABI_1_1;
	CHECK (locate_block (info, actual, sys) == RP_E_UNSUPPORTED);
	info.abi_version = RP_ABI_1_2;
	struct stat st {};
	st.st_mode = S_IFBLK;
	st.st_rdev = actual.number;
	CHECK (!verify_block (actual, st, 740));
	CHECK (verify_block (actual, st, 741) == RP_E_GONE);
	st.st_rdev = makedev (259, 6);
	CHECK (verify_block (actual, st, 740) == RP_E_GONE);
	st.st_mode = S_IFREG;
	st.st_rdev = actual.number;
	CHECK (verify_block (actual, st, 740) == RP_E_GONE);
	std::ofstream (ns / "diskseq") << "741\n";
	CHECK (select_block (actual.number, 740, actual, bus, sys) == RP_E_GONE);
	CHECK (locate_block (info, actual, sys) == RP_E_GONE);
	std::ofstream (ns / "diskseq") << "740\n";
	std::ofstream (ns / "nsid") << "43\n";
	CHECK (!locate_block (info, actual, sys) && actual != device.snapshot);
	fs::remove (ns / "device");
	fs::create_directory_symlink (sys, ns / "device");
	CHECK (locate_block (info, actual, sys) == RP_E_GONE);
	std::ofstream (ns / "partition") << "1\n";
	CHECK (resolve_block (actual.number, actual, sys) == RP_E_UNSUPPORTED);
	fs::remove (sys / "dev/block/259:5");
	CHECK (locate_block (info, actual, sys) == RP_E_GONE);
	fs::remove_all (sys);
	cross_load ("./plugins/smart/smart.so", &device, RP_ABI_1_2);
	if (argc == 2)
		cross_load (argv[1], &device, RP_ABI_1_0);
	printf ("PASS ABI 1.0/1.1/1.2, size=%zu, offsets=%zu/%zu/%zu/%zu/%zu, diskseq, NVMe, node reuse\n",
		sizeof (info), offsetof (rp_device_info, physical_number), offsetof (rp_device_info, locator_flags),
		offsetof (rp_device_info, block_major), offsetof (rp_device_info, block_minor),
		offsetof (rp_device_info, disk_sequence));
}
