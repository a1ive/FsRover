// SPDX-License-Identifier: GPL-3.0-or-later
#include "identify.h"
#include <fstream>
#include <linux/nvme_ioctl.h>
#include <scsi/sg.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace flashid
{
namespace
{
bool native_ssd (const plugins::linux_block &d)
{
	namespace fs = std::filesystem;
	std::string value;
	if (!std::getline (std::ifstream (d.sysfs / "queue/rotational"), value) || value != "0")
		return false;
	if (d.nsid && (!std::getline (std::ifstream (d.controller / "transport"), value) || value != "pcie"))
		return false;
	bool native = false;
	for (auto path = d.sysfs.parent_path (); path != path.root_path (); path = path.parent_path ())
	{
		std::error_code ec;
		if (!fs::exists (path / "driver", ec))
		{
			if (ec)
				return false;
			continue;
		}
		auto driver = fs::canonical (path / "driver", ec).filename ();
		if (ec || driver == "vmd" || driver == "virtio-pci")
			return false;
		native |= driver == (d.nsid ? "nvme" : "ahci");
	}
	return native;
}
}

drive::~drive () { if (fd >= 0) close (fd); }

void drive::open (const rp_device_info &disk)
{
	check (plugins::locate_block (disk, target));
	require (plugins::direct_bus (target, disk.bus) && native_ssd (target), RP_E_UNSUPPORTED);
	sata = !target.nsid;
	check (plugins::open_block (target, fd));
}

void drive::verify (const rp_device_info &disk)
{
	plugins::linux_block current;
	require (!plugins::locate_block (disk, current) && current == target && native_ssd (current), RP_E_GONE);
}

std::vector<uint8_t> drive::identify ()
{
	auto send = [&] (unsigned long request, void *arg) {
		int rc = ioctl (fd, request, arg);
		if (rc < 0)
			switch (errno)
			{
			case EACCES: case EPERM: throw rp_status (RP_E_DENIED);
			case EOPNOTSUPP: case ENOTTY: throw rp_status (RP_E_UNSUPPORTED);
			case ENODEV: case ENXIO: throw rp_status (RP_E_GONE);
			default: throw rp_status (RP_E_IO);
			}
		require (rc == 0, RP_E_IO);
	};
	std::vector<uint8_t> page (sata ? 512 : 4096);
	if (sata)
	{
		uint8_t sense[64] {}, cdb[16] { 0x85, 8, 0x0e, 0, 0, 0, 1 };
		cdb[14] = 0xec;
		sg_io_hdr_t sg {};
		sg.interface_id = 'S';
		sg.timeout = 10000;
		sg.cmd_len = sizeof (cdb);
		sg.cmdp = cdb;
		sg.mx_sb_len = sizeof (sense);
		sg.sbp = sense;
		sg.dxfer_direction = SG_DXFER_FROM_DEV;
		sg.dxferp = page.data ();
		sg.dxfer_len = page.size ();
		send (SG_IO, &sg);
		require (!sg.status && !sg.host_status && !sg.driver_status && !sg.resid
			&& (sg.info & SG_INFO_OK_MASK) == SG_INFO_OK, RP_E_IO);
	}
	else
	{
		nvme_admin_cmd cmd {};
		cmd.opcode = 6;
		cmd.cdw10 = 1;
		cmd.addr = reinterpret_cast<uintptr_t> (page.data ());
		cmd.data_len = page.size ();
		cmd.timeout_ms = 10000;
		send (NVME_IOCTL_ADMIN_CMD, &cmd);
	}
	return page;
}
}
