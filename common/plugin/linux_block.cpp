// SPDX-License-Identifier: GPL-3.0-or-later
#include "linux_block.h"
#include <charconv>
#include <fcntl.h>
#include <fstream>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/sysmacros.h>
#include <unistd.h>

namespace plugins
{
namespace fs = std::filesystem;
namespace
{
std::string line (const fs::path &path)
{
	std::ifstream file (path);
	std::string value;
	std::getline (file, value);
	return value;
}

template<typename T>
bool positive (const fs::path &path, T &value)
{
	auto s = line (path);
	auto end = s.data () + s.size ();
	auto r = std::from_chars (s.data (), end, value);
	return r.ec == std::errc () && r.ptr == end && value;
}
}

rp_status resolve_block (dev_t number, linux_block &out, const fs::path &sys)
{
	linux_block d;
	d.number = number;
	auto key = std::to_string (major (number)) + ":" + std::to_string (minor (number));
	std::error_code ec;
	d.sysfs = fs::canonical (sys / "dev/block" / key, ec);
	if (ec || line (d.sysfs / "dev") != key)
		return RP_E_GONE;
	auto relative = d.sysfs.lexically_relative (sys / "devices");
	if (relative.empty () || *relative.begin () == ".." || *relative.begin () == "virtual"
		|| fs::exists (d.sysfs / "partition", ec) || ec || !fs::is_directory (d.sysfs / "device", ec)
		|| !positive (d.sysfs / "diskseq", d.sequence))
		return RP_E_UNSUPPORTED;
	auto name = d.sysfs.filename ().string ();
	if (fs::canonical (sys / "block" / name, ec) != d.sysfs || ec)
		return RP_E_GONE;
	if (name.starts_with ("nvme"))
	{
		d.controller = fs::canonical (d.sysfs / "device", ec);
		if (ec || d.controller != d.sysfs.parent_path ()
			|| fs::canonical (sys / "class/nvme" / d.controller.filename (), ec) != d.controller || ec
			|| !name.starts_with (d.controller.filename ().string () + "n")
			|| !positive (d.sysfs / "nsid", d.nsid))
			return RP_E_GONE;
	}
	out = std::move (d);
	return RP_OK;
}

rp_status locate_block (const rp_device_info &info, linux_block &out, const fs::path &sys)
{
	if (info.abi_version < RP_ABI_1_2 || (info.abi_version >> 16) != 1
		|| info.struct_size < RP_END (rp_device_info, disk_sequence)
		|| info.kind != RP_DEVICE_PHYSICAL || !(info.locator_flags & RP_LOC_BLOCK)
		|| !info.disk_sequence)
		return RP_E_UNSUPPORTED;
	linux_block d;
	auto rc = resolve_block (makedev (info.block_major, info.block_minor), d, sys);
	if (rc || d.sequence != info.disk_sequence)
		return RP_E_GONE;
	out = std::move (d);
	return RP_OK;
}

rp_status verify_block (const linux_block &d, const struct stat &opened, uint64_t sequence)
{
	return S_ISBLK (opened.st_mode) && opened.st_rdev == d.number && sequence == d.sequence
		? RP_OK : RP_E_GONE;
}

bool direct_bus (const linux_block &target, std::string_view bus)
{
	// A USB/UAS disk also has a SCSI host and target. Check all ancestors
	// before accepting any transport inferred from the disk or host hint.
	bool ata = false, sas = false, host = false, scsi = false;
	for (auto &part : target.sysfs)
	{
		auto &name = part.native ();
		if (name.starts_with ("usb") || name.starts_with ("virtio")
			|| name.starts_with ("session") || name == "virtual")
			return false;
		ata |= name.starts_with ("ata");
		sas |= name.starts_with ("end_device-");
		host |= name.starts_with ("host");
		scsi |= name.starts_with ("target");
	}
	// Hyper-V presents a virtual disk as an ordinary SCSI target. Reject
	// virtual and RAID adapters before dispatch, even for root.
	for (auto p = target.sysfs.parent_path (); !p.empty () && p != p.root_path (); p = p.parent_path ())
	{
		std::error_code ec;
		auto subsystem = fs::read_symlink (p / "subsystem", ec).filename ();
		if (ec && ec != std::errc::no_such_file_or_directory)
			return false;
		if (subsystem == "vmbus" || subsystem == "xen" || subsystem == "virtio"
			|| (subsystem == "pci" && line (p / "class").starts_with ("0x0104")))
			return false;
	}
	if (target.nsid)
		return !ata && !sas && !scsi && bus == "nvme";
	if (!host || !scsi || (ata && sas))
		return false;
	if (ata)
		return bus == "ata" || bus == "sata";
	return bus == "scsi" || (sas && bus == "sas");
}

rp_status select_block (dev_t number, uint64_t sequence, linux_block &out, const char *&bus,
	const fs::path &sys)
{
	if (!sequence)
		return RP_E_UNSUPPORTED;
	linux_block d;
	if (resolve_block (number, d, sys) || d.sequence != sequence)
		return RP_E_GONE;
	if (d.nsid ? line (d.controller / "transport") != "pcie" : line (d.sysfs / "device/type") != "0")
		return RP_E_UNSUPPORTED;
	for (auto candidate : { "sata", "nvme", "sas", "scsi" })
		if (direct_bus (d, candidate))
		{
			bus = candidate;
			out = std::move (d);
			return RP_OK;
		}
	return RP_E_UNSUPPORTED;
}

rp_status open_block (const linux_block &target, int &fd)
{
	fd = -1;
	linux_block now;
	if (resolve_block (target.number, now) || now != target)
		return RP_E_GONE;
	auto file = open (target.node ().c_str (), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
	if (file < 0)
		return errno == EACCES || errno == EPERM ? RP_E_DENIED : RP_E_GONE;
	struct stat st {};
	uint64_t sequence;
	if (fstat (file, &st) || !S_ISBLK (st.st_mode) || st.st_rdev != target.number
		|| ioctl (file, BLKGETDISKSEQ, &sequence) || verify_block (target, st, sequence))
	{
		close (file);
		return RP_E_GONE;
	}
	fd = file;
	return RP_OK;
}
}
