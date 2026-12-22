// SPDX-License-Identifier: GPL-3.0-or-later
#include "plugindevice.h"
#include "../common/plugin/windows_disk.h"
#include <winioctl.h>
#include <ntddscsi.h>
#include <charconv>
#include <cstring>

namespace plugins
{
namespace
{
std::atomic<uint64_t> selection { 1 };
thread_local const disk_target *borrowed;
thread_local bool described;
thread_local rp_status revoked;

uint32_t number (const backend_diskent &d)
{
	if (d.dev_id != BACKEND_DEV_WINDISK || d.is_partition || !d.name.starts_with ("hd")
		|| d.name.size () < 3 || (d.name.size () > 3 && d.name[2] == '0'))
		return UINT32_MAX;
	uint32_t n;
	auto end = d.name.data () + d.name.size ();
	auto parsed = std::from_chars (d.name.data () + 2, end, n);
	return parsed.ec == std::errc () && parsed.ptr == end ? n : UINT32_MAX;
}

std::wstring physical (uint32_t n)
{
	return L"PhysicalDrive" + std::to_wstring (n);
}

std::wstring object_name (uint32_t n)
{
	wchar_t name[512];
	if (QueryDosDeviceW (physical (n).c_str (), name, ARRAYSIZE (name)))
		return name;
	return {};
}

rp_status RP_CALL info (rp_device token, rp_device_info *out)
{
	if (!borrowed || token != reinterpret_cast<rp_device> (binding.token) || !out)
		return RP_E_INVALID;
	if (out->struct_size < RP_END (rp_device_info, physical_number) || (out->abi_version >> 16) != 1)
		return RP_E_ABI;
	auto &d = *borrowed;
	if (device_cancelled (binding.token))
		return revoked ? revoked : RP_E_CANCELLED;
	// The plugin calls again with its own target handle open. Verify the
	// original instance without mutating any strings borrowed on first use.
	if (described)
	{
		try
		{
			auto copy = d;
			if (auto status = verify_disk (copy))
				return status;
		}
		catch (...) { return RP_E_NOMEM; }
	}
	described = true;
	rp_device_info v { RP_END (rp_device_info, physical_number), RP_ABI_1_0,
		RP_DEVICE_PHYSICAL, 0, d.bus.c_str (), d.model.c_str (), d.identity.c_str (), d.size, d.number };
	memcpy (out, &v, v.struct_size);
	return RP_OK;
}

rp_status RP_CALL query (rp_device token, rp_job job, uint32_t, void *, uint32_t, uint32_t *got)
{
	if (!got)
		return RP_E_INVALID;
	*got = 0;
	if (!borrowed || token != reinterpret_cast<rp_device> (binding.token) || job != binding.token)
		return RP_E_INVALID;
	return RP_E_UNSUPPORTED;
}
}

// Called at protocol checkpoints, including immediately after blocked I/O.
// A transient failure revokes this borrow even if the next token query succeeds.
uint32_t RP_CALL device_cancelled (rp_job token)
{
	if (!borrowed || token != binding.token)
		return 1;
	if (!revoked)
	{
		if (!current (*borrowed))
			revoked = RP_E_GONE;
		else if (!devices_allowed ())
			revoked = RP_E_DENIED;
	}
	return revoked || binding.task->cancelled;
}

const rp_device_api devices { sizeof (devices), RP_ABI_1_0, info, query };

std::wstring disk_object (const backend_diskent &d)
{
	// Record the existing DOS mapping without opening or scanning any drive.
	auto n = number (d);
	return n != UINT32_MAX && devices_allowed () ? object_name (n) : std::wstring ();
}

uint64_t selection_epoch () { return selection.load (); }
void selection_changed () { ++selection; }

bool current (const disk_target &d)
{
	return d.selection == selection_epoch () && d.generation == generation ();
}

std::shared_ptr<disk_target> select_disk (const backend_diskent &disk)
{
	auto n = number (disk);
	if (n == UINT32_MAX || disk.disk_object.empty () || disk.disk_generation != generation () || !devices_allowed ())
		return {};
	auto d = std::make_shared<disk_target> ();
	d->number = n;
	d->size = disk.size;
	d->object = disk.disk_object;
	d->generation = disk.disk_generation;
	d->selection = selection_epoch ();
	static std::atomic<uint64_t> sequence {};
	d->identity = "disk-" + std::to_string (++sequence);
	return d;
}

rp_status verify_disk (disk_target &d)
{
	if (!devices_allowed ())
		return RP_E_DENIED;
	if (!current (d) || object_name (d.number) != d.object)
		return RP_E_GONE;
	struct closer
	{
		HANDLE file;
		~closer () { if (file != INVALID_HANDLE_VALUE) CloseHandle (file); }
	} drive { CreateFileW ((L"\\\\.\\" + physical (d.number)).c_str (), 0,
		FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr) };
	STORAGE_DEVICE_NUMBER_EX id {};
	DWORD bytes;
	if (drive.file == INVALID_HANDLE_VALUE)
		return GetLastError () == ERROR_ACCESS_DENIED ? RP_E_DENIED : RP_E_GONE;
	if (!DeviceIoControl (drive.file, IOCTL_STORAGE_GET_DEVICE_NUMBER_EX, nullptr, 0,
			&id, sizeof (id), &bytes, nullptr) || bytes < sizeof (id) || id.Size < sizeof (id)
		|| id.DeviceType != FILE_DEVICE_DISK || id.DeviceNumber != d.number
		|| id.PartitionNumber != 0 || IsEqualGUID (id.DeviceGuid, GUID_NULL)
		|| (!IsEqualGUID (d.instance, GUID_NULL) && !IsEqualGUID (d.instance, id.DeviceGuid)))
		return RP_E_GONE;

	STORAGE_PROPERTY_QUERY request { StorageDeviceProperty, PropertyStandardQuery };
	alignas (STORAGE_DEVICE_DESCRIPTOR) BYTE data[4096] {};
	auto desc = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR *> (data);
	if (!DeviceIoControl (drive.file, IOCTL_STORAGE_QUERY_PROPERTY, &request, sizeof (request),
			data, sizeof (data), &bytes, nullptr) || bytes < sizeof (*desc) || bytes > sizeof (data)
		|| desc->Size < sizeof (*desc) || desc->Size > bytes
		|| object_name (d.number) != d.object || !current (d))
		return RP_E_GONE;
	auto bus = direct_bus (drive.file, desc->BusType);
	if (!bus || desc->DeviceType != 0)
		return d.bus.empty () ? RP_E_UNSUPPORTED : RP_E_GONE;
	if (!d.bus.empty () && d.bus != bus)
		return RP_E_GONE;
	std::string controller;
	if (!strcmp (bus, "nvme"))
	{
		SCSI_ADDRESS address {};
		controller = DeviceIoControl (drive.file, IOCTL_SCSI_GET_ADDRESS, nullptr, 0,
			&address, sizeof (address), &bytes, nullptr) && bytes == sizeof (address)
			&& address.Length == sizeof (address) ? std::to_string (address.PortNumber) : "*";
	}
	if (!d.bus.empty () && controller != d.controller)
		return RP_E_GONE;
	d.controller = std::move (controller);
	d.instance = id.DeviceGuid;
	d.bus = bus;
	auto offset = desc->ProductIdOffset;
	std::string model;
	if (offset && offset < desc->Size)
	{
		auto product = reinterpret_cast<const char *> (data + offset);
		auto len = strnlen (product, desc->Size - offset);
		if (len < desc->Size - offset && MultiByteToWideChar (CP_UTF8, MB_ERR_INVALID_CHARS, product, (int) len, nullptr, 0))
			model.assign (product, len);
	}
	if (!d.model.empty () && model != d.model)
		return RP_E_GONE;
	d.model = std::move (model);
	return RP_OK;
}

rp_status bind_disk (diagnostic &access, disk_target &disk)
{
	if (auto status = verify_disk (disk))
		return status;
	std::string id (reinterpret_cast<const char *> (&disk.instance), sizeof (disk.instance));
	return access.bind (std::move (id), disk.controller) ? RP_OK : RP_E_BUSY;
}

rp_status run_device (const rp_handler &handler, rp_module module, rp_job job,
	const disk_target &disk, uint32_t action, rp_report report)
{
	auto token = next_token ();
	if (!token)
		return RP_E_LIMIT;
	struct reset
	{
		~reset ()
		{
			borrowed = nullptr;
			binding = {};
			report_token = report_target = nullptr;
		}
	} scope;
	binding = { nullptr, token, job };
	borrowed = &disk;
	described = false;
	revoked = RP_OK;
	report->device = true;
	report_target = report;
	report_token = reinterpret_cast<rp_report> (token);
	auto status = handler.device_tool->run (module, handler.id, token, reinterpret_cast<rp_device> (token),
		action, report_token);
	return revoked ? revoked : status;
}
}
