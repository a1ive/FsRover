// SPDX-License-Identifier: GPL-3.0-or-later
#include "health.h"
#include <cstring>
#include <smartmon/ata.h>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <winioctl.h>
#include <ntddscsi.h>
#else
#include "../../common/plugin/linux_block.h"
#include <linux/nvme_ioctl.h>
#include <scsi/sg.h>
#include <sys/ioctl.h>
#include <unistd.h>
#endif

namespace health
{
namespace
{
struct scsi_request
{
	uint8_t cdb[16] {};
	uint8_t length = 10;
	uint32_t size = 4096;

	explicit scsi_request (command op)
	{
		switch (op)
		{
		case command::inquiry:
			cdb[0] = 0x12;
			length = 6;
			size = 36;
			cdb[4] = 36;
			break;
		case command::capacity:
			cdb[0] = 0x25;
			size = 8;
			break;
		case command::capacity16:
			cdb[0] = 0x9e;
			cdb[1] = 0x10;
			length = 16;
			size = 32;
			cdb[13] = 32;
			break;
		default:
			cdb[0] = 0x4d; // LOG SENSE, cumulative values
			cdb[2] = 0x40 | log_page (op);
			cdb[7] = 16;
		}
	}
};

struct task_file
{
	uint8_t feature = 0, count = 1, mid = 0, high = 0, code = ATA_SMART_CMD;
	explicit task_file (command op)
	{
		switch (op)
		{
		case command::identify: code = ATA_IDENTIFY_DEVICE; return;
		case command::status: feature = ATA_SMART_STATUS; count = 0; break;
		case command::attributes: feature = ATA_SMART_READ_VALUES; break;
		case command::thresholds: feature = ATA_SMART_READ_THRESHOLDS; break;
		default: throw rp_status (RP_E_UNSUPPORTED);
		}
		mid = 0x4f;
		high = 0xc2;
	}
};

#ifdef _WIN32
[[noreturn]] void failed ()
{
	switch (GetLastError ())
	{
	case ERROR_ACCESS_DENIED: case ERROR_PRIVILEGE_NOT_HELD: throw rp_status (RP_E_DENIED);
	case ERROR_NOT_SUPPORTED: case ERROR_INVALID_FUNCTION: throw rp_status (RP_E_UNSUPPORTED);
	case ERROR_DEVICE_NOT_CONNECTED: case ERROR_FILE_NOT_FOUND: throw rp_status (RP_E_GONE);
	default: throw rp_status (RP_E_IO);
	}
}

struct direct final : transport
{
	HANDLE handle = INVALID_HANDLE_VALUE;
	~direct () override { if (handle != INVALID_HANDLE_VALUE) CloseHandle (handle); }

	void open (const rp_device_info &disk)
	{
		// Explicit PhysicalDriveN is the Windows equivalent of smartmontools /dev/pdN.
		// The two pass-through IOCTLs require both access flags even for DATA_IN.
		require (disk.physical_number != UINT32_MAX, RP_E_UNSUPPORTED);
		auto name = L"\\\\.\\PhysicalDrive" + std::to_wstring (disk.physical_number);
		std::string_view bus = disk.bus;
		handle = CreateFileW (name.c_str (), bus == "nvme" ? 0 : GENERIC_READ | GENERIC_WRITE,
			FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
		if (handle == INVALID_HANDLE_VALUE)
			failed ();
		DWORD got;
		STORAGE_DEVICE_NUMBER_EX id {};
		require (DeviceIoControl (handle, IOCTL_STORAGE_GET_DEVICE_NUMBER_EX, nullptr, 0,
			&id, sizeof (id), &got, nullptr) && got >= sizeof (id) && id.Size >= sizeof (id)
			&& id.DeviceType == FILE_DEVICE_DISK && !id.PartitionNumber
			&& id.DeviceNumber == disk.physical_number && !IsEqualGUID (id.DeviceGuid, GUID_NULL), RP_E_GONE);
		STORAGE_PROPERTY_QUERY request { StorageDeviceProperty, PropertyStandardQuery };
		alignas (STORAGE_DEVICE_DESCRIPTOR) BYTE data[4096] {};
		auto desc = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR *> (data);
		require (DeviceIoControl (handle, IOCTL_STORAGE_QUERY_PROPERTY, &request, sizeof (request),
			data, sizeof (data), &got, nullptr) && got >= sizeof (*desc) && desc->Size >= sizeof (*desc)
			&& desc->Size <= got && !desc->DeviceType, RP_E_GONE);
		auto type = desc->BusType;
		require ((bus == "sata" && type == BusTypeSata) || (bus == "ata" && type == BusTypeAta)
			|| (bus == "nvme" && type == BusTypeNvme) || (bus == "scsi" && type == BusTypeScsi)
			|| (bus == "sas" && type == BusTypeSas), RP_E_GONE);
	}

	bytes read (command op) override
	{
		DWORD got = 0;
		if (op <= command::thresholds)
		{
			task_file t (op);
			struct packet { ATA_PASS_THROUGH_EX pass; alignas (8) BYTE data[512]; } p {};
			auto &a = p.pass;
			a.Length = sizeof (a);
			a.TimeOutValue = 10;
			a.CurrentTaskFile[0] = t.feature;
			a.CurrentTaskFile[1] = t.count;
			a.CurrentTaskFile[3] = t.mid;
			a.CurrentTaskFile[4] = t.high;
			a.CurrentTaskFile[6] = t.code;
			if (t.count)
			{
				a.AtaFlags = ATA_FLAGS_DATA_IN;
				a.DataTransferLength = sizeof (p.data);
				a.DataBufferOffset = offsetof (packet, data);
			}
			DWORD n = t.count ? sizeof (p) : sizeof (a);
			if (!DeviceIoControl (handle, IOCTL_ATA_PASS_THROUGH, &p, n, &p, n, &got, nullptr))
				failed ();
			require (got >= n && !(a.CurrentTaskFile[6] & 0xa1), RP_E_IO);
			if (!t.count)
				return { a.CurrentTaskFile[3], a.CurrentTaskFile[4] };
			require (a.DataTransferLength == sizeof (p.data), RP_E_IO);
			return { p.data, p.data + sizeof (p.data) };
		}
		if (op == command::controller || op == command::health_log)
		{
			bool identify = op == command::controller;
			DWORD size = identify ? 4096 : 512;
			alignas (STORAGE_PROTOCOL_DATA_DESCRIPTOR) BYTE data[sizeof (STORAGE_PROTOCOL_DATA_DESCRIPTOR) + 4096] {};
			auto req = reinterpret_cast<STORAGE_PROPERTY_QUERY *> (data);
			req->PropertyId = identify ? StorageAdapterProtocolSpecificProperty : StorageDeviceProtocolSpecificProperty;
			req->QueryType = PropertyStandardQuery;
			auto spec = reinterpret_cast<STORAGE_PROTOCOL_SPECIFIC_DATA *> (req->AdditionalParameters);
			spec->ProtocolType = ProtocolTypeNvme;
			spec->DataType = identify ? NVMeDataTypeIdentify : NVMeDataTypeLogPage;
			spec->ProtocolDataRequestValue = identify ? 1 : 2;
			spec->ProtocolDataOffset = sizeof (*spec);
			spec->ProtocolDataLength = size;
			DWORD n = sizeof (STORAGE_PROTOCOL_DATA_DESCRIPTOR) + size;
			if (!DeviceIoControl (handle, IOCTL_STORAGE_QUERY_PROPERTY, data, n, data, n, &got, nullptr))
				failed ();
			auto out = reinterpret_cast<const STORAGE_PROTOCOL_DATA_DESCRIPTOR *> (data);
			require (got >= sizeof (*out) && got <= n && out->Version == sizeof (*out)
				&& out->Size == sizeof (*out) && spec->ProtocolType == ProtocolTypeNvme
				&& spec->DataType == (identify ? NVMeDataTypeIdentify : NVMeDataTypeLogPage)
				&& spec->ProtocolDataOffset == sizeof (*spec) && spec->ProtocolDataLength == size
				&& got >= n, RP_E_IO);
			return { data + sizeof (*out), data + n };
		}

		scsi_request req (op);
		struct packet { SCSI_PASS_THROUGH pass; BYTE sense[64]; alignas (8) BYTE data[4096]; } p {};
		auto &s = p.pass;
		s.Length = sizeof (s);
		s.CdbLength = req.length;
		memcpy (s.Cdb, req.cdb, req.length);
		s.DataIn = SCSI_IOCTL_DATA_IN;
		s.TimeOutValue = 10;
		s.DataTransferLength = req.size;
		s.DataBufferOffset = offsetof (packet, data);
		s.SenseInfoOffset = offsetof (packet, sense);
		s.SenseInfoLength = sizeof (p.sense);
		if (!DeviceIoControl (handle, IOCTL_SCSI_PASS_THROUGH, &p, sizeof (p), &p, sizeof (p), &got, nullptr))
			failed ();
		require (!s.ScsiStatus && s.DataTransferLength <= req.size
			&& got >= offsetof (packet, data) + s.DataTransferLength, RP_E_IO);
		return { p.data, p.data + s.DataTransferLength };
	}
};
#else
struct direct final : transport
{
	int fd = -1;
	plugins::linux_block target;
	~direct () override { if (fd >= 0) close (fd); }

	void open (const rp_device_info &disk)
	{
		check (plugins::locate_block (disk, target));
		std::string_view bus = disk.bus;
		bool sata = false, sas = false;
		for (auto &part : target.sysfs)
		{
			auto &name = part.native ();
			require (!name.starts_with ("usb") && !name.starts_with ("virtio")
				&& !name.starts_with ("session"), RP_E_UNSUPPORTED);
			sata |= name.starts_with ("ata");
			sas |= name.starts_with ("port-") || name.starts_with ("end_device-");
		}
		require (target.nsid ? bus == "nvme" : sata ? bus == "ata" || bus == "sata"
			: bus == "scsi" || (bus == "sas" && sas), RP_E_UNSUPPORTED);
		check (plugins::open_block (target, fd));
	}

	int call (unsigned long type, void *request)
	{
		int rc = ioctl (fd, type, request);
		if (rc >= 0)
			return rc;
		switch (errno)
		{
		case EACCES: case EPERM: throw rp_status (RP_E_DENIED);
		case ENOTTY: case EOPNOTSUPP: throw rp_status (RP_E_UNSUPPORTED);
		case ENXIO: case ENODEV: throw rp_status (RP_E_GONE);
		default: throw rp_status (RP_E_IO);
		}
	}

	bytes read (command op) override
	{
		if (op == command::controller || op == command::health_log)
		{
			bool identify = op == command::controller;
			bytes data (identify ? 4096 : 512);
			nvme_admin_cmd cmd {};
			cmd.opcode = identify ? 6 : 2;
			cmd.nsid = identify ? 0 : UINT32_MAX;
			cmd.cdw10 = identify ? 1 : (127u << 16) | 2u;
			cmd.addr = reinterpret_cast<uintptr_t> (data.data ());
			cmd.data_len = data.size ();
			cmd.timeout_ms = 10000;
			require (call (NVME_IOCTL_ADMIN_CMD, &cmd) == 0, RP_E_IO);
			return data;
		}

		sg_io_hdr_t sg {};
		uint8_t sense[64] {}, cdb[16] {};
		sg.interface_id = 'S';
		sg.timeout = 10000;
		sg.mx_sb_len = sizeof (sense);
		sg.sbp = sense;
		sg.cmdp = cdb;
		if (op <= command::thresholds)
		{
			// Direct Linux libata only. SAT-16, PIO data-in or non-data SMART status.
			task_file t (op);
			sg.cmd_len = 16;
			cdb[0] = 0x85;
			cdb[1] = t.count ? 8 : 6;
			cdb[2] = t.count ? 0x0e : 0x20;
			cdb[4] = t.feature;
			cdb[6] = t.count;
			cdb[10] = t.mid;
			cdb[12] = t.high;
			cdb[14] = t.code;
			sg.dxfer_len = t.count * 512u;
		}
		else
		{
			scsi_request req (op);
			sg.cmd_len = req.length;
			memcpy (cdb, req.cdb, req.length);
			sg.dxfer_len = req.size;
		}
		bytes data (sg.dxfer_len);
		sg.dxfer_direction = data.empty () ? SG_DXFER_NONE : SG_DXFER_FROM_DEV;
		sg.dxferp = data.data ();
		call (SG_IO, &sg);
		require (!sg.host_status && sg.resid >= 0 && (unsigned) sg.resid <= data.size (), RP_E_IO);
		if (op == command::status)
		{
			// CHECK CONDITION with SAT ATA Return Descriptor.
			require (sg.status == 2 && (sg.driver_status == 0 || sg.driver_status == 8)
				&& sg.sb_len_wr >= 22 && sense[0] == 0x72 && sense[1] <= 1
				&& sense[7] >= 14 && sense[8] == 9 && sense[9] == 12
				&& !(sense[21] & 0xa1), RP_E_IO);
			return { sense[17], sense[19] };
		}
		require (!sg.status && !sg.driver_status, RP_E_IO);
		data.resize (data.size () - sg.resid);
		return data;
	}
};
#endif
}

void diagnose (const rp_host_api &host, rp_job job, rp_device device, rp_report report)
{
	auto info = [&]
	{
		require (!host.jobs->cancelled (job), RP_E_CANCELLED);
		rp_device_info disk {};
		disk.struct_size = sizeof (disk);
#ifdef _WIN32
		disk.abi_version = RP_ABI_1_0;
#else
		disk.abi_version = RP_ABI_1_2;
#endif
		check (host.devices->get_info (device, &disk));
		require (disk.struct_size >= RP_END (rp_device_info, physical_number) && disk.struct_size <= sizeof (disk)
			&& (disk.abi_version >> 16) == 1 && disk.kind == RP_DEVICE_PHYSICAL && disk.bus
			&& disk.identity && *disk.identity, RP_E_UNSUPPORTED);
		return disk;
	};
	auto disk = info ();
	std::string_view bus = disk.bus;
	require (bus == "ata" || bus == "sata" || bus == "scsi" || bus == "sas" || bus == "nvme", RP_E_UNSUPPORTED);
	direct drive;
	drive.open (disk);
	auto again = info ();
	require (!strcmp (disk.identity, again.identity) && bus == again.bus
		&& disk.physical_number == again.physical_number, RP_E_GONE);
	collect (host, disk, job, report, drive);
#ifndef _WIN32
	plugins::linux_block now;
	require (!plugins::locate_block (info (), now) && now == drive.target, RP_E_GONE);
#endif
}
}
