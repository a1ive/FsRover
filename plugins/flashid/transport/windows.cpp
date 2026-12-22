// SPDX-License-Identifier: GPL-3.0-or-later
#include "identify.h"
#include <winioctl.h>
#include <ntddscsi.h>

namespace flashid
{
namespace
{
[[noreturn]] void failed ()
{
	switch (GetLastError ())
	{
	case ERROR_ACCESS_DENIED: case ERROR_PRIVILEGE_NOT_HELD: throw rp_status (RP_E_DENIED);
	case ERROR_NOT_SUPPORTED: case ERROR_INVALID_FUNCTION: throw rp_status (RP_E_UNSUPPORTED);
	case ERROR_DEVICE_NOT_CONNECTED: case ERROR_FILE_NOT_FOUND: case ERROR_NO_SUCH_DEVICE:
		throw rp_status (RP_E_GONE);
	default: throw rp_status (RP_E_IO);
	}
}
}

drive::~drive ()
{
	if (file != INVALID_HANDLE_VALUE)
		CloseHandle (file);
}

DWORD drive::control (DWORD code, void *input, DWORD size, void *out, DWORD capacity)
{
	// Only one request on this private handle. Even on timeout the stack
	// and reservation must survive until the driver completes the IRP.
	OVERLAPPED op {};
	DWORD n = 0;
	// Windows requires synchronous ATA pass-through. Its task file has
	// a device timeout. NVMe protocol property queries have no such field.
	if (!DeviceIoControl (file, code, input, size, out, capacity, &n, sata ? nullptr : &op))
	{
		if (sata || GetLastError () != ERROR_IO_PENDING)
			failed ();
		if (WaitForSingleObject (file, 10000) != WAIT_OBJECT_0)
		{
			CancelIoEx (file, &op);
			GetOverlappedResult (file, &op, &n, TRUE);
			throw rp_status (RP_E_IO);
		}
		if (!GetOverlappedResult (file, &op, &n, TRUE))
			failed ();
	}
	require (n <= capacity, RP_E_IO);
	return n;
}

void drive::open (const rp_device_info &disk)
{
	require (disk.physical_number != UINT32_MAX, RP_E_UNSUPPORTED);
	sata = std::string_view (disk.bus) == "sata";
	auto path = L"\\\\.\\PhysicalDrive" + std::to_wstring (disk.physical_number);
	// ATA_PASS_THROUGH requires both access flags even for DATA_IN.
	file = CreateFileW (path.c_str (), sata ? GENERIC_READ | GENERIC_WRITE : 0,
		FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, sata ? 0 : FILE_FLAG_OVERLAPPED, nullptr);
	if (file == INVALID_HANDLE_VALUE)
		failed ();
}

void drive::verify (const rp_device_info &disk)
{
	STORAGE_DEVICE_NUMBER_EX id {};
	require (control (IOCTL_STORAGE_GET_DEVICE_NUMBER_EX, nullptr, 0, &id, sizeof (id)) == sizeof (id)
		&& id.Size == sizeof (id) && id.DeviceType == FILE_DEVICE_DISK && !id.PartitionNumber
		&& disk.physical_number == id.DeviceNumber && !IsEqualGUID (id.DeviceGuid, GUID_NULL)
		&& (IsEqualGUID (instance, GUID_NULL) || IsEqualGUID (instance, id.DeviceGuid)), RP_E_GONE);
	instance = id.DeviceGuid;
	auto property = [&] (STORAGE_PROPERTY_ID key, void *out, DWORD capacity) {
		STORAGE_PROPERTY_QUERY query { key, PropertyStandardQuery };
		return control (IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof (query), out, capacity);
	};
	auto bus = sata ? BusTypeSata : BusTypeNvme;
	alignas (STORAGE_DEVICE_DESCRIPTOR) BYTE data[4096] {};
	auto d = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR *> (data);
	auto n = property (StorageDeviceProperty, data, sizeof (data));
	require (n >= sizeof (*d) && d->Size >= sizeof (*d) && d->Size <= n && !d->DeviceType
		&& !d->RemovableMedia && d->BusType == bus, RP_E_UNSUPPORTED);
	STORAGE_ADAPTER_DESCRIPTOR adapter {};
	require (property (StorageAdapterProperty, &adapter, sizeof (adapter)) == sizeof (adapter)
		&& adapter.Size == sizeof (adapter) && adapter.BusType == bus, RP_E_UNSUPPORTED);
	SCSI_ADDRESS address {};
	require (control (IOCTL_SCSI_GET_ADDRESS, nullptr, 0, &address, sizeof (address)) == sizeof (address)
		&& address.Length == sizeof (address), RP_E_UNSUPPORTED);
	auto key = L"HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port " + std::to_wstring (address.PortNumber);
	wchar_t driver[64] {};
	DWORD size = sizeof (driver);
	require (RegGetValueW (HKEY_LOCAL_MACHINE, key.c_str (), L"Driver", RRF_RT_REG_SZ,
		nullptr, driver, &size) == ERROR_SUCCESS && !_wcsicmp (driver, sata ? L"storahci" : L"stornvme"),
		RP_E_UNSUPPORTED);
	DEVICE_SEEK_PENALTY_DESCRIPTOR seek {};
	require (property (StorageDeviceSeekPenaltyProperty, &seek, sizeof (seek)) == sizeof (seek)
		&& seek.Size == sizeof (seek) && !seek.IncursSeekPenalty, RP_E_UNSUPPORTED);
}

std::vector<uint8_t> drive::identify ()
{
	if (sata)
	{
		struct packet { ATA_PASS_THROUGH_EX pass; alignas (8) BYTE data[512]; } p {};
		auto &a = p.pass;
		a.Length = sizeof (a);
		a.TimeOutValue = 10;
		a.AtaFlags = ATA_FLAGS_DATA_IN;
		a.DataTransferLength = sizeof (p.data);
		a.DataBufferOffset = offsetof (packet, data);
		a.CurrentTaskFile[1] = 1;
		a.CurrentTaskFile[6] = 0xec;
		require (control (IOCTL_ATA_PASS_THROUGH, &p, sizeof (p), &p, sizeof (p)) == sizeof (p)
			&& a.Length == sizeof (a) && a.DataBufferOffset == offsetof (packet, data)
			&& a.DataTransferLength == sizeof (p.data) && (a.CurrentTaskFile[6] & 0xe9) == 0x40, RP_E_IO);
		return { p.data, p.data + sizeof (p.data) };
	}
	struct packet { STORAGE_PROTOCOL_DATA_DESCRIPTOR desc; BYTE data[4096]; } p {};
	auto q = reinterpret_cast<STORAGE_PROPERTY_QUERY *> (&p);
	q->PropertyId = StorageAdapterProtocolSpecificProperty;
	q->QueryType = PropertyStandardQuery;
	auto &spec = p.desc.ProtocolSpecificData;
	spec.ProtocolType = ProtocolTypeNvme;
	spec.DataType = NVMeDataTypeIdentify;
	spec.ProtocolDataRequestValue = 1;
	spec.ProtocolDataOffset = sizeof (spec);
	spec.ProtocolDataLength = sizeof (p.data);
	require (control (IOCTL_STORAGE_QUERY_PROPERTY, &p, sizeof (p), &p, sizeof (p)) == sizeof (p)
		&& p.desc.Version == sizeof (p.desc) && p.desc.Size == sizeof (p.desc)
		&& spec.ProtocolType == ProtocolTypeNvme && spec.DataType == NVMeDataTypeIdentify
		&& spec.ProtocolDataRequestValue == 1 && spec.ProtocolDataOffset == sizeof (spec)
		&& spec.ProtocolDataLength == sizeof (p.data), RP_E_IO);
	return { p.data, p.data + sizeof (p.data) };
}
}
