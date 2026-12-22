// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <windows.h>
#include <winioctl.h>

namespace plugins
{
// The device and adapter can report different buses. Never treat a SCSI
// presentation alone as evidence of a direct target behind a USB adapter.
inline const char *direct_bus (HANDLE disk, STORAGE_BUS_TYPE type)
{
	switch (type)
	{
	case BusTypeAta: return "ata";
	case BusTypeSata: return "sata";
	case BusTypeNvme: return "nvme";
	case BusTypeScsi:
	case BusTypeSas:
	{
		STORAGE_PROPERTY_QUERY query { StorageAdapterProperty, PropertyStandardQuery };
		STORAGE_ADAPTER_DESCRIPTOR adapter {};
		DWORD bytes;
		if (!DeviceIoControl (disk, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof (query),
			&adapter, sizeof (adapter), &bytes, nullptr) || bytes < sizeof (adapter)
			|| adapter.Size < sizeof (adapter) || adapter.BusType != type)
			return nullptr;
		return type == BusTypeScsi ? "scsi" : "sas";
	}
	default:
		// No USB bridge has passed hardware qualification. Never use
		// drivedb matches, inquiry strings or "try SAT first" as access policy.
		return nullptr;
	}
}
}
