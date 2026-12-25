// SPDX-License-Identifier: GPL-3.0-or-later
// Standalone Windows test. The only protocol request is Get Log Page 05h.
#include <windows.h>
#include <winioctl.h>
#include <ntddscsi.h>
#include <nvme.h>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <string>

namespace
{
static_assert (sizeof (NVME_COMMAND_EFFECTS_LOG) == 4096);
static_assert (offsetof (NVME_COMMAND_EFFECTS_LOG, IOCS) == 1024);

struct device
{
	HANDLE file;
	~device () { CloseHandle (file); }

	void query (DWORD code, void *in, DWORD size, void *out, DWORD expected)
	{
		OVERLAPPED op {};
		DWORD got = 0;
		if (!DeviceIoControl (file, code, in, size, out, expected, &got, &op))
		{
			if (GetLastError () != ERROR_IO_PENDING)
				throw GetLastError ();
			// No other outstanding request on this private handle.
			if (WaitForSingleObject (file, 10000) != WAIT_OBJECT_0)
			{
				CancelIoEx (file, &op);
				GetOverlappedResult (file, &op, &got, TRUE);
				throw DWORD (ERROR_TIMEOUT);
			}
			if (!GetOverlappedResult (file, &op, &got, FALSE))
				throw GetLastError ();
		}
		if (got != expected)
			throw "short or oversized response";
	}

	GUID verify (DWORD number, DWORD port)
	{
		STORAGE_DEVICE_NUMBER_EX id {};
		query (IOCTL_STORAGE_GET_DEVICE_NUMBER_EX, nullptr, 0, &id, sizeof (id));
		if (id.Size != sizeof (id) || id.DeviceType != FILE_DEVICE_DISK || id.PartitionNumber
			|| id.DeviceNumber != number || IsEqualGUID (id.DeviceGuid, GUID_NULL))
			throw "whole disk identity";
		STORAGE_PROPERTY_QUERY q { StorageAdapterProperty, PropertyStandardQuery };
		STORAGE_ADAPTER_DESCRIPTOR adapter {};
		query (IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof (q), &adapter, sizeof (adapter));
		if (adapter.Size != sizeof (adapter) || adapter.BusType != BusTypeNvme)
			throw "adapter";
		SCSI_ADDRESS addr {};
		query (IOCTL_SCSI_GET_ADDRESS, nullptr, 0, &addr, sizeof (addr));
		if (addr.Length != sizeof (addr) || addr.PortNumber != port)
			throw "port";
		auto key = L"HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port " + std::to_wstring (port);
		wchar_t driver[64] {};
		DWORD size = sizeof (driver);
		if (RegGetValueW (HKEY_LOCAL_MACHINE, key.c_str (), L"Driver", RRF_RT_REG_SZ,
			nullptr, driver, &size) != ERROR_SUCCESS || _wcsicmp (driver, L"stornvme"))
			throw "driver";
		return id.DeviceGuid;
	}
};

struct packet
{
	STORAGE_PROTOCOL_DATA_DESCRIPTOR desc;
	NVME_COMMAND_EFFECTS_LOG log;
};

void validate (const packet &p)
{
	const auto &s = p.desc.ProtocolSpecificData;
	if (p.desc.Version != sizeof (p.desc) || p.desc.Size != sizeof (p.desc)
		|| s.ProtocolType != ProtocolTypeNvme || s.DataType != NVMeDataTypeLogPage
		|| s.ProtocolDataRequestValue != NVME_LOG_PAGE_COMMAND_EFFECTS
		|| s.ProtocolDataRequestSubValue || s.ProtocolDataRequestSubValue2
		|| s.ProtocolDataRequestSubValue3 || s.ProtocolDataRequestSubValue4
		|| s.ProtocolDataOffset != sizeof (s) || s.ProtocolDataLength != sizeof (p.log))
		throw "unexpected protocol descriptor";
	if (!p.log.ACS[2].CSUPP || !p.log.ACS[6].CSUPP)
		throw "missing Get Log Page or Identify";
}

DWORD parse (std::string_view arg)
{
	DWORD value;
	auto end = arg.data () + arg.size ();
	auto r = std::from_chars (arg.data (), end, value);
	if (r.ec != std::errc () || r.ptr != end || value == MAXDWORD)
		throw "invalid disk number or port";
	return value;
}
}

int main (int argc, char **argv)
try
{
	if (argc != 3)
		return 2;
	auto number = parse (argv[1]), port = parse (argv[2]);
	auto path = L"\\\\.\\PhysicalDrive" + std::to_wstring (number);
	device disk { CreateFileW (path.c_str (), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
		nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr) };
	if (disk.file == INVALID_HANDLE_VALUE)
		throw GetLastError ();
	auto guid = disk.verify (number, port);

	packet p {};
	static_assert (offsetof (packet, log) == sizeof (p.desc));
	auto q = reinterpret_cast<STORAGE_PROPERTY_QUERY *> (&p);
	q->PropertyId = StorageAdapterProtocolSpecificProperty;
	q->QueryType = PropertyStandardQuery;
	auto &s = p.desc.ProtocolSpecificData;
	s.ProtocolType = ProtocolTypeNvme;
	s.DataType = NVMeDataTypeLogPage;
	s.ProtocolDataRequestValue = NVME_LOG_PAGE_COMMAND_EFFECTS;
	s.ProtocolDataOffset = sizeof (s);
	s.ProtocolDataLength = sizeof (p.log);
	auto start = std::chrono::steady_clock::now ();
	disk.query (IOCTL_STORAGE_QUERY_PROPERTY, &p, sizeof (p), &p, sizeof (p));
	auto elapsed = std::chrono::duration<double, std::milli> (std::chrono::steady_clock::now () - start);
	validate (p);
	if (!IsEqualGUID (guid, disk.verify (number, port)))
		throw "device changed";
	FILE *f;
	if (fopen_s (&f, "effects.bin", "wbx"))
		throw "create output";
	auto saved = fwrite (&p.log, sizeof (p.log), 1, f);
	if (fclose (f) || saved != 1)
		throw "save output";
	printf ("hd%lu port=%lu log=05 bytes=%zu ms=%.3f\n", number, port, sizeof (p.log), elapsed.count ());
	for (unsigned i = 0; i < 256; ++i)
	{
		for (bool admin : { true, false })
		{
			auto e = admin ? p.log.ACS[i] : p.log.IOCS[i];
			if (e.AsUlong)
				printf ("%s %02X %08lX %lu %lu %lu %lu %lu %lu\n", admin ? "ACS" : "IOCS", i,
					e.AsUlong, e.CSUPP, e.LBCC, e.NCC, e.NIC, e.CCC, e.CSE);
		}
	}
	return 0;
}
catch (DWORD error) { printf ("Win32 error %lu\n", error); return 1; }
catch (const char *error) { puts (error); return 1; }
