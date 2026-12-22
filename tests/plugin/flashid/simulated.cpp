// SPDX-License-Identifier: GPL-3.0-or-later
// Link in place of profiles.cpp and the platform TU in the test DLL only.
#define RP_BUILD_PLUGIN
#include "transport/identify.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <stdexcept>

#define CHECK(x) do { if (!(x)) { std::fprintf (stderr, "mock:%d %s\n", __LINE__, #x); std::abort (); } } while (0)

std::span<const flashid::profile> flashid::approved ()
{
	static constexpr profile test[] { { "Synthetic SATA", "TEST0001" } };
	return test;
}

namespace
{
std::string mode ()
{
#ifdef _WIN32
	char value[64] {};
	GetEnvironmentVariableA ("FLASH_CASE", value, sizeof (value));
	return value;
#else
	return std::getenv ("FLASH_CASE");
#endif
}

unsigned commands, handles;
void reply (void *out, bool sata)
{
	++commands;
	if (mode () == "exception")
		throw std::runtime_error ("simulated transport failure");
	auto page = static_cast<uint8_t *> (out);
	if (mode () == "saved")
	{
		std::ifstream f ("ata.id", std::ios::binary);
		CHECK (sata && f.read ((char *) page, 512));
		return;
	}
	if (!sata)
	{
		page[0] = 0x6f;
		page[1] = 0x12;
		memcpy (page + 24, "Synthetic NVMe", 14);
		memcpy (page + 64, "TEST0001", 8);
		return;
	}
	memset (page + 46, ' ', 48);
	memcpy (page + 46, mode () == "firmware" ? "ETTS0020" : "ETTS0010", 8);
	memcpy (page + 54, "yStnehit cASAT", 14);
	if (mode () == "model")
		page[69] = 'X';
	page[434] = mode () == "hdd" ? 0 : 1;
	if (mode () != "empty")
		memcpy (page + 294, "\x01\x2c\x68\x04\x4a\xa9\x01\x02\x03\xff", 10);
	if (mode () == "checksum")
		page[510] = 0xa5;
}
}

extern "C" RP_EXPORT unsigned tally ()
{
	fflush (stdout);
	CHECK (!handles);
	auto n = commands;
	commands = 0;
	return n;
}

#ifdef _WIN32
#include <winioctl.h>
#include <ntddscsi.h>
static HANDLE fake_open (const wchar_t *path, DWORD mask, DWORD share, void *, DWORD creation, DWORD flags, void *)
{
	CHECK (!wcscmp (path, L"\\\\.\\PhysicalDrive7") && share == 3 && creation == OPEN_EXISTING
		&& flags == (mode ().starts_with ("nvme") ? FILE_FLAG_OVERLAPPED : 0u));
	CHECK (mask == (mode ().starts_with ("nvme") ? 0 : GENERIC_READ | GENERIC_WRITE));
	if (mode () == "denied")
	{
		SetLastError (ERROR_ACCESS_DENIED);
		return INVALID_HANDLE_VALUE;
	}
	++handles;
	return reinterpret_cast<HANDLE> (17);
}

static int pending;
static void fake_close (HANDLE)
{
	CHECK (handles == 1 && !pending);
	--handles;
}

static LONG driver_query (HKEY, const wchar_t *port, const wchar_t *, DWORD, void *, void *out, DWORD *)
{
	CHECK (wcsstr (port, L"Scsi Port 2"));
	wcscpy_s (static_cast<wchar_t *> (out), 64, mode () == "vmd" ? L"iaStorVD"
		: mode ().starts_with ("nvme") ? L"stornvme" : L"storahci");
	return ERROR_SUCCESS;
}

static DWORD wait_request (HANDLE, DWORD ms)
{
	CHECK (ms == 10000 && pending == 1);
	return WAIT_TIMEOUT;
}
static BOOL cancel_request (HANDLE, OVERLAPPED *)
{
	CHECK (pending == 1);
	pending = 2;
	return TRUE;
}
static BOOL complete_request (HANDLE, OVERLAPPED *, DWORD *, BOOL wait)
{
	CHECK (pending == 2 && wait && handles == 1);
	pending = 0;
	return FALSE;
}

static BOOL request (HANDLE, DWORD code, void *in, DWORD, void *out, DWORD n, DWORD *got, OVERLAPPED *op)
{
	CHECK (!!op == mode ().starts_with ("nvme") && handles == 1);
	*got = n;
	auto test = mode ();
	auto bus = test.starts_with ("nvme") ? BusTypeNvme : BusTypeSata;
	printf (" ioctl=%lx", code);
	if (code == IOCTL_STORAGE_GET_DEVICE_NUMBER_EX)
	{
		auto id = static_cast<STORAGE_DEVICE_NUMBER_EX *> (out);
		id->DeviceNumber = test == "wrong" ? 8 : 7;
		id->DeviceGuid.Data1 = 23;
		id->DeviceType = FILE_DEVICE_DISK;
		id->Size = n;
	}
	else if (code == IOCTL_SCSI_GET_ADDRESS)
	{
		auto a = static_cast<SCSI_ADDRESS *> (out);
		a->Length = n;
		a->PortNumber = 2;
	}
	else if (code == IOCTL_ATA_PASS_THROUGH)
	{
		auto a = static_cast<ATA_PASS_THROUGH_EX *> (out);
		uint8_t expected[8] { 0, 1, 0, 0, 0, 0, 0xec, 0 };
		CHECK (in == out && bus == BusTypeSata && a->TimeOutValue == 10 && a->AtaFlags == ATA_FLAGS_DATA_IN
			&& !memcmp (a->CurrentTaskFile, expected, 8) && a->DataTransferLength == 512
			&& a->DataBufferOffset + 512 == n);
		printf (" ATA=ec/512");
		reply (static_cast<uint8_t *> (out) + a->DataBufferOffset, true);
		a->CurrentTaskFile[6] = test == "status" ? 0x51 : 0x50;
		if (test == "short") --a->DataTransferLength;
		if (test == "offset") ++a->DataBufferOffset;
	}
	else
	{
		CHECK (code == IOCTL_STORAGE_QUERY_PROPERTY);
		auto q = static_cast<STORAGE_PROPERTY_QUERY *> (in);
		CHECK (q->QueryType == PropertyStandardQuery);
		printf ("/%u", (unsigned) q->PropertyId);
		switch (q->PropertyId)
		{
		case StorageDeviceProperty:
		{
			auto d = static_cast<STORAGE_DEVICE_DESCRIPTOR *> (out);
			d->Size = sizeof (*d);
			d->BusType = bus;
			break;
		}
		case StorageAdapterProperty:
		{
			auto d = static_cast<STORAGE_ADAPTER_DESCRIPTOR *> (out);
			d->Size = n;
			d->BusType = static_cast<BYTE> (test == "bridge" ? BusTypeUsb : bus);
			break;
		}
		case StorageDeviceSeekPenaltyProperty:
		{
			auto d = static_cast<DEVICE_SEEK_PENALTY_DESCRIPTOR *> (out);
			d->Size = n;
			d->IncursSeekPenalty = test == "rotating";
			break;
		}
		case StorageAdapterProtocolSpecificProperty:
		{
			auto d = static_cast<STORAGE_PROTOCOL_DATA_DESCRIPTOR *> (out);
			auto &s = d->ProtocolSpecificData;
			CHECK (in == out && bus == BusTypeNvme && s.ProtocolType == ProtocolTypeNvme
				&& s.DataType == NVMeDataTypeIdentify && s.ProtocolDataRequestValue == 1
				&& !s.ProtocolDataRequestSubValue && s.ProtocolDataOffset == sizeof (s)
				&& s.ProtocolDataLength == 4096 && n == sizeof (*d) + 4096);
			printf (" NVMe=06/1/4096");
			reply (d + 1, false);
			d->Size = d->Version = sizeof (*d);
			if (test == "nvme-timeout")
			{
				pending = 1;
				SetLastError (ERROR_IO_PENDING);
				return FALSE;
			}
			if (test == "nvme-short") --*got;
			if (test == "nvme-offset") ++s.ProtocolDataOffset;
			break;
		}
		default: CHECK (false);
		}
	}
	return TRUE;
}

#define WaitForSingleObject wait_request
#define CancelIoEx cancel_request
#define GetOverlappedResult complete_request
#define CreateFileW fake_open
#define CloseHandle fake_close
#define RegGetValueW driver_query
#define DeviceIoControl request
#include "../../../plugins/flashid/transport/windows.cpp"
#else
#include <linux/nvme_ioctl.h>
#include <scsi/sg.h>
#include <sys/ioctl.h>
#include <unistd.h>
namespace plugins
{
static rp_status fake_locate (const rp_device_info &d, linux_block &target)
{
	return locate_block (d, target, std::filesystem::canonical (std::getenv ("FLASH_SYS")));
}
static rp_status fake_open (const linux_block &, int &file)
{
	if (mode () == "denied")
		return RP_E_DENIED;
	++handles;
	file = 17;
	return RP_OK;
}
}
static void fake_close (int fd)
{
	CHECK (fd == 17 && handles == 1);
	--handles;
}
static int request (int fd, unsigned long type, void *arg)
{
	CHECK (fd == 17 && handles == 1);
	printf (" ioctl=%lx", type);
	if (type == SG_IO)
	{
		auto s = static_cast<sg_io_hdr_t *> (arg);
		uint8_t cdb[16] { 0x85, 8, 0x0e, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0xec };
		CHECK (s->timeout == 10000 && s->dxfer_direction == SG_DXFER_FROM_DEV
			&& s->cmd_len == 16 && !memcmp (s->cmdp, cdb, 16) && s->dxfer_len == 512);
		printf (" ATA=ec/512");
		reply (s->dxferp, true);
		if (mode () == "short") s->resid = 1;
		if (mode () == "status") s->status = 2;
		return 0;
	}
	CHECK (type == NVME_IOCTL_ADMIN_CMD);
	auto c = static_cast<nvme_admin_cmd *> (arg);
	CHECK (c->opcode == 6 && c->cdw10 == 1 && !c->nsid && c->data_len == 4096 && c->timeout_ms == 10000);
	printf (" NVMe=06/1/4096");
	reply (reinterpret_cast<void *> (c->addr), false);
	return mode () == "nvme-error" ? 1 : 0;
}
#define locate_block fake_locate
#define open_block fake_open
#define close fake_close
#define ioctl(fd, code, ptr) ::request (fd, code, ptr)
#include "../../../plugins/flashid/transport/linux.cpp"
#endif
