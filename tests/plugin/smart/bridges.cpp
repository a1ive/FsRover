// SPDX-License-Identifier: GPL-3.0-or-later
// Offline only. Use the pinned upstream translators with a memory SCSI target.
// No system factory, path, real handle, autodetection or fallback protocol.
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable: 4267 4996)
#endif
#include <smartmon/dev_interface.h>
#include <smartmon/knowndrives.h>
#ifdef _MSC_VER
#pragma warning(pop)
#endif
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>

#define CHECK(x) do { if (!(x)) { fprintf (stderr, "FAIL bridge %d: %s\n", __LINE__, #x); std::exit (1); } } while (0)

namespace
{
using namespace smartmon;

struct offline final : smart_interface
{
	using smart_interface::get_snt_device;
	ata_device *get_ata_device (const char *, const char *) override { std::abort (); }
	scsi_device *get_scsi_device (const char *, const char *) override { std::abort (); }
	smart_device *autodetect_smart_device (const char *) override { std::abort (); }
};

struct packet
{
	std::array<uint8_t, 16> cdb;
	unsigned length;
};

struct memory_disk final : scsi_device
{
	const packet *expected = nullptr;
	bool active = false;

	explicit memory_disk (offline &api) : smart_device (&api, "memory", "scsi", "scsi") {}
	bool open () override { active = true; return true; }
	bool is_open () const override { return active; }
	bool close () override { CHECK (!expected); active = false; return true; }

	bool scsi_pass_through (scsi_cmnd_io *io) override
	{
		CHECK (active && expected && io->cmnd_len == 16);
		CHECK (!memcmp (io->cmnd, expected->cdb.data (), 16) && io->dxfer_len == expected->length);
		CHECK (io->dxfer_dir == (expected->length ? DXFER_FROM_DEVICE : DXFER_NONE));
		printf ("offline %s %u", expected->length ? "IN" : "NONE", expected->length);
		for (auto b : expected->cdb)
			printf (" %02x", b);
		puts ("");
		if (expected->length)
			memset (io->dxferp, 0x5a, expected->length);
		else
		{
			const uint8_t sense[] = { 0x72, 1, 0, 0x1d, 0, 0, 0, 14,
				9, 12, 0, 0, 0, 0, 0, 0, 0, 0x4f, 0, 0xc2, 0, 0x50 };
			CHECK (io->max_sense_len >= sizeof (sense));
			memcpy (io->sensep, sense, sizeof (sense));
			io->resp_sense_len = sizeof (sense);
			io->scsi_status = 2;
		}
		expected = nullptr;
		return true;
	}
};

void sat (offline &api)
{
	const packet trace[] = {
		{ { 0x85, 8, 14, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0xec }, 512 },
		{ { 0x85, 6, 0x2c, 0, 0xda, 0, 0, 0, 0, 0, 0x4f, 0, 0xc2, 0, 0xb0 }, 0 },
		{ { 0x85, 8, 14, 0, 0xd0, 0, 1, 0, 0, 0, 0x4f, 0, 0xc2, 0, 0xb0 }, 512 },
		{ { 0x85, 8, 14, 0, 0xd1, 0, 1, 0, 0, 0, 0x4f, 0, 0xc2, 0, 0xb0 }, 512 }
	};
	auto disk = new memory_disk (api);
	std::unique_ptr<ata_device> dev (api.get_sat_device ("sat,16", disk));
	CHECK (dev && dev->open ());
	for (auto &p : trace)
	{
		ata_cmd_in in;
		ata_cmd_out out;
		uint8_t data[512] {};
		in.in_regs.command = p.cdb[14];
		if (p.cdb[4])
		{
			in.in_regs.features = p.cdb[4];
			in.in_regs.lba_mid = 0x4f;
			in.in_regs.lba_high = 0xc2;
		}
		if (p.length)
			in.set_data_in (data, 1);
		else
			in.out_needed.lba_mid = in.out_needed.lba_high = true;
		disk->expected = &p;
		CHECK (dev->ata_pass_through (in, out) && !disk->expected);
		CHECK (p.length ? data[511] == 0x5a : out.out_regs.lba_mid == 0x4f && out.out_regs.lba_high == 0xc2);
	}
	CHECK (dev->close ());
}

void snt (offline &api, const char *type, packet identify, packet log)
{
	auto disk = new memory_disk (api);
	std::unique_ptr<nvme_device> dev (api.get_snt_device (type, disk));
	CHECK (dev && dev->open ());
	for (auto p : { identify, log })
	{
		uint8_t data[4096] {};
		nvme_cmd_in in;
		nvme_cmd_out out;
		bool id = p.length == 4096;
		in.set_data_in (id ? 6 : 2, data, p.length);
		in.nsid = id ? 0 : UINT32_MAX;
		in.cdw10 = id ? 1 : 0x007f0002;
		disk->expected = &p;
		CHECK (dev->nvme_pass_through (in, out) && !disk->expected && data[p.length - 1] == 0x5a);
	}
	CHECK (dev->close ());
}
}

void test_bridges ()
{
	// These are lookup results only. bcdDevice is not proof of firmware.
	auto lookup = [] (int vid, int pid, int rev, const char *type, int count = 1)
	{
		smartmon::usb_dev_info first, other;
		CHECK (smartmon::lookup_usb_device (vid, pid, rev, first, other) == count);
		CHECK (first.usb_type == type);
		printf ("drivedb %04x:%04x rev=%04x matches=%d [%s] [%s]\n",
			vid, pid, rev, count, type, other.usb_type.c_str ());
	};
	lookup (0x0bda, 0x9201, 0xf200, "sat");
	lookup (0x0bda, 0x9210, 0x2100, "sntrealtek");
	lookup (0x04e8, 0x61fd, 0x0100, "sntasmedia");
	lookup (0x04e8, 0x61fd, 5, "");
	lookup (0x04e8, 0x61fd, -1, "", 2);
	lookup (0x152d, 0x0539, 0x0100, "");
	lookup (0x152d, 0x0539, 0x0205, "sat");
	lookup (0x152d, 0x0539, 0x2803, "sat");
	lookup (0x152d, 0x0583, 0x0205, "sat");
	lookup (0x152d, 0x0583, 0x0213, "sntjmicron");
	lookup (0x152d, 0x0583, -1, "sat", 2);
	offline api;
	sat (api);
	snt (api, "sntasmedia", { { 0xe6, 6, 0, 1 }, 4096 }, { { 0xe6, 2, 0, 2, 0, 0, 0, 127 }, 512 });
	snt (api, "sntrealtek", { { 0xe4, 0, 16, 6, 1 }, 4096 }, { { 0xe4, 0, 2, 2, 2 }, 512 });
	puts ("PASS offline SAT-16, ASMedia and Realtek command traces, ambiguous USB IDs");
}
