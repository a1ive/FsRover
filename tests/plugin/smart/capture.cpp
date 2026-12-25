// SPDX-License-Identifier: GPL-3.0-or-later
// Separate explicit sample for independent decoding. Use only the same
// restricted read transport as the product. No enumeration or cdi_init_smart.
#include "../../../plugins/smart/device.cpp"
#include <charconv>
#include <fstream>

namespace
{
using namespace health;
template<class T> T number (std::string_view s)
{
	T n {};
	auto end = s.data () + s.size ();
	auto r = std::from_chars (s.data (), end, n);
	require (r.ptr == end && r.ec == std::errc ());
	return n;
}

void save (const char *name, const bytes &data)
{
	std::ofstream file (name, std::ios::binary);
	file.write (reinterpret_cast<const char *> (data.data ()), data.size ());
	file.close ();
	require (file.good (), RP_E_IO);
}

void capture (uint32_t n, uint64_t size, bool ata)
{
	rp_device_info disk {};
	disk.bus = ata ? "sata" : "nvme";
	disk.physical_number = n;
	direct drive;
	drive.open (disk);
	DISK_GEOMETRY_EX geometry {};
	DWORD got;
	require (DeviceIoControl (drive.handle, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0,
		&geometry, sizeof (geometry), &got, nullptr) && got >= offsetof (DISK_GEOMETRY_EX, Data)
		&& (uint64_t) geometry.DiskSize.QuadPart == size, RP_E_GONE);
	if (ata)
	{
		auto id = drive.read (command::identify);
		require ((id[164] & 1) && (id[170] & 1));
		// Scrub serial, WWN and media serial. Preserve the checksum residue.
		for (size_t i = 0; i < 510; ++i)
			if ((20 <= i && i < 40) || (216 <= i && i < 224) || (352 <= i && i < 412))
			{
				id.back () += id[i] - 32;
				id[i] = 32;
			}
		save ("ata.id", id);
		save ("ata.status", drive.read (command::status));
		save ("ata.data", drive.read (command::attributes));
		save ("ata.thr", drive.read (command::thresholds));
	}
	else
	{
		auto id = drive.read (command::controller);
		memset (id.data () + 4, ' ', 20);
		memset (id.data () + 768, 0, id.size () - 768);
		save ("nvme.id", id);
		save ("nvme.data", drive.read (command::health_log));
	}
	printf ("PASS separate %s sample hd%u, %llu bytes\n", disk.bus, n, size);
}
}

int main (int argc, char **argv)
{
	if (argc != 5 && argc != 4)
		return 2;
	try
	{
		if (argc == 4)
		{
			std::string_view bus = argv[1];
			auto n = number<uint32_t> (argv[2]);
			auto size = number<uint64_t> (argv[3]);
			require ((bus == "sata" || bus == "nvme") && n != UINT32_MAX && size);
			capture (n, size, bus == "sata");
			return 0;
		}
		auto a = number<uint32_t> (argv[1]), b = number<uint32_t> (argv[3]);
		auto x = number<uint64_t> (argv[2]), y = number<uint64_t> (argv[4]);
		require (x && y && a != b && a != UINT32_MAX && b != UINT32_MAX);
		capture (a, x, true);
		capture (b, y, false);
		std::ofstream meta ("targets.txt");
		meta << a << ' ' << b << ' ' << y / 1000000 << ' ' << x << ' ' << y << '\n';
		meta.close ();
		return meta.good () ? 0 : 1;
	}
	catch (rp_status e) { fprintf (stderr, "capture status %d\n", e); }
	catch (...) {}
	return 1;
}
