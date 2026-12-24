// SPDX-License-Identifier: GPL-3.0-or-later
// Offline checks against the exact archive linked into the plugin.
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable: 4267 4996)
#endif
#include <smartmon/knowndrives.h>
#include <smartmon/utility.h>
#ifdef _MSC_VER
#pragma warning(pop)
#endif
#include <cstdio>
#include <cstring>

namespace {

struct quiet_hook final : smartmon::lib_global_hook
{
	void lib_vprintf (const char *fmt, va_list args) override
	{
		if (std::strstr (fmt, "error"))
			std::vfprintf (stderr, fmt, args);
	}
};

// ata_read_identity normalizes the word-swapped ATA strings before lookup.
template<size_t N>
void
ata_string (uint8_t (&out)[N], const char *text)
{
	const size_t len = std::strlen (text);
	for (size_t i = 0; i < N; ++i)
		out[i] = i < len ? text[i] : ' ';
}

bool
lookup (const char *model, bool known)
{
	smartmon::ata_identify_device id = {};
	ata_string (id.model, model);
	ata_string (id.fw_rev, "SVT01B6Q");
	smartmon::ata_vendor_attr_defs attrs;
	smartmon::firmwarebug_defs bugs;
	std::string version;
	const auto *drive = smartmon::lookup_drive_apply_presets (&id, attrs, bugs, version);
	const auto name = smartmon::ata_get_smart_attr_name (known ? 170 : 9, attrs);
	std::printf ("drivedb %s | %s | %s | %s\n", version.c_str (), model,
		drive ? drive->modelfamily : "(default)", name.c_str ());
	if (version != "8.0/6381")
		return false;
	if (known)
		return drive && !std::strcmp (drive->modelfamily, "Samsung based SSDs")
			&& name == "Unused_Rsvd_Blk_Ct_Chip";
	return !drive && name == "Power_On_Hours";
}

} // namespace

void test_protocols ();
void test_bridges ();
void test_capture (bool save);

int
main (int argc, char **argv)
{
	bool save = argc == 2 && !std::strcmp (argv[1], "--save-replay");
	if (argc != 1 && !save && (argc != 2 || std::strcmp (argv[1], "--capture")))
		return 2;
	quiet_hook hook;
	smartmon::lib_global_hook::set (hook);
	const bool ok = smartmon::init_drive_database (true)
		&& lookup ("Samsung SSD 870 EVO 1TB", true)
		&& lookup ("FsRover unknown P5.0", false)
		&& smartmon::showallpresets () == 0;
	if (ok)
	{
		test_protocols ();
		test_bridges ();
		if (argc == 2)
			test_capture (save);
	}
	smartmon::lib_global_hook::reset ();
	std::puts (ok ? "PASS built-in presets" : "FAIL built-in presets");
	return ok ? 0 : 1;
}
