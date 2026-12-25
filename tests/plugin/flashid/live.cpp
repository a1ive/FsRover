// SPDX-License-Identifier: GPL-3.0-or-later
// Opt-in Windows test of a named, unapproved SSD. Never enumerate host drives.
#include "mainwnd.h"
#include "resource.h"
#include <rover.h>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <fstream>
#include "../../../FsRover/plugindlg.cpp"
#include "../../../plugins/flashid/transport/identify.h"

using namespace mainwnd;
static bool ready;
static unsigned completed;
static std::string expected;
static ULONGLONG started;

static LRESULT CALLBACK receive (HWND w, UINT msg, WPARAM wp, LPARAM lp)
{
	if (msg == WM_APP_BACKEND_READY)
	{
		ready = true;
		return 0;
	}
	return DefWindowProcW (w, msg, wp, lp);
}

static void CALLBACK inspect_dialog (HWND, UINT, UINT_PTR, DWORD)
{
	if (!active)
		return;
	if (GetTickCount64 () - started > 30000)
	{
		PostMessageW (active, WM_CLOSE, 0, 0);
		return;
	}
	auto refresh = GetDlgItem (active, IDC_REPORT_HEX);
	if (!IsWindowVisible (active) || !IsWindowEnabled (refresh) || completed >= 2)
		return;
	wchar_t text[512] {};
	GetDlgItemTextW (active, IDC_PLUGIN_DETAIL, text, 512);
	auto message = res_str (IDS_DIAG_UNSUPPORTED) + L"\r\n" + widen (expected);
	bool ok = message == text && !ListView_GetItemCount (GetDlgItem (active, IDC_REPORT_GROUPS))
		&& !IsWindowEnabled (GetDlgItem (active, IDC_REPORT_JSON));
	printf ("GUI %s match=%d elapsed_ms=%llu\n", completed ? "refresh" : "open", ok,
		GetTickCount64 () - started);
	if (ok && ++completed == 1)
	{
		started = GetTickCount64 ();
		SendMessageW (refresh, BM_CLICK, 0, 0);
		if (!IsWindowEnabled (refresh))
			return;
	}
	PostMessageW (active, WM_CLOSE, 0, 0);
}

static bool capture (unsigned number, const char *bus, const char *model, const char *firmware)
{
	rp_device_info disk {};
	disk.physical_number = number;
	disk.bus = bus;
	flashid::drive source;
	source.open (disk);
	source.verify (disk);
	auto start = std::chrono::steady_clock::now ();
	auto page = source.identify ();
	auto ms = std::chrono::duration<double, std::milli> (std::chrono::steady_clock::now () - start);
	source.verify (disk);
	bool sata = std::string_view (bus) == "sata";
	auto id = flashid::parse_identify (sata, page);
	if (id.model != model || id.firmware != firmware)
		return false;
	// Retain only the fields used for replay and capability review.
	std::vector<uint8_t> saved (page.size ());
	auto keep = [&] (size_t first, size_t length) {
		std::copy_n (page.data () + first, length, saved.data () + first);
	};
	if (sata)
	{
		if (page[434] != 1 || page[435] || (page[1] & 0x80))
			return false;
		keep (0, 2);
		keep (46, 48);
		keep (0x127, 8);
		keep (434, 2);
		if (page[510] == 0xa5)
		{
			uint8_t sum = 0;
			for (auto b : page)
				sum += b;
			if (sum)
				return false;
			saved[510] = 0xa5;
			for (auto b : saved)
				sum -= b;
			saved[511] = sum;
		}
		expected = "No verified NAND ID layout for this model and firmware.";
	}
	else
	{
		if (!id.vid || id.vid == 0xffff)
			return false;
		keep (0, 4);
		keep (24, 48);
		keep (73, 3); // IEEE controller vendor OUI, including OEM-branded controllers.
		keep (80, 4);
		keep (261, 1);
		keep (264, 1);
		keep (516, 4);
		expected = "No verified NAND ID in NVMe Identify Controller.";
		for (auto &hint : flashid::detect (id))
			expected += " Candidate: " + hint.name + " (" + hint.evidence + ").";
	}
	printf ("hd%u %s bytes=%zu identify_ms=%.3f %s\n", number, bus, page.size (), ms.count (), expected.c_str ());
	std::ofstream out (sata ? "ata.id" : "nvme.id", std::ios::binary);
	out.write (reinterpret_cast<const char *> (saved.data ()), saved.size ());
	out.close ();
	return out.good ();
}

template<typename T> static bool number_arg (std::string_view text, T &n)
{
	auto end = text.data () + text.size ();
	auto result = std::from_chars (text.data (), end, n);
	return result.ec == std::errc () && result.ptr == end;
}

int main (int argc, char **argv)
try
{
	unsigned number;
	backend_diskent disk {};
	if (argc != 6 || (std::string_view (argv[1]) != "sata" && std::string_view (argv[1]) != "nvme")
		|| !number_arg (argv[2], number) || !number_arg (argv[3], disk.size) || !disk.size)
		return 2;
	InitCommonControls ();
	WNDCLASSW wc {};
	wc.lpfnWndProc = receive;
	wc.hInstance = GetModuleHandleW (nullptr);
	wc.lpszClassName = L"RoverFlashCheck";
	RegisterClassW (&wc);
	g_main = CreateWindowW (wc.lpszClassName, L"", WS_OVERLAPPED, 0, 0, 100, 100, nullptr, nullptr, wc.hInstance, nullptr);
	if (!g_main || !backend_start (g_main, true))
		return 3;
	MSG msg;
	while (!ready && GetMessageW (&msg, nullptr, 0, 0) > 0)
		DispatchMessageW (&msg);
	bool enabled = false;
	if (ready && plugins::devices_allowed ())
	{
		plugins_start ();
		for (auto &p : packages)
			if (plugins::direct_package (p.info) && p.info.id == "org.fsrover.flashid")
				enabled = plugins::enable (p, locale, true);
	}
	disk.dev_id = BACKEND_DEV_WINDISK;
	disk.name = "hd" + std::to_string (number);
	disk.disk_generation = plugins::generation ();
	disk.disk_object = plugins::disk_object (disk);
	auto target = plugins::select_disk (disk);
	if (enabled && target && !plugins::verify_disk (*target) && target->bus == argv[1])
	{
		auto menu = CreatePopupMenu ();
		append_device_menu (menu, disk);
		bool available = GetMenuItemID (GetSubMenu (menu, 0), 0) == IDM_DEVICE_BASE;
		DestroyMenu (menu);
		try
		{
			if (available && capture (number, argv[1], argv[4], argv[5]) && !plugins::verify_disk (*target))
			{
				started = GetTickCount64 ();
				if (auto timer = SetTimer (nullptr, 0, 15, inspect_dialog))
				{
					open_diagnostic (IDM_DEVICE_BASE);
					KillTimer (nullptr, timer);
				}
			}
		}
		catch (rp_status status) { printf ("capture status=%d\n", status); }
	}
	plugins_stop ();
	bool stopped = backend_stop ();
	DestroyWindow (g_main);
	return stopped && completed == 2 && !active ? 0 : 4;
}
catch (...) { return 5; }
