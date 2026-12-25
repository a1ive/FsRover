// SPDX-License-Identifier: GPL-3.0-or-later
// Opt-in Windows integration test. No enumeration of unrelated host drives.
#include "mainwnd.h"
#include "resource.h"
#include <rover.h>
#include <cstdio>
#include <chrono>
#include <charconv>
#include <filesystem>
#include <fstream>
#include "../../../FsRover/plugindlg.cpp"

using namespace mainwnd;
namespace fs = std::filesystem;
static bool ready, progress_seen, done, success, ok;
static unsigned step;
static std::string name;
static ULONGLONG started;
static std::chrono::steady_clock::time_point action;

static LRESULT CALLBACK receive (HWND w, UINT msg, WPARAM wp, LPARAM lp)
{
	switch (msg)
	{
	case WM_APP_BACKEND_READY: ready = true; return 0;
	case WM_APP_TASK_PROGRESS:
		delete reinterpret_cast<backend_progress *> (lp);
		progress_seen = true;
		return 0;
	case WM_APP_TASK_DONE:
	{
		std::unique_ptr<backend_result> r (reinterpret_cast<backend_result *> (lp));
		success = r->error.empty () && !r->stat_errors && r->stat_files == 2048;
		printf ("extract files=%llu errors=%llu bytes=%llu\n", r->stat_files, r->stat_errors, r->stat_bytes);
		done = true;
		g_extracting = false;
		return 0;
	}
	}
	return DefWindowProcW (w, msg, wp, lp);
}

static void pump (const bool &flag)
{
	MSG msg;
	while (!flag && !done && GetMessageW (&msg, nullptr, 0, 0) > 0)
		DispatchMessageW (&msg);
}

static std::string text (HWND list, int i, int col)
{
	wchar_t s[512] {};
	ListView_GetItemText (list, i, col, s, 512);
	return narrow (s);
}

static void CALLBACK drive (HWND, UINT, UINT_PTR, DWORD)
{
	if (!active || step > 1)
		return;
	if (GetTickCount64 () - started > 30000)
	{
		PostMessageW (active, WM_CLOSE, 0, 0);
		return;
	}
	HWND refresh = GetDlgItem (active, IDC_REPORT_HEX);
	if (!IsWindowEnabled (refresh))
		return;
	auto groups = GetDlgItem (active, IDC_REPORT_GROUPS);
	auto list = GetDlgItem (active, IDC_REPORT_ROWS);
	if (!ListView_GetItemCount (groups))
	{
		wchar_t message[120] {};
		GetDlgItemTextW (active, IDC_PLUGIN_DETAIL, message, 120);
		printf ("%s failed %s\n", name.c_str (), narrow (message).c_str ());
		PostMessageW (active, WM_CLOSE, 0, 0);
		return;
	}
	if (!IsWindowVisible (active))
		return;
	auto ms = std::chrono::duration<double, std::milli> (std::chrono::steady_clock::now () - action).count ();
	printf ("%s %s visible_ms=%.2f\n", name.c_str (), step ? "refresh" : "open", ms);
	bool toggled = false;
	std::ofstream log (name + "-" + std::to_string (step) + ".tsv");
	for (int i = 0; i < ListView_GetItemCount (groups); ++i)
	{
		ListView_SetItemState (groups, i, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
		int count = Header_GetItemCount (ListView_GetHeader (list));
		for (int row = 0; row < ListView_GetItemCount (list); ++row)
		{
			auto label = text (list, row, 0);
			if (label == "Serial number")
				continue;
			log << label;
			for (int col = 1; col < count; ++col)
				log << '\t' << text (list, row, col);
			log << '\n';
		}
		if (count == 10 || count == 4)
		{
			int col = count == 10 ? 6 : 1;
			auto before = ListView_GetColumnWidth (list, col);
			auto button = GetDlgItem (active, IDC_REPORT_BASE);
			SendMessageW (button, BM_CLICK, 0, 0);
			toggled = IsWindowVisible (button) && before > 0 && !ListView_GetColumnWidth (list, col)
				&& ListView_GetColumnWidth (list, col + 1) > 0
				&& !reinterpret_cast<session *> (GetWindowLongPtrW (active, DWLP_USER))->pending.valid ();
			SendMessageW (button, BM_CLICK, 0, 0);
		}
	}
	printf ("%s step=%u base=%d extracting=%d elapsed=%llu\n", name.c_str (), step, toggled,
		g_extracting, GetTickCount64 () - started);
	ok &= toggled && log.good ();
	++step;
	action = std::chrono::steady_clock::now ();
	SendMessageW (refresh, BM_CLICK, 0, 0);
	ok &= !IsWindowEnabled (refresh);
	if (step == 2)
		SendMessageW (active, WM_COMMAND, IDCANCEL, 0);
}

static bool run_disk (int number, uint64_t size, const char *expected)
{
	backend_diskent disk {};
	disk.dev_id = BACKEND_DEV_WINDISK;
	disk.name = name = "hd" + std::to_string (number);
	disk.size = size;
	disk.disk_generation = plugins::generation ();
	disk.disk_object = plugins::disk_object (disk);
	auto snapshot = plugins::select_disk (disk);
	if (!snapshot || plugins::verify_disk (*snapshot) || snapshot->bus != expected)
		return false;
	auto menu = CreatePopupMenu ();
	append_device_menu (menu, disk);
	bool available = GetMenuItemID (GetSubMenu (menu, 0), 0) == IDM_DEVICE_BASE;
	DestroyMenu (menu);
	if (!available)
		return false;
	step = 0;
	ok = true;
	started = GetTickCount64 ();
	printf ("%s menu extracting=%d\n", name.c_str (), g_extracting);
	auto timer = SetTimer (nullptr, 0, 15, drive);
	if (!timer)
		return false;
	action = std::chrono::steady_clock::now ();
	open_diagnostic (IDM_DEVICE_BASE);
	KillTimer (nullptr, timer);
	printf ("%s closed step=%u extraction=%d\n", name.c_str (), step, g_extracting);
	return ok && step == 2 && !active;
}

template<typename T> static bool parse_number (std::string_view text, T &out)
{
	auto end = text.data () + text.size ();
	auto r = std::from_chars (text.data (), end, out);
	return r.ec == std::errc () && r.ptr == end;
}

int main (int argc, char **argv)
{
	// One named bus/number/size or the original SATA + NVMe pair.
	bool single = argc == 4 && (std::string_view (argv[1]) == "sata" || std::string_view (argv[1]) == "nvme");
	if (argc != 1 && argc != 5 && !single)
		return 2;
	int a = 0, b = 0;
	uint64_t x = 0, y = 0;
	if (argc != 1 && (!parse_number (argv[single ? 2 : 1], a) || a < 0
		|| !parse_number (argv[single ? 3 : 2], x) || !x))
		return 2;
	if (argc == 5 && (!parse_number (argv[3], b) || b < 0 || a == b || !parse_number (argv[4], y) || !y))
		return 2;
	setvbuf (stdout, nullptr, _IONBF, 0);
	InitCommonControls ();
	WNDCLASSW wc {};
	wc.lpfnWndProc = receive;
	wc.hInstance = GetModuleHandleW (nullptr);
	wc.lpszClassName = L"RoverSmartCheck";
	RegisterClassW (&wc);
	g_main = CreateWindowW (wc.lpszClassName, L"", WS_OVERLAPPED, 0, 0, 100, 100, nullptr, nullptr, wc.hInstance, nullptr);
	if (!g_main || !backend_start (g_main, true))
		return 3;
	pump (ready);
	auto file = narrow (fs::absolute ("sample.tar").wstring ());
	bool mounted = false;
	backend_call ([&] { mounted = !rover_winfile_add ("img0", file.c_str (), 0); });
	bool enabled = false;
	if (argc != 1 && plugins::devices_allowed ())
	{
		plugins_start ();
		for (auto &p : packages)
			if (plugins::direct_package (p.info) && p.info.id == "org.fsrover.smart")
				enabled = plugins::enable (p, locale, true);
	}
	printf ("mounted=%d enabled=%d\n", mounted, enabled);
	bool result = false;
	if (mounted && fs::create_directory ("extracted"))
	{
		g_extracting = true;
		backend_post (extract_task { { "(img0)/sample" }, fs::absolute ("extracted").wstring (), false });
		pump (progress_seen);
		if (enabled && single)
			result = run_disk (a, x, argv[1]);
		else if (enabled)
		{
			result = run_disk (a, x, "sata");
			result &= run_disk (b, y, "nvme");
		}
		pump (done);
	}
	plugins_stop ();
	bool stopped = backend_stop ();
	DestroyWindow (g_main);
	return (argc == 1 || result) && stopped && success ? 0 : 4;
}
