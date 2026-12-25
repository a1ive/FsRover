// SPDX-License-Identifier: GPL-3.0-or-later
// Non-elevated only. Never call Init in the original disk-scanning library.
#include "mainwnd.h"
#include <fstream>
#include <chrono>
#include "../../../FsRover/smartdlg.cpp"

using namespace mainwnd;
static std::string name;
static bool complete;
static std::chrono::steady_clock::time_point action;

static void CALLBACK replay (HWND, UINT, UINT_PTR, DWORD)
{
	if (!g_smart || !IsWindowVisible (g_smart) || complete)
		return;
	auto elapsed = [] {
		return std::chrono::duration<double, std::milli> (std::chrono::steady_clock::now () - action).count ();
	};
	printf ("%s offline open_ms=%.2f ", name.c_str (), elapsed ());
	for (int step = 0; step < 2; ++step)
	{
		if (step)
		{
			action = std::chrono::steady_clock::now ();
			SendMessageW (g_smart, WM_COMMAND, IDC_SMART_REFRESH, 0);
			UpdateWindow (g_smart);
			printf ("refresh_ms=%.2f rows=%zu\n", elapsed (), g_sm_attrs.size ());
		}
		std::ofstream out (name + "-cdi-" + std::to_string (step) + ".tsv");
		out << "Model\t" << narrow (g_sm_model) << "\nFirmware\t" << narrow (sm_string (CDI_STRING_FIRMWARE))
			<< "\nCapacity\t" << narrow (g_sm_size) << "\nHealth\t" << g_sm_health_status
			<< "\nTemperature\t" << g_cdi.get_int (g_cdi_smart, g_sm_disk, CDI_INT_TEMPERATURE)
			<< "\nLife\t" << g_cdi.get_int (g_cdi_smart, g_sm_disk, CDI_INT_LIFE)
			<< "\nReads\t" << g_cdi.get_int (g_cdi_smart, g_sm_disk, CDI_INT_HOST_READS)
			<< "\nWrites\t" << g_cdi.get_int (g_cdi_smart, g_sm_disk, CDI_INT_HOST_WRITES)
			<< "\nFormat\t" << narrow (g_sm_format) << '\n';
		for (auto &row : g_sm_attrs)
			out << narrow (row.id) << '\t' << narrow (row.name) << '\t'
				<< narrow (row.value) << '\t' << row.status << '\n';
		out.close ();
		if (!out || g_sm_attrs.empty ())
			ExitProcess (5);
	}
	complete = true;
	PostMessageW (g_smart, WM_COMMAND, IDCANCEL, 0);
}

int main ()
{
	if (is_elevated () || !cdi_load () || !GetProcAddress (g_cdi.dll, "rover_offline_only"))
		return 2;
	unsigned a, b, mb;
	uint64_t x, y;
	if (!(std::ifstream ("targets.txt") >> a >> b >> mb >> x >> y))
		return 3;
	InitCommonControls ();
	g_main = CreateWindowW (L"STATIC", L"", WS_OVERLAPPED, 0, 0, 100, 100, nullptr, nullptr, nullptr, nullptr);
	for (auto n : { a, b })
	{
		backend_diskent disk {};
		disk.name = name = "hd" + std::to_string (n);
		disk.size = n == a ? x : y;
		complete = false;
		auto timer = SetTimer (nullptr, 0, 10, replay);
		action = std::chrono::steady_clock::now ();
		show_smart (disk);
		KillTimer (nullptr, timer);
		if (!complete)
			return 4;
	}
	smart_shutdown ();
	DestroyWindow (g_main);
	return 0;
}
