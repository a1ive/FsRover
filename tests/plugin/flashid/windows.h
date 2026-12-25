// SPDX-License-Identifier: GPL-3.0-or-later
// Part of the isolated windows.cpp harness. Never initialize real libcdi.
#include "../../../FsRover/smartdlg.cpp"

static package *flash, *smart;
static backend_diskent flash_disk;
static HWND first_window;
static unsigned stage;

static rp_status invoke_flash (const backend_diskent &disk)
{
	rp_job_impl job;
	auto result = diagnose (*flash, flash->info.handlers.front (), &job, select_disk (disk), RP_DIAG_OPEN);
	CHECK (result.wait_for (std::chrono::seconds (2)) == std::future_status::ready);
	return result.get ().status;
}

static void CALLBACK compete (HWND, UINT, UINT_PTR, DWORD)
{
	if (!active)
		return;
	auto s = reinterpret_cast<session *> (GetWindowLongPtrW (active, DWLP_USER));
	if (stage == 0 && s->job.done)
	{
		first_window = active;
		CHECK (sm_scan () == RP_E_BUSY && sm_refresh () == RP_E_BUSY);
		auto ns = flash_disk;
		ns.name = "hd8";
		ns.disk_object = disk_object (ns);
		CHECK (invoke_flash (ns) == RP_E_BUSY);
		CHECK (!GetModuleHandleW (L"flashid.dll"));
		stage = 1;
		// The normal menu is modal. Nest a second actual report dialog
		// to exercise two independent jobs without relaxing that policy.
		session second {};
		second.item = flash;
		second.tool = &flash->info.handlers.front ();
		second.disk = select_disk (flash_disk);
		second.generation = generation ();
		second.title = "SSD Flash ID";
		second.pending = diagnose (*flash, *second.tool, &second.job, second.disk, RP_DIAG_OPEN);
		dialog_box (IDD_INSPECT, first_window, inspect_proc, (LPARAM) &second);
		active = first_window;
		CHECK (stage == 2 && !GetModuleHandleW (L"flashid.dll"));
		SendMessageW (active, WM_CLOSE, 0, 0);
		CHECK (s->job.cancelled && invoke_flash (flash_disk) == RP_E_BUSY);
		rp_job_impl job;
		CHECK (diagnose (*smart, smart->info.handlers.front (), &job, select_disk (flash_disk),
			RP_DIAG_OPEN).get ().status == RP_E_BUSY);
		CHECK (SetEvent (gate));
	}
	else if (stage == 1 && active != first_window && !s->pending.valid ())
	{
		wchar_t message[256] {};
		GetDlgItemTextW (active, IDC_PLUGIN_DETAIL, message, 256);
		CHECK (std::wstring_view (message).starts_with (res_str (IDS_DIAG_BUSY)));
		stage = 2;
		PostMessageW (active, WM_CLOSE, 0, 0);
	}
	else if ((stage == 3 || stage == 4) && !s->pending.valid ())
	{
		auto groups = GetDlgItem (active, IDC_REPORT_GROUPS);
		auto rows = GetDlgItem (active, IDC_REPORT_ROWS);
		CHECK (ListView_GetItemCount (groups) == 2);
		ListView_SetItemState (groups, 1, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
		CHECK (ListView_GetItemCount (rows) == 1);
		wchar_t value[256] {};
		ListView_GetItemText (rows, 0, 1, value, 256);
		CHECK (!wcscmp (value, L"2C68044AA9010203"));
		ListView_GetItemText (rows, 0, 7, value, 256);
		CHECK (!wcscmp (value, L"295"));
		if (++stage == 5)
			++instance; // Reuse the disk number while a report is visible.
		SendMessageW (active, WM_COMMAND, IDC_REPORT_HEX, 0);
	}
}

static void flash_windows (const std::wstring &base, const backend_diskent &disk)
{
	flash_disk = disk;
	auto bad = discover (base + L"\\tamper");
	CHECK (bad.size () == 1 && !enable (bad[0], "en-US", true));
	packages = discover (base + L"\\both");
	CHECK (packages.size () == 2);
	for (auto &p : packages)
		(p.info.module == "smart.dll" ? smart : flash) = &p;
	CHECK (smart && flash && !enable (*flash, "en-US"));
	auto menu = [] (size_t entries) {
		auto popup = CreatePopupMenu ();
		append_device_menu (popup, flash_disk);
		CHECK (diagnostics.size () == entries);
		DestroyMenu (popup);
	};
	menu (0);
	CHECK (enable (*smart, "en-US", true));
	menu (1);
	CHECK (diagnostics.front ().item == smart);
	CHECK (enable (*flash, "en-US", true));
	smart->enabled = false;
	menu (1);
	CHECK (diagnostics.front ().item == flash);
	smart->enabled = true;
	menu (2);
	CHECK (!opens && !GetModuleHandleW (L"flashid.dll") && !GetModuleHandleW (L"smart.dll"));
	gate = CreateEventW (nullptr, TRUE, FALSE, nullptr);
	CHECK (gate && SetEnvironmentVariableA ("ROVER_TEST_GATE",
		std::to_string (reinterpret_cast<uintptr_t> (gate)).c_str ()));
	SetEnvironmentVariableA ("ROVER_TEST_DEVICE", "blocked");
	g_sm_target = select_disk (flash_disk);
	auto timer = SetTimer (nullptr, 0, 15, compete);
	CHECK (timer);
	open_diagnostic (IDM_DEVICE_BASE + (diagnostics.front ().item == smart ? 0 : 1));
	CHECK (!active && stage == 2 && CloseHandle (gate));
	SetEnvironmentVariableA ("ROVER_TEST_DEVICE", "");
	puts ("PASS two dialogs, same disk, same module, namespace, legacy scan/refresh busy, cancellation drain");

	g_cdi.create = [] () -> CDI_SMART * { return reinterpret_cast<CDI_SMART *> (&flash_disk); };
	g_cdi.init = [] (CDI_SMART *, UINT64) {
		auto other = flash_disk;
		other.name = "hd8";
		other.disk_object = disk_object (other);
		CHECK (invoke_flash (flash_disk) == RP_E_BUSY && invoke_flash (other) == RP_E_BUSY);
	};
	g_cdi.update = [] (CDI_SMART *, int) -> DWORD {
		CHECK (invoke_flash (flash_disk) == RP_E_BUSY);
		return 0;
	};
	CHECK (!sm_scan () && !sm_refresh ());
	g_cdi_smart = nullptr;
	g_cdi = {};
	g_sm_target.reset ();
	CHECK (!GetModuleHandleW (L"flashid.dll"));
	plugins_stop ();
	packages = discover (base + L"\\alone");
	CHECK (packages.size () == 1 && enable (packages.front (), "en-US", true));
	flash = &packages.front ();
	fake_bus = BusTypeSata;
	menu (1);
	CHECK (diagnostics.front ().entry->name == "SSD Flash ID" && !GetModuleHandleW (L"flashid.dll"));
	SetEnvironmentVariableA ("FLASH_CASE", "exception");
	CHECK (invoke_flash (flash_disk) == RP_E_INTERNAL);
	SetEnvironmentVariableA ("FLASH_CASE", "valid");
	stage = 3;
	open_diagnostic (IDM_DEVICE_BASE);
	KillTimer (nullptr, timer);
	CHECK (!active && stage == 5 && !GetModuleHandleW (L"smart.dll"));
	plugins_stop ();
	CHECK (!GetModuleHandleW (L"flashid.dll"));
	puts ("PASS separate enable and missing packages, tamper, scan conflict, simulated SATA GUI raw ID/offset, refresh and replacement");
	fake_bus = BusTypeNvme;
	opens = 0;
}
