// SPDX-License-Identifier: GPL-3.0-or-later
#include "mainwnd.h"
#include "pluginhost.h"
#include "resource.h"
#include <winioctl.h>
#include <ntddscsi.h>
#include <cstdio>
#include <rover.h>

#define CHECK(x) do { if (!(x)) { std::fprintf (stderr, "FAIL %d: %s\n", __LINE__, #x); ExitProcess (1); } } while (0)

// Intercept OS boundaries in this executable only. No elevated token or disk I/O.
static std::atomic<bool> admin, deny_token;
static bool denied_open, short_token;
static std::atomic<bool> fail_once;
static STORAGE_BUS_TYPE adapter_bus = BusTypeUsb;
static std::atomic<unsigned> opens, instance { 1 };
static STORAGE_BUS_TYPE fake_bus = BusTypeNvme;
static BOOL token_query (HANDLE, TOKEN_INFORMATION_CLASS kind, void *p, DWORD n, DWORD *size)
{
	CHECK (kind == TokenElevation && n == sizeof (TOKEN_ELEVATION));
	static_cast<TOKEN_ELEVATION *> (p)->TokenIsElevated = admin;
	*size = short_token ? n - 1 : n;
	return !deny_token && !fail_once.exchange (false);
}
#define GetTokenInformation token_query
#include "../../../FsRover/pluginhost.cpp"
#undef GetTokenInformation

static DWORD mapping (const wchar_t *name, wchar_t *out, DWORD n)
{
	CHECK (!wcscmp (name, L"PhysicalDrive7") || !wcscmp (name, L"PhysicalDrive8"));
	wcscpy_s (out, n, name[13] == L'7' ? L"disk7" : L"disk8");
	return 6;
}

static thread_local DWORD physical_id;
static HANDLE open_disk (const wchar_t *name, DWORD mask, DWORD, void *, DWORD, DWORD, void *)
{
	CHECK ((!wcscmp (name, L"\\\\.\\PhysicalDrive7") || !wcscmp (name, L"\\\\.\\PhysicalDrive8")) && !mask);
	physical_id = name[17] == L'7' ? 7 : 8;
	++opens;
	if (denied_open)
	{
		SetLastError (ERROR_ACCESS_DENIED);
		return INVALID_HANDLE_VALUE;
	}
	return CreateEventW (nullptr, TRUE, FALSE, nullptr);
}

static BOOL control (HANDLE, DWORD code, void *request, DWORD, void *data, DWORD n, DWORD *got, void *)
{
	if (code == IOCTL_SCSI_GET_ADDRESS)
	{
		auto a = static_cast<SCSI_ADDRESS *> (data);
		a->Length = *got = sizeof (*a);
		a->PortNumber = 3;
	}
	else if (code == IOCTL_STORAGE_GET_DEVICE_NUMBER_EX)
	{
		auto p = static_cast<STORAGE_DEVICE_NUMBER_EX *> (data);
		p->Size = *got = n;
		p->DeviceType = FILE_DEVICE_DISK;
		p->DeviceNumber = physical_id;
		p->DeviceGuid.Data1 = instance + (physical_id == 8 ? 100 : 0);
	}
	else
	{
		CHECK (code == IOCTL_STORAGE_QUERY_PROPERTY);
		auto id = static_cast<STORAGE_PROPERTY_QUERY *> (request)->PropertyId;
		if (id == StorageAdapterProperty)
		{
			auto a = static_cast<STORAGE_ADAPTER_DESCRIPTOR *> (data);
			CHECK (n == sizeof (*a));
			a->Size = *got = n;
			a->BusType = (BYTE) adapter_bus;
			return TRUE;
		}
		CHECK (id == StorageDeviceProperty);
		auto p = static_cast<STORAGE_DEVICE_DESCRIPTOR *> (data);
		p->Size = *got = sizeof (*p);
		p->BusType = fake_bus;
	}
	return TRUE;
}

#define QueryDosDeviceW mapping
#define CreateFileW open_disk
#define DeviceIoControl control
#include "../../../FsRover/plugindevice.cpp"
#undef DeviceIoControl
#undef CreateFileW
#undef QueryDosDeviceW
#include "../../../FsRover/plugindlg.cpp"

using namespace mainwnd;
using namespace plugins;

enum scenario { normal, cancel_button, close_window, changed, removed, reused, exiting };
static HANDLE gate;
static scenario test;
static int step;

// Answer only dialogs owned by the test thread. Reject direct access once
// after accepting ordinary trust, then accept both prompts.
static void CALLBACK approve (HWND, UINT, UINT_PTR, DWORD)
{
	auto wnd = GetActiveWindow ();
	if (!wnd || !IsWindowEnabled (wnd))
		return;
	if (auto list = GetDlgItem (wnd, IDC_PLUGIN_LIST))
	{
		if (step == 0 || step == 3)
		{
			CHECK (!packages[0].enabled && !ListView_GetCheckState (list, 0));
			++step;
			ListView_SetCheckState (list, 0, TRUE);
		}
		else if (step == 6)
		{
			CHECK (packages[0].enabled && ListView_GetCheckState (list, 0));
			++step;
			PostMessageW (wnd, WM_COMMAND, IDCANCEL, 0);
		}
	}
	else if (GetDlgItem (wnd, IDYES) && GetDlgItem (wnd, IDNO))
	{
		CHECK (step == 1 || step == 2 || step == 4 || step == 5);
		UINT button = step++ == 2 ? IDNO : IDYES;
		SendMessageW (GetDlgItem (wnd, button), BM_CLICK, 0, 0);
	}
}

static void CALLBACK drive (HWND, UINT, UINT_PTR, DWORD)
{
	if (!active || step == 4)
		return;
	auto s = reinterpret_cast<session *> (GetWindowLongPtrW (active, DWLP_USER));
	auto refresh_button = GetDlgItem (active, IDC_REPORT_HEX);
	if (test == exiting && step == 3)
	{
		if (!s->job.cancelled)
			return;
		CHECK (s->pending.valid () && GetModuleHandleW (L"smart.dll") && !IsWindowEnabled (GetDlgItem (active, IDCANCEL)));
		MSG msg;
		CHECK (!PeekMessageW (&msg, g_main, WM_CLOSE, WM_CLOSE, PM_NOREMOVE));
		step = 4;
		CHECK (SetEvent (gate));
		return;
	}
	if (test != normal)
	{
		if (!s->job.done)
			return;
		CHECK (!IsWindowEnabled (refresh_button));
		step = 4;
		switch (test)
		{
		case cancel_button: SendMessageW (active, WM_COMMAND, IDCANCEL, 0); break;
		case close_window: PostMessageW (active, WM_CLOSE, 0, 0); break;
		case changed:
		{
			NMTREEVIEWW tv {};
			tv.hdr.code = TVN_SELCHANGEDW;
			tree_on_notify (&tv.hdr);
			break;
		}
		case removed: plugins_removed (); break;
		case reused: ++instance; break;
		case exiting: step = 3; plugins_request_exit (); break;
		default: CHECK (false);
		}
		return;
	}
	if (!IsWindowEnabled (refresh_button))
		return;
	auto rows = GetDlgItem (active, IDC_REPORT_ROWS);
	CHECK (ListView_GetItemCount (rows) == 1);
	wchar_t data[256] {};
	ListView_GetItemText (rows, 0, 1, data, 256);
	CHECK (!wcscmp (data, step == 0 ? L"1" : L"2"));
	CHECK (GetWindowTextW (active, data, 256) && wcsstr (data, L"hd7  ["));
	CHECK (s->job.done == (unsigned) step + 4);
	auto groups = GetDlgItem (active, IDC_REPORT_GROUPS);
	auto toggle = GetDlgItem (active, IDC_REPORT_BASE);
	auto reads = opens.load ();
	ListView_SetItemState (groups, 1, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
	CHECK (IsWindowVisible (toggle));
	for (int i = 0; i < 4; ++i)
	{
		SendMessageW (toggle, BM_CLICK, 0, 0);
		CHECK (ListView_GetColumnWidth (rows, i % 2) == 0 && ListView_GetColumnWidth (rows, 1 - i % 2) > 0);
		CHECK (!s->pending.valid () && reads == opens);
	}
	ListView_SetItemState (groups, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
	CHECK (!IsWindowVisible (toggle));
	if (++step == 4)
	{
		PostMessageW (active, WM_CLOSE, 0, 0);
		return;
	}
	SetEnvironmentVariableA ("ROVER_TEST_DEVICE", step == 2 ? "fail" : "");
	SendMessageW (refresh_button, BM_CLICK, 0, 0);
	CHECK (!IsWindowEnabled (refresh_button));
	SendMessageW (active, WM_COMMAND, IDC_REPORT_HEX, 0);
}

static void failures (const std::wstring &base, backend_diskent &d)
{
	CHECK (backend_start (g_main, true));
	MSG msg;
	CHECK (GetMessageW (&msg, g_main, WM_APP_BACKEND_READY, WM_APP_BACKEND_READY) > 0);
	auto archive = narrow (base + L"\\sample.tar");
	CHECK (backend_call ([&] { CHECK (!rover_winfile_add ("img0", archive.c_str (), 0)); }));
	const char *path = "(img0)/sample.bin";
	auto browse = [&] {
		CHECK (backend_call ([&] {
			bool found = false;
			CHECK (!rover_dir_list ("(img0)/", [] (const rover_dirent *ent, void *data) {
				if (!strcmp (ent->name, "sample.bin"))
					*static_cast<bool *> (data) = true;
				return 0;
			}, &found) && found);
			auto f = rover_file_open (path);
			uint8_t data[4096];
			CHECK (f && rover_file_read (f, data, sizeof (data)) == sizeof (data));
			rover_file_close (f);
			for (size_t i = 0; i < sizeof (data); ++i)
				CHECK (data[i] == (uint8_t) i);
		}));
	};
	auto inspect_file = [&] (package &p) {
		rp_job_impl job;
		CHECK (p.info.module == "entropy.dll" && enable (p, "en-US"));
		auto r = inspect (p, p.info.handlers.front (), &job, path, generation ()).get ();
		CHECK (r.status == RP_OK && !r.report.records.empty ());
	};
	CHECK (g_cmdline.no_plugins && g_cmdline.no_windisk);
	plugins_start ();
	CHECK (packages.empty () && !devices_allowed ());
	browse ();
	g_cmdline.no_plugins = false;
	deny_token = true;
	auto denied = discover (base + L"\\valid");
	CHECK (denied.size () == 1 && denied[0].problem.find ("token") != std::string::npos);
	CHECK (!devices_allowed () && !enable (denied[0], "en-US", true));
	browse ();
	deny_token = false;
	admin = true;
	short_token = true;
	g_cmdline.no_windisk = false;
	CHECK (!devices_allowed ());
	short_token = false;
	for (int i = 0; i < 3; ++i)
	{
		admin = i != 0;
		g_cmdline.no_windisk = i == 1;
		auto list = discover (base + L"\\valid");
		CHECK (list.size () == 2);
		for (auto &p : list)
		{
			if (!direct_package (p.info))
				inspect_file (p);
			else if (i != 2 || !FSROVER_ENABLE_ADMIN_FEATURES)
				CHECK (!enable (p, "en-US", true) && !p.worker && !devices_allowed ());
			else
				CHECK (p.problem.empty () && !p.enabled && !enable (p, "en-US") && !p.worker);
		}
		browse ();
	}
	CHECK (!opens && !GetModuleHandleW (L"smart.dll"));
	printf ("PASS admin features=%d, ordinary, token failure, no host disks, disabled, --no-plugins, browse/Entropy\n",
		FSROVER_ENABLE_ADMIN_FEATURES);
#if FSROVER_ENABLE_ADMIN_FEATURES
	auto valid = discover (base + L"\\valid");
	auto entropy = std::find_if (valid.begin (), valid.end (), [] (auto &p) { return p.info.module == "entropy.dll"; });
	CHECK (entropy != valid.end ());
	d.disk_object = disk_object (d);
	d.disk_generation = generation ();
	for (auto name : { L"manifest", L"image", L"missing", L"late", L"export" })
	{
		auto list = discover (base + L"\\" + name);
		CHECK (list.size () == 1);
		auto &p = list.front ();
		auto before = opens.load ();
		if (!wcscmp (name, L"export"))
		{
			CHECK (enable (p, "en-US", true));
			rp_job_impl job;
			auto r = diagnose (p, p.info.handlers.front (), &job, select_disk (d), RP_DIAG_OPEN).get ();
			CHECK (r.status == RP_E_ABI && r.diagnostic == "Missing rover_plugin_init"
				&& r.report.records.empty () && opens == before + 1);
		}
		else
		{
			if (!wcscmp (name, L"late"))
			{
				CHECK (p.problem.empty ());
				auto file = CreateFileW ((p.directory + L"\\smart.dll").c_str (), GENERIC_WRITE,
					0, nullptr, OPEN_EXISTING, 0, nullptr);
				DWORD n;
				CHECK (file != INVALID_HANDLE_VALUE && WriteFile (file, "X", 1, &n, nullptr) && n == 1);
				CloseHandle (file);
			}
			CHECK (!enable (p, "en-US", true) && !p.worker && opens == before);
			CHECK (!wcscmp (name, L"missing") ? !p.problem.empty () : p.problem.find ("SHA-256") != std::string::npos);
		}
		CHECK (!GetModuleHandleW (L"smart.dll"));
		browse ();
		inspect_file (*entropy);
		printf ("PASS SMART %ls, no fallback, TAR listing/read and Entropy\n", name);
	}
	valid.clear ();
#else
	(void) d;
#endif
	CHECK (backend_call ([] { CHECK (!rover_winfile_del ("img0")); }));
	CHECK (backend_stop ());
	opens = 0;
}

#if defined(TEST_FLASHID) && FSROVER_ENABLE_ADMIN_FEATURES
#include "../flashid/windows.h"
#endif

int wmain (int argc, wchar_t **argv)
{
	if (argc == 2 && !wcscmp (argv[1], L"--rover-parser"))
		return plugins::parser_main ();
	setvbuf (stdout, nullptr, _IONBF, 0);
	InitCommonControls ();
	g_main = CreateWindowW (L"STATIC", L"", WS_OVERLAPPED, 0, 0, 100, 100, nullptr, nullptr, nullptr, nullptr);
	CHECK (g_main);
	backend_diskent d {};
	d.dev_id = BACKEND_DEV_WINDISK;
	d.size = 8192;
	d.name = "hd7";
	CHECK (argc == 4 && cmdline_parse () && g_cmdline.mounts.size () == 1);
	auto &path = g_cmdline.mounts.front ().file;
	failures (path.substr (0, path.find_last_of (L'\\')), d);
	if (!FSROVER_ENABLE_ADMIN_FEATURES)
	{
		DestroyWindow (g_main);
		return 0;
	}
	admin = false;
	CHECK (!devices_allowed () && disk_object (d).empty ());
	admin = true;
	deny_token = true;
	CHECK (!devices_allowed ());
	deny_token = false;
	g_cmdline.no_plugins = true;
	CHECK (!devices_allowed ());
	g_cmdline.no_plugins = false;
	g_cmdline.no_windisk = true;
	CHECK (!devices_allowed ());
	g_cmdline.no_windisk = false;
	d.disk_generation = generation ();
	d.disk_object = disk_object (d);
	CHECK (select_disk (d));
	for (auto name : { "fd0", "cd0", "hd07", "hd", "hd7x", "hd7,gpt1", "hd4294967295", "hd4294967296", "hd-1" })
	{
		d.name = name;
		CHECK (!select_disk (d));
	}
	d.name = "hd7";
	d.is_partition = true;
	CHECK (!select_disk (d));
	d.is_partition = false;
	for (auto kind : { BACKEND_DEV_CRYPTODISK, BACKEND_DEV_LOOPBACK, BACKEND_DEV_DISKFILTER, BACKEND_DEV_WINFILE })
	{
		d.dev_id = kind;
		CHECK (!select_disk (d));
	}
	d.dev_id = BACKEND_DEV_WINDISK;
#if defined(TEST_FLASHID) && FSROVER_ENABLE_ADMIN_FEATURES
	flash_windows (path.substr (0, path.find_last_of (L'\\')), d);
#endif
	plugins_start ();
	CHECK (packages.size () == 1 && packages[0].problem.empty ());
	auto &p = packages[0];
	CHECK (!enable (p, "en-US"));
	auto consent = SetTimer (nullptr, 0, 30, approve);
	CHECK (consent);
	show_plugins ();
	KillTimer (nullptr, consent);
	CHECK (step == 7 && p.enabled);
	puts ("PASS plugin manager and separate device approval");
	auto dispatch = [&] {
		rp_job_impl job;
		return diagnose (p, p.info.handlers.front (), &job, select_disk (d), RP_DIAG_OPEN).get ();
	};
	CHECK (!opens && !GetModuleHandleW (L"smart.dll"));
	for (auto kind : { BusTypeUsb, BusTypeScsi, BusTypeSas, BusTypeRAID, BusTypeVirtual, BusTypeSpaces, BusTypeUnknown })
	{
		fake_bus = kind;
		CHECK (dispatch ().status == RP_E_UNSUPPORTED && !GetModuleHandleW (L"smart.dll"));
	}
	for (auto bus : { BusTypeScsi, BusTypeSas })
	{
		fake_bus = adapter_bus = bus;
		auto selected = select_disk (d);
		CHECK (!verify_disk (*selected));
		// These are supported direct buses, but the pinned fixture only accepts NVMe.
		CHECK (dispatch ().status == RP_E_UNSUPPORTED && !GetModuleHandleW (L"smart.dll"));
		adapter_bus = BusTypeUsb;
		CHECK (verify_disk (*selected) == RP_E_GONE);
	}
	puts ("PASS manifest rejects verified SCSI/SAS before loading the NVMe-only module");
	fake_bus = BusTypeNvme;
	denied_open = true;
	CHECK (dispatch ().status == RP_E_DENIED && !GetModuleHandleW (L"smart.dll"));
	denied_open = false;
	puts ("PASS USB, mismatched SCSI/SAS adapters, access denied before DLL load");
	puts ("PASS permission, opt-in, whole disk filtering, rejected logical devices before DLL load");
	gate = CreateEventW (nullptr, TRUE, FALSE, nullptr);
	CHECK (gate && SetEnvironmentVariableA ("ROVER_TEST_GATE",
		std::to_string (reinterpret_cast<uintptr_t> (gate)).c_str ()));
	SetEnvironmentVariableA ("ROVER_TEST_DEVICE", "blocked");
	for (int i = 0; i < 3; ++i)
	{
		rp_job_impl job;
		auto pending = diagnose (p, p.info.handlers.front (), &job, select_disk (d), RP_DIAG_OPEN);
		while (!job.done)
			CHECK (pending.wait_for (std::chrono::milliseconds (2)) == std::future_status::timeout);
		admin = i != 0;
		fail_once = i == 1;
		if (i == 2)
			plugins_removed ();
		CHECK (SetEvent (gate));
		auto r = pending.get ();
		CHECK (r.status == (i == 2 ? RP_E_GONE : RP_E_DENIED) && r.report.records.empty ());
		CHECK (!fail_once && ResetEvent (gate));
		admin = true;
		d.disk_generation = generation ();
	}
	puts ("PASS blocked read, permission revoked, transient token failure and removal discard late success");
	g_extracting = true;
	for (auto which : { normal, cancel_button, close_window, changed, removed, reused, exiting })
	{
		test = which;
		step = 0;
		SetEnvironmentVariableA ("ROVER_TEST_DEVICE", test == normal || test == reused ? "" : test == exiting ? "blocked" : "wait");
		auto count = opens.load ();
		auto menu = CreatePopupMenu ();
		append_device_menu (menu, d);
		CHECK (GetMenuItemID (GetSubMenu (menu, 0), 0) == IDM_DEVICE_BASE && count == opens);
		DestroyMenu (menu);
		auto timer = SetTimer (nullptr, 0, 10, drive);
		CHECK (timer);
		open_diagnostic (IDM_DEVICE_BASE);
		KillTimer (nullptr, timer);
		CHECK (!active && step == 4 && count + (test == normal ? 8 : test == changed || test == removed ? 1 : 2) == opens);
		if (test == removed)
		{
			CHECK (!select_disk (d));
			d.disk_generation = generation ();
		}
		printf ("PASS dialog scenario %d\n", test);
	}
	MSG msg;
	CHECK (PeekMessageW (&msg, g_main, WM_CLOSE, WM_CLOSE, PM_REMOVE));
	CHECK (CloseHandle (gate));
	puts ("PASS exit waited for blocked read and forwarded WM_CLOSE");
	SetEnvironmentVariableA ("ROVER_TEST_DEVICE", "range");
	auto bad = dispatch ();
	CHECK (bad.status == RP_E_INVALID && bad.report.records.empty ());
	plugins_stop ();
	CHECK (!GetModuleHandleW (L"smart.dll"));
	DestroyWindow (g_main);
	puts ("PASS stale handles, range rejection, drain and unload");
}
