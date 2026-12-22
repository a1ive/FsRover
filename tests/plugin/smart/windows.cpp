// SPDX-License-Identifier: GPL-3.0-or-later
#include "mainwnd.h"
#include "pluginhost.h"
#include "resource.h"
#include <winioctl.h>
#include <cstdio>

#define CHECK(x) do { if (!(x)) { std::fprintf (stderr, "FAIL %d: %s\n", __LINE__, #x); ExitProcess (1); } } while (0)

// Intercept OS boundaries in this executable only. No elevated token or disk I/O.
static bool admin, deny_token;
static std::atomic<unsigned> opens, instance { 1 };
static STORAGE_BUS_TYPE fake_bus = BusTypeNvme;
static BOOL token_query (HANDLE, TOKEN_INFORMATION_CLASS kind, void *p, DWORD n, DWORD *size)
{
	CHECK (kind == TokenElevation && n == sizeof (TOKEN_ELEVATION));
	static_cast<TOKEN_ELEVATION *> (p)->TokenIsElevated = admin;
	*size = n;
	return !deny_token;
}
#define GetTokenInformation token_query
#include "../../../FsRover/pluginhost.cpp"
#undef GetTokenInformation

static DWORD mapping (const wchar_t *name, wchar_t *out, DWORD n)
{
	CHECK (!wcscmp (name, L"PhysicalDrive7"));
	wcscpy_s (out, n, L"disk7");
	return 6;
}

static HANDLE open_disk (const wchar_t *name, DWORD mask, DWORD, void *, DWORD, DWORD, void *)
{
	CHECK (!wcscmp (name, L"\\\\.\\PhysicalDrive7") && !mask);
	++opens;
	return CreateEventW (nullptr, TRUE, FALSE, nullptr);
}

static BOOL control (HANDLE, DWORD code, void *, DWORD, void *data, DWORD n, DWORD *got, void *)
{
	if (code == IOCTL_STORAGE_GET_DEVICE_NUMBER_EX)
	{
		auto p = static_cast<STORAGE_DEVICE_NUMBER_EX *> (data);
		p->Size = *got = n;
		p->DeviceType = FILE_DEVICE_DISK;
		p->DeviceNumber = 7;
		p->DeviceGuid.Data1 = instance;
	}
	else
	{
		CHECK (code == IOCTL_STORAGE_QUERY_PROPERTY);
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
		case exiting: plugins_request_exit (); break;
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
	CHECK (s->job.done == (unsigned) step + 1);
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

int main ()
{
	setvbuf (stdout, nullptr, _IONBF, 0);
	InitCommonControls ();
	g_main = CreateWindowW (L"STATIC", L"", WS_OVERLAPPED, 0, 0, 100, 100, nullptr, nullptr, nullptr, nullptr);
	CHECK (g_main);
	backend_diskent d {};
	d.dev_id = BACKEND_DEV_WINDISK;
	d.size = 8192;
	d.name = "hd7";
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
	for (auto kind : { BusTypeRAID, BusTypeVirtual, BusTypeSpaces, BusTypeUnknown })
	{
		fake_bus = kind;
		CHECK (dispatch ().status == RP_E_UNSUPPORTED && !GetModuleHandleW (L"smart.dll"));
	}
	fake_bus = BusTypeNvme;
	puts ("PASS permission, opt-in, whole disk filtering, rejected logical devices before DLL load");
	g_extracting = true;
	for (auto which : { normal, cancel_button, close_window, changed, removed, reused, exiting })
	{
		test = which;
		step = 0;
		SetEnvironmentVariableA ("ROVER_TEST_DEVICE", test == normal || test == reused ? "" : "wait");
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
	SetEnvironmentVariableA ("ROVER_TEST_DEVICE", "range");
	auto bad = dispatch ();
	CHECK (bad.status == RP_E_INVALID && bad.report.records.empty ());
	plugins_stop ();
	CHECK (!GetModuleHandleW (L"smart.dll"));
	DestroyWindow (g_main);
	puts ("PASS stale handles, range rejection, drain and unload");
}
