// SPDX-License-Identifier: GPL-3.0-or-later
/* Exercise the real chooser, COM activations and two mount backends. */
#include "gui.h"
#include <atomic>
#include <shlobj.h>
#include <rover.h>
#include <cstdio>

#define CHECK(expr) do { if (!(expr)) { fprintf (stderr, "FAILED %d: %s (last error %lu)\n", \
	__LINE__, #expr, GetLastError ()); ExitProcess (1); } } while (0)

static std::atomic<int> activations;
static HRESULT activate (REFCLSID cls, IUnknown *outer, DWORD context, REFIID iid, void **out)
{
	CHECK (context == CLSCTX_LOCAL_SERVER);
	++activations;
	return CoCreateInstance (cls, outer, context, iid, out);
}

#define CoCreateInstance activate
#include "../../FsRover/shellview.cpp"
#undef CoCreateInstance

using namespace plugins;
static HWND current, notify;
static UINT_PTR gone;
static LRESULT CALLBACK receive (HWND window, UINT msg, WPARAM wp, LPARAM lp)
{
	if (msg == WM_APP_DOKAN_GONE)
		gone = (UINT_PTR) lp;
	return DefWindowProcW (window, msg, wp, lp);
}
static dokan_mount *volume;
static const std::string sample = "(img0)/docs/sample.docx";
static std::wstring drive;
static bool decline, shown, unmounting;
static ULONGLONG start;

static DWORD access_error (const std::wstring &path, DWORD access, DWORD share)
{
	auto file = CreateFileW (path.c_str (), access, share, nullptr, OPEN_EXISTING, 0, nullptr);
	if (file == INVALID_HANDLE_VALUE)
		return GetLastError ();
	CloseHandle (file);
	return 0;
}

static void unlocked (const std::wstring &path)
{
	for (int n = 0; n < 60; ++n)
	{
		if (!access_error (path, GENERIC_READ, 0))
		{
			printf ("exclusive read after close OK (%d ms)\n", n * 50);
			return;
		}
		Sleep (50);
	}
	CHECK (false);
}

static BOOL CALLBACK find_preview (HWND window, LPARAM param)
{
	auto c = (chooser *) param;
	DWORD pid;
	GetWindowThreadProcessId (window, &pid);
	if (pid != GetCurrentProcessId () || !IsWindowVisible (window)
		|| window_text (window) != c->state->title)
		return TRUE;
	if (!shown)
	{
		shown = true;
		start = GetTickCount64 ();
		CHECK (activations == 2 && c->state->approved && !c->session);
		auto &path = c->state->mount->path;
		CHECK (access_error (path, GENERIC_READ, 0) == ERROR_SHARING_VIOLATION);
		CHECK (access_error (path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE));
		printf ("capture %p\n", window);
	}
	if (GetTickCount64 () - start > 5400 && !c->state->stop)
	{
		if (unmounting)
		{
			CHECK (!dokanfs_unmount (volume));
			CHECK (!dokanfs_preview (sample, generation ()));
		}
		else
			PostMessageW (window, WM_CLOSE, 0, 0);
	}
	return FALSE;
}

static void CALLBACK drive_dialog (HWND, UINT, UINT_PTR, DWORD)
{
	if (!current || !IsWindow (current))
		return;
	auto c = (chooser *) GetWindowLongPtrW (current, DWLP_USER);
	if (!c)
		return;
	if (c->failed)
	{
		PostMessageW (current, WM_CLOSE, 0, 0);
		return;
	}
	if (!c->populated || c->state->stop)
		return;
	if (c->state->selection < 0)
	{
		auto &id = c->state->options.front ().id;
		CHECK (id == L"{84F66100-FF7C-4FB4-B0C0-02CD7FB668FE}" || id == L"{00020827-0000-0000-C000-000000000046}"
			|| id == L"{65235197-874B-4A07-BDC5-E65EA825B718}" || id == L"{3A84F9C2-6164-485C-A7D9-4B27F8AC009E}");
		printf ("handler %ls\n", id.c_str ());
		SendDlgItemMessageW (current, IDOK, BM_CLICK, 0, 0);
		return;
	}
	if (c->offered && !c->state->approved)
	{
		CHECK (activations == 1 && !c->session);
		SendMessageW (current, WM_COMMAND, IDOK, 0);
		CHECK (!c->state->approved);
		auto &path = c->state->mount->path;
		DWORD lock = access_error (path, GENERIC_READ, 0);
		DWORD write = access_error (path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE);
		printf ("before consent %ls exclusive=%lu write=%lu\n", path.c_str (), lock, write);
		CHECK (write && lock == ERROR_SHARING_VIOLATION);
		SendDlgItemMessageW (current, decline ? IDCANCEL : IDC_SHELL_MOUNT, BM_CLICK, 0, 0);
	}
	if (c->state->approved)
		EnumWindows (find_preview, (LPARAM) c);
}

static bool exercise (const std::string &ext, bool cancel = false, bool retire = false)
{
	const bool exiting = false;
	auto path = "(img0)/docs/sample." + ext;
	chooser c (current, path, generation (), exiting);
	decline = cancel;
	unmounting = retire;
	shown = false;
	activations = 0;
	auto timer = SetTimer (nullptr, 0, 50, drive_dialog);
	CHECK (timer);
	dialog_box (IDD_SHELL, nullptr, choose, (LPARAM) &c);
	KillTimer (nullptr, timer);
	current = nullptr;
	printf ("result %s shown=%d activated=%d %ls %08lX\n", ext.c_str (), shown, activations.load (),
		c.error.stage ? c.error.stage : L"closed", (ULONG) c.error.hr);
	CHECK (!c.sta.joinable () && !c.state->mount);
	if (!volume)
		return !shown && activations == 1 && c.error.hr == E_NOINTERFACE;
	unlocked (drive + L"\\docs\\sample." + widen (ext));
	if (cancel)
		return c.offered && activations == 1 && !shown && !c.error.stage;
	return shown && c.error.hr == (retire ? STG_E_REVERTED : S_OK);
}

static void mount_image (wchar_t letter, const char *device)
{
	wchar_t target[512];
	for (int n = 0; n < 60 && QueryDosDeviceW (drive.c_str (), target, ARRAYSIZE (target)); ++n)
		Sleep (50);
	CHECK (!QueryDosDeviceW (drive.c_str (), target, ARRAYSIZE (target)) && GetLastError () == ERROR_FILE_NOT_FOUND);
	std::wstring error;
	volume = dokanfs_mount (device, "tar", 0, 512, letter, false, &error);
	if (!volume)
		printf ("mount failed %ls\n", error.c_str ());
	CHECK (volume && QueryDosDeviceW (drive.c_str (), target, ARRAYSIZE (target)));
	printf ("mounted %s %ls %ls %ls\n", device, dokanfs_backend_name (), drive.c_str (), target);
}

static void check_mount ()
{
	for (auto path : { "(img1)/docs/sample.docx", "(img0)/../file", "(img0)/a//b", "(img0)/a./x",
		"(img0)/a:b", "(img0)/a\\b", "(img0)/NUL.pdf", "(img0)/com1.docx", "(img0)/\xef\x80\x80",
		"(img0)/bad\xff", "(img0)/end ", "(hd0)/docs/sample.docx" })
		CHECK (!dokanfs_preview (path, generation ()));
	for (auto path : { "(img0)/alias.docx", "(img0)/link/sample.docx", "(img0)/docs",
		"(img0)/same.pdf", "(img0)/missing" })
	{
		auto lease = dokanfs_preview (path, generation ());
		CHECK (lease && lease->open () == INVALID_HANDLE_VALUE);
	}
	auto lease = dokanfs_preview (sample, generation ());
	CHECK (lease && lease->valid ());
	auto file = lease->open ();
	CHECK (file != INVALID_HANDLE_VALUE);
	char magic[2];
	DWORD got;
	CHECK (ReadFile (file, magic, 2, &got, nullptr) && got == 2 && !memcmp (magic, "PK", 2));
	CloseHandle (file);
	DWORD write = access_error (lease->path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE);
	printf ("write without pin %lu\n", write);
	CHECK (write == ERROR_ACCESS_DENIED || write == ERROR_WRITE_PROTECT);
}

int wmain (int argc, wchar_t **argv)
{
	CHECK (argc == 4 && preview_allowed ());
	setvbuf (stdout, nullptr, _IONBF, 0);
	CHECK (SUCCEEDED (CoInitializeEx (nullptr, COINIT_APARTMENTTHREADED)));
	notify = CreateWindowW (L"STATIC", L"P4.6", 0, 0, 0, 0, 0, nullptr, nullptr, nullptr, nullptr);
	CHECK (notify && backend_start (notify, true));
	SetWindowLongPtrW (notify, GWLP_WNDPROC, (LONG_PTR) receive);
	MSG msg;
	CHECK (GetMessageW (&msg, notify, WM_APP_BACKEND_READY, WM_APP_BACKEND_READY) > 0);
	CHECK (backend_call ([&]
	{
		CHECK (!rover_winfile_add ("img0", narrow (argv[1]).c_str (), 0));
		CHECK (!rover_winfile_add ("img1", narrow (argv[2]).c_str (), 0));
	}));
	bool desktop = !wcscmp (argv[3], L"desktop");
	CHECK (!dokanfs_available () && !dokanfs_preview (sample, generation ()));
	if (desktop)
		CHECK (exercise ("docx"));
	CHECK (dokanfs_init (notify));
	wchar_t letter = L'Z';
	while (letter > L'D' && (GetLogicalDrives () & (1u << (letter - L'A'))))
		--letter;
	CHECK (letter > L'D');
	drive = std::wstring (1, letter) + L":";
	bool ok = true;
	for (auto backend : { dokanfs_backend::winfsp, dokanfs_backend::dokan })
	{
		if (!dokanfs_select_backend (backend))
		{
			printf ("SKIP unavailable backend %d\n", int (backend));
			continue;
		}
		mount_image (letter, "img0");
		check_mount ();
		if (desktop)
		{
			CHECK (exercise ("docx", true));
			for (auto ext : { "docx", "xlsx", "pptx", "pdf", "rtf" })
				ok &= exercise (ext);
			ok &= exercise ("docx", false, true);
		}
		else
		{
			auto lease = dokanfs_preview (sample, generation ());
			CHECK (lease && !dokanfs_unmount_all () && !lease->valid ());
		}
		while (PeekMessageW (&msg, notify, WM_APP_DOKAN_GONE, WM_APP_DOKAN_GONE, PM_REMOVE))
			DispatchMessageW (&msg);
		auto old = std::exchange (gone, 0);
		CHECK (dokanfs_find_id (old) == volume && dokanfs_unmount (volume));
		mount_image (letter, "img1");
		CHECK (!dokanfs_find_id (old) && !dokanfs_preview (sample, generation ()));
		auto other = "(img1)/docs/sample.docx";
		CHECK (!dokanfs_preview (other, generation () - 1));
		auto lease = dokanfs_preview (other, generation ());
		CHECK (lease && lease->valid ());
		auto file = lease->open ();
		CHECK (file != INVALID_HANDLE_VALUE);
		char magic[2];
		DWORD got;
		CHECK (ReadFile (file, magic, 2, &got, nullptr) && got == 2 && !memcmp (magic, "XX", 2));
		CloseHandle (file);
		if (backend == dokanfs_backend::winfsp)
			invalidate ();
		else
			dokanfs_invalidate_all ();
		CHECK (!lease->valid () && lease->open () == INVALID_HANDLE_VALUE);
		lease.reset ();
		CHECK (!dokanfs_preview (other, generation ()));
		CHECK (dokanfs_unmount_all ());
		volume = nullptr;
		while (PeekMessageW (&msg, notify, WM_APP_DOKAN_GONE, WM_APP_DOKAN_GONE, PM_REMOVE))
			CHECK (!dokanfs_find_id ((UINT_PTR) msg.lParam));
	}
	dokanfs_shutdown ();
	CHECK (backend_stop ());
	DestroyWindow (notify);
	CoUninitialize ();
	CHECK (ok);
	puts ("PASS mounted paths");
}
