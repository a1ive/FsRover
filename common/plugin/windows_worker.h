// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "../../FsRover/strconv.h"
#include <userenv.h>
#include <sddl.h>
#include <bcrypt.h>
#include <deque>

#pragma comment (lib, "userenv.lib")
#pragma comment (lib, "bcrypt.lib")
#pragma comment (lib, "advapi32.lib")

namespace plugins::ipc
{
inline void channel::transfer (bool writing, char *data, size_t count)
{
	while (count)
	{
		DWORD n = 0;
		BOOL ok = writing ? WriteFile (output, data, DWORD (count), &n, nullptr)
			: ReadFile (input, data, DWORD (count), &n, nullptr);
		if (!ok || !n)
			throw failure (RP_E_INTERNAL, "Parser disconnected");
		data += n;
		count -= n;
	}
}

struct owned
{
	HANDLE h = nullptr;
	owned () = default;
	owned (const owned &) = delete;
	~owned () { if (h && h != INVALID_HANDLE_VALUE) CloseHandle (h); }
};

inline void setup (bool ok)
{
	if (!ok)
	{
		auto code = GetLastError ();
		throw std::runtime_error ("Windows parser setup failed: " + std::to_string (code));
	}
}

struct process : channel
{
	owned reader, writer, child, job_object, mapping;
	std::wstring profile, directory;
	PSID sid = nullptr;
	std::vector<std::wstring> copies;
	std::deque<owned> pins;
	uint8_t *buffer = nullptr;

	HANDLE pin (const std::wstring &path, bool folder)
	{
		auto &file = pins.emplace_back ().h;
		file = CreateFileW (path.c_str (), folder ? FILE_READ_ATTRIBUTES | FILE_TRAVERSE : GENERIC_READ,
			folder ? FILE_SHARE_READ | FILE_SHARE_WRITE : FILE_SHARE_READ, nullptr, OPEN_EXISTING,
			FILE_FLAG_OPEN_REPARSE_POINT | (folder ? FILE_FLAG_BACKUP_SEMANTICS : 0), nullptr);
		BY_HANDLE_FILE_INFORMATION info {};
		setup (file != INVALID_HANDLE_VALUE && GetFileInformationByHandle (file, &info)
			&& GetFileType (file) == FILE_TYPE_DISK && !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
			&& bool (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == folder);
		return file;
	}

	void stage (const parser_package &package, packet &args)
	{
		// The original DLLs are pinned by the approving host. Grant RX
		// to this SID on private copies of code only, never on a source file.
		GUID random {};
		setup (!BCryptGenRandom (nullptr, reinterpret_cast<PUCHAR> (&random), sizeof (random),
			BCRYPT_USE_SYSTEM_PREFERRED_RNG));
		wchar_t name[80];
		swprintf_s (name, L"FsRover.%08lx%04x%04x%02x%02x%02x%02x%02x%02x%02x%02x",
			random.Data1, random.Data2, random.Data3, random.Data4[0], random.Data4[1],
			random.Data4[2], random.Data4[3], random.Data4[4], random.Data4[5], random.Data4[6], random.Data4[7]);
		profile = name;
		auto hr = CreateAppContainerProfile (name, name, name, nullptr, 0, &sid);
		if (hr != S_OK)
			throw std::runtime_error ("Cannot create AppContainer: " + std::to_string (hr));
		struct security
		{
			LPWSTR id = nullptr;
			PSECURITY_DESCRIPTOR sd = nullptr;
			~security () { LocalFree (id); LocalFree (sd); }
		} acl;
		setup (!!ConvertSidToStringSidW (sid, &acl.id));
		auto rules = std::wstring (L"D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;GRGX;;;") + acl.id + L")";
		setup (!!ConvertStringSecurityDescriptorToSecurityDescriptorW (rules.c_str (), SDDL_REVISION_1, &acl.sd, nullptr));
		SECURITY_ATTRIBUTES access { sizeof (access), acl.sd, FALSE };
		wchar_t temp[MAX_PATH];
		auto n = GetTempPathW (MAX_PATH, temp);
		setup (n > 3 && n < MAX_PATH && temp[1] == L':' && temp[2] == L'\\' && GetDriveTypeW (std::wstring (temp, 3).c_str ()) == DRIVE_FIXED);
		auto folder = std::wstring (temp) + name;
		for (size_t i = folder.find (L'\\', 3); i != folder.npos; i = folder.find (L'\\', i + 1))
			pin (folder.substr (0, i), true);
		setup (!!CreateDirectoryW (folder.c_str (), &access));
		directory = std::move (folder);
		pin (directory, true);
		uint64_t remaining = 64 << 20;
		std::vector<char> bytes (65536), copy (65536);
		for (auto &file : package.libraries)
		{
			owned from, to;
			from.h = CreateFileW ((package.directory + L"\\" + file).c_str (), GENERIC_READ, FILE_SHARE_READ,
				nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
			setup (from.h != INVALID_HANDLE_VALUE);
			copies.push_back (directory + L"\\" + file);
			to.h = CreateFileW (copies.back ().c_str (), GENERIC_WRITE, 0, &access, CREATE_NEW, 0, nullptr);
			setup (to.h != INVALID_HANDLE_VALUE);
			for (;;)
			{
				DWORD got, written;
				setup (!!ReadFile (from.h, bytes.data (), DWORD (bytes.size ()), &got, nullptr));
				if (!got)
					break;
				setup (got <= remaining && WriteFile (to.h, bytes.data (), got, &written, nullptr) && got == written);
				remaining -= got;
			}
			CloseHandle (to.h);
			to.h = nullptr;
			// LoadLibrary reopens by name. Compare under the final read
			// lock, including the last partial block and both EOFs.
			auto locked = pin (copies.back (), false);
			setup (!!SetFilePointerEx (from.h, {}, nullptr, FILE_BEGIN));
			for (;;)
			{
				DWORD a, b;
				setup (ReadFile (from.h, bytes.data (), DWORD (bytes.size ()), &a, nullptr)
					&& ReadFile (locked, copy.data (), DWORD (copy.size ()), &b, nullptr)
					&& a == b && !memcmp (bytes.data (), copy.data (), a));
				if (!a)
					break;
			}
		}
		args.text (narrow (directory));
		args.put (package.libraries.size () > 1);
	}

	void launch (const parser_package &package, bool bitmap, packet &args)
	{
		stage (package, args);
		job_object.h = CreateJobObjectW (nullptr, nullptr);
		JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits {};
		limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
			| JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
		limits.BasicLimitInformation.ActiveProcessLimit = 1;
		limits.ProcessMemoryLimit = 512 << 20;
		setup (job_object.h && SetInformationJobObject (job_object.h, JobObjectExtendedLimitInformation,
			&limits, sizeof (limits)));
		SECURITY_ATTRIBUTES inherit { sizeof (inherit), nullptr, TRUE };
		owned in, out;
		setup (CreatePipe (&in.h, &writer.h, &inherit, 65536)
			&& SetHandleInformation (writer.h, HANDLE_FLAG_INHERIT, 0)
			&& CreatePipe (&reader.h, &out.h, &inherit, 65536)
			&& SetHandleInformation (reader.h, HANDLE_FLAG_INHERIT, 0));
		input = reader.h;
		output = writer.h;
		if (bitmap)
		{
			mapping.h = CreateFileMappingW (INVALID_HANDLE_VALUE, &inherit, PAGE_READWRITE, 0, pixels, nullptr);
			setup (mapping.h != nullptr);
			buffer = static_cast<uint8_t *> (MapViewOfFile (mapping.h, FILE_MAP_READ, 0, 0, pixels));
			setup (buffer != nullptr);
		}
		STARTUPINFOEXW si {};
		si.StartupInfo.cb = sizeof (si);
		si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
		si.StartupInfo.hStdInput = in.h;
		si.StartupInfo.hStdOutput = out.h;
		si.StartupInfo.hStdError = mapping.h;
		SIZE_T length = 0;
		InitializeProcThreadAttributeList (nullptr, 3, 0, &length);
		std::vector<char> storage (length);
		si.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST> (storage.data ());
		setup (!!InitializeProcThreadAttributeList (si.lpAttributeList, 3, 0, &length));
		struct cleanup
		{
			LPPROC_THREAD_ATTRIBUTE_LIST list;
			~cleanup () { DeleteProcThreadAttributeList (list); }
		} guard { si.lpAttributeList };
		HANDLE list[] = { in.h, out.h, mapping.h };
		SECURITY_CAPABILITIES caps { sid, nullptr, 0, 0 };
		auto set = [&] (DWORD_PTR key, void *value, size_t size)
		{
			setup (!!UpdateProcThreadAttribute (si.lpAttributeList, 0, key, value, size, nullptr, nullptr));
		};
		set (PROC_THREAD_ATTRIBUTE_HANDLE_LIST, list, (bitmap ? 3 : 2) * sizeof (HANDLE));
		set (PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &caps, sizeof (caps));
		set (PROC_THREAD_ATTRIBUTE_JOB_LIST, &job_object.h, sizeof (HANDLE));
		std::wstring exe (32768, 0);
		auto n = GetModuleFileNameW (nullptr, exe.data (), DWORD (exe.size ()));
		setup (n && n < exe.size ());
		exe.resize (n);
		auto cmd = L"\"" + exe + L"\" --rover-parser";
		wchar_t system[MAX_PATH], root[MAX_PATH];
		n = GetWindowsDirectoryW (root, MAX_PATH);
		setup (n && n < MAX_PATH);
		n = GetSystemDirectoryW (system, MAX_PATH);
		setup (n && n < MAX_PATH);
		auto env = std::wstring (L"SystemRoot=") + root + L'\0';
		for (auto key : { L"USERPROFILE", L"LOCALAPPDATA", L"APPDATA", L"TEMP", L"TMP", L"windir" })
		{
			wchar_t value[32768];
			auto length_needed = GetEnvironmentVariableW (key, value, 32768);
			if (length_needed && length_needed < 32768)
				env += std::wstring (key) + L'=' + value + L'\0';
		}
		PROCESS_INFORMATION pi {};
		setup (!!CreateProcessW (exe.c_str (), cmd.data (), nullptr, nullptr, TRUE,
			EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
			env.data (), system, &si.StartupInfo, &pi));
		child.h = pi.hProcess;
		CloseHandle (pi.hThread);
	}
	void terminate () const
	{
		if (child.h)
			TerminateProcess (child.h, 1);
	}
	bool wait ()
	{
		DWORD code;
		return WaitForSingleObject (child.h, 2000) == WAIT_OBJECT_0
			&& GetExitCodeProcess (child.h, &code) && !code;
	}
	~process ()
	{
		terminate ();
		if (child.h)
			wait ();
		if (buffer)
			UnmapViewOfFile (buffer);
		pins.clear ();
		for (auto &path : copies)
			DeleteFileW (path.c_str ());
		if (!directory.empty ())
			RemoveDirectoryW (directory.c_str ());
		if (sid)
		{
			FreeSid (sid);
			DeleteAppContainerProfile (profile.c_str ());
		}
	}
};

struct child_image
{
	HMODULE library = nullptr;
	uint8_t *buffer = nullptr;
	void connect (channel &link)
	{
		SetErrorMode (SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
		link.input = GetStdHandle (STD_INPUT_HANDLE);
		link.output = GetStdHandle (STD_OUTPUT_HANDLE);
		owned token;
		DWORD n, container = 0;
		if (!OpenProcessToken (GetCurrentProcess (), TOKEN_QUERY, &token.h)
			|| !GetTokenInformation (token.h, TokenIsAppContainer, &container, sizeof (container), &n))
			throw failure (RP_E_DENIED, "Check AppContainer: " + std::to_string (GetLastError ()));
		if (!container)
			throw failure (RP_E_DENIED, "Parser requires an AppContainer");
	}
	rp_init_fn load (packet &args, bool bitmap, const std::string &module)
	{
		if (bitmap)
		{
			buffer = static_cast<uint8_t *> (MapViewOfFile (GetStdHandle (STD_ERROR_HANDLE), FILE_MAP_WRITE, 0, 0, pixels));
			if (!buffer)
				throw failure (RP_E_DENIED, "MapViewOfFile: " + std::to_string (GetLastError ()));
		}
		auto path = widen (args.take (32768)) + L"\\" + widen (module);
		auto flags = LOAD_LIBRARY_SEARCH_SYSTEM32 | (args.get () ? LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR : 0);
		library = LoadLibraryExW (path.c_str (), nullptr, flags);
		if (!library)
			throw failure (RP_E_IO, "LoadLibraryEx: " + std::to_string (GetLastError ()));
		auto address = GetProcAddress (library, "rover_plugin_init");
		rp_init_fn init;
		memcpy (&init, &address, sizeof (init));
		return init;
	}
};
}
