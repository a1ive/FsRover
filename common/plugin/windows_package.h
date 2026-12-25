// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "../../FsRover/cng_hash.h"
#include <deque>
#include <set>
#include <stdexcept>

namespace plugins
{
namespace
{
#if defined(_M_ARM64)
constexpr char target[] = "windows-arm64";
#elif defined(_M_X64)
constexpr char target[] = "windows-x64";
#else
constexpr char target[] = "windows-x86";
#endif

struct handle
{
	HANDLE file;
	explicit handle (const std::wstring &path, bool directory = false)
	{
		/* Metadata-only opens do not prevent directory renames. */
		DWORD access = directory ? FILE_READ_ATTRIBUTES | FILE_TRAVERSE : GENERIC_READ;
		file = CreateFileW (path.c_str (), access,
			FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT
			| (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0), nullptr);
		BY_HANDLE_FILE_INFORMATION info {};
		if (file == INVALID_HANDLE_VALUE || !GetFileInformationByHandle (file, &info)
			|| GetFileType (file) != FILE_TYPE_DISK
			|| (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
				!= (directory ? FILE_ATTRIBUTE_DIRECTORY : 0u))
		{
			if (file != INVALID_HANDLE_VALUE)
				CloseHandle (file);
			throw std::runtime_error ("Missing, redirected or inaccessible package file");
		}
	}
	~handle () { CloseHandle (file); }
	handle (const handle &) = delete;
	handle &operator= (const handle &) = delete;
};

template<class Fn>
void enumerate (const std::wstring &pattern, Fn fn)
{
	WIN32_FIND_DATAW data;
	HANDLE search = FindFirstFileW (pattern.c_str (), &data);
	if (search == INVALID_HANDLE_VALUE)
	{
		if (GetLastError () != ERROR_FILE_NOT_FOUND)
			throw std::runtime_error ("Cannot enumerate packages");
		return;
	}
	struct cleanup
	{
		HANDLE search;
		~cleanup () { FindClose (search); }
	} guard { search };
	do
	{
		if (wcscmp (data.cFileName, L".") && wcscmp (data.cFileName, L".."))
			fn (data);
	} while (FindNextFileW (search, &data));
	if (GetLastError () != ERROR_NO_MORE_FILES)
		throw std::runtime_error ("Incomplete directory scan");
}

std::string read_json (const std::wstring &dir)
{
	handle file (dir + L"\\plugin.json");
	std::string s (65537, '\0');
	DWORD got = 0;
	if (!ReadFile (file.file, s.data (), (DWORD) s.size (), &got, nullptr) || got > 65536
		|| !MultiByteToWideChar (CP_UTF8, MB_ERR_INVALID_CHARS, s.data (), (int) got, nullptr, 0))
		throw std::runtime_error ("Invalid UTF-8 or manifest size");
	s.resize (got);
	return s;
}

/* A failed token query must never grant the more permissive policy. */
bool bundled_only ()
{
	HANDLE token;
	TOKEN_ELEVATION elevation {};
	DWORD length;
	if (!OpenProcessToken (GetCurrentProcess (), TOKEN_QUERY, &token))
		throw std::runtime_error ("Cannot query process token");
	BOOL ok = GetTokenInformation (token, TokenElevation, &elevation, sizeof (elevation), &length);
	CloseHandle (token);
	if (!ok || length != sizeof (elevation))
		throw std::runtime_error ("Cannot query token elevation");
	return elevation.TokenIsElevated != 0;
}

struct bundled_file
{
	const wchar_t *package, *name;
	const char *sha256;
};

constexpr bundled_file bundled[] = {
#include <bundled_plugins.inc>
};

void verify_digest (const std::wstring &dir, const std::wstring &name, const std::string &bytes)
{
	auto folder = dir.substr (dir.rfind (L'\\') + 1);
	for (auto &file : bundled)
		if (folder == file.package && name == file.name)
		{
			cng_hash h;
			UCHAR digest[32];
			if (!cng_open (h, BCRYPT_SHA256_ALGORITHM)
				|| BCryptHashData (h.hash, (PUCHAR) bytes.data (), (ULONG) bytes.size (), 0) < 0
				|| BCryptFinishHash (h.hash, digest, sizeof (digest), 0) < 0)
				throw std::runtime_error ("SHA-256 unavailable");
			if (_stricmp (file.sha256, hex_bytes (digest, sizeof (digest)).c_str ()))
				throw std::runtime_error (name == L"plugin.json"
					? "Bundled manifest SHA-256 mismatch" : "Bundled DLL SHA-256 mismatch");
			return;
		}
	throw std::runtime_error ("Administrator mode requires a bundled plugin");
}

std::set<std::wstring> libraries (const std::wstring &dir)
{
	std::set<std::wstring> names;
	enumerate (dir + L"\\*.dll", [&] (const auto &data)
	{
		if (names.size () >= 128)
			throw std::runtime_error ("Too many DLLs");
		names.insert (data.cFileName);
	});
	return names;
}

/* Shipped plugins are self-contained. Never add their directory to
   the dependency search path, even after checking the current DLL set. */
void verify_dll (const std::wstring &dir, const std::wstring &name, HANDLE file)
{
	if (libraries (dir) != std::set<std::wstring> { name })
		throw std::runtime_error ("Unexpected or missing DLL in bundled package");
	LARGE_INTEGER size;
	/* Bound discovery work even if a package contains a huge file. */
	if (!GetFileSizeEx (file, &size) || size.QuadPart <= 0 || size.QuadPart > 16 * 1024 * 1024)
		throw std::runtime_error ("Invalid bundled DLL size");
	std::string bytes ((size_t) size.QuadPart, '\0');
	DWORD got;
	if (!ReadFile (file, bytes.data (), (DWORD) bytes.size (), &got, nullptr) || got != bytes.size ())
		throw std::runtime_error ("Cannot read bundled DLL");
	verify_digest (dir, name, bytes);
}

void pin_parents (const std::wstring &dir, std::deque<handle> &pins)
{
	/* LoadLibraryEx reopens by name. Pin each path component from the
	   local drive down and reject junctions before opening the image. */
	if (dir.size () < 4 || dir[1] != L':' || dir[2] != L'\\'
		|| GetDriveTypeW (dir.substr (0, 3).c_str ()) != DRIVE_FIXED)
		throw std::runtime_error ("Bundled plugins require a fixed local drive");
	for (size_t i = dir.find (L'\\', 3); i != dir.npos; i = dir.find (L'\\', i + 1))
		pins.emplace_back (dir.substr (0, i), true);
}
}
}
