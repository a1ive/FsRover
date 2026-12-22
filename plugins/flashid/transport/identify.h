// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "../flashid.h"
#include <string_view>
#ifdef _WIN32
#include <windows.h>
#else
#include "../../../common/plugin/linux_block.h"
#endif

namespace flashid
{
inline void require (bool ok, rp_status status)
{
	if (!ok)
		throw status;
}

inline void check (rp_status status)
{
	require (!status, status);
}

class drive
{
	bool sata = false;
#ifdef _WIN32
	HANDLE file = INVALID_HANDLE_VALUE;
	GUID instance {};
	DWORD control (DWORD code, void *input, DWORD size, void *out, DWORD capacity);
#else
	int fd = -1;
	plugins::linux_block target;
#endif
public:
	drive () = default;
	drive (const drive &) = delete;
	drive &operator= (const drive &) = delete;
	~drive ();
	void open (const rp_device_info &disk);
	void verify (const rp_device_info &disk);
	std::vector<uint8_t> identify ();
};

struct profile
{
	std::string_view model, firmware;
};
std::span<const profile> approved ();
}
