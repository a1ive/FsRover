// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <rover.h>
#include <string>

namespace plugins
{
inline std::string
bitmap_device (const std::string &path)
{
	size_t start = path.starts_with ("(img") ? 4 : path.starts_with ("(loop") ? 5 : 0;
	if (!start)
		return {};
	auto end = path.find_first_not_of ("0123456789", start);
	if (end == start || end == path.npos)
		return {};
	auto suffix = path[end] == ',' ? path.find_first_not_of (",abcdefghijklmnopqrstuvwxyz0123456789", end) : end;
	if (suffix == path.npos || path.compare (suffix, 2, ")/"))
		return {};
	return path.substr (1, end - 1);
}

// Resolve the complete chain on the owner thread immediately before opening
// the stream. Never send a physical or decrypted parent to a bitmap plugin.
inline bool
bitmap_image (const std::string &path)
{
	auto dev = bitmap_device (path);
	for (unsigned depth = 0; depth <= 16; ++depth)
	{
		if (dev.starts_with ("img"))
#ifdef _WIN32
			return rover_winfile_get_path (dev.c_str ()) != nullptr;
#else
			return rover_posixfile_get_path (dev.c_str ()) != nullptr;
#endif
		if (dev.empty ())
			return false;
		auto parent = rover_loopback_get_file (dev.c_str ());
		if (!parent)
			return false;
		dev = bitmap_device (parent);
	}
	return false;
}
}
