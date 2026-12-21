// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>
#include <string>
#include <string_view>

namespace plugins::web
{
std::wstring encode (std::string_view path);
std::string decode (std::wstring_view origin, std::wstring_view url);
std::string mime_type (std::string_view mime);

struct response
{
	int status;
	uint64_t first = 0, length = 0;
	bool body = false;
	std::wstring headers;
	explicit response (int error);
	response (std::string_view mime, uint64_t size, bool head, std::wstring_view range);
	const wchar_t *reason () const;
};
}
