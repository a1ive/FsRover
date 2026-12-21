// SPDX-License-Identifier: GPL-3.0-or-later
#include <windows.h>
#include "webprotocol.h"

namespace plugins::web
{
std::wstring encode (std::string_view path)
{
	if (path.empty () || path.size () > 2048 || path.find_first_of ("\\%?#:") != path.npos
		|| !MultiByteToWideChar (CP_UTF8, MB_ERR_INVALID_CHARS, path.data (), (int) path.size (), nullptr, 0))
		return {};
	for (size_t start = 0;;)
	{
		auto end = path.find ('/', start);
		auto part = path.substr (start, end - start);
		if (part.empty () || part.back () == '.' || part.back () == ' ')
			return {};
		if (end == path.npos)
			break;
		start = end + 1;
	}
	constexpr wchar_t hex[] = L"0123456789ABCDEF";
	std::wstring result;
	for (unsigned char c : path)
	{
		if (c < 32 || c == 127)
			return {};
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			|| c == '-' || c == '_' || c == '.' || c == '~' || c == '/')
			result += c;
		else
		{
			result += L'%';
			result += hex[c >> 4];
			result += hex[c & 15];
		}
	}
	return result;
}

/* WebView2 has already resolved relative references. Require a unique
   spelling of the resulting key. Never resolve this key on disk. */
std::string decode (std::wstring_view origin, std::wstring_view url)
{
	if (!url.starts_with (origin))
		return {};
	url.remove_prefix (origin.size ());
	url = url.substr (0, url.find (L'#'));
	if (url.size () > 6144)
		return {};
	std::string path;
	constexpr std::wstring_view hex = L"0123456789ABCDEF";
	for (size_t i = 0; i < url.size (); ++i)
	{
		if (url[i] == '%')
		{
			if (i + 2 >= url.size ())
				return {};
			auto hi = hex.find (url[++i]);
			auto lo = hex.find (url[++i]);
			if (hi == hex.npos || lo == hex.npos)
				return {};
			path += (char) (hi * 16 + lo);
		}
		else if (url[i] < 128)
			path += (char) url[i];
		else
			return {};
	}
	return encode (path) == url ? path : std::string {};
}

std::string mime_type (std::string_view mime)
{
	for (auto allowed : { "text/html", "application/xhtml+xml", "text/css", "image/png",
		"image/jpeg", "image/gif", "image/webp", "font/woff", "font/woff2", "font/ttf",
		"font/otf", "application/pdf" })
		if (mime == allowed)
			return allowed;
	return {};
}

static bool number (std::wstring_view text, uint64_t &value)
{
	value = 0;
	for (wchar_t c : text)
	{
		if (c < '0' || c > '9' || value > (UINT64_MAX - (c - '0')) / 10)
			return false;
		value = value * 10 + (c - '0');
	}
	return !text.empty ();
}

static int partial (std::wstring_view range, uint64_t size, uint64_t &first, uint64_t &length)
{
	if (range.size () < 6 || _wcsnicmp (range.data (), L"bytes=", 6) || range.find (',') != range.npos)
		return 200;
	range.remove_prefix (6);
	auto dash = range.find ('-');
	if (!size || dash == range.npos)
		return 416;
	auto right = range.substr (dash + 1);
	uint64_t last;
	if (!dash)
	{
		if (!number (right, last) || !last)
			return 416;
		length = (std::min) (size, last);
		first = size - length;
	}
	else
	{
		last = size - 1;
		if (!number (range.substr (0, dash), first) || first >= size
			|| (!right.empty () && !number (right, last)) || last < first)
			return 416;
		length = (std::min) (last, size - 1) - first + 1;
	}
	return 206;
}

response::response (int error) : status (error),
	headers (L"Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n"
		L"X-DNS-Prefetch-Control: off\r\nContent-Security-Policy: default-src 'none'; style-src 'self' 'unsafe-inline'; "
		L"img-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n")
{
	if (error == 405)
		headers += L"Allow: GET, HEAD\r\n";
}

response::response (std::string_view mime, uint64_t size, bool head, std::wstring_view range)
	: response (200)
{
	auto type = mime_type (mime);
	if (type.empty ())
	{
		status = 403;
		return;
	}
	length = size;
	if (!head)
		status = partial (range, size, first, length);
	body = !head && status != 416 && length != 0;
	headers += L"Accept-Ranges: bytes\r\n";
	if (status == 416)
	{
		first = length = 0;
		headers += L"Content-Range: bytes */" + std::to_wstring (size) + L"\r\n";
	}
	else
	{
		headers += L"Content-Disposition: inline\r\nContent-Type: " + std::wstring (type.begin (), type.end ()) + L"\r\n";
		if (status == 206)
			headers += L"Content-Range: bytes " + std::to_wstring (first) + L"-"
				+ std::to_wstring (first + length - 1) + L"/" + std::to_wstring (size) + L"\r\n";
	}
	headers += L"Content-Length: " + std::to_wstring (length) + L"\r\n";
}

const wchar_t *response::reason () const
{
	switch (status)
	{
	case 200: return L"OK";
	case 206: return L"Partial Content";
	case 403: return L"Forbidden";
	case 404: return L"Not Found";
	case 405: return L"Method Not Allowed";
	case 410: return L"Gone";
	case 416: return L"Range Not Satisfiable";
	case 503: return L"Service Unavailable";
	default: return L"Internal Server Error";
	}
}
}
