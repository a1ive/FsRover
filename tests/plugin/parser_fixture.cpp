// SPDX-License-Identifier: GPL-3.0-or-later
// Test-only SDK client. No host code, paths or test modes in shipping modules.
#define RP_BUILD_PLUGIN
#pragma pack(push, 2)
#include "../../sdk/rover_plugin.h"
struct packing_check { uint64_t value; };
#pragma pack(pop)
static_assert (alignof (packing_check) == 2);
#include <cstdlib>
#include <cstring>
#include <string>
#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#pragma comment (lib, "ws2_32.lib")
#pragma comment (lib, "advapi32.lib")
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace
{
const rp_host_api *host;
const char *mode;
rp_view view;

bool restricted (const char *path)
{
#ifdef _WIN32
	HANDLE token;
	if (!OpenProcessToken (GetCurrentProcess (), TOKEN_QUERY, &token))
		return false;
	DWORD n, container = 0;
	TOKEN_ELEVATION elevation {};
	bool low = GetTokenInformation (token, TokenIsAppContainer, &container, sizeof (container), &n)
		&& container && GetTokenInformation (token, TokenElevation, &elevation, sizeof (elevation), &n)
		&& !elevation.TokenIsElevated;
	CloseHandle (token);
	if (!low)
		return false;
	for (DWORD access : { DWORD (GENERIC_READ), DWORD (GENERIC_WRITE) })
		if (CreateFileA (path, access, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr) != INVALID_HANDLE_VALUE
			|| GetLastError () != ERROR_ACCESS_DENIED)
			return false;
	WSADATA wsa {};
	if (WSAStartup (MAKEWORD (2, 2), &wsa))
		return false;
	auto s = socket (AF_INET, SOCK_STREAM, IPPROTO_TCP);
	sockaddr_in addr {};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl (INADDR_LOOPBACK);
	addr.sin_port = htons (uint16_t (atoi (mode)));
	u_long nonblocking = 1;
	if (s == INVALID_SOCKET || ioctlsocket (s, FIONBIO, &nonblocking))
		return false;
	bool denied = connect (s, reinterpret_cast<sockaddr *> (&addr), sizeof (addr)) == SOCKET_ERROR;
	if (denied && WSAGetLastError () == WSAEWOULDBLOCK)
	{
		fd_set writable, failed;
		FD_ZERO (&writable);
		FD_ZERO (&failed);
		FD_SET (s, &writable);
		FD_SET (s, &failed);
		timeval limit { 1, 0 };
		denied = select (0, nullptr, &writable, &failed, &limit) >= 0 && !FD_ISSET (s, &writable);
	}
	else
		denied = denied && WSAGetLastError () == WSAEACCES;
	closesocket (s);
	WSACleanup ();
	return denied;
#else
	for (int access : { O_RDONLY, O_WRONLY })
		if (open (path, access) >= 0 || errno != EPERM)
			return false;
	return socket (AF_INET, SOCK_STREAM, 0) < 0 && errno == EPERM;
#endif
}

rp_status RP_CALL inspect (rp_module, const char *, rp_job job, rp_stream stream, rp_report output)
{
	rp_stream_info info {};
	info.struct_size = sizeof (info);
	info.abi_version = RP_ABI_1_0;
	if (host->devices || host->streams->get_info (stream, &info))
		return RP_E_INVALID;
	if (!strcmp (mode, "exit"))
		std::_Exit (0);
	if (!strcmp (mode, "crash"))
	{
		volatile int *zero = nullptr;
		*zero = 1;
	}
	if (!strcmp (mode, "stall") || !strcmp (mode, "cancel"))
	{
		host->jobs->progress (job, 1, 2);
		for (;;)
			host->jobs->progress (nullptr, 0, 0);
	}
	if (!strncmp (mode, "wire", 4))
	{
		// The test parent issues these as sessions 1..N in order.
		uint32_t index = uint32_t (atoi (mode + 4));
		uint32_t frame[] = { 12, 1, 1, 0, index, 0, 8, 2, 0, 0, 1 };
		switch (index)
		{
		case 1: frame[0] = 0xffffffff; break;
		case 2: frame[1]++; break;
		case 3: frame[2]++; break;
		case 4: frame[4]--; break;
		case 5: frame[6] = 99; break;
		case 6: frame[7] = 1; break;
		case 7: frame[8] = frame[9] = 0xffffffff; break;
		case 8: frame[10] = 1048577; break;
		}
#ifdef _WIN32
		DWORD n;
		WriteFile (GetStdHandle (STD_OUTPUT_HANDLE), frame, sizeof (frame), &n, nullptr);
#else
		send (0, frame, sizeof (frame), MSG_NOSIGNAL);
#endif
		return RP_OK;
	}
	if (!strcmp (mode, "shutdown"))
		return host->reports->begin_group (output, "discard") || host->reports->end_group (output)
			? RP_E_INVALID : RP_OK;
	if (!restricted (info.name))
		return RP_E_DENIED;
	uint32_t got = 0;
	char sample[8];
	if (host->streams->read_at (stream, job, 2, sample, 4, &got) || got != 4 || memcmp (sample, "2345", 4))
		return RP_E_IO;
	std::string data (2 * 1024 * 1024 + 3, 'x');
	rp_value v {};
	v.struct_size = sizeof (v);
	v.abi_version = RP_ABI_1_2;
	v.type = RP_BYTES;
	v.as.bytes = { reinterpret_cast<const uint8_t *> (data.data ()), uint32_t (data.size ()) };
	return host->reports->field (output, "multi-block", &v);
}

rp_status RP_CALL open_view (rp_module, const char *, rp_job, rp_stream s, rp_view *out)
{
	*out = view = reinterpret_cast<rp_view> (s);
	return host->streams->retain (s);
}
rp_status RP_CALL count (rp_view, rp_job, uint32_t *out) { *out = 2; return RP_OK; }
rp_status RP_CALL page (rp_view, rp_job, uint32_t, rp_page *out)
{
	if (out->abi_version != RP_ABI_1_2)
		return RP_E_ABI;
	if (!strcmp (mode, "page-future"))
		out->abi_version = RP_ABI (1, 3);
	else if (!strcmp (mode, "page-short"))
		out->struct_size = RP_PAGE_V1_0_SIZE - 1;
	else if (!strcmp (mode, "page-long"))
		out->struct_size = sizeof (*out) + 1;
	else if (!strcmp (mode, "tile-exit"))
		out->abi_version = RP_ABI_1_0;
	out->width_pt = 72;
	out->height_pt = 36;
	return RP_OK;
}
rp_status RP_CALL render (rp_view, rp_job, const rp_tile *t)
{
	for (uint32_t y = 0; y < t->height; ++y)
		memset (t->pixels + t->stride * y, int (y + t->x), t->width * 4);
	if (!strcmp (mode, "tile-exit"))
		std::_Exit (1);
	return RP_OK;
}
void RP_CALL close_view (rp_view v)
{
	host->streams->release (reinterpret_cast<rp_stream> (v));
	view = nullptr;
}

rp_status RP_CALL handler (rp_module, uint32_t index, const rp_handler **out)
{
	static const rp_inspector_api inspector { sizeof (inspector), RP_ABI_1_0, inspect };
	static const rp_viewer_api viewer { sizeof (viewer), RP_ABI_1_2, open_view, count, page, render, close_view };
	static const rp_handler list[] = {
		{ sizeof (rp_handler), RP_ABI_1_0, "test", "Test", RP_INSPECTOR, nullptr, nullptr, &inspector, nullptr, nullptr },
		{ sizeof (rp_handler), RP_ABI_1_2, "page", "Page", RP_VIEWER, nullptr, &viewer, nullptr, nullptr, nullptr }
	};
	if (index >= 2)
		return RP_E_INVALID;
	*out = list + index;
	return RP_OK;
}

void RP_CALL stop (rp_module)
{
	if (view || !strcmp (mode, "shutdown"))
		std::_Exit (1);
}
}

RP_EXPORT rp_status RP_CALL rover_plugin_init (uint32_t abi, const rp_host_api *h, rp_plugin_api *api)
{
	if (abi != RP_ABI_1_2 || h->abi_version != abi || api->abi_version != abi)
		return RP_E_ABI;
	host = h;
	mode = h->locale;
	*api = { sizeof (*api), RP_ABI_1_2, "org.test.parser", "Test", "1", nullptr, nullptr,
		RP_CAP_INSPECTOR | RP_CAP_VIEWER, nullptr, 2, handler, stop };
	return RP_OK;
}
