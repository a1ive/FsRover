// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../common/plugin/isolation.h"
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <thread>
#ifdef _WIN32
#include <winsock2.h>
#pragma comment (lib, "ws2_32.lib")
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#endif

#define CHECK(test) do { if (!(test)) { fprintf (stderr, "FAIL %d %s\n", __LINE__, #test); return 1; } } while (0)

using namespace plugins;
using namespace std::chrono_literals;

static int calls;
static rp_status RP_CALL read_sample (rp_stream, rp_job, uint64_t pos, void *dest, uint32_t length, uint32_t *got)
{
	++calls;
	if (pos > 10 || length > 10 - pos)
		return RP_E_INVALID;
	memcpy (dest, "0123456789" + pos, length);
	*got = length;
	return RP_OK;
}

int main (int argc, char **argv)
{
	if (argc == 2 && !strcmp (argv[1], "--rover-parser"))
		return parser_main ();
	CHECK (argc == 2);
	setvbuf (stdout, nullptr, _IONBF, 0);
	auto file = std::filesystem::absolute (argv[1]);
	std::string mode = "restricted";
	parser_package pkg {};
#ifdef _WIN32
	pkg.directory = file.parent_path ().wstring ();
	pkg.libraries = { file.filename ().wstring () };
	WSADATA wsa {};
	CHECK (!WSAStartup (MAKEWORD (2, 2), &wsa));
	auto server = socket (AF_INET, SOCK_STREAM, IPPROTO_TCP);
	sockaddr_in addr {};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl (INADDR_LOOPBACK);
	int size = sizeof (addr);
	CHECK (!bind (server, reinterpret_cast<sockaddr *> (&addr), size) && !listen (server, 1)
		&& !getsockname (server, reinterpret_cast<sockaddr *> (&addr), &size));
	auto client = socket (AF_INET, SOCK_STREAM, IPPROTO_TCP);
	CHECK (!connect (client, reinterpret_cast<sockaddr *> (&addr), size));
	closesocket (accept (server, nullptr, nullptr));
	closesocket (client);
	mode = std::to_string (ntohs (addr.sin_port));
#else
	std::ifstream module (file, std::ios::binary);
	std::string bytes (std::istreambuf_iterator<char> (module), {});
	pkg.image = memfd_create ("test", MFD_CLOEXEC | MFD_ALLOW_SEALING);
	CHECK (pkg.image >= 0 && write (pkg.image, bytes.data (), bytes.size ()) == ssize_t (bytes.size ())
		&& !fcntl (pkg.image, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL));
#endif
	pkg.json = R"({"schema":1,"id":"org.test.parser","name":"Test","version":"1","target":"test","module":")"
		+ file.filename ().string () + R"(","abi":{"major":1,"min_minor":0},"handlers":[
		{"id":"test","name":"Test","kind":"inspector"},{"id":"page","name":"Page","kind":"viewer"}]})";
	auto info = parse_manifest (pkg.json);
	rp_stream_impl stream;
	stream.name = (file.parent_path () / "private-check.txt").string ();
	// This file is accessible to the parent. Only the test harness sends
	// a known local path as metadata to prove that the child cannot open it.
	CHECK (!std::filesystem::exists (stream.name));
	CHECK (std::ofstream (stream.name) << "private");
	struct cleanup
	{
		std::string path;
		~cleanup () { std::remove (path.c_str ()); }
	} guard { stream.name };
	stream.size = 10;
	rp_job_api jobs { sizeof (jobs), RP_ABI_1_0,
		[] (rp_job j) -> uint32_t { return j->cancelled; },
		[] (rp_job j, uint64_t n, uint64_t) { j->done = n; },
		[] (rp_job j, const char *s) { j->error = s; } };
	rp_stream_api streams { sizeof (streams), RP_ABI_1_0, nullptr, read_sample, nullptr, nullptr };
	rp_host_api host { sizeof (host), RP_ABI_1_0, nullptr, &jobs, &streams, &reports, nullptr };
	auto run = [&] (const std::string &name, bool success) -> int
	{
		parser_session parser;
		rp_job_impl job;
		rp_report_impl output;
		host.locale = name.c_str ();
		auto before = calls;
		auto start = std::chrono::steady_clock::now ();
		std::jthread cancel;
		if (name == "cancel")
			cancel = std::jthread ([&] (std::stop_token stop)
			{
				while (!stop.stop_requested () && !job.done)
					std::this_thread::sleep_for (1ms);
				job.cancelled = true;
			});
		auto rc = parser.start (pkg, info.handlers.front (), host, &job, &stream, &output);
		auto elapsed = std::chrono::steady_clock::now () - start;
		printf ("%s status=%d elapsed=%lldms %s\n", name.c_str (), rc,
			(long long) std::chrono::duration_cast<std::chrono::milliseconds> (elapsed).count (), job.error.c_str ());
		if (success)
		{
			CHECK (!rc && calls == before + 1 && output.records.size () == 1);
			CHECK (output.records[0].values.at (0).data == std::string (2 * 1024 * 1024 + 3, 'x'));
		}
		else
		{
			CHECK (rc == (name == "cancel" ? RP_E_CANCELLED : name == "wire5" ? RP_E_INVALID : RP_E_INTERNAL));
			CHECK (output.records.empty () && calls == before);
			CHECK (name == "stall" ? (elapsed >= 10s && elapsed < 20s) : elapsed < 5s);
		}
		return 0;
	};
	for (int i = 1; i <= 8; ++i)
		CHECK (!run ("wire" + std::to_string (i), false));
	for (auto fault : { "crash", "exit", "stall", "cancel", "shutdown" })
		CHECK (!run (fault, false) && !run (mode, true));
#ifdef _WIN32
	fd_set waiting;
	FD_ZERO (&waiting);
	FD_SET (server, &waiting);
	timeval zero {};
	CHECK (select (0, &waiting, nullptr, nullptr, &zero) == 0);
	closesocket (server);
	WSACleanup ();
	puts ("PASS parent loopback control, no worker connection accepted");
#endif
	puts ("PASS malformed frames, crash, early exit, timeout, cancellation, file/network denial, multi-block report and retry");
	for (bool fail : { false, true, false })
	{
		parser_session parser;
		rp_job_impl job;
		host.locale = fail ? "tile-exit" : "tile";
		CHECK (!parser.start (pkg, info.handlers.back (), host, &job, &stream));
		rp_page page {};
		uint32_t count;
		CHECK (!parser.page (&job, 1, count, page) && count == 2 && page.width_pt == 72 && page.height_pt == 36);
		uint8_t data[48];
		memset (data, 0x55, sizeof (data));
		rp_tile tile { sizeof (tile), RP_ABI_1_0, 1, 72, 2, 1, 3, 3, 16, sizeof (data), data };
		for (int bad = 0; bad < 6; ++bad)
		{
			auto invalid = tile;
			switch (bad)
			{
			case 0: invalid.width = UINT32_MAX; break;
			case 1: invalid.y = UINT32_MAX; break;
			case 2: invalid.stride = 11; break;
			case 3: invalid.capacity--; break;
			case 4: invalid.page++; break;
			case 5: invalid.dpi = 0; break;
			}
			CHECK (parser.render (&job, invalid) == RP_E_INVALID);
		}
		CHECK (parser.render (&job, tile) == (fail ? RP_E_INTERNAL : RP_OK));
		for (unsigned i = 0; i < sizeof (data); ++i)
			CHECK (data[i] == (fail || i % 16 >= 12 ? 0x55 : 2 + i / 16));
		CHECK (!parser.close () && !parser.close ());
	}
	puts ("PASS tile bounds, padding, failed render, repeated close and fresh session");
	return 0;
}
