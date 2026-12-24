// SPDX-License-Identifier: GPL-3.0-or-later
// Run the extracted SDK example through the same parser as the product.
#include "../../../common/plugin/isolation.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#endif

using namespace plugins;
#define CHECK(expr) do { if (!(expr)) { std::fprintf (stderr, "FAIL line %d: %s\n", \
	__LINE__, #expr); return 1; } } while (0)

static const char sample[] = "0123456789abcdefghijklmnop";
static constexpr unsigned sample_size = sizeof (sample) - 1;

static rp_status RP_CALL
read_sample (rp_stream file, rp_job job, uint64_t offset, void *dest, uint32_t length, uint32_t *got)
{
	if (offset != job->backend_bytes || offset > file->size || length > file->size - offset)
		return RP_E_INVALID;
	if (file->name == "error" && offset)
		return RP_E_IO;
	// Force successful short reads and EOF for an unknown logical size.
	auto available = file->size == RP_UNKNOWN ? 5u : sample_size;
	if (offset > available)
		return RP_E_INVALID;
	*got = (std::min) ({ length, 3u, available - uint32_t (offset) });
	std::memcpy (dest, sample + offset, *got);
	job->backend_bytes += *got;
	return RP_OK;
}

int main (int argc, char **argv)
{
	if (argc == 2 && !std::strcmp (argv[1], "--rover-parser"))
		return parser_main ();
	CHECK (argc == 2);
	parser_package pkg {};
	std::ifstream json ("plugin.json", std::ios::binary);
	pkg.json.assign (std::istreambuf_iterator<char> (json), {});
	auto info = parse_manifest (pkg.json);
	CHECK (info.target == argv[1] && info.minimum == RP_ABI_1_0 && info.handlers.size () == 1);
	CHECK (info.handlers.front ().kind == RP_INSPECTOR);
#ifdef _WIN32
	pkg.directory = std::filesystem::current_path ().wstring ();
	pkg.libraries = { std::filesystem::path (info.module).wstring () };
#else
	std::ifstream module (info.module, std::ios::binary);
	std::string bytes (std::istreambuf_iterator<char> (module), {});
	pkg.image = memfd_create ("sdk", MFD_CLOEXEC | MFD_ALLOW_SEALING);
	CHECK (pkg.image >= 0 && write (pkg.image, bytes.data (), bytes.size ()) == ssize_t (bytes.size ())
		&& !fcntl (pkg.image, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL));
#endif
	const rp_job_api jobs { sizeof (jobs), RP_ABI_1_0,
		[] (rp_job j) -> uint32_t { return j->cancelled; },
		[] (rp_job, uint64_t, uint64_t) {},
		[] (rp_job j, const char *s) { j->error = s; } };
	const rp_stream_api streams { sizeof (streams), RP_ABI_1_0, nullptr, read_sample, nullptr, nullptr };
	const rp_host_api host { sizeof (host), RP_ABI_CURRENT, "en-US", &jobs, &streams, &reports, nullptr };
	struct sample_case { const char *name; uint64_t size; unsigned expected; };
	const sample_case cases[] = {
		{ "empty", 0, 0 }, { "short", 7, 7 }, { "long", sample_size, 16 },
		{ "unknown", RP_UNKNOWN, 5 }, { "error", sample_size, 3 }
	};
	for (auto [name, size, n] : cases)
	{
		rp_job_impl job;
		rp_stream_impl stream;
		stream.size = size;
		stream.name = name;
		parser_session parser;
		rp_report_impl result;
		auto rc = parser.start (pkg, info.handlers.front (), host, &job, &stream, &result);
		std::printf ("SDK %s %s status=%d %s\n", argv[1], name, rc, job.error.c_str ());
		CHECK (job.backend_bytes == n);
		if (stream.name == "error")
		{
			CHECK (rc == RP_E_IO && result.records.empty ());
			continue;
		}
		CHECK (!rc && !result.finish ());
		CHECK (result.records.size () == (n ? 2u : 1u));
		const auto &prefix = result.records[0].values.at (0);
		CHECK (prefix.type == RP_BYTES && prefix.data == std::string (sample, n));
		if (n)
		{
			const auto &range = result.records[1].values.at (0);
			CHECK (range.type == RP_RANGE && !range.number && range.length == n);
		}
	}
#ifndef _WIN32
	close (pkg.image);
#endif
}
