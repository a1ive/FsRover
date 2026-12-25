// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "borrow.h"
#include "manifest.h"
#include "report.h"
#include <chrono>
#include <memory>

namespace plugins
{
/* Each lane owns a private child for exactly one source and handler.
   The caller keeps the source and package pins alive through close. */
struct parser_package
{
	std::string json;
#ifdef _WIN32
	std::wstring directory;
	std::vector<std::wstring> libraries;
#else
	int image;
#endif
};

// Host policy only. Limits apply to a whole session except for the per-call clock.
struct parser_limits
{
	uint32_t messages = 8000000;
	uint64_t source = 1ull << 40, web = 1ull << 30;
	std::chrono::milliseconds execution = std::chrono::minutes (15);
};

class parser_session
{
	struct state;
	std::unique_ptr<state> p;
public:
	parser_session ();
	~parser_session ();
	rp_status start (const parser_package &, const handler &, const rp_host_api &,
		rp_job, rp_stream, rp_report = nullptr, parser_limits = {});
	rp_status entry (rp_job, std::string &path);
	rp_status lookup (rp_job, const std::string &path, std::string &mime,
		uint64_t &id, uint64_t &size, uint32_t &flags);
	rp_status read (rp_job, uint64_t id, uint64_t offset, void *, uint32_t length, uint32_t *got);
	rp_status page (rp_job, uint32_t index, uint32_t &count, rp_page &);
	rp_status render (rp_job, const rp_tile &);
	bool failed () const;
	rp_status close (rp_job diagnostics = nullptr);
};

int parser_main () noexcept;
}
