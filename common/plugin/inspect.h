// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "borrow.h"
#include "report.h"
#include <functional>
#ifndef _WIN32
#include "manifest.h"
#endif

namespace plugins
{
struct inspection
{
	std::string handler, path, approval;
	bool json = false;

	// GTK posts individual file operations to the owner and waits on its
	// worker. CLI runs inline. Disk snapshots come from the selected row.
	std::function<void (std::function<void ()>)> dispatch;
	uint64_t number = 0, sequence = 0, size = RP_UNKNOWN;
	std::string locale = "en";
};

struct inspection_result
{
	rp_report_impl report;
	std::string error;

	// Serialize only the completed snapshot, before writing stdout.
	std::string format (bool json) const;
};

inspection_result run_inspection (const inspection &request, rp_job_impl &job);
#ifndef _WIN32
struct choice
{
	std::string id;
	handler entry;
};
// Empty path discovers metadata only. A selected viewer path may require a
// bounded signature read and must be resolved on the GRUB owner thread.
std::vector<choice> inspection_choices (uint32_t kind, const std::string &path = {}, std::string *error = nullptr);

class parser_session;
// Drive one isolated viewer on the calling worker. The callback must finish
// before the source, parser and package pins are released.
std::string run_bitmap (const inspection &, rp_job_impl &,
	const std::function<rp_status (parser_session &)> &);
#endif
}
