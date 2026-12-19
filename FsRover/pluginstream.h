// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "../sdk/rover_plugin.h"
#include <atomic>
#include <string>

struct rp_job_impl
{
	std::atomic<bool> cancelled { false };
	std::atomic<uint64_t> done { 0 }, total { RP_UNKNOWN };
	uint64_t backend_reads = 0; /* backend only until the job completes */
	std::string error;
};

struct rp_stream_impl
{
	std::string name;
	uint64_t generation = 0;
	uint64_t size = RP_UNKNOWN;
	rp_job owner = nullptr;
	std::atomic_flag reading {};
	unsigned references = 1;
};

namespace plugins
{
extern const rp_job_api jobs;
extern const rp_stream_api streams;

/* Worker only. The inspector borrows one reference for the duration of
   its call. All real file objects, including cleanup, live on the backend. */
uint64_t generation ();
rp_status open (rp_stream stream, rp_job job, const std::string &path,
	uint64_t source_generation, uint64_t limit = RP_UNKNOWN);
void close (rp_stream stream);
void cancel (rp_job job);
void invalidate ();
}
