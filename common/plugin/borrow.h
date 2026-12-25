// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "../../sdk/rover_plugin.h"
#include <atomic>
#include <string>

struct rp_job_impl
{
	std::atomic<bool> cancelled { false };
	std::atomic<uint64_t> done { 0 }, total { RP_UNKNOWN };
	uint64_t backend_opens = 0, backend_reads = 0, backend_bytes = 0; /* backend only until the job completes */
	std::string error;
};

struct rp_stream_impl
{
	std::string name;
	uint64_t generation = 0;
	uint64_t size = RP_UNKNOWN;
	rp_job owner = nullptr;
	bool viewer = false;
	uint32_t flags = RP_STREAM_RANDOM;
	std::atomic_flag reading {};
	unsigned references = 1;
};

namespace plugins
{
/* Viewer and DeviceTool jobs are non-recycled odd tokens. Only the dispatching worker
   can resolve one, and only for the duration of the current callback.
   Inspectors continue to borrow their aligned task pointer. */
inline rp_job next_token ()
{
	static std::atomic<uintptr_t> next { 1 };
	auto id = next.load ();
	while (id != UINTPTR_MAX)
		if (next.compare_exchange_weak (id, id + 2))
			return reinterpret_cast<rp_job> (id);
	return nullptr;
}

struct viewer_binding
{
	rp_stream stream;
	rp_job token;
	rp_job task;
};
inline thread_local viewer_binding binding {};
inline rp_job resolve_job (rp_job job)
{
	static_assert (alignof (rp_job_impl) >= 2);
	if (!(reinterpret_cast<uintptr_t> (job) & 1))
		return job;
	return job == binding.token ? binding.task : nullptr;
}
}
