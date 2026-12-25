// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "../common/plugin/borrow.h"

namespace plugins
{
bool stream_wait_forbidden ();
size_t stream_count (); /* backend thread only */
extern const rp_job_api jobs;
extern const rp_stream_api streams;

/* Worker only. The inspector borrows one reference for the duration of
   its call. All real file objects, including cleanup, live on the backend. */
uint64_t generation ();
rp_status open (rp_stream stream, rp_job job, const std::string &path,
	uint64_t source_generation, uint64_t limit = RP_UNKNOWN, bool bitmap = false);
// Bitmap previews may follow loopback files only to a verified image root.
bool bitmap_source (const std::string &path);
void close (rp_stream stream);
void cancel (rp_job job);
void invalidate ();
void revoke_viewers (); /* schedule cleanup for all stale generations */
}
