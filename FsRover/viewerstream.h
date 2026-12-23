// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "pluginstream.h"
#include "pluginworker.h"
#include <objidl.h>

namespace plugins
{
/* Host-only hooks. A resource provider runs on its module's worker;
   leave the hooks empty to expose just the selected file to Shell. */
using viewer_call = std::function<rp_status (rp_job, rp_stream)>;
struct viewer_hooks
{
	viewer_call open;
	std::function<rp_status (rp_job, uint64_t resource, uint64_t offset,
		void *buffer, uint32_t length, uint32_t *got)> read;
	std::function<rp_status (rp_job diagnostics)> close;
	std::function<bool ()> failed;
	bool check_bitmap_source = false;
};

struct viewer_resource
{
	uint64_t id, size;
	uint32_t flags;
};

struct viewer_stats
{
	uint64_t opens = 0, reads = 0, bytes = 0;
	size_t pending = 0;
	HRESULT failure = S_OK;
	std::string diagnostic;
};

struct viewer_state;

/* The host owns the worker through completion of close(). Never wait on
   the GUI, backend or module worker. A COM reference does not own the
   module or extend the authority to read a closed source. */
class viewer_session
{
	std::shared_ptr<viewer_state> state;
public:
	viewer_session (plugin_worker &worker, std::string path, uint64_t generation,
		std::string handler, viewer_hooks hooks = {});
	viewer_session (const viewer_session &) = delete;
	viewer_session &operator= (const viewer_session &) = delete;
	~viewer_session ();

	std::future<rp_status> open ();
	std::future<rp_status> request (viewer_call fn);
	void cancel_current ();
	std::shared_future<rp_status> close ();
	viewer_stats stats () const;
	bool disconnected () const;

	/* A resource view is bounded by the provider's decoded length.
	   Without a provider the only allowed view is the source itself. */
	HRESULT stream (IStream **out, uint64_t start = 0, uint64_t length = RP_UNKNOWN,
		const viewer_resource *resource = nullptr) const;
};
}
