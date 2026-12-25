// SPDX-License-Identifier: GPL-3.0-or-later
#include "viewerstream.h"
#include <wrl.h>
#include <algorithm>
#include <vector>

namespace plugins
{
namespace
{
std::mutex registry_lock;
std::vector<std::weak_ptr<viewer_state>> sessions;

struct operation
{
	rp_job_impl task;
	std::promise<rp_status> result;
};

HRESULT translate (rp_status status)
{
	switch (status)
	{
	case RP_OK: return S_OK;
	case RP_E_GONE: return STG_E_REVERTED;
	case RP_E_CANCELLED: return HRESULT_FROM_WIN32 (ERROR_CANCELLED);
	case RP_E_INVALID: return E_INVALIDARG;
	case RP_E_DENIED: return STG_E_ACCESSDENIED;
	case RP_E_UNSUPPORTED: return STG_E_INVALIDFUNCTION;
	case RP_E_NOMEM: return E_OUTOFMEMORY;
	case RP_E_BUSY: return STG_E_INUSE;
	default: return STG_E_READFAULT;
	}
}
}

struct viewer_state : std::enable_shared_from_this<viewer_state>
{
	plugin_worker &worker;
	const std::string path, handler;
	const uint64_t source;
	viewer_hooks hooks;
	rp_stream_impl file;
	std::mutex lock;
	std::deque<std::shared_ptr<operation>> queued;
	rp_job active = nullptr;
	bool started = false, ready = false, revoked = false;
	std::promise<rp_status> closed;
	std::shared_future<rp_status> closing = closed.get_future ().share ();
	viewer_stats totals;

	viewer_state (plugin_worker &worker, std::string path, uint64_t source,
		std::string handler, viewer_hooks hooks) : worker (worker), path (std::move (path)),
		handler (std::move (handler)), source (source), hooks (std::move (hooks))
	{
		file.viewer = true;
	}

	bool gone () const { return revoked || generation () != source; } /* under lock */

	void finish ()
	{
		rp_status status = RP_OK;
		if (ready)
		{
			binding = { &file, nullptr, nullptr };
			if (hooks.close)
			{
				rp_job_impl diagnostics;
				try { status = hooks.close (&diagnostics); }
				catch (...) { status = RP_E_INTERNAL; }
				if (status)
				{
					std::lock_guard hold (lock);
					if (SUCCEEDED (totals.failure))
					{
						totals.failure = translate (status);
						totals.diagnostic = std::move (diagnostics.error);
					}
				}
			}
			binding = {};
		}
		hooks = {};
		if (file.references != 1)
			status = RP_E_INVALID;
		if (totals.opens)
			try { plugins::close (&file); }
			catch (...) { status = RP_E_INTERNAL; }
		closed.set_value (status);
	}

	void revoke ()
	{
		std::lock_guard hold (lock);
		if (revoked)
			return;
		revoked = true;
		if (active)
			cancel (active);
		for (auto &op : queued)
			op->result.set_value (RP_E_GONE);
		queued.clear ();
		/* The completion future must not own the closure holding this state. */
		worker.post ([self = shared_from_this ()] { self->finish (); });
	}

	rp_status invoke (rp_job task, const viewer_call &fn, bool opening)
	{
		auto token = next_token ();
		if (!token)
			return RP_E_LIMIT;
		if (opening)
		{
			if (handler.empty ())
				return RP_E_INVALID;
			auto result = plugins::open (&file, task, path, source, RP_UNKNOWN, hooks.check_bitmap_source);
			if (result)
				return result;
		}
		binding = { &file, token, task };
		struct reset { ~reset () { binding = {}; } } scope;
		if (opening)
		{
			rp_stream_info info { sizeof (info), RP_ABI_1_0 };
			auto result = streams.get_info (&file, &info);
			if (result)
				return result;
			if (info.size == RP_UNKNOWN || !(info.flags & RP_STREAM_RANDOM))
				return RP_E_UNSUPPORTED;
			return hooks.open ? hooks.open (token, &file) : RP_OK;
		}
		return fn (token, &file);
	}

	void execute (operation &op, const viewer_call &fn, bool opening)
	{
		{
			std::lock_guard hold (lock);
			if (revoked)
				return; /* close completed queued promises */
			queued.pop_front ();
			if (gone () || (!opening && !ready))
			{
				op.result.set_value (RP_E_GONE);
				return;
			}
			active = &op.task;
		}

		rp_status status;
		try { status = invoke (&op.task, fn, opening); }
		catch (const std::bad_alloc &) { status = RP_E_NOMEM; }
		catch (...) { status = RP_E_INTERNAL; }

		std::unique_lock hold (lock);
		active = nullptr;
		totals.reads += op.task.backend_reads;
		totals.bytes += op.task.backend_bytes;
		if (!op.task.error.empty ())
			totals.diagnostic = std::move (op.task.error);
		if (opening)
		{
			ready = status == RP_OK;
			totals.opens = op.task.backend_opens;
		}
		if (gone ())
			status = RP_E_GONE;
		else if (op.task.cancelled)
			status = RP_E_CANCELLED;
		if (status && SUCCEEDED (totals.failure))
			totals.failure = translate (status);
		// Roll back failed opens and disconnected providers even if the
		// COM client keeps the stream. Posted operations observe revoked.
		if (!revoked && ((opening && status) || (hooks.failed && hooks.failed ())))
		{
			revoked = true;
			if (!status)
				status = RP_E_GONE;
			for (auto &pending : queued)
				pending->result.set_value (RP_E_GONE);
			queued.clear ();
			hold.unlock ();
			finish ();
		}
		op.result.set_value (status);
	}

	std::future<rp_status> schedule (viewer_call fn, bool opening = false)
	{
		auto op = std::make_shared<operation> ();
		auto pending = op->result.get_future ();
		std::lock_guard hold (lock);
		if (gone () || (opening ? started : !ready))
		{
			op->result.set_value (gone () ? RP_E_GONE : RP_E_INVALID);
			return pending;
		}
		queued.push_back (op);
		try
		{
			worker.post ([self = shared_from_this (), op, fn = std::move (fn), opening]
			{
				self->execute (*op, fn, opening);
			});
		}
		catch (...)
		{
			queued.pop_back ();
			throw;
		}
		started = true;
		return pending;
	}
};

viewer_session::viewer_session (plugin_worker &worker, std::string path, uint64_t source,
	std::string handler, viewer_hooks hooks) :
	state (std::make_shared<viewer_state> (worker, std::move (path), source,
		std::move (handler), std::move (hooks)))
{
	std::lock_guard hold (registry_lock);
	std::erase_if (sessions, [] (auto &s) { return s.expired (); });
	sessions.emplace_back (state);
}

void revoke_viewers ()
{
	/* Runs on device removal or backend teardown. Never wait for the
	   worker; its final file close needs the backend itself. */
	std::lock_guard hold (registry_lock);
	for (auto &weak : sessions)
		if (auto s = weak.lock (); s && s->source != generation ())
			s->revoke ();
}

viewer_session::~viewer_session ()
{
	close ();
}

std::future<rp_status> viewer_session::open ()
{
	return state->schedule ({}, true);
}

std::future<rp_status> viewer_session::request (viewer_call fn)
{
	return state->schedule (std::move (fn));
}

void viewer_session::cancel_current ()
{
	std::lock_guard hold (state->lock);
	if (state->active)
		cancel (state->active);
}

std::shared_future<rp_status> viewer_session::close ()
{
	state->revoke ();
	return state->closing;
}

bool viewer_session::disconnected () const
{
	// The provider is only touched without the lock by an active request
	// or after revocation. Never wait for an IPC operation on the GUI.
	std::lock_guard hold (state->lock);
	return state->ready && (state->revoked
		|| (!state->active && state->hooks.failed && state->hooks.failed ()));
}

viewer_stats viewer_session::stats () const
{
	std::lock_guard hold (state->lock);
	auto result = state->totals;
	result.pending = state->queued.size () + (state->active != nullptr);
	return result;
}

namespace
{
using namespace Microsoft::WRL;

/* FTM lets a background COM client read without a round trip through the
   creating STA. Never hold a session lock across a callback or an I/O wait. */
class viewer_stream final : public RuntimeClass<RuntimeClassFlags<ClassicCom>, IStream, FtmBase>
{
	const std::weak_ptr<viewer_state> owner;
	const uint64_t resource, base, size;
	uint64_t position;
	std::mutex cursor;

	std::shared_ptr<viewer_state> live () const
	{
		auto s = owner.lock ();
		if (!s)
			return {};
		std::lock_guard hold (s->lock);
		return s->gone () ? nullptr : s;
	}

public:
	viewer_stream (std::weak_ptr<viewer_state> s, uint64_t resource, uint64_t base,
		uint64_t size, uint64_t position) :
		owner (s), resource (resource), base (base), size (size), position (position) {}

	HRESULT STDMETHODCALLTYPE Read (void *buffer, ULONG length, ULONG *got) override
	{
		if (got)
			*got = 0;
		if (length && !buffer)
			return STG_E_INVALIDPOINTER;
		auto s = live ();
		if (!s)
			return STG_E_REVERTED;
		std::unique_lock hold (cursor, std::try_to_lock);
		if (!hold)
			return STG_E_INUSE;
		if (!length)
			return S_OK;
		if (position == size)
			return S_FALSE;
		if (plugin_worker::current () || stream_wait_forbidden ())
			return RPC_E_CANTCALLOUT_ININPUTSYNCCALL;

		ULONG wanted = (ULONG) (std::min<uint64_t>) (length, size - position);
		ULONG done = 0;
		try
		{
			auto result = s->schedule ([&] (rp_job job, rp_stream file) -> rp_status
			{
				rp_stream_info info { sizeof (info), RP_ABI_1_0 };
				auto status = streams.get_info (file, &info);
				if (status)
					return status;
				while (done < wanted)
				{
					if (jobs.cancelled (job))
						return RP_E_CANCELLED;
					if (generation () != s->source)
						return RP_E_GONE;
					auto offset = base + position + done;
					auto target = static_cast<unsigned char *> (buffer) + done;
					uint32_t count = (std::min<uint32_t>) (info.max_read, wanted - done);
					uint32_t n = 0;
					if (s->hooks.read)
					{
						/* Each provider call gets a fresh borrowed token. */
						if (done)
						{
							binding.token = job = next_token ();
							if (!job)
								return RP_E_LIMIT;
						}
						status = s->hooks.read (job, resource, offset, target, count, &n);
					}
					else
						status = streams.read_at (file, job, offset, target, count, &n);
					if (status)
						return status;
					if (n > count)
						return RP_E_INVALID;
					if (!n)
					{
						jobs.error (job, "Unexpected EOF before declared resource length");
						return RP_E_IO;
					}
					done += n;
				}
				return RP_OK;
			}).get ();
			if (result)
				return translate (result);
		}
		catch (const std::bad_alloc &) { return E_OUTOFMEMORY; }
		catch (...) { return E_FAIL; }
		position += done;
		if (got)
			*got = done;
		return done == length ? S_OK : S_FALSE;
	}

	HRESULT STDMETHODCALLTYPE Seek (LARGE_INTEGER displacement, DWORD origin, ULARGE_INTEGER *out) override
	{
		if (!live ())
			return STG_E_REVERTED;
		std::unique_lock hold (cursor, std::try_to_lock);
		if (!hold)
			return STG_E_INUSE;
		if (origin > STREAM_SEEK_END)
			return STG_E_INVALIDFUNCTION;
		uint64_t anchor = origin == STREAM_SEEK_CUR ? position : origin == STREAM_SEEK_END ? size : 0;
		auto delta = displacement.QuadPart;
		if (delta < 0 ? (0ULL - (uint64_t) delta > anchor) : ((uint64_t) delta > size - anchor))
			return STG_E_INVALIDFUNCTION;
		position = anchor + (uint64_t) delta;
		if (out)
			out->QuadPart = position;
		return S_OK;
	}

	HRESULT STDMETHODCALLTYPE Stat (STATSTG *out, DWORD) override
	{
		if (!out)
			return STG_E_INVALIDPOINTER;
		*out = {};
		if (!live ())
			return STG_E_REVERTED;
		out->type = STGTY_STREAM;
		out->cbSize.QuadPart = size;
		out->grfMode = STGM_READ;
		return S_OK;
	}

	HRESULT STDMETHODCALLTYPE Clone (IStream **out) override
	{
		if (!out)
			return E_POINTER;
		*out = nullptr;
		if (!live ())
			return STG_E_REVERTED;
		std::unique_lock hold (cursor, std::try_to_lock);
		if (!hold)
			return STG_E_INUSE;
		auto copy = Make<viewer_stream> (owner, resource, base, size, position);
		return copy ? copy.CopyTo (out) : E_OUTOFMEMORY;
	}

	HRESULT STDMETHODCALLTYPE Write (const void *, ULONG, ULONG *written) override
	{
		if (written)
			*written = 0;
		return STG_E_ACCESSDENIED;
	}
	HRESULT STDMETHODCALLTYPE SetSize (ULARGE_INTEGER) override { return STG_E_ACCESSDENIED; }
	HRESULT STDMETHODCALLTYPE CopyTo (IStream *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *) override
	{
		return E_NOTIMPL;
	}
	HRESULT STDMETHODCALLTYPE Commit (DWORD) override { return E_NOTIMPL; }
	HRESULT STDMETHODCALLTYPE Revert () override { return E_NOTIMPL; }
	HRESULT STDMETHODCALLTYPE LockRegion (ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override { return E_NOTIMPL; }
	HRESULT STDMETHODCALLTYPE UnlockRegion (ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override { return E_NOTIMPL; }
};
}

HRESULT viewer_session::stream (IStream **out, uint64_t start, uint64_t length,
	const viewer_resource *resource) const
{
	if (!out)
		return E_POINTER;
	*out = nullptr;
	std::lock_guard hold (state->lock);
	if (state->gone () || !state->ready)
		return STG_E_REVERTED;
	if (bool (resource) != bool (state->hooks.read))
		return E_INVALIDARG;
	if (resource && (!(resource->flags & RP_STREAM_RANDOM) || resource->size == RP_UNKNOWN))
		return STG_E_INVALIDFUNCTION;
	auto size = resource ? resource->size : state->file.size;
	if (start > size || (length != RP_UNKNOWN && length > size - start))
		return E_INVALIDARG;
	if (length == RP_UNKNOWN)
		length = size - start;
	auto view = Make<viewer_stream> (state, resource ? resource->id : 0, start, length, 0);
	return view ? view.CopyTo (out) : E_OUTOFMEMORY;
}
} // namespace plugins
