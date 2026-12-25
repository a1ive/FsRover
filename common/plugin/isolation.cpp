// SPDX-License-Identifier: GPL-3.0-or-later
#include "wire.h"
#ifdef _WIN32
#include "windows_worker.h"
#else
#include "linux_worker.h"
#endif
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <map>
#include <mutex>
#include <thread>

namespace plugins
{
namespace
{
using namespace ipc;

void check (rp_status rc)
{
	if (rc)
		throw rc;
}

// Replay the wire records through the ordinary report sink. The parent
// independently enforces UTF-8, nesting, cell, allocation and range limits.
void decode (packet &data, rp_report r)
{
	while (data.left ())
	{
		auto kind = record::kind (data.get ());
		auto depth = data.get ();
		auto label = data.take (16 << 20);
		auto count = data.get ();
		require (count <= 128 && depth <= r->depth);
		if (r->columns && kind != record::kind::row)
			check (reports.end_table (r));
		while (r->depth > depth)
			check (reports.end_group (r));
		std::vector<rp_value> values (count);
		std::vector<std::string> storage (count);
		std::vector<const char *> names (count);
		std::vector<const rp_value *> cells (count);
		for (unsigned i = 0; i < count; ++i)
		{
			auto &v = values[i];
			cells[i] = &v;
			v.struct_size = sizeof (v);
			v.abi_version = RP_ABI_1_0;
			v.type = data.get ();
			v.severity = data.get ();
			switch (v.type)
			{
			case RP_TEXT:
				storage[i] = data.take (16 << 20);
				names[i] = v.as.text = storage[i].c_str ();
				break;
			case RP_BYTES:
				storage[i] = data.take (16 << 20, true);
				v.as.bytes = { reinterpret_cast<const uint8_t *> (storage[i].data ()), uint32_t (storage[i].size ()) };
				break;
			case RP_TIME: case RP_I64: v.as.i64 = std::bit_cast<int64_t> (data.number ()); break;
			case RP_U64: case RP_SIZE: v.as.u64 = data.number (); break;
			case RP_F64: v.as.f64 = std::bit_cast<double> (data.number ()); break;
			case RP_RANGE: v.as.range = { data.number (), data.number () }; break;
			default: throw rp_status (RP_E_INVALID);
			}
			if (kind == record::kind::table)
				require (v.type == RP_TEXT && v.severity == RP_NORMAL);
		}
		switch (kind)
		{
		case record::kind::group:
			require (!count);
			check (reports.begin_group (r, label.c_str ()));
			break;
		case record::kind::field:
			require (count == 1);
			check (reports.field (r, label.c_str (), &values[0]));
			break;
		case record::kind::table:
			check (reports.begin_table (r, label.c_str (), count, names.data ()));
			break;
		case record::kind::row:
			require (label.empty ());
			check (reports.row (r, count, cells.data ()));
			break;
		default: throw rp_status (RP_E_INVALID);
		}
	}
	if (r->columns)
		check (reports.end_table (r));
	while (r->depth)
		check (reports.end_group (r));
	check (r->finish ());
}

using clock_type = std::chrono::steady_clock;
using namespace std::chrono_literals;
std::atomic<uint64_t> serial { 1 };
}

struct parser_session::state
{
	ipc::process child;
	const rp_host_api *host = nullptr;
	rp_stream file = nullptr;
	uint32_t kind = 0, pages = 0, current = UINT32_MAX;
	double width = 0, height = 0;
	struct item { uint64_t size; std::string mime; uint32_t flags; };
	std::map<uint64_t, item> resources;
	parser_limits remaining;
	const char *timeout = nullptr; // Read by the caller only after the watchdog joins.
	bool failed = false;

	// A peer can stall even halfway through a header, or stop reading
	// while we write a reply. Killing the sole peer wakes either wait.
	struct watchdog
	{
		ipc::process &child;
		rp_job task;
		std::mutex mutex;
		std::condition_variable wake;
		bool done = false, reading = false;
		clock_type::time_point last = clock_type::now (), deadline;
		std::thread thread;

		const char *expired (clock_type::time_point now) const
		{
			if (now >= deadline)
				return "Parser execution time limit exceeded";
			return now - last >= 10s ? "Parser IPC idle timeout" : nullptr;
		}

		watchdog (ipc::process &process, rp_job job, std::chrono::milliseconds budget, const char *&timeout)
			: child (process), task (resolve_job (job)), deadline (last + budget),
			thread ([this, &timeout]
			{
				std::unique_lock hold (mutex);
				unsigned cancelling = 0;
				while (!wake.wait_for (hold, 25ms, [this] { return done; }))
				{
					if (task && task->cancelled && ++cancelling >= 6)
						break;
					if (!reading)
					{
						timeout = expired (clock_type::now ());
						if (timeout)
							break;
					}
				}
				if (!done)
					child.terminate ();
			}) {}

		void received (bool final)
		{
			std::lock_guard hold (mutex);
			// A stream of quick requests interleaved with slow reads can
			// otherwise keep the watchdog asleep for every active interval.
			auto now = clock_type::now ();
			if (auto detail = expired (now))
				throw failure (RP_E_LIMIT, detail);
			last = now;
			done = final;
		}

		// Only the host's synchronous source read is exempt. Resume both
		// clocks before writing the reply, even if the callback throws.
		struct io_scope
		{
			watchdog &guard;
			clock_type::time_point begin;
			explicit io_scope (watchdog &g) : guard (g)
			{
				std::lock_guard hold (guard.mutex);
				begin = clock_type::now ();
				guard.reading = true;
			}
			~io_scope ()
			{
				std::lock_guard hold (guard.mutex);
				guard.last = clock_type::now ();
				guard.deadline += guard.last - begin;
				guard.reading = false;
			}
		};

		~watchdog ()
		{
			{
				std::lock_guard hold (mutex);
				done = true;
			}
			wake.notify_one ();
			thread.join ();
		}
	};

	template<class F>
	rp_status call (rp_job task, ipc::message type, const packet &args, F consume, rp_report output = nullptr)
	try
	{
		if (failed)
			return RP_E_GONE;
		if (task && host->jobs->cancelled (task))
			throw rp_status (RP_E_CANCELLED);
		watchdog guard (child, task, remaining.execution, timeout);
		packet data;
		++child.request;
		child.send (type, type == ipc::render ? surface : session, args);
		for (;;)
		{
			packet body;
			object id;
			if (!remaining.messages)
				throw failure (RP_E_LIMIT, "Parser message limit exceeded");
			--remaining.messages;
			auto op = child.receive (id, body);
			guard.received (op == result || op == startup_failure);
			if (op == startup_failure)
			{
				require (type == ipc::start && id == session);
				auto rc = body.status ();
				require (rc != RP_OK);
				auto detail = body.take (4096);
				body.end ();
				throw failure (rc, detail);
			}
			if (task && host->jobs->cancelled (task) && op != ipc::poll && op != result)
				throw rp_status (RP_E_CANCELLED);
			if (op == result)
			{
				require (id == session);
				auto rc = body.status ();
				if (!rc)
				{
					consume (body);
					if (output)
						decode (data, output);
				}
				body.end ();
				return task && host->jobs->cancelled (task) ? RP_E_CANCELLED : rc;
			}
			require (task != nullptr && type != finish);
			packet reply_data;
			switch (op)
			{
			case ipc::poll:
				require (id == ipc::job);
				body.end ();
				reply_data.put (host->jobs->cancelled (task));
				child.send (reply, id, reply_data);
				break;
			case progress:
			{
				require (id == ipc::job);
				auto done = body.number ();
				auto total = body.number ();
				body.end ();
				require (done <= total);
				host->jobs->progress (task, done, total);
				break;
			}
			case error:
				require (id == ipc::job);
				host->jobs->error (task, body.take (4096).c_str ());
				body.end ();
				break;
			case read_at:
			{
				require (id == stream);
				auto offset = body.number ();
				auto count = body.get ();
				body.end ();
				require (count && count <= block && offset <= file->size && count <= file->size - offset);
				if (count > remaining.source)
					throw failure (RP_E_LIMIT, "Parser source read limit exceeded");
				remaining.source -= count;
				std::string buffer (count, 0);
				uint32_t got = 0;
				rp_status rc;
				{
					watchdog::io_scope waiting (guard);
					rc = host->streams->read_at (file, task, offset, buffer.data (), count, &got);
				}
				require (got <= count);
				reply_data.put (uint32_t (rc));
				if (!rc)
					reply_data.bytes.append (buffer.data (), got);
				child.send (reply, id, reply_data);
				break;
			}
			case report:
				require (output && id == snapshot && body.left () && body.left () <= block);
				if (data.bytes.size () + body.left () > (32 << 20))
					throw failure (RP_E_LIMIT, "Parser report transfer limit exceeded");
				data.bytes += body.bytes;
				break;
			default: throw failure (RP_E_INVALID, "Unknown parser message");
			}
		}
	}
	catch (const failure &e) { return abort_call (task, e.status, e.what ()); }
	catch (rp_status rc) { return abort_call (task, rc, nullptr); }
	catch (...) { return abort_call (task, RP_E_INTERNAL, "Parser call failed"); }

	rp_status abort_call (rp_job task, rp_status rc, const char *detail)
	{
		failed = true;
		child.terminate ();
		if (task && host->jobs->cancelled (task))
			return RP_E_CANCELLED;
		if (timeout)
		{
			detail = timeout;
			rc = RP_E_LIMIT;
		}
		if (task && detail)
			host->jobs->error (task, detail);
		return rc;
	}
};

parser_session::parser_session () = default;
parser_session::~parser_session () = default;

rp_status parser_session::start (const parser_package &package, const handler &h, const rp_host_api &host,
	rp_job task, rp_stream file, rp_report output, parser_limits limits)
try
{
	if (p || !task || !file || (h.kind == RP_INSPECTOR) != !!output
		|| (h.kind != RP_INSPECTOR && h.kind != RP_WEB_VIEWER && h.kind != RP_VIEWER))
		return RP_E_INVALID;
	p = std::make_unique<state> ();
	p->remaining = limits;
	p->host = &host;
	p->file = file;
	p->kind = h.kind;
	p->child.generation = serial.fetch_add (1);
	packet args;
	args.text (package.json);
	args.text (h.id);
	args.text (host.locale);
	args.text (file->name);
	args.wide (file->size);
	args.put (file->flags);
	p->child.launch (package, h.kind == RP_VIEWER, args);
	rp_report_impl temporary;
	temporary.size = file->size;
	auto rc = p->call (task, ipc::start, args, [] (packet &) {}, output ? &temporary : nullptr);
	if (rc || output)
	{
		if (!p->failed)
		{
			auto stopped = close (rc ? nullptr : task);
			if (!rc)
				rc = stopped;
		}
		p.reset ();
		if (!rc && output)
			*output = std::move (temporary);
	}
	return rc;
}
catch (const std::exception &e)
{
	p.reset ();
	host.jobs->error (task, e.what ());
	return RP_E_DENIED;
}
catch (...)
{
	p.reset ();
	host.jobs->error (task, "Cannot start restricted parser");
	return RP_E_DENIED;
}

rp_status parser_session::entry (rp_job task, std::string &path)
{
	if (!p || p->kind != RP_WEB_VIEWER)
		return RP_E_GONE;
	return p->call (task, ipc::entry, {}, [&] (packet &out) { path = out.take (2048); });
}

rp_status parser_session::lookup (rp_job task, const std::string &path, std::string &mime,
	uint64_t &id, uint64_t &size, uint32_t &flags)
{
	if (!p || p->kind != RP_WEB_VIEWER || path.size () > 2048)
		return RP_E_INVALID;
	packet args;
	args.text (path);
	return p->call (task, ipc::lookup, args, [&] (packet &out)
	{
		mime = out.take (64);
		id = out.number ();
		size = out.number ();
		flags = out.get ();
		require ((flags & RP_STREAM_RANDOM) && !(flags & ~(RP_STREAM_RANDOM | RP_STREAM_SLOW_SEEK))
			&& size <= (512 << 20));
		auto pair = p->resources.try_emplace (id, state::item { size, mime, flags });
		auto &r = pair.first->second;
		require (p->resources.size () <= 16384 && r.size == size && r.mime == mime && r.flags == flags);
	});
}

rp_status parser_session::read (rp_job task, uint64_t id, uint64_t offset, void *dest, uint32_t length, uint32_t *got)
{
	if (!got)
		return RP_E_INVALID;
	*got = 0;
	if (!p || p->kind != RP_WEB_VIEWER || !p->resources.contains (id))
		return RP_E_GONE;
	auto size = p->resources.at (id).size;
	if (length > block || offset > size || length > size - offset || (length && !dest))
		return RP_E_INVALID;
	if (length > p->remaining.web)
		return p->abort_call (task, RP_E_LIMIT, "Parser Web resource limit exceeded");
	p->remaining.web -= length;
	packet args;
	args.wide (id);
	args.wide (offset);
	args.put (length);
	return p->call (task, resource, args, [&] (packet &data)
	{
		require (data.left () <= length && (!length || data.left ()));
		*got = uint32_t (data.left ());
		if (*got)
			memcpy (dest, data.bytes.data () + data.pos, *got);
		data.pos += *got;
	});
}

rp_status parser_session::page (rp_job task, uint32_t index, uint32_t &count, rp_page &info)
{
	if (!p || p->kind != RP_VIEWER)
		return RP_E_GONE;
	packet args;
	args.put (index);
	return p->call (task, ipc::page, args, [&] (packet &out)
	{
		uint32_t pages = out.get ();
		require (pages && pages <= 1000000 && index < pages && (!p->pages || p->pages == pages));
		double w = std::bit_cast<double> (out.number ());
		double h = std::bit_cast<double> (out.number ());
		require (w > 0 && h > 0 && w <= 1000000 && h <= 1000000);
		p->width = w;
		p->height = h;
		p->current = index;
		count = p->pages = pages;
		info = { sizeof (info), RP_ABI_1_0, w, h };
	});
}

rp_status parser_session::render (rp_job task, const rp_tile &t)
{
	if (!p || p->kind != RP_VIEWER || !t.pixels || t.page != p->current || t.page >= p->pages
		|| !tile_bounds (t, p->width, p->height))
		return RP_E_INVALID;
	packet args;
	for (auto field : { t.page, t.dpi, t.x, t.y, t.width, t.height, t.stride })
		args.put (field);
	args.wide (t.capacity);
	auto rc = p->call (task, ipc::render, args, [] (packet &) {});
	if (rc)
		return rc;
	for (uint32_t y = 0; y < t.height; ++y)
		memcpy (t.pixels + y * t.stride, p->child.buffer + y * t.stride, t.width * 4);
	return RP_OK;
}

bool parser_session::failed () const
{
	if (!p)
		return false;
#ifdef _WIN32
	// Web documents can stay idle while the browser displays a cached page.
	if (WaitForSingleObject (p->child.child.h, 0) != WAIT_TIMEOUT)
		return true;
#else
	siginfo_t info {};
	if (p->child.pid > 0 && !waitid (P_PID, p->child.pid, &info, WEXITED | WNOHANG | WNOWAIT) && info.si_pid)
		return true;
#endif
	return p->failed;
}

rp_status parser_session::close (rp_job diagnostics)
{
	if (!p)
		return RP_OK;
	auto closing = std::move (p);
	if (closing->failed)
		return RP_OK;
	auto rc = closing->call (diagnostics, finish, {}, [] (packet &) {});
	if (!rc && !closing->child.wait ())
	{
		if (diagnostics)
			closing->host->jobs->error (diagnostics, "Parser did not exit cleanly");
		return RP_E_INTERNAL;
	}
	return rc;
}
}
