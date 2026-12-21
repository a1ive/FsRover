// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <condition_variable>
#include <deque>
#include <functional>
#include <future>
#include <mutex>
#include <thread>

namespace plugins
{
/* One FIFO per loaded module. The Shell host can own a separate lane.
   Drain callbacks and run module shutdown on the same worker. */
class plugin_worker
{
	std::mutex lock;
	std::condition_variable wake;
	std::deque<std::packaged_task<void ()>> queue;
	bool stopping = false;
	std::thread thread;
	inline static thread_local bool on_worker = false;

	void loop ()
	{
		on_worker = true;
		for (;;)
		{
			std::unique_lock<std::mutex> hold (lock);
			wake.wait (hold, [&] { return stopping || !queue.empty (); });
			if (queue.empty ())
				break;
			auto task = std::move (queue.front ());
			queue.pop_front ();
			hold.unlock ();
			task ();
		}
	}

public:
	explicit plugin_worker (std::function<void ()> shutdown = {}) :
		thread ([this, shutdown = std::move (shutdown)]
		{
			loop ();
			if (shutdown)
				shutdown ();
		}) {}

	~plugin_worker ()
	{
		{
			std::lock_guard<std::mutex> hold (lock);
			stopping = true;
		}
		wake.notify_one ();
		thread.join ();
	}

	static bool current () { return on_worker; }

	template<class F> void post (F task)
	{
		{
			std::lock_guard<std::mutex> hold (lock);
			queue.emplace_back (std::move (task));
		}
		wake.notify_one ();
	}

	template<class F> auto submit (F fn)
	{
		std::packaged_task<std::invoke_result_t<F> ()> task (std::move (fn));
		auto pending = task.get_future ();
		post (std::move (task));
		return pending;
	}
};
}
