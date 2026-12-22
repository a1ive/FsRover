// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>
#include <mutex>
#include <string>

namespace plugins
{
// One per diagnostic, independent of module queues. Reserve the locator
// before opening it, then bind the verified device and controller together.
// The empty controller denotes a non-NVMe disk, "*" an unknown NVMe port.
class diagnostic
{
	inline static std::mutex lock;
	inline static diagnostic *first;
	diagnostic *next = nullptr;
	bool held = false, scan = false;
	uint64_t number = 0;
	std::string instance, controller;

public:
	diagnostic () = default;
	diagnostic (const diagnostic &) = delete;
	diagnostic &operator= (const diagnostic &) = delete;

	bool reserve (uint64_t physical, bool all = false)
	{
		std::lock_guard hold (lock);
		for (auto p = first; p; p = p->next)
			if (all || p->scan || p->number == physical)
				return false;
		number = physical;
		scan = all;
		next = first;
		first = this;
		held = true;
		return true;
	}

	bool bind (std::string id, std::string port)
	{
		std::lock_guard hold (lock);
		for (auto p = first; p; p = p->next)
		{
			if (p == this)
				continue;
			if (id == p->instance || (!port.empty () && !p->controller.empty ()
				&& (port == p->controller || port == "*" || p->controller == "*")))
				return false;
		}
		instance = std::move (id);
		controller = std::move (port);
		return true;
	}

	~diagnostic ()
	{
		if (!held)
			return;
		std::lock_guard hold (lock);
		auto link = &first;
		while (*link != this)
			link = &(*link)->next;
		*link = next;
	}
};
}
