// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "isolation.h"
#include <bit>
#include <cmath>
#include <cstring>
#include <stdexcept>
#include <string_view>

namespace plugins::ipc
{
constexpr uint32_t block = 1 << 20, pixels = 2048 * 2048 * 4, max_payload = block + 4096;
constexpr uint32_t version = 1;
enum message : uint32_t
{
	start = 1, entry, lookup, resource, page, render, finish,
	read_at, progress, error, poll, report, reply, result, startup_failure
};
enum object : uint32_t { session = 1, stream, job, snapshot, surface };

struct failure : std::runtime_error
{
	rp_status status;
	failure (rp_status rc, const std::string &detail) : std::runtime_error (detail), status (rc) {}
};

inline void require (bool ok)
{
	if (!ok)
		throw failure (RP_E_INTERNAL, "Invalid parser message");
}

// Explicit little-endian fields. Never transmit padding, pointers or native structs.
struct packet
{
	std::string bytes;
	size_t pos = 0;

	void put (uint32_t n)
	{
		for (unsigned i = 0; i < 4; ++i)
			bytes += char (n >> (8 * i));
	}
	void wide (uint64_t n)
	{
		put (uint32_t (n));
		put (uint32_t (n >> 32));
	}
	void text (std::string_view s)
	{
		require (s.size () <= UINT32_MAX);
		put (uint32_t (s.size ()));
		bytes += s;
	}
	size_t left () const { return bytes.size () - pos; }
	void end () const { require (!left ()); }
	uint32_t get ()
	{
		require (left () >= 4);
		uint32_t n = 0;
		for (unsigned i = 0; i < 4; ++i)
			n |= uint32_t (uint8_t (bytes[pos++])) << (8 * i);
		return n;
	}
	uint64_t number ()
	{
		uint64_t low = get ();
		return low | (uint64_t (get ()) << 32);
	}
	std::string take (size_t limit, bool binary = false)
	{
		auto n = get ();
		require (n <= left () && n <= limit);
		auto s = bytes.substr (pos, n);
		pos += n;
		require (binary || s.find ('\0') == s.npos);
		return s;
	}
	rp_status status ()
	{
		auto rc = std::bit_cast<int32_t> (get ());
		require (rc <= RP_OK && rc >= RP_E_INTERNAL);
		return rc;
	}
};

struct channel
{
#ifdef _WIN32
	void *input = nullptr, *output = nullptr;
#else
	int fd = -1;
#endif
	uint64_t generation = 0, request = 0;
	void transfer (bool writing, char *bytes, size_t count);
	void send (message type, object id, const packet &body)
	{
		require (body.bytes.size () <= max_payload);
		packet frame;
		frame.put (uint32_t (body.bytes.size ()));
		frame.put (version);
		frame.wide (request);
		frame.wide (generation);
		frame.put (type);
		frame.put (id);
		frame.bytes += body.bytes;
		transfer (true, frame.bytes.data (), frame.bytes.size ());
	}
	message receive (object &id, packet &body)
	{
		packet header;
		header.bytes.resize (32);
		transfer (false, header.bytes.data (), 32);
		auto length = header.get ();
		require (length <= max_payload && header.get () == version && header.number () == request);
		auto epoch = header.number ();
		if (!generation)
			generation = epoch;
		require (epoch && epoch == generation);
		auto type = message (header.get ());
		id = object (header.get ());
		body.pos = 0;
		body.bytes.resize (length);
		transfer (false, body.bytes.data (), length);
		return type;
	}
};

inline bool tile_bounds (const rp_tile &t, double width, double height)
{
	return t.width && t.height && t.width <= 2048 && t.height <= 2048
		&& t.dpi && t.dpi <= 9600 && t.width * 4 <= t.stride
		&& uint64_t (t.stride) * t.height <= t.capacity && t.capacity <= pixels
		&& uint64_t (t.x) + t.width <= std::ceil (width * t.dpi / 72)
		&& uint64_t (t.y) + t.height <= std::ceil (height * t.dpi / 72);
}
}
