// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <rover_plugin.h>
#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

namespace cert
{
using std::string;
using std::to_string;
using view = std::string_view;
constexpr size_t mib = 1u << 20;
constexpr size_t max_input = 16 * mib;

inline void check (rp_status rc)
{
	if (rc)
		throw rc;
}

inline void require (bool condition, rp_status error = RP_E_CORRUPT)
{
	if (!condition)
		throw error;
}

inline unsigned byte (view data, size_t index = 0)
{
	require (index < data.size ());
	return static_cast<unsigned char> (data[index]);
}

// Definite lengths only. All slices refer to the original buffer so file
// links never depend on a re-encoding or a byte-pattern search.
struct item
{
	unsigned tag;
	view raw, body;
};

inline item take (view &data, unsigned expected = 0)
{
	unsigned tag = byte (data), n = byte (data, 1);
	require ((!expected || expected == tag) && tag && (tag & 31) != 31);
	size_t head = 2;
	if (n >= 128)
	{
		unsigned count = n - 128;
		require (count && count <= 4 && byte (data, 2));
		n = 0;
		while (count--)
			n = (n << 8) | byte (data, head++);
		require (n >= 128);
	}
	require (n <= data.size () - head);
	item result { tag, data.substr (0, head + n), data.substr (head, n) };
	data.remove_prefix (result.raw.size ());
	return result;
}

inline item only (view data, unsigned tag)
{
	auto v = take (data, tag);
	require (data.empty ());
	return v;
}

inline bool next (view data, unsigned tag)
{
	return !data.empty () && byte (data) == tag;
}

inline string hex (view bytes)
{
	static constexpr char digits[] = "0123456789ABCDEF";
	string s;
	for (unsigned char c : bytes)
	{
		s += digits[c >> 4];
		s += digits[c & 15];
	}
	return s;
}

struct location
{
	view source;
	uint64_t offset;
	size_t pem_size = 0;
};

struct identity
{
	view issuer, serial, ski, subject, aki;
	string name;
	unsigned index;
};

struct report
{
	const rp_host_api *api;
	rp_job job;
	rp_report out;
	unsigned certificates = 0, messages = 0, signers = 0;
	void poll () const
	{
		require (!api->jobs->cancelled (job), RP_E_CANCELLED);
	}
	void group (const string &name)
	{
		poll ();
		check (api->reports->begin_group (out, name.c_str ()));
	}
	void end () { check (api->reports->end_group (out)); }
	void put (const char *key, rp_value v)
	{
		v.struct_size = sizeof (v);
		v.abi_version = RP_ABI_1_0;
		check (api->reports->field (out, key, &v));
	}
	void text (const char *key, const string &s, bool warn = false)
	{
		rp_value v {};
		v.type = RP_TEXT;
		v.severity = warn ? RP_WARN : RP_NORMAL;
		v.as.text = s.c_str ();
		put (key, v);
	}
	void number (const char *key, uint64_t n)
	{
		rp_value v {};
		v.type = RP_U64;
		v.as.u64 = n;
		put (key, v);
	}
	void time (const char *key, int64_t t)
	{
		rp_value v {};
		v.type = RP_TIME;
		v.as.i64 = t;
		put (key, v);
	}
	void bytes (const char *key, view b)
	{
		rp_value v {};
		v.type = RP_BYTES;
		v.as.bytes = { reinterpret_cast<const uint8_t *> (b.data ()), uint32_t (b.size ()) };
		put (key, v);
	}
	void range (const char *key, uint64_t start, uint64_t len)
	{
		rp_value v {};
		v.type = RP_RANGE;
		v.as.range = { start, len };
		put (key, v);
	}
	void link (const char *key, location loc, view raw)
	{
		if (!loc.pem_size)
			range (key, loc.offset + (raw.data () - loc.source.data ()), raw.size ());
	}
};

string oid (view &input);
string algorithm (view &input);
string name (view dn, report *r = nullptr);
int64_t utc (item t);
void native_certificate (report &r, view der);
void native_signed (view der);
identity certificate (report &r, location loc, view der);
void relationships (report &r, const std::vector<identity> &list);
void signed_data (report &r, location loc, view der, unsigned depth = 0);
}
