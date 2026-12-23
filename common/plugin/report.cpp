// SPDX-License-Identifier: GPL-3.0-or-later
#include "report.h"
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cmath>
#include <cstring>

rp_status rp_report_impl::finish () const
{
	return error ? error : (depth || columns ? RP_E_INVALID : RP_OK);
}

namespace plugins
{
std::string display (const cell &v)
{
	switch (v.type)
	{
	case RP_TEXT:
		return v.data;
	case RP_BYTES:
	{
		std::string hex;
		constexpr char digits[] = "0123456789ABCDEF";
		for (unsigned char b : v.data)
		{
			hex += digits[b >> 4];
			hex += digits[b & 15];
		}
		return hex;
	}
	case RP_TIME:
	{
		using namespace std::chrono;
		if (v.integer < -62135596800LL || v.integer > 253402300799LL)
			return std::to_string (v.integer);
		sys_seconds t { seconds { v.integer } };
		auto date = floor<days> (t);
		year_month_day d (date);
		hh_mm_ss h (t - date);
		char buf[32];
		std::snprintf (buf, sizeof (buf), "%04d-%02u-%02u %02d:%02d:%02d UTC",
			int (d.year ()), unsigned (d.month ()), unsigned (d.day ()),
			int (h.hours ().count ()), int (h.minutes ().count ()), int (h.seconds ().count ()));
		return buf;
	}
	case RP_I64:
		return std::to_string (v.integer);
	case RP_F64:
	{
		/* Preserve small non-zero measurements and near-uniform entropy. */
		char text[64];
		auto result = std::to_chars (text, text + sizeof (text), v.real, std::chars_format::general);
		return std::string (text, result.ptr);
	}
	case RP_RANGE:
		return std::to_string (v.number) + " + " + std::to_string (v.length);
	default:
		return std::to_string (v.number);
	}
}

namespace
{
void check (bool valid, rp_status error = RP_E_INVALID)
{
	if (!valid)
		throw error;
}

void charge (rp_report r, size_t bytes)
{
	check (bytes <= r->remaining, RP_E_LIMIT);
	r->remaining -= bytes;
}

std::string copy (rp_report r, const char *text)
{
	check (text != nullptr);
	size_t length = strnlen (text, r->remaining + 1);
	charge (r, length + 1);
	/* JSON and the UI both require well-formed UTF-8. Reject overlong
	   encodings, surrogate code points and truncated sequences. */
	for (size_t i = 0; i < length;)
	{
		unsigned char c = text[i++];
		if (c < 0x80)
			continue;
		check (c >= 0xc2 && c <= 0xf4);
		unsigned n = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
		check (n <= length - i);
		unsigned char next = text[i];
		check ((c != 0xe0 || next >= 0xa0) && (c != 0xed || next < 0xa0)
			&& (c != 0xf0 || next >= 0x90) && (c != 0xf4 || next < 0x90));
		while (n--)
			check ((text[i++] & 0xc0) == 0x80);
	}
	return { text, length };
}

cell convert (rp_report r, const rp_value *v)
{
	check (v && v->struct_size >= RP_END (rp_value, as) && v->abi_version == RP_ABI_1_0, RP_E_ABI);
	check (v->severity <= RP_ERROR);
	check (++r->count <= 100000, RP_E_LIMIT);
	charge (r, sizeof (cell));
	cell out;
	out.type = v->type;
	out.severity = v->severity;
	switch (v->type)
	{
	case RP_TEXT:
		out.data = copy (r, v->as.text);
		break;
	case RP_BYTES:
		charge (r, v->as.bytes.length);
		if (v->as.bytes.length)
		{
			check (v->as.bytes.data != nullptr);
			out.data.assign ((const char *) v->as.bytes.data, v->as.bytes.length);
		}
		break;
	case RP_TIME:
	case RP_I64:
		out.integer = v->as.i64;
		break;
	case RP_SIZE:
	case RP_U64:
		out.number = v->as.u64;
		break;
	case RP_F64:
		check (std::isfinite (v->as.f64));
		out.real = v->as.f64;
		break;
	case RP_RANGE:
		check (!r->device);
		out.number = v->as.range.offset;
		out.length = v->as.range.length;
		check (out.number <= r->size && out.length <= r->size - out.number);
		break;
	default:
		throw rp_status (RP_E_INVALID);
	}
	return out;
}

/* Latch the first failure even when a module ignores a failed write. */
template<class Fn>
rp_status emit (rp_report &r, Fn fn) noexcept
{
	if (reinterpret_cast<uintptr_t> (r) & 1)
		r = r == report_token ? report_target : nullptr;
	if (!r)
		return RP_E_INVALID;
	if (!r->error)
	{
		try { fn (); }
		catch (rp_status status) { r->error = status; }
		catch (...) { r->error = RP_E_NOMEM; }
	}
	return r->error;
}

record &append (rp_report r, record::kind kind, const char *label)
{
	charge (r, sizeof (record));
	r->records.push_back ({ kind, r->depth, copy (r, label), {} });
	return r->records.back ();
}

rp_status RP_CALL begin_group (rp_report r, const char *name)
{
	return emit (r, [&]
	{
		check (!r->columns);
		check (r->depth < 16, RP_E_LIMIT);
		append (r, record::kind::group, name);
		++r->depth;
	});
}

rp_status RP_CALL field (rp_report r, const char *name, const rp_value *v)
{
	return emit (r, [&]
	{
		check (!r->columns);
		append (r, record::kind::field, name).values.push_back (convert (r, v));
	});
}

rp_status RP_CALL end_group (rp_report r)
{
	return emit (r, [&]
	{
		check (!r->columns && r->depth);
		--r->depth;
	});
}

rp_status RP_CALL begin_table (rp_report r, const char *name, uint32_t n, const char *const *names)
{
	return emit (r, [&]
	{
		check (n && names && !r->columns);
		check (n <= 128, RP_E_LIMIT);
		auto &table = append (r, record::kind::table, name);
		charge (r, n * sizeof (cell));
		for (uint32_t i = 0; i < n; ++i)
			table.values.push_back ({ RP_TEXT, RP_NORMAL, copy (r, names[i]) });
		r->columns = n;
	});
}

rp_status RP_CALL row (rp_report r, uint32_t n, const rp_value *const *cells)
{
	return emit (r, [&]
	{
		check (n && n == r->columns && cells);
		auto &line = append (r, record::kind::row, "");
		for (uint32_t i = 0; i < n; ++i)
			line.values.push_back (convert (r, cells[i]));
	});
}

rp_status RP_CALL end_table (rp_report r)
{
	return emit (r, [&]
	{
		check (r->columns != 0);
		r->columns = 0;
	});
}
} // namespace

const rp_report_api reports = { sizeof (rp_report_api), RP_ABI_1_0,
	begin_group, field, end_group, begin_table, row, end_table };
} // namespace plugins

namespace
{
void quote (std::string &out, const std::string &text)
{
	constexpr char hex[] = "0123456789abcdef";
	out += '"';
	for (unsigned char c : text)
	{
		if (c < 32)
		{
			out += "\\u00";
			out += hex[c >> 4];
			out += hex[c & 15];
		}
		else
		{
			if (c == '"' || c == '\\')
				out += '\\';
			out += (char) c;
		}
	}
	out += '"';
}
}

/* Ordered records mirror the snapshot. A table's values name its columns.
   Keep integers as strings, including the offset and length of a range. */
std::string rp_report_impl::json () const
{
	static const char *const kinds[] = { "group", "field", "table", "row" };
	static const char *const types[] = { "", "text", "u64", "i64", "f64", "bytes", "size", "time", "range" };
	static const char *const levels[] = { "normal", "warning", "error" };
	std::string out = "{\"records\":[";
	for (const auto &r : records)
	{
		if (&r != &records.front ())
			out += ',';
		out += "{\"kind\":\"";
		out += kinds[(unsigned) r.type];
		out += "\",\"depth\":" + std::to_string (r.depth) + ",\"label\":";
		quote (out, r.label);
		out += ",\"values\":[";
		for (const auto &v : r.values)
		{
			if (&v != &r.values.front ())
				out += ',';
			out += "{\"type\":\"";
			out += types[v.type];
			out += "\",\"severity\":\"";
			out += levels[v.severity];
			out += "\",\"value\":";
			if (v.type == RP_RANGE)
				out += "{\"offset\":\"" + std::to_string (v.number)
					+ "\",\"length\":\"" + std::to_string (v.length) + "\"}";
			else if (v.type == RP_TIME)
				quote (out, std::to_string (v.integer));
			else if (v.type == RP_F64)
				out += plugins::display (v);
			else
				quote (out, plugins::display (v));
			out += '}';
		}
		out += "]}";
	}
	out += "]}\n";
	return out;
}
