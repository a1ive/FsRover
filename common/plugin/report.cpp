// SPDX-License-Identifier: GPL-3.0-or-later
#include "report.h"
#include <cmath>
#include <cstring>

rp_status rp_report_impl::finish () const
{
	return error ? error : (depth || columns ? RP_E_INVALID : RP_OK);
}

namespace plugins
{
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
rp_status emit (rp_report r, Fn fn) noexcept
{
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
