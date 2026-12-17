/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Mapping and redundancy of the base (pre-cache) Storage Spaces view. */
#include "spaces.h"

/* A failed copy is an erasure. Two successful but unequal copies are
   ambiguous, even if another parity equation might mask the conflict. */
static int
ss_column (struct ss_volume *v, struct ss_extent **at, ss_u64 offset,
	grub_size_t len, ss_byte *out)
{
	struct ss_extent *key = *at;
	ss_byte *scratch = NULL;
	int have = 0;
	while (at < v->map + v->count)
	{
		struct ss_extent *e = *at++;
		struct ss_member *m = e->drive->member;
		if (key->group != e->group || key->col != e->col)
			break;
		if (e->stale || !m || !m->current)
			continue;
		if (have && !scratch)
		{
			scratch = grub_malloc (len);
			if (!scratch)
				goto fail;
		}
		if (!ss_member_read (m, e->offset + offset, len, have ? scratch : out))
		{
			if (grub_errno == GRUB_ERR_OUT_OF_MEMORY)
				goto fail;
			grub_errno = GRUB_ERR_NONE;
			continue;
		}
		if (have && grub_memcmp (out, scratch, len))
		{
			grub_error (GRUB_ERR_READ_ERROR, "Storage Spaces: conflicting column copies");
			goto fail;
		}
		have = 1;
	}
	grub_free (scratch);
	return have;

fail:
	grub_free (scratch);
	return -1;
}

/* Powers of X modulo X^4 + X + 1. Field elements use the polynomial
   basis, while each 512-byte block contains four 128-byte bit planes. */
static const ss_byte powers[15] = { 1, 2, 4, 8, 3, 6, 12, 11, 5, 10, 7, 14, 15, 13, 9 };
static const ss_byte logs[16] = { 0, 0, 1, 4, 2, 8, 5, 10, 3, 14, 9, 7, 6, 13, 11, 12 };

static unsigned
ss_product (unsigned a, unsigned b)
{
	return a && b ? powers[(logs[a] + logs[b]) % 15] : 0;
}

static unsigned
ss_inverse (unsigned x)
{
	return powers[(15 - logs[x]) % 15];
}

/* Accumulate a scaled piece using one linear transform per coefficient. */
static void
ss_accumulate (ss_byte *out, const ss_byte *in, unsigned factor, unsigned len)
{
	unsigned b, k, i, j;
	for (b = 0; b < 4; ++b)
	{
		unsigned mask = ss_product (factor, 1U << b);
		for (k = 0; k < 4; ++k)
			if (mask & (1U << k))
				for (i = 0; i < len; i += 512)
					for (j = 0; j < 128; ++j)
						out[i + 128 * k + j] ^= in[i + 128 * b + j];
	}
}

static int
ss_nonzero (const ss_byte *data, unsigned len)
{
	while (len--)
		if (*data++)
			return 1;
	return 0;
}

static int
ss_parity_row (struct ss_volume *v, ss_u64 group, ss_u64 row)
{
	static const ss_byte divisor[16] = { 0, 1, 1, 2, 2, 2, 4, 4, 4, 4, 4, 4, 4, 2, 4, 1 };
	unsigned k = v->data_cols, n = v->columns, il = v->stripe;
	ss_u64 start = group + row * k * il;
	unsigned i, lost = 0, erasure[2], alpha[15];
	ss_byte *p, *q;
	int present[17];

	if (v->row_start == start)
		return 1;
	v->row_start = ~0ULL;
	if (!v->row)
	{
		v->row = grub_malloc (n * il);
		if (!v->row)
			return 0;
	}
	p = v->row + k * il;
	q = n == k + 2 ? p + il : NULL;
	for (i = 0; i < n; ++i)
	{
		unsigned col = (unsigned) ((row * k + i) % n);
		struct ss_extent **at = ss_lookup (v, group, col);
		if (!at)
			return 0;
		present[i] = ss_column (v, at, row * il, il, v->row + i * il);
		if (present[i] < 0)
			return 0;
		if (!present[i] && i < k)
		{
			if (lost == 2)
				return 0;
			erasure[lost++] = i;
			grub_memset (v->row + i * il, 0, il);
		}
	}
	if (!present[k])
		p = NULL;
	if (q && !present[k + 1])
		q = NULL;
	if (lost > (unsigned) (!!p + !!q))
		return 0;

	/* The parity buffers now hold just the syndromes of missing data. */
	for (i = 0; i < k; ++i)
	{
		alpha[i] = ss_product (i + 1, ss_inverse (divisor[k]));
		if (!present[i])
			continue;
		if (p)
			ss_accumulate (p, v->row + i * il, 1, il);
		if (q)
			ss_accumulate (q, v->row + i * il, alpha[i], il);
	}
	if (!lost)
	{
		if ((p && ss_nonzero (p, il)) || (q && ss_nonzero (q, il)))
			goto mismatch;
	}
	else
	{
		unsigned a = erasure[0];
		ss_byte *x = v->row + a * il;
		if (lost == 2)
		{
			unsigned b = erasure[1];
			ss_byte *y = v->row + b * il;
			ss_accumulate (q, p, alpha[b], il);
			ss_accumulate (x, q, ss_inverse (alpha[a] ^ alpha[b]), il);
			grub_memcpy (y, p, il);
			ss_accumulate (y, x, 1, il);
		}
		else if (p)
		{
			grub_memcpy (x, p, il);
			if (q)
			{
				ss_accumulate (q, x, alpha[a], il);
				if (ss_nonzero (q, il))
					goto mismatch;
			}
		}
		else
			ss_accumulate (x, q, ss_inverse (alpha[a]), il);
	}
	v->row_start = start;
	return 1;

mismatch:
	grub_error (GRUB_ERR_READ_ERROR, "Storage Spaces: parity mismatch at %llu",
		(unsigned long long) start);
	return 0;
}

int
ss_base_read (struct ss_volume *v, ss_u64 off, grub_size_t len, ss_byte *out)
{
	if (!ss_fits (off, len, v->size))
		return 0;
	while (len)
	{
		ss_u64 y = off % v->span, group = off - y;
		ss_u64 piece = y / v->stripe, row = piece / v->data_cols;
		unsigned col = (unsigned) (piece % v->data_cols);
		unsigned byte = (unsigned) (y % v->stripe);
		grub_size_t take = grub_min (len, v->stripe - byte);
		struct ss_extent **at = ss_lookup (v, group, col);
		/* The complete-column invariant was checked at open. */
		if (!at)
		{
			if (!v->thin || v->kind != SS_USER)
				return 0;
			grub_memset (out, 0, take);
		}
		else if (v->layout == SS_PARITY)
		{
			if (!ss_parity_row (v, group, row))
				return 0;
			grub_memcpy (out, v->row + col * v->stripe + byte, take);
		}
		else if (ss_column (v, at, row * v->stripe + byte, take, out) != 1)
			return 0;
		out += take;
		off += take;
		len -= take;
	}
	return 1;
}
