/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Storage Spaces metadata. Keep the authoritative generation separate
   from the set of replicas whose record data is intact. */
#include "spaces.h"

/* Bound resident metadata independently of the on-disk slot capacity. */
#define SS_MAX_RECORD_BYTES (48U << 20)
#define SS_MAX_RECORDS (1U << 19)
#define SS_MAX_VOLUMES 1024
#define SS_MAX_TIERS 1024

struct ss_record
{
	unsigned fragments, received;
	ss_byte *seen;
	ss_byte *bytes;
};

struct ss_database
{
	struct ss_record **records;
	unsigned count;
};

struct ss_replica
{
	struct ss_member *member;
	ss_u64 start, seq;
	unsigned slots;
	int valid;
};

/* In-place pointer heapsort for metadata indexes. */
static void *
ss_item (const ss_byte *p, unsigned i)
{
	void *value;
	grub_memcpy (&value, p + i * sizeof (value), sizeof (value));
	return value;
}

static void
ss_put (ss_byte *p, unsigned i, void *value)
{
	grub_memcpy (p + i * sizeof (value), &value, sizeof (value));
}

void
ss_sort (void *base, unsigned n, ss_order order)
{
	ss_byte *p = base;
	unsigned start = n / 2;
	while (n > 1)
	{
		unsigned root;
		void *value;
		if (start)
		{
			root = --start;
			value = ss_item (p, root);
		}
		else
		{
			root = 0;
			value = ss_item (p, --n);
			ss_put (p, n, ss_item (p, 0));
		}
		while (root < n / 2)
		{
			unsigned child = root * 2 + 1;
			if (child + 1 < n && order (ss_item (p, child), ss_item (p, child + 1)) < 0)
				++child;
			if (order (value, ss_item (p, child)) >= 0)
				break;
			ss_put (p, root, ss_item (p, child));
			root = child;
		}
		ss_put (p, root, value);
	}
}

static int
ss_record_order (const void *a, const void *b)
{
	const struct ss_record *x = a, *y = b;
	int cmp = grub_memcmp (x->bytes, y->bytes, 8);
	if (cmp)
		return cmp;
	return grub_memcmp (x->bytes + 8, y->bytes + 8, ss_be16 (x->bytes + 6));
}

static void
ss_discard (struct ss_database *db)
{
	while (db->count)
		grub_free (db->records[--db->count]);
	grub_free (db->records);
	db->records = NULL;
}

static int
ss_slots (struct ss_replica *copy, struct ss_database *db)
{
	struct ss_record **first = NULL;
	ss_byte *page = NULL;
	unsigned i, used = 0, n = copy->slots;

	if (n < 8 || n > SS_DATA / 64)
		goto fail;
	first = grub_calloc (n, sizeof (*first));
	page = grub_malloc (65536);
	db->records = grub_calloc (grub_min (n, SS_MAX_RECORDS), sizeof (*db->records));
	if (!first || !page || !db->records)
		goto fail;
	for (i = 8; i < n; ++i)
	{
		unsigned pos = (i - 8) % 1024;
		const ss_byte *s = page + 64 * pos;
		struct ss_record *r;
		unsigned f, j, count;
		if (!pos && !ss_member_read (copy->member, copy->start + 64ULL * i,
			64 * grub_min (1024U, n - i), page))
			goto fail;
		if (grub_memcmp (s, "SDBB", 4) || ss_be32 (s + 4) != i)
			goto fail;
		f = ss_be32 (s + 8);
		if (!f)
			continue;
		j = ss_be16 (s + 12);
		count = ss_be16 (s + 14);
		if (f < 8 || f > i || j >= count || count > n - f ||
			(f == i) != (j == 0))
			goto fail;
		if (f == i)
		{
			unsigned bytes = 48 * count;
			if (db->count == SS_MAX_RECORDS || bytes > SS_MAX_RECORD_BYTES - used ||
				ss_be16 (s + 22) + 8 > bytes)
				goto fail;
			used += bytes;
			r = grub_zalloc (sizeof (*r) + bytes + count);
			if (!r)
				goto fail;
			r->bytes = (ss_byte *) (r + 1);
			r->fragments = count;
			r->seen = r->bytes + bytes;
			first[f] = r;
			db->records[db->count++] = r;
		}
		r = first[f];
		if (!r || r->fragments != count || r->seen[j])
			goto fail;
		r->seen[j] = 1;
		++r->received;
		grub_memcpy (r->bytes + 48 * j, s + 16, 48);
	}
	for (i = 0; i < db->count; ++i)
	{
		struct ss_record *r = db->records[i];
		if (r->received != r->fragments)
			goto fail;
		/* The two opaque bytes at +2 are outside replica identity. */
		r->bytes[2] = r->bytes[3] = 0;
	}
	ss_sort (db->records, db->count, ss_record_order);
	grub_free (page);
	grub_free (first);
	return 1;

fail:
	grub_free (page);
	grub_free (first);
	ss_discard (db);
	return 0;
}

struct ss_cursor
{
	const ss_byte *p;
	unsigned left;
	int error;
};

static const ss_byte *
ss_take (struct ss_cursor *c, ss_u64 bytes)
{
	const ss_byte *p = c->p;
	if (bytes > c->left)
	{
		c->error = 1;
		return NULL;
	}
	c->p += bytes;
	c->left -= (unsigned) bytes;
	return p;
}

static ss_u64
ss_fixed (struct ss_cursor *c, unsigned width)
{
	const ss_byte *p = ss_take (c, width);
	ss_u64 x = 0;
	if (p)
		while (width--)
			x = (x << 8) | *p++;
	return x;
}

static ss_u64
ss_num (struct ss_cursor *c)
{
	unsigned n = (unsigned) ss_fixed (c, 1);
	if (n > 8)
	{
		c->error = 1;
		return 0;
	}
	return ss_fixed (c, n);
}

static ss_u64
ss_power (struct ss_cursor *c)
{
	unsigned b = (unsigned) ss_fixed (c, 1);
	if (b < 64)
		return 1ULL << b;
	if (b != 255)
		c->error = 1;
	return 0;
}

static void
ss_blob (struct ss_cursor *c, unsigned width)
{
	ss_take (c, width * ss_fixed (c, 2));
}

static struct ss_cursor
ss_body (struct ss_record *r)
{
	struct ss_cursor c = { r->bytes + 8, ss_be16 (r->bytes + 6), 0 };
	return c;
}

static int
ss_done (struct ss_cursor *c)
{
	return !c->error && !c->left;
}

static int
ss_listed (struct ss_database *db, const ss_byte *guid)
{
	unsigned i, lists = 0;
	int found = 0;
	for (i = 0; i < db->count; ++i)
	{
		struct ss_record *r = db->records[i];
		struct ss_cursor c = ss_body (r);
		ss_u64 count;
		if (r->bytes[0] != 7)
			continue;
		if (++lists != 1 || r->bytes[1] != 1)
			return 0;
		ss_num (&c);
		ss_num (&c);
		count = ss_num (&c);
		if (c.error || count > c.left / 16 || c.left != 16 * count)
			return 0;
		while (count--)
			if (ss_equal (ss_take (&c, 16), guid))
				found = 1;
	}
	return found;
}

/* Only the first sequence is committed, even for state 2. An invalid
   slot run never lowers the generation selected from the headers. */
static int
ss_elect (struct ss_replica *copies, unsigned n, const ss_byte *guid,
	int local, struct ss_database *result)
{
	struct ss_database tmp = { 0 };
	ss_u64 newest = 0;
	unsigned i, j;
	for (i = 0; i < n; ++i)
	{
		struct ss_replica *r = copies + i;
		ss_byte h[512];
		ss_u64 other;
		unsigned state;
		if (!ss_member_read (r->member, r->start, sizeof (h), h))
		{
			if (local || grub_errno == GRUB_ERR_OUT_OF_MEMORY)
				goto fail;
			grub_errno = GRUB_ERR_NONE;
			continue;
		}
		if (grub_memcmp (h, "SDBC    ", 8))
			continue;
		if (!ss_checksum (h, 512, 12, ss_be32 (h + 12)) || !ss_equal (h + 16, guid))
		{
			if (local)
				goto fail;
			continue;
		}
		r->seq = ss_be64 (h + 56);
		other = ss_be64 (h + 64);
		state = ss_be16 (h + 48);
		r->slots = ss_be32 (h + 40);
		if (ss_be16 (h + 8) != 1 || ss_be16 (h + 10) != 512 ||
			ss_be32 (h + 36) != 64 || r->slots < 8 || r->slots > ss_be32 (h + 32) ||
			(state != 1 && state != 2) || other < r->seq || other - r->seq != state - 1)
			goto fail;
		if (r->seq > newest)
			newest = r->seq;
		r->valid = 1;
	}
	for (i = 0; i < n; ++i)
	{
		struct ss_replica *r = copies + i;
		if (!r->valid || r->seq != newest)
			continue;
		if (r->slots > (local ? SS_STORE : SS_DATA - 4096) / 64 ||
			!ss_slots (r, &tmp))
		{
			if (grub_errno == GRUB_ERR_OUT_OF_MEMORY)
				goto fail;
			grub_errno = GRUB_ERR_NONE;
			continue;
		}
		if (local && !ss_listed (&tmp, r->member->guid))
		{
			ss_discard (&tmp);
			continue;
		}
		if (!local)
			r->member->current = 1;
		if (!result->records)
		{
			*result = tmp;
			tmp.records = NULL;
			tmp.count = 0;
			continue;
		}
		if (tmp.count != result->count)
			goto fail;
		for (j = 0; j < tmp.count; ++j)
			if (ss_record_order (tmp.records[j], result->records[j]))
				goto fail;
		ss_discard (&tmp);
	}
	if (!result->records)
		goto fail;
	if (local)
		for (i = 0; i < n; ++i)
			if (!copies[i].valid && ss_listed (result, copies[i].member->guid))
				goto fail;
	return 1;

fail:
	ss_discard (&tmp);
	if (!grub_errno)
		ss_bad ("missing or conflicting metadata generation");
	return 0;
}

static int
ss_pool_fields (struct ss_pool *p, struct ss_cursor *c, unsigned ver)
{
	ss_u64 sector;
	unsigned i;
	if (ver < 13 || ver > 16)
		return 0;
	p->version = (unsigned) ss_fixed (c, 1);
	if (!p->version || p->version > 29)
		return 0;
	sector = ss_power (c);
	if (sector != 512 && sector != 4096)
		return 0;
	p->sector_bits = sector == 512 ? 9 : 12;
	ss_power (c);
	ss_take (c, 3);
	if (ver >= 14 && ss_fixed (c, 8) != SS_UNIT)
		return 0;
	ss_take (c, 1);
	ss_num (c);
	ss_take (c, ver == 16 ? 5 : 4);
	ss_num (c);
	ss_num (c);
	if (ver >= 15)
		ss_num (c);
	ss_blob (c, 1);
	for (i = 0; i < 3; ++i)
	{
		unsigned j;
		ss_take (c, 1);
		for (j = 0; j < 4; ++j)
			ss_num (c);
		ss_power (c);
	}
	return ss_done (c);
}

static int
ss_drive_fields (struct ss_drive *d, struct ss_cursor *c, unsigned ver)
{
	ss_u64 size;
	if (ver == 5)
	{
		ss_take (c, 2);
		size = ss_num (c);
		d->length = ss_num (c);
		if (size > (~0ULL / SS_UNIT) || d->length > size)
			return 0;
		d->length *= SS_UNIT;
	}
	else if (ver == 7 || ver == 8)
	{
		unsigned i;
		ss_take (c, 1);
		for (i = 0; i < 4; ++i)
			ss_blob (c, 2);
		ss_take (c, 34);
		size = ss_num (c);
		d->length = ss_num (c);
		if (ver == 8)
			ss_num (c);
		if (d->length > size)
			return 0;
	}
	else
		return 0;
	return ss_done (c);
}

static int
ss_volume_fields (struct ss_volume *v, struct ss_cursor *c, unsigned ver)
{
	ss_u64 guids, copies, red, cols, stripe;
	unsigned provision, i, tail;
	switch (ver)
	{
	case 9:
	case 11:
		tail = 0;
		break;
	case 13:
		tail = 1;
		break;
	case 15:
	case 16:
	case 17:
		tail = 4;
		break;
	default:
		return 0;
	}
	v->kind = (unsigned) ss_fixed (c, 1);
	if (v->kind != SS_STORES && v->kind != SS_USER && v->kind != SS_LOG &&
		v->kind != SS_DIRTY && v->kind != SS_INTERNAL && v->kind != SS_CACHE)
		return 0;
	v->size = ss_num (c);
	if (ver == 9)
	{
		if (v->size > (~0ULL / SS_UNIT))
			return 0;
		v->size *= SS_UNIT;
	}
	v->index = ss_num (c);
	provision = (unsigned) ss_fixed (c, 1);
	v->thin = provision == 1;
	v->extent = ss_num (c);
	ss_take (c, ver == 9 ? 3 : ver == 17 ? 5 : 4);
	guids = ss_num (c);
	v->layout = (unsigned) ss_fixed (c, 1);
	red = ss_num (c);
	copies = ss_num (c);
	if (ss_num (c) != 1)
		return 0;
	cols = ss_num (c);
	stripe = ss_power (c);
	ss_num (c);
	ss_num (c);
	if (ver >= 16)
		ss_num (c);
	ss_blob (c, 1);
	if (ver >= 16)
		ss_num (c);
	v->parent = ss_num (c);
	for (i = 0; i < tail; ++i)
		ss_num (c);
	if (guids > c->left / 16 || c->left != 16 * guids || c->error ||
		(provision != 1 && provision != 2) || !cols || cols > SS_MAX_COLUMNS ||
		!v->size || v->size > (1ULL << 60) || v->size % 512 ||
		stripe < 512 || stripe > SS_MAX_IO || !v->extent ||
		v->extent > (1ULL << 50) || v->extent % SS_UNIT || v->extent % stripe)
		return 0;
	switch (v->layout)
	{
	case SS_SIMPLE:
		if (copies != 1 || red)
			return 0;
		break;
	case SS_MIRROR:
		if (copies < 2 || copies > SS_MEMBERS || red != copies - 1 ||
			((v->kind == SS_USER || v->kind == SS_LOG || v->kind == SS_CACHE) && copies > 3))
			return 0;
		break;
	case SS_PARITY:
		if (copies != 1 || (red != 1 && red != 2) || cols <= red || cols - red > 15)
			return 0;
		break;
	default:
		return 0;
	}
	v->data_cols = (unsigned) (v->layout == SS_PARITY ? cols - red : cols);
	v->columns = (unsigned) cols;
	v->copies = (unsigned) copies;
	v->stripe = (unsigned) stripe;
	v->span = v->data_cols * v->extent;
	v->row_start = ~0ULL;
	return 1;
}

struct ss_tier
{
	ss_u64 id, parent;
};

static int
ss_tier_fields (struct ss_tier *t, struct ss_cursor *c, unsigned ver)
{
	ss_u64 guids, pairs;
	unsigned i;
	if (ver != 4 && ver != 5)
		return 0;
	ss_take (c, 2);
	ss_num (c);
	ss_take (c, ver == 4 ? 4 : 5);
	guids = ss_num (c);
	ss_take (c, 1);
	for (i = 0; i < 4; ++i)
		ss_num (c);
	ss_power (c);
	ss_num (c);
	t->parent = ss_num (c);
	pairs = ss_fixed (c, 4);
	return !c->error && guids <= c->left / 16 && (guids + pairs) * 16 == c->left;
}

static struct ss_volume *
ss_find (struct ss_pool *p, ss_u64 id)
{
	unsigned i;
	for (i = 0; i < p->volumes; ++i)
		if (p->volume[i].id == id)
			return p->volume + i;
	return NULL;
}

static int
ss_extent_fields (struct ss_pool *p, struct ss_extent *e, struct ss_record *r,
	struct ss_tier *tiers, unsigned nt)
{
	struct ss_cursor c = ss_body (r);
	struct ss_volume *v;
	ss_u64 owner, col, unit, drive, pos;
	unsigned i;
	if ((r->bytes[1] != 5 && r->bytes[1] != 6) || ss_num (&c))
		return 0;
	ss_num (&c);
	ss_take (&c, 2);
	ss_num (&c);
	owner = ss_num (&c);
	unit = ss_num (&c);
	col = ss_num (&c);
	e->copy = ss_num (&c);
	ss_num (&c);
	drive = ss_num (&c);
	pos = ss_num (&c);
	if (!ss_done (&c))
		return 0;
	v = ss_find (p, owner);
	if (!v)
		for (i = 0; i < nt; ++i)
			if (tiers[i].id == owner)
			{
				v = ss_find (p, tiers[i].parent);
				break;
			}
	if (!v || col >= v->columns || unit > v->size / SS_UNIT ||
		unit * SS_UNIT >= v->size || (unit * SS_UNIT) % v->span)
		return 0;
	for (i = 0; i < p->drives; ++i)
		if (p->drive[i].id == drive)
			break;
	if (i == p->drives || pos > (1ULL << 60) / SS_UNIT)
		return 0;
	e->drive = p->drive + i;
	e->volume = v;
	e->col = (unsigned) col;
	e->group = unit * SS_UNIT;
	e->offset = SS_DATA + pos * SS_UNIT;
	return ss_fits (pos * SS_UNIT, v->extent, e->drive->length) &&
		(!e->drive->member || ss_fits (e->offset, v->extent, e->drive->member->length));
}

static int
ss_cmp (ss_u64 x, ss_u64 y)
{
	return x < y ? -1 : x > y;
}

static int
ss_physical (const void *a, const void *b)
{
	const struct ss_extent *x = a, *y = b;
	if (x->drive != y->drive)
		return ss_cmp (x->drive->id, y->drive->id);
	return ss_cmp (x->offset, y->offset);
}

static int
ss_logical (const void *a, const void *b)
{
	const struct ss_extent *x = a, *y = b;
	if (x->volume != y->volume)
		return ss_cmp (x->volume->id, y->volume->id);
	if (x->group != y->group)
		return ss_cmp (x->group, y->group);
	if (x->col != y->col)
		return ss_cmp (x->col, y->col);
	return ss_cmp (x->copy, y->copy);
}

static int
ss_model (struct ss_pool *p, struct ss_database *db)
{
	struct ss_tier *tiers = NULL;
	unsigned n[7] = { 0 }, i, j, nt = 0, ne = 0;
	for (i = 0; i < db->count; ++i)
	{
		unsigned type = db->records[i]->bytes[0];
		if (!type || type > 6 || type == 5)
			goto fail;
		++n[type];
	}
	if (n[1] != 1 || !n[2] || n[2] > SS_MEMBERS || !n[3] ||
		n[3] > SS_MAX_VOLUMES || n[6] > SS_MAX_TIERS)
		goto fail;
	p->drive = grub_calloc (n[2], sizeof (*p->drive));
	p->volume = grub_calloc (n[3], sizeof (*p->volume));
	p->map = grub_calloc (n[4] + 1, sizeof (*p->map));
	p->extents = grub_calloc (n[4] + 1, sizeof (*p->extents));
	tiers = grub_calloc (n[6] + 1, sizeof (*tiers));
	if (!p->drive || !p->volume || !p->map || !p->extents || !tiers)
		goto fail;
	for (i = 0; i < db->count; ++i)
	{
		struct ss_record *r = db->records[i];
		unsigned type = r->bytes[0], ver = r->bytes[1];
		struct ss_cursor c = ss_body (r);
		ss_u64 id, flags;
		const ss_byte *guid;
		if (type == 4)
			continue;
		id = ss_num (&c);
		ss_num (&c);
		guid = ss_take (&c, 16);
		ss_blob (&c, 2);
		ss_blob (&c, 2);
		flags = ss_fixed (&c, 2);
		if (c.error || !guid)
			goto fail;
		switch (type)
		{
		case 1:
			if (!ss_equal (p->guid, guid) || !ss_pool_fields (p, &c, ver))
				goto fail;
			break;
		case 2:
		{
			struct ss_drive *d = p->drive + p->drives;
			for (j = 0; j < p->drives; ++j)
				if (p->drive[j].id == id || ss_equal (p->drive[j].guid, guid))
					goto fail;
			if (ss_empty (guid) || !ss_drive_fields (d, &c, ver))
				goto fail;
			d->id = id;
			grub_memcpy (d->guid, guid, 16);
			for (j = 0; j < p->members; ++j)
				if (ss_equal (guid, p->member[j].guid))
				{
					d->member = p->member + j;
					/* A missing expected database is not a data-only disk. */
					if ((flags & 2) && !d->member->has_db)
						d->member->current = 0;
				}
			++p->drives;
			break;
		}
		case 3:
		{
			struct ss_volume *v = p->volume + p->volumes;
			if (!id || ss_find (p, id) || !ss_volume_fields (v, &c, ver))
				goto fail;
			if (v->kind == SS_USER)
			{
				if (ss_empty (guid) || v->parent || v->size % (1U << p->sector_bits))
					goto fail;
				for (j = 0; j < p->volumes; ++j)
					if (ss_equal (p->volume[j].guid, guid))
						goto fail;
			}
			v->id = id;
			v->pool = p;
			grub_memcpy (v->guid, guid, 16);
			if (v->kind == SS_STORES)
			{
				if (p->stores)
					goto fail;
				p->stores = v;
			}
			++p->volumes;
			break;
		}
		case 6:
			tiers[nt].id = id;
			if (!ss_tier_fields (tiers + nt, &c, ver))
				goto fail;
			++nt;
			break;
		}
	}
	for (i = 0; i < nt; ++i)
	{
		struct ss_volume *v = ss_find (p, tiers[i].parent);
		/* A cache can be owned through a tier. User data tiers need
		   placement rules beyond the ordinary extent geometry. */
		if (!v || v->kind != SS_CACHE || ss_find (p, tiers[i].id))
			goto fail;
		for (j = 0; j < i; ++j)
			if (tiers[j].id == tiers[i].id)
				goto fail;
	}
	for (i = 0; i < db->count; ++i)
		if (db->records[i]->bytes[0] == 4)
		{
			p->map[ne] = p->extents + ne;
			if (!ss_extent_fields (p, p->map[ne], db->records[i], tiers, nt))
				goto fail;
			++ne;
		}
	ss_sort (p->map, ne, ss_physical);
	for (i = 1; i < ne; ++i)
	{
		struct ss_extent *a = p->map[i - 1], *b = p->map[i];
		if (a->drive == b->drive && a->offset + a->volume->extent > b->offset)
			goto fail;
	}
	ss_sort (p->map, ne, ss_logical);
	for (i = 0; i < ne; ++i)
	{
		struct ss_volume *v = p->map[i]->volume;
		if (i && !ss_logical (p->map[i - 1], p->map[i]))
			goto fail;
		if (!v->count)
			v->map = p->map + i;
		++v->count;
	}
	for (i = 0; i < p->volumes; ++i)
	{
		struct ss_volume *v = p->volume + i;
		if (v->parent && !ss_find (p, v->parent))
			goto fail;
	}
	grub_free (tiers);
	return 1;

fail:
	grub_free (tiers);
	if (!grub_errno)
		ss_bad ("invalid or unsupported pool records");
	return 0;
}

int
ss_assemble (struct ss_pool *p)
{
	struct ss_replica copies[SS_MEMBERS] = { 0 };
	struct ss_database db = { 0 };
	unsigned i, n = 0;
	int ok;
	for (i = 0; i < p->members; ++i)
	{
		struct ss_member *m = p->member + i;
		if (!m->has_db)
		{
			m->current = 1;
			continue;
		}
		copies[n].member = m;
		copies[n++].start = 4096;
	}
	ok = ss_elect (copies, n, p->guid, 0, &db) && ss_model (p, &db);
	ss_discard (&db);
	return ok;
}

/* Find the first copy of one logical column in an allocated group. */
struct ss_extent **
ss_lookup (struct ss_volume *v, ss_u64 group, unsigned col)
{
	unsigned lo = 0, hi = v->count;
	while (lo < hi)
	{
		unsigned k = lo + (hi - lo) / 2;
		struct ss_extent *e = v->map[k];
		if (e->group < group || (e->group == group && e->col < col))
			lo = k + 1;
		else
			hi = k;
	}
	if (lo == v->count || v->map[lo]->group != group || v->map[lo]->col != col)
		return NULL;
	return v->map + lo;
}

static int
ss_stale (struct ss_volume *v)
{
	struct ss_volume *s = v->pool->stores;
	struct ss_database db = { 0 };
	struct ss_replica copies[SS_MEMBERS] = { 0 };
	unsigned i, n = 0;
	if (!s || s->columns != 1 || v->index >= s->extent / SS_STORE ||
		s->count > SS_MEMBERS || !ss_fits (v->index * SS_STORE, SS_STORE, s->size))
		goto fail;
	for (i = 0; i < s->count; ++i)
	{
		struct ss_extent *e = s->map[i];
		struct ss_member *m = e->drive->member;
		if (e->group != 0)
			goto fail;
		if (!m)
			continue;
		copies[n].member = m;
		copies[n++].start = e->offset + v->index * SS_STORE;
	}
	if (!ss_elect (copies, n, v->guid, 1, &db))
		goto fail;
	for (i = 0; i < db.count; ++i)
	{
		struct ss_record *r = db.records[i];
		struct ss_cursor c = ss_body (r);
		struct ss_extent **entry;
		ss_u64 group, col, copy;
		if (r->bytes[0] == 7)
			continue;
		if (r->bytes[0] != 5 || r->bytes[1] != 5)
			goto fail;
		ss_num (&c);
		ss_num (&c);
		group = ss_num (&c);
		col = ss_num (&c);
		copy = ss_num (&c);
		ss_num (&c);
		ss_take (&c, 1);
		if (ss_fixed (&c, 1) > 8 || !ss_done (&c) || col >= v->columns ||
			group >= v->size || group % v->span)
			goto fail;
		entry = ss_lookup (v, group, (unsigned) col);
		if (!entry)
			goto fail;
		while (entry < v->map + v->count && (*entry)->group == group &&
			(*entry)->col == col && (*entry)->copy < copy)
			++entry;
		if (entry == v->map + v->count || (*entry)->group != group ||
			(*entry)->col != col || (*entry)->copy != copy)
			goto fail;
		(*entry)->stale = 1;
	}
	ss_discard (&db);
	return 1;

fail:
	ss_discard (&db);
	if (!grub_errno)
		ss_bad ("unusable space metadata");
	return 0;
}

int
ss_check_map (struct ss_volume *v)
{
	unsigned i = 0;
	ss_u64 groups = 0;
	int degraded = 0, unproven = 0;
	if (v->pool->version == 29 && !ss_stale (v))
		return 0;
	while (i < v->count)
	{
		ss_u64 group = v->map[i]->group;
		unsigned col, missing = 0;
		++groups;
		for (col = 0; col < v->columns; ++col)
		{
			unsigned first = i, good = 0;
			while (i < v->count && v->map[i]->group == group && v->map[i]->col == col)
			{
				struct ss_extent *e = v->map[i++];
				struct ss_member *m = e->drive->member;
				if (!m || !m->current || e->stale)
					degraded = 1;
				else
				{
					++good;
					if (!m->has_db)
						unproven = 1;
				}
			}
			if (i - first < v->copies || i - first > 2 * v->copies)
				return ss_bad ("incomplete column map");
			if (!good)
				++missing;
		}
		if (missing > v->columns - v->data_cols)
			return ss_bad ("insufficient synchronized columns");
	}
	if (!v->thin && groups != 1 + (v->size - 1) / v->span)
		return ss_bad ("unallocated fixed group");
	if (v->pool->version != 29 && degraded && unproven)
		return ss_bad ("unverified degraded member");
	return 1;
}
