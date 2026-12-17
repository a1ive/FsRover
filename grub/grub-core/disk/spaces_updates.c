/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Newer writes live in a separate space. Never mix them into a parity
   equation or replay them onto the source devices. */
#include "spaces.h"

#define SS_BUCKETS 4096
#define SS_LOG_BLOCK 4096
#define SS_MAX_MAP (64U << 20)

struct ss_line
{
	struct ss_line *next;
	ss_u64 start;
	ss_byte *valid;
};

struct ss_patch
{
	struct ss_patch *next;
	ss_u64 block;
	ss_byte mask[SS_LOG_BLOCK / 8];
	ss_byte bytes[SS_LOG_BLOCK];
};

struct ss_updates
{
	struct ss_line *lines;
	struct ss_line *bucket[SS_BUCKETS];
	struct ss_patch *patch[SS_BUCKETS];
	ss_u64 data;
	unsigned width, count, blocks;
};

void
ss_free_updates (struct ss_updates *u)
{
	unsigned i;
	if (!u)
		return;
	for (i = 0; i < u->count; ++i)
		grub_free (u->lines[i].valid);
	grub_free (u->lines);
	for (i = 0; i < SS_BUCKETS; ++i)
		while (u->patch[i])
		{
			struct ss_patch *b = u->patch[i];
			u->patch[i] = b->next;
			grub_free (b);
		}
	grub_free (u);
}

static unsigned
ss_hash (ss_u64 n)
{
	return (unsigned) ((n * 0x9e3779b97f4a7c15ULL) >> 52);
}

static int
ss_bit (const ss_byte *map, unsigned i)
{
	return map[i / 8] & (1U << (i % 8));
}

static void
ss_mark (ss_byte *map, unsigned start, unsigned n)
{
	unsigned i;
	for (i = start; i < start + n; ++i)
		map[i / 8] |= (ss_byte) (1U << (i % 8));
}

static struct ss_line **
ss_line_at (struct ss_updates *u, ss_u64 start)
{
	struct ss_line **it = u->bucket + ss_hash (start / u->width);
	while (*it && (*it)->start != start)
		it = &(*it)->next;
	return it;
}

static int
ss_bitmap (ss_byte *map, unsigned sectors, const ss_byte *src, unsigned len,
	unsigned encoding)
{
	unsigned i, pos = 0;
	switch (encoding)
	{
	case 1:
		if (len * 8 < sectors)
			return 0;
		grub_memcpy (map, src, (sectors + 7) / 8);
		return 1;
	case 2:
		if (len & 1)
			return 0;
		for (i = 0; i < len; i += 2)
		{
			unsigned run = ss_le16 (src + i), n = run & 0x7fff;
			if (!n)
				n = 32768;
			if (n > sectors - pos)
				return 0;
			if (run & 0x8000)
				ss_mark (map, pos, n);
			pos += n;
		}
		return pos == sectors;
	case 3:
		grub_memset (map, 255, (sectors + 7) / 8);
		return 1;
	default:
		return 0;
	}
}

static int
ss_entries (struct ss_volume *v, const ss_byte *entry, unsigned bytes, ss_u64 count)
{
	struct ss_updates *u = v->updates;
	unsigned sectors = u->width / 512;
	while (count--)
	{
		struct ss_line **it, *line;
		unsigned slot, encoding, length, step, i;
		ss_u64 start;
		if (bytes < 16)
			return 0;
		start = ss_le64 (entry) & (~0ULL >> 1);
		slot = ss_le32 (entry + 8);
		encoding = ss_le16 (entry + 12);
		length = ss_le16 (entry + 14);
		step = (16 + length + 7) & ~7U;
		if (step > bytes || start >= v->size || start % u->width)
			return 0;
		it = ss_line_at (u, start);
		if (*it)
		{
			line = *it;
			*it = line->next;
			grub_free (line->valid);
			line->valid = NULL;
		}
		if (slot != 0xffffffffU)
		{
			if (slot >= u->count || u->lines[slot].valid)
				return 0;
			line = u->lines + slot;
			line->start = start;
			line->valid = grub_zalloc ((sectors + 7) / 8);
			if (!line->valid || !ss_bitmap (line->valid, sectors, entry + 16, length, encoding))
				return 0;
			if (v->size - start < u->width)
				for (i = (unsigned) ((v->size - start) / 512); i < sectors; ++i)
					if (ss_bit (line->valid, i))
						return 0;
			line->next = *it;
			*it = line;
		}
		entry += step;
		bytes -= step;
	}
	return 1;
}

struct ss_page
{
	ss_u64 pos, seq;
};

static int
ss_page_order (const void *a, const void *b)
{
	const struct ss_page *x = a, *y = b;
	return x->seq < y->seq ? -1 : x->seq > y->seq;
}

static int
ss_cache_identity (struct ss_volume *v, const ss_byte *h)
{
	static const ss_byte order[] = { 3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15 };
	unsigned i;
	for (i = 0; i < 16; ++i)
		if (h[8 + i] != v->guid[order[i]])
			return 0;
	return ss_le32 (h + 24) == 1;
}

static int
ss_zero (const ss_byte *p, unsigned n)
{
	while (n--)
		if (*p++)
			return 0;
	return 1;
}

static int
ss_cache (struct ss_volume *v)
{
	struct ss_updates *u = v->updates;
	struct ss_volume *a = v->aux;
	ss_byte h[96], *buf = NULL, *best = NULL;
	ss_u64 log, map, seq = 0, log_len, map_len, data_len;
	unsigned page, pages, size, copies, lines, i, used = 0;
	struct ss_page *slots = NULL, **live = NULL;
	int ok = 0;
	if (!ss_base_read (a, 0, sizeof (h), h) || grub_memcmp (h, "SPCACHE", 8) ||
		!ss_cache_identity (v, h) || ss_le32 (h + 28) != sizeof (h))
		goto fail;
	log = ss_le64 (h + 48);
	page = ss_le32 (h + 56);
	pages = ss_le32 (h + 60);
	map = ss_le64 (h + 64);
	size = ss_le32 (h + 72);
	copies = ss_le32 (h + 76);
	u->data = ss_le64 (h + 80);
	u->width = ss_le32 (h + 88);
	lines = ss_le32 (h + 92);
	log_len = (ss_u64) page * pages;
	map_len = (ss_u64) size * copies;
	data_len = (ss_u64) lines * u->width;
	if (page < 56 || page > SS_MAX_IO || pages > (1U << 20) ||
		size < 80 || size > SS_MAX_MAP || !copies || copies > 8 ||
		u->width != v->stripe * v->data_cols || !lines || lines > (1U << 20) ||
		(ss_u64) lines * ((u->width / 512 + 7) / 8) > SS_MAX_MAP ||
		!ss_fits (log, log_len, a->size) || !ss_fits (map, map_len, a->size) ||
		!ss_fits (u->data, data_len, a->size) || log < sizeof (h) || map < sizeof (h) ||
		u->data < sizeof (h) || (log < map + map_len && map < log + log_len) ||
		(log < u->data + data_len && u->data < log + log_len) ||
		(map < u->data + data_len && u->data < map + map_len))
		goto fail;

	buf = grub_malloc (grub_max (page, size));
	slots = grub_calloc (pages + 1, sizeof (*slots));
	live = grub_calloc (pages + 1, sizeof (*live));
	u->lines = grub_calloc (lines, sizeof (*u->lines));
	if (!buf || !slots || !live || !u->lines)
		goto fail;
	u->count = lines;
	for (i = 0; i < copies; ++i)
	{
		ss_u64 generation;
		if (!ss_base_read (a, map + (ss_u64) i * size, size, buf))
			goto fail;
		if (ss_zero (buf, size))
			continue;
		if (grub_memcmp (buf, "SPCHECK", 8) || !ss_cache_identity (v, buf))
			goto fail;
		generation = ss_le64 (buf + 40);
		if (best && seq == generation && grub_memcmp (best, buf, size))
			goto fail;
		if (!best || generation > seq)
		{
			if (!best)
				best = grub_malloc (size);
			if (!best)
				goto fail;
			grub_memcpy (best, buf, size);
			seq = generation;
		}
	}
	if (best)
	{
		ss_u64 begin = ss_le64 (best + 64);
		unsigned len = ss_le32 (best + 72);
		if (!ss_fits (begin, len, size) || (len && begin < 80) ||
			!ss_entries (v, best + begin, len, ss_le32 (best + 76)))
			goto fail;
	}
	for (i = 0; i < pages; ++i)
	{
		ss_u64 pos = log + (ss_u64) i * page, generation;
		unsigned type;
		if (!ss_base_read (a, pos, best ? 56 : page, buf))
			goto fail;
		if (ss_zero (buf, best ? 56 : page))
			continue;
		if (grub_memcmp (buf, "SPSLOT\0", 8) || !ss_cache_identity (v, buf) ||
			ss_le32 (buf + 28) != page)
			goto fail;
		generation = ss_le64 (buf + 40);
		type = ss_le32 (buf + 32);
		if (best && generation <= seq)
			continue;
		if (type > 1 || (!best && (i != used || generation != i + 1)))
			goto fail;
		slots[i].pos = pos;
		slots[i].seq = generation;
		live[used++] = slots + i;
	}
	if (!best && !used)
		goto fail;
	ss_sort (live, used, ss_page_order);
	for (i = 0; i < used; ++i)
	{
		if ((i && live[i]->seq == live[i - 1]->seq) ||
			!ss_base_read (a, live[i]->pos, page, buf) ||
			ss_le64 (buf + 40) != live[i]->seq ||
			!ss_checksum (buf, page, 36, ss_le32 (buf + 36)))
			goto fail;
		if (!ss_le32 (buf + 32) && !ss_entries (v, buf + 56, page - 56, ss_le64 (buf + 48)))
			goto fail;
	}
	ok = 1;
fail:
	grub_free (slots);
	grub_free (live);
	grub_free (buf);
	grub_free (best);
	return ok;
}

/* The journal can replace part of an earlier write. Store a bounded sparse
   image of the live bytes, with a presence bit per byte. */
static int
ss_patch_write (struct ss_updates *u, ss_u64 off, const ss_byte *data, unsigned len)
{
	while (len)
	{
		ss_u64 block = off / SS_LOG_BLOCK;
		unsigned pos = (unsigned) (off % SS_LOG_BLOCK);
		unsigned n = grub_min (len, SS_LOG_BLOCK - pos);
		struct ss_patch **it = u->patch + ss_hash (block);
		while (*it && (*it)->block != block)
			it = &(*it)->next;
		if (!*it)
		{
			if (u->blocks >= SS_MAX_MAP / SS_LOG_BLOCK)
				return 0;
			*it = grub_zalloc (sizeof (**it));
			if (!*it)
				return 0;
			(*it)->block = block;
			++u->blocks;
		}
		ss_mark ((*it)->mask, pos, n);
		grub_memcpy ((*it)->bytes + pos, data, n);
		off += n;
		data += n;
		len -= n;
	}
	return 1;
}

static int
ss_log_header (const ss_byte *h, unsigned type, unsigned limit)
{
	unsigned count = ss_le32 (h + 48);
	return !grub_memcmp (h, "SPACELOG", 8) && ss_le32 (h + 8) == 1 &&
		ss_le32 (h + 12) == 512 && count && count <= limit &&
		ss_le32 (h + 56) == type && ss_le32 (h + 60) == 96 &&
		ss_le32 (h + 64) == ((96 + 2 * count + 7) & ~7U);
}

static int
ss_log_write (struct ss_volume *v, const ss_byte *entry, ss_u64 lsn, unsigned bytes)
{
	unsigned hdr = ss_le32 (entry + 64);
	const ss_byte *rec;
	unsigned kind, source, len, col, j;
	ss_u64 offset, group, row, dest;
	if (!ss_fits (hdr, 80, bytes))
		return 0;
	rec = entry + hdr;
	if (ss_le64 (rec) != lsn)
		return 0;
	kind = ss_le32 (rec + 48);
	if (kind == 3 || kind == 0x105)
		return 1;
	if (kind != 6)
		return 0;
	source = ss_le32 (rec + 52);
	len = ss_le32 (rec + 56);
	col = ss_le32 (rec + 60);
	offset = ss_le64 (rec + 64);
	group = ss_le64 (rec + 72);
	if (!len || source < hdr + 80 || !ss_fits (source, len, bytes) ||
		col >= v->columns || offset >= v->extent || len > v->stripe - offset % v->stripe ||
		group >= v->size || group % v->span)
		return 0;
	row = offset / v->stripe;
	j = (unsigned) ((col + v->columns - row * v->data_cols % v->columns) % v->columns);
	dest = group + (row * v->data_cols + j) * v->stripe + offset % v->stripe;
	return j < v->data_cols && ss_fits (dest, len, v->size) &&
		ss_patch_write (v->updates, dest, entry + source, len);
}

static int
ss_journal (struct ss_volume *v)
{
	struct ss_volume *a = v->aux;
	ss_byte first[512], last[512], *entry = NULL;
	const ss_byte *control = first;
	ss_u64 tail, lsn, end;
	int ok = 0;
	if (!ss_base_read (a, 0, 512, first) || !ss_log_header (first, 2, 8))
		goto fail;
	tail = ss_le64 (first + 176);
	if (tail < 8 || tail > a->size / 512 - 8 || a->size < 8192 ||
		!ss_base_read (a, tail * 512, 512, last) || !ss_log_header (last, 2, 8) ||
		!ss_equal (first + 16, last + 16))
		goto fail;
	if (ss_le64 (last + 160) > ss_le64 (first + 160))
		control = last;
	else if (ss_le64 (last + 160) == ss_le64 (first + 160) &&
		grub_memcmp (first + 184, last + 184, 16))
		goto fail;
	lsn = ss_le64 (control + 184);
	end = ss_le64 (control + 192);
	if (lsn > end || (lsn >> 32) != (end >> 32) ||
		(lsn != end && ((ss_u32) lsn < 8 || (ss_u32) end > tail)))
		goto fail;
	if (lsn != end)
	{
		entry = grub_malloc (4U << 20);
		if (!entry)
			goto fail;
	}
	while (lsn < end)
	{
		ss_u64 pos = (ss_u64) (ss_u32) lsn * 512;
		unsigned count, i;
		if (!ss_base_read (a, pos, 512, entry) || !ss_log_header (entry, 3, 8192) ||
			!ss_equal (first + 16, entry + 16) || ss_le64 (entry + 40) != lsn)
			goto fail;
		count = ss_le32 (entry + 48);
		if (count > end - lsn ||
			!ss_base_read (a, pos + 512, (count - 1) * 512, entry + 512))
			goto fail;
		/* Tail storage itself can straddle an earlier sector stamp. */
		for (i = 0; i < count; ++i)
			grub_memcpy (entry + 512 * i + 510, entry + 96 + 2 * i, 2);
		if (!ss_log_write (v, entry, lsn, count * 512))
			goto fail;
		lsn += count;
	}
	ok = 1;

fail:
	grub_free (entry);
	return ok;
}

int
ss_overlay (struct ss_volume *v, ss_u64 off, grub_size_t len, ss_byte *out)
{
	struct ss_updates *u = v->updates;
	while (len)
	{
		unsigned width = u->width ? u->width : SS_LOG_BLOCK;
		unsigned pos = (unsigned) (off % width);
		unsigned n = (unsigned) grub_min (len, width - pos);
		if (u->width)
		{
			struct ss_line *line = *ss_line_at (u, off - pos);
			if (line)
			{
				ss_u64 source = u->data + (ss_u64) (line - u->lines) * width;
				unsigned i = pos / 512;
				while (i < (pos + n) / 512)
				{
					unsigned first = i;
					if (!ss_bit (line->valid, i))
					{
						++i;
						continue;
					}
					while (i < (pos + n) / 512 && ss_bit (line->valid, i))
						++i;
					if (!ss_base_read (v->aux, source + first * 512,
						(i - first) * 512, out + (first * 512 - pos)))
						return 0;
				}
			}
		}
		else
		{
			ss_u64 block = off / SS_LOG_BLOCK;
			struct ss_patch *patch = u->patch[ss_hash (block)];
			unsigned i;
			while (patch && patch->block != block)
				patch = patch->next;
			if (patch)
				for (i = 0; i < n; ++i)
					if (ss_bit (patch->mask, pos + i))
						out[i] = patch->bytes[pos + i];
		}
		off += n;
		out += n;
		len -= n;
	}
	return 1;
}

static int
ss_clean (struct ss_volume *v, ss_u64 pos)
{
	ss_byte header[24];
	return ss_base_read (v, pos, sizeof (header), header) &&
		!grub_memcmp (header, "SPACEDRT", 8) && !ss_le32 (header + 16) &&
		ss_checksum (header, sizeof (header), 20, ss_le32 (header + 20));
}

int
ss_prepare (struct ss_volume *v)
{
	struct ss_pool *p = v->pool;
	struct ss_volume *a = NULL;
	unsigned i;
	if (!ss_check_map (v))
		return 0;
	if (v->layout == SS_SIMPLE)
		return 1;
	for (i = 0; i < p->volumes; ++i)
	{
		struct ss_volume *child = p->volume + i;
		if (child->parent != v->id)
			continue;
		if (child->kind == SS_LOG ||
			child->kind == (v->layout == SS_MIRROR ? SS_DIRTY : SS_CACHE))
		{
			if (a)
				return ss_bad ("ambiguous auxiliary space");
			a = child;
		}
	}
	if (!a || a->layout == SS_PARITY)
		return ss_bad ("missing or unsupported auxiliary space");
	if (!ss_check_map (a))
		return 0;
	v->aux = a;
	if (v->layout == SS_MIRROR)
	{
		if (a->size < 16384 || !ss_clean (a, 0) || !ss_clean (a, a->size - 8192))
			return ss_bad ("dirty or invalid mirror region table");
		return 1;
	}
	v->updates = grub_zalloc (sizeof (*v->updates));
	if (!v->updates)
		return 0;
	if (a->kind == SS_CACHE ? ss_cache (v) : ss_journal (v))
		return 1;
	if (!grub_errno)
		ss_bad ("invalid or unsupported parity updates");
	return 0;
}
