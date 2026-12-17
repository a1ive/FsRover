/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Private interfaces for the read-only Storage Spaces disk provider. */
#ifndef ROVER_SPACES_H
#define ROVER_SPACES_H

#include <grub/disk.h>
#include <grub/dl.h>
#include <grub/mm.h>
#include <grub/misc.h>

typedef grub_uint8_t ss_byte;
typedef grub_uint32_t ss_u32;
typedef grub_uint64_t ss_u64;

#define SS_UNIT (1ULL << 28)
#define SS_DATA (2 * SS_UNIT)
#define SS_STORE (4U << 20)
#define SS_MEMBERS 256
#define SS_MAX_COLUMNS 64
#define SS_MAX_IO (1U << 20)
#define SS_PREFIX "spaces/"

enum ss_kind
{
	SS_STORES = 1, SS_USER = 2, SS_LOG = 3, SS_DIRTY = 6,
	SS_INTERNAL = 10, SS_CACHE = 11
};

enum ss_layout { SS_SIMPLE = 1, SS_MIRROR, SS_PARITY };

struct ss_member
{
	grub_disk_t disk;
	ss_u64 base, length;
	ss_byte guid[16];
	int has_db, current;
};

struct ss_extent
{
	struct ss_volume *volume;
	struct ss_drive *drive;
	ss_u64 group, offset, copy;
	unsigned col;
	int stale;
};

struct ss_drive
{
	ss_u64 id, length;
	struct ss_member *member;
	ss_byte guid[16];
};

struct ss_volume
{
	struct ss_pool *pool;
	char name[sizeof (SS_PREFIX) + 73];
	ss_byte guid[16];
	ss_u64 id, parent, index, size, extent, span;
	unsigned kind, layout, copies, columns, data_cols, stripe;
	int thin;
	unsigned long serial;
	struct ss_extent **map;
	unsigned count;
	struct ss_volume *aux;
	struct ss_updates *updates;
	ss_byte *row;
	ss_u64 row_start;
};

struct ss_pool
{
	struct ss_pool *next;
	ss_byte guid[16];
	unsigned refs, members, drives, volumes, version, sector_bits;
	int invalid;
	struct ss_member member[SS_MEMBERS];
	struct ss_drive *drive;
	struct ss_volume *volume, *stores;
	struct ss_extent **map, *extents;
};

static inline ss_u32
ss_le16 (const ss_byte *p)
{
	return grub_le_to_cpu16 (grub_get_unaligned16 (p));
}

static inline ss_u32
ss_le32 (const ss_byte *p)
{
	return grub_le_to_cpu32 (grub_get_unaligned32 (p));
}

static inline ss_u64
ss_le64 (const ss_byte *p)
{
	return grub_le_to_cpu64 (grub_get_unaligned64 (p));
}

static inline ss_u32
ss_be16 (const ss_byte *p)
{
	return grub_be_to_cpu16 (grub_get_unaligned16 (p));
}

static inline ss_u32
ss_be32 (const ss_byte *p)
{
	return grub_be_to_cpu32 (grub_get_unaligned32 (p));
}

static inline ss_u64
ss_be64 (const ss_byte *p)
{
	return grub_be_to_cpu64 (grub_get_unaligned64 (p));
}

static inline int
ss_fits (ss_u64 off, ss_u64 length, ss_u64 size)
{
	return off <= size && length <= size - off;
}

static inline int
ss_equal (const ss_byte *a, const ss_byte *b)
{
	return !grub_memcmp (a, b, 16);
}

static inline int
ss_empty (const ss_byte *guid)
{
	static const ss_byte zero[16] = { 0 };
	return ss_equal (guid, zero);
}

static inline int
ss_member_read (struct ss_member *m, ss_u64 off, grub_size_t size, void *buf)
{
	if (!ss_fits (off, size, m->length))
		return 0;
	off += m->base;
	return !grub_disk_read (m->disk, off >> 9, off & 511, size, buf);
}

static inline int
ss_bad (const char *reason)
{
	grub_error (GRUB_ERR_BAD_DEVICE, "Storage Spaces: %s", reason);
	return 0;
}

ss_u32 ss_crc (const void *data, grub_size_t size);
int ss_checksum (ss_byte *data, grub_size_t size, unsigned at, ss_u32 expected);
typedef int (*ss_order) (const void *, const void *);
void ss_sort (void *base, unsigned n, ss_order order);
int ss_assemble (struct ss_pool *pool);
int ss_check_map (struct ss_volume *vol);
struct ss_extent **ss_lookup (struct ss_volume *vol, ss_u64 group, unsigned col);
int ss_base_read (struct ss_volume *vol, ss_u64 off, grub_size_t len, ss_byte *out);
int ss_prepare (struct ss_volume *vol);
int ss_overlay (struct ss_volume *vol, ss_u64 off, grub_size_t len, ss_byte *out);
void ss_free_updates (struct ss_updates *updates);

#endif
