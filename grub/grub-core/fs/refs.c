/*
 *  Rover -- Filesystem browser for Windows
 *  Copyright (C) 2026  A1ive
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

/*
 * ReFS (Resilient File System) 1.x / 3.x read-only driver.
 *
 * Limitations: no EFS decryption, alternate data streams, snapshots,
 * reparse point targets or nonempty short-form file records.
 */

#include <grub/types.h>
#include <grub/err.h>
#include <grub/fs.h>
#include <grub/mm.h>
#include <grub/safemath.h>
#include <grub/disk.h>
#include <grub/partition.h>
#include <grub/file.h>
#include <grub/filemap.h>
#include <grub/misc.h>
#include <grub/charset.h>
#include <grub/fshelp.h>
#include <grub/dl.h>
#include <grub/lib/crc.h>
#include <lz4.h>
#include <zstd.h>

GRUB_MOD_LICENSE("GPLv2+");

/* well-known object ids */
#define REFS_OID_OBJECT_TABLE	0x2ULL
#define REFS_OID_OBJECT_COPY	0x4ULL
#define REFS_OID_CONTAINERS	0xBULL
#define REFS_OID_CONTAINERS_COPY	0xCULL
#define REFS_OID_CONTAINER_INDEX	0xEULL
#define REFS_OID_VOLUME_INFO	0x500ULL
#define REFS_OID_ROOT_DIR	0x600ULL

#define REFS_SCHEMA_OBJECT	0xE030
#define REFS_SCHEMA_CONTAINERS	0xE0C0
#define REFS_SCHEMA_CONTAINER_INDEX	0xE100

/* container compression policy formats */
#define REFS_COMPRESSION_LZ4	1
#define REFS_COMPRESSION_ZSTD	2
#define REFS_COMPRESSION_LZ4QAT	3

/* per-container index row and compression-header flags */
#define REFS_CONTAINER_INDEX_COMPRESSION	7
#define REFS_CONTAINER_INDEX_COMPACT_MAP	3
#define REFS_COMPRESSION_SHORT	0x1
#define REFS_COMPRESSION_CHECKSUMS	0x2

/* directory tree key types */
#define REFS_KEY_DIRENT		0x0030
#define REFS_KEY_HARDLINK	0x0040
#define REFS_KEY_LABEL		0x0510

#define REFS_DIRENT_LONG	0x0001
#define REFS_DIRENT_SHORT	0x0002

/* attribute type (in attribute keys) */
#define REFS_ATTR_DATA		0x0080
#define REFS_ATTR_LOGGED	0x0100
#define REFS_FLAG_ENCRYPTED	0x00004000UL
#define REFS_SUMMARY_ENCRYPTED	0x40000000UL
#define REFS_EXTENT_ENCRYPTED	0x0800

/* file flags */
#define REFS_FLAG_DIRECTORY	0x10000000UL
#define REFS_FLAG_REPARSE	0x00000400UL
#define REFS_FLAG_SPARSE	0x00000200UL

/* reparse tags that carry a filesystem link target */
#define REFS_REPARSE_MOUNT_POINT	0xA0000003UL
#define REFS_REPARSE_SYMLINK	0xA000000CUL
#define REFS_REPARSE_LX_SYMLINK	0xA000001DUL

#define REFS_SUPERBLOCK_BLOCK	30

/* v3 metadata block header */
#define REFS_NODE_HEADER_SIZE	0x50
#define REFS_NODE_SELF_BLOCKS	0x20	/* le64[4] */
#define REFS_NODE_OBJECT_ID	0x48

/* v1 metadata block header: block number, then the object id */
#define REFS_V1_NODE_HEADER_SIZE	0x30
#define REFS_V1_NODE_OBJECT_ID		0x18

/* v1 addresses metadata and file data in fixed 16 KiB blocks */
#define REFS_V1_BLOCK_SHIFT	14

/* seconds between 1601-01-01 (FILETIME epoch) and 1970-01-01 */
#define REFS_EPOCH_BIAS		11644473600ULL

/* guards against reference loops / absurd allocations */
#define REFS_MAX_WALK_NODES	(1UL << 20)
#define REFS_MAX_EXTENTS	(1UL << 22)

static grub_uint16_t
refs_get16(const grub_uint8_t *p)
{
	return grub_le_to_cpu16(grub_get_unaligned16(p));
}

static grub_uint32_t
refs_get32(const grub_uint8_t *p)
{
	return grub_le_to_cpu32(grub_get_unaligned32(p));
}

static grub_uint64_t
refs_get64(const grub_uint8_t *p)
{
	return grub_le_to_cpu64(grub_get_unaligned64(p));
}

/* Keep the digest with the page address across searches and queued walks. */
struct grub_refs_ref
{
	grub_uint64_t block[4];
	grub_uint64_t digest;
	grub_uint8_t type;
};

#define REFS_MAX_RANGES 4
struct grub_refs_backing
{
	grub_uint64_t start;
	grub_uint64_t count;
};

struct grub_refs_compact
{
	grub_uint32_t format, unit, units_per_header, checksum, ranges;
	struct grub_refs_backing part[REFS_MAX_RANGES];
};
struct grub_refs_map_entry
{
	grub_uint64_t id;
	grub_uint64_t start;
	grub_uint64_t count;
	struct grub_refs_compact *compact;
	grub_uint8_t *compact_bitmap;
	grub_uint16_t *compact_rank;
};

struct grub_refs_compression_range
{
	grub_uint64_t container_id;
	grub_uint64_t plain_start;
	grub_uint64_t plain_size;
	grub_uint64_t stored_start;
	grub_uint64_t stored_size;
	grub_uint32_t flags;
	grub_uint32_t unit_count;
	grub_uint32_t *ends;
	grub_uint64_t *checksums;
};

struct grub_refs_data
{
	grub_disk_t disk;
	grub_uint8_t version_major;
	grub_uint8_t version_minor;
	grub_uint8_t v1;		/* 1.x on-disk layout */
	grub_uint32_t header_size;	/* metadata block header */
	grub_uint32_t table_min;	/* minimum node allocation entry */
	grub_uint16_t extent_size;	/* minimum extent value */
	grub_uint32_t cluster_size;	/* allocation unit (v1: 16 KiB) */
	int cluster_shift;
	grub_uint32_t block_size;	/* metadata node size */
	grub_uint32_t chunk_count;	/* clusters per node (1..4) */
	grub_uint64_t serial;
	/* container mapping (from the 0xB tree) */
	grub_uint64_t linear_limit;	/* blocks below this are identity */
	int bpc_shift;			/* log2(blocks per container chunk) */
	grub_uint64_t bpc_mask;
	struct grub_refs_map_entry *map;
	grub_uint32_t map_len;
	grub_uint32_t map_cap;
	int map_sorted;
	grub_uint32_t max_unit;
	grub_uint16_t checksum_type;
	grub_uint64_t volume_blocks;
	struct grub_refs_compression_range *compression;
	grub_uint32_t compression_len;
	grub_uint32_t compression_cap;
	grub_uint8_t *compressed_buf;
	grub_uint8_t *plain_buf;
	grub_uint32_t cache_range;
	grub_uint32_t cache_unit;
	int cache_valid;
	struct grub_refs_ref obj_table, obj_backup;
	grub_uint8_t *upcase;	/* verified UTF-16LE mapping, loaded on demand */
};

/* fshelp node types */
enum
{
	REFS_NODE_DIR,
	REFS_NODE_REG,		/* long entry; record[] holds the value */
	REFS_NODE_HARDLINK,	/* short entry pointing at a 0x40 record */
	REFS_NODE_SHORT		/* short-form file without a record */
};

struct grub_fshelp_node
{
	struct grub_refs_data *data;
	grub_uint8_t type;
	grub_uint8_t reparse;
	grub_uint8_t sparse;
	grub_uint8_t encrypted;
	grub_uint64_t oid;	/* DIR: directory object id;
				   HARDLINK: parent directory object id */
	grub_uint64_t hardlink_id;
	grub_uint64_t size;
	grub_int64_t mtime;	/* unix time */
	grub_uint32_t record_size;
	grub_uint8_t record[];	/* REFS_NODE_REG: dirent value copy */
};

struct grub_refs_extent
{
	grub_uint64_t vcn;	/* first file cluster */
	grub_uint64_t count;	/* cluster count */
	grub_uint64_t block;	/* first virtual disk cluster */
	grub_uint8_t *digests;
	unsigned zero_flags;	/* 0 for data, otherwise a logical zero range */
	grub_uint32_t layer;	/* distance from the live layer */
};

/* an open file: resident data or collected extents */
struct grub_refs_stream
{
	struct grub_refs_data *data;
	struct grub_fshelp_node *node;
	grub_uint8_t *hl_record;	/* resolved hard link record */
	grub_uint32_t hl_record_size;
	grub_uint8_t *verify_buf;
	int integrity_v1;
	grub_uint64_t valid_size;	/* initialized prefix in bytes */
	int is_resident;
	grub_uint8_t *resident;	/* owned attribute, including its header */
	struct grub_refs_extent *ext;
	grub_uint32_t ext_len;
	grub_uint32_t ext_cap;
	grub_uint32_t hint;		/* last extent hit (read locality) */
	grub_uint64_t hole_start;
	grub_uint64_t hole_end;
};

static grub_int64_t
grub_refs_filetime_to_unix(grub_uint64_t ft)
{
	return (grub_int64_t) grub_divmod64(ft, 10000000, 0) - (grub_int64_t) REFS_EPOCH_BIAS;
}

/* convert an UTF-16LE name (LEN 16-bit units, not NUL-terminated) to
   a freshly allocated UTF-8 string */
static char *
grub_refs_get_utf8(const grub_uint8_t *in, grub_size_t len)
{
	grub_uint8_t *buf;
	grub_uint16_t *tmp;
	grub_size_t i;

	buf = grub_calloc(len + 1, GRUB_MAX_UTF8_PER_UTF16);
	tmp = grub_calloc(len + 1, sizeof(tmp[0]));
	if (!buf || !tmp)
		goto fail;
	for (i = 0; i < len; i++)
		tmp[i] = grub_le_to_cpu16(grub_get_unaligned16(in + 2 * i));
	*grub_utf16_to_utf8(buf, tmp, len) = '\0';
	grub_free(tmp);
	return (char *) buf;

fail:
	grub_free(buf);
	grub_free(tmp);
	return NULL;
}

/* CRC-64/NVME, reflected. Rover serializes driver calls. */
static grub_uint64_t
grub_refs_checksum(unsigned type, const grub_uint8_t *bytes, grub_uint32_t len)
{
	static grub_uint64_t table[256];
	grub_uint64_t crc = ~(grub_uint64_t) 0;
	unsigned i, j;

	if (type == 1)
		return grub_getcrc32c(0, bytes, (int) len);
	if (!table[1])
		for (i = 0; i < 256; i++)
		{
			grub_uint64_t v = i;
			for (j = 0; j < 8; j++)
				v = (v >> 1) ^ ((v & 1) ? 0x9A6C9329AC4BC9B5ULL : 0);
			table[i] = v;
		}
	while (len--)
		crc = (crc >> 8) ^ table[(crc ^ *bytes++) & 255];
	return ~crc;
}

static int
grub_refs_boot_valid(const grub_uint8_t *bs)
{
	grub_uint16_t sum = 0;
	unsigned i, len = refs_get16(bs + 0x14);

	if (len < 0x58 || len > 512)
		return 0;
	for (i = 3; i < len; i++)
		if (i != 0x16 && i != 0x17)
			sum = (grub_uint16_t) (((sum >> 1) | (sum << 15)) + bs[i]);
	return sum == refs_get16(bs + 0x16);
}

/* Virtual lookups use the complete, sorted container table. */
static struct grub_refs_map_entry *
grub_refs_find_map(struct grub_refs_data *data, grub_uint64_t id)
{
	grub_uint32_t lo = 0, hi = data->map_len;

	if (!data->map_sorted)
	{
		for (lo = 0; lo < hi; lo++)
			if (data->map[lo].id == id)
				return &data->map[lo];
		return NULL;
	}
	while (lo < hi)
	{
		grub_uint32_t mid = lo + (hi - lo) / 2;
		if (data->map[mid].id < id)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo < data->map_len && data->map[lo].id == id ? &data->map[lo] : NULL;
}

/* Typed, nonrecursive heapsorts require no host runtime or scratch allocation. */
static int
grub_refs_compression_compare(const struct grub_refs_compression_range *x,
	const struct grub_refs_compression_range *y)
{
	if (x->container_id != y->container_id)
		return x->container_id < y->container_id ? -1 : 1;
	return x->plain_start < y->plain_start ? -1 : x->plain_start > y->plain_start;
}

static void
grub_refs_sort_map (struct grub_refs_map_entry *ext, grub_size_t count)
{
	grub_size_t start = count / 2;
	grub_size_t end = count;

	while (end > 1)
	{
		grub_size_t root;
		struct grub_refs_map_entry value;

		if (start)
			start--;
		else
		{
			end--;
			value = ext[end];
			ext[end] = ext[0];
			ext[0] = value;
		}
		root = start;
		value = ext[root];
		while (root < end / 2)
		{
			grub_size_t child = root * 2 + 1;

			if (child + 1 < end && ext[child].id < ext[child + 1].id)
				child++;
			if (value.id >= ext[child].id)
				break;
			ext[root] = ext[child];
			root = child;
		}
		ext[root] = value;
	}
}

static void
grub_refs_sort_compression (struct grub_refs_compression_range *ext, grub_size_t count)
{
	grub_size_t start = count / 2;
	grub_size_t end = count;

	while (end > 1)
	{
		grub_size_t root;
		struct grub_refs_compression_range value;

		if (start)
			start--;
		else
		{
			end--;
			value = ext[end];
			ext[end] = ext[0];
			ext[0] = value;
		}
		root = start;
		value = ext[root];
		while (root < end / 2)
		{
			grub_size_t child = root * 2 + 1;

			if (child + 1 < end && grub_refs_compression_compare(&ext[child], &ext[child + 1]) < 0)
				child++;
			if (grub_refs_compression_compare(&value, &ext[child]) >= 0)
				break;
			ext[root] = ext[child];
			root = child;
		}
		ext[root] = value;
	}
}

/* Each container occupies the first half of a 2N virtual slot.
   Only v1 and the v3 container table use physical addresses directly. */
static int
grub_refs_lookup_map(struct grub_refs_data *data, grub_uint64_t block,
	struct grub_refs_map_entry **entry, grub_uint64_t *physical)
{
	grub_uint64_t off = block & data->bpc_mask;

	*entry = NULL;
	if (block < data->linear_limit)
	{
		*physical = block;
		return 1;
	}
	if (data->linear_limit || (block & (data->bpc_mask + 1)))
		return 0;
	*entry = grub_refs_find_map(data, block >> (data->bpc_shift + 1));
	if (!*entry)
		return 0;
	if ((*entry)->compact)
	{
		*physical = off;	/* no direct mapping */
		return 1;
	}
	if (off >= (*entry)->count)
		return 0;
	*physical = (*entry)->start + off;
	return 1;
}

static int
grub_refs_valid_run(struct grub_refs_data *data, grub_uint64_t block, grub_uint64_t count)
{
	struct grub_refs_map_entry *entry;
	grub_uint64_t physical, left;

	if (!block || !grub_refs_lookup_map(data, block, &entry, &physical))
		return 0;
	if (!entry)
		return count <= data->linear_limit - block;
	left = entry->compact ? data->bpc_mask + 1 : entry->count;
	return count <= left - (block & data->bpc_mask);
}

static grub_uint8_t grub_refs_popcount8(grub_uint8_t value);

static struct grub_refs_compression_range *
grub_refs_find_compression(struct grub_refs_data *data,
	grub_uint64_t container_id, grub_uint64_t offset,
	grub_uint32_t *range_index)
{
	grub_uint32_t lo = 0, hi = data->compression_len;

	while (lo < hi)
	{
		grub_uint32_t mid = lo + (hi - lo) / 2;
		struct grub_refs_compression_range *range = &data->compression[mid];
		if (range->container_id < container_id
			|| (range->container_id == container_id && range->plain_start <= offset))
			lo = mid + 1;
		else
			hi = mid;
	}
	if (lo)
	{
		struct grub_refs_compression_range *range = &data->compression[lo - 1];
		if (range->container_id == container_id && offset >= range->plain_start
			&& offset - range->plain_start < range->plain_size)
		{
			*range_index = lo - 1;
			return range;
		}
	}
	return NULL;
}

static int
grub_refs_container_is_compressed(struct grub_refs_data *data,
	grub_uint64_t container_id)
{
	grub_uint32_t lo = 0, hi = data->compression_len;

	while (lo < hi)
	{
		grub_uint32_t mid = lo + (hi - lo) / 2;
		if (data->compression[mid].container_id < container_id)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo < data->compression_len && data->compression[lo].container_id == container_id;
}

/* A stored byte stream is the concatenation of the compacted ranges.
   Their starts have already been translated to physical clusters. */
static int
grub_refs_backing_piece(struct grub_refs_data *data, const struct grub_refs_compact *compact,
	grub_uint64_t byte, grub_uint64_t *physical, grub_uint64_t *length)
{
	grub_uint32_t i;

	for (i = 0; i < compact->ranges; i++)
	{
		grub_uint64_t size = compact->part[i].count << data->cluster_shift;
		if (byte < size)
		{
			*physical = (compact->part[i].start << data->cluster_shift) + byte;
			*length = grub_min(*length, size - byte);
			return 1;
		}
		byte -= size;
	}
	return 0;
}

static grub_err_t
grub_refs_load_compression_unit(struct grub_refs_data *data,
	struct grub_refs_map_entry *entry,
	struct grub_refs_compression_range *range,
	grub_uint32_t range_index, grub_uint32_t unit)
{
	grub_uint32_t stored_start = unit ? range->ends[unit - 1] : (grub_uint32_t) range->stored_start;
	grub_uint32_t stored_end = range->ends[unit];
	grub_uint32_t stored_size = stored_end - stored_start;
	grub_uint64_t plain_done = (grub_uint64_t) unit * entry->compact->unit;
	grub_uint32_t plain_size;
	size_t got;

	/* plain_buf/compressed_buf get overwritten below: drop the cached
	   unit first so a failed load cannot be served from a clobbered
	   buffer later */
	data->cache_valid = 0;

	if (range->plain_size - plain_done < entry->compact->unit)
		plain_size = (grub_uint32_t) (range->plain_size - plain_done);
	else
		plain_size = entry->compact->unit;
	if (!stored_size || stored_size > entry->compact->unit)
		return grub_error(GRUB_ERR_BAD_COMPRESSED_DATA, "refs: invalid compressed unit size");
	while (stored_start < stored_end)
	{
		grub_uint64_t physical, n = stored_end - stored_start;

		if (!grub_refs_backing_piece(data, entry->compact, stored_start, &physical, &n))
			return grub_error(GRUB_ERR_BAD_FS, "refs: incomplete compressed backing");
		if (grub_disk_read(data->disk, 0, physical, (grub_size_t) n,
			data->compressed_buf + (stored_size - (stored_end - stored_start))))
			return grub_errno;
		stored_start += (grub_uint32_t) n;
	}
	if ((range->flags & REFS_COMPRESSION_CHECKSUMS)
		&& grub_refs_checksum(entry->compact->checksum, data->compressed_buf, stored_size) != range->checksums[unit])
		return grub_error(GRUB_ERR_BAD_COMPRESSED_DATA, "refs: compressed unit checksum mismatch");

	if (stored_size == plain_size)
	{
		grub_memcpy(data->plain_buf, data->compressed_buf, plain_size);
	}
	else if (entry->compact->format == REFS_COMPRESSION_LZ4
		|| entry->compact->format == REFS_COMPRESSION_LZ4QAT)
	{
		if (LZ4_decompress_safe((const char *) data->compressed_buf,
			(char *) data->plain_buf, (int) stored_size,
			(int) plain_size) != (int) plain_size)
			return grub_error(GRUB_ERR_BAD_COMPRESSED_DATA, "refs: invalid LZ4 compressed unit");
	}
	else if (entry->compact->format == REFS_COMPRESSION_ZSTD)
	{
		got = ZSTD_decompress(data->plain_buf, plain_size, data->compressed_buf, stored_size);
		if (got != plain_size)
			return grub_error(GRUB_ERR_BAD_COMPRESSED_DATA, "refs: invalid ZSTD compressed unit");
	}
	else
		return grub_error(GRUB_ERR_NOT_IMPLEMENTED_YET, "refs: unsupported compression format %u", entry->compact->format);

	data->cache_range = range_index;
	data->cache_unit = unit;
	data->cache_valid = 1;
	return GRUB_ERR_NONE;
}

/*
 * Read file data starting at virtual cluster BLOCK + OFFSET bytes.
 * READ_HOOK is installed on the disk only around raw data reads; data
 * served from a compressed container has no sector mapping, so it
 * feeds only the progress hook.  Block maps use grub_refs_file_map().
 */
static grub_err_t
grub_refs_read_data(struct grub_refs_data *data, grub_uint64_t block,
	grub_uint64_t offset, grub_size_t len, char *buf,
	grub_disk_read_hook_t read_hook, void *read_hook_data)
{
	while (len)
	{
		struct grub_refs_map_entry *entry;
		struct grub_refs_compression_range *range;
		grub_uint64_t physical;
		grub_uint64_t container_offset;
		grub_uint64_t compacted_offset;
		grub_uint64_t container_left;
		grub_uint32_t range_index = 0;
		grub_size_t step;

		block += offset >> data->cluster_shift;
		offset &= data->cluster_size - 1;
		if (!grub_refs_lookup_map(data, block, &entry, &physical))
			return grub_error(GRUB_ERR_BAD_FS, "refs: unmapped file extent");
		container_offset = ((block & data->bpc_mask) << data->cluster_shift) + offset;
		compacted_offset = container_offset;
		if (entry && entry->compact)
		{
			grub_uint32_t cluster = (grub_uint32_t) (block & data->bpc_mask);
			grub_uint32_t byte_index = cluster >> 3;
			grub_uint32_t bit = cluster & 7;
			grub_uint8_t byte;
			grub_uint32_t rank;

			if (!entry->compact_bitmap || !entry->compact_rank)
				return grub_error(GRUB_ERR_BAD_FS, "refs: missing compacted cluster map");
			byte = entry->compact_bitmap[byte_index];
			if (!(byte & (1U << bit)))
				return grub_error(GRUB_ERR_BAD_FS, "refs: unallocated compressed cluster");
			rank = entry->compact_rank[byte_index]
				+ grub_refs_popcount8((grub_uint8_t) (byte & ((1U << bit) - 1)));
			compacted_offset = ((grub_uint64_t) rank << data->cluster_shift) + offset;
		}
		range = entry && entry->compact ? grub_refs_find_compression(data, entry->id,
			compacted_offset, &range_index) : NULL;
		if (range)
		{
			grub_uint64_t in_range =
				compacted_offset - range->plain_start;
			grub_uint32_t unit = (grub_uint32_t)
				(in_range / entry->compact->unit);
			grub_uint32_t in_unit = (grub_uint32_t)
				(in_range % entry->compact->unit);

			if (!data->cache_valid || data->cache_range != range_index
				|| data->cache_unit != unit)
				if (grub_refs_load_compression_unit(data, entry, range, range_index, unit))
					return grub_errno;
			step = grub_min(entry->compact->unit - in_unit, data->cluster_size - offset);
			if (range->plain_size - in_range < step)
				step = (grub_size_t) (range->plain_size - in_range);
			if (step > len)
				step = len;
			grub_memcpy(buf, data->plain_buf + in_unit, step);
			if (read_hook && read_hook == grub_file_progress_hook)
			{
				grub_err_t err = read_hook(0, 0, (unsigned) step, buf, read_hook_data);

				if (err)
					return err;
			}
		}
		else
		{
			grub_err_t err;

			if (entry && entry->compact)
				return grub_error(GRUB_ERR_BAD_FS, "refs: missing compressed range");
			container_left = (((entry ? entry->count : data->bpc_mask + 1)
				- (block & data->bpc_mask)) << data->cluster_shift)
				- offset;
			step = len;
			if (container_left < step)
				step = (grub_size_t) container_left;
			data->disk->read_hook = read_hook;
			data->disk->read_hook_data = read_hook_data;
			err = grub_disk_read(data->disk, 0,
				(physical << data->cluster_shift) + offset, step, buf);
			data->disk->read_hook = 0;
			data->disk->read_hook_data = 0;
			if (err)
				return err;
		}
		buf += step;
		len -= step;
		offset += step;
	}
	return GRUB_ERR_NONE;
}

static int
grub_refs_get_ref(struct grub_refs_data *data, const grub_uint8_t *value,
	grub_uint32_t size, struct grub_refs_ref *ref)
{
	unsigned i, off = data->v1 ? 8 : 32;
	grub_uint32_t len;

	if (size < off + 16 || value[off + 3] != 8)
		return 0;
	len = refs_get32(value + off + 4);
	ref->type = value[off + 2];
	if (!((ref->type == 1 && len == 4) || (ref->type == 2 && len == 8)))
		return 0;
	ref->digest = len == 4 ? refs_get32(value + off + 8) : refs_get64(value + off + 8);
	for (i = 0; i < 4; i++)
		ref->block[i] = i < off / 8 ? refs_get64(value + 8 * i) : 0;
	return ref->block[0] != 0;
}

/* Assemble a whole tree page before checking its parent-supplied digest. */
static grub_err_t
grub_refs_read_node(struct grub_refs_data *data, const struct grub_refs_ref *ref, grub_uint8_t *buf)
{
	grub_uint32_t i;

	for (i = 0; i < data->chunk_count; i++)
	{
		struct grub_refs_map_entry *entry;
		grub_uint64_t block = ref->block[i], phys;

		if (i && !block)
			block = refs_get64(buf + REFS_NODE_SELF_BLOCKS + 8 * i);
		if (!block || !grub_refs_lookup_map(data, block, &entry, &phys) || (entry && entry->compact))
			return grub_error(GRUB_ERR_BAD_FS, "refs: unmapped metadata block");
		if (grub_disk_read(data->disk, 0, phys << data->cluster_shift, data->cluster_size,
			buf + (grub_size_t) i * data->cluster_size))
			return grub_errno;
		if (refs_get64(buf + (data->v1 ? 0 : REFS_NODE_SELF_BLOCKS + 8 * i)) != block)
			return grub_error(GRUB_ERR_BAD_FS, "refs: invalid page address");
	}
	if (!data->v1 && grub_memcmp(buf, "MSB+", 4))
		return grub_error(GRUB_ERR_BAD_FS, "refs: bad metadata node");
	if (grub_refs_checksum(ref->type, buf, data->block_size) != ref->digest)
		return grub_error(GRUB_ERR_BAD_FS, "refs: metadata checksum mismatch");
	return GRUB_ERR_NONE;
}

/* SUPB and CHKP occupy one physical cluster (one 16 KiB block on v1).
   Their entire self reference is zero during checksum computation. */
static grub_err_t
grub_refs_read_fixed_node(struct grub_refs_data *data, grub_uint64_t first,
	int checkpoint, grub_uint8_t *buf)
{
	struct grub_refs_ref ref;
	grub_uint32_t pos = data->header_size + (checkpoint ? 8 : 0x28);
	grub_uint32_t off, len;
	grub_uint8_t saved[0x68];
	grub_uint64_t digest;

	if (!first || first >= data->volume_blocks)
		goto corrupt;
	if (grub_disk_read(data->disk, 0, first << data->cluster_shift, data->cluster_size, buf))
		return grub_errno;
	if (data->v1 ? refs_get64(buf) != first :
		(grub_memcmp(buf, checkpoint ? "CHKP" : "SUPB", 4) || refs_get32(buf + 4) != 2
			|| refs_get64(buf + REFS_NODE_SELF_BLOCKS) != first))
		goto corrupt;
	off = refs_get32(buf + pos);
	len = refs_get32(buf + pos + 4);
	if ((data->v1 ? len != 24 : (len != 48 && len != sizeof(saved)))
		|| off < (checkpoint ? (data->v1 ? 0x5C : 0x94) : pos + 8)
		|| off > data->cluster_size - len || !grub_refs_get_ref(data, buf + off, len, &ref)
		|| (data->v1 ? ref.type != 2 : ref.block[0] != first))
		goto corrupt;
	grub_memcpy(saved, buf + off, len);
	grub_memset(buf + off, 0, len);
	digest = grub_refs_checksum(ref.type, buf, data->cluster_size);
	grub_memcpy(buf + off, saved, len);
	if (digest != ref.digest)
		return grub_error(GRUB_ERR_BAD_FS, "refs: %s checksum mismatch", checkpoint ? "CHKP" : "SUPB");
	return GRUB_ERR_NONE;

corrupt:
	return grub_error(GRUB_ERR_BAD_FS, "refs: corrupt %s", checkpoint ? "CHKP" : "SUPB");
}

/*
 * Generic node table iteration.  TABLE points at the allocation entry
 * of a node body (or of an embedded attribute / extent list); entries
 * are located through the value offsets array.  Leaf entries either
 * follow the generic key/value layout or, with RAW_LEAF_SIZE nonzero,
 * are raw records with at least RAW_LEAF_SIZE bytes (extent leaves).
 *
 * Hooks return 0 to continue, a positive value to stop (propagated
 * as-is) or -1 on error with grub_errno set.
 */
typedef int (*grub_refs_entry_hook_t)(struct grub_refs_data *data,
	int is_index, const grub_uint8_t *key, grub_uint16_t key_size,
	const grub_uint8_t *value, grub_uint16_t value_size, void *ctx);

static int
grub_refs_iter_table(struct grub_refs_data *data, const grub_uint8_t *table,
	grub_uint32_t avail, grub_uint16_t raw_leaf_size,
	grub_refs_entry_hook_t hook, void *ctx)
{
	grub_uint32_t asize, vo_start, vo_end, count;
	grub_uint32_t i;
	int is_index;

	if (avail < data->table_min + 4)
		goto corrupt;
	asize = refs_get32(table);
	is_index = (table[0xD] & 0x1) != 0;
	vo_start = refs_get32(table + 0x10);
	count = refs_get32(table + 0x14);
	/* the value offsets array end trails the entry in v1 */
	vo_end = refs_get32(table + (data->v1 ? 0x18 : 0x20));
	if (asize < data->table_min || asize > avail || vo_start < asize
		|| vo_start > vo_end || vo_end > avail
		|| count > (vo_end - vo_start) / 4)
		goto corrupt;

	for (i = 0; i < count; i++)
	{
		grub_uint32_t off = refs_get16(table + vo_start + 4 * i);
		const grub_uint8_t *entry;
		const grub_uint8_t *key = NULL;
		const grub_uint8_t *value = NULL;
		grub_uint32_t esize;
		grub_uint16_t key_off, key_size, val_off, val_size;
		int ret;

		if (off < asize || off >= vo_start)
		{
			if (raw_leaf_size)
				goto corrupt;
			continue;
		}
		entry = table + off;
		if (!is_index && raw_leaf_size)
		{
			grub_uint16_t len = raw_leaf_size;

			if (off + len > vo_start)
				goto corrupt;
			if (data->v1)
			{
				/* The key and value may alias or be stored separately. */
				esize = refs_get32(entry);
				key_off = refs_get16(entry + 4);
				val_off = refs_get16(entry + 10);
				len = refs_get16(entry + 12);
				if (esize < 48 || esize > vo_start - off || refs_get16(entry + 6) != 16
					|| key_off < 16 || key_off > esize - 16 || val_off < 16
					|| len < 32 || (grub_uint32_t) val_off + len > esize
					|| grub_memcmp(entry + key_off, entry + val_off, 16))
					goto corrupt;
				entry += val_off;
			}
			else
			{
				len = refs_get16(entry + 0x0A);
				if (len < raw_leaf_size || len > vo_start - off)
					goto corrupt;
			}
			ret = hook(data, 0, NULL, 0, entry, len, ctx);
			if (ret)
				return ret;
			continue;
		}

		if (off + 0x10 > vo_start)
			continue;
		esize = refs_get32(entry);
		if (esize < 0x10 || esize > vo_start - off)
			continue;
		key_off = refs_get16(entry + 0x4);
		key_size = refs_get16(entry + 0x6);
		val_off = refs_get16(entry + 0xA);
		val_size = refs_get16(entry + 0xC);
		if (key_size)
		{
			if (key_off < 0x10 || (grub_uint32_t) key_off + key_size > esize)
				continue;
			key = entry + key_off;
		}
		if (val_size)
		{
			if (val_off < 0x10
				|| (grub_uint32_t) val_off + val_size > esize)
				continue;
			value = entry + val_off;
		}
		ret = hook(data, is_index, key, key ? key_size : 0, value, value ? val_size : 0, ctx);
		if (ret)
			return ret;
	}

	return 0;

corrupt:
	grub_error(GRUB_ERR_BAD_FS, "refs: corrupt node table");
	return -1;
}

/*
 * Breadth-first walk over a B-tree given its root node reference.
 * Index entries push their child node onto the queue; leaf entries are
 * handed to the hook.  Return convention as grub_refs_iter_table.
 */
struct grub_refs_walk_ctx
{
	struct grub_refs_ref *queue;
	grub_uint32_t len;
	grub_uint32_t cap;
	grub_refs_entry_hook_t hook;
	void *hook_ctx;
};

static int
grub_refs_walk_push(struct grub_refs_walk_ctx *w, const struct grub_refs_ref *b)
{
	if (w->len >= REFS_MAX_WALK_NODES)
	{
		grub_error(GRUB_ERR_BAD_FS, "refs: tree too large");
		return -1;
	}
	if (w->len == w->cap)
	{
		grub_uint32_t ncap = w->cap ? w->cap * 2 : 16;
		struct grub_refs_ref *n;

		n = grub_realloc(w->queue, (grub_size_t) ncap * sizeof(w->queue[0]));
		if (!n)
			return -1;
		w->queue = n;
		w->cap = ncap;
	}
	w->queue[w->len] = *b;
	w->len++;
	return 0;
}

static int
grub_refs_walk_entry(struct grub_refs_data *data, int is_index,
	const grub_uint8_t *key, grub_uint16_t key_size,
	const grub_uint8_t *value, grub_uint16_t value_size, void *ctx)
{
	struct grub_refs_walk_ctx *w = ctx;

	if (is_index)
	{
		struct grub_refs_ref b;

		if (!grub_refs_get_ref(data, value, value_size, &b))
		{
			grub_error(GRUB_ERR_BAD_FS, "refs: invalid child reference");
			return -1;
		}
		return grub_refs_walk_push(w, &b) ? -1 : 0;
	}

	return w->hook(data, 0, key, key_size, value, value_size, w->hook_ctx);
}

static int
grub_refs_walk_tree(struct grub_refs_data *data, const struct grub_refs_ref *root,
	grub_uint16_t raw_leaf_size, grub_refs_entry_hook_t hook, void *ctx)
{
	struct grub_refs_walk_ctx w;
	grub_uint8_t *buf;
	grub_uint32_t head;
	int ret = -1;

	grub_memset(&w, 0, sizeof(w));
	w.hook = hook;
	w.hook_ctx = ctx;

	buf = grub_malloc(data->block_size);
	if (!buf)
		return -1;
	if (grub_refs_walk_push(&w, root))
		goto out;

	for (head = 0; head < w.len; head++)
	{
		grub_uint32_t hsize;
		int r;

		if (grub_refs_read_node(data, &w.queue[head], buf))
			goto out;
		hsize = refs_get32(buf + data->header_size);
		if (hsize < 4 || hsize > data->block_size - data->header_size - data->table_min - 4)
		{
			grub_error(GRUB_ERR_BAD_FS, "refs: corrupt node");
			goto out;
		}
		r = grub_refs_iter_table(data,
			buf + data->header_size + hsize,
			data->block_size - data->header_size - hsize,
			raw_leaf_size, grub_refs_walk_entry, &w);
		if (r)
		{
			ret = r;
			goto out;
		}
	}
	ret = 0;

out:
	grub_free(w.queue);
	grub_free(buf);
	return ret;
}

/* ReFS index keys are upper bounds (refsprogs node.c,
   refs_node_parse_level2_0x2_should_add_subnode). */
typedef int (*grub_refs_key_compare_t)(const grub_uint8_t *, grub_uint16_t, void *);

struct grub_refs_search_ctx
{
	grub_refs_key_compare_t compare;
	grub_refs_entry_hook_t hook;
	void *ctx;
	struct grub_refs_ref child;
	int index;
	int uncertain;
};

static int
grub_refs_search_entry(struct grub_refs_data *data, int is_index,
	const grub_uint8_t *key, grub_uint16_t key_size,
	const grub_uint8_t *value, grub_uint16_t value_size, void *ctx)
{
	struct grub_refs_search_ctx *c = ctx;
	int cmp;

	if (!is_index)
		return c->hook(data, 0, key, key_size, value, value_size, c->ctx);
	c->index = 1;
	/* The terminal index entry may have an empty key. */
	cmp = key_size ? c->compare(key, key_size, c->ctx) : -1;
	if (cmp == 2 || !grub_refs_get_ref(data, value, value_size, &c->child))
	{
		c->uncertain = 1;
		return 1;
	}
	/* Keep the last child when the terminal key is below the target. */
	return cmp <= 0;
}

/* A zero result permits the caller to retry layouts with unknown key order. */
static int
grub_refs_search_tree(struct grub_refs_data *data, const struct grub_refs_ref *root,
	grub_refs_key_compare_t compare, grub_refs_entry_hook_t hook, void *ctx)
{
	struct grub_refs_search_ctx c;
	grub_uint8_t *buf;
	struct grub_refs_ref blocks;
	unsigned depth;
	int ret = -1;

	buf = grub_malloc(data->block_size);
	if (!buf)
		return -1;
	blocks = *root;
	for (depth = 0; depth < 64; depth++)
	{
		grub_uint32_t hsize;
		ret = -1;
		if (grub_refs_read_node(data, &blocks, buf))
			goto out;
		hsize = refs_get32(buf + data->header_size);
		if (hsize < 4 || hsize > data->block_size - data->header_size - data->table_min - 4)
		{
			grub_error(GRUB_ERR_BAD_FS, "refs: corrupt node");
			goto out;
		}
		grub_memset(&c, 0, sizeof(c));
		c.compare = compare;
		c.hook = hook;
		c.ctx = ctx;
		ret = grub_refs_iter_table(data, buf + data->header_size + hsize,
			data->block_size - data->header_size - hsize, 0, grub_refs_search_entry, &c);
		if (ret < 0 || !c.index)
			goto out;
		ret = 0;
		if (c.uncertain || !c.child.block[0])
			goto out;
		blocks = c.child;
	}
	grub_error(GRUB_ERR_BAD_FS, "refs: index tree too deep");
	ret = -1;
out:
	grub_free(buf);
	return ret;
}

/* look up an object id in the object table (0x2 tree) */
struct grub_refs_oid_ctx
{
	grub_uint64_t oid;
	struct grub_refs_ref root;
	int found;
};

static int
grub_refs_oid_hook(struct grub_refs_data *data,
	int is_index __attribute__((unused)),
	const grub_uint8_t *key, grub_uint16_t key_size,
	const grub_uint8_t *value, grub_uint16_t value_size, void *ctx)
{
	struct grub_refs_oid_ctx *c = ctx;
	/* v3 prefixes the node reference with a 0x20-byte value header */
	grub_uint16_t off = data->v1 ? 0 : 0x20;

	if (key_size < 0x10 || value_size < off)
		return 0;
	if (refs_get64(key) != 0 || refs_get64(key + 8) != c->oid)
		return 0;
	if (!grub_refs_get_ref(data, value + off, (grub_uint16_t) (value_size - off), &c->root))
		return 0;
	c->found = 1;
	return 1;
}

static int
grub_refs_oid_compare(const grub_uint8_t *key, grub_uint16_t size, void *ctx)
{
	struct grub_refs_oid_ctx *c = ctx;
	grub_uint64_t oid;
	if (size < 16 || refs_get64(key) != 0)
		return 2;
	oid = refs_get64(key + 8);
	return c->oid < oid ? -1 : c->oid > oid;
}

static grub_err_t
grub_refs_find_tree(struct grub_refs_data *data, grub_uint64_t oid, struct grub_refs_ref *root)
{
	const struct grub_refs_ref *table = &data->obj_table;

	for (;;)
	{
		struct grub_refs_oid_ctx c = { 0 };
		int ret;

		c.oid = oid;
		ret = grub_refs_search_tree(data, table, grub_refs_oid_compare, grub_refs_oid_hook, &c);
		if (!ret && !c.found)
			ret = grub_refs_walk_tree(data, table, 0, grub_refs_oid_hook, &c);
		if (ret >= 0 && c.found)
		{
			*root = c.root;
			return GRUB_ERR_NONE;
		}
		if (grub_errno == GRUB_ERR_OUT_OF_MEMORY || table == &data->obj_backup || !data->obj_backup.block[0])
			break;
		grub_errno = GRUB_ERR_NONE;
		table = &data->obj_backup;
	}
	if (grub_errno != GRUB_ERR_NONE)
		return grub_errno;
	return grub_error(GRUB_ERR_BAD_FS, "refs: object 0x%" PRIxGRUB_UINT64_T " not found", oid);
}

/* container table (0xB tree) leaf: append one mapping range */
static int
grub_refs_map_hook(struct grub_refs_data *data,
	int is_index __attribute__((unused)),
	const grub_uint8_t *key,
	grub_uint16_t key_size,
	const grub_uint8_t *value, grub_uint16_t value_size,
	void *ctx __attribute__((unused)))
{
	grub_uint32_t ranges, flags, i;
	struct grub_refs_map_entry *n;
	struct grub_refs_compact *compact;

	if (key_size != 16 || value_size < 0x60 || refs_get64(key) < 2
		|| refs_get64(key) != refs_get64(value))
		goto corrupt;
	ranges = refs_get32(value + 0x4C);
	flags = refs_get32(value + 0x14) & 0xA;
	if (!ranges || ranges > REFS_MAX_RANGES || value_size < 0x50 + ranges * 16
		|| (flags ? flags != 0xA : ranges != 1))
		goto corrupt;

	if (data->map_len == data->map_cap)
	{
		grub_uint32_t cap = data->map_cap ? data->map_cap * 2 : 16;
		grub_size_t bytes;
		if (cap <= data->map_cap || grub_mul((grub_size_t) cap, sizeof(*n), &bytes))
		{
			grub_error(GRUB_ERR_OUT_OF_MEMORY, "refs: container table too large");
			return -1;
		}
		n = grub_realloc(data->map, bytes);
		if (!n)
			return -1;
		data->map = n;
		data->map_cap = cap;
	}
	n = &data->map[data->map_len++];
	grub_memset(n, 0, sizeof(*n));
	n->id = refs_get64(key);
	if (!flags)
	{
		n->start = refs_get64(value + value_size - 16);
		n->count = refs_get64(value + value_size - 8);
		if (!n->count || n->count > data->bpc_mask + 1 || n->start >= data->volume_blocks
			|| n->count > data->volume_blocks - n->start)
			goto corrupt;
		return 0;
	}

	n->compact = compact = grub_zalloc(sizeof(*compact));
	if (!compact)
		return -1;
	compact->format = refs_get16(value + 0x30);
	compact->unit = refs_get32(value + 0x34);
	compact->units_per_header = refs_get16(value + 0x3A);
	compact->checksum = refs_get16(value + 0x44);
	compact->ranges = ranges;
	if (compact->format < REFS_COMPRESSION_LZ4 || compact->format > REFS_COMPRESSION_LZ4QAT
		|| !compact->units_per_header || compact->checksum > 2 || compact->unit < data->cluster_size
		|| compact->unit > ((data->bpc_mask + 1) << data->cluster_shift)
		|| (compact->unit & (compact->unit - 1)))
		goto corrupt;
	data->max_unit = grub_max(data->max_unit, compact->unit);
	for (i = 0; i < ranges; i++)
	{
		const grub_uint8_t *p = value + value_size - 16 * (ranges - i);
		compact->part[i].start = refs_get64(p);
		compact->part[i].count = refs_get64(p + 8);
		if (!compact->part[i].count || compact->part[i].count > data->bpc_mask + 1)
			goto corrupt;
		n->count += compact->part[i].count;
	}
	return 0;

corrupt:
	grub_error(GRUB_ERR_BAD_FS, "refs: invalid container range");
	return -1;
}

/* Resolve the backing ranges only after sorting the entire container table. */
static grub_err_t
grub_refs_resolve_backing(struct grub_refs_data *data)
{
	grub_uint32_t i, j;

	for (i = 0; i < data->map_len; i++)
	{
		struct grub_refs_compact *compact = data->map[i].compact;

		if (!compact)
			continue;
		for (j = 0; j < compact->ranges; j++)
		{
			struct grub_refs_map_entry *target;
			struct grub_refs_backing *part = &compact->part[j];
			grub_uint64_t physical;

			if (!grub_refs_lookup_map(data, part->start, &target, &physical) || !target
				|| target->compact || part->count > target->count - (part->start & data->bpc_mask))
				return grub_error(GRUB_ERR_BAD_FS, "refs: invalid compressed backing");
			part->start = physical;
		}
	}
	return GRUB_ERR_NONE;
}

static grub_uint8_t
grub_refs_popcount8(grub_uint8_t value)
{
	value = (grub_uint8_t) (value - ((value >> 1) & 0x55));
	value = (grub_uint8_t) ((value & 0x33) + ((value >> 2) & 0x33));
	return (grub_uint8_t) ((value + (value >> 4)) & 0x0F);
}

/* Container Index (0xE): type 3 is the original-cluster to compacted
   stream bitmap; type 7 describes a compressed range in that stream. */
static int
grub_refs_compression_hook(struct grub_refs_data *data,
	int is_index __attribute__((unused)),
	const grub_uint8_t *key, grub_uint16_t key_size,
	const grub_uint8_t *value, grub_uint16_t value_size,
	void *ctx __attribute__((unused)))
{
	struct grub_refs_compression_range range;
	struct grub_refs_compression_range *n;
	struct grub_refs_map_entry *entry = NULL;
	grub_uint64_t container_size;
	grub_uint64_t stored_capacity;
	grub_uint32_t array_offset;
	grub_uint32_t checksum_type;
	grub_uint32_t kind;
	grub_uint32_t i;

	if (key_size != 0x10)
		goto corrupt;
	kind = refs_get32(key + 0x0C);
	if (kind != REFS_CONTAINER_INDEX_COMPACT_MAP
		&& kind != REFS_CONTAINER_INDEX_COMPRESSION)
		return 0;
	if (value_size < 0x30 || grub_memcmp(key, value, 16))
		goto corrupt;
	entry = grub_refs_find_map(data, refs_get64(value));
	if (!entry || !entry->compact)
		goto corrupt;
	if (kind == REFS_CONTAINER_INDEX_COMPACT_MAP)
	{
		grub_uint32_t bitmap_bytes =
			(grub_uint32_t) ((data->bpc_mask + 1) >> 3);

		if (entry->compact_bitmap || entry->compact_rank
			|| refs_get32(key + 8) || value[0x10] != 1 || value[0x28] != 0x30
			|| value_size < 0x30 + bitmap_bytes
			|| refs_get64(value + 0x18) != (entry->id << (data->bpc_shift + 1))
			|| refs_get64(value + 0x20) != data->bpc_mask + 1)
			goto corrupt;
		entry->compact_bitmap = grub_malloc(bitmap_bytes);
		entry->compact_rank = grub_malloc(((grub_size_t) bitmap_bytes + 1) * sizeof(entry->compact_rank[0]));
		if (!entry->compact_bitmap || !entry->compact_rank)
			return -1;
		grub_memcpy(entry->compact_bitmap, value + 0x30, bitmap_bytes);
		entry->compact_rank[0] = 0;
		for (i = 0; i < bitmap_bytes; i++)
			entry->compact_rank[i + 1] = (grub_uint16_t) (entry->compact_rank[i] + grub_refs_popcount8(entry->compact_bitmap[i]));
		return 0;
	}
	if (value_size < 0x40)
		goto corrupt;

	grub_memset(&range, 0, sizeof(range));
	range.container_id = refs_get64(value);
	range.plain_start = refs_get64(value + 0x10);
	range.plain_size = refs_get64(value + 0x18);
	range.stored_start = refs_get64(value + 0x20);
	range.stored_size = refs_get64(value + 0x28);
	range.flags = refs_get32(value + 0x30);
	range.unit_count = refs_get32(value + 0x34);
	array_offset = refs_get32(value + 0x38);
	checksum_type = refs_get16(value + 0x3C);

	container_size = (data->bpc_mask + 1) << data->cluster_shift;
	if (checksum_type != entry->compact->checksum
		|| !range.plain_size || !range.stored_size
		|| range.flags & ~(REFS_COMPRESSION_SHORT | REFS_COMPRESSION_CHECKSUMS)
		|| !range.unit_count || range.unit_count > entry->compact->units_per_header
		|| range.plain_size % data->cluster_size
		|| !!(range.flags & REFS_COMPRESSION_SHORT) != !!(range.plain_size % entry->compact->unit)
		|| range.plain_start > container_size
		|| range.plain_size > container_size - range.plain_start
		|| range.plain_start % entry->compact->unit
		|| range.unit_count != (range.plain_size + entry->compact->unit - 1) / entry->compact->unit
		|| range.plain_start / entry->compact->unit != (grub_uint64_t) refs_get32(key + 8) * entry->compact->units_per_header
		|| array_offset != 0x40
		|| range.unit_count > (value_size - array_offset) / 4)
		goto corrupt;
	stored_capacity = entry->count << data->cluster_shift;
	if (range.stored_start > stored_capacity
		|| range.stored_size > stored_capacity - range.stored_start)
		goto corrupt;
	if (range.flags & REFS_COMPRESSION_CHECKSUMS)
	{
		if (!checksum_type || range.unit_count > (value_size - array_offset) / (4 + 4 * checksum_type))
			goto corrupt;
	}
	else if (checksum_type != 0)
		goto corrupt;

	range.ends = grub_malloc((grub_size_t) range.unit_count
		* sizeof(range.ends[0]));
	if (!range.ends)
		return -1;
	if (range.flags & REFS_COMPRESSION_CHECKSUMS)
	{
		range.checksums = grub_malloc((grub_size_t) range.unit_count * sizeof(range.checksums[0]));
		if (!range.checksums)
			goto fail;
	}
	for (i = 0; i < range.unit_count; i++)
	{
		grub_uint64_t prev = i ? range.ends[i - 1] : range.stored_start;
		grub_uint64_t left = range.plain_size - (grub_uint64_t) i * entry->compact->unit;

		range.ends[i] = refs_get32(value + array_offset + 4 * i);
		if (range.ends[i] <= prev || range.ends[i] - prev > grub_min(left, entry->compact->unit))
			goto corrupt_range;
		if (range.checksums)
		{
			const grub_uint8_t *p = value + array_offset + 4 * range.unit_count + 4 * checksum_type * i;
			range.checksums[i] = checksum_type == 1 ? refs_get32(p) : refs_get64(p);
		}
	}
	if (range.ends[range.unit_count - 1] != range.stored_start + range.stored_size)
		goto corrupt_range;

	if (data->compression_len == data->compression_cap)
	{
		grub_uint32_t cap = data->compression_cap ? data->compression_cap * 2 : 16;
		grub_size_t bytes;
		if (cap <= data->compression_cap || grub_mul((grub_size_t) cap, sizeof(*n), &bytes))
		{
			grub_error(GRUB_ERR_OUT_OF_MEMORY, "refs: compression table too large");
			goto fail;
		}
		n = grub_realloc(data->compression, bytes);
		if (!n)
			goto fail;
		data->compression = n;
		data->compression_cap = cap;
	}
	data->compression[data->compression_len++] = range;
	return 0;

corrupt_range:
	grub_error(GRUB_ERR_BAD_FS, "refs: corrupt compression header");
fail:
	grub_free(range.checksums);
	grub_free(range.ends);
	return -1;
corrupt:
	grub_error(GRUB_ERR_BAD_FS, "refs: corrupt compression header");
	return -1;
}

/* drop everything loaded from a checkpoint, so another one can be tried */
static void
grub_refs_reset_checkpoint(struct grub_refs_data *data)
{
	grub_uint32_t i;

	for (i = 0; i < data->compression_len; i++)
	{
		grub_free(data->compression[i].checksums);
		grub_free(data->compression[i].ends);
	}
	for (i = 0; i < data->map_len; i++)
	{
		grub_free(data->map[i].compact);
		grub_free(data->map[i].compact_rank);
		grub_free(data->map[i].compact_bitmap);
	}
	grub_free(data->plain_buf);
	grub_free(data->compressed_buf);
	grub_free(data->compression);
	grub_free(data->map);
	data->plain_buf = NULL;
	data->compressed_buf = NULL;
	data->compression = NULL;
	data->compression_len = 0;
	data->compression_cap = 0;
	data->map = NULL;
	data->map_len = 0;
	data->map_cap = 0;
	data->map_sorted = 0;
	data->max_unit = 0;
	data->cache_valid = 0;
	data->linear_limit = data->v1 ? data->volume_blocks : 0;
	grub_memset(&data->obj_table, 0, sizeof(data->obj_table));
	grub_memset(&data->obj_backup, 0, sizeof(data->obj_backup));
}

static void
grub_refs_unmount(struct grub_refs_data *data)
{
	grub_refs_reset_checkpoint(data);
	grub_free(data->upcase);
	grub_free(data);
}

static grub_err_t grub_refs_load_checkpoint(struct grub_refs_data *data,
	const grub_uint8_t *node);

static struct grub_refs_data *
grub_refs_mount(grub_disk_t disk)
{
	grub_uint8_t bs[512];
	struct grub_refs_data *data = NULL;
	grub_uint8_t *node = NULL;
	grub_uint32_t bps, spc;
	grub_uint64_t cs64;
	grub_uint32_t cs;
	grub_uint64_t l1[2] = { 0 };
	grub_uint64_t chkp_seq[2];
	int chkp_ok[2];
	grub_uint32_t order[2];
	grub_uint64_t bytes, blocks, sectors, locations[3], best_key = 0;
	unsigned copies = 1;
	int have_super = 0;
	int have_chkp = 0;
	grub_uint32_t i;

	if (grub_disk_read(disk, 0, 0, sizeof(bs), bs))
		goto fail;
	if (grub_memcmp(bs + 0x3, "ReFS", 4) != 0
		|| grub_memcmp(bs + 0x10, "FSRS", 4) != 0)
		goto fail;

	if (!grub_refs_boot_valid(bs))
	{
		grub_error(GRUB_ERR_BAD_FS, "refs: invalid boot record checksum");
		goto fail;
	}
	bps = refs_get32(bs + 0x20);
	spc = refs_get32(bs + 0x24);
	if (bps < 512 || bps > 65536 || (bps & (bps - 1)) || !spc)
		goto fail;
	cs64 = (grub_uint64_t) bps * spc;
	if (cs64 < 4096 || cs64 > 65536 || (cs64 & (cs64 - 1)))
		goto fail;
	cs = (grub_uint32_t) cs64;

	if (bs[0x28] != 1 && bs[0x28] != 3)
	{
		grub_error(GRUB_ERR_BAD_FS, "unsupported ReFS version %u.%u", bs[0x28], bs[0x29]);
		goto fail;
	}

	data = grub_zalloc(sizeof(*data));
	if (!data)
		goto fail;
	data->disk = disk;
	data->version_major = bs[0x28];
	data->version_minor = bs[0x29];
	data->v1 = (bs[0x28] == 1);
	data->header_size = data->v1 ? REFS_V1_NODE_HEADER_SIZE : REFS_NODE_HEADER_SIZE;
	data->table_min = data->v1 ? 0x1C : 0x24;
	data->checksum_type = (refs_get32(bs + 0x2C) & 0x40) ? refs_get16(bs + 0x2A) : 2;
	sectors = refs_get64(bs + 0x18);
	if (!sectors || grub_mul(sectors, (grub_uint64_t) bps, &bytes)
		|| (bytes >> GRUB_DISK_SECTOR_BITS) > grub_disk_native_sectors(disk))
		goto fail;
	data->extent_size = data->v1 ? 32 : 24;
	data->serial = refs_get64(bs + 0x38);

	if (data->v1)
	{
		/* v1 ignores the cluster size: metadata nodes and file
		   extents alike are counted in 16 KiB blocks, and block
		   numbers are physical (no container table). */
		data->cluster_shift = REFS_V1_BLOCK_SHIFT;
		data->cluster_size = 1U << REFS_V1_BLOCK_SHIFT;
		data->block_size = data->cluster_size;
		data->chunk_count = 1;
		data->linear_limit = bytes >> REFS_V1_BLOCK_SHIFT;
	}
	else
	{
		grub_uint64_t container = refs_get64(bs + 0x40);

		data->cluster_size = cs;
		while (((grub_uint32_t) 1 << data->cluster_shift) < cs)
			data->cluster_shift++;
		data->block_size = (cs > 16384) ? cs : 16384;
		data->chunk_count = data->block_size / cs;
		/* 3.1 and 3.2 may omit the default 64 MiB size. Bound both
		   the bitmap and the unit buffers before using the VBR value. */
		if (!container && (data->version_minor == 1 || data->version_minor == 2))
			container = 1ULL << 26;
		if (container < 8ULL * cs || container > (1ULL << 26) || (container & (container - 1)))
			goto fail;
		while (((grub_uint64_t) cs << data->bpc_shift) < container)
			data->bpc_shift++;
		data->bpc_mask = ((grub_uint64_t) 1 << data->bpc_shift) - 1;
	}

	data->volume_blocks = blocks = bytes >> data->cluster_shift;
	if (blocks <= REFS_SUPERBLOCK_BLOCK)
		goto fail;
	node = grub_malloc(data->cluster_size);
	if (!node)
		goto fail;
	locations[0] = REFS_SUPERBLOCK_BLOCK;
	if (data->v1)
		blocks &= ~4095ULL;
	if (blocks > REFS_SUPERBLOCK_BLOCK + 3 && (data->v1 || !(bytes & (cs - 1))))
	{
		locations[1] = blocks - 2;
		locations[2] = blocks - 3;
		copies = 3;
	}
	for (i = 0; i < copies; i++)
	{
		grub_uint32_t off;
		grub_uint64_t key;

		if (grub_refs_read_fixed_node(data, locations[i], 0, node))
		{
			if (grub_errno == GRUB_ERR_OUT_OF_MEMORY)
				goto fail;
			grub_errno = GRUB_ERR_NONE;
			continue;
		}
		off = refs_get32(node + data->header_size + 0x20);
		if (refs_get32(node + data->header_size + 0x24) != 2
			|| off < data->header_size + 0x30 || off > data->cluster_size - 16)
			continue;
		if (!refs_get64(node + off) || refs_get64(node + off) >= data->volume_blocks
			|| !refs_get64(node + off + 8) || refs_get64(node + off + 8) >= data->volume_blocks)
			continue;
		key = refs_get64(node + 0x48);
		if (!have_super || key > best_key)
		{
			l1[0] = refs_get64(node + off);
			l1[1] = refs_get64(node + off + 8);
			best_key = key;
			have_super = 1;
		}
		if (!i || !data->v1)
			break;
	}
	if (!have_super)
	{
		grub_error(GRUB_ERR_BAD_FS, "refs: no valid superblock");
		goto fail;
	}

	/*
	 * The superblock names two checkpoints that are rewritten in turn,
	 * so the primary copy is not necessarily the current one.  Order
	 * them by checkpoint number (first field after the checkpoint
	 * header: +0x60 in v3, +0x40 in v1) and use the newest one that
	 * yields a usable set of trees, falling back to the older copy.
	 */
	for (i = 0; i < 2; i++)
	{
		chkp_ok[i] = 0;
		chkp_seq[i] = 0;
		if (!l1[i])
			continue;
		if (grub_refs_read_fixed_node(data, l1[i], 1, node) != GRUB_ERR_NONE)
		{
			if (grub_errno == GRUB_ERR_OUT_OF_MEMORY)
				goto fail;
			grub_dprintf("refs", "checkpoint %u at %" PRIuGRUB_UINT64_T
				" unreadable: %s\n", i, l1[i], grub_errmsg);
			grub_errno = GRUB_ERR_NONE;
			continue;
		}
		chkp_seq[i] = refs_get64(node + data->header_size + 0x10);
		chkp_ok[i] = 1;
	}
	order[0] = 0;
	order[1] = 1;
	if (chkp_ok[1] && (!chkp_ok[0] || chkp_seq[1] > chkp_seq[0]))
	{
		order[0] = 1;
		order[1] = 0;
	}

	for (i = 0; i < 2 && !have_chkp; i++)
	{
		grub_uint32_t c = order[i];

		if (!chkp_ok[c])
			continue;
		if (grub_refs_read_fixed_node(data, l1[c], 1, node) == GRUB_ERR_NONE
			&& grub_refs_load_checkpoint(data, node) == GRUB_ERR_NONE)
		{
			grub_dprintf("refs", "using checkpoint %u (number %"
				PRIuGRUB_UINT64_T ")\n", c, chkp_seq[c]);
			have_chkp = 1;
			break;
		}
		/* running out of memory says nothing about the checkpoint:
		   do not silently fall back to an older one */
		if (grub_errno == GRUB_ERR_OUT_OF_MEMORY)
			goto fail;
		grub_dprintf("refs", "checkpoint %u (number %" PRIuGRUB_UINT64_T
			") rejected: %s\n", c, chkp_seq[c], grub_errmsg);
		grub_refs_reset_checkpoint(data);
		grub_errno = GRUB_ERR_NONE;
	}
	if (!have_chkp)
	{
		grub_error(GRUB_ERR_BAD_FS, "refs: no valid checkpoint");
		goto fail;
	}

	grub_free(node);
	grub_errno = GRUB_ERR_NONE;
	return data;

fail:
	grub_free(node);
	if (data)
		grub_refs_unmount(data);
	if (grub_errno == GRUB_ERR_NONE)
		grub_error(GRUB_ERR_BAD_FS, "not a ReFS filesystem");
	return NULL;
}

/* Order each packed stream and check for gaps, overlap and missing bitmaps. */
static grub_err_t
grub_refs_prepare_compression(struct grub_refs_data *data)
{
	grub_uint32_t i;
	grub_uint64_t container_size =
		(data->bpc_mask + 1) << data->cluster_shift;
	grub_uint32_t bitmap_bytes =
		(grub_uint32_t) ((data->bpc_mask + 1) >> 3);

	for (i = 0; i < data->map_len; i++)
		if (data->map[i].compact && !data->map[i].compact_bitmap)
			goto bad_compression_map;
	grub_refs_sort_compression(data->compression, data->compression_len);
	/* Sorted ranges must cover each packed stream exactly once. */
	for (i = 0; i < data->compression_len;)
	{
		struct grub_refs_map_entry *entry =
			grub_refs_find_map(data, data->compression[i].container_id);
		grub_uint64_t packed_size, end = 0, stored_end = 0;
		if (!entry || !entry->compact || !entry->compact_bitmap || !entry->compact_rank
			|| entry->compact->unit < data->cluster_size || entry->compact->unit > container_size
			|| (entry->compact->unit & (entry->compact->unit - 1)))
			goto bad_compression_map;
		packed_size = (grub_uint64_t) entry->compact_rank[bitmap_bytes] << data->cluster_shift;
		do
		{
			struct grub_refs_compression_range *range = &data->compression[i];
			if ((end && range->stored_start != stored_end) || range->plain_start != end || end > packed_size
				|| range->plain_size > packed_size - end)
				goto bad_compression_map;
			end += range->plain_size;
			stored_end = range->stored_start + range->stored_size;
			i++;
		} while (i < data->compression_len && data->compression[i].container_id == entry->id);
		if (end != packed_size)
			goto bad_compression_map;
	}
	for (i = 0; i < data->map_len; i++)
		if (data->map[i].compact && !grub_refs_container_is_compressed(data, data->map[i].id))
			goto bad_compression_map;
	return GRUB_ERR_NONE;
bad_compression_map:
	return grub_error(GRUB_ERR_BAD_FS, "refs: corrupt compacted cluster map");
}

/* The root list is positional. A damaged copy may be skipped independently
   without losing its partner in the same checkpoint. */
static grub_err_t
grub_refs_checkpoint_roots(struct grub_refs_data *data, const grub_uint8_t *node,
	struct grub_refs_ref *roots)
{
	grub_uint32_t count = refs_get32(node + (data->v1 ? 0x58 : 0x90));
	grub_uint32_t base = data->v1 ? 0x5C : 0x94;
	grub_uint32_t size = data->cluster_size, end, i;
	grub_uint32_t ref_size = refs_get32(node + data->header_size + 12);

	if (count < (data->v1 ? 6U : 13U) || count > 64
		|| refs_get16(node + data->header_size + 4) != data->version_major
		|| refs_get16(node + data->header_size + 6) != data->version_minor)
		goto corrupt;
	end = base + count * 4;
	if (!data->v1 && (refs_get32(node + 0x78) & 0x200))
	{
		grub_uint32_t len = refs_get32(node + 0x98);

		base = refs_get32(node + 0x94);
		if (data->version_minor < 11 || base < 0x9C || base > size || len < count * 4 || len > size - base)
			goto corrupt;
		end = base + len;
	}
	end = grub_max(end, (data->v1 ? 0x60U : 0xB0U) + 4 * count);
	for (i = 0; i < (data->v1 ? 1U : 13U); i++)
	{
		grub_uint32_t off = refs_get32(node + base + 4 * i);
		if (off < end || (off & 7) || off > size - ref_size)
			continue;
		if (!grub_refs_get_ref(data, node + off, ref_size, &roots[i]))
			roots[i].block[0] = 0;
	}
	return GRUB_ERR_NONE;

corrupt:
	return grub_error(GRUB_ERR_BAD_FS, "refs: invalid checkpoint root list");
}

static int
grub_refs_check_root(struct grub_refs_data *data, const struct grub_refs_ref *ref,
	grub_uint64_t oid, grub_uint32_t schema, grub_uint8_t *buf)
{
	grub_uint32_t size;

	if (!ref->block[0] || grub_refs_read_node(data, ref, buf))
		return 0;
	size = refs_get32(buf + data->header_size);
	return size >= 16 && size <= data->block_size - data->header_size - data->table_min - 4
		&& refs_get32(buf + data->header_size + 12) == schema
		&& refs_get64(buf + (data->v1 ? REFS_V1_NODE_OBJECT_ID : REFS_NODE_OBJECT_ID)) == oid;
}

static int
grub_refs_load_containers(struct grub_refs_data *data, const struct grub_refs_ref *ref,
	grub_uint64_t oid, grub_uint8_t *tmp)
{
	grub_uint32_t i;

	data->linear_limit = data->volume_blocks;
	if (!grub_refs_check_root(data, ref, oid, REFS_SCHEMA_CONTAINERS, tmp)
		|| grub_refs_walk_tree(data, ref, 0, grub_refs_map_hook, NULL) < 0 || !data->map_len)
		return 0;
	data->linear_limit = 0;
	grub_refs_sort_map(data->map, data->map_len);
	for (i = 1; i < data->map_len; i++)
		if (data->map[i - 1].id == data->map[i].id)
			return 0;
	data->map_sorted = 1;
	return grub_refs_resolve_backing(data) == GRUB_ERR_NONE;
}

static grub_err_t
grub_refs_load_checkpoint(struct grub_refs_data *data, const grub_uint8_t *node)
{
	struct grub_refs_ref roots[13] = { 0 };
	grub_uint8_t *tmp = NULL;

	if (grub_refs_checkpoint_roots(data, node, roots))
		goto fail;
	tmp = grub_malloc(data->block_size);
	if (!tmp)
		goto fail;
	if (!data->v1 && !grub_refs_load_containers(data, &roots[7], REFS_OID_CONTAINERS, tmp))
	{
		if (grub_errno == GRUB_ERR_OUT_OF_MEMORY)
			goto fail;
		grub_refs_reset_checkpoint(data);
		grub_errno = GRUB_ERR_NONE;
		if (!grub_refs_load_containers(data, &roots[8], REFS_OID_CONTAINERS_COPY, tmp))
			goto fail;
	}

	if (grub_refs_check_root(data, &roots[0], REFS_OID_OBJECT_TABLE, REFS_SCHEMA_OBJECT, tmp))
		data->obj_table = roots[0];
	else if (data->v1 || grub_errno == GRUB_ERR_OUT_OF_MEMORY)
		goto fail;
	if (!data->v1)
	{
		grub_errno = GRUB_ERR_NONE;
		if (grub_refs_check_root(data, &roots[5], REFS_OID_OBJECT_COPY, REFS_SCHEMA_OBJECT, tmp))
		{
			if (data->obj_table.block[0])
				data->obj_backup = roots[5];
			else
				data->obj_table = roots[5];
		}
		if (!data->obj_table.block[0] || grub_errno == GRUB_ERR_OUT_OF_MEMORY)
			goto fail;
		grub_errno = GRUB_ERR_NONE;
	}

	if (data->max_unit)
	{
		if (!grub_refs_check_root(data, &roots[10], REFS_OID_CONTAINER_INDEX, REFS_SCHEMA_CONTAINER_INDEX, tmp)
			|| grub_refs_walk_tree(data, &roots[10], 0, grub_refs_compression_hook, NULL) < 0
			|| grub_refs_prepare_compression(data))
			goto fail;
		data->compressed_buf = grub_malloc(data->max_unit);
		data->plain_buf = grub_malloc(data->max_unit);
		if (!data->compressed_buf || !data->plain_buf)
			goto fail;
	}
	grub_free(tmp);
	return GRUB_ERR_NONE;

fail:
	grub_free(tmp);
	if (grub_errno == GRUB_ERR_NONE)
		grub_error(GRUB_ERR_BAD_FS, "refs: unusable checkpoint");
	return grub_errno;
}

/*
 * $DATA attribute parsing: resident data or extent collection.
 */

static int
grub_refs_encrypted(void)
{
	grub_error(GRUB_ERR_NOT_IMPLEMENTED_YET, "refs: EFS-encrypted file");
	return -1;
}

/* The source page or layer can be released immediately after this copy. */
static int
grub_refs_append_extent(struct grub_refs_stream *st, const struct grub_refs_extent *ext,
	const grub_uint8_t *digests, grub_uint32_t bytes)
{
	grub_uint8_t *copy = NULL;

	if (st->ext_len == st->ext_cap)
	{
		grub_uint32_t ncap = st->ext_cap ? st->ext_cap * 2 : 8;
		struct grub_refs_extent *n;

		if (st->ext_len >= REFS_MAX_EXTENTS)
		{
			grub_error(GRUB_ERR_BAD_FS, "refs: too many extents");
			return -1;
		}
		n = grub_realloc(st->ext, (grub_size_t) ncap * sizeof(st->ext[0]));
		if (!n)
			return -1;
		st->ext = n;
		st->ext_cap = ncap;
	}
	if (bytes)
	{
		copy = grub_malloc(bytes);
		if (!copy)
			return -1;
		grub_memcpy(copy, digests, bytes);
	}
	st->ext[st->ext_len] = *ext;
	st->ext[st->ext_len++].digests = copy;
	return 0;
}

static int
grub_refs_extent_hook(struct grub_refs_data *data, int is_index,
	const grub_uint8_t *key __attribute__((unused)),
	grub_uint16_t key_size __attribute__((unused)),
	const grub_uint8_t *value, grub_uint16_t value_size, void *ctx)
{
	struct grub_refs_stream *st = ctx;
	grub_uint64_t disk_block, vcn, count;
	unsigned zero_flags = 0, digest_off = 0;
	struct grub_refs_extent ext = { 0 };

	if (is_index)
	{
		/* embedded index entry -> extent subtree node */
		struct grub_refs_ref b;

		if (!grub_refs_get_ref(data, value, value_size, &b))
			goto corrupt;
		return grub_refs_walk_tree(data, &b, data->extent_size,
			grub_refs_extent_hook, st);
	}

	if (value_size < data->extent_size)
		goto corrupt;
	if (data->v1)
	{
		vcn = refs_get64(value);
		count = refs_get64(value + 8);
		disk_block = refs_get64(value + 16);
		if (st->integrity_v1)
		{
			if (value[0x1A] != 2 || count > (0xFFFF - 32) / 8
				|| refs_get32(value + 0x1C) != 8 * count || value_size != 32 + 8 * count)
				goto corrupt;
			digest_off = 32;
		}
	}
	else
	{
		grub_uint16_t flags = refs_get16(value + 8);
		grub_uint64_t row_size = 24;

		disk_block = refs_get64(value);
		vcn = refs_get64(value + 12);
		count = refs_get32(value + 20);
		if (flags & REFS_EXTENT_ENCRYPTED)
			return grub_refs_encrypted();
		switch (flags)
		{
		case 0x40:	/* allocated but unwritten */
			zero_flags = GRUB_FILE_MAP_ZERO | GRUB_FILE_MAP_UNWRITTEN;
			break;
		case 0x48:	/* tombstones can hold a VCN or an older layer's LCN */
		case 0x58:
		case 0x60:	/* explicit hole */
			zero_flags = GRUB_FILE_MAP_ZERO | GRUB_FILE_MAP_HOLE;
			break;
		case 0x50:	/* written */
		case 0x450:	/* weak copy */
			break;
		case 0xD0:
		case 0x150:	/* digests follow the compact row */
			if (data->checksum_type != 2 || (data->cluster_size != 4096 && data->cluster_size != 65536))
			{
				grub_error(GRUB_ERR_NOT_IMPLEMENTED_YET, "refs: unsupported data checksum type");
				return -1;
			}
			digest_off = 24;
			row_size += count * (data->cluster_size == 4096 ? 4 : 32);
			break;
		default:
			grub_error(GRUB_ERR_NOT_IMPLEMENTED_YET, "refs: unsupported extent flags 0x%x", flags);
			return -1;
		}
		if (value_size != row_size)
			goto corrupt;
	}
	if (!count || count > (~(grub_uint64_t) 0 >> data->cluster_shift)
		|| vcn > (~(grub_uint64_t) 0 >> data->cluster_shift) - count)
		goto corrupt;
	if (!zero_flags && !grub_refs_valid_run(data, disk_block, count))
	{
		grub_error(GRUB_ERR_BAD_FS, "refs: unmapped file extent");
		return -1;
	}

	ext.vcn = vcn;
	ext.count = count;
	ext.block = disk_block;
	ext.zero_flags = zero_flags;
	return grub_refs_append_extent(st, &ext, value + digest_off,
		digest_off ? value_size - digest_off : 0);

corrupt:
	grub_error(GRUB_ERR_BAD_FS, "refs: corrupt file extent");
	return -1;
}

/* Only the unnamed stream and the reparse tag are consumed here. Normalize
   their complete logical keys before ordering fragments by byte offset. */
#define REFS_ELEM_LIVE 0x1000
#define REFS_ELEM_NONE 8

enum grub_refs_attr_kind
{
	REFS_ATTR_TAG,
	REFS_ATTR_INLINE,
	REFS_ATTR_HEADER,
	REFS_ATTR_LAYER
};

struct grub_refs_part
{
	enum grub_refs_attr_kind kind;
	grub_uint64_t elem, parent;
	grub_uint32_t total, offset, size;
	grub_uint8_t *value;
};

struct grub_refs_attr_ctx
{
	struct grub_refs_part *parts;
	grub_uint32_t count, cap;
	int simple, depth, tag_only;
};

static int
grub_refs_attr_hook(struct grub_refs_data *data, int is_index,
	const grub_uint8_t *key, grub_uint16_t key_size,
	const grub_uint8_t *value, grub_uint16_t value_size, void *ctx)
{
	static const grub_uint8_t efs[] = { '$', 0, 'E', 0, 'F', 0, 'S', 0 };
	struct grub_refs_attr_ctx *c = ctx;
	struct grub_refs_part part = { 0 };
	grub_uint16_t type, name_off;

	if (is_index || (!key_size && value_size >= 0x30))
	{
		struct grub_refs_ref b;
		int ret;

		if (c->depth || !grub_refs_get_ref(data, value, value_size, &b))
			goto corrupt;
		c->depth++;
		ret = grub_refs_walk_tree(data, &b, 0, grub_refs_attr_hook, c);
		c->depth--;
		return ret;
	}

	name_off = c->simple ? 12 : 16;
	if (key_size < name_off)
		goto corrupt;
	if (!c->simple && refs_get16(key + 10) != 0x8000)
		return 0;	/* non-compact keys for named stream sets */
	type = refs_get16(key + (c->simple ? 8 : 12));
	if (!c->tag_only && type == REFS_ATTR_LOGGED && key_size == name_off + sizeof(efs)
		&& !grub_memcmp(key + name_off, efs, sizeof(efs)))
		return grub_refs_encrypted();
	if (type != (c->tag_only ? 0xC0 : REFS_ATTR_DATA))
		return 0;

	if (c->simple)
	{
		if (key_size != 14 || refs_get32(key + 10))
			goto corrupt;
		part.kind = c->tag_only ? REFS_ATTR_TAG : REFS_ATTR_LAYER;
		part.elem = REFS_ELEM_LIVE;
		part.parent = REFS_ELEM_NONE;
	}
	else if (key_size == 16 && refs_get16(key + 8) == 1 && !refs_get16(key + 14))
		part.kind = c->tag_only ? REFS_ATTR_TAG : REFS_ATTR_INLINE;
	else
	{
		if (c->tag_only || key_size != 40 || refs_get16(key + 8) != 2 || refs_get16(key + 14) != 0x0E)
			goto corrupt;
		part.elem = refs_get64(key + 16);
		part.parent = refs_get64(key + 24);
		if (part.elem == REFS_ELEM_NONE && part.parent == REFS_ELEM_NONE && refs_get64(key + 32) == 1)
			part.kind = REFS_ATTR_HEADER;
		else if (part.elem != REFS_ELEM_NONE && !refs_get64(key + 32))
			part.kind = REFS_ATTR_LAYER;
		else
			goto corrupt;
	}

	part.total = refs_get32(key);
	part.offset = refs_get32(key + 4);
	part.size = value_size;
	if (!value_size || part.offset > part.total || part.size > part.total - part.offset)
		goto corrupt;
	if (c->count == c->cap)
	{
		grub_uint32_t cap = c->cap ? 2 * c->cap : 4;
		grub_size_t bytes;
		struct grub_refs_part *p;

		if (cap <= c->cap || grub_mul((grub_size_t) cap, sizeof(*p), &bytes))
		{
			grub_error(GRUB_ERR_OUT_OF_MEMORY, "refs: too many attribute fragments");
			return -1;
		}
		p = grub_realloc(c->parts, bytes);
		if (!p)
			return -1;
		c->parts = p;
		c->cap = cap;
	}
	/* The external attribute walker reuses its page buffer. */
	part.value = grub_malloc(value_size);
	if (!part.value)
		return -1;
	grub_memcpy(part.value, value, value_size);
	c->parts[c->count++] = part;
	return 0;

corrupt:
	grub_error(GRUB_ERR_BAD_FS, "refs: invalid attribute reference, key or fragment");
	return -1;
}

static int
grub_refs_part_before(const struct grub_refs_part *a, const struct grub_refs_part *b)
{
	if (a->kind != b->kind)
		return a->kind < b->kind;
	if (a->elem != b->elem)
		return a->elem < b->elem;
	if (a->parent != b->parent)
		return a->parent < b->parent;
	return a->offset < b->offset;
}

static void
grub_refs_sort_parts(struct grub_refs_part *p, grub_uint32_t end)
{
	grub_uint32_t start = end / 2;

	while (end > 1)
	{
		struct grub_refs_part item;
		grub_uint32_t i;

		if (start)
			i = --start;
		else
		{
			item = p[--end];
			p[end] = p[0];
			p[0] = item;
			i = 0;
		}
		item = p[i];
		while (i < end / 2)
		{
			grub_uint32_t child = 2 * i + 1;

			if (child + 1 < end && grub_refs_part_before(&p[child], &p[child + 1]))
				child++;
			if (!grub_refs_part_before(&item, &p[child]))
				break;
			p[i] = p[child];
			i = child;
		}
		p[i] = item;
	}
}

/* Validate all offsets before using the declared total for allocation.
   Compact the joined values in place, keeping one owner even on failure. */
static grub_err_t
grub_refs_join_parts(struct grub_refs_attr_ctx *c)
{
	struct grub_refs_part *p = c->parts;
	grub_uint32_t i, j, n = 0;

	grub_refs_sort_parts(p, c->count);
	for (i = 0; i < c->count; i = j)
	{
		grub_uint32_t end = 0, k;

		for (j = i; j < c->count && p[j].kind == p[i].kind && p[j].elem == p[i].elem
			&& p[j].parent == p[i].parent; j++)
		{
			if (p[j].total != p[i].total || p[j].offset != end)
				goto corrupt;
			end += p[j].size;
		}
		if (end != p[i].total)
			goto corrupt;
		if (j > i + 1)
		{
			grub_uint8_t *value = grub_realloc(p[i].value, end);
			if (!value)
				return grub_errno;
			p[i].value = value;
			p[i].size = end;
			for (k = i + 1; k < j; k++)
			{
				grub_memcpy(value + p[k].offset, p[k].value, p[k].size);
				grub_free(p[k].value);
				p[k].value = NULL;
			}
		}
		if (n != i)
		{
			p[n] = p[i];
			p[i].value = NULL;
		}
		n++;
	}
	c->count = n;
	return GRUB_ERR_NONE;

corrupt:
	return grub_error(GRUB_ERR_BAD_FS, "refs: inconsistent attribute fragments");
}

static void
grub_refs_free_parts(struct grub_refs_attr_ctx *c)
{
	grub_uint32_t i;
	for (i = 0; i < c->count; i++)
		grub_free(c->parts[i].value);
	grub_free(c->parts);
}

static int
grub_refs_record_attrs(struct grub_refs_data *data, const grub_uint8_t *record,
	grub_uint32_t record_size, struct grub_refs_attr_ctx *ctx)
{
	grub_uint32_t basic;

	if (record_size < 0x10)
		goto corrupt;
	if (data->v1 && refs_get32(record + 0x0C) != 0x110)
		goto corrupt;
	switch (refs_get32(record + 0x0C))
	{
	case 0x110:
	case 0x180:
		ctx->simple = 1;
		break;
	case 0x1C0:
	case 0x1E0:
		break;
	default:
		if (ctx->tag_only)
			return 0;
		grub_error(GRUB_ERR_NOT_IMPLEMENTED_YET, "refs: unsupported file record schema");
		return -1;
	}
	basic = refs_get32(record);
	if (basic < 0x10 || basic > record_size || record_size - basic < data->table_min + 4)
		goto corrupt;
	return grub_refs_iter_table(data, record + basic, record_size - basic, 0, grub_refs_attr_hook, ctx);

corrupt:
	grub_error(GRUB_ERR_BAD_FS, "refs: invalid attribute table");
	return -1;
}

static void grub_refs_sort_extents(struct grub_refs_extent *ext, grub_size_t count,
	struct grub_file_map_context *ctx);

static void grub_refs_free_extents(struct grub_refs_stream *st);

/* A child wins wherever it has an extent, including a hole or tombstone.
   Split an inherited extent at child boundaries, advancing its digest array
   and physical address together. */
static int
grub_refs_slice(struct grub_refs_stream *out, const struct grub_refs_extent *src,
	grub_uint64_t start, grub_uint64_t end)
{
	struct grub_refs_extent piece = *src;
	grub_uint64_t skip = start - src->vcn;
	grub_uint32_t stride = out->data->v1 ? 8 : out->data->cluster_size == 4096 ? 4 : 32;
	const grub_uint8_t *digests = src->digests;

	piece.vcn = start;
	piece.count = end - start;
	if (piece.zero_flags & GRUB_FILE_MAP_HOLE)
		piece.block = 0;
	else if (piece.zero_flags && !grub_refs_valid_run(out->data, src->block, src->count))
		piece.block = 0;
	else
		piece.block += skip;
	if (digests)
		digests += skip * stride;
	return grub_refs_append_extent(out, &piece, digests,
		digests ? (grub_uint32_t) (piece.count * stride) : 0);
}

/* Sweep starts in VCN order. A min-heap of active extents gives the
   nearest layer. Expired ancestors can be discarded when they surface. */
static grub_err_t
grub_refs_overlay(struct grub_refs_stream *st)
{
	struct grub_refs_stream out = { 0 };
	const struct grub_refs_extent **heap, *prev = NULL;
	grub_uint32_t i = 0, n = 0;
	grub_uint64_t pos = 0, start = 0;

	out.data = st->data;
	heap = grub_calloc(st->ext_len, sizeof(*heap));
	if (!heap)
		return grub_errno;
	grub_refs_sort_extents(st->ext, st->ext_len, NULL);
	while (i < st->ext_len || n)
	{
		const struct grub_refs_extent *top;
		grub_uint64_t next;

		while (i < st->ext_len && st->ext[i].vcn == pos)
		{
			grub_uint32_t j = n++;
			while (j && heap[(j - 1) / 2]->layer > st->ext[i].layer)
			{
				heap[j] = heap[(j - 1) / 2];
				j = (j - 1) / 2;
			}
			heap[j] = &st->ext[i++];
		}
		while (n && heap[0]->vcn + heap[0]->count <= pos)
		{
			const struct grub_refs_extent *last = heap[--n];
			grub_uint32_t j = 0;

			while (j < n / 2)
			{
				grub_uint32_t child = j * 2 + 1;
				if (child + 1 < n && heap[child + 1]->layer < heap[child]->layer)
					child++;
				if (last->layer <= heap[child]->layer)
					break;
				heap[j] = heap[child];
				j = child;
			}
			heap[j] = last;
		}
		top = n ? heap[0] : NULL;
		if (prev != top)
		{
			if (prev && grub_refs_slice(&out, prev, start, pos))
				goto fail;
			prev = top;
			start = pos;
		}
		next = i < st->ext_len ? st->ext[i].vcn : ~(grub_uint64_t) 0;
		pos = top ? grub_min(next, top->vcn + top->count) : next;
	}
	grub_free(heap);
	grub_refs_free_extents(st);
	st->ext = out.ext;
	st->ext_len = out.ext_len;
	st->ext_cap = out.ext_cap;
	return GRUB_ERR_NONE;

fail:
	grub_free(heap);
	grub_refs_free_extents(&out);
	return grub_errno;
}

static grub_err_t
grub_refs_parse_layer(struct grub_refs_stream *st, const struct grub_refs_part *p,
	int simple, grub_uint32_t layer)
{
	const grub_uint8_t *value = p->value;
	grub_uint32_t payload, flags, i, base = st->ext_len;
	grub_uint64_t size, valid;

	if (p->size < 0x54)
		goto corrupt;
	payload = refs_get32(value);
	if (payload < 0x54 || payload > p->size || p->size - payload < st->data->table_min + 4)
		goto corrupt;
	if (st->data->v1)
	{
		unsigned integrity = refs_get16(value + 0x16);
		if (integrity && integrity != 2)
			return grub_error(GRUB_ERR_NOT_IMPLEMENTED_YET, "refs: unsupported v1 integrity type");
		st->integrity_v1 = integrity != 0;
	}
	flags = refs_get32(value + (simple ? 0x28 : 0x50));
	if (flags & REFS_SUMMARY_ENCRYPTED)
	{
		grub_refs_encrypted();
		return grub_errno;
	}
	if ((flags & ~0x80000000U) != 1 || (!simple && refs_get32(value + 0x2C) != 0x28))
		goto corrupt;
	size = refs_get64(value + (simple ? 0x3C : 0x38));
	valid = refs_get64(value + (simple ? 0x44 : 0x40));
	if (valid > size || size >> 63)
		goto corrupt;
	if (!layer)
	{
		if (size != st->node->size)
			goto corrupt;
		st->valid_size = valid;
		if (flags & 0x80000000U)
			st->node->sparse = 1;
	}
	if (grub_refs_iter_table(st->data, value + payload, p->size - payload,
		st->data->extent_size, grub_refs_extent_hook, st) < 0)
		return grub_errno;
	if (st->ext_len > base)
		grub_refs_sort_extents(st->ext + base, st->ext_len - base, NULL);
	for (i = base; i < st->ext_len; i++)
	{
		st->ext[i].layer = layer;
		if (i > base && st->ext[i].vcn < st->ext[i - 1].vcn + st->ext[i - 1].count)
			return grub_error(GRUB_ERR_BAD_FS, "refs: overlapping extents in one layer");
	}
	return GRUB_ERR_NONE;

corrupt:
	return grub_error(GRUB_ERR_BAD_FS, "refs: invalid stream layer");
}

static grub_err_t
grub_refs_open_parts(struct grub_refs_stream *st, struct grub_refs_attr_ctx *c)
{
	struct grub_refs_part *p = c->parts;
	grub_uint32_t n = c->count, depth = 0, i;
	grub_uint64_t elem = REFS_ELEM_LIVE;

	if (!n)
		goto corrupt;
	if (p->kind == REFS_ATTR_INLINE)
	{
		const grub_uint8_t *v = p->value;
		grub_uint32_t body;

		if (n != 1 || p->size < 0x3C || refs_get32(v)
			|| refs_get16(v + 8) != 12 || refs_get32(v + 12) != 0x30)
			goto corrupt;
		body = refs_get32(v + 4);
		if (body < 0x30 || body > p->size - 12 || refs_get64(v + 32) != st->node->size
			|| st->node->size > body - 0x30 || refs_get64(v + 40) > st->node->size)
			goto corrupt;
		st->valid_size = refs_get64(v + 40);
		st->resident = p->value;
		p->value = NULL;
		st->is_resident = 1;
		return GRUB_ERR_NONE;
	}
	if (!c->simple)
	{
		if (p->kind != REFS_ATTR_HEADER || p->size != 40 || refs_get64(p->value + 8) != n - 1)
			goto corrupt;
		p++;
		n--;
	}
	for (i = 1; i < n; i++)
		if (p[i].elem == p[i - 1].elem)
			goto corrupt;
	/* Only follow the live chain. Other branches are not file data. */
	while (elem != REFS_ELEM_NONE)
	{
		grub_uint32_t lo = 0, hi = n;

		while (lo < hi)
		{
			grub_uint32_t mid = lo + (hi - lo) / 2;
			if (p[mid].elem < elem)
				lo = mid + 1;
			else
				hi = mid;
		}
		if (lo == n || p[lo].elem != elem || !p[lo].value)
			goto corrupt;
		if (grub_refs_parse_layer(st, &p[lo], c->simple, depth++))
			return grub_errno;
		elem = p[lo].parent;
		grub_free(p[lo].value);
		p[lo].value = NULL;	/* marks a visited layer, detecting cycles */
	}
	if (depth > 1 && st->ext_len)
		return grub_refs_overlay(st);
	return GRUB_ERR_NONE;

corrupt:
	return grub_error(GRUB_ERR_BAD_FS, "refs: inconsistent data stream or layer chain");
}

static grub_err_t
grub_refs_stream_setup(struct grub_refs_stream *st,
	const grub_uint8_t *record, grub_uint32_t record_size)
{
	struct grub_refs_attr_ctx ctx = { 0 };

	if (record_size >= 76 && (refs_get32(record + 72) & REFS_FLAG_ENCRYPTED))
	{
		grub_refs_encrypted();
		return grub_errno;
	}
	if (grub_refs_record_attrs(st->data, record, record_size, &ctx) < 0
		|| grub_refs_join_parts(&ctx) || grub_refs_open_parts(st, &ctx))
		goto fail;
	grub_refs_free_parts(&ctx);
	return GRUB_ERR_NONE;

fail:
	grub_refs_free_parts(&ctx);
	return grub_errno;
}

/* A reparse attribute alone does not imply a link. Check its tag. */
static int
grub_refs_record_is_link(struct grub_refs_data *data,
	const grub_uint8_t *record, grub_uint32_t record_size)
{
	struct grub_refs_attr_ctx ctx = { 0 };
	int ret = 0;

	ctx.tag_only = 1;
	if (grub_refs_record_attrs(data, record, record_size, &ctx) < 0 || grub_refs_join_parts(&ctx))
		ret = -1;
	else if (ctx.count && ctx.parts[0].size >= 16)
	{
		grub_uint32_t tag = refs_get32(ctx.parts[0].value + 12);
		ret = tag == REFS_REPARSE_MOUNT_POINT || tag == REFS_REPARSE_SYMLINK
			|| tag == REFS_REPARSE_LX_SYMLINK;
	}
	grub_refs_free_parts(&ctx);
	return ret;
}

/* resolve a hard link (0x40 key in the parent directory tree) */
struct grub_refs_hl_ctx
{
	grub_uint64_t id;
	grub_uint64_t parent;
	grub_uint8_t *record;
	grub_uint32_t record_size;
};

static int
grub_refs_hl_hook(struct grub_refs_data *data __attribute__((unused)),
	int is_index __attribute__((unused)),
	const grub_uint8_t *key, grub_uint16_t key_size,
	const grub_uint8_t *value, grub_uint16_t value_size, void *ctx)
{
	struct grub_refs_hl_ctx *c = ctx;

	if (key_size < 24 || !value)
		return 0;
	if (refs_get16(key) != REFS_KEY_HARDLINK
		|| refs_get64(key + 8) != c->id
		|| refs_get64(key + 16) != c->parent)
		return 0;
	c->record = grub_malloc(value_size);
	if (!c->record)
		return -1;
	grub_memcpy(c->record, value, value_size);
	c->record_size = value_size;
	return 1;
}

static grub_err_t
grub_refs_resolve_hardlink(struct grub_refs_stream *st)
{
	struct grub_refs_hl_ctx ctx;
	struct grub_refs_ref root;

	grub_memset(&ctx, 0, sizeof(ctx));
	ctx.id = st->node->hardlink_id;
	ctx.parent = st->node->oid;

	if (grub_refs_find_tree(st->data, st->node->oid, &root))
		return grub_errno;
	if (grub_refs_walk_tree(st->data, &root, 0, grub_refs_hl_hook, &ctx) < 0)
		return grub_errno;
	if (!ctx.record)
		return grub_error(GRUB_ERR_BAD_FS, "refs: hard link target not found");
	st->hl_record = ctx.record;
	st->hl_record_size = ctx.record_size;
	return GRUB_ERR_NONE;
}

/*
 * Directory iteration (fshelp).
 */

static char *
grub_refs_read_symlink(grub_fshelp_node_t node __attribute__((unused)))
{
	/* reparse points are exposed as regular entries */
	return NULL;
}

#define REFS_UPCASE_BYTES 0x20000
#define REFS_KEY_OWN 0x10
#define REFS_CASE_SENSITIVE 2

struct grub_refs_upcase_ctx
{
	grub_uint8_t *buf;
	grub_uint32_t row, bytes, piece;
};

static grub_ssize_t grub_refs_read(grub_file_t file, char *buf, grub_size_t len);

/* On 1.x the table is the first eight blocks of an embedded stream. Its
   summary may be empty, so use just the extent tree and integrity type. */
static int
grub_refs_upcase_v1(struct grub_refs_data *data, const grub_uint8_t *v,
	grub_uint16_t len, struct grub_refs_upcase_ctx *c)
{
	struct grub_refs_stream st = { 0 };
	struct grub_fshelp_node node = { 0 };
	struct grub_file file = { 0 };
	grub_uint32_t off, i;
	int ret = -1;

	if (len < 0x28 || refs_get32(v + 12) != 0x120)
		goto corrupt;
	off = refs_get32(v);
	if (off < 0x28 || off >= len || (refs_get16(v + 0x16) && refs_get16(v + 0x16) != 2))
		goto corrupt;
	st.integrity_v1 = refs_get16(v + 0x16) != 0;
	st.data = data;
	st.node = &node;
	file.data = &st;
	file.size = st.valid_size = REFS_UPCASE_BYTES;
	if (grub_refs_iter_table(data, v + off, len - off, data->extent_size, grub_refs_extent_hook, &st) < 0)
		goto fail;
	grub_refs_sort_extents(st.ext, st.ext_len, NULL);
	for (i = 1; i < st.ext_len; i++)
		if (st.ext[i].vcn < st.ext[i - 1].vcn + st.ext[i - 1].count)
			goto corrupt;
	if (grub_refs_read(&file, (char *) c->buf, REFS_UPCASE_BYTES) != REFS_UPCASE_BYTES)
		goto fail;
	c->bytes = REFS_UPCASE_BYTES;
	ret = 1;
	goto fail;

corrupt:
	grub_error(GRUB_ERR_BAD_FS, "refs: invalid UpCase stream");
fail:
	grub_refs_free_extents(&st);
	return ret;
}

static int
grub_refs_upcase_hook(struct grub_refs_data *data, int is_index __attribute__((unused)),
	const grub_uint8_t *key, grub_uint16_t key_size,
	const grub_uint8_t *value, grub_uint16_t size, void *ctx)
{
	struct grub_refs_upcase_ctx *c = ctx;

	if (data->v1)
	{
		if (key_size != 8 || refs_get64(key) != 0x530)
			return 0;
		return grub_refs_upcase_v1(data, value, size, c);
	}
	if (key_size != 4 || refs_get32(key) != c->row)
		goto corrupt;
	if (!c->row)
	{
		if (size != 12 || grub_memcmp(value, "Upcase Table", 12))
			goto corrupt;
	}
	else if (c->row == 1)
	{
		if (size != 4 || refs_get32(value) != 65536)
			goto corrupt;
	}
	else
	{
		if (c->row == 2)
			c->piece = size;
		if (!size || size > REFS_UPCASE_BYTES - c->bytes || size > c->piece
			|| (size != c->piece && c->bytes + size != REFS_UPCASE_BYTES))
			goto corrupt;
		grub_memcpy(c->buf + c->bytes, value, size);
		c->bytes += size;
	}
	c->row++;
	return 0;

corrupt:
	grub_error(GRUB_ERR_BAD_FS, "refs: invalid UpCase row");
	return -1;
}

/* ASCII must be invariant except for a-z. No alias may introduce a path
   separator or a surrogate. Each folded unit has at most one partner. */
static int
grub_refs_valid_upcase(const grub_uint8_t *map)
{
	grub_uint8_t *seen = grub_zalloc(65536 / 8);
	grub_uint32_t i;

	if (!seen)
		return 0;
	for (i = 0; i < 65536; i++)
	{
		unsigned u = refs_get16(map + 2 * i);
		unsigned bit = 1U << (u & 7);

		if (i < 128 ? u != (i >= 'a' && i <= 'z' ? i - 32 : i) : u < 128)
			goto fail;
		if (u == i)
			continue;
		if ((i >= 0xD800 && i <= 0xDFFF) || (u >= 0xD800 && u <= 0xDFFF)
			|| refs_get16(map + 2 * u) != u || (seen[u >> 3] & bit))
			goto fail;
		seen[u >> 3] |= (grub_uint8_t) bit;
	}
	grub_free(seen);
	return 1;

fail:
	grub_free(seen);
	return 0;
}

static grub_err_t
grub_refs_load_upcase(struct grub_refs_data *data)
{
	grub_uint8_t *buf = grub_malloc(REFS_UPCASE_BYTES);
	unsigned copy;

	if (!buf)
		return grub_errno;
	for (copy = 0; copy < (data->v1 ? 1U : 2U); copy++)
	{
		struct grub_refs_upcase_ctx c = { 0 };
		struct grub_refs_ref root;

		c.buf = buf;
		if (!grub_refs_find_tree(data, data->v1 ? REFS_OID_VOLUME_INFO : 7 + copy, &root)
			&& grub_refs_walk_tree(data, &root, 0, grub_refs_upcase_hook, &c) >= 0
			&& c.bytes == REFS_UPCASE_BYTES && grub_refs_valid_upcase(buf))
		{
			data->upcase = buf;
			return GRUB_ERR_NONE;
		}
		if (grub_errno == GRUB_ERR_OUT_OF_MEMORY)
			goto fail;
		grub_errno = GRUB_ERR_NONE;
	}
	grub_error(GRUB_ERR_BAD_FS, "refs: no valid UpCase table");
fail:
	grub_free(buf);
	return grub_errno;
}

/* The directory's own standard information starts at +0x28. */
static int
grub_refs_case_insensitive(const grub_uint8_t *value, grub_uint16_t size)
{
	return size >= 0x50 && !(refs_get32(value + 0x4C) & REFS_CASE_SENSITIVE);
}

struct grub_refs_dirent_ctx
{
	grub_fshelp_iterate_dir_hook_t hook;
	void *hook_data;
	int insensitive;
};

static int
grub_refs_dirent_hook(struct grub_refs_data *data,
	int is_index __attribute__((unused)),
	const grub_uint8_t *key, grub_uint16_t key_size,
	const grub_uint8_t *value, grub_uint16_t value_size, void *ctx)
{
	struct grub_refs_dirent_ctx *c = ctx;
	struct grub_fshelp_node *node;
	char *name;
	enum grub_fshelp_filetype ftype = GRUB_FSHELP_REG;
	grub_uint16_t dtype;
	grub_uint32_t name_len;
	grub_uint32_t flags;
	grub_uint64_t ft;
	int ret;

	if (key_size == 4 && refs_get16(key) == REFS_KEY_OWN)
	{
		c->insensitive = grub_refs_case_insensitive(value, value_size);
		return 0;
	}
	if (key_size < 6 || !value || refs_get16(key) != REFS_KEY_DIRENT)
		return 0;
	dtype = refs_get16(key + 2);
	name_len = ((grub_uint32_t) key_size - 4) / 2;
	if (!name_len)
		return 0;

	if (dtype == REFS_DIRENT_LONG)
	{
		/* v1 keeps two extra 64-bit fields before the sizes */
		grub_uint16_t szoff = data->v1 ? 104 : 88;
		int is_link;

		/* file record with embedded attributes */
		if (value_size < szoff + 8)
			return 0;
		node = grub_zalloc(sizeof(*node) + value_size);
		if (!node)
			return -1;
		flags = refs_get32(value + 72);
		/* the timestamps are in the Write/Change/Access order. */
		ft = refs_get64(value + 48);
		node->type = REFS_NODE_REG;
		node->size = refs_get64(value + szoff);
		node->record_size = value_size;
		grub_memcpy(node->record, value, value_size);
		if (flags & REFS_FLAG_REPARSE)
		{
			is_link = grub_refs_record_is_link(data, value, value_size);
			if (is_link < 0)
			{
				grub_free(node);
				return -1;
			}
			node->reparse = is_link;
		}
	}
	else if (dtype == REFS_DIRENT_SHORT)
	{
		/* v1 has no hard link id and starts with the object id */
		grub_uint16_t oidoff = data->v1 ? 0 : 8;

		/* directory, hard link or short-form file */
		if (value_size < 72)
			return 0;
		node = grub_zalloc(sizeof(*node));
		if (!node)
			return -1;
		flags = refs_get32(value + 64);
		ft = refs_get64(value + 24);
		node->oid = refs_get64(value + oidoff);
		if (flags & REFS_FLAG_DIRECTORY)
		{
			node->type = REFS_NODE_DIR;
			ftype = GRUB_FSHELP_DIR;
		}
		else
		{
			node->hardlink_id = data->v1 ? 0 : refs_get64(value);
			node->size = refs_get64(value + 56);
			node->type = node->hardlink_id ? REFS_NODE_HARDLINK : REFS_NODE_SHORT;
		}
	}
	else
		return 0;

	node->data = data;
	node->sparse = (flags & REFS_FLAG_SPARSE) ? 1 : 0;
	node->encrypted = (flags & REFS_FLAG_ENCRYPTED) != 0;
	node->mtime = grub_refs_filetime_to_unix(ft);

	name = grub_refs_get_utf8(key + 4, name_len);
	if (!name)
	{
		grub_free(node);
		return -1;
	}

	ret = c->hook(name, ftype | (c->insensitive ? GRUB_FSHELP_CASE_INSENSITIVE : 0), node, c->hook_data);
	grub_free(name);
	return ret;
}

static int
grub_refs_iterate_dir(grub_fshelp_node_t dir,
	grub_fshelp_iterate_dir_hook_t hook, void *hook_data)
{
	struct grub_refs_dirent_ctx ctx = { hook, hook_data, 0 };
	struct grub_refs_ref root;

	if (dir->type != REFS_NODE_DIR)
		return 0;
	if (grub_refs_find_tree(dir->data, dir->oid, &root))
		return 0;
	return grub_refs_walk_tree(dir->data, &root, 0, grub_refs_dirent_hook, &ctx) > 0;
}

struct grub_refs_lookup_ctx
{
	grub_uint16_t name[255];
	grub_size_t length;
	const grub_uint8_t *upcase;
	int scan, insensitive, ambiguous;
	struct grub_fshelp_node *node;
	enum grub_fshelp_filetype type;
};

static unsigned
grub_refs_fold(const struct grub_refs_lookup_ctx *c, unsigned u)
{
	if (c->upcase)
		return refs_get16(c->upcase + 2 * u);
	return u >= 'a' && u <= 'z' ? u - 32 : u;
}

/* Compare the folded UTF-16 units first, then the raw units. The name
   subtype (full record or reference) is not part of the sort order. */
static int
grub_refs_name_compare(const grub_uint8_t *key, grub_uint16_t size, void *ctx)
{
	struct grub_refs_lookup_ctx *c = ctx;
	grub_size_t i, n;
	grub_uint16_t type;
	int tie = 0;

	if (size < 4 || (size & 1))
		return 2;
	type = refs_get16(key);
	if (type != REFS_KEY_DIRENT)
		return REFS_KEY_DIRENT < type ? -1 : 1;
	n = (size - 4) / 2;
	for (i = 0; i < n && i < c->length; i++)
	{
		unsigned a = c->name[i], b = refs_get16(key + 4 + 2 * i);

		if (a == b)
			continue;
		if (!tie)
			tie = a < b ? -1 : 1;
		a = grub_refs_fold(c, a);
		b = grub_refs_fold(c, b);
		if (a != b)
			return a < b ? -1 : 1;
	}
	if (n != c->length)
		return c->length < n ? -1 : 1;
	return tie;
}

static int
grub_refs_lookup_found(const char *name __attribute__((unused)),
	enum grub_fshelp_filetype type, grub_fshelp_node_t node, void *ctx)
{
	struct grub_refs_lookup_ctx *c = ctx;

	grub_free(c->node);
	c->node = node;
	c->type = type & GRUB_FSHELP_TYPE_MASK;
	return 1;
}

static int
grub_refs_lookup_hook(struct grub_refs_data *data, int is_index,
	const grub_uint8_t *key, grub_uint16_t key_size,
	const grub_uint8_t *value, grub_uint16_t value_size, void *ctx)
{
	struct grub_refs_lookup_ctx *c = ctx;
	struct grub_refs_dirent_ctx dirctx = { grub_refs_lookup_found, ctx, 0 };
	grub_size_t i;
	int exact = 1, ret;

	if (key_size == 4 && refs_get16(key) == REFS_KEY_OWN)
	{
		if (c->scan)
			c->insensitive = grub_refs_case_insensitive(value, value_size);
		return 0;
	}
	if (key_size != 4 + c->length * 2 || refs_get16(key) != REFS_KEY_DIRENT || !value)
		return 0;
	for (i = 0; i < c->length; i++)
	{
		unsigned a = c->name[i], b = refs_get16(key + 4 + 2 * i);

		if (a == b)
			continue;
		if (!c->insensitive || grub_refs_fold(c, a) != grub_refs_fold(c, b))
			return 0;
		exact = 0;
	}
	if (!exact && c->node)
	{
		c->ambiguous = 1;
		return 0;
	}
	ret = grub_refs_dirent_hook(data, is_index, key, key_size, value, value_size, &dirctx);
	if (ret <= 0)
		return ret;
	if (exact)
		c->ambiguous = 0;
	return exact;	/* a later exact match wins over a folded candidate */
}

static grub_err_t
grub_refs_lookup_file(grub_fshelp_node_t dir, const char *name,
	grub_fshelp_node_t *found, enum grub_fshelp_filetype *type)
{
	struct grub_refs_lookup_ctx c = { 0 };
	struct grub_refs_data *data = dir->data;
	struct grub_refs_ref root;
	const grub_uint8_t *src = (const grub_uint8_t *) name;
	grub_uint32_t code = 0;
	int pending = 0, unicode = 0, bad_map = 0;

	/* Reject malformed UTF-8 instead of matching a replacement character. */
	for (; *src; src++)
	{
		if (!grub_utf8_process(*src, &code, &pending))
			goto missing;
		if (pending)
			continue;
		if (code > 0x10FFFF || (code >= 0xD800 && code <= 0xDFFF)
			|| c.length + (code >= 0x10000 ? 2 : 1) > ARRAY_SIZE(c.name))
			goto missing;
		if (code >= 128)
			unicode = 1;
		if (code >= 0x10000)
		{
			c.name[c.length++] = GRUB_UTF16_UPPER_SURROGATE(code);
			c.name[c.length++] = GRUB_UTF16_LOWER_SURROGATE(code);
		}
		else
			c.name[c.length++] = (grub_uint16_t) code;
	}
	if (pending || !c.length)
		goto missing;
	if (grub_refs_find_tree(data, dir->oid, &root))
		goto fail;
	/* Valid UpCase tables never map non-ASCII onto ASCII. */
	if (unicode && !data->upcase && grub_refs_load_upcase(data))
	{
		if (grub_errno == GRUB_ERR_OUT_OF_MEMORY)
			goto fail;
		bad_map = 1;
		grub_errno = GRUB_ERR_NONE;
	}
	c.upcase = data->upcase;
	if (grub_refs_search_tree(data, &root, grub_refs_name_compare, grub_refs_lookup_hook, &c) < 0)
		goto fail;
	if (!c.node)
	{
		/* In tree order the directory's own record precedes the names.
		   Missing flags permit exact matches only. */
		c.scan = !bad_map;
		if (grub_refs_walk_tree(data, &root, 0, grub_refs_lookup_hook, &c) < 0)
			goto fail;
	}
	if (c.ambiguous)
	{
		grub_error(GRUB_ERR_BAD_FS, "refs: multiple names match ignoring case");
		goto fail;
	}
	if (!c.node && bad_map)
	{
		grub_error(GRUB_ERR_BAD_FS, "refs: no valid UpCase table");
		goto fail;
	}
	if (!c.node)
		goto missing;
	*found = c.node;
	*type = c.type;
	return GRUB_ERR_NONE;

missing:
	grub_error(GRUB_ERR_FILE_NOT_FOUND, "file `%s' not found", name);
fail:
	grub_free(c.node);
	return grub_errno;
}

/* context + hook adapter for directory listing */
struct grub_refs_dir_ctx
{
	grub_fs_dir_hook_t hook;
	void *hook_data;
};

static void
grub_refs_node_info(grub_fshelp_node_t node, struct grub_dirhook_info *info)
{
	grub_memset(info, 0, sizeof(*info));
	info->dir = node->type == REFS_NODE_DIR;
	info->symlink = node->reparse;
	info->mtimeset = 1;
	info->mtime = node->mtime;
	/* Only directories carry an object id; a regular file's oid field
	   is its parent's, which would alias every file in one directory
	   into a single identity.  */
	if (info->dir)
	{
		info->inodeset = 1;
		info->inode = node->oid;
	}
	if (!info->dir && !info->symlink)
	{
		info->sizeset = 1;
		info->size = node->size;
	}
}

static int
grub_refs_dir_iter(const char *filename, enum grub_fshelp_filetype filetype,
	grub_fshelp_node_t node, void *data)
{
	struct grub_refs_dir_ctx *ctx = data;
	struct grub_dirhook_info info;

	grub_refs_node_info(node, &info);
	info.case_insensitive = (filetype & GRUB_FSHELP_CASE_INSENSITIVE) != 0;
	grub_free(node);
	return ctx->hook(filename, &info, ctx->hook_data);
}

static grub_err_t
grub_refs_lookup_path(grub_device_t device, const char *path,
	struct grub_refs_dir_ctx *ctx, struct grub_dirhook_info *info)
{
	struct grub_refs_data *data;
	struct grub_fshelp_node root;
	struct grub_fshelp_node *fdiro = NULL;

	data = grub_refs_mount(device->disk);
	if (!data)
		return grub_errno;

	grub_memset(&root, 0, sizeof(root));
	root.data = data;
	root.type = REFS_NODE_DIR;
	root.oid = REFS_OID_ROOT_DIR;

	if (grub_fshelp_find_file_lookup(path, &root, &fdiro, grub_refs_lookup_file,
		grub_refs_read_symlink, info ? GRUB_FSHELP_UNKNOWN : GRUB_FSHELP_DIR))
		goto out;
	if (info)
		grub_refs_node_info(fdiro, info);
	else
		grub_refs_iterate_dir(fdiro, grub_refs_dir_iter, ctx);

out:
	if (fdiro && fdiro != &root)
		grub_free(fdiro);
	grub_refs_unmount(data);
	return grub_errno;
}

static grub_err_t
grub_refs_dir(grub_device_t device, const char *path,
	grub_fs_dir_hook_t hook, void *hook_data)
{
	struct grub_refs_dir_ctx ctx = { hook, hook_data };
	return grub_refs_lookup_path(device, path, &ctx, NULL);
}

static grub_err_t
grub_refs_stat(grub_device_t device, const char *path, struct grub_dirhook_info *info)
{
	return grub_refs_lookup_path(device, path, NULL, info);
}

static void
grub_refs_free_extents(struct grub_refs_stream *st)
{
	grub_uint32_t i;

	for (i = 0; i < st->ext_len; i++)
		grub_free(st->ext[i].digests);
	grub_free(st->ext);
	grub_free(st->verify_buf);
	grub_free(st->resident);
	st->ext = NULL;
	st->ext_cap = st->ext_len = 0;
	st->verify_buf = st->resident = NULL;
	st->is_resident = 0;
}

static grub_err_t
grub_refs_open(struct grub_file *file, const char *name)
{
	struct grub_refs_data *data;
	struct grub_fshelp_node root;
	struct grub_fshelp_node *fdiro = NULL;
	struct grub_refs_stream *st = NULL;

	data = grub_refs_mount(file->device->disk);
	if (!data)
		return grub_errno;

	grub_memset(&root, 0, sizeof(root));
	root.data = data;
	root.type = REFS_NODE_DIR;
	root.oid = REFS_OID_ROOT_DIR;

	grub_fshelp_find_file_lookup(name, &root, &fdiro, grub_refs_lookup_file,
		grub_refs_read_symlink, GRUB_FSHELP_REG);
	if (grub_errno)
		goto fail;

	if (fdiro->encrypted)
	{
		grub_refs_encrypted();
		goto fail;
	}
	st = grub_zalloc(sizeof(*st));
	if (!st)
		goto fail;
	st->data = data;
	st->node = fdiro;

	if (fdiro->type == REFS_NODE_REG)
	{
		if (grub_refs_stream_setup(st, fdiro->record, fdiro->record_size))
			goto fail;
	}
	else if (fdiro->type == REFS_NODE_HARDLINK)
	{
		grub_uint32_t flags;
		int is_link;

		if (grub_refs_resolve_hardlink(st))
			goto fail;
		if (st->hl_record_size >= 96)
		{
			fdiro->size = refs_get64(st->hl_record + 88);
			flags = refs_get32(st->hl_record + 72);
			fdiro->sparse = (flags & REFS_FLAG_SPARSE) ? 1 : 0;
			if (flags & REFS_FLAG_REPARSE)
			{
				is_link = grub_refs_record_is_link(data, st->hl_record, st->hl_record_size);
				if (is_link < 0)
					goto fail;
				fdiro->reparse = is_link;
			}
		}
		if (grub_refs_stream_setup(st, st->hl_record, st->hl_record_size))
			goto fail;
	}
	else if (fdiro->type == REFS_NODE_SHORT)
	{
		if (fdiro->size)
		{
			grub_error(GRUB_ERR_NOT_IMPLEMENTED_YET, "refs: short-form file record not supported");
			goto fail;
		}
	}
	else
	{
		grub_error(GRUB_ERR_BAD_FILE_TYPE, "not a regular file");
		goto fail;
	}

	file->data = st;
	file->size = fdiro->size;
	return GRUB_ERR_NONE;

fail:
	if (st)
	{
		grub_refs_free_extents(st);
		grub_free(st->hl_record);
		grub_free(st);
	}
	if (fdiro && fdiro != &root)
		grub_free(fdiro);
	grub_refs_unmount(data);
	return grub_errno;
}

/* Verify complete integrity units, even for a short or unaligned read.
   Hooks see only the requested bytes, after verification. */
static grub_err_t
grub_refs_read_verified(grub_file_t file, const struct grub_refs_extent *ext,
	grub_uint64_t offset, grub_size_t len, char *buf)
{
	struct grub_refs_stream *st = file->data;
	struct grub_refs_data *data = st->data;
	unsigned type = data->cluster_size == 4096 ? 1 : 2;
	grub_uint32_t unit = type == 1 ? 4096 : 16384;

	if (!st->verify_buf)
	{
		st->verify_buf = grub_malloc(unit);
		if (!st->verify_buf)
			return grub_errno;
	}
	while (len)
	{
		grub_uint32_t skip = (grub_uint32_t) (offset & (unit - 1));
		grub_uint32_t index = (grub_uint32_t) (offset >> (type == 1 ? 12 : 14));
		const grub_uint8_t *digest = ext->digests + index * type * 4;
		grub_uint64_t expected = type == 1 ? refs_get32(digest) : refs_get64(digest);
		grub_uint32_t n = (grub_uint32_t) grub_min(len, unit - skip);

		if (grub_refs_read_data(data, ext->block, offset - skip, unit, (char *) st->verify_buf, NULL, NULL))
			return grub_errno;
		if (grub_refs_checksum(type, st->verify_buf, unit) != expected)
			return grub_error(GRUB_ERR_READ_ERROR, "refs: file data checksum mismatch");
		grub_memcpy(buf, st->verify_buf + skip, n);
		if (file->read_hook)
		{
			struct grub_refs_map_entry *entry;
			grub_err_t err = GRUB_ERR_NONE;
			grub_uint64_t physical, at;

			if (!grub_refs_lookup_map(data, ext->block + (offset >> data->cluster_shift), &entry, &physical))
				return grub_error(GRUB_ERR_BAD_FS, "refs: unmapped integrity unit");
			at = (physical << data->cluster_shift) + (offset & (data->cluster_size - 1));
			if (entry && entry->compact)
			{
				if (file->read_hook == grub_file_progress_hook)
					err = file->read_hook(0, 0, n, buf, file->read_hook_data);
			}
			else
				err = file->read_hook(grub_partition_get_start(data->disk->partition) + (at >> GRUB_DISK_SECTOR_BITS),
					(unsigned) (at & (GRUB_DISK_SECTOR_SIZE - 1)), n, buf, file->read_hook_data);
			if (err)
				return err;
		}
		offset += n;
		len -= n;
		buf += n;
	}
	return GRUB_ERR_NONE;
}

static grub_ssize_t
grub_refs_read(grub_file_t file, char *buf, grub_size_t len)
{
	struct grub_refs_stream *st = file->data;
	struct grub_refs_data *data = st->data;
	grub_uint64_t pos = file->offset;
	grub_size_t remaining = pos >= st->valid_size ? 0 :
		(grub_size_t) grub_min(st->valid_size - pos, len);
	grub_size_t tail = len - remaining;
	char *p = buf;

	if (st->is_resident)
	{
		if (remaining)
			grub_memcpy(p, st->resident + 0x3C + pos, remaining);
		grub_memset(p + remaining, 0, tail);
		if (file->read_hook && file->read_hook == grub_file_progress_hook
			&& file->read_hook(0, 0, (unsigned) len, buf, file->read_hook_data))
			return -1;
		return (grub_ssize_t) len;
	}

	while (remaining)
	{
		const struct grub_refs_extent *hit = NULL;
		grub_uint64_t next_start = ~(grub_uint64_t) 0;
		grub_size_t step;
		grub_uint32_t i;

		if (pos >= st->hole_start && pos < st->hole_end)
			next_start = st->hole_end;
		else
		{
			/* Sequential reads hit the current or following extent.
			   Binary search also locates the end of a sparse hole. */
			for (i = 0; i < 2 && st->hint + i < st->ext_len; i++)
			{
				const struct grub_refs_extent *e = &st->ext[st->hint + i];
				grub_uint64_t start = e->vcn << data->cluster_shift;
				grub_uint64_t end = start + (e->count << data->cluster_shift);

				if (pos >= start && pos < end)
				{
					hit = e;
					st->hint += i;
					break;
				}
			}
			if (!hit)
			{
				grub_uint32_t lo = 0, hi = st->ext_len;
				grub_uint64_t vcn = pos >> data->cluster_shift;
				while (lo < hi)
				{
					grub_uint32_t mid = lo + (hi - lo) / 2;
					if (st->ext[mid].vcn <= vcn)
						lo = mid + 1;
					else
						hi = mid;
				}
				if (lo < st->ext_len)
					next_start = st->ext[lo].vcn << data->cluster_shift;
				if (lo && vcn - st->ext[lo - 1].vcn < st->ext[lo - 1].count)
				{
					st->hint = lo - 1;
					hit = &st->ext[lo - 1];
				}
				else if (st->node->sparse)
				{
					st->hole_start = lo ? (st->ext[lo - 1].vcn + st->ext[lo - 1].count)
						<< data->cluster_shift : 0;
					st->hole_end = lo < st->ext_len ? next_start : file->size;
				}
			}
		}

		if (hit)
			next_start = (hit->vcn + hit->count) << data->cluster_shift;
		else if (!st->node->sparse)
		{
			grub_error(GRUB_ERR_BAD_FS, "refs: missing file extent");
			return -1;
		}
		step = (grub_size_t) grub_min(next_start - pos, remaining);
		if (hit && !hit->zero_flags)
		{
			grub_uint64_t start = hit->vcn << data->cluster_shift;

			if (hit->digests ? grub_refs_read_verified(file, hit, pos - start, step, p)
				: grub_refs_read_data(data, hit->block, pos - start, step, p,
					file->read_hook, file->read_hook_data))
				return -1;
		}
		else
		{
			grub_memset(p, 0, step);
			if (file->read_hook && file->read_hook == grub_file_progress_hook
				&& file->read_hook(0, 0, (unsigned) step, p, file->read_hook_data))
				return -1;
		}

		p += step;
		pos += step;
		remaining -= step;
	}

	if (tail)
	{
		grub_memset(p, 0, tail);
		if (file->read_hook && file->read_hook == grub_file_progress_hook
			&& file->read_hook(0, 0, (unsigned) tail, p, file->read_hook_data))
			return -1;
	}
	return (grub_ssize_t) len;
}

static grub_err_t
grub_refs_close(grub_file_t file)
{
	struct grub_refs_stream *st = file->data;
	struct grub_refs_data *data = st->data;

	grub_refs_free_extents(st);
	grub_free(st->hl_record);
	grub_free(st->node);
	grub_free(st);
	grub_refs_unmount(data);
	return GRUB_ERR_NONE;
}

/* volume label: key type 0x510 in the 0x500 tree */
static int
grub_refs_label_hook(struct grub_refs_data *data __attribute__((unused)),
	int is_index __attribute__((unused)),
	const grub_uint8_t *key, grub_uint16_t key_size,
	const grub_uint8_t *value, grub_uint16_t value_size, void *ctx)
{
	char **label = ctx;

	if (key_size < 2 || refs_get16(key) != REFS_KEY_LABEL || !value || value_size < 2)
		return 0;
	*label = grub_refs_get_utf8(value, value_size / 2);
	return 1;
}

static grub_err_t
grub_refs_label(grub_device_t device, char **label)
{
	struct grub_refs_data *data;
	struct grub_refs_ref root;

	*label = 0;
	data = grub_refs_mount(device->disk);
	if (!data)
		return grub_errno;

	if (grub_refs_find_tree(data, REFS_OID_VOLUME_INFO, &root) == GRUB_ERR_NONE)
		grub_refs_walk_tree(data, &root, 0, grub_refs_label_hook, label);

	/* a missing label is not an error */
	grub_errno = GRUB_ERR_NONE;
	grub_refs_unmount(data);
	return GRUB_ERR_NONE;
}

static grub_err_t
grub_refs_uuid(grub_device_t device, char **uuid)
{
	grub_uint8_t bs[512];

	*uuid = 0;
	if (grub_disk_read(device->disk, 0, 0, sizeof(bs), bs))
		return grub_errno;
	if (grub_memcmp(bs + 0x3, "ReFS", 4) != 0
		|| grub_memcmp(bs + 0x10, "FSRS", 4) != 0)
		return grub_error(GRUB_ERR_BAD_FS, "not a ReFS filesystem");

	*uuid = grub_xasprintf("%016llx", (unsigned long long) refs_get64(bs + 0x38));
	return grub_errno;
}

/* In-place heapsort keeps memory bounded and polls during metadata ordering. */
static void
grub_refs_sort_extents (struct grub_refs_extent *ext, grub_size_t count,
	struct grub_file_map_context *ctx)
{
	grub_size_t start = count / 2;
	grub_size_t end = count;

	while (end > 1)
	{
		grub_size_t root;
		struct grub_refs_extent value;

		if (ctx && grub_file_map_cancelled (ctx))
			return;
		if (start)
			start--;
		else
		{
			end--;
			value = ext[end];
			ext[end] = ext[0];
			ext[0] = value;
		}
		root = start;
		value = ext[root];
		while (root < end / 2)
		{
			grub_size_t child = root * 2 + 1;

			if (ctx && grub_file_map_cancelled (ctx))
				return;
			if (child + 1 < end && ext[child].vcn < ext[child + 1].vcn)
				child++;
			if (value.vcn >= ext[child].vcn)
				break;
			ext[root] = ext[child];
			root = child;
		}
		ext[root] = value;
	}
}

static grub_err_t
grub_refs_map_storage (struct grub_refs_data *data, struct grub_file_map_context *ctx, grub_uint64_t pos,
	grub_uint64_t length, grub_uint64_t block)
{
	if (ctx->start > pos)
	{
		grub_uint64_t skip = (ctx->start - pos) & ~((grub_uint64_t) data->cluster_size - 1);

		if (skip >= length)
			return GRUB_ERR_NONE;
		pos += skip;
		length -= skip;
		block += skip >> data->cluster_shift;
	}
	while (length && pos < ctx->end && !grub_file_map_cancelled (ctx))
	{
		struct grub_refs_map_entry *entry;
		struct grub_refs_compression_range *range;
		grub_uint64_t physical;
		grub_uint64_t offset = (block & data->bpc_mask) << data->cluster_shift;
		grub_uint64_t step =
			grub_min (length, ((data->bpc_mask + 1 - (block & data->bpc_mask)) << data->cluster_shift));
		grub_uint32_t range_index = 0;
		int compressed;

		if (!grub_refs_lookup_map (data, block, &entry, &physical))
			return grub_error (GRUB_ERR_BAD_FS, "unmapped ReFS extent");
		compressed = entry && entry->compact;
		if (compressed)
		{
			grub_uint32_t cluster = (grub_uint32_t) (block & data->bpc_mask);
			grub_uint32_t byte_index = cluster >> 3;
			grub_uint32_t bit = cluster & 7;
			grub_uint32_t rank;
			grub_uint8_t byte;

			if (!entry->compact_bitmap || !entry->compact_rank)
				return grub_error (GRUB_ERR_BAD_FS, "missing ReFS compact map");
			byte = entry->compact_bitmap[byte_index];
			if (!(byte & (1U << bit)))
				return grub_error (GRUB_ERR_BAD_FS, "unallocated ReFS compressed cluster");
			rank = entry->compact_rank[byte_index] +
				grub_refs_popcount8 ((grub_uint8_t) (byte & ((1U << bit) - 1)));
			offset = (grub_uint64_t) rank << data->cluster_shift;
			step = grub_min (step, data->cluster_size);
		}
		range = compressed ? grub_refs_find_compression (data, entry->id, offset, &range_index) : NULL;
		if (range)
		{
			struct grub_file_map_storage storage[REFS_MAX_RANGES];
			struct grub_file_map_extent e = { 0 };
			grub_uint64_t within = offset - range->plain_start;
			grub_uint32_t unit = (grub_uint32_t) (within / entry->compact->unit);
			grub_uint32_t in_unit = (grub_uint32_t) (within % entry->compact->unit);
			grub_uint32_t first = unit ? range->ends[unit - 1] : (grub_uint32_t) range->stored_start;
			grub_uint64_t byte = first;
			grub_uint64_t remaining = range->ends[unit] - first;
			unsigned count = 0;
			grub_err_t err;

			if (!remaining || remaining > entry->compact->unit)
				return grub_error (GRUB_ERR_BAD_FS, "invalid ReFS compressed size");
			while (remaining)
			{
				grub_uint64_t p, n = remaining;
				if (grub_file_map_cancelled(ctx))
					return GRUB_ERR_NONE;
				if (count >= REFS_MAX_RANGES || !grub_refs_backing_piece(data, entry->compact, byte, &p, &n))
					return grub_error(GRUB_ERR_BAD_FS, "refs: incomplete compressed backing");
				storage[count].offset = p;
				storage[count].length = n;
				storage[count].address_space = GRUB_FILE_MAP_VOLUME;
				count++;
				byte += n;
				remaining -= n;
			}
			step = grub_min (step, entry->compact->unit - in_unit);
			step = grub_min (step, range->plain_size - within);
			e.logical_offset = pos;
			e.logical_length = step;
			e.decoded_offset = in_unit;
			e.decoded_length =
				grub_min (entry->compact->unit, range->plain_size - (within - in_unit));
			e.flags = GRUB_FILE_MAP_COMPRESSED | GRUB_FILE_MAP_TRANSFORMED;
			e.encoding = entry->compact->format == REFS_COMPRESSION_ZSTD ? "ZSTD" : "LZ4";
			if (range->ends[unit] - first == e.decoded_length)
				e.encoding = "raw unit";
			e.storage = storage;
			e.storage_count = count;
			err = grub_file_map_emit (ctx, &e);
			if (err)
				return err;
		}
		else
		{
			if (compressed)
				return grub_error (GRUB_ERR_BAD_FS, "missing ReFS compressed range");
			if (grub_file_map_simple (
				    ctx, pos, step, GRUB_FILE_MAP_DIRECT, physical << data->cluster_shift))
				return grub_errno;
		}
		if (!step || step % data->cluster_size)
		{
			/* The final file fragment may end within a cluster. */
			if (step == length)
				return GRUB_ERR_NONE;
			return grub_error (GRUB_ERR_BAD_FS, "unaligned ReFS map unit");
		}
		pos += step;
		length -= step;
		block += step >> data->cluster_shift;
	}
	return GRUB_ERR_NONE;
}

/* A hole or tombstone never has usable storage. An unwritten range may
   have a physical allocation, but its LCN is not required for reading. */
static grub_err_t
grub_refs_map_zero(struct grub_refs_data *data, struct grub_file_map_context *ctx,
	const struct grub_refs_extent *ext, grub_uint64_t start, grub_uint64_t length)
{
	struct grub_refs_map_entry *entry;
	grub_uint64_t physical;

	if (ext->zero_flags & GRUB_FILE_MAP_HOLE)
		return grub_file_map_simple(ctx, start, length, ext->zero_flags, 0);
	if (!ext->block || !grub_refs_lookup_map(data, ext->block, &entry, &physical)
		|| physical > (~(grub_uint64_t) 0 >> data->cluster_shift)
		|| (!entry && ext->count > data->linear_limit - ext->block)
		|| (entry && (entry->compact
			|| ext->count > entry->count
			|| (ext->block & data->bpc_mask) > entry->count - ext->count)))
		return grub_file_map_simple(ctx, start, length, GRUB_FILE_MAP_ZERO, 0);
	return grub_file_map_simple(ctx, start, length, ext->zero_flags, physical << data->cluster_shift);
}

static grub_err_t
grub_refs_file_map (grub_file_t file, struct grub_file_map_context *ctx)
{
	struct grub_refs_stream *st = file->data;
	const struct grub_refs_extent *ext = st->ext;
	grub_uint64_t pos = 0, limit = grub_min(ctx->end, st->valid_size);
	grub_uint32_t i;

	if (st->is_resident && limit)
	{
		if (grub_file_map_simple(ctx, 0, limit, GRUB_FILE_MAP_INLINE, 0))
			goto fail;
		pos = limit;
	}
	for (i = 0; i < st->ext_len && pos < limit && !grub_file_map_cancelled(ctx); i++)
	{
		grub_uint64_t start = ext[i].vcn << st->data->cluster_shift;
		grub_uint64_t n;

		if (start >= limit)
			break;
		if (start > pos)
		{
			if (!st->node->sparse)
				return grub_error(GRUB_ERR_BAD_FS, "missing ReFS extent");
			if (grub_file_map_simple(ctx, pos, start - pos, GRUB_FILE_MAP_ZERO | GRUB_FILE_MAP_HOLE, 0))
				goto fail;
		}
		n = grub_min(limit - start, ext[i].count << st->data->cluster_shift);
		pos = start + n;
		if (pos <= ctx->start)
			continue;
		if (ext[i].zero_flags)
		{
			if (grub_refs_map_zero(st->data, ctx, &ext[i], start, n))
				goto fail;
		}
		else if (grub_refs_map_storage(st->data, ctx, start, n, ext[i].block))
			goto fail;
	}
	if (pos < limit && !grub_file_map_cancelled(ctx))
	{
		if (!st->node->sparse)
			return grub_error(GRUB_ERR_BAD_FS, "short ReFS allocation");
		if (grub_file_map_simple(ctx, pos, limit - pos, GRUB_FILE_MAP_ZERO | GRUB_FILE_MAP_HOLE, 0))
			goto fail;
	}
	if (limit < ctx->end && !grub_file_map_cancelled(ctx))
		return grub_file_map_simple(ctx, limit, ctx->end - limit, GRUB_FILE_MAP_ZERO, 0);
fail:
	return grub_errno;
}

static struct grub_fs grub_refs_fs =
{
	.name = "refs",
	.fs_dir = grub_refs_dir,
	.fs_stat = grub_refs_stat,
	.fs_open = grub_refs_open,
	.fs_read = grub_refs_read,
	.fs_map_range = grub_refs_file_map,
	.fs_close = grub_refs_close,
	.fs_label = grub_refs_label,
	.fs_uuid = grub_refs_uuid,
	.next = 0
};

GRUB_MOD_INIT(refs)
{
	grub_refs_fs.mod = mod;
	grub_fs_register(&grub_refs_fs);
}

GRUB_MOD_FINI(refs)
{
	grub_fs_unregister(&grub_refs_fs);
}
