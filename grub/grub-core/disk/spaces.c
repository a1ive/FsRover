/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Microsoft Storage Spaces, read-only. Member and virtual disk coordinates
   are bytes except at the GRUB disk interface (see storage-spaces.md). */
#include "spaces.h"
#include <grub/crypto.h>

GRUB_MOD_LICENSE ("GPLv3+");

ss_u32
ss_crc (const void *data, grub_size_t size)
{
	ss_u32 crc;
	grub_crypto_hash (GRUB_MD_CRC32, &crc, data, size);
	return grub_be_to_cpu32 (crc);
}

int
ss_checksum (ss_byte *data, grub_size_t size, unsigned at, ss_u32 expected)
{
	grub_memset (data + at, 0, 4);
	return ss_crc (data, size) == expected;
}

/* Partition images start at the member header. On whole disks the GPT
   logical block size may differ from the image provider's sector size. */
static int
ss_partition (struct ss_member *m, ss_byte *header)
{
	static const ss_byte type[16] = {
		0x8f, 0xaf, 0x5c, 0xe7, 0x80, 0xf6, 0xee, 0x4c,
		0xaf, 0xa3, 0xb0, 0x01, 0xe5, 0x6e, 0xfc, 0x2d
	};
	ss_byte *entries = NULL;
	ss_u64 table, first = 0, last = 0;
	ss_u32 bytes, width, count, block, i;

	if (m->length < SS_DATA || !ss_member_read (m, 0, 512, header))
		return 0;
	if (!grub_memcmp (header, "SPACEDB ", 8))
		return 1;
	for (block = 512; block <= 4096; block *= 8)
	{
		if (!ss_member_read (m, block, block, header))
			return 0;
		if (!grub_memcmp (header, "EFI PART", 8))
			break;
	}
	if (block > 4096)
		return 0;
	bytes = ss_le32 (header + 12);
	if (bytes < 92 || bytes > block || ss_le64 (header + 24) != 1 ||
		!ss_checksum (header, bytes, 16, ss_le32 (header + 16)))
		return 0;
	table = ss_le64 (header + 72);
	count = ss_le32 (header + 80);
	width = ss_le32 (header + 84);
	if (table < 2 || table >= m->length / block || width < 128 ||
		width % 128 || !count || count > (16U << 20) / width)
		return 0;
	bytes = width * count;
	entries = grub_malloc (bytes);
	if (!entries || !ss_member_read (m, table * block, bytes, entries) ||
		ss_crc (entries, bytes) != ss_le32 (header + 88))
		goto fail;
	for (i = 0; i < count; ++i)
	{
		const ss_byte *p = entries + i * width;
		if (!ss_equal (type, p))
			continue;
		if (first)
			goto fail;
		first = ss_le64 (p + 32);
		last = ss_le64 (p + 40);
		if (!first || first > last || last >= m->length / block ||
			first < table + (bytes + block - 1) / block)
			goto fail;
	}
	if (!first)
		goto fail;
	grub_free (entries);
	m->base = first * block;
	m->length = (last - first + 1) * block;
	return m->length >= SS_DATA && ss_member_read (m, 0, 512, header);

fail:
	grub_free (entries);
	return 0;
}

static int
ss_probe (const char *name, void *data)
{
	struct ss_pool **head = data, *p;
	struct ss_member m = { 0 };
	ss_byte h[4096];
	ss_u64 sectors;
	unsigned i;

	grub_errno = GRUB_ERR_NONE;
	m.disk = grub_disk_open (name);
	if (!m.disk)
		goto skip;
	sectors = grub_disk_native_sectors (m.disk);
	if (sectors > GRUB_DISK_MAX_SECTORS)
		goto skip;
	m.length = sectors << 9;
	if (!ss_partition (&m, h) || grub_memcmp (h, "SPACEDB ", 8) ||
		ss_be16 (h + 10) != 512 || !ss_checksum (h, 512, 12, ss_be32 (h + 12)) ||
		ss_empty (h + 32) || ss_empty (h + 48))
		goto skip;
	for (p = *head; p; p = p->next)
		if (ss_equal (h + 32, p->guid))
			break;
	if (!p)
	{
		p = grub_zalloc (sizeof (*p));
		if (!p)
			goto skip;
		p->refs = 1;
		grub_memcpy (p->guid, h + 32, 16);
		p->next = *head;
		*head = p;
	}
	for (i = 0; i < p->members; ++i)
		if (ss_equal (h + 48, p->member[i].guid))
			break;
	if (i != p->members || i == SS_MEMBERS || ss_be16 (h + 64) > 1 ||
		(ss_be16 (h + 8) != 2 && ss_be16 (h + 8) != 3))
	{
		p->invalid = 1;
		goto skip;
	}
	grub_memcpy (m.guid, h + 48, 16);
	m.has_db = ss_be16 (h + 64);
	p->member[p->members++] = m;
	return 0;

skip:
	grub_disk_close (m.disk);
	return grub_errno == GRUB_ERR_OUT_OF_MEMORY;
}

static void
ss_release (struct ss_pool *p)
{
	unsigned i;
	if (--p->refs)
		return;
	for (i = 0; i < p->members; ++i)
		grub_disk_close (p->member[i].disk);
	for (i = 0; i < p->volumes; ++i)
	{
		ss_free_updates (p->volume[i].updates);
		grub_free (p->volume[i].row);
	}
	grub_free (p->map);
	grub_free (p->extents);
	grub_free (p->drive);
	grub_free (p->volume);
	grub_free (p);
}

static void
ss_guid_text (char *dst, const ss_byte *guid)
{
	static const char digits[] = "0123456789abcdef";
	unsigned i;
	for (i = 0; i < 16; ++i)
	{
		if (i == 4 || i == 6 || i == 8 || i == 10)
			*dst++ = '-';
		*dst++ = digits[guid[i] >> 4];
		*dst++ = digits[guid[i] & 15];
	}
	*dst = 0;
}

/* Keep the current snapshot alive across the enumeration hook, including
   opens of partitions. Do not retain image handles in a global catalogue. */
static struct ss_volume *enumerating;
static unsigned long last_serial;
static int scanning;

static int
ss_scan (const char *wanted, grub_disk_dev_iterate_hook_t hook, void *data)
{
	struct ss_pool *pools = NULL;
	grub_disk_dev_t dev;
	int stop = 0;
	if (scanning)
		return 0;
	scanning = 1;
	for (dev = grub_disk_dev_list; dev; dev = dev->next)
		if ((dev->id == GRUB_DISK_DEVICE_HOSTDISK_ID ||
			dev->id == GRUB_DISK_DEVICE_HOST_ID ||
			dev->id == GRUB_DISK_DEVICE_LOOPBACK_ID) && dev->disk_iterate &&
			dev->disk_iterate (ss_probe, &pools, GRUB_DISK_PULL_NONE))
		{
			stop = -1;
			break;
		}
	if (!stop)
		grub_errno = GRUB_ERR_NONE;
	while (pools)
	{
		struct ss_pool *p = pools;
		char prefix[sizeof (SS_PREFIX) + 37] = SS_PREFIX;
		unsigned i;
		pools = p->next;
		ss_guid_text (prefix + sizeof (SS_PREFIX) - 1, p->guid);
		prefix[sizeof (prefix) - 2] = '/';
		if (stop || (wanted && grub_strncmp (prefix, wanted, sizeof (prefix) - 1)))
			goto next;
		if (p->invalid || !ss_assemble (p))
		{
			if (wanted)
				stop = -1;
			goto next;
		}
		for (i = 0; i < p->volumes; ++i)
		{
			struct ss_volume *v = p->volume + i;
			if (v->kind != SS_USER)
				continue;
			grub_memcpy (v->name, prefix, sizeof (prefix) - 1);
			ss_guid_text (v->name + sizeof (prefix) - 1, v->guid);
			if (wanted && grub_strcmp (v->name, wanted))
				continue;
			grub_errno = GRUB_ERR_NONE;
			if (!ss_prepare (v))
			{
				ss_free_updates (v->updates);
				v->updates = NULL;
				if (wanted)
				{
					stop = -1;
					break;
				}
				continue;
			}
			v->serial = ++last_serial;
			enumerating = v;
			stop = hook (v->name, data);
			enumerating = NULL;
			if (p->refs == 1)
			{
				ss_free_updates (v->updates);
				v->updates = NULL;
				grub_free (v->row);
				v->row = NULL;
			}
			if (stop)
				break;
		}
next:
		ss_release (p);
		if (!stop)
			grub_errno = GRUB_ERR_NONE;
	}
	scanning = 0;
	return stop;
}

static int
ss_iterate (grub_disk_dev_iterate_hook_t hook, void *data, grub_disk_pull_t pull)
{
	if (pull != GRUB_DISK_PULL_RESCAN)
		return 0;
	return ss_scan (NULL, hook, data) > 0;
}

static int
ss_attach (const char *name, void *data)
{
	grub_disk_t disk = data;
	struct ss_volume *v = enumerating;
	(void) name;
	v->pool->refs++;
	disk->data = v;
	disk->id = v->serial;
	disk->log_sector_size = v->pool->sector_bits;
	disk->total_sectors = v->size >> disk->log_sector_size;
	return 1;
}

static grub_err_t
ss_open (const char *name, grub_disk_t disk)
{
	int result;
	if (grub_strncmp (name, SS_PREFIX, sizeof (SS_PREFIX) - 1))
		return grub_error (GRUB_ERR_UNKNOWN_DEVICE, "not a Storage Spaces disk");
	if (enumerating && !grub_strcmp (name, enumerating->name))
	{
		ss_attach (name, disk);
		return GRUB_ERR_NONE;
	}
	result = ss_scan (name, ss_attach, disk);
	if (result > 0)
		return GRUB_ERR_NONE;
	if (result < 0 && grub_errno)
		return grub_errno;
	return grub_error (GRUB_ERR_BAD_DEVICE, "Storage Spaces disk unavailable: %s", name);
}

static void
ss_close (grub_disk_t disk)
{
	struct ss_volume *v = disk->data;
	ss_release (v->pool);
}

char *
grub_spaces_parents (grub_disk_t disk)
{
	struct ss_volume *v = disk->data;
	struct ss_pool *p = v->pool;
	unsigned i;
	grub_size_t size = 0;
	char *out, *dst;
	for (i = 0; i < p->members; ++i)
		size += grub_strlen (p->member[i].disk->name) + 1;
	dst = out = grub_malloc (size);
	if (!out)
		return NULL;
	for (i = 0; i < p->members; ++i)
	{
		const char *name = p->member[i].disk->name;
		if (i)
			*dst++ = '\n';
		grub_memcpy (dst, name, grub_strlen (name));
		dst += grub_strlen (name);
	}
	*dst = 0;
	return out;
}

static grub_err_t
ss_read (grub_disk_t disk, grub_disk_addr_t sector, grub_size_t count, char *buf)
{
	struct ss_volume *v = disk->data;
	ss_u64 off = sector << disk->log_sector_size;
	grub_size_t len = count << disk->log_sector_size;
	if (!ss_base_read (v, off, len, (ss_byte *) buf) ||
		(v->updates && !ss_overlay (v, off, len, (ss_byte *) buf)))
		return grub_errno ? grub_errno : grub_error (GRUB_ERR_READ_ERROR,
			"Storage Spaces: inconsistent or missing data at %llu", (unsigned long long) off);
	return GRUB_ERR_NONE;
}

static grub_err_t
ss_write (grub_disk_t disk, grub_disk_addr_t sector, grub_size_t count, const char *buf)
{
	(void) disk;
	(void) sector;
	(void) count;
	(void) buf;
	return grub_error (GRUB_ERR_WRITE_ERROR, "Storage Spaces is read-only");
}

static struct grub_disk_dev spaces_dev =
{
	.name = "spaces",
	.id = GRUB_DISK_DEVICE_SPACES_ID,
	.disk_iterate = ss_iterate,
	.disk_open = ss_open,
	.disk_close = ss_close,
	.disk_read = ss_read,
	.disk_write = ss_write
};

GRUB_MOD_INIT (spaces)
{
	grub_disk_dev_register (&spaces_dev);
}

GRUB_MOD_FINI (spaces)
{
	grub_disk_dev_unregister (&spaces_dev);
}
