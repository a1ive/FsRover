// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <rover_plugin.h>
#include <string.h>

#define MAX_SECTIONS 96
#define MAX_DIRECTORIES 16

struct image
{
	const rp_host_api *host;
	rp_stream stream;
	rp_job job;
	rp_report report;
	rp_stream_info info;
	uint64_t pe, table;
	uint32_t sections, directories, fixed;
	uint8_t coff[24], optional[4096], entries[MAX_SECTIONS * 40];
};

static uint32_t
le16 (const uint8_t *p)
{
	return p[0] | ((uint32_t) p[1] << 8);
}

static uint32_t
le32 (const uint8_t *p)
{
	return le16 (p) | (le16 (p + 2) << 16);
}

#define TRY(call) do { status = (call); if (status) goto fail; } while (0)

static rp_status
read_exact (struct image *im, uint64_t offset, uint8_t *p, uint32_t size)
{
	rp_status status = RP_E_CORRUPT;
	if (offset > im->info.size || size > im->info.size - offset)
		goto fail;
	while (size)
	{
		uint32_t n = size < im->info.max_read ? size : im->info.max_read;
		uint32_t got = 0;
		if (im->host->jobs->cancelled (im->job))
		{
			status = RP_E_CANCELLED;
			goto fail;
		}
		TRY (im->host->streams->read_at (im->stream, im->job, offset, p, n, &got));
		if (!got || got > n)
		{
			status = RP_E_CORRUPT;
			goto fail;
		}
		p += got;
		offset += got;
		size -= got;
	}
fail:
	return status;
}

static rp_status
parse (struct image *im)
{
	uint8_t dos[64];
	uint64_t headers;
	uint32_t optional_size, magic;
	rp_status status = RP_E_UNSUPPORTED;

	if (im->info.size < 2)
		goto fail;
	TRY (read_exact (im, 0, dos, 2));
	status = RP_E_UNSUPPORTED;
	if (memcmp (dos, "MZ", 2))
		goto fail;
	TRY (read_exact (im, 2, dos + 2, sizeof (dos) - 2));
	im->pe = le32 (dos + 60);
	status = RP_E_CORRUPT;
	if (im->pe < sizeof (dos) || im->pe > INT32_MAX)
		goto fail;
	TRY (read_exact (im, im->pe, im->coff, sizeof (im->coff)));
	status = RP_E_UNSUPPORTED;
	if (memcmp (im->coff, "PE\0\0", 4))
		goto fail;
	im->sections = le16 (im->coff + 6);
	optional_size = le16 (im->coff + 20);
	status = RP_E_LIMIT;
	if (im->sections > MAX_SECTIONS || optional_size > sizeof (im->optional))
		goto fail;
	status = RP_E_CORRUPT;
	if (!im->sections || optional_size < 96)
		goto fail;
	TRY (read_exact (im, im->pe + 24, im->optional, optional_size));
	magic = le16 (im->optional);
	status = RP_E_CORRUPT;
	if (magic != 0x10b && magic != 0x20b)
		goto fail;
	im->fixed = magic == 0x10b ? 96 : 112;
	if (optional_size < im->fixed)
		goto fail;
	im->directories = le32 (im->optional + im->fixed - 4);
	status = RP_E_LIMIT;
	if (im->directories > MAX_DIRECTORIES)
		goto fail;
	status = RP_E_CORRUPT;
	if (im->directories > (optional_size - im->fixed) / 8)
		goto fail;
	im->table = im->pe + 24 + optional_size;
	TRY (read_exact (im, im->table, im->entries, im->sections * 40));
	/* File positions are widened before arithmetic. RVAs never become links. */
	headers = le32 (im->optional + 60);
	status = RP_E_CORRUPT;
	if (headers < im->table + im->sections * 40 || headers > im->info.size)
		goto fail;
	for (uint32_t i = 0; i < im->sections; ++i)
	{
		const uint8_t *s = im->entries + i * 40;
		uint64_t size = le32 (s + 16), offset = le32 (s + 20);
		if (size && (offset < headers || offset + size > im->info.size))
			goto fail;
	}
	return RP_OK;
fail:
	return status;
}
