// SPDX-License-Identifier: GPL-3.0-or-later
/* Read PE32 / PE32+ metadata only. Never map, load or execute the image. */
#define RP_BUILD_PLUGIN
#include <rover_plugin.h>
#include <stdlib.h>
#include <string.h>

#define MAX_SECTIONS 96
#define MAX_DIRECTORIES 16

struct rp_module_impl
{
	const rp_host_api *host;
};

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
	uint64_t headers = le32 (im->optional + 60);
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

static rp_value
number (uint32_t type, uint64_t n)
{
	rp_value v = { .struct_size = sizeof (v), .abi_version = RP_ABI_1_0, .type = type };
	v.as.u64 = n;
	return v;
}

static rp_value
text (const char *s)
{
	rp_value v = number (RP_TEXT, 0);
	v.as.text = s;
	return v;
}

static rp_value
range (uint64_t start, uint64_t size)
{
	rp_value v = number (RP_RANGE, 0);
	v.as.range.offset = start;
	v.as.range.length = size;
	return v;
}

static const char *
architecture (uint32_t machine)
{
	switch (machine)
	{
	case 0x014c: return "x86";
	case 0x8664: return "x64";
	case 0x01c4: return "ARM";
	case 0xaa64: return "ARM64";
	case 0xa641: return "ARM64EC";
	case 0x0200: return "IA-64";
	default: return "-";
	}
}

static rp_status
headers (struct image *im)
{
	static const char *const columns[] = {
		"Name", "RVA", "VirtualSize", "SizeOfRawData", "File range", "Characteristics"
	};
	const rp_report_api *r = im->host->reports;
	const uint8_t *o = im->optional;
	rp_report out = im->report;
	rp_status status;
	uint64_t base = im->fixed == 96 ? le32 (o + 28) : le32 (o + 24) | ((uint64_t) le32 (o + 28) << 32);
	rp_value value;

#define FIELD(label, expr) do { value = (expr); TRY (r->field (out, label, &value)); } while (0)
	TRY (r->begin_group (out, "PE / COFF"));
	FIELD ("Format", text (im->fixed == 96 ? "PE32" : "PE32+"));
	FIELD ("Signature + COFF", range (im->pe, 24));
	FIELD ("Machine", number (RP_U64, le16 (im->coff + 4)));
	FIELD ("Architecture", text (architecture (le16 (im->coff + 4))));
	FIELD ("NumberOfSections", number (RP_U64, im->sections));
	/* Reproducible builds can store a hash instead of a Unix timestamp. */
	FIELD ("TimeDateStamp", number (RP_U64, le32 (im->coff + 8)));
	FIELD ("Characteristics", number (RP_U64, le16 (im->coff + 22)));
	FIELD ("OptionalHeader", range (im->pe + 24, im->table - im->pe - 24));
	FIELD ("ImageBase", number (RP_U64, base));
	FIELD ("AddressOfEntryPoint (RVA)", number (RP_U64, le32 (o + 16)));
	FIELD ("SizeOfImage", number (RP_SIZE, le32 (o + 56)));
	FIELD ("SizeOfHeaders", number (RP_SIZE, le32 (o + 60)));
	FIELD ("Subsystem", number (RP_U64, le16 (o + 68)));
	FIELD ("Section table", range (im->table, im->sections * 40));
#undef FIELD
	TRY (r->begin_table (out, "Sections", 6, columns));
	for (uint32_t i = 0; i < im->sections; ++i)
	{
		const uint8_t *p = im->entries + 40 * i;
		char name[9] = { 0 };
		rp_value label = text (name);
		for (unsigned j = 0; j < 8 && p[j]; ++j)
		{
			if (p[j] < 32 || p[j] > 126)
			{
				label.type = RP_BYTES;
				label.severity = RP_WARN;
				label.as.bytes.data = p;
				label.as.bytes.length = 8;
				break;
			}
			name[j] = (char) p[j];
		}
		rp_value address = number (RP_U64, le32 (p + 12));
		rp_value size = number (RP_SIZE, le32 (p + 8));
		rp_value raw = number (RP_SIZE, le32 (p + 16));
		rp_value file = raw.as.u64 ? range (le32 (p + 20), raw.as.u64) : text ("-");
		rp_value flags = number (RP_U64, le32 (p + 36));
		const rp_value *row[] = { &label, &address, &size, &raw, &file, &flags };
		TRY (r->row (out, 6, row));
	}
	TRY (r->end_table (out));
	TRY (r->end_group (out));
fail:
	return status;
}

static rp_status
directories (struct image *im)
{
	static const char *const names[MAX_DIRECTORIES] = {
		"Export", "Import", "Resource", "Exception", "Certificate", "Base Relocation",
		"Debug", "Architecture", "Global Ptr", "TLS", "Load Config", "Bound Import",
		"IAT", "Delay Import", "CLR", "Reserved"
	};
	static const char *const columns[] = { "Directory", "Address type", "Address", "Size", "Header entry" };
	const rp_report_api *r = im->host->reports;
	rp_report out = im->report;
	rp_status status;
	rp_value count = number (RP_U64, im->directories);

	TRY (r->field (out, "NumberOfRvaAndSizes", &count));
	TRY (r->begin_table (out, "Data directories", 5, columns));
	for (uint32_t i = 0; i < im->directories; ++i)
	{
		uint32_t pos = im->fixed + 8 * i;
		const uint8_t *p = im->optional + pos;
		rp_value name = text (names[i]);
		rp_value kind = text (i == 4 ? "File offset" : "RVA");
		rp_value address = number (RP_U64, le32 (p));
		rp_value size = number (RP_SIZE, le32 (p + 4));
		rp_value entry = range (im->pe + 24 + pos, 8);
		const rp_value *row[] = { &name, &kind, &address, &size, &entry };
		/* Only link to the entry. The referenced data may span sections. */
		uint64_t limit = i == 4 ? im->info.size : le32 (im->optional + 56);
		if (size.as.u64 && (!address.as.u64 || address.as.u64 + size.as.u64 > limit))
			address.severity = RP_WARN;
		TRY (r->row (out, 5, row));
	}
	TRY (r->end_table (out));
fail:
	return status;
}

static rp_status RP_CALL
inspect (rp_module module, const char *id, rp_job job, rp_stream stream, rp_report report)
{
	const rp_host_api *host = module->host;
	struct image im = { .host = host, .stream = stream, .job = job, .report = report };
	rp_status status = RP_E_UNSUPPORTED;
	if (!host->streams || !host->reports || (strcmp (id, "image") && strcmp (id, "directories")))
		goto fail;
	im.info.struct_size = sizeof (im.info);
	im.info.abi_version = RP_ABI_1_0;
	TRY (host->streams->get_info (stream, &im.info));
	status = RP_E_ABI;
	if (im.info.struct_size < RP_END (rp_stream_info, max_read) || im.info.abi_version != RP_ABI_1_0
		|| !im.info.name || !im.info.max_read)
		goto fail;
	TRY (parse (&im));
	TRY (host->reports->begin_group (report, im.info.name));
	TRY (!strcmp (id, "image") ? headers (&im) : directories (&im));
	TRY (host->reports->end_group (report));
fail:
	if (status == RP_E_CORRUPT)
		host->jobs->error (job, "Truncated PE or invalid header / section bounds.");
	else if (status == RP_E_LIMIT)
		host->jobs->error (job, "PE limit: 96 sections, 16 directories, 4096 optional header bytes.");
	else if (status == RP_E_UNSUPPORTED)
		host->jobs->error (job, "No PE image.");
	return status;
}

static const rp_inspector_api inspector = { sizeof (inspector), RP_ABI_1_0, inspect };
static const rp_handler handlers[] = {
	{ .struct_size = sizeof (rp_handler), .abi_version = RP_ABI_1_0, .id = "image",
		.name = "PE Headers and Sections", .kind = RP_INSPECTOR, .inspector = &inspector },
	{ .struct_size = sizeof (rp_handler), .abi_version = RP_ABI_1_0, .id = "directories",
		.name = "PE Data Directories", .kind = RP_INSPECTOR, .inspector = &inspector }
};

static rp_status RP_CALL
get_handler (rp_module module, uint32_t index, const rp_handler **out)
{
	(void) module;
	if (index >= 2 || !out)
		return RP_E_INVALID;
	*out = &handlers[index];
	return RP_OK;
}

static void RP_CALL
shutdown_plugin (rp_module module)
{
	free (module);
}

#define COMPATIBLE(p, type, last) ((p) && (p)->struct_size >= RP_END (type, last) \
	&& ((p)->abi_version >> 16) == 1)

RP_EXPORT rp_status RP_CALL
rover_plugin_init (uint32_t abi, const rp_host_api *host, rp_plugin_api *out)
{
	rp_module module;
	rp_status status = RP_E_ABI;

	if ((abi >> 16) != 1 || !COMPATIBLE (host, rp_host_api, devices)
		|| !COMPATIBLE (out, rp_plugin_api, shutdown)
		|| !COMPATIBLE (host->jobs, rp_job_api, error)
		|| !host->jobs->cancelled || !host->jobs->progress || !host->jobs->error)
		goto fail;
	/* Optional tables can be absent during descriptor enumeration. */
	if (host->streams && (!COMPATIBLE (host->streams, rp_stream_api, release)
		|| !host->streams->get_info || !host->streams->read_at))
		goto fail;
	if (host->reports && (!COMPATIBLE (host->reports, rp_report_api, end_table)
		|| !host->reports->begin_group || !host->reports->field || !host->reports->end_group
		|| !host->reports->begin_table || !host->reports->row || !host->reports->end_table))
		goto fail;

	module = malloc (sizeof (*module));
	if (!module)
	{
		status = RP_E_NOMEM;
		goto fail;
	}
	module->host = host;
	out->struct_size = RP_END (rp_plugin_api, shutdown);
	out->abi_version = RP_ABI_1_0;
	out->id = "org.fsrover.pe";
	out->name = "PE Inspector";
	out->version = "1.0.0";
	out->author = "FsRover";
	out->description = "PE32 and PE32+ metadata";
	out->capabilities = RP_CAP_INSPECTOR;
	out->module = module;
	out->handler_count = 2;
	out->get_handler = get_handler;
	out->shutdown = shutdown_plugin;
	return RP_OK;
fail:
	return status;
}
