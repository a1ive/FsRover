// SPDX-License-Identifier: GPL-3.0-or-later
/* Metadata-only Inspector. All TIFF offsets are relative to the byte-order
   marker. Only absolute logical file offsets cross the report interface. */
#define RP_BUILD_PLUGIN
#include <rover_plugin.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_DIRECTORIES 32
#define MAX_DEPTH 8
#define MAX_ENTRIES 4096
#define MAX_CHUNKS 4096
#define PREVIEW 256
#define TRY(call) do { status = (call); if (status) goto fail; } while (0)
#define REQUIRE(test) do { if (!(test)) { status = RP_E_CORRUPT; goto fail; } } while (0)

struct rp_module_impl
{
	const rp_host_api *host;
};

enum ifd_kind { IMAGE, EXIF, GPS, INTEROP, SUB };
struct directory
{
	uint32_t offset, depth;
	enum ifd_kind kind;
};

struct reader
{
	const rp_host_api *host;
	rp_stream stream;
	rp_job job;
	rp_report report;
	rp_stream_info info;
	uint64_t cache_pos, base, end;
	uint8_t cache[4096];
	uint32_t cached, budget;
	int little;
	struct directory dirs[MAX_DIRECTORIES];
	uint32_t pending, entries;
};

/* Bound work even for sparse files and random offsets. Cache adjacent
   entries without requiring a whole TIFF or image payload in memory. */
static rp_status
read_at (struct reader *r, uint64_t pos, uint8_t *dst, uint32_t length)
{
	rp_status status;
	REQUIRE (pos >= r->base && pos <= r->end && length <= r->end - pos);
	while (length)
	{
		if (r->host->jobs->cancelled (r->job))
		{
			status = RP_E_CANCELLED;
			goto fail;
		}
		if (pos < r->cache_pos || pos - r->cache_pos >= r->cached)
		{
			uint32_t want = sizeof (r->cache);
			if (want > r->info.max_read)
				want = r->info.max_read;
			if (want > r->end - pos)
				want = (uint32_t) (r->end - pos);
			if (!r->budget)
			{
				status = RP_E_LIMIT;
				goto fail;
			}
			--r->budget;
			TRY (r->host->streams->read_at (r->stream, r->job, pos, r->cache, want, &r->cached));
			REQUIRE (r->cached && r->cached <= want);
			r->cache_pos = pos;
		}
		uint32_t i = (uint32_t) (pos - r->cache_pos);
		uint32_t n = r->cached - i;
		if (n > length)
			n = length;
		memcpy (dst, r->cache + i, n);
		dst += n;
		pos += n;
		length -= n;
	}
	return RP_OK;
fail:
	return status;
}

static uint32_t
word (const uint8_t *p, int little)
{
	return little ? p[0] | ((uint32_t) p[1] << 8) : ((uint32_t) p[0] << 8) | p[1];
}

static uint32_t
dword (const uint8_t *p, int little)
{
	return little ? word (p, 1) | (word (p + 2, 1) << 16)
		: (word (p, 0) << 16) | word (p + 2, 0);
}

static rp_status
jpeg (struct reader *r)
{
	uint64_t pos = 2;
	uint8_t b[6];
	rp_status status;

	for (unsigned i = 0; i < MAX_CHUNKS; ++i)
	{
		TRY (read_at (r, pos++, b, 1));
		REQUIRE (b[0] == 0xff);
		do
		{
			TRY (read_at (r, pos++, b, 1));
		} while (b[0] == 0xff);
		uint8_t marker = b[0];
		if (marker == 0xda || marker == 0xd9)
			return RP_E_UNSUPPORTED;
		if (marker == 1 || (marker >= 0xd0 && marker <= 0xd7))
			continue;
		REQUIRE (marker && marker != 0xd8);
		TRY (read_at (r, pos, b, 2));
		uint32_t size = word (b, 0);
		REQUIRE (size >= 2 && size <= r->end - pos);
		if (marker == 0xe1 && size >= 8)
		{
			TRY (read_at (r, pos + 2, b, 6));
			if (!memcmp (b, "Exif\0\0", 6))
			{
				r->base = pos + 8;
				r->end = pos + size;
				return RP_OK;
			}
		}
		pos += size;
	}
	status = RP_E_LIMIT;
fail:
	return status;
}

static rp_status
chunks (struct reader *r, int webp)
{
	uint64_t pos = webp ? 12 : 8;
	uint8_t b[8];
	rp_status status;

	for (unsigned i = 0; i < MAX_CHUNKS; ++i)
	{
		if (webp && pos == r->end)
			return RP_E_UNSUPPORTED;
		TRY (read_at (r, pos, b, 8));
		uint32_t size = dword (b + (webp ? 4 : 0), webp);
		const uint8_t *type = b + (webp ? 0 : 4);
		pos += 8;
		uint32_t extra = webp ? (size & 1) : 4; /* RIFF padding or PNG CRC */
		REQUIRE (size <= r->end - pos && extra <= r->end - pos - size);
		if (!memcmp (type, webp ? "EXIF" : "eXIf", 4))
		{
			r->base = pos;
			r->end = pos + size;
			if (webp && size >= 6)
			{
				TRY (read_at (r, pos, b, 6));
				if (!memcmp (b, "Exif\0\0", 6))
					r->base += 6;
			}
			return RP_OK;
		}
		if (!webp && !memcmp (type, "IEND", 4))
			return RP_E_UNSUPPORTED;
		pos += (uint64_t) size + extra;
	}
	status = RP_E_LIMIT;
fail:
	return status;
}

static rp_status
locate (struct reader *r)
{
	uint8_t b[12];
	rp_status status = RP_E_UNSUPPORTED;
	if (r->end < 2)
		goto fail;
	TRY (read_at (r, 0, b, 2));
	if (b[0] == 0xff && b[1] == 0xd8)
		return jpeg (r);
	if (!memcmp (b, "II", 2) || !memcmp (b, "MM", 2))
		return RP_OK;
	if (r->end >= 8)
	{
		TRY (read_at (r, 0, b, 8));
		if (!memcmp (b, "\x89PNG\r\n\x1a\n", 8))
			return chunks (r, 0);
		if (!memcmp (b, "RIFF", 4) && r->end >= 12)
		{
			TRY (read_at (r, 8, b + 8, 4));
			if (!memcmp (b + 8, "WEBP", 4))
			{
				uint64_t end = 8ull + dword (b + 4, 1);
				REQUIRE (end >= 12 && end <= r->end);
				r->end = end;
				return chunks (r, 1);
			}
		}
	}
	status = RP_E_UNSUPPORTED;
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
tag_name (enum ifd_kind kind, uint32_t tag)
{
	static const char *const gps[] = {
		"GPSVersionID", "GPSLatitudeRef", "GPSLatitude", "GPSLongitudeRef",
		"GPSLongitude", "GPSAltitudeRef", "GPSAltitude", "GPSTimeStamp",
		"GPSSatellites", "GPSStatus", "GPSMeasureMode", "GPSDOP",
		"GPSSpeedRef", "GPSSpeed", "GPSTrackRef", "GPSTrack",
		"GPSImgDirectionRef", "GPSImgDirection", "GPSMapDatum", "GPSDestLatitudeRef",
		"GPSDestLatitude", "GPSDestLongitudeRef", "GPSDestLongitude", "GPSDestBearingRef",
		"GPSDestBearing", "GPSDestDistanceRef", "GPSDestDistance", "GPSProcessingMethod",
		"GPSAreaInformation", "GPSDateStamp", "GPSDifferential", "GPSHPositioningError"
	};
	if (kind == GPS)
		return tag < sizeof (gps) / sizeof (gps[0]) ? gps[tag] : "-";
	if (kind == INTEROP)
		return tag == 1 ? "InteroperabilityIndex" : tag == 2 ? "InteroperabilityVersion" : "-";
	switch (tag)
	{
	case 0x0100: return "ImageWidth";
	case 0x0101: return "ImageLength";
	case 0x0102: return "BitsPerSample";
	case 0x0103: return "Compression";
	case 0x0106: return "PhotometricInterpretation";
	case 0x010e: return "ImageDescription";
	case 0x010f: return "Make";
	case 0x0110: return "Model";
	case 0x0111: return "StripOffsets";
	case 0x0112: return "Orientation";
	case 0x0115: return "SamplesPerPixel";
	case 0x0116: return "RowsPerStrip";
	case 0x0117: return "StripByteCounts";
	case 0x011a: return "XResolution";
	case 0x011b: return "YResolution";
	case 0x011c: return "PlanarConfiguration";
	case 0x0128: return "ResolutionUnit";
	case 0x0131: return "Software";
	case 0x0132: return "DateTime";
	case 0x013b: return "Artist";
	case 0x013d: return "Predictor";
	case 0x014a: return "SubIFDs";
	case 0x0152: return "ExtraSamples";
	case 0x0153: return "SampleFormat";
	case 0x0201: return "JPEGInterchangeFormat";
	case 0x0202: return "JPEGInterchangeFormatLength";
	case 0x0213: return "YCbCrPositioning";
	case 0x8298: return "Copyright";
	case 0x829a: return "ExposureTime";
	case 0x829d: return "FNumber";
	case 0x8769: return "ExifIFDPointer";
	case 0x8822: return "ExposureProgram";
	case 0x8825: return "GPSInfoIFDPointer";
	case 0x8827: return "PhotographicSensitivity";
	case 0x8830: return "SensitivityType";
	case 0x9000: return "ExifVersion";
	case 0x9003: return "DateTimeOriginal";
	case 0x9004: return "DateTimeDigitized";
	case 0x9010: return "OffsetTime";
	case 0x9011: return "OffsetTimeOriginal";
	case 0x9012: return "OffsetTimeDigitized";
	case 0x9101: return "ComponentsConfiguration";
	case 0x9102: return "CompressedBitsPerPixel";
	case 0x9201: return "ShutterSpeedValue";
	case 0x9202: return "ApertureValue";
	case 0x9203: return "BrightnessValue";
	case 0x9204: return "ExposureBiasValue";
	case 0x9205: return "MaxApertureValue";
	case 0x9206: return "SubjectDistance";
	case 0x9207: return "MeteringMode";
	case 0x9208: return "LightSource";
	case 0x9209: return "Flash";
	case 0x920a: return "FocalLength";
	case 0x927c: return "MakerNote";
	case 0x9286: return "UserComment";
	case 0x9290: return "SubSecTime";
	case 0x9291: return "SubSecTimeOriginal";
	case 0x9292: return "SubSecTimeDigitized";
	case 0xa000: return "FlashpixVersion";
	case 0xa001: return "ColorSpace";
	case 0xa002: return "PixelXDimension";
	case 0xa003: return "PixelYDimension";
	case 0xa005: return "InteroperabilityIFDPointer";
	case 0xa20e: return "FocalPlaneXResolution";
	case 0xa20f: return "FocalPlaneYResolution";
	case 0xa210: return "FocalPlaneResolutionUnit";
	case 0xa217: return "SensingMethod";
	case 0xa300: return "FileSource";
	case 0xa301: return "SceneType";
	case 0xa401: return "CustomRendered";
	case 0xa402: return "ExposureMode";
	case 0xa403: return "WhiteBalance";
	case 0xa404: return "DigitalZoomRatio";
	case 0xa405: return "FocalLengthIn35mmFilm";
	case 0xa406: return "SceneCaptureType";
	case 0xa407: return "GainControl";
	case 0xa408: return "Contrast";
	case 0xa409: return "Saturation";
	case 0xa40a: return "Sharpness";
	case 0xa40c: return "SubjectDistanceRange";
	case 0xa420: return "ImageUniqueID";
	case 0xa430: return "CameraOwnerName";
	case 0xa431: return "BodySerialNumber";
	case 0xa432: return "LensSpecification";
	case 0xa433: return "LensMake";
	case 0xa434: return "LensModel";
	case 0xa435: return "LensSerialNumber";
	default: return "-";
	}
}

static const uint8_t widths[] = { 0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 4 };
static const char *const formats[] = {
	"", "BYTE", "ASCII", "SHORT", "LONG", "RATIONAL", "SBYTE", "UNDEFINED",
	"SSHORT", "SLONG", "SRATIONAL", "FLOAT", "DOUBLE", "IFD"
};

/* Only send valid text to the host. Preserve arbitrary bytes, including
   MakerNotes and ambiguous encodings, as bounded binary previews. */
static rp_value
decode (const uint8_t *data, uint32_t type, uint32_t count, uint32_t length,
	int little, char buf[PREVIEW + 1])
{
	rp_value v = number (RP_BYTES, 0);
	v.as.bytes.data = data;
	v.as.bytes.length = length;
	if (!count)
		v.severity = RP_WARN;
	if (!count || (uint64_t) widths[type] * count > length)
		return v;
	if (type == 2)
	{
		uint32_t n = length;
		while (n && !data[n - 1])
			--n;
		for (uint32_t i = 0; i < n; ++i)
			if (data[i] < 32 || data[i] > 126)
			{
				v.severity = RP_WARN;
				return v;
			}
		memcpy (buf, data, n);
		buf[n] = 0;
		v = text (buf);
		if (n == length)
			v.severity = RP_WARN;
		return v;
	}
	if (type == 7 || type == 11 || type == 12 || count > 8)
		return v;
	size_t used = 0;
	int invalid = 0;
	for (uint32_t i = 0; i < count; ++i)
	{
		const uint8_t *p = data + i * widths[type];
		uint32_t raw = widths[type] == 1 ? p[0] : widths[type] == 2 ? word (p, little) : dword (p, little);
		int64_t n = raw;
		if (type == 6)
			n = (int8_t) raw;
		if (type == 8)
			n = (int16_t) raw;
		if (type == 9 || type == 10)
			n = (int32_t) raw;
		const char *sep = i ? " " : "";
		size_t remaining = PREVIEW + 1 - used;
		int written;
		if (type == 5 || type == 10)
		{
			int64_t den = dword (p + 4, little);
			if (type == 10)
				den = (int32_t) den;
			if (!den)
				invalid = 1;
			written = snprintf (buf + used, remaining, "%s%lld/%lld",
				sep, (long long) n, (long long) den);
		}
		else if (count == 1)
		{
			if (type < 6 || type == 13)
				return number (RP_U64, raw);
			v.type = RP_I64;
			v.as.i64 = n;
			return v;
		}
		else
			written = snprintf (buf + used, remaining, "%s%lld", sep, (long long) n);
		if (written < 0 || (size_t) written >= remaining)
			return v;
		used += (size_t) written;
	}
	v = text (buf);
	if (invalid)
		v.severity = RP_WARN;
	return v;
}

static rp_status
enqueue (struct reader *r, uint32_t offset, uint32_t depth, enum ifd_kind kind)
{
	rp_status status;
	REQUIRE (offset >= 8 && offset < r->end - r->base);
	for (uint32_t i = 0; i < r->pending; ++i)
		REQUIRE (r->dirs[i].offset != offset);
	if (r->pending == MAX_DIRECTORIES || depth > MAX_DEPTH)
	{
		status = RP_E_LIMIT;
		goto fail;
	}
	r->dirs[r->pending++] = (struct directory) { offset, depth, kind };
	return RP_OK;
fail:
	return status;
}

/* The report API permits fields only outside a table. Retain a small
   selection of values for the overview until end_table returns. */
struct field
{
	const char *name;
	rp_value value;
	char buf[PREVIEW + 1];
};

struct links
{
	struct field fields[12];
	unsigned used;
	uint32_t thumbnail, length;
	char ref[2];
	double degrees[2];
	int valid[2];
};

static void
remember (struct links *links, enum ifd_kind kind, uint32_t tag, rp_value v)
{
	if (v.severity || v.type == RP_BYTES || links->used == sizeof (links->fields) / sizeof (links->fields[0]))
		return;
	int basic = kind == IMAGE && (tag == 0x0100 || tag == 0x0101 || tag == 0x010f || tag == 0x0110
		|| tag == 0x0112 || tag == 0x0131 || tag == 0x0132 || tag == 0x013b);
	int photo = kind == EXIF && (tag == 0x829a || tag == 0x829d || tag == 0x8827 || tag == 0x9003
		|| tag == 0x9011 || tag == 0x920a || tag == 0xa002 || tag == 0xa003 || tag == 0xa434);
	if (!basic && !photo)
		return;
	struct field *f = &links->fields[links->used++];
	f->name = tag_name (kind, tag);
	f->value = v;
	if (v.type == RP_TEXT)
	{
		memcpy (f->buf, v.as.text, strlen (v.as.text) + 1);
		f->value.as.text = f->buf;
	}
}

static void
coordinate (struct links *links, unsigned axis, const uint8_t *p, int little, rp_value *value)
{
	double dms[3];
	if (value->severity)
		return;
	for (unsigned i = 0; i < 3; ++i, p += 8)
		dms[i] = (double) dword (p, little) / dword (p + 4, little);
	double degrees = dms[0] + dms[1] / 60 + dms[2] / 3600;
	if (degrees > (axis ? 180 : 90) || dms[1] >= 60 || dms[2] >= 60)
		value->severity = RP_WARN;
	else
	{
		links->degrees[axis] = degrees;
		links->valid[axis] = 1;
	}
}

static rp_status
entry (struct reader *r, const struct directory *dir, uint64_t pos, struct links *links)
{
	uint8_t e[12], data[PREVIEW];
	char id[8], buf[PREVIEW + 1], preview[32];
	rp_status status;
	int le = r->little;
	TRY (read_at (r, pos, e, sizeof (e)));
	uint32_t tag = word (e, le), type = word (e + 2, le), count = dword (e + 4, le);
	REQUIRE (type && type < sizeof (widths));
	uint64_t bytes = (uint64_t) count * widths[type];
	uint64_t at = bytes <= 4 ? pos + 8 : r->base + dword (e + 8, le);
	REQUIRE (at >= r->base + 8 && at <= r->end && bytes <= r->end - at);
	uint32_t n = bytes > PREVIEW ? PREVIEW : (uint32_t) bytes;
	TRY (read_at (r, at, data, n));
	if (r->info.size == RP_UNKNOWN && bytes > n)
	{
		uint8_t last;
		TRY (read_at (r, at + bytes - 1, &last, 1));
	}
	/* EXIF/Flashpix version fields are four ASCII digits typed UNDEFINED. */
	rp_value value = decode (data, type, count, n, le, buf);
	if (dir->kind == EXIF && (tag == 0x9000 || tag == 0xa000) && type == 7 && count == 4
		&& data[0] >= '0' && data[0] <= '9' && data[1] >= '0' && data[1] <= '9'
		&& data[2] >= '0' && data[2] <= '9' && data[3] >= '0' && data[3] <= '9')
	{
		memcpy (buf, data, 4);
		buf[4] = 0;
		value = text (buf);
	}
	if (dir->kind == GPS)
	{
		if ((tag == 1 || tag == 3) && type == 2 && count == 2 && !data[1])
			links->ref[tag / 2] = (char) data[0];
		if ((tag == 2 || tag == 4) && type == 5 && count == 3)
			coordinate (links, tag / 2 - 1, data, le, &value);
	}
	else if (dir->kind != INTEROP)
	{
		if (tag == 0x8769 || tag == 0x8825 || tag == 0xa005 || tag == 0x014a)
		{
			enum ifd_kind child = tag == 0x8769 ? EXIF : tag == 0x8825 ? GPS : tag == 0xa005 ? INTEROP : SUB;
			REQUIRE ((type == 4 || type == 13) && count && (child == SUB || count == 1));
			if (count > MAX_DIRECTORIES || count > n / 4)
			{
				status = RP_E_LIMIT;
				goto fail;
			}
			for (uint32_t i = 0; i < count; ++i)
				TRY (enqueue (r, dword (data + i * 4, le), dir->depth + 1, child));
		}
		if (tag == 0x0201 || tag == 0x0202)
		{
			REQUIRE (type == 4 && count == 1);
			if (tag == 0x0201)
				links->thumbnail = dword (data, le);
			else
				links->length = dword (data, le);
		}
		if (tag == 0x0112 && (type != 3 || count != 1 || value.as.u64 < 1 || value.as.u64 > 8))
			value.severity = RP_WARN;
	}
	if (dir == r->dirs || dir->kind == EXIF)
		remember (links, dir->kind, tag, value);
	snprintf (id, sizeof (id), "0x%04X", (unsigned) tag);
	rp_value key = text (id), name = text (tag_name (dir->kind, tag));
	rp_value format = text (formats[type]), items = number (RP_U64, count);
	if (bytes > n)
	{
		snprintf (preview, sizeof (preview), "%s (preview)", formats[type]);
		format = text (preview);
	}
	rp_value span = bytes ? range (at, bytes) : text ("-");
	const rp_value *row[] = { &key, &name, &format, &items, &value, &span };
	TRY (r->host->reports->row (r->report, 6, row));
fail:
	return status;
}

static rp_status
directory (struct reader *r, const struct directory *dir, unsigned page)
{
	static const char *const columns[] = { "Tag", "Name", "Type", "Count", "Value", "File range" };
	static const char *const labels[] = { "IFD", "Exif", "GPS", "Interoperability", "SubIFD" };
	const rp_report_api *api = r->host->reports;
	uint8_t b[4];
	char label[48];
	struct links links = { 0 };
	uint64_t pos = r->base + dir->offset;
	rp_status status;

	TRY (read_at (r, pos, b, 2));
	uint32_t count = word (b, r->little);
	if (count > MAX_ENTRIES - r->entries)
	{
		status = RP_E_LIMIT;
		goto fail;
	}
	r->entries += count;
	pos += 2;
	REQUIRE (12ull * count + 4 <= r->end - pos);
	if (dir->kind == IMAGE)
		snprintf (label, sizeof (label), "IFD%u", page);
	else
		snprintf (label, sizeof (label), "%s", labels[dir->kind]);
	rp_value block = range (pos - 2, 6 + count * 12);
	TRY (api->field (r->report, label, &block));
	TRY (api->begin_table (r->report, label, 6, columns));
	for (uint32_t i = 0; i < count; ++i, pos += 12)
		TRY (entry (r, dir, pos, &links));
	TRY (api->end_table (r->report));
	for (unsigned i = 0; i < links.used; ++i)
		TRY (api->field (r->report, links.fields[i].name, &links.fields[i].value));
	for (unsigned axis = 0; axis < 2; ++axis)
	{
		char ref = links.ref[axis];
		if (links.valid[axis] && (ref == "NE"[axis] || ref == "SW"[axis]))
		{
			rp_value degrees = number (RP_F64, 0);
			degrees.as.f64 = ref == "SW"[axis] ? -links.degrees[axis] : links.degrees[axis];
			TRY (api->field (r->report, axis ? "Longitude (deg)" : "Latitude (deg)", &degrees));
		}
	}
	if (links.length)
	{
		uint64_t start = r->base + links.thumbnail;
		REQUIRE (links.thumbnail >= 8 && start <= r->end && links.length <= r->end - start);
		rp_value thumbnail = range (start, links.length);
		TRY (api->field (r->report, "JPEG data", &thumbnail));
	}
	TRY (read_at (r, pos, b, 4));
	uint32_t next = dword (b, r->little);
	if (next)
		TRY (enqueue (r, next, dir->depth + 1, dir->kind));
fail:
	return status;
}

static rp_status
parse (struct reader *r)
{
	const rp_report_api *api = r->host->reports;
	uint8_t header[8];
	unsigned page = 0;
	rp_status status;
	r->end = r->info.size;
	r->budget = 4096;
	TRY (locate (r));
	TRY (read_at (r, r->base, header, 8));
	r->little = !memcmp (header, "II", 2);
	REQUIRE (r->little || !memcmp (header, "MM", 2));
	if (word (header + 2, r->little) == 43)
		return RP_E_UNSUPPORTED; /* BigTIFF */
	REQUIRE (word (header + 2, r->little) == 42);
	TRY (enqueue (r, dword (header + 4, r->little), 0, IMAGE));
	TRY (api->begin_group (r->report, r->info.name));
	rp_value order = text (r->little ? "II (little-endian)" : "MM (big-endian)");
	rp_value span = range (r->base, 8);
	TRY (api->field (r->report, "Byte order", &order));
	TRY (api->field (r->report, "TIFF header", &span));
	for (uint32_t i = 0; i < r->pending; ++i)
	{
		TRY (directory (r, &r->dirs[i], page));
		if (r->dirs[i].kind == IMAGE)
			++page;
	}
	TRY (api->end_group (r->report));
	if (!r->entries)
		status = RP_E_UNSUPPORTED;
fail:
	return status;
}

static rp_status RP_CALL
inspect (rp_module module, const char *id, rp_job job, rp_stream stream, rp_report report)
{
	const rp_host_api *host = module->host;
	struct reader r = { .host = host, .stream = stream, .job = job, .report = report };
	rp_status status = RP_E_UNSUPPORTED;

	if (!host->streams || !host->reports || strcmp (id, "metadata"))
		goto fail;
	r.info.struct_size = sizeof (r.info);
	r.info.abi_version = RP_ABI_1_0;
	TRY (host->streams->get_info (stream, &r.info));
	status = RP_E_ABI;
	if (r.info.struct_size < RP_END (rp_stream_info, max_read) || r.info.abi_version != RP_ABI_1_0
		|| !r.info.name || !r.info.max_read)
		goto fail;
	TRY (parse (&r));
fail:
	if (status == RP_E_CORRUPT)
		host->jobs->error (job, "Truncated or invalid EXIF / TIFF metadata.");
	else if (status == RP_E_LIMIT)
		host->jobs->error (job, "EXIF directory, entry or read limit exceeded.");
	else if (status == RP_E_UNSUPPORTED)
		host->jobs->error (job, "No supported EXIF / TIFF metadata.");
	return status;
}

static const rp_inspector_api inspector = { sizeof (inspector), RP_ABI_1_0, inspect };
static const rp_handler handler = {
	.struct_size = sizeof (handler), .abi_version = RP_ABI_1_0,
	.id = "metadata", .name = "EXIF Inspector", .kind = RP_INSPECTOR, .inspector = &inspector
};

static rp_status RP_CALL
get_handler (rp_module module, uint32_t index, const rp_handler **out)
{
	(void) module;
	if (index || !out)
		return RP_E_INVALID;
	*out = &handler;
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
	out->id = "org.fsrover.exif";
	out->name = "EXIF Inspector";
	out->version = "1.0.0";
	out->author = "FsRover";
	out->description = "EXIF and TIFF metadata in JPEG, PNG, WebP and classic TIFF";
	out->capabilities = RP_CAP_INSPECTOR;
	out->module = module;
	out->handler_count = 1;
	out->get_handler = get_handler;
	out->shutdown = shutdown_plugin;
	return RP_OK;
fail:
	return status;
}
