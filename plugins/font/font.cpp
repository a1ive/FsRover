// SPDX-License-Identifier: GPL-3.0-or-later
#define RP_BUILD_PLUGIN
#include "font.h"
#include <algorithm>
#include <cstring>
#include <memory>

struct rp_module_impl
{
	const rp_host_api *host;
};

rp_view_impl::~rp_view_impl ()
{
	if (face)
		FT_Done_Face (face);
	if (library)
		FT_Done_FreeType (library);
}

void rp_view_impl::poll (rp_job job) const
{
	if (host->jobs->cancelled (job))
		throw rp_status (RP_E_CANCELLED);
}

// Keep just the active face. The file buffer outlives all memory faces.
void rp_view_impl::select (unsigned index)
{
	if (face && unsigned (face->face_index) == index)
		return;
	if (face)
		FT_Done_Face (face);
	face = nullptr;
	unicode.clear ();
	font::check (FT_New_Memory_Face (library, bytes.data (), FT_Long (bytes.size ()), index, &face));
	if (!FT_IS_SFNT (face) || !FT_IS_SCALABLE (face))
		throw rp_status (RP_E_UNSUPPORTED);
	if (face->num_glyphs <= 0 || face->num_glyphs > 65535 || face->num_faces <= 0)
		throw rp_status (RP_E_CORRUPT);
}

void rp_view_impl::index_chars (rp_job job)
{
	if (!unicode.empty ())
		return;
	// Record only the first scalar per GID. A symbol cmap is not Unicode.
	std::vector<unsigned> map (face->num_glyphs, UINT32_MAX);
	if (!FT_Select_Charmap (face, FT_ENCODING_UNICODE))
	{
		FT_UInt gid;
		unsigned n = 0;
		for (auto c = FT_Get_First_Char (face, &gid); gid && c <= 0x10ffff;
			c = FT_Get_Next_Char (face, c, &gid))
		{
			if (!(n++ % 2048))
				poll (job);
			if (gid >= map.size () || n > 0x110000)
				throw rp_status (RP_E_CORRUPT);
			if (map[gid] == UINT32_MAX && (c < 0xd800 || c > 0xdfff))
				map[gid] = unsigned (c);
		}
	}
	unicode.swap (map);
}

namespace
{
template<class F> rp_status invoke (F fn) noexcept
{
	try { fn (); return RP_OK; }
	catch (rp_status code) { return code; }
	catch (const std::bad_alloc &) { return RP_E_NOMEM; }
	catch (...) { return RP_E_INTERNAL; }
}

rp_status RP_CALL open_font (rp_module module, const char *id, rp_job job, rp_stream stream, rp_view *out)
{
	if (!out)
		return RP_E_INVALID;
	*out = nullptr;
	if (!module || !id || strcmp (id, "preview") || !job || !stream)
		return RP_E_INVALID;
	auto io = module->host->streams;
	if (!io)
		return RP_E_UNSUPPORTED;
	rp_stream_info info { sizeof (info), RP_ABI_1_0, nullptr, 0, 0, 0 };
	auto status = io->get_info (stream, &info);
	if (status)
		return status;
	if (!RP_VALID_OUTPUT (info, RP_STREAM_INFO_V1_0_SIZE, RP_ABI_1_0, RP_ABI_1_0) || !info.max_read)
		return RP_E_ABI;
	if (info.size == RP_UNKNOWN || !(info.flags & RP_STREAM_RANDOM))
		return RP_E_UNSUPPORTED;
	if (info.size > 128u << 20)
		return RP_E_LIMIT;
	if (info.size < 12)
		return RP_E_CORRUPT;

	return invoke ([&]
	{
		auto doc = std::make_unique<rp_view_impl> ();
		doc->host = module->host;
		auto &data = doc->bytes;
		data.resize (12);
		size_t offset = 0;
		auto read = [&]
		{
			while (offset < data.size ())
			{
				doc->poll (job);
				uint32_t count = std::min ({ info.max_read, 1u << 20, uint32_t (data.size () - offset) });
				uint32_t got = 0;
				if (auto rc = io->read_at (stream, job, offset, data.data () + offset, count, &got))
					throw rc;
				if (!got || got > count)
					throw rp_status (RP_E_IO);
				offset += got;
			}
		};
		read ();
		bool collection = !memcmp (data.data (), "ttcf", 4);
		if (!collection && memcmp (data.data (), "OTTO", 4) && memcmp (data.data (), "\0\1\0\0", 4))
			throw rp_status (RP_E_UNSUPPORTED);
		if (collection && (data[8] || data[9] || data[10] || data[11] > 64))
			throw rp_status (RP_E_LIMIT);
		data.resize (size_t (info.size));
		read ();
		font::check (FT_Init_FreeType (&doc->library));
		doc->select (0);
		doc->faces = unsigned (doc->face->num_faces);
		if (doc->faces > 64)
			throw rp_status (RP_E_LIMIT);
		for (unsigned i = 0; i < doc->faces; ++i)
			doc->pages.push_back ({ i, 0, false });
		for (unsigned i = 0; i < doc->faces; ++i)
		{
			doc->poll (job);
			doc->select (i);
			for (unsigned gid = 0; gid < unsigned (doc->face->num_glyphs); gid += font::per_page)
				doc->pages.push_back ({ i, gid, true });
		}
		*out = doc.release ();
	});
}

rp_status RP_CALL count (rp_view view, rp_job job, uint32_t *out)
{
	if (!view || !job || !out)
		return RP_E_INVALID;
	*out = uint32_t (view->pages.size ());
	return RP_OK;
}

rp_status RP_CALL info (rp_view view, rp_job job, uint32_t index, rp_page *out)
{
	if (!view || !job || index >= view->pages.size ())
		return RP_E_INVALID;
	if (!RP_HAS (out, rp_page, height_pt, RP_ABI_1_0))
		return RP_E_ABI;
	out->struct_size = RP_PAGE_V1_0_SIZE;
	out->abi_version = RP_ABI_1_0;
	out->width_pt = font::width;
	out->height_pt = font::height;
	return RP_OK;
}

rp_status RP_CALL render (rp_view view, rp_job job, const rp_tile *t)
{
	if (!RP_HAS (t, rp_tile, pixels, RP_ABI_1_0))
		return RP_E_ABI;
	if (!view || !job || t->page >= view->pages.size () || !t->pixels || !t->dpi || t->dpi > 9600
		|| !t->width || !t->height || t->width > 2048 || t->height > 2048 || t->stride < t->width * 4
		|| uint64_t (t->stride) * t->height > std::min<uint64_t> (t->capacity, SIZE_MAX)
		|| uint64_t (t->x) + t->width > font::width * t->dpi / 72
		|| uint64_t (t->y) + t->height > font::height * t->dpi / 72)
		return RP_E_INVALID;
	return invoke ([&] { view->render (job, *t); });
}

void RP_CALL close_font (rp_view view) { delete view; }

const rp_viewer_api viewer { sizeof (viewer), RP_ABI_1_0, open_font, count, info, render, close_font };
const rp_handler preview { sizeof (preview), RP_ABI_1_0, "preview", "Font Viewer", RP_VIEWER,
	nullptr, &viewer, nullptr, nullptr, nullptr };

rp_status RP_CALL handler (rp_module, uint32_t index, const rp_handler **out)
{
	if (index || !out)
		return RP_E_INVALID;
	*out = &preview;
	return RP_OK;
}

void RP_CALL shutdown (rp_module module) { delete module; }
}

RP_EXPORT rp_status RP_CALL rover_plugin_init (uint32_t abi, const rp_host_api *host, rp_plugin_api *out)
{
	if (!RP_SUPPORTS (abi, RP_ABI_1_0) || !RP_HAS (host, rp_host_api, streams, RP_ABI_1_0)
		|| !RP_HAS (out, rp_plugin_api, shutdown, RP_ABI_1_0)
		|| !RP_HAS (host->jobs, rp_job_api, cancelled, RP_ABI_1_0) || !host->jobs->cancelled)
		return RP_E_ABI;
	auto io = host->streams;
	if (io && (!RP_HAS (io, rp_stream_api, read_at, RP_ABI_1_0) || !io->get_info || !io->read_at))
		return RP_E_ABI;
	auto module = new (std::nothrow) rp_module_impl { host };
	if (!module)
		return RP_E_NOMEM;
	const rp_plugin_api result { RP_PLUGIN_API_V1_0_SIZE, RP_ABI_1_0, "org.fsrover.font", "Font", "0.1.0", "FsRover",
		"Font specimens and glyphs", RP_CAP_VIEWER, module, 1, handler, shutdown };
	std::memcpy (out, &result, result.struct_size);
	return RP_OK;
}
