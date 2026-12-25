// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <rover_plugin.h>
#include <ft2build.h>
#include FT_FREETYPE_H
#include <vector>

namespace font
{
constexpr unsigned width = 864, height = 648, per_page = 128;
struct page
{
	unsigned face, first;
	bool grid;
};

inline void check (FT_Error error)
{
	if (error)
		throw rp_status (error == FT_Err_Out_Of_Memory ? RP_E_NOMEM : RP_E_CORRUPT);
}
}

struct rp_view_impl
{
	const rp_host_api *host;
	FT_Library library {};
	FT_Face face {};
	std::vector<FT_Byte> bytes;
	std::vector<font::page> pages;
	std::vector<unsigned> unicode;
	unsigned faces = 0;

	~rp_view_impl ();
	void poll (rp_job job) const;
	void select (unsigned index);
	void index_chars (rp_job job);
	void render (rp_job job, const rp_tile &tile);
};
