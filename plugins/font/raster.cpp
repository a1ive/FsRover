// SPDX-License-Identifier: GPL-3.0-or-later
#include "font.h"
#include FT_FONT_FORMATS_H
#include FT_OUTLINE_H
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>

namespace
{
// Original 5x7 capitals and digits for labels, independent of the inspected font.
constexpr char alphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ+-./:? ";
constexpr unsigned char marks[][5] = {
	{62,81,73,69,62},{0,66,127,64,0},{98,81,73,73,70},{34,65,73,73,54},{24,20,18,127,16},
	{39,69,69,69,57},{60,74,73,73,48},{1,113,9,5,3},{54,73,73,73,54},{6,73,73,41,30},
	{126,9,9,9,126},{127,73,73,73,54},{62,65,65,65,34},{127,65,65,34,28},{127,73,73,73,65},
	{127,9,9,9,1},{62,65,73,73,122},{127,8,8,8,127},{0,65,127,65,0},{32,64,65,63,1},
	{127,8,20,34,65},{127,64,64,64,64},{127,2,12,2,127},{127,4,8,16,127},{62,65,65,65,62},
	{127,9,9,9,6},{62,65,81,33,94},{127,9,25,41,70},{38,73,73,73,50},{1,1,127,1,1},
	{63,64,64,64,63},{31,32,64,32,31},{63,64,56,64,63},{99,20,8,20,99},{3,4,120,4,3},
	{97,81,73,69,67},{8,8,62,8,8},{8,8,8,8,8},{0,96,96,0,0},{96,16,8,4,3},
	{0,54,54,0,0},{2,1,89,9,6},{0,0,0,0,0}
};
static_assert (sizeof (alphabet) - 1 == sizeof (marks) / sizeof (marks[0]));

struct canvas
{
	rp_view_impl &view;
	const rp_tile &t;
	FT_Face face;
	int left, top, right, bottom;

	int px (int pt) const { return (pt * int (t.dpi) + 36) / 72; }
	uint8_t *pixel (int x, int y) const
	{
		return t.pixels + size_t (y - top) * t.stride + (x - left) * 4;
	}

	void fill (int x, int y, int w, int h, uint32_t color) const
	{
		int end = std::min (right, x + w);
		for (int j = std::max (top, y); j < std::min (bottom, y + h); ++j)
			for (int i = std::max (left, x); i < end; ++i)
				memcpy (pixel (i, j), &color, 4);
	}

	void label (int x, int y, const std::string &text, int size = 1, uint32_t ink = 0xff39536a) const
	{
		int unit = std::max (1, int (t.dpi) * size / 72);
		// Hide tiny cell labels rather than running into the adjacent cell.
		if (y >= 68 && (int (text.size ()) * 6 - 1) * unit > px (48))
			return;
		if (px (y) >= bottom || px (y) + 7 * unit <= top)
			return;
		int start = px (x);
		for (char ch : text)
		{
			if (start >= right)
				break;
			if (ch >= 'a' && ch <= 'z')
				ch -= 32;
			auto p = strchr (alphabet, ch);
			auto &shape = marks[(p ? p : strchr (alphabet, '?')) - alphabet];
			for (int i = 0; i < 5; ++i)
				for (int j = 0; j < 7; ++j)
					if (shape[i] & (1 << j))
						fill (start + i * unit, px (y) + j * unit, unit, unit, ink);
			start += 6 * unit;
		}
	}

	void size (unsigned points) const
	{
		font::check (FT_Set_Char_Size (face, 0, points * 64, t.dpi, t.dpi));
	}

	// Clip in page pixels. FreeType's span coordinates are relative to the
	// baseline and point up. No intermediate bitmap sized by font data.
	struct spans
	{
		const canvas &dst;
		int x, baseline;

		static void write (int y, int count, const FT_Span *runs, void *user)
		{
			auto &s = *static_cast<spans *> (user);
			int row = s.baseline - 1 - y;
			if (row < s.dst.top || row >= s.dst.bottom)
				return;
			for (int i = 0; i < count; ++i)
			{
				int start = s.x + runs[i].x;
				int end = std::min (s.dst.right, start + runs[i].len);
				int alpha = runs[i].coverage;
				for (int x = std::max (start, s.dst.left); x < end; ++x)
				{
					auto dst = s.dst.pixel (x, row);
					for (int k = 0; k < 3; ++k)
						dst[k] = uint8_t ((dst[k] * (255 - alpha) + 24 * alpha + 127) / 255);
				}
			}
		}
	};

	int glyph (unsigned gid, int x, int baseline, int x0, int y0, int x1, int y1, bool center) const
	{
		font::check (FT_Load_Glyph (face, gid, FT_LOAD_NO_HINTING | FT_LOAD_NO_BITMAP | FT_LOAD_NO_SVG));
		auto slot = face->glyph;
		if (slot->format != FT_GLYPH_FORMAT_OUTLINE)
			throw rp_status (RP_E_UNSUPPORTED);
		auto advance = std::clamp<long> (slot->advance.x / 64, 0, 16384);
		if (slot->outline.n_points == 0)
			return advance;
		FT_BBox box;
		FT_Outline_Get_CBox (&slot->outline, &box);
		if (box.xMin < -16384 * 64 || box.xMax > 16384 * 64 ||
			box.yMin < -16384 * 64 || box.yMax > 16384 * 64)
			throw rp_status (RP_E_LIMIT);
		if (!center && x + (box.xMax + 63) / 64 > x1)
			return x1 - x;
		if (center)
		{
			x -= (box.xMin + box.xMax) / 128;
			baseline += (box.yMin + box.yMax) / 128;
		}
		spans target { *this, x, baseline };
		FT_Raster_Params params {};
		params.flags = FT_RASTER_FLAG_AA | FT_RASTER_FLAG_DIRECT | FT_RASTER_FLAG_CLIP;
		params.gray_spans = spans::write;
		params.user = &target;
		params.clip_box = { std::max (left, x0) - x, baseline - std::min (bottom, y1),
			std::min (right, x1) - x, baseline - std::max (top, y0) };
		auto &r = params.clip_box;
		if (r.xMin < r.xMax && r.yMin < r.yMax && r.xMin * 64 < box.xMax && r.xMax * 64 > box.xMin
			&& r.yMin * 64 < box.yMax && r.yMax * 64 > box.yMin)
			font::check (FT_Outline_Render (view.library, &slot->outline, &params));
		return advance;
	}

	void grid (unsigned first, rp_job job) const
	{
		size (28);
		for (int row = 0; row < 8; ++row)
		{
			int y = 68 + row * 70;
			if (px (y + 70) <= top || px (y) >= bottom)
				continue;
			view.poll (job);
			for (int col = 0; col < 16; ++col)
			{
				int x = 16 + col * 52;
				unsigned gid = first + row * 16 + col;
				if (gid >= view.unicode.size ())
					return;
				if (px (x + 52) <= left || px (x) >= right)
					continue;
				fill (px (x), px (y), px (51), px (69), 0xfff1f5f8);
				glyph (gid, px (x + 26), px (y + 22), px (x), px (y), px (x + 51), px (y + 43), true);
				char code[16];
				if (view.unicode[gid] != UINT32_MAX)
				{
					snprintf (code, sizeof (code), "U+%04X", view.unicode[gid]);
					label (x + 3, y + 46, code);
				}
				label (x + 3, y + 57, "G" + std::to_string (gid));
			}
		}
	}

	void sample (rp_job job) const
	{
		bool mapped = face->charmap && face->charmap->encoding == FT_ENCODING_UNICODE;
		auto has = [=, this] (char32_t c) { return mapped && FT_Get_Char_Index (face, c); };
		const char32_t *latin = U"The quick brown fox jumps over the lazy dog. 0123456789";
		const char32_t *local = has (U'春') ? U"春眠不觉晓，处处闻啼鸟。 天地玄黄，宇宙洪荒。" : latin;
		const char32_t *alternate = nullptr;
		if (has (U'あ'))
			alternate = U"あいうえお  アイウエオ  春夏秋冬";
		else if (has (U'한'))
			alternate = U"한글  아름다운 우리나라";
		if (alternate && !has (U'春'))
			local = alternate;
		bool emoji = has (U'😀') && has (U'🙂');
		bool symbols = !has (U'A') && !has (U'春') && !alternate && !emoji;

		auto line = [&] (int y, unsigned pt, const char32_t *str)
		{
			int start = y - int (pt), end = y + int (pt) / 3;
			// Rows are deterministic even if a tile sees only a single row.
			if (px (end) <= top || px (start) >= bottom)
				return;
			view.poll (job);
			label (28, y - int (pt) / 2, std::to_string (pt) + " PT");
			size (pt);
			int x = px (98);
			int limit = px (836);
			int used = 0;
			for (; mapped && !symbols && *str && x < limit; ++str)
			{
				auto gid = FT_Get_Char_Index (face, *str);
				if (!gid)
					continue;
				x += glyph (gid, x, px (y), px (96), px (start), limit, px (end), false);
				if (*str != U' ')
					++used;
			}
			if (!used)
			{
				x = px (98);
				int step = std::max (px (pt + 4), 1);
				for (unsigned gid = 1; gid < view.unicode.size () && gid <= 1024 && x + step <= limit; ++gid)
				{
					if (!(gid % 64))
						view.poll (job);
					glyph (gid, x + step / 2, px (y) - px (pt) / 3, x, px (start), x + step, px (end), true);
					if (face->glyph->outline.n_points)
						x += step;
				}
			}
		};
		line (155, 72, emoji ? U"😀 🙂 😎 😋 😊" : U"Aa Bb 0123 永 中文");
		line (222, 24, U"ABCDEFGHIJKLMNOPQRSTUVWXYZ 0123456789");
		line (262, 24, U"abcdefghijklmnopqrstuvwxyz !@#$%&*()?");
		fill (px (28), px (288), px (808), std::max (1, px (1)), 0xffd4dfe7);
		line (326, 12, latin);
		line (368, 16, latin);
		line (418, 24, local);
		line (492, 36, alternate ? alternate : has (U'春') ? U"大漠孤烟直，长河落日圆。" : U"The quick brown fox jumps.");
		line (594, 48, emoji ? U"🌞 🌈 🌙 ✨ 🚀" : has (U'春') ? U"春夏秋冬  Aa Bb 0123" : U"Pack my box 012345");
	}
};
}

void rp_view_impl::render (rp_job job, const rp_tile &tile)
{
	poll (job);
	auto page = pages[tile.page];
	select (page.face);
	index_chars (job);
	canvas c { *this, tile, face, int (tile.x), int (tile.y), int (tile.x + tile.width), int (tile.y + tile.height) };
	c.fill (c.left, c.top, tile.width, tile.height, 0xffffffff);
	c.fill (0, 0, c.right, c.px (56), 0xff19354b);
	auto family = face->family_name ? face->family_name : "UNNAMED";
	auto style = face->style_name ? face->style_name : "";
	c.label (20, 11, std::string (family).substr (0, 36) + "  " + std::string (style).substr (0, 16), 2, 0xffffffff);
	std::string meta = "FACE " + std::to_string (page.face + 1) + "/" + std::to_string (faces)
		+ "   " + FT_Get_Font_Format (face) + "   " + std::to_string (face->num_glyphs) + " GLYPHS";
	if (FT_HAS_MULTIPLE_MASTERS (face))
		meta += "   DEFAULT";
	if (FT_HAS_COLOR (face))
		meta += "   MONO";
	if (page.grid)
		meta += "   GID " + std::to_string (page.first) + "-" +
			std::to_string (std::min (page.first + 127, unsigned (face->num_glyphs) - 1));
	c.label (20, 36, meta, 1, 0xffb7dfe8);
	if (page.grid)
		c.grid (page.first, job);
	else
		c.sample (job);
}
