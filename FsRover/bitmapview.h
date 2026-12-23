// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "pluginhost.h"
#include "viewerstream.h"
#include <vector>

namespace plugins
{
struct bitmap_page
{
	uint32_t index, count = 0;
	rp_page info {};
};

struct bitmap_tile
{
	rp_tile region {};
	std::vector<uint8_t> data;
};

class parser_session;
class bitmap_document
{
	static plugin_worker &lane (const package &, const handler &, const std::string &);
	std::shared_ptr<module> owner;
	std::shared_ptr<parser_session> parser;
public:
	viewer_session session;
	bitmap_document (const package &, const handler &, const std::string &, uint64_t);
	std::future<rp_status> page (std::shared_ptr<bitmap_page>);
	std::future<rp_status> render (std::shared_ptr<bitmap_tile>);
};

void show_bitmap (HWND &active, const package &, const handler &, const std::string &, uint64_t);
}
