// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "pluginhost.h"
#include "viewerstream.h"

namespace plugins
{
struct web_info
{
	std::string path, mime;
	viewer_resource resource {};
};

struct web_provider;
class web_document
{
	static plugin_worker &lane (const package &p, const handler &h, const std::string &path);
	std::shared_ptr<module> owner;
	std::shared_ptr<web_provider> provider;
public:
	viewer_session session;
	web_document (const package &p, const handler &entry, const std::string &path, uint64_t source);
	std::future<rp_status> entry (std::shared_ptr<web_info> out);
	std::future<rp_status> lookup (std::shared_ptr<web_info> out);
};

void finish_web_cleanup ();
bool web_available ();
bool web_source (const std::string &path);
void show_web (HWND &active, const package &p, const handler &entry,
	const std::string &path, uint64_t source);
}
