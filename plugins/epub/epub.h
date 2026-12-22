// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "rover_plugin.h"
#include <map>
#include <string>
#include <vector>

namespace epub
{
using std::string;
using std::string_view;
constexpr size_t mib = 1024 * 1024;
constexpr char contents[] = "fsrover-contents.xhtml";
constexpr char xhtml[] = "application/xhtml+xml";

struct failure
{
	rp_status status;
	const char *detail;
};

inline void require (bool ok, rp_status status = RP_E_CORRUPT, const char *detail = "Invalid EPUB")
{
	if (!ok)
		throw failure { status, detail };
}

/* Borrowed for one ABI call only, including every refill on a cache miss. */
struct input
{
	const rp_host_api *host;
	rp_stream stream;
	rp_job job;
	uint32_t max_read;
	void poll () const;
	void read (uint64_t offset, char *dst, size_t count) const;
};

struct member
{
	uint32_t packed, size, crc, local;
	uint16_t flags, method;
	uint64_t data = 0;
};

bool valid_path (string_view path);

struct archive
{
	std::map<string, member> files;
	uint64_t expanded = 0;
	void index (const input &in, uint64_t size);
	string extract (const input &in, const string &path, size_t limit);
};

struct resource
{
	string path, mime, data;
	size_t chapter = 0;
	uint64_t used = 0;
};

struct publication
{
	archive zip;
	std::vector<resource> resources;
	std::map<string, size_t> paths;
	std::vector<size_t> spine;
	size_t cached = 0;
	uint64_t clock = 0;
	bool chinese = false;

	void open (const input &in, uint64_t size);
	const string &load (const input &in, size_t index);
	string chapter (const input &in, const resource &item, string xml) const;
};
}
