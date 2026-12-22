// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <rover_plugin.h>
#include <array>
#include <initializer_list>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace health
{
using bytes = std::vector<uint8_t>;
using view = std::span<const uint8_t>;
using std::to_string;

// No path, arbitrary CDB, log number or data-out buffer in this interface.
enum class command
{
	identify, status, attributes, thresholds,
	controller, health_log,
	inquiry, capacity, capacity16, pages, exceptions, temperatures, read_errors, write_errors, verify_errors
};

uint8_t log_page (command op);
struct transport
{
	virtual bytes read (command op) = 0;
	virtual ~transport () = default;
};

inline void require (bool condition, rp_status error = RP_E_CORRUPT)
{
	if (!condition)
		throw error;
}

inline void check (rp_status status)
{
	if (status)
		throw status;
}

struct cell
{
	uint32_t type, severity;
	std::string text;
	uint64_t number = 0;
	cell (std::string s, uint32_t level = RP_NORMAL)
		: type (RP_TEXT), severity (level), text (std::move (s)) {}
	cell (const char *s, uint32_t level = RP_NORMAL) : cell (std::string (s), level) {}
	cell (uint64_t n, uint32_t level = RP_NORMAL, uint32_t kind = RP_U64)
		: type (kind), severity (level), number (n) {}
	cell (view raw) : type (RP_BYTES), severity (RP_NORMAL),
		text (reinterpret_cast<const char *> (raw.data ()), raw.size ()) {}
	rp_value value () const;
};

struct query
{
	const rp_host_api &host;
	const rp_device_info &disk;
	rp_job job;
	rp_report report;
	transport &device;

	void checkpoint () const;
	bytes read (command op, size_t minimum, size_t maximum = 0);
	void group (const char *label) { check (host.reports->begin_group (report, label)); }
	void end_group () { check (host.reports->end_group (report)); }
	void field (const char *label, const cell &v);
	void table (const char *name, std::initializer_list<const char *> columns);
	void row (std::initializer_list<cell> cells);
	void end_table () { check (host.reports->end_table (report)); }
	void summary (const char *protocol, const std::string &model, const std::string &firmware,
		const std::string &serial, uint64_t capacity);
};

std::string ascii (view raw);
std::string hex (view little_endian);
std::string decimal (view little_endian);
const char *reason (rp_status status);
void ata (query &q);
void nvme (query &q);
void scsi (query &q);
void collect (const rp_host_api &host, const rp_device_info &disk, rp_job job,
	rp_report report, transport &device);
void diagnose (const rp_host_api &host, rp_job job, rp_device device, rp_report report);
}
