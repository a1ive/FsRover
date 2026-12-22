// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../../plugins/smart/health.h"
#include "../../../common/plugin/report.h"
#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <fstream>

#define CHECK(x) do { if (!(x)) { fprintf (stderr, "FAIL line %d: %s\n", __LINE__, #x); std::exit (1); } } while (0)

namespace
{
using namespace health;
using op = command;

struct replay : transport
{
	std::map<op, bytes> replies;
	std::vector<op> trace;
	op denied = op::verify_errors;
	size_t cancel_after = 100;
	rp_report_impl report;

	bytes read (op id) override
	{
		trace.push_back (id);
		if (id == denied)
			throw rp_status (RP_E_DENIED);
		if (!replies.count (id))
			throw rp_status (RP_E_UNSUPPORTED);
		return replies.at (id);
	}

	rp_status run (const char *bus, size_t budget = 1024 * 1024)
	{
		trace.clear ();
		report = {};
		report.device = true;
		report.remaining = budget;
		rp_job_api jobs {};
		jobs.cancelled = [] (rp_job job) -> uint32_t {
			auto &r = *reinterpret_cast<replay *> (job);
			return r.trace.size () >= r.cancel_after;
		};
		rp_host_api host {};
		host.jobs = &jobs;
		host.reports = &plugins::reports;
		rp_device_info disk {};
		disk.bus = bus;
		disk.size = 4096;
		try
		{
			collect (host, disk, reinterpret_cast<rp_job> (this), &report, *this);
			return report.finish ();
		}
		catch (rp_status e) { return e; }
	}

	void sequence (std::initializer_list<op> expected)
	{
		CHECK (std::equal (trace.begin (), trace.end (), expected.begin (), expected.end ()));
	}

	const plugins::cell &field (const char *label)
	{
		for (auto &r : report.records)
			if (r.type == plugins::record::kind::field && r.label == label)
				return r.values.front ();
		CHECK (false);
	}
};

void checksum (bytes &b)
{
	unsigned sum = 0;
	b.back () = 0;
	for (auto v : b)
		sum += v;
	b.back () = (uint8_t) (0u - sum);
}

void test_ata ()
{
	replay r;
	auto &id = r.replies[op::identify] = bytes (512);
	id[0] = 0x40;
	auto set_model = [&] (std::string model)
	{
		model.resize (40, ' ');
		for (size_t i = 0; i < 40; ++i)
			id[54 + (i ^ 1)] = model[i];
	};
	set_model ("Samsung SSD 870 EVO 1TB");
	id[164] = id[170] = 1;
	id[167] = id[175] = 0x40;
	r.replies[op::status] = { 0x4f, 0xc2 };
	auto &data = r.replies[op::attributes] = bytes (512);
	data[0] = 1;
	data[2] = 170;
	data[5] = 90;
	data[6] = 80;
	data[7] = 0x34;
	data[8] = 0x12;
	checksum (data);
	CHECK (!r.run ("sata"));
	r.sequence ({ op::identify, op::status, op::attributes, op::thresholds });
	CHECK (r.field ("Drive status").data == "Passed");
	auto row = r.report.records.back ().values;
	CHECK (row.size () == 10 && row[1].data == "Unused_Rsvd_Blk_Ct_Chip");
	CHECK (row[4].data.empty () && row[5].data == "Unknown" && row[6].data == "4660"
		&& row[7].data == "000000001234" && row[8].data.size () == 6);
	r.denied = op::status;
	CHECK (r.run ("ata") == RP_E_DENIED);
	r.sequence ({ op::identify, op::status });
	r.denied = op::verify_errors;
	auto &thr = r.replies[op::thresholds] = bytes (512);
	thr[0] = 1;
	thr[14] = 170;
	thr[15] = 90;
	checksum (thr);
	r.replies[op::status] = { 0xf4, 0x2c };
	set_model ("Unlisted SSD P5.2");
	CHECK (!r.run ("ata") && r.field ("Drive status").severity == RP_ERROR);
	CHECK (r.report.records.back ().values[5].severity == RP_ERROR);
	CHECK (r.field ("Model family").data.starts_with ("Unknown"));
	data[2] = 254;
	checksum (data);
	CHECK (!r.run ("ata") && r.report.records.back ().values[0].number == 254);
	r.replies[op::status].clear ();
	++data[7];
	CHECK (r.run ("ata") == RP_E_CORRUPT);
	data.resize (511);
	CHECK (r.run ("ata") == RP_E_IO);
	id[170] = 0;
	CHECK (r.run ("ata") == RP_E_UNSUPPORTED);
	r.sequence ({ op::identify });
	for (auto bus : { "usb", "uas", "sat", "sntasmedia", "sntrealtek", "sntjmicron", "jmb39x,0", "raid" })
		CHECK (r.run (bus) == RP_E_UNSUPPORTED && r.trace.empty ());
	puts ("PASS no commands for USB or RAID transports, ATA permission loss stops before READ DATA");
	puts ("PASS ATA identify/status/data/thresholds, disabled, presets, unknown, checksum and short data");
}

void test_nvme ()
{
	replay r;
	auto &id = r.replies[op::controller] = bytes (4096);
	id[0] = 1;
	id[24] = 'X';
	auto &data = r.replies[op::health_log] = bytes (512);
	data[0] = 3;
	data[1] = 44;
	data[2] = 1;
	data[3] = 2;
	data[4] = 10;
	data[5] = 101;
	std::fill_n (data.begin () + 32, 16, 255);
	CHECK (!r.run ("nvme"));
	r.sequence ({ op::controller, op::health_log });
	CHECK (r.field ("Critical Warning").severity == RP_ERROR && r.field ("Temperature (°C)").data == "27");
	CHECK (r.field ("Available Spare (%)").severity == RP_WARN && r.field ("Percentage Used").number == 101);
	CHECK (r.report.json ().find ("340282366920938463463374607431768211455") != std::string::npos);
	CHECK (r.report.json ().find ("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF") != std::string::npos);
	CHECK (r.run ("nvme", 1) == RP_E_LIMIT);
	r.cancel_after = 1;
	CHECK (r.run ("nvme") == RP_E_CANCELLED);
	r.sequence ({ op::controller });
	r.cancel_after = 100;
	r.denied = op::health_log;
	CHECK (r.run ("nvme") == RP_E_DENIED);
	r.denied = op::verify_errors;
	data.pop_back ();
	CHECK (r.run ("nvme") == RP_E_IO);
	data.assign (512, 0);
	CHECK (r.run ("nvme") == RP_E_CORRUPT);
	puts ("PASS NVMe identify/log 02, 128-bit values, warnings, report limit, cancellation and errors");
}

void test_scsi ()
{
	replay r;
	auto &id = r.replies[op::inquiry] = bytes (36);
	id[4] = 31;
	r.replies[op::capacity] = { 0, 0, 0, 7, 0, 0, 2, 0 };
	r.replies[op::pages] = { 0, 0, 0, 3, 0x2f, 0x0d, 3 };
	r.replies[op::exceptions] = { 0x2f, 0, 0, 6, 0, 0, 0, 2, 0x5d, 0 };
	r.replies[op::temperatures] = { 0x0d, 0, 0, 6, 0, 0, 0, 2, 0, 39 };
	r.replies[op::read_errors] = { 3, 0, 0, 6, 0, 6, 0, 2, 1, 2 };
	CHECK (!r.run ("sas"));
	r.sequence ({ op::inquiry, op::capacity, op::pages, op::exceptions, op::temperatures, op::read_errors });
	CHECK (r.field ("Capacity (bytes)").number == 4096);
	auto &row = r.report.records.back ().values;
	CHECK (row.size () == 4 && row[0].data == "Read uncorrected errors" && row[0].severity == RP_WARN
		&& row[1].number == 258 && row[2].data == "0102");
	CHECK (r.field ("Informational exceptions").severity == RP_ERROR && r.field ("Temperature (°C)").number == 39);
	r.denied = op::exceptions;
	CHECK (r.run ("scsi") == RP_E_DENIED);
	r.sequence ({ op::inquiry, op::capacity, op::pages, op::exceptions });
	r.denied = op::verify_errors;
	r.replies[op::pages] = { 0, 0, 0, 1, 3 };
	r.replies[op::read_errors][7] = 255;
	CHECK (r.run ("scsi") == RP_E_CORRUPT);
	r.replies[op::read_errors].pop_back ();
	CHECK (r.run ("scsi") == RP_E_IO);
	r.replies[op::pages] = { 0, 0, 0, 0 };
	CHECK (r.run ("scsi") == RP_E_UNSUPPORTED);
	puts ("PASS SCSI inquiry/capacity/supported pages/IE/temperature/read errors, bounds and missing health");
}
}

// Optional replay in the directory produced by capture.exe. Compare the same
// sample, independent of temperature changes between live queries.
void test_capture ()
{
	auto load = [] (const char *path, size_t size) {
		std::ifstream in (path, std::ios::binary);
		bytes result (size);
		CHECK (in.read (reinterpret_cast<char *> (result.data ()), size));
		CHECK (in.peek () == EOF);
		return result;
	};
	replay r;
	r.replies[op::identify] = load ("ata.id", 512);
	r.replies[op::status] = load ("ata.status", 2);
	r.replies[op::attributes] = load ("ata.data", 512);
	r.replies[op::thresholds] = load ("ata.thr", 512);
	CHECK (!r.run ("sata"));
	r.sequence ({ op::identify, op::status, op::attributes, op::thresholds });
	printf ("ATA sample %s C, %s\n", plugins::display (r.field ("Temperature (°C)")).c_str (),
		r.field ("Drive status").data.c_str ());
	r.replies[op::controller] = load ("nvme.id", 4096);
	auto &log = r.replies[op::health_log] = load ("nvme.data", 512);
	int kelvin = log[1] + 256 * log[2];
	CHECK (kelvin > 1 && kelvin < 65534);
	for (int t : { kelvin, kelvin - 1, kelvin + 1 })
	{
		log[1] = (uint8_t) t;
		log[2] = (uint8_t) (t >> 8);
		CHECK (!r.run ("nvme"));
		r.sequence ({ op::controller, op::health_log });
		CHECK (r.field ("Temperature (°C)").data == std::to_string (t - 273));
		printf ("PASS NVMe %s %d K -> %d C\n", t == kelvin ? "sample" : "synthetic", t, t - 273);
	}
}

void test_protocols ()
{
	test_ata ();
	test_nvme ();
	test_scsi ();
}
