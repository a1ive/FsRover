// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise the GTK file worker and parser without requiring a display.
#include "../../GtkRover/backend.h"
#include "../../common/plugin/inspect.h"
#include "../../common/plugin/isolation.h"
#include <rover.h>
#include <cstdio>
#include <cstdlib>
#include <set>

#define CHECK(x) do { if (!(x)) { std::fprintf (stderr, "FAILED line %d: %s\n", __LINE__, #x); std::abort (); } } while (0)

using namespace plugins;

int main (int argc, char **argv)
{
	if (argc == 2 && std::string_view (argv[1]) == "--rover-parser")
		return parser_main ();
	CHECK (argc == 2);
	backend::start (ROVER_INIT_NO_HOSTDISK, [] {});
	const std::string prefix = "org.fsrover.cert/";
	backend::call ([&]
	{
		CHECK (!rover_posixfile_add ("img0", argv[1], 0));
		CHECK (!rover_loopback_add ("loop0", "(img0)/inner.tar", 0));
		std::set<std::string> expected { "x509", "pkcs7", "authenticode" };
		for (auto &entry : inspection_choices (RP_INSPECTOR))
			if (entry.id.starts_with (prefix))
				CHECK (expected.erase (entry.id.substr (prefix.size ())) == 1);
		CHECK (expected.empty ());
	});

	auto inspect = [&] (const char *id, const char *name, rp_status expected)
	{
		rp_job_impl job;
		inspection request;
		request.handler = prefix + id;
		request.path = std::string ("(loop0)/") + name;
		unsigned calls = 0;
		request.dispatch = [&] (std::function<void ()> fn)
		{
			backend::call (std::move (fn));
			// Cancel after the first read, with the source and parser still live.
			if (++calls == 2 && expected == RP_E_CANCELLED)
				job.cancelled = true;
		};
		auto result = run_inspection (request, job);
		if (expected)
		{
			CHECK (result.error.find ("(" + std::to_string (expected) + ")") != std::string::npos);
			CHECK (result.report.records.empty ());
			if (expected == RP_E_CANCELLED)
				CHECK (calls >= 3 && job.cancelled);
		}
		else
		{
			CHECK (result.error.empty () && calls >= 3);
			CHECK (!result.report.records.empty () && !result.report.finish ());
			std::fputs (result.format (true).c_str (), stdout);
		}
	};
	inspect ("x509", "bad.pem", RP_E_CORRUPT);
	inspect ("x509", "bundle.pem", RP_OK);
	inspect ("pkcs7", "signed.p7b", RP_E_CANCELLED);
	inspect ("pkcs7", "signed.p7b", RP_OK);
	inspect ("authenticode", "too-many.sys", RP_E_LIMIT);
	inspect ("authenticode", "x64.sys", RP_OK);
	backend::call ([] { CHECK (!rover_loopback_del ("loop0")); });
	inspect ("x509", "leaf.der", RP_E_IO);
	backend::call ([] { CHECK (!rover_loopback_add ("loop0", "(img0)/inner.tar", 0)); });
	inspect ("x509", "leaf.der", RP_OK);
	backend::call ([]
	{
		CHECK (!rover_loopback_del ("loop0"));
		CHECK (!rover_posixfile_del ("img0"));
	});
	backend::stop ();
	return 0;
}
