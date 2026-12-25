// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../GtkRover/backend.h"
#include "../../common/plugin/inspect.h"
#include "../../common/plugin/isolation.h"
#include <rover.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <set>

#define CHECK(x) do { if (!(x)) { fprintf (stderr, "FAILED line %d: %s\n", __LINE__, #x); std::abort (); } } while (0)

using namespace plugins;

static std::vector<uint8_t> paint (parser_session &doc, rp_job job, unsigned index, unsigned dpi, unsigned step)
{
	unsigned w = 12 * dpi, h = 9 * dpi;
	std::vector<uint8_t> image (size_t (w) * h * 4);
	for (unsigned y = 0; y < h; y += step)
		for (unsigned x = 0; x < w; x += step)
		{
			unsigned dx = std::min (step, w - x), dy = std::min (step, h - y), stride = dx * 4 + 7;
			std::vector<uint8_t> bytes (size_t (stride) * dy, 0xea);
			rp_tile tile { sizeof (tile), RP_ABI_1_0, index, dpi, x, y, dx, dy, stride, bytes.size (), bytes.data () };
			CHECK (!doc.render (job, tile));
			for (unsigned j = 0; j < dy; ++j)
			{
				auto line = bytes.data () + size_t (j) * stride;
				CHECK (line[dx * 4] == 0xea && line[stride - 1] == 0xea);
				memcpy (image.data () + ((size_t (y) + j) * w + x) * 4, line, size_t (dx) * 4);
			}
		}
	return image;
}

int main (int argc, char **argv)
{
	if (argc == 2 && std::string_view (argv[1]) == "--rover-parser")
		return parser_main ();
	CHECK (argc == 3 || argc == 4);
	backend::start (ROVER_INIT_NO_HOSTDISK, [] {});
	inspection request;
	request.dispatch = backend::call;
	request.handler = "org.fsrover.font/preview";
	backend::call ([&]
	{
		CHECK (!rover_posixfile_add ("img0", argv[1], 0));
		CHECK (!rover_loopback_add ("loop0", "(img0)/inner.tar", 0));
		std::string error;
		// A name hit needs no file read. Only a signature lookup opens the file.
		auto choices = inspection_choices (RP_VIEWER, "(loop0)/missing.TTF", &error);
		CHECK (error.empty () && choices.size () == 1 && choices.front ().id == request.handler);
		CHECK (inspection_choices (RP_VIEWER, "(img0)/missing.bin", &error).empty () && !error.empty ());
		CHECK (inspection_choices (RP_VIEWER, "(hd0)/test.bin", &error).empty () && error.empty ());
		CHECK (inspection_choices (RP_VIEWER, "(crypto0)/test.ttf").empty ());
	});

	std::ifstream cases (argv[2]);
	std::string name;
	int expected;
	unsigned faces, tested = 0;
	std::vector<uint8_t> first;
	while (cases >> name >> request.path >> expected >> faces)
	{
		if (name == "bare" || name == "renamed" || name == "short" || name == "other")
			backend::call ([&]
			{
				std::string detail;
				auto choices = inspection_choices (RP_VIEWER, request.path, &detail);
				CHECK (detail.empty ());
				if (expected > 0)
					CHECK (choices.size () == 1 && choices.front ().id == request.handler);
				else
					CHECK (choices.empty ());
			});
		rp_job_impl job;
		bool opened = false;
		auto error = run_bitmap (request, job, [&] (parser_session &doc)
		{
			CHECK (expected > 0 && faces);
			opened = true;
			if (name == "nested")
				backend::call ([] { CHECK (rover_loopback_del ("loop0") != 0); });
			for (unsigned index : std::set<unsigned> { 0, faces - 1, faces, unsigned (expected - 1) })
			{
				uint32_t count = 0;
				rp_page page {};
				CHECK (!doc.page (&job, index, count, page) && count == unsigned (expected));
				CHECK (page.width_pt == 864 && page.height_pt == 648);
				auto whole = paint (doc, &job, index, 72, 2048);
				CHECK (whole == paint (doc, &job, index, 72, 217));
				if (index == 0 || index == faces)
					CHECK (paint (doc, &job, index, 117, 2048) == paint (doc, &job, index, 117, 512));
				if (first.empty ())
					first = whole;
				if ((name == "nested" || name == "bare" || name == "renamed") && !index)
					CHECK (whole == first);
				if (argc == 4)
				{
					std::ofstream file (std::string (argv[3]) + "/" + name + "-" + std::to_string (index) + ".bgra",
						std::ios::binary);
					CHECK (file.write (reinterpret_cast<const char *> (whole.data ()), whole.size ()));
				}
			}
			return RP_OK;
		});
		printf ("%s expected=%d %s\n", name.c_str (), expected, error.c_str ());
		CHECK (opened == (expected > 0));
		CHECK (opened ? error.empty () : error.find ("(" + std::to_string (expected) + ")") != error.npos);
		++tested;
	}
	CHECK (tested && cases.eof () && !first.empty ());
	backend::call ([] { CHECK (!rover_loopback_del ("loop0")); });
	request.path = "(loop0)/sample.ttf";
	rp_job_impl gone;
	CHECK (run_bitmap (request, gone, {}).find ("(-7)") != std::string::npos);
	request.path = "(img0)/inner.tar";
	rp_job_impl cancelled;
	cancelled.cancelled = true;
	CHECK (run_bitmap (request, cancelled, {}).find ("(-5)") != std::string::npos);
	backend::call ([] { CHECK (!rover_posixfile_del ("img0")); });
	backend::stop ();
	puts ("PASS isolated viewer, page counts, tiles, nesting, errors, cancel and detach");
}
