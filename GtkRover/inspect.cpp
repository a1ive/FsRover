// SPDX-License-Identifier: GPL-3.0-or-later
#include "app.h"
#include "../common/plugin/inspect.h"
#include "../common/plugin/bitmap_source.h"
#include <algorithm>
#include <thread>

namespace
{
using namespace plugins;
std::thread worker;
std::shared_ptr<rp_job_impl> running;
unsigned selection;
guint timer;
std::vector<choice> previews;

void fill_report (GtkTextBuffer *buffer, const rp_report_impl &report)
{
	auto heading = gtk_text_buffer_create_tag (buffer, nullptr, "weight", PANGO_WEIGHT_BOLD,
		"pixels-above-lines", 8, nullptr);
	auto warning = gtk_text_buffer_create_tag (buffer, nullptr, "underline", PANGO_UNDERLINE_SINGLE, nullptr);
	GtkTextIter end;
	gtk_text_buffer_get_end_iter (buffer, &end);
	auto append = [&] (const std::string &text, GtkTextTag *tag = nullptr)
	{
		if (tag)
			gtk_text_buffer_insert_with_tags (buffer, &end, text.c_str (), -1, tag, nullptr);
		else
			gtk_text_buffer_insert (buffer, &end, text.c_str (), -1);
	};
	// Measure each table independently. Bound padding for long EXIF values.
	auto width = [] (const std::string &text)
	{
		size_t n = 0;
		for (auto p = text.c_str (); *p; p = g_utf8_next_char (p))
			n += g_unichar_iswide (g_utf8_get_char (p)) ? 2 : 1;
		return n;
	};
	std::vector<size_t> columns;
	for (auto it = report.records.begin (); it != report.records.end (); ++it)
	{
		auto &r = *it;
		auto indent = std::string (2 * r.depth, ' ');
		if (r.type == record::kind::group || r.type == record::kind::table)
			append (indent + r.label + "\n", heading);
		if (r.type == record::kind::group)
			continue;
		if (r.type == record::kind::table)
		{
			columns.assign (r.values.size (), 0);
			for (auto row = it; row != report.records.end () && (row == it || row->type == record::kind::row); ++row)
				for (size_t i = 0; i < columns.size (); ++i)
					columns[i] = std::max (columns[i], std::min<size_t> (60, width (display (row->values[i]))));
		}
		append (indent);
		if (r.type == record::kind::field)
			append (r.label + "   ");
		for (size_t i = 0; i < r.values.size (); ++i)
		{
			auto &v = r.values[i];
			auto text = display (v);
			if (v.severity != RP_NORMAL)
				text = (v.severity == RP_ERROR ? "!! " : "! ") + text;
			append (text, v.severity != RP_NORMAL ? warning : nullptr);
			if (i + 1 < r.values.size ())
				append (std::string (3 + columns[i] - std::min (columns[i], width (text)), ' '));
		}
		append ("\n");
	}
}

void show_report (const std::string &title, const rp_report_impl &report)
{
	auto window = new_dialog (title, 880, 580);
	gtk_window_set_titlebar (window, gtk_header_bar_new ());
	auto scroll = gtk_scrolled_window_new ();
	auto view = GTK_TEXT_VIEW (gtk_text_view_new ());
	gtk_text_view_set_monospace (view, TRUE);
	gtk_text_view_set_editable (view, FALSE);
	gtk_text_view_set_cursor_visible (view, FALSE);
	gtk_text_view_set_left_margin (view, 16);
	gtk_text_view_set_top_margin (view, 12);
	gtk_text_view_set_bottom_margin (view, 12);
	gtk_text_view_set_pixels_below_lines (view, 3);
	auto buffer = gtk_text_view_get_buffer (view);
	fill_report (buffer, report);
	gtk_scrolled_window_set_child (GTK_SCROLLED_WINDOW (scroll), GTK_WIDGET (view));
	gtk_window_set_child (window, scroll);
	gtk_window_present (window);
}

gboolean update_progress (gpointer)
{
	auto total = running->total.load ();
	if (!S.closing)
	{
		if (total && total != RP_UNKNOWN)
			gtk_progress_bar_set_fraction (S.progress, std::min (1., double (running->done) / total));
		else
			gtk_progress_bar_pulse (S.progress);
	}
	return G_SOURCE_CONTINUE;
}

void start (inspection request, const std::string &title)
{
	if (S.closing || !begin_job (title))
		return;
	running = std::make_shared<rp_job_impl> ();
	try
	{
		worker = std::thread ([request, title, job = running]
		{
			auto result = run_inspection (request, *job);
			backend::ui ([title, job, result = std::move (result)]
			{
				if (S.closing)
					return;
				worker.join ();
				g_source_remove (timer);
				running.reset ();
				end_job (job->cancelled ? _("Cancelled") : _("Ready"));
				if (job->cancelled)
					return;
				if (result.error.empty ())
					show_report (title, result.report);
				else
					show_error (_("Inspection failed"), result.error);
			});
		});
		timer = g_timeout_add (100, update_progress, nullptr);
	}
	catch (const std::exception &e)
	{
		running.reset ();
		end_job (_("Ready"));
		show_error (_("Inspection failed"), e.what ());
	}
}

struct action
{
	GtkWindow *dialog;
	inspection request;
	std::string title;
	unsigned epoch;
	bool preview;
};

void run_choice (GtkButton *, gpointer data)
{
	auto a = *static_cast<action *> (data);
	gtk_window_destroy (a.dialog);
	if (a.epoch != selection || S.busy || S.closing || S.no_plugins)
		return;
	if (a.preview)
		show_bitmap (a.request, a.title);
	else
		start (std::move (a.request), a.title);
}

void choose (inspection request, uint32_t kind)
{
	if (S.no_plugins || S.busy)
		return;
	request.dispatch = backend::call;
	request.locale = g_get_language_names ()[0];
	request.locale.resize (std::min (request.locale.size (), request.locale.find_first_of (".@")));
	std::replace (request.locale.begin (), request.locale.end (), '_', '-');
	run_job ([kind, path = request.path]
	{
		std::string error;
		auto choices = inspection_choices (kind, path, &error);
		return std::make_pair (std::move (choices), std::move (error));
	}, [request, device = kind == RP_DEVICE_TOOL, preview = kind == RP_VIEWER, epoch = selection] (auto result)
	{
		if (epoch != selection || S.busy)
			return;
		auto &[choices, error] = result;
		if (!error.empty ())
		{
			show_error (_("Preview failed"), error);
			return;
		}
		if (choices.empty ())
		{
			show_error (preview ? _("Preview failed") : _("Inspection failed"), _("No compatible bundled plugin is available."));
			return;
		}
		auto window = new_dialog (preview ? _("Preview") : device ? _("Diagnostics") : _("Inspect"), 470, -1);
		gtk_window_set_titlebar (window, gtk_header_bar_new ());
		gtk_window_set_modal (window, TRUE);
		auto box = dialog_box (window);
		auto label = heading_label (request.path);
		gtk_label_set_ellipsize (GTK_LABEL (label), PANGO_ELLIPSIZE_MIDDLE);
		gtk_box_append (GTK_BOX (box), label);
		if (device)
		{
			auto warning = gtk_label_new (_("Choosing a plugin grants it direct read access to this disk for one query."));
			gtk_label_set_wrap (GTK_LABEL (warning), TRUE);
			gtk_box_append (GTK_BOX (box), warning);
		}
		for (auto &item : choices)
		{
			auto a = new action { window, request, item.entry.name + " — " + request.path, epoch, preview };
			a->request.handler = item.id;
			if (device)
				a->request.approval = item.id.substr (0, item.id.find ('/'));
			auto button = gtk_button_new_with_label ((item.entry.name + "\n" + item.id).c_str ());
			g_signal_connect_data (button, "clicked", G_CALLBACK (run_choice), a,
				[] (gpointer p, GClosure *) { delete static_cast<action *> (p); }, G_CONNECT_DEFAULT);
			gtk_box_append (GTK_BOX (box), button);
		}
		gtk_window_present (window);
	});
}
}

void inspect_file (const std::string &path)
{
	plugins::inspection request;
	request.path = path;
	choose (request, RP_INSPECTOR);
}

// Cache manifest hints for menu sensitivity. Read no document and
// load no code. Recheck the package and image ancestry on invocation.
void discover_previews ()
{
	if (S.no_plugins)
		return;
	run_job ([] { return inspection_choices (RP_VIEWER); }, [] (std::vector<choice> choices)
	{
		previews = std::move (choices);
		update_actions ();
	});
}

bool can_preview (const std::string &path)
{
	return !plugins::bitmap_device (path).empty () && std::any_of (previews.begin (), previews.end (),
		[&] (const choice &item) { return !item.entry.signatures.empty () || item.entry.matches_name (path); });
}

void preview_file (const std::string &path)
{
	plugins::inspection request;
	request.path = path;
	choose (request, RP_VIEWER);
}

void diagnose_disk (const row_data &disk)
{
	plugins::inspection request;
	request.path = "(" + disk.name + ")";
	request.number = disk.block_number;
	request.sequence = disk.disk_sequence;
	request.size = disk.size;
	choose (request, RP_DEVICE_TOOL);
}

void cancel_inspection ()
{
	++selection;
	if (running)
		running->cancelled = true;
}

void inspection_shutdown ()
{
	cancel_inspection ();
	if (worker.joinable ())
	{
		g_source_remove (timer);
		worker.join ();
		running.reset ();
	}
}
