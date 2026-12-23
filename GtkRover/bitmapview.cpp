// SPDX-License-Identifier: GPL-3.0-or-later
#include "app.h"
#include "../common/plugin/inspect.h"
#include "../common/plugin/isolation.h"
#include <algorithm>
#include <cmath>
#include <condition_variable>
#include <cstring>
#include <map>
#include <mutex>
#include <thread>

namespace
{
constexpr int edge = 512;
constexpr size_t copy_limit = 32 << 20;

struct block
{
	uint64_t revision;
	unsigned index, dpi, count = 0;
	rp_page page {};
	int x = 0, y = 0, w = 0, h = 0;
	bool copying = false;
	std::vector<uint8_t> pixels;

	rp_status run (plugins::parser_session &parser, rp_job job)
	{
		if (!w)
			return parser.page (job, index, count, page);
		pixels.resize (size_t (w) * h * 4);
		rp_tile t { sizeof (t), RP_ABI_1_0, index, dpi, unsigned (x), unsigned (y),
			unsigned (w), unsigned (h), unsigned (w * 4), pixels.size (), pixels.data () };
		return parser.render (job, t);
	}
};

struct viewer;
using view_ptr = std::shared_ptr<viewer>;
using tile = std::shared_ptr<block>;
std::vector<view_ptr> windows; // GTK thread, including windows still draining

struct viewer : std::enable_shared_from_this<viewer>
{
	// One worker owns the parser for the entire document. The UI submits
	// only one request at a time and recomputes visibility on completion.
	std::thread worker;
	rp_job_impl job;
	std::mutex mutex;
	std::condition_variable wake;
	tile pending;

	GtkWindow *dialog {};
	GtkWidget *area {}, *previous {}, *next {}, *number {}, *total {}, *status {}, *copy {};
	enum { fit, width, manual } mode = fit;
	rp_page page {};
	unsigned index = 0, count = 0, dpi = 0;
	uint64_t revision = 0;
	bool busy = false;
	int zoom = 100, scale = 1, cw = 0, ch = 0, w = 0, h = 0;
	int x = 0, y = 0, anchor_x = 0, anchor_y = 0;
	std::map<std::pair<int, int>, tile> visible;
	std::vector<uint8_t> clipboard;
	int copy_x = 0, copy_y = 0;

	void stop ()
	{
		{
			std::lock_guard guard (mutex);
			job.cancelled = true;
		}
		wake.notify_one ();
	}

	rp_status drive (plugins::parser_session &parser)
	{
		for (;;)
		{
			tile item;
			{
				std::unique_lock guard (mutex);
				wake.wait_for (guard, std::chrono::seconds (1), [&] { return pending || job.cancelled; });
				if (job.cancelled)
					return RP_E_CANCELLED;
				item = std::move (pending);
			}
			if (!item)
			{
				if (parser.failed ())
				{
					job.error = _("The preview process stopped unexpectedly.");
					return RP_E_INTERNAL;
				}
				continue;
			}
			if (auto rc = item->run (parser, &job))
				return rc;
			backend::ui ([self = shared_from_this (), item]
			{
				if (!S.closing && !self->job.cancelled)
					self->complete (item);
			});
		}
	}

	void submit (int left = 0, int top = 0, bool copying = false)
	{
		auto item = std::make_shared<block> ();
		item->revision = revision;
		item->index = index;
		item->dpi = dpi;
		if (page.width_pt)
		{
			item->x = left;
			item->y = top;
			item->w = std::min (edge, w - left);
			item->h = std::min (edge, h - top);
			item->copying = copying;
		}
		busy = true;
		{
			std::lock_guard guard (mutex);
			pending = std::move (item);
		}
		wake.notify_one ();
	}

	void schedule ()
	{
		if (busy || job.cancelled)
			return;
		if (!page.width_pt)
			return submit ();
		if (!dpi)
			return;
		if (!clipboard.empty ())
			return submit (copy_x, copy_y, true);
		for (int top = std::max (0, -y) / edge * edge; top < std::min (h, ch - y); top += edge)
			for (int left = std::max (0, -x) / edge * edge; left < std::min (w, cw - x); left += edge)
				if (!visible.contains ({ left, top }))
					return submit (left, top);
	}

	void controls ()
	{
		gtk_editable_set_text (GTK_EDITABLE (number), std::to_string (index + 1).c_str ());
		gtk_label_set_text (GTK_LABEL (total), ("/ " + std::to_string (count)).c_str ());
		gtk_widget_set_sensitive (previous, index > 0);
		gtk_widget_set_sensitive (next, index + 1 < count);
		gtk_widget_set_sensitive (number, count > 0);
	}

	void update_zoom ()
	{
		auto text = dpi ? std::to_string (int (std::round (dpi * 100. / (96 * scale)))) + "%" : "…";
		if (!clipboard.empty ())
			text += " …";
		gtk_label_set_text (GTK_LABEL (status), text.c_str ());
		gtk_widget_set_sensitive (copy, dpi && uint64_t (w) * h <= copy_limit / 4 && clipboard.empty ());
	}

	void start_copy ()
	{
		if (!gtk_widget_get_sensitive (copy))
			return;
		clipboard.resize (size_t (w) * h * 4);
		copy_x = copy_y = 0;
		update_zoom ();
		schedule ();
	}

	void copy_tile (const block &b)
	{
		for (int row = 0; row < b.h; ++row)
			memcpy (clipboard.data () + ((b.y + row) * w + b.x) * 4, b.pixels.data () + row * b.w * 4, b.w * 4);
		copy_x += b.w;
		if (copy_x < w)
			return;
		copy_x = 0;
		copy_y += b.h;
		if (copy_y < h)
			return;
		// Publish only a complete page. GDK retains the pixels independently
		// of the viewer while this application owns the clipboard.
		auto data = new std::vector<uint8_t> ();
		data->swap (clipboard);
		auto bytes = g_bytes_new_with_free_func (data->data (), data->size (),
			[] (gpointer p) { delete static_cast<std::vector<uint8_t> *> (p); }, data);
		auto texture = gdk_memory_texture_new (w, h, GDK_MEMORY_B8G8R8A8_PREMULTIPLIED, bytes, w * 4);
		gdk_clipboard_set_texture (gtk_widget_get_clipboard (area), texture);
		g_object_unref (texture);
		g_bytes_unref (bytes);
		update_zoom ();
	}

	bool intersects (const block &b) const
	{
		return b.x + x < cw && b.y + y < ch && b.x + x + b.w > 0 && b.y + y + b.h > 0;
	}

	void complete (const tile &item)
	{
		busy = false;
		if (revision == item->revision)
		{
			if (!item->w)
			{
				page = item->page;
				count = item->count;
				controls ();
				layout ();
			}
			else if (item->copying)
				copy_tile (*item);
			else if (intersects (*item))
			{
				visible[{ item->x, item->y }] = item;
				gtk_widget_queue_draw (area);
			}
		}
		schedule ();
	}

	void reset ()
	{
		++revision;
		visible.clear ();
		std::vector<uint8_t> ().swap (clipboard);
		gtk_widget_queue_draw (area);
	}

	void jump (unsigned target)
	{
		if (target < count && target != index)
		{
			index = target;
			page = {};
			dpi = x = y = w = h = 0;
			reset ();
			update_zoom ();
			schedule ();
		}
		controls ();
		gtk_widget_grab_focus (area);
	}

	void pan (int left, int top)
	{
		x = w <= cw ? (cw - w) / 2 : std::clamp (left, cw - w, 0);
		y = h <= ch ? (ch - h) / 2 : std::clamp (top, ch - h, 0);
		std::erase_if (visible, [this] (const auto &p) { return !intersects (*p.second); });
		gtk_widget_queue_draw (area);
		schedule ();
	}

	void layout ()
	{
		if (!page.width_pt)
			return;
		scale = gtk_widget_get_scale_factor (area);
		cw = gtk_widget_get_width (area) * scale;
		ch = gtk_widget_get_height (area) * scale;
		if (!cw || !ch)
			return;
		double value = std::round (zoom * 96. * scale / 100.);
		if (mode != manual)
		{
			value = (cw - 16 * scale) * 72. / page.width_pt;
			if (mode == fit)
				value = std::min (value, (ch - 16 * scale) * 72. / page.height_pt);
		}
		auto target = unsigned (std::clamp (value, 1., 9600.));
		if (target != dpi)
			reset ();
		auto ratio = dpi ? double (target) / dpi : 1.;
		dpi = target;
		w = int (std::ceil (page.width_pt * dpi / 72));
		h = int (std::ceil (page.height_pt * dpi / 72));
		pan (cw / 2 - int ((cw / 2 - x) * ratio), ch / 2 - int ((ch / 2 - y) * ratio));
		update_zoom ();
	}

	void magnify (double factor)
	{
		mode = manual;
		zoom = factor && dpi ? std::clamp (int (std::round (dpi * factor * 100 / (96 * scale))), 10, 1600) : 100;
		layout ();
	}

	void draw (cairo_t *cr)
	{
		cairo_set_source_rgb (cr, .17, .18, .20);
		cairo_paint (cr);
		cairo_scale (cr, 1. / scale, 1. / scale);
		for (auto &[key, b] : visible)
		{
			// GTK may keep the recorded Cairo surface past the next pan.
			auto surface = cairo_image_surface_create_for_data (b->pixels.data (), CAIRO_FORMAT_ARGB32,
				b->w, b->h, b->w * 4);
			static cairo_user_data_key_t owner;
			auto keep = new tile (b);
			if (cairo_surface_set_user_data (surface, &owner, keep, [] (void *p) { delete static_cast<tile *> (p); }))
			{
				delete keep;
				cairo_surface_destroy (surface);
				continue;
			}
			cairo_set_source_surface (cr, surface, x + b->x, y + b->y);
			cairo_pattern_set_filter (cairo_get_source (cr), CAIRO_FILTER_NEAREST);
			cairo_rectangle (cr, x + b->x, y + b->y, b->w, b->h);
			cairo_fill (cr);
			cairo_surface_destroy (surface);
		}
	}

	bool key (guint key, GdkModifierType state)
	{
		auto focus = gtk_window_get_focus (dialog);
		if (focus && (focus == number || gtk_widget_is_ancestor (focus, number)))
			return false;
		switch (key)
		{
		case GDK_KEY_Page_Up: case GDK_KEY_Left: jump (index - 1); break;
		case GDK_KEY_Page_Down: case GDK_KEY_Right: jump (index + 1); break;
		case GDK_KEY_Home: jump (0); break;
		case GDK_KEY_End: jump (count - 1); break;
		case GDK_KEY_plus: case GDK_KEY_equal: case GDK_KEY_KP_Add: magnify (1.25); break;
		case GDK_KEY_minus: case GDK_KEY_KP_Subtract: magnify (.8); break;
		case GDK_KEY_0: magnify (0); break;
		case GDK_KEY_c: case GDK_KEY_C:
			if (!(state & GDK_CONTROL_MASK))
				return false;
			start_copy ();
			break;
		default: return false;
		}
		return true;
	}

	void build (const std::string &title)
	{
		dialog = new_dialog (title, 960, 740);
		auto header = GTK_HEADER_BAR (gtk_header_bar_new ());
		gtk_window_set_titlebar (dialog, GTK_WIDGET (header));
		area = gtk_drawing_area_new ();
		gtk_widget_set_focusable (area, TRUE);
		gtk_window_set_child (dialog, area);
		auto button = [&] (const char *icon, const char *tip, void (*click) (GtkButton *, viewer *), bool end = false)
		{
			auto b = gtk_button_new_from_icon_name (icon);
			gtk_widget_set_tooltip_text (b, tip);
			g_signal_connect (b, "clicked", G_CALLBACK (click), this);
			if (end)
				gtk_header_bar_pack_end (header, b);
			else
				gtk_header_bar_pack_start (header, b);
			return b;
		};
		previous = button ("go-previous-symbolic", _("Previous page"), [] (GtkButton *, viewer *v) { v->jump (v->index - 1); });
		number = gtk_entry_new ();
		gtk_editable_set_width_chars (GTK_EDITABLE (number), 5);
		gtk_editable_set_max_width_chars (GTK_EDITABLE (number), 7);
		gtk_entry_set_max_length (GTK_ENTRY (number), 7);
		gtk_entry_set_input_purpose (GTK_ENTRY (number), GTK_INPUT_PURPOSE_DIGITS);
		gtk_widget_set_tooltip_text (number, _("Page number"));
		gtk_header_bar_pack_start (header, number);
		total = gtk_label_new ("");
		gtk_header_bar_pack_start (header, total);
		next = button ("go-next-symbolic", _("Next page"), [] (GtkButton *, viewer *v) { v->jump (v->index + 1); });
		copy = button ("edit-copy-symbolic", _("Copy page"), [] (GtkButton *, viewer *v) { v->start_copy (); }, true);
		button ("zoom-fit-best-symbolic", _("Fit page"), [] (GtkButton *, viewer *v) { v->mode = fit; v->layout (); }, true);
		button ("zoom-fit-width-symbolic", _("Fit width"), [] (GtkButton *, viewer *v) { v->mode = width; v->layout (); }, true);
		button ("zoom-in-symbolic", _("Zoom in"), [] (GtkButton *, viewer *v) { v->magnify (1.25); }, true);
		button ("zoom-original-symbolic", _("Actual size"), [] (GtkButton *, viewer *v) { v->magnify (0); }, true);
		button ("zoom-out-symbolic", _("Zoom out"), [] (GtkButton *, viewer *v) { v->magnify (.8); }, true);
		status = gtk_label_new ("");
		gtk_header_bar_pack_end (header, status);
		controls ();
		update_zoom ();

		// Signal handlers and the draw callback can outlive the worker.
		g_object_set_data_full (G_OBJECT (dialog), "rover-bitmap", new view_ptr (shared_from_this ()),
			[] (gpointer p) { delete static_cast<view_ptr *> (p); });
		g_signal_connect (dialog, "destroy", G_CALLBACK (+[] (GtkWidget *, viewer *v) { v->stop (); }), this);
		g_signal_connect (number, "activate", G_CALLBACK (+[] (GtkEntry *entry, viewer *v)
		{
			auto text = gtk_editable_get_text (GTK_EDITABLE (entry));
			char *end;
			auto n = g_ascii_strtoull (text, &end, 10);
			v->jump (!*end && n && n <= v->count ? unsigned (n - 1) : v->index);
		}), this);
		gtk_drawing_area_set_draw_func (GTK_DRAWING_AREA (area),
			[] (GtkDrawingArea *, cairo_t *cr, int, int, gpointer data) { static_cast<viewer *> (data)->draw (cr); },
			this, nullptr);
		g_signal_connect (area, "resize", G_CALLBACK (+[] (GtkDrawingArea *, int, int, viewer *v) { v->layout (); }), this);
		g_signal_connect (area, "notify::scale-factor", G_CALLBACK (+[] (GObject *, GParamSpec *, viewer *v) { v->layout (); }), this);
		auto keys = gtk_event_controller_key_new ();
		g_signal_connect (keys, "key-pressed", G_CALLBACK (+[] (GtkEventControllerKey *, guint key, guint,
			GdkModifierType state, viewer *v) -> gboolean { return v->key (key, state); }), this);
		gtk_widget_add_controller (GTK_WIDGET (dialog), keys);
		auto scroll = gtk_event_controller_scroll_new (GTK_EVENT_CONTROLLER_SCROLL_BOTH_AXES);
		g_signal_connect (scroll, "scroll", G_CALLBACK (+[] (GtkEventController *c, double dx, double dy, viewer *v) -> gboolean
		{
			if (gtk_event_controller_get_current_event_state (c) & GDK_CONTROL_MASK)
				v->magnify (dy < 0 ? 1.25 : .8);
			else
				v->pan (v->x - int (dx * 60 * v->scale), v->y - int (dy * 60 * v->scale));
			return TRUE;
		}), this);
		gtk_widget_add_controller (area, scroll);
		auto drag = gtk_gesture_drag_new ();
		g_signal_connect (drag, "drag-begin", G_CALLBACK (+[] (GtkGestureDrag *, double, double, viewer *v)
		{
			gtk_widget_grab_focus (v->area);
			v->anchor_x = v->x;
			v->anchor_y = v->y;
		}), this);
		g_signal_connect (drag, "drag-update", G_CALLBACK (+[] (GtkGestureDrag *, double dx, double dy, viewer *v)
		{
			v->pan (v->anchor_x + int (dx * v->scale), v->anchor_y + int (dy * v->scale));
		}), this);
		gtk_widget_add_controller (area, GTK_EVENT_CONTROLLER (drag));
		gtk_window_present (dialog);
		gtk_widget_grab_focus (area);
	}
};
}

void show_bitmap (const plugins::inspection &request, const std::string &title)
{
	auto view = std::make_shared<viewer> ();
	view->build (title);
	windows.push_back (view);
	try
	{
		view->worker = std::thread ([view, request]
		{
			auto error = plugins::run_bitmap (request, view->job,
				[&] (plugins::parser_session &parser) { return view->drive (parser); });
			backend::ui ([view, error]
			{
				if (S.closing)
					return;
				view->worker.join ();
				if (!view->job.cancelled)
				{
					gtk_window_destroy (view->dialog);
					if (!error.empty ())
						show_error (_("Preview failed"), error);
				}
				std::erase (windows, view);
			});
		});
		view->schedule ();
	}
	catch (const std::system_error &error)
	{
		gtk_window_destroy (view->dialog);
		std::erase (windows, view);
		show_error (_("Preview failed"), error.what ());
	}
}

void bitmap_shutdown ()
{
	// The backend must still be running to service queued reads and closes.
	for (auto &v : windows)
		v->stop ();
	for (auto &v : windows)
		v->worker.join ();
	windows.clear ();
}
