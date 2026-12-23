// SPDX-License-Identifier: GPL-3.0-or-later
#define NOMINMAX
#include "gui.h"
#include "resource.h"
#include "strconv.h"
#include "bitmapview.h"
#include <algorithm>
#include <cmath>
#include <chrono>
#include <map>
#include <windowsx.h>
#include <d2d1.h>
#include <wrl.h>

namespace plugins
{
namespace
{
using Microsoft::WRL::ComPtr;
using namespace std::chrono_literals;
constexpr int edge = 512;
constexpr size_t budget = 32u << 20;

struct block
{
	std::shared_ptr<bitmap_tile> tile;
	ComPtr<ID2D1Bitmap> bitmap;
};

struct window
{
	HWND &dlg;
	HWND canvas {};
	std::wstring title;
	bitmap_document doc;
	uint64_t source;
	std::future<rp_status> work;
	std::shared_future<rp_status> closing;
	std::shared_ptr<bitmap_page> page, pending;
	std::shared_ptr<bitmap_tile> rendering;
	bool stop = false, opened = false;
	rp_status error = RP_OK;
	unsigned index = 0, total = 0, dpi = 0;
	uint64_t revision = 0, requested = 0;
	enum { fit, width, manual } mode = fit;
	int zoom = 100, w = 0, h = 0, cw = 0, ch = 0, x = 0, y = 0;
	POINT anchor {};
	ComPtr<ID2D1HwndRenderTarget> target;
	std::map<std::pair<int, int>, block> tiles;
	std::vector<uint8_t> copy;
	int copy_x = 0, copy_y = 0;
	bool copying = false;

	window (HWND &active, const package &p, const handler &entry, const std::string &path, uint64_t src)
		: dlg (active), doc (p, entry, path, src), source (src) {}

	void status ()
	{
		if (!page)
			return;
		auto label = std::to_wstring (MulDiv (dpi, 100, dpi_for_window (dlg))) + L"%";
		if (!copy.empty ())
			label += L" ...";
		SetDlgItemTextW (dlg, IDC_BM_STATUS, label.c_str ());
		EnableWindow (GetDlgItem (dlg, IDC_BM_COPY), copy.empty () && uint64_t (w) * h <= budget / 4);
	}

	void reset ()
	{
		tiles.clear ();
		std::vector<uint8_t> ().swap (copy);
		// In-flight P7 calls have a hard cancellation deadline. Let the single
		// active block finish, invalidate it and drop the rest of the old view.
		++revision;
		InvalidateRect (canvas, nullptr, FALSE);
	}

	void pan (int left, int top)
	{
		x = w <= cw ? (cw - w) / 2 : std::clamp (left, cw - w, 0);
		y = h <= ch ? (ch - h) / 2 : std::clamp (top, ch - h, 0);
		InvalidateRect (canvas, nullptr, FALSE);
	}

	void layout (bool center = false, const POINT *at = nullptr)
	{
		if (!page || !cw || !ch)
			return;
		auto &info = page->info;
		double value = double (zoom) * dpi_for_window (dlg) / 100;
		if (mode != manual)
		{
			value = std::max (1, cw - 16) * 72.0 / info.width_pt;
			if (mode == fit)
				value = std::min (value, std::max (1, ch - 16) * 72.0 / info.height_pt);
			value = std::floor (value);
		}
		unsigned next = unsigned (std::clamp (std::round (value), 1., 9600.));
		if (next != dpi)
			reset ();
		int ax = at ? at->x : cw / 2, ay = at ? at->y : ch / 2;
		double ratio = dpi ? double (next) / dpi : 1;
		dpi = next;
		w = int (std::ceil (info.width_pt * dpi / 72));
		h = int (std::ceil (info.height_pt * dpi / 72));
		pan (center ? 0 : ax - int ((ax - x) * ratio), center ? 0 : ay - int ((ay - y) * ratio));
		status ();
	}

	void resize ()
	{
		RECT client, area;
		GetClientRect (dlg, &client);
		GetWindowRect (GetDlgItem (dlg, IDC_BM_PREV), &area);
		MapWindowPoints (nullptr, dlg, (POINT *) &area, 2);
		int bar = area.bottom + area.top;
		cw = client.right;
		ch = std::max (0, int (client.bottom) - bar);
		MoveWindow (canvas, 0, bar, cw, ch, TRUE);
		if (target && cw && ch && FAILED (target->Resize ({ UINT (cw), UINT (ch) })))
			lost ();
		layout ();
	}

	void jump (unsigned next)
	{
		if (next >= total)
			return;
		SetDlgItemInt (dlg, IDC_BM_PAGE, next + 1, FALSE);
		EnableWindow (GetDlgItem (dlg, IDC_BM_PREV), next > 0);
		EnableWindow (GetDlgItem (dlg, IDC_BM_NEXT), next + 1 < total);
		if (next != index)
		{
			index = next;
			page.reset ();
			reset ();
			EnableWindow (GetDlgItem (dlg, IDC_BM_COPY), FALSE);
			SetDlgItemTextW (dlg, IDC_BM_STATUS, L"...");
		}
	}

	void magnify (bool increase, const POINT *at = nullptr)
	{
		mode = manual;
		zoom = std::clamp (MulDiv (dpi, increase ? 125 : 80, dpi_for_window (dlg)), 10, 1600);
		layout (false, at);
	}

	void command (int id)
	{
		if (!total || stop)
			return;
		switch (id)
		{
		case IDC_BM_PREV: jump (index - 1); break;
		case IDC_BM_NEXT: jump (index + 1); break;
		case IDOK:
		{
			UINT number = GetDlgItemInt (dlg, IDC_BM_PAGE, nullptr, FALSE);
			jump (number && number <= total ? number - 1 : index);
			break;
		}
		case IDC_BM_FIT: mode = fit; layout (true); break;
		case IDC_BM_WIDTH: mode = width; layout (true); break;
		case IDC_BM_ACTUAL: mode = manual; zoom = 100; layout (); break;
		case IDC_BM_SMALLER: case IDC_BM_LARGER: magnify (id == IDC_BM_LARGER); break;
		case IDC_BM_COPY:
			if (page && copy.empty () && w && h && uint64_t (w) * h <= budget / 4)
			{
				copy.resize (size_t (w) * h * 4);
				copy_x = copy_y = 0;
				status ();
			}
			break;
		default: return;
		}
		SetFocus (canvas);
	}

	void publish ()
	{
		// A complete, top-down CF_DIB. Never expose a partial or stale page.
		auto mem = GlobalAlloc (GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof (BITMAPINFOHEADER) + copy.size ());
		auto header = mem ? static_cast<BITMAPINFOHEADER *> (GlobalLock (mem)) : nullptr;
		if (header)
		{
			header->biSize = sizeof (*header);
			header->biWidth = w;
			header->biHeight = -h;
			header->biPlanes = 1;
			header->biBitCount = 32;
			memcpy (header + 1, copy.data (), copy.size ());
			GlobalUnlock (mem);
			if (OpenClipboard (dlg))
			{
				if (EmptyClipboard () && SetClipboardData (CF_DIB, mem))
					mem = nullptr;
				CloseClipboard ();
			}
		}
		if (mem)
			GlobalFree (mem);
		std::vector<uint8_t> ().swap (copy);
		status ();
		if (mem || !header)
			SetDlgItemTextW (dlg, IDC_BM_STATUS, res_str (IDS_REPORT_ERROR).c_str ());
	}

	bool visible (int tx, int ty) const
	{
		return x + tx < cw && x + tx + edge > 0 && y + ty < ch && y + ty + edge > 0;
	}

	void schedule (int tx, int ty, bool for_copy)
	{
		requested = revision;
		copying = for_copy;
		rendering = std::make_shared<bitmap_tile> ();
		auto tw = unsigned (std::min (edge, w - tx)), th = unsigned (std::min (edge, h - ty));
		rendering->region = { sizeof (rp_tile), RP_ABI_1_0, index, dpi, unsigned (tx), unsigned (ty),
			tw, th, tw * 4, 0, nullptr };
		rendering->data.resize (size_t (tw) * th * 4);
		work = doc.render (rendering);
	}

	void accept ()
	{
		auto result = std::move (rendering);
		auto &r = result->region;
		if (!page || requested != revision || r.page != index || r.dpi != dpi)
			return;
		if (copying && !copy.empty () && r.x == unsigned (copy_x) && r.y == unsigned (copy_y))
		{
			for (unsigned i = 0; i < r.height; ++i)
				memcpy (copy.data () + ((i + r.y) * w + r.x) * 4, result->data.data () + i * r.stride, r.stride);
			copy_x += r.width;
			if (copy_x == w)
			{
				copy_x = 0;
				copy_y += r.height;
				if (copy_y == h)
					publish ();
			}
		}
		if (visible (r.x, r.y))
		{
			tiles[{ r.x, r.y }] = { result, {} };
			InvalidateRect (canvas, nullptr, FALSE);
		}
	}

	void tick ()
	{
		if (source != generation ())
			stop = true;
		if (stop)
		{
			if (!closing.valid ())
			{
				ShowWindow (dlg, SW_HIDE);
				closing = doc.session.close ();
			}
			if (closing.wait_for (0s) == std::future_status::ready)
			{
				if (closing.get () && !error)
					error = RP_E_INTERNAL;
				KillTimer (dlg, 1);
				EndDialog (dlg, 0);
			}
			return;
		}
		if (work.valid ())
		{
			if (work.wait_for (0s) != std::future_status::ready)
				return;
			auto rc = work.get ();
			if (rendering && requested != revision)
				rendering.reset ();
			else if (rc)
				throw rc;
			else if (!opened)
				opened = true;
			else if (pending)
			{
				if (pending->index == index)
				{
					page = pending;
					total = page->count;
					SetDlgItemTextW (dlg, IDC_BM_TOTAL, (L"/ " + std::to_wstring (total)).c_str ());
					jump (index);
					layout (true);
				}
				pending.reset ();
			}
			else
				accept ();
		}
		if (doc.session.disconnected ())
			throw rp_status (RP_E_GONE);
		// At most one outstanding operation. A newer viewport supersedes
		// queued work without submitting a backlog to the parser.
		if (!page)
		{
			pending = std::make_shared<bitmap_page> ();
			pending->index = index;
			work = doc.page (pending);
			return;
		}
		if (!copy.empty ())
			return schedule (copy_x, copy_y, true);
		if (!cw || !ch)
			return;
		std::erase_if (tiles, [&] (auto &it) { return !visible (it.first.first, it.first.second); });
		for (int ty = std::max (0, -y) / edge * edge; ty < h && ty + y < ch; ty += edge)
			for (int tx = std::max (0, -x) / edge * edge; tx < w && tx + x < cw; tx += edge)
				if (!tiles.contains ({ tx, ty }))
					return schedule (tx, ty, false);
	}

	void lost ()
	{
		target.Reset ();
		// Re-upload retained pixels after device loss. Evicted tiles will be requested again.
		std::erase_if (tiles, [] (auto &it) { return !it.second.tile; });
		for (auto &it : tiles)
			it.second.bitmap.Reset ();
		InvalidateRect (canvas, nullptr, FALSE);
	}

	void draw ()
	{
		if (!cw || !ch || stop)
			return;
		if (!target)
		{
			for (auto type : { D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1_RENDER_TARGET_TYPE_SOFTWARE })
			{
				auto props = D2D1::RenderTargetProperties (type);
				props.dpiX = props.dpiY = 96;
				auto dest = D2D1::HwndRenderTargetProperties (canvas, { UINT (cw), UINT (ch) });
				if (SUCCEEDED (image_factory ()->CreateHwndRenderTarget (props, dest, &target)))
					break;
			}
			if (!target)
				throw rp_status (RP_E_INTERNAL);
		}
		size_t retained = 0;
		for (auto &[pos, b] : tiles)
		{
			if (!b.tile)
				continue;
			auto &r = b.tile->region;
			auto props = D2D1::BitmapProperties (D2D1::PixelFormat (DXGI_FORMAT_B8G8R8A8_UNORM,
				D2D1_ALPHA_MODE_PREMULTIPLIED));
			if (!b.bitmap && FAILED (target->CreateBitmap ({ r.width, r.height }, b.tile->data.data (),
				r.stride, props, &b.bitmap)))
				throw rp_status (RP_E_NOMEM);
			if (retained + b.tile->data.size () > budget)
				b.tile.reset ();
			else
				retained += b.tile->data.size ();
		}
		target->BeginDraw ();
		target->Clear (D2D1::ColorF (0x424850));
		for (auto &[pos, b] : tiles)
		{
			float l = float (x + pos.first), t = float (y + pos.second);
			auto size = b.bitmap->GetPixelSize ();
			target->DrawBitmap (b.bitmap.Get (), D2D1::RectF (l, t, l + size.width, t + size.height));
		}
		auto result = target->EndDraw ();
		if (result == D2DERR_RECREATE_TARGET)
			lost ();
		else if (FAILED (result))
			throw rp_status (RP_E_INTERNAL);
	}
};

LRESULT CALLBACK control (HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data)
{
	auto &w = *reinterpret_cast<window *> (data);
	if (msg == WM_KEYDOWN && hwnd != GetDlgItem (w.dlg, IDC_BM_PAGE) && !w.stop)
	{
		switch (wp)
		{
		case VK_NEXT: w.jump (w.index + 1); return 0;
		case VK_PRIOR: w.jump (w.index - 1); return 0;
		case VK_HOME: w.jump (0); return 0;
		case VK_END: w.jump (w.total - 1); return 0;
		case 'C':
			if (GetKeyState (VK_CONTROL) < 0)
			{
				PostMessageW (w.dlg, WM_COMMAND, IDC_BM_COPY, 0);
				return 0;
			}
		}
	}
	if (hwnd == w.canvas)
	{
		POINT at { GET_X_LPARAM (lp), GET_Y_LPARAM (lp) };
		switch (msg)
		{
		case WM_ERASEBKGND: return 1;
		case WM_PAINT:
		{
			PAINTSTRUCT ps;
			BeginPaint (hwnd, &ps);
			try { w.draw (); }
			catch (...) { w.error = RP_E_INTERNAL; w.stop = true; }
			EndPaint (hwnd, &ps);
			return 0;
		}
		case WM_LBUTTONDOWN:
			SetFocus (hwnd);
			SetCapture (hwnd);
			w.anchor = { at.x - w.x, at.y - w.y };
			return 0;
		case WM_MOUSEMOVE:
			if (GetCapture () == hwnd)
				w.pan (at.x - w.anchor.x, at.y - w.anchor.y);
			return 0;
		case WM_LBUTTONUP:
			if (GetCapture () == hwnd)
				ReleaseCapture ();
			return 0;
		case WM_MOUSEWHEEL:
			SendMessageW (w.dlg, msg, wp, lp);
			return 0;
		}
	}
	return DefSubclassProc (hwnd, msg, wp, lp);
}

INT_PTR CALLBACK dialog (HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
	auto w = reinterpret_cast<window *> (GetWindowLongPtrW (hwnd, DWLP_USER));
	try
	{
		if (msg == WM_INITDIALOG)
		{
			w = reinterpret_cast<window *> (lp);
			w->dlg = hwnd;
			SetWindowTextW (hwnd, w->title.c_str ());
			SetWindowLongPtrW (hwnd, DWLP_USER, lp);
			if (!SetTimer (hwnd, 1, 15, nullptr))
			{
				w->error = RP_E_INTERNAL;
				EndDialog (hwnd, 0);
				return TRUE;
			}
			w->canvas = GetDlgItem (hwnd, IDC_BM_CANVAS);
			SetWindowLongPtrW (w->canvas, GWL_EXSTYLE, GetWindowLongPtrW (w->canvas, GWL_EXSTYLE) & ~WS_EX_LAYOUTRTL);
			for (int id = IDC_BM_PREV; id <= IDC_BM_CANVAS; ++id)
				if (!SetWindowSubclass (GetDlgItem (hwnd, id), control, 1, lp))
					throw rp_status (RP_E_INTERNAL);
			SetDlgItemTextW (hwnd, IDC_BM_FIT, res_str (IDS_BITMAP_FIT).c_str ());
			SetDlgItemTextW (hwnd, IDC_BM_WIDTH, res_str (IDS_BITMAP_WIDTH).c_str ());
			SetDlgItemTextW (hwnd, IDC_BM_COPY, res_str (IDS_DP_COPY).c_str ());
			EnableWindow (GetDlgItem (hwnd, IDC_BM_COPY), FALSE);
			w->resize ();
			w->work = w->doc.session.open ();
			SetFocus (w->canvas);
			return FALSE;
		}
		if (!w)
			return FALSE;
		if (msg == WM_TIMER && wp == 1)
			w->tick ();
		else if (msg == WM_CLOSE || (msg == WM_COMMAND && LOWORD (wp) == IDCANCEL))
			w->stop = true;
		else if (msg == WM_COMMAND && HIWORD (wp) == BN_CLICKED)
			w->command (LOWORD (wp));
		else if (msg == WM_SIZE || msg == WM_APP_DPI_CHANGED)
			w->resize ();
		else if (msg == WM_DPICHANGED)
		{
			PostMessageW (hwnd, WM_APP_DPI_CHANGED, 0, 0);
			return FALSE;
		}
		else if (msg == WM_GETMINMAXINFO)
		{
			RECT rc { 0, 0, 580, 125 };
			MapDialogRect (hwnd, &rc);
			((MINMAXINFO *) lp)->ptMinTrackSize = { rc.right + 24, rc.bottom };
		}
		else if (msg == WM_MOUSEWHEEL && w->page)
		{
			POINT at { GET_X_LPARAM (lp), GET_Y_LPARAM (lp) };
			ScreenToClient (w->canvas, &at);
			int delta = GET_WHEEL_DELTA_WPARAM (wp);
			if (wp & MK_CONTROL)
				w->magnify (delta > 0, &at);
			else
				w->pan (w->x, w->y + delta);
		}
		else
			return FALSE;
	}
	catch (rp_status rc) { w->error = rc; w->stop = true; }
	catch (...) { w->error = RP_E_INTERNAL; w->stop = true; }
	return TRUE;
}
}

void show_bitmap (HWND &active, const package &p, const handler &entry, const std::string &path, uint64_t source)
{
	auto title = widen (entry.name + " - " + path);
	if (!image_factory ())
	{
		msg_box (g_main, res_str (IDS_IMAGE_NO_D2D).c_str (), title.c_str (), MB_ICONERROR);
		return;
	}
	window w (active, p, entry, path, source);
	w.title = title;
	if (dialog_box (IDD_BITMAP, g_main, dialog, (LPARAM) &w) == -1)
		w.error = RP_E_INTERNAL;
	active = nullptr;
	if (w.error && source == generation ())
	{
		auto id = w.error == RP_E_UNSUPPORTED ? IDS_REPORT_UNSUPPORTED : w.error == RP_E_LIMIT ? IDS_BITMAP_LIMIT
			: w.error == RP_E_CORRUPT ? IDS_BITMAP_BAD : w.error == RP_E_GONE ? IDS_SHELL_GONE : IDS_REPORT_ERROR;
		auto detail = res_str (id) + L" (" + std::to_wstring (w.error) + L")";
		msg_box (g_main, detail.c_str (), title.c_str (), MB_ICONERROR);
	}
}
}
