// SPDX-License-Identifier: GPL-3.0-or-later
#include "epub.h"
#include <windows.h>
#include <shlwapi.h>
#include <xmllite.h>
#include <wrl/client.h>
#include <algorithm>
#include <charconv>
#include <set>

namespace epub
{
namespace
{
using Microsoft::WRL::ComPtr;

string utf8 (const wchar_t *s, UINT len)
{
	if (!len)
		return {};
	int n = WideCharToMultiByte (CP_UTF8, WC_ERR_INVALID_CHARS, s, len, nullptr, 0, nullptr, nullptr);
	require (n > 0);
	string result (n, '\0');
	require (WideCharToMultiByte (CP_UTF8, WC_ERR_INVALID_CHARS, s, len, result.data (), n, nullptr, nullptr) == n);
	return result;
}

string escape (string_view text)
{
	string out;
	for (char c : text)
		switch (c)
		{
		case '&': out += "&amp;"; break;
		case '<': out += "&lt;"; break;
		case '>': out += "&gt;"; break;
		case '"': out += "&quot;"; break;
		default: out += c;
		}
	return out;
}

/* Resolve package-relative references once. ZIP names are literal UTF-8.
   Never turn an encoded separator or an encoded dot into a path segment. */
string resolve (const string &base, string_view href)
{
	if (href.empty () || href.size () > 4096 || href.front () == '/')
		return {};
	string result = base.substr (0, base.rfind ('/') + 1);
	for (;;)
	{
		auto slash = href.find ('/');
		auto part = href.substr (0, slash);
		if (part == "..")
		{
			if (result.empty ())
				return {};
			result.pop_back ();
			result.resize (result.rfind ('/') + 1);
		}
		else if (part != ".")
		{
			if (part.empty ())
				return {};
			while (!part.empty ())
			{
				if (part.front () == '%')
				{
					unsigned c;
					if (part.size () < 3)
						return {};
					auto end = part.data () + 3;
					auto r = std::from_chars (part.data () + 1, end, c, 16);
					if (r.ec != std::errc {} || r.ptr != end || c == '/' || c == '.')
						return {};
					result += (char) c;
					part.remove_prefix (3);
				}
				else
				{
					result += part.front ();
					part.remove_prefix (1);
				}
			}
			if (slash != href.npos)
				result += '/';
		}
		if (slash == href.npos)
			return valid_path (result) ? result : string {};
		href.remove_prefix (slash + 1);
	}
}

string url (const string &path)
{
	constexpr char hex[] = "0123456789ABCDEF";
	string out = "/";
	for (unsigned char c : path)
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			|| c == '-' || c == '_' || c == '.' || c == '~' || c == '/')
			out += c;
		else
		{
			out += '%';
			out += hex[c >> 4];
			out += hex[c & 15];
		}
	return out;
}

bool token (string_view list, string_view key)
{
	while (!list.empty ())
	{
		auto end = list.find_first_of (" \t\r\n");
		if (list.substr (0, end) == key)
			return true;
		if (end == list.npos)
			break;
		list.remove_prefix (end + 1);
	}
	return false;
}

struct node
{
	string name, ns, text;
	std::map<string, string> attrs;
	UINT depth;
	bool end = false;
	string attr (const string &key) const
	{
		auto it = attrs.find (key);
		return it == attrs.end () ? string {} : it->second;
	}
};

void xml_ok (HRESULT hr)
{
	require (hr == S_OK, RP_E_CORRUPT, "Invalid or unsafe XML");
}

template<class F> void parse (const input &in, string &xml, F visit)
{
	/* Permit just the HTML5 short declaration. All DTD processing,
	   entity declarations, external resolution and PIs are disabled. */
	auto pos = xml.find ("<!DOCTYPE html>");
	if (pos != string::npos && pos < 512 && pos < xml.find ("<html"))
		xml.erase (pos, sizeof ("<!DOCTYPE html>") - 1);
	ComPtr<IStream> stream;
	stream.Attach (SHCreateMemStream ((const BYTE *) xml.data (), (UINT) xml.size ()));
	require (stream != nullptr, RP_E_NOMEM);
	ComPtr<IXmlReader> reader;
	xml_ok (CreateXmlReader (IID_PPV_ARGS (&reader), nullptr));
	xml_ok (reader->SetProperty (XmlReaderProperty_DtdProcessing, DtdProcessing_Prohibit));
	xml_ok (reader->SetProperty (XmlReaderProperty_XmlResolver, 0));
	xml_ok (reader->SetProperty (XmlReaderProperty_MaxElementDepth, 96));
	xml_ok (reader->SetInput (stream.Get ()));
	auto get = [&] (auto fn)
	{
		const wchar_t *s;
		UINT n;
		xml_ok ((reader.Get ()->*fn) (&s, &n));
		return utf8 (s, n);
	};
	UINT events = 0;
	XmlNodeType type;
	HRESULT hr;
	while ((hr = reader->Read (&type)) == S_OK)
	{
		if (!(events++ % 128))
			in.poll ();
		require (events <= 250000, RP_E_LIMIT);
		node item {};
		xml_ok (reader->GetDepth (&item.depth));
		if (type == XmlNodeType_Text || type == XmlNodeType_Whitespace || type == XmlNodeType_CDATA)
		{
			item.text = get (&IXmlReader::GetValue);
			visit (item);
			continue;
		}
		if (type != XmlNodeType_Element && type != XmlNodeType_EndElement)
			continue;
		item.name = get (&IXmlReader::GetLocalName);
		item.ns = get (&IXmlReader::GetNamespaceUri);
		item.end = type == XmlNodeType_EndElement;
		/* XmlLite reports the depth inside the element for end tags.
		   Match the start tag, including the synthetic end of <item/>. */
		if (item.end)
		{
			require (item.depth > 0);
			--item.depth;
		}
		bool empty = !item.end && reader->IsEmptyElement () != FALSE;
		if (!item.end)
		{
			UINT n;
			xml_ok (reader->GetAttributeCount (&n));
			require (n <= 96, RP_E_LIMIT);
			for (UINT i = 0; i < n; ++i)
			{
				xml_ok (i ? reader->MoveToNextAttribute () : reader->MoveToFirstAttribute ());
				item.attrs.emplace (get (&IXmlReader::GetQualifiedName), get (&IXmlReader::GetValue));
			}
			if (n)
				xml_ok (reader->MoveToElement ());
		}
		visit (item);
		if (empty)
		{
			item.end = true;
			visit (item);
		}
	}
	xml_ok (hr == S_FALSE ? S_OK : E_FAIL);
}

string media (string mime)
{
	if (mime == "application/vnd.ms-opentype" || mime == "application/x-font-opentype")
		return "font/otf";
	if (mime == "application/font-woff")
		return "font/woff";
	if (mime == "application/x-font-ttf" || mime == "application/x-font-truetype")
		return "font/ttf";
	return token ("application/xhtml+xml text/css image/png image/jpeg image/gif image/webp "
		"font/woff font/woff2 font/ttf font/otf", mime) ? mime : "";
}

constexpr char html_ns[] = "http://www.w3.org/1999/xhtml";

std::map<string, string> labels (const input &in, const string &base, string &xml)
{
	std::map<string, string> result;
	string target, label;
	int nav = -1;
	parse (in, xml, [&] (const node &n)
	{
		if (n.name.empty ())
		{
			if (!target.empty () && label.size () < 512)
				label += n.text;
			return;
		}
		if (n.ns != html_ns)
			return;
		if (n.name == "nav")
		{
			if (!n.end && token (n.attr ("epub:type"), "toc"))
				nav = (int) n.depth;
			else if (n.end && nav == (int) n.depth)
				nav = -1;
		}
		if (nav < 0 || n.name != "a")
			return;
		if (!n.end)
		{
			auto href = n.attr ("href");
			target = resolve (base, href.substr (0, href.find ('#')));
			label.clear ();
		}
		else
		{
			if (!target.empty () && !label.empty () && label.size () <= 512 && result.size () < 4095)
				result.emplace (target, label);
			target.clear ();
		}
	});
	return result;
}
} // namespace

void publication::open (const input &in, uint64_t size)
{
	zip.index (in, size);
	chinese = in.host->locale && string_view (in.host->locale).starts_with ("zh");
	string package;
	auto container = zip.extract (in, "META-INF/container.xml", 256 * 1024);
	bool roots = false;
	parse (in, container, [&] (const node &n)
	{
		if (n.name.empty ())
			return;
		if (!n.depth)
			require (n.name == "container" && n.ns == "urn:oasis:names:tc:opendocument:xmlns:container");
		if (n.ns != "urn:oasis:names:tc:opendocument:xmlns:container")
			return;
		if (n.depth == 1)
			roots = !n.end && n.name == "rootfiles";
		if (!n.end && roots && n.depth == 2 && n.name == "rootfile" && package.empty ()
			&& n.attr ("media-type") == "application/oebps-package+xml")
			package = n.attr ("full-path");
	});
	require (valid_path (package), RP_E_CORRUPT, "Missing OPF");
	auto opf = zip.extract (in, package, 2 * mib);
	string section, nav, title;
	std::map<string, size_t> ids;
	std::vector<string> order;
	resources.push_back ({ contents, xhtml });
	paths.emplace (contents, 0);
	bool heading = false;
	parse (in, opf, [&] (const node &n)
	{
		if (n.name.empty ())
		{
			if (heading && title.size () + n.text.size () <= 512)
				title += n.text;
			return;
		}
		if (!n.depth)
			require (n.name == "package" && n.ns == "http://www.idpf.org/2007/opf");
		if (n.depth == 1)
			section = n.end || n.ns != "http://www.idpf.org/2007/opf" ? "" : n.name;
		if (n.depth != 2)
			return;
		if (section == "metadata" && n.name == "title")
			heading = !n.end && title.empty ();
		if (n.end || n.ns != "http://www.idpf.org/2007/opf")
			return;
		if (section == "manifest" && n.name == "item")
		{
			string id = n.attr ("id"), href = n.attr ("href");
			require (!id.empty () && ids.emplace (id, 0).second);
			if (href.starts_with ("https://") || href.starts_with ("http://"))
				return;
			string path = resolve (package, href);
			require (!path.empty () && path != package && path != "mimetype" && !path.starts_with ("META-INF/"));
			auto mime = media (n.attr ("media-type"));
			if (mime.empty ())
				return;
			auto file = zip.files.find (path);
			require (file != zip.files.end () && file->second.data && paths.emplace (path, resources.size ()).second);
			if (token (n.attr ("properties"), "nav"))
			{
				require (nav.empty () && mime == xhtml);
				nav = path;
			}
			ids.at (id) = resources.size ();
			resources.push_back ({ path, mime });
		}
		/* Keep auxiliary spine pages (including the cover) in reading order. */
		if (section == "spine" && n.name == "itemref")
		{
			require (order.size () < 4095, RP_E_LIMIT);
			order.push_back (n.attr ("idref"));
		}
	});
	require (!order.empty ());
	std::map<string, string> names;
	if (!nav.empty ())
	{
		auto xml = zip.extract (in, nav, 2 * mib);
		names = labels (in, nav, xml);
	}
	auto &toc = resources.front ().data;
	toc = "<html xmlns=\"http://www.w3.org/1999/xhtml\"><head><title>" + escape (title)
		+ "</title><style>body{font:18px/1.7 system-ui;margin:3em auto;padding:0 2em;max-width:44em}"
		"a{color:#165da1;text-decoration:none}a:hover{text-decoration:underline}li{margin:.45em 0}"
		"h1{font-size:1.55em}</style></head><body><h1>" + escape (title)
		+ "</h1><h2>" + (chinese ? "目录" : "Contents") + "</h2><ol>";
	for (auto &id : order)
	{
		in.poll ();
		auto it = ids.find (id);
		require (it != ids.end ());
		auto &r = resources[it->second];
		require (it->second && r.mime == xhtml, RP_E_UNSUPPORTED, "Unsupported spine item");
		require (!r.chapter);
		spine.push_back (it->second);
		r.chapter = spine.size ();
		auto label = names.find (r.path);
		toc += "<li><a href=\"" + url (r.path) + "\">"
			+ escape (label == names.end () ? r.path.substr (r.path.rfind ('/') + 1) : label->second) + "</a></li>";
		require (toc.size () <= 2 * mib, RP_E_LIMIT);
	}
	toc += "</ol></body></html>";
}

/* Rebuild a static XHTML subset. Browser policy still applies independently
   to CSS subresources, navigation, script, frames, forms and downloads. */
string publication::chapter (const input &in, const resource &item, string xml) const
{
	auto link = [&] (size_t id, const char *label)
	{
		return "<a style=\"color:#165da1\" href=\"" + url (resources[id].path) + "\">" + label + "</a>";
	};
	string bar = "<nav style=\"font:16px/2 system-ui;text-align:center;padding:.75em;background:#eef4fa;color:#233d51\">";
	auto number = item.chapter;
	if (number > 1)
		bar += link (spine[number - 2], chinese ? "← 上一章" : "← Previous") + " · ";
	bar += link (0, chinese ? "目录" : "Contents");
	if (number)
		bar += " · " + std::to_string (number) + " / " + std::to_string (spine.size ());
	if (number && number < spine.size ())
		bar += " · " + link (spine[number], chinese ? "下一章 →" : "Next →");
	bar += "</nav>";
	string out;
	int skip = -1;
	bool body = false;
	parse (in, xml, [&] (const node &n)
	{
		require (out.size () <= 8 * mib, RP_E_LIMIT);
		if (skip >= 0)
		{
			if (n.end && (int) n.depth == skip)
				skip = -1;
			return;
		}
		if (n.name.empty ())
		{
			out += escape (n.text);
			return;
		}
		if (!n.depth)
			require (n.name == "html" && n.ns == html_ns);
		if (n.ns != html_ns || token ("script iframe frame object embed audio video template noscript", n.name))
		{
			if (!n.end)
				skip = (int) n.depth;
			return;
		}
		if (!token ("html head title body style link section article aside nav header footer main address hgroup "
			"h1 h2 h3 h4 h5 h6 p div blockquote pre hr ol ul li dl dt dd figure figcaption a em strong small s "
			"cite q dfn abbr ruby rt rp data time code var samp kbd sub sup i b u mark bdi bdo span br wbr "
			"ins del img table caption colgroup col tbody thead tfoot tr td th", n.name))
			return;
		bool content = n.name == "body" && n.depth == 1;
		if (n.end)
		{
			if (content)
				out += bar;
			out += "</" + n.name + ">";
			return;
		}
		if (n.name == "link" && n.attr ("rel") != "stylesheet")
		{
			skip = (int) n.depth;
			return;
		}
		out += "<" + n.name;
		if (!n.depth)
			out += " xmlns=\"http://www.w3.org/1999/xhtml\"";
		for (auto &[key, value] : n.attrs)
		{
			if (token ("id class title lang xml:lang dir style alt width height colspan rowspan scope start type", key)
				|| (key == "rel" && n.name == "link"))
				out += " " + key + "=\"" + escape (value) + "\"";
			else if ((key == "href" && (n.name == "link" || n.name == "a")) || (key == "src" && n.name == "img"))
			{
				auto hash = value.find ('#');
				auto path = hash == 0 ? item.path : resolve (item.path, value.substr (0, hash));
				auto it = paths.find (path);
				if (it == paths.end ())
					continue;
				auto &mime = resources[it->second].mime;
				if ((n.name == "link" && mime != "text/css") || (n.name == "a" && mime != xhtml)
					|| (n.name == "img" && !mime.starts_with ("image/")))
					continue;
				out += " " + key + "=\"" + url (path)
					+ (hash == string::npos ? "" : escape (value.substr (hash))) + "\"";
			}
		}
		out += ">";
		if (content)
		{
			require (!body);
			body = true;
			out += bar;
		}
	});
	require (body);
	require (out.size () <= 8 * mib, RP_E_LIMIT);
	return out;
}

const string &publication::load (const input &in, size_t index)
{
	in.poll ();
	auto &r = resources.at (index);
	if (index && !r.used)
	{
		auto data = zip.extract (in, r.path, r.mime == xhtml ? 4 * mib : 16 * mib);
		if (r.mime == xhtml)
			data = chapter (in, r, std::move (data));
		in.poll ();
		/* The generated index is pinned separately. Preserve IDs and MIME
		   strings on eviction. A later read recreates the same logical view. */
		constexpr size_t budget = 24 * mib;
		require (data.capacity () <= budget, RP_E_LIMIT);
		while (cached + data.capacity () > budget)
		{
			resource *oldest = nullptr;
			for (size_t i = 1; i < resources.size (); ++i)
				if (resources[i].used && (!oldest || resources[i].used < oldest->used))
					oldest = &resources[i];
			require (oldest != nullptr, RP_E_INTERNAL);
			cached -= oldest->data.capacity ();
			string ().swap (oldest->data);
			oldest->used = 0;
		}
		r.data = std::move (data);
		cached += r.data.capacity ();
	}
	r.used = ++clock;
	return r.data;
}
}
