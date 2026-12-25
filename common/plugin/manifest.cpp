// SPDX-License-Identifier: GPL-3.0-or-later
#include "manifest.h"
#include <algorithm>
#include <charconv>
#include <map>
#include <stdexcept>
#include <string_view>

namespace plugins
{
namespace
{
void require (bool ok, const char *message = "Invalid JSON")
{
	if (!ok)
		throw std::invalid_argument (message);
}

/* Bounded manifest reader. The loader validates UTF-8 before parsing.
   Decode escapes before duplicate-key checks. Keep numeric tokens exact. */
struct value
{
	char kind = 0;
	std::string text;
	std::map<std::string, value> fields;
	std::vector<value> items;

	const value &get (const char *key) const
	{
		auto it = fields.find (key);
		require (it != fields.end (), "Missing manifest field");
		return it->second;
	}

	const std::string &str () const
	{
		require (kind == '"' && !text.empty (), "Expected nonempty string");
		return text;
	}

	int number (int low, int high) const
	{
		int result = 0;
		auto r = std::from_chars (text.data (), text.data () + text.size (), result);
		require (kind == 'n' && r.ec == std::errc () && r.ptr == text.data () + text.size ()
			&& result >= low && result <= high, "Invalid integer or incompatible version");
		return result;
	}

	const std::vector<value> &array () const
	{
		require (kind == '[', "Expected array");
		return items;
	}
};

int hex (char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	require (c >= 'A' && c <= 'F', "Invalid hex");
	return c - 'A' + 10;
}

struct reader
{
	std::string_view s;

	char take ()
	{
		require (!s.empty ());
		char c = s.front ();
		s.remove_prefix (1);
		return c;
	}

	bool eat (char c)
	{
		if (!s.starts_with (c))
			return false;
		s.remove_prefix (1);
		return true;
	}

	void space ()
	{
		while (eat (' ') || eat ('\t') || eat ('\r') || eat ('\n')) {}
	}

	unsigned code ()
	{
		unsigned n = 0;
		for (int i = 0; i < 4; ++i)
			n = n * 16 + hex (take ());
		return n;
	}

	std::string string ()
	{
		require (eat ('"'));
		std::string out;
		while (!eat ('"'))
		{
			char c = take ();
			require ((unsigned char) c >= 32);
			if (c != '\\')
			{
				out += c;
				continue;
			}
			c = take ();
			if (c != 'u')
			{
				auto pos = std::string_view ("\"\\/bfnrt").find (c);
				require (pos != std::string_view::npos);
				out += "\"\\/\b\f\n\r\t"[pos];
				continue;
			}
			unsigned n = code ();
			if (n >= 0xd800 && n <= 0xdbff)
			{
				require (eat ('\\') && eat ('u'));
				unsigned tail = code ();
				require (tail >= 0xdc00 && tail <= 0xdfff);
				n = 65536 + (n - 0xd800) * 1024 + tail - 0xdc00;
			}
			require (n && (n < 0xdc00 || n > 0xdfff));
			unsigned shift = n < 128 ? 0 : n < 2048 ? 6 : n < 65536 ? 12 : 18;
			unsigned lead = shift == 0 ? 0 : shift == 6 ? 192 : shift == 12 ? 224 : 240;
			out += (char) (lead | (n >> shift));
			while (shift)
			{
				shift -= 6;
				out += (char) (128 | ((n >> shift) & 63));
			}
		}
		return out;
	}

	void digits ()
	{
		require (!s.empty () && s.front () >= '0' && s.front () <= '9');
		while (!s.empty () && s.front () >= '0' && s.front () <= '9')
			s.remove_prefix (1);
	}

	value parse (unsigned depth)
	{
		space ();
		require (depth < 24 && !s.empty ());
		value v;
		v.kind = s.front ();
		if (eat ('{'))
		{
			space ();
			if (!eat ('}'))
			{
				do
				{
					space ();
					auto key = string ();
					space ();
					require (eat (':'));
					require (v.fields.emplace (key, parse (depth + 1)).second, "Duplicate key");
					space ();
				} while (eat (','));
				require (eat ('}'));
			}
		}
		else if (eat ('['))
		{
			space ();
			if (!eat (']'))
			{
				do
				{
					v.items.push_back (parse (depth + 1));
					space ();
				} while (eat (','));
				require (eat (']'));
			}
		}
		else if (v.kind == '"')
			v.text = string ();
		else if (s.starts_with ("true") || s.starts_with ("null") || s.starts_with ("false"))
			s.remove_prefix (v.kind == 'f' ? 5 : 4);
		else
		{
			auto start = s;
			v.kind = 'n';
			eat ('-');
			if (!eat ('0'))
				digits ();
			if (eat ('.'))
				digits ();
			if (eat ('e') || eat ('E'))
			{
				if (!eat ('+'))
					eat ('-');
				digits ();
			}
			v.text = start.substr (0, start.size () - s.size ());
		}
		return v;
	}
};

std::string id (const value &v)
{
	auto &s = v.get ("id").str ();
	require (s.size () <= 128 && s.find_first_not_of ("abcdefghijklmnopqrstuvwxyz0123456789._-")
		== std::string::npos, "Invalid ID");
	return s;
}

std::string lower (std::string s)
{
	for (char &c : s)
		if (c >= 'A' && c <= 'Z')
			c += 'a' - 'A';
	return s;
}
} // namespace

manifest parse_manifest (const std::string &utf8)
{
	require (utf8.size () <= 65536, "Manifest too large");
	reader r { utf8 };
	auto root = r.parse (0);
	r.space ();
	require (r.s.empty ());
	root.get ("schema").number (1, 1);
	root.get ("abi").get ("major").number (1, 1);
	manifest m;
#ifdef _WIN32
	constexpr auto suffix = ".dll";
#else
	constexpr auto suffix = ".so";
#endif
	m.minimum = RP_ABI (1, root.get ("abi").get ("min_minor").number (0, RP_ABI_CURRENT & 0xffff));
	m.id = id (root);
	m.name = root.get ("name").str ();
	m.version = root.get ("version").str ();
	m.target = root.get ("target").str ();
	m.module = root.get ("module").str ();
	require (m.module.size () <= 255 && m.module.front () != '.'
		&& lower (m.module).ends_with (suffix)
		&& m.module.find_first_not_of ("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
			== std::string::npos, "Unsafe module name");
	const auto &entries = root.get ("handlers").array ();
	require (!entries.empty () && entries.size () <= 64, "Invalid handler count");
	for (const auto &v : entries)
	{
		handler h;
		h.id = id (v);
		for (auto &other : m.handlers)
			require (h.id != other.id, "Duplicate handler ID");
		h.name = v.get ("name").str ();
		auto &kind = v.get ("kind").str ();
		if (kind == "viewer")
			h.kind = RP_VIEWER;
		else if (kind == "web_viewer")
		{
			require (m.minimum >= RP_ABI_1_1, "Web Viewer requires ABI 1.1");
			h.kind = RP_WEB_VIEWER;
		}
		else if (kind == "inspector")
			h.kind = RP_INSPECTOR;
		else
		{
			require (kind == "device_tool", "Unknown handler kind");
			h.kind = RP_DEVICE_TOOL;
			const auto &devices = v.get ("device_kinds").array ();
			require (devices.size () == 1 && devices.front ().str () == "physical", "Invalid device");
			if (v.fields.contains ("buses"))
				for (auto &bus : v.get ("buses").array ())
					h.buses.push_back (bus.str ());
		}
		m.capabilities |= 1ull << (h.kind - 1);
		if (v.fields.contains ("priority"))
			h.priority = v.get ("priority").number (-100, 100);
		if (v.fields.contains ("extensions"))
			for (auto &ext : v.get ("extensions").array ())
			{
				require (ext.str ().front () == '.', "Invalid extension");
				h.extensions.push_back (lower (ext.str ()));
			}
		if (v.fields.contains ("signatures"))
			for (auto &sig : v.get ("signatures").array ())
			{
				auto &s = sig.get ("hex").str ();
				size_t offset = sig.get ("offset").number (0, 65535);
				require (h.signatures.size () < 16 && !(s.size () % 2)
					&& offset + s.size () / 2 <= 65536, "Invalid signature");
				signature result { offset, {} };
				for (size_t i = 0; i < s.size (); i += 2)
					result.bytes += (char) (hex (s[i]) * 16 + hex (s[i + 1]));
				h.signatures.push_back (std::move (result));
			}
		m.handlers.push_back (std::move (h));
	}
	return m;
}

bool handler::matches_bus (std::string_view bus) const
{
	return buses.empty () || (!bus.empty () && bus != "unknown"
		&& std::find (buses.begin (), buses.end (), bus) != buses.end ());
}

bool handler::matches_name (std::string file) const
{
	file = lower (file);
	return std::any_of (extensions.begin (), extensions.end (),
		[&] (const auto &ext) { return file.ends_with (ext); });
}

bool handler::matches_prefix (const std::string &prefix) const
{
	return std::any_of (signatures.begin (), signatures.end (), [&] (const auto &sig)
	{
		return sig.offset <= prefix.size () && prefix.compare (sig.offset, sig.bytes.size (), sig.bytes) == 0;
	});
}
} // namespace plugins
